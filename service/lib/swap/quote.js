// The quote flow: validate -> value in USD -> spending policy (t-of-n PQ approvals) -> best aggregator quote with the
// Tensorust fee -> record the release -> unsigned transaction for the caller's own wallet.
import { randomBytes } from "node:crypto";
import { encodeFunctionData } from "viem";
import { CHAINS, FEE_BASIS, FEE_BPS, KEYS, LIBRARY, NATIVE, SOURCES, chainOf } from "./config.js";
import { ADAPTERS } from "./sources.js";
import { approvalRequest, checkApprovals, getPolicyRow, intentId, recordRelease, spentToday, violations } from "./policy.js";
import { SwapError, bps, canonicalJson, getJson, normAddr, normAmount, normToken, sha256hex, tokenInfo, usdValue } from "./util.js";
import { notarize } from "../notary.mjs";
import { screenAddresses } from "./sanctions.js";
import { feeShare, resolvePartner, splitFor } from "./partners.js";
import { BUILDER_CODE, attributionInfo, withBuilderCode } from "./attribution.js";
import { key as notaryKey, BASE } from "../service.js";

const ERC20 = [
  { type: "function", name: "approve", stateMutability: "nonpayable", inputs: [{ name: "spender", type: "address" }, { name: "amount", type: "uint256" }], outputs: [{ type: "bool" }] },
];

export function parseSwap(input) {
  const chain = chainOf(input.chain);
  if (!chain) throw new SwapError(`chain must be one of: ${Object.keys(CHAINS).join(", ")}`);
  let dest_chain = input.dest_chain != null && input.dest_chain !== "" ? chainOf(input.dest_chain) : null;
  if (input.dest_chain && !dest_chain) throw new SwapError(`dest_chain must be one of: ${Object.keys(CHAINS).join(", ")}`);
  if (dest_chain === chain) dest_chain = null;
  if (CHAINS[chain].deposit_only || (dest_chain && CHAINS[dest_chain].deposit_only)) throw new SwapError(`${CHAINS[CHAINS[chain].deposit_only ? chain : dest_chain].label} is supported through deposit addresses: POST /api/swap/deposit`, 422);
  if (CHAINS[chain].cross_chain_only && !dest_chain) throw new SwapError("Bitcoin swaps are cross-chain only: set dest_chain");
  const bc = dest_chain ?? chain;
  const sell_token = normToken(chain, input.sell_token, "sell_token");
  const buy_token = normToken(bc, input.buy_token, "buy_token");
  if (!dest_chain && sell_token === buy_token) throw new SwapError("sell_token and buy_token are the same");
  const sell_amount = normAmount(input.sell_amount);
  const taker = normAddr(chain, input.taker, "taker");
  let recipient;
  if (input.recipient) recipient = normAddr(bc, input.recipient, "recipient");
  else if (CHAINS[bc].kind === CHAINS[chain].kind) recipient = taker;
  else throw new SwapError(`recipient (a ${CHAINS[bc].label} address) is required when moving from ${CHAINS[chain].label} to ${CHAINS[bc].label}`);
  const slippage_bps = input.slippage_bps == null ? 50 : Number(input.slippage_bps);
  if (!Number.isInteger(slippage_bps) || slippage_bps < 1 || slippage_bps > 1000) throw new SwapError("slippage_bps must be an integer from 1 to 1000");
  const source = String(input.source ?? "best").toLowerCase();
  const policy_id = input.policy_id ? String(input.policy_id).trim().toLowerCase() : null;
  return { chain, dest_chain, sell_token, buy_token, sell_amount, taker, recipient, slippage_bps, source, policy_id };
}

/** Candidate sources for a route. "best" compares every transaction-returning source available for it. */
export function candidates(s) {
  const same = !s.dest_chain;
  const kind = CHAINS[s.chain].kind;
  const touchesBtc = s.chain === "bitcoin" || s.dest_chain === "bitcoin";
  const avail = (n) => (!SOURCES[n].needs || process.env[SOURCES[n].needs]?.trim()) && SOURCES[n].chains.includes(s.chain) && (same || SOURCES[n].chains.includes(s.dest_chain));
  let best;
  if (same && kind === "evm") best = ["0x", "kyberswap"]; // Velora is explicit-only: its Base quotes ran ~0.4% above execution and 1 of 3 fork runs reverted
  else if (same && kind === "solana") best = ["jupiter"];
  else if (touchesBtc) best = ["thorchain"];
  else best = ["relay", "lifi", "debridge"];
  if (s.source === "best") return best.filter(avail);
  if (!ADAPTERS[s.source]) throw new SwapError(`source must be "best" or one of: ${Object.keys(ADAPTERS).join(", ")}`);
  if (!SOURCES[s.source].chains.includes(s.chain) || (s.dest_chain && !SOURCES[s.source].chains.includes(s.dest_chain))) throw new SwapError(`${s.source} does not cover this route`, 422);
  if (same && ["debridge"].includes(s.source)) throw new SwapError(`${s.source} is used for cross-chain routes here`, 422);
  if (!same && ["0x", "kyberswap", "velora", "cow", "jupiter"].includes(s.source)) throw new SwapError(`${s.source} is same-chain only: drop dest_chain or use relay, lifi, debridge or thorchain`, 422);
  if (SOURCES[s.source].needs && !process.env[SOURCES[s.source].needs]?.trim()) throw new SwapError(`${s.source} is not configured on this deployment yet`, 501);
  return [s.source];
}

async function evmCall(chain, to, data) {
  for (const url of CHAINS[chain].rpc) {
    const r = await getJson(url, { method: "POST", body: { jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to, data }, "latest"] }, timeoutMs: 6000 });
    if (r.ok && typeof r.json?.result === "string") return r.json.result;
  }
  return null;
}

async function allowanceInfo(chain, a, taker) {
  if (!a?.spender || CHAINS[chain].kind !== "evm") return a ?? null;
  const data = "0xdd62ed3e" + taker.slice(2).padStart(64, "0") + a.spender.toLowerCase().slice(2).padStart(64, "0");
  const res = await evmCall(chain, a.token, data);
  const current = res && res !== "0x" ? BigInt(res).toString() : null;
  const needs = current == null ? null : BigInt(current) < BigInt(a.amount);
  return {
    ...a, current, needs_approval: needs,
    ...(needs !== false ? { approve_tx: { chainId: CHAINS[chain].id, from: taker, to: a.token, value: "0", data: encodeFunctionData({ abi: ERC20, functionName: "approve", args: [a.spender, BigInt(a.amount)] }), note: "Send this first (exact amount, not unlimited), then the swap transaction." } } : {}),
  };
}

async function runSources(names, ctx) {
  const results = await Promise.allSettled(names.map((n) => ADAPTERS[n](ctx)));
  const ok = [], errors = [];
  results.forEach((r, i) => r.status === "fulfilled" && r.value?.buy_amount ? ok.push(r.value) : errors.push({ source: names[i], error: r.status === "rejected" ? String(r.reason?.message ?? r.reason) : "no quote" }));
  // Rank by net output to the taker. Sources whose quotes ran above execution in our fork tests (Velora: ~0.4% on
  // WETH/USDC on Base) must beat the others by a margin before they are chosen.
  const MARGIN = { velora: 10 };
  const eff = (r) => (BigInt(r.buy_amount) * BigInt(10000 - (MARGIN[r.source] ?? 0))) / 10000n;
  ok.sort((a, b) => (eff(b) > eff(a) ? 1 : eff(b) < eff(a) ? -1 : 0));
  return { ok, errors };
}

function tokenView(chain, token, amount, info) {
  return { chain, token: token === NATIVE.toLowerCase() ? "native" : token, ...(token === NATIVE.toLowerCase() ? { address: NATIVE } : {}), amount, symbol: info?.symbol, decimals: info?.decimals, usd: usdValue(amount ?? "0", info) };
}

function disclosure(feeBps) {
  return `Tensorust LLC charges an integrator fee of ${(feeBps / 100).toFixed(2)}% on this swap through the aggregator's own fee parameter; it is already deducted from the quoted output. Basis: ${FEE_BASIS} The service never holds your funds: you sign the transaction with your own wallet.`;
}

/**
 * Quote (and, unless dry, release the unsigned transaction) for a swap.
 * Returns {status, body}. status 403 = the spending policy needs approvals (no transaction is returned).
 */
export async function quoteSwap(input, { dry = false } = {}) {
  const s = parseSwap(input ?? {});
  await screenAddresses([s.taker, s.recipient]);
  const names = candidates(s);
  if (!names.length) throw new SwapError("no configured source covers this route yet", 501);
  const bc = s.dest_chain ?? s.chain;
  const [sInfo, bInfo] = await Promise.all([tokenInfo(s.chain, [s.sell_token]).then((x) => x[s.sell_token]), tokenInfo(bc, [s.buy_token]).then((x) => x[s.buy_token])]);
  const usd = usdValue(s.sell_amount, sInfo);
  const warnings = [];
  const fee_bps = FEE_BPS;
  const swap = { ...s, usd };

  // ---- spending policy
  let policy = null, viol = [], spent = 0, appr = null;
  if (s.policy_id) {
    policy = await getPolicyRow(s.policy_id);
    spent = await spentToday(policy.id);
    viol = violations(policy, swap, spent);
  }
  const intent = { policy_id: s.policy_id ?? "", chain: s.chain, dest_chain: s.dest_chain, sell_token: s.sell_token, buy_token: s.buy_token, sell_amount: s.sell_amount, taker: s.taker, recipient: s.recipient };
  const partner = resolvePartner(input.partner, warnings);
  const ctx = { ...s, fee_bps, partner, sell_info: sInfo, buy_info: bInfo, warnings, build: false };

  if (viol.length) {
    if (input.approvals) {
      appr = await checkApprovals(policy, intent, input.approval, input.approvals);
      if (!appr.ok) {
        return { status: 403, body: { transaction: null, policy: { policy_id: policy.id, decision: "approval_rejected", violations: viol, error: appr.error, errors: appr.errors, spent_today_usd: spent }, approval: approvalRequest(policy, intent, viol) } };
      }
    } else {
      const { ok } = await runSources(names, ctx);
      const best = ok[0];
      return { status: 403, body: {
        transaction: null,
        policy: { policy_id: policy.id, decision: "approval_required", violations: viol, spent_today_usd: spent, limits: policy.doc.limits },
        approval: approvalRequest(policy, intent, viol),
        indicative: best ? { source: best.source, buy: tokenView(bc, s.buy_token, best.buy_amount, bInfo), fee_bps, note: "Indicative only: no transaction is released until the approvals verify." } : null,
        sell: tokenView(s.chain, s.sell_token, s.sell_amount, sInfo),
      } };
    }
  }

  // ---- quotes: compare without building, then build the best
  const first = await runSources(names, ctx);
  if (!first.ok.length) throw new SwapError(`no source returned a quote: ${first.errors.map((e) => `${e.source}: ${e.error}`).join("; ")}`, 502, { errors: first.errors });
  let chosen = first.ok[0];
  const NO_REBUILD = ["cow", "debridge", "relay", "lifi"]; // their first answer already carries the transaction/order
  if (!dry && !NO_REBUILD.includes(chosen.source)) {
    const built = await runSources([chosen.source], { ...ctx, build: true });
    if (!built.ok.length) {
      // fall back to the next best source
      const rest = first.ok.slice(1).map((r) => r.source);
      const b2 = rest.length ? await runSources(rest, { ...ctx, build: true }) : { ok: [], errors: [] };
      if (!b2.ok.length) throw new SwapError(`building the transaction failed: ${[...built.errors, ...b2.errors].map((e) => `${e.source}: ${e.error}`).join("; ")}`, 502);
      chosen = b2.ok[0];
    } else chosen = built.ok[0];
  }

  // Base Builder Code (ERC-8021) on Base transactions, before the release hash is taken so receipts still match.
  const attribution = attributionInfo(s.chain, chosen.source, chosen.tx);
  if (attribution) chosen = { ...chosen, tx: withBuilderCode(s.chain, chosen.source, chosen.tx) };

  const split = splitFor(partner, chosen.source, chosen.fee.bps);
  const share = feeShare(split, partner, chosen.source);
  const isEvm = CHAINS[s.chain].kind === "evm";
  const allowance = isEvm && !dry ? await allowanceInfo(s.chain, chosen.allowance, s.taker) : chosen.allowance;
  const txData = chosen.tx?.data ?? chosen.tx?.serialized ?? null;
  const release = {
    id: `qs_${randomBytes(12).toString("hex")}`, policy, intent_id: appr?.intent_id ?? intentId(intent), chain: s.chain, dest_chain: s.dest_chain, source: chosen.source,
    taker: s.taker, sell_token: s.sell_token, buy_token: s.buy_token, sell_amount: s.sell_amount, usd, approved: Boolean(appr?.ok), approvers: appr?.signers ?? null,
    tx_to: chosen.tx?.to?.toLowerCase?.() ?? null, tx_data_hash: txData ? sha256hex(String(txData).toLowerCase()) : null, order_uid: null,
    fee_bps: chosen.fee.bps, fee_recipient: chosen.fee.recipient, fee_token: chosen.fee.token, fee_amount: chosen.fee.amount != null ? String(chosen.fee.amount) : null,
    partner: split.partner, partner_bps: split.partner_bps, partner_paid: split.paid,
  };
  let rel = null;
  if (!dry) {
    rel = await recordRelease(release);
    if (!rel) {
      const v2 = violations(policy, swap, await spentToday(policy.id));
      return { status: 403, body: { transaction: null, policy: { policy_id: policy.id, decision: "approval_required", violations: v2.length ? v2 : [{ rule: "over_daily_limit", detail: "another release used the remaining daily limit" }] }, approval: approvalRequest(policy, intent, v2) } };
    }
  }

  // ---- PQ decision receipt for approved releases (or on request): who approved what, signed by the notary
  let decision_receipt = null;
  if (!dry && (appr?.ok || input.decision_receipt)) {
    const record = { type: "qstate-swap-release/v1", release_id: rel.id, policy_id: policy?.id ?? null, approved: Boolean(appr?.ok), approvers: appr?.signers ?? [], approval_message_sha256: appr?.message ? sha256hex(appr.message) : null, chain: s.chain, dest_chain: s.dest_chain, source: chosen.source, taker: s.taker, sell_token: s.sell_token, buy_token: s.buy_token, sell_amount: s.sell_amount, min_buy_amount: chosen.min_buy_amount, tx_to: release.tx_to, tx_data_sha256: release.tx_data_hash, fee_bps: chosen.fee.bps, fee_recipient: chosen.fee.recipient };
    try { decision_receipt = { record, receipt: notarize(notaryKey(), { hash: sha256hex(canonicalJson(record)), hash_alg: "sha256", context: `qstate-swap release ${rel.id}` }, BASE) }; }
    catch (e) { warnings.push(`decision receipt not issued: ${e?.message ?? e}`); }
  }

  const body = {
    quote_id: rel?.id ?? null, dry: dry || undefined, chain: s.chain, dest_chain: s.dest_chain ?? undefined, source: chosen.source, source_name: SOURCES[chosen.source].name, kind: chosen.kind,
    sell: tokenView(s.chain, s.sell_token, s.sell_amount, sInfo),
    buy: { ...tokenView(bc, s.buy_token, chosen.buy_amount, bInfo), min_amount: chosen.min_buy_amount },
    slippage_bps: s.slippage_bps,
    fee: share ? { ...chosen.fee, share } : chosen.fee,
    transaction: chosen.tx ?? null,
    ...(attribution ? { attribution } : {}),
    ...(chosen.steps && chosen.steps.length > 1 ? { steps: chosen.steps } : {}),
    ...(chosen.order ? { order: chosen.order } : {}),
    ...(chosen.deposit ? { deposit: chosen.deposit } : {}),
    allowance,
    policy: policy ? { policy_id: policy.id, decision: appr?.ok ? "approved" : "within_policy", approvers: appr?.signers, counted_toward_daily: rel?.counted, spent_today_usd: Math.round((spent + (rel?.counted ? usd ?? 0 : 0)) * 100) / 100, limits: policy.doc.limits } : { decision: "no_policy", hint: "Pass policy_id to enforce per-swap/daily limits with post-quantum t-of-n approvals." },
    ...(decision_receipt ? { decision_receipt } : {}),
    alternatives: first.ok.filter((r) => r.source !== chosen.source).map((r) => ({ source: r.source, buy_amount: r.buy_amount })),
    unavailable: first.errors.length ? first.errors : undefined,
    next: chosen.kind === "eip712-order"
      ? "Approve the vault relayer if needed (allowance.approve_tx), sign order.typed_data with the taker wallet (eth_signTypedData_v4), then POST it to order.submit.url or to /api/swap/cow-order. After it fills, POST {quote_id, order_uid} to /api/swap/receipt for a post-quantum notary receipt."
      : chosen.kind === "deposit-address" ? "Send exactly sell.amount to deposit.address from the taker wallet (memo if given), then POST {quote_id, tx_hash} to /api/swap/receipt."
      : `Sign and send transaction with the taker wallet${allowance?.approve_tx ? " (after allowance.approve_tx)" : ""}, then POST {quote_id, tx_hash${CHAINS[s.chain].kind === "solana" ? " (the signature)" : ""}} to ${BASE}/api/swap/receipt for a post-quantum notary receipt of the executed swap.`,
    disclosure: disclosure(chosen.fee.bps) + (share ? ` ${share.partner_name} (the app that sent this swap) receives ${share.partner_bps} bps of that fee.` : ""),
    warnings: [...warnings, ...(chosen.warnings ?? [])].length ? [...warnings, ...(chosen.warnings ?? [])] : undefined,
    qstate: LIBRARY.facts,
  };
  return { status: 200, body };
}

export function serviceInfo() {
  return {
    service: "qstate swap (Tensorust LLC)",
    what: "Non-custodial swap quotes and unsigned transactions for AI agents and wallets across EVM chains, Solana and Bitcoin (cross-chain), with spending policies enforced by post-quantum t-of-n approvals and post-quantum notary receipts for executed swaps.",
    endpoints: {
      quote: `POST ${BASE}/api/swap/quote {chain, sell_token, buy_token, sell_amount, taker, dest_chain?, recipient?, slippage_bps?, source?, policy_id?, approval?, approvals?, partner?}`,
      price: `POST ${BASE}/api/swap/quote?dry=1 (same body; no transaction, nothing recorded)`,
      policy: `POST ${BASE}/api/swap/policy {policy, signatures?}; GET ${BASE}/api/swap/policy?id=<policy_id>`,
      cow_order: `POST ${BASE}/api/swap/cow-order {chain, order, signature, from, quote_id?}`,
      receipt: `POST ${BASE}/api/swap/receipt {quote_id?, chain, tx_hash | signature | order_uid}`,
      sanctions: `GET ${BASE}/api/swap/sanctions (OFAC SDN list version in use)`,
      deposit: `POST ${BASE}/api/swap/deposit {chain, sell_token, dest_chain?, buy_token, recipient, refund_to, buy_amount (exact output, single-use address) | sell_amount (conversion address), single_use?, partner?}; GET ${BASE}/api/swap/deposit?address=<deposit address>`,
      partners: `GET ${BASE}/api/swap/partners (revenue-share partners); GET ${BASE}/api/swap/partners?id=<id> (that partner's volume, share paid in-transaction, ledger owed and payouts)`,
      zora_coin: `POST ${BASE}/api/swap/zora-coin {creator, name, symbol, metadata_uri, currency?}: unsigned Zora coin deploy on Base with Tensorust as platform referrer`,
      mcp: `${BASE}/api/mcp (tools swap_quote, swap_policy_create, swap_policy_get, swap_cow_order, swap_receipt, zora_create_coin, swap_info)`,
    },
    fee: { bps: FEE_BPS, percent: `${(FEE_BPS / 100).toFixed(2)}%`, basis: FEE_BASIS, cow_cap_bps: 100, revenue_share: `Integrating projects can receive up to half of the fee on the swaps they send (partner: "<id>"); KyberSwap and Relay split it in the transaction, other sources through the public ledger at ${BASE}/api/swap/partners.` },
    sources: Object.fromEntries(Object.entries(SOURCES).map(([k, v]) => [k, { name: v.name, kind: v.kind, chains: v.chains, fee_mechanism: v.fee, fee_recipient: v.recipient(), configured: !v.needs || Boolean(process.env[v.needs]?.trim()), docs: v.docs }])),
    chains: Object.fromEntries(Object.entries(CHAINS).map(([k, c]) => [k, { label: c.label, chain_id: c.id, kind: c.kind }])),
    policy: {
      approvals: "t-of-n hybrid signatures (ML-DSA-87 + SLH-DSA, both halves must verify) from approver keys registered in the policy, over the exact swap intent (chain, tokens, amount, taker, recipient, expiry, nonce).",
      rules: "per_swap_usd, daily_usd (UTC day, counts every transaction the service releases for the policy; re-quotes of the same intent within 15 minutes count once), chains, tokens per chain, takers. Any broken rule returns no transaction until the approvals verify.",
      sign_offline: "scripts/qswap-approver.mjs in https://github.com/Mattbusel/qstate-notary (keygen, pubkey, sign) or the qstate crate's hybrid::sign.",
      scope: "The gate controls what this service releases. Pair it with a wallet or co-signer that only signs transactions carrying a qstate swap release, so an agent cannot route around it.",
    },
    sanctions: {
      rule: "Tensorust LLC is a US company. Every quote, policy, CoW order and Zora deploy (REST and MCP) screens the taker, recipient/receiver, policy wallets and coin creator against OFAC's SDN list; a listed address gets HTTP 451 and nothing is prepared.",
      source: "Digital Currency Address entries in Treasury's SDN.XML (sanctionslistservice.ofac.treas.gov), refreshed daily; plus Chainalysis' free on-chain sanctions oracle (Ethereum mainnet) for EVM addresses.",
      status: `${BASE}/api/swap/sanctions`,
      logging: "A block logs only the address and the list version.",
    },
    attribution: { base_builder_code: BUILDER_CODE, rule: "Base transactions from 0x, KyberSwap, Velora, LI.FI and deBridge carry Tensorust's Base Builder Code as an ERC-8021 calldata suffix (attribution only; contracts ignore it)." },
    terms: `${BASE}/#swap-terms`,
    custody: "Never holds funds or keys: every response is an unsigned transaction, an EIP-712 order or a deposit address for the caller's own wallet.",
    share_link_example: `https://kyberswap.com/partner-swap?chainId=8453&inputCurrency=ETH&outputCurrency=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913&clientId=tensorust-qstate&feeReceiver=${"0x5f2dAbA9EA8B95d86195412A24F3Ab0168791696"}&feeAmount=${FEE_BPS}&isInBps=1&chargeFeeBy=currency_in`,
    qstate: LIBRARY,
  };
}

export { bps, KEYS };
