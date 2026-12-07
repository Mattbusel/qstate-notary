// Post-quantum notary receipts for executed swaps. The service reads the executed transaction (or filled CoW order)
// from the chain, matches it to the transaction it released, lists the fee transfers to the Tensorust recipient, and
// signs a qstate-notary/v1 receipt (ML-DSA-87 + SLH-DSA-SHAKE-256f) over the SHA-256 of that record. Free.
import { CHAINS, RECIPIENT, chainOf } from "./config.js";
import { db, migrate } from "./db.js";
import { SwapError, canonicalJson, getJson, sha256hex } from "./util.js";
import { notarize } from "../notary.mjs";
import { partners } from "./partners.js";
import { key as notaryKey, BASE } from "../service.js";

const TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const pad = (a) => "0x" + a.toLowerCase().replace(/^0x/, "").padStart(64, "0");

async function rpc(chain, method, params) {
  for (const url of CHAINS[chain].rpc) {
    const r = await getJson(url, { method: "POST", body: { jsonrpc: "2.0", id: 1, method, params }, timeoutMs: 8000 });
    if (r.ok && r.json && !r.json.error && r.json.result !== undefined) return r.json.result;
  }
  return undefined;
}

function sign(record, label) {
  const digest = sha256hex(canonicalJson(record));
  return { record, record_sha256: digest, receipt: notarize(notaryKey(), { hash: digest, hash_alg: "sha256", context: label.slice(0, 256) }, BASE), verify: `POST ${BASE}/api/verify {receipt} (free); the record's SHA-256 (canonical JSON, sorted keys) is the receipt's hash.` };
}

async function findRelease(quoteId, chain) {
  if (!quoteId) return null;
  const rows = await db()`select * from qswap_release where id = ${String(quoteId)} and chain = ${chain}`;
  return rows[0] ?? null;
}

async function saveExecuted(rel, txid, out) {
  if (!rel) return;
  try {
    await db()`update qswap_release set executed_tx = ${txid}, executed_at = now(), receipt = ${JSON.stringify(out)}::jsonb where id = ${rel.id} and executed_tx is null`;
  } catch (e) {
    if (!/duplicate key/i.test(String(e?.message))) throw e;
  }
}

export async function swapReceipt(input) {
  await migrate();
  const chain = chainOf(input?.chain);
  if (!chain) throw new SwapError("chain is required");
  const c = CHAINS[chain];
  // Already issued?
  const txid = String(input.tx_hash ?? input.signature ?? input.order_uid ?? "").trim();
  if (!txid) throw new SwapError("tx_hash (EVM), signature (Solana) or order_uid (CoW) is required");
  const norm = c.kind === "solana" && !input.order_uid ? txid : txid.toLowerCase();
  const prior = await db()`select receipt from qswap_release where chain = ${chain} and executed_tx = ${norm} and receipt is not null limit 1`;
  if (prior.length) return { status: 200, body: { ...prior[0].receipt, already_issued: true } };
  const rel = await findRelease(input.quote_id, chain);
  if (input.quote_id && !rel) throw new SwapError(`quote_id ${input.quote_id} not found on ${chain}`, 404);

  if (input.order_uid) {
    if (!c.cow) throw new SwapError("CoW Protocol does not run on this chain");
    const uid = txid.toLowerCase();
    if (!/^0x[0-9a-f]{112}$/.test(uid)) throw new SwapError("order_uid must be a 56-byte CoW order uid (0x + 112 hex)");
    const o = await getJson(`https://api.cow.fi/${c.cow}/api/v1/orders/${uid}`);
    if (!o.ok) throw new SwapError(`CoW order ${uid} not found`, 404);
    const order = o.json;
    if (order.status !== "fulfilled") return { status: 409, body: { error: `order status is ${order.status}; a receipt is issued once it is fulfilled`, order_uid: uid } };
    const tr = await getJson(`https://api.cow.fi/${c.cow}/api/v1/trades?orderUid=${uid}`);
    let app = null;
    try { app = JSON.parse(order.fullAppData ?? "null"); } catch { /* ignore */ }
    const pf = app?.metadata?.partnerFee;
    const match = rel ? rel.order_uid === uid || (rel.source === "cow" && rel.taker === String(order.owner).toLowerCase()) : false;
    const record = {
      type: "qstate-swap-executed/v1", chain, source: "cow", order_uid: uid, owner: String(order.owner).toLowerCase(), sell_token: order.sellToken, buy_token: order.buyToken,
      executed_sell_amount: order.executedSellAmount, executed_buy_amount: order.executedBuyAmount, settlement_txs: (tr.json ?? []).map((t) => t.txHash), creation: order.creationDate,
      partner_fee: pf ?? null, tensorust_partner_fee: Boolean(pf && String(pf.recipient).toLowerCase() === RECIPIENT.evm.toLowerCase()),
      release_id: rel?.id ?? null, release_match: match, policy_id: rel?.policy_id ?? null, approved: rel?.approved ?? null,
    };
    if (!record.tensorust_partner_fee) throw new SwapError("this CoW order does not carry the Tensorust partner fee in its appData, so it was not routed through qstate swap", 404);
    const out = sign(record, `qstate-swap executed cow ${chain} ${uid.slice(0, 20)}`);
    await saveExecuted(rel, uid, out);
    return { status: 200, body: out };
  }

  if (c.kind === "evm") {
    const h = txid.toLowerCase();
    if (!/^0x[0-9a-f]{64}$/.test(h)) throw new SwapError("tx_hash must be 0x + 64 hex");
    const [tx, rc] = await Promise.all([rpc(chain, "eth_getTransactionByHash", [h]), rpc(chain, "eth_getTransactionReceipt", [h])]);
    if (!tx || !rc) return { status: 404, body: { error: `transaction ${h} not found on ${c.label} (yet)` } };
    if (rc.status !== "0x1") return { status: 409, body: { error: "transaction reverted; no receipt for a failed swap", tx_hash: h } };
    const dataHash = sha256hex(String(tx.input ?? "").toLowerCase());
    let r = rel;
    if (!r) {
      const rows = await db()`select * from qswap_release where chain = ${chain} and taker = ${String(tx.from).toLowerCase()} and tx_to = ${String(tx.to ?? "").toLowerCase()} and tx_data_hash = ${dataHash} order by created_at desc limit 1`;
      r = rows[0] ?? null;
    }
    const matches = Boolean(r && r.tx_to === String(tx.to ?? "").toLowerCase() && r.tx_data_hash === dataHash);
    const recipients = [RECIPIENT.evm, RECIPIENT.ops, ...Object.values(partners()).map((p) => p.evm).filter(Boolean)].map(pad);
    const fees = (rc.logs ?? []).filter((l) => l.topics?.[0] === TRANSFER && l.topics.length === 3 && recipients.includes(l.topics[2])).map((l) => ({ token: l.address.toLowerCase(), to: "0x" + l.topics[2].slice(26), amount: BigInt(l.data).toString() }));
    if (!matches && !fees.length) throw new SwapError("this transaction was not released by qstate swap (no matching quote and no Tensorust fee transfer)", 404);
    const record = {
      type: "qstate-swap-executed/v1", chain, chain_id: c.id, tx_hash: h, block: Number(BigInt(rc.blockNumber)), from: String(tx.from).toLowerCase(), to: String(tx.to).toLowerCase(), status: "success",
      calldata_sha256: dataHash, release_id: r?.id ?? null, release_match: matches, source: r?.source ?? null, policy_id: r?.policy_id ?? null, approved: r?.approved ?? null, approvers: r?.approvers ?? null,
      sell_token: r?.sell_token ?? null, buy_token: r?.buy_token ?? null, sell_amount: r?.sell_amount ?? null,
      fee_transfers: fees, partner: r?.partner ?? null, partner_bps: r?.partner_bps ?? 0, fee_note: fees.length ? "ERC-20 transfers to the Tensorust (and partner) fee recipients in this transaction's logs." : "No ERC-20 fee transfer in the logs: the fee was native coin (not visible in logs) or is paid later (CoW weekly, Relay app balance, THORChain RUNE).",
      explorer: c.explorer + h,
    };
    const out = sign(record, `qstate-swap executed ${chain} ${h.slice(0, 20)}`);
    await saveExecuted(r, h, out);
    return { status: 200, body: out };
  }

  if (c.kind === "solana") {
    const sig = txid;
    if (!/^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(sig)) throw new SwapError("signature must be a base58 Solana transaction signature");
    const tx = await rpc("solana", "getTransaction", [sig, { encoding: "json", maxSupportedTransactionVersion: 0, commitment: "confirmed" }]);
    if (!tx) return { status: 404, body: { error: `transaction ${sig} not found (yet)` } };
    if (tx.meta?.err) return { status: 409, body: { error: "transaction failed; no receipt for a failed swap", signature: sig } };
    const keys = tx.transaction.message.accountKeys ?? [];
    const payer = typeof keys[0] === "string" ? keys[0] : keys[0]?.pubkey;
    const pre = Object.fromEntries((tx.meta.preTokenBalances ?? []).filter((b) => b.owner === RECIPIENT.solana).map((b) => [b.mint, BigInt(b.uiTokenAmount.amount)]));
    const fees = (tx.meta.postTokenBalances ?? []).filter((b) => b.owner === RECIPIENT.solana).map((b) => ({ mint: b.mint, amount: (BigInt(b.uiTokenAmount.amount) - (pre[b.mint] ?? 0n)).toString() })).filter((f) => f.amount !== "0");
    let r = rel;
    if (!r) r = (await db()`select * from qswap_release where chain = 'solana' and taker = ${payer} and executed_tx is null order by created_at desc limit 1`)[0] ?? null;
    if (!fees.length && !(rel && rel.taker === payer)) throw new SwapError("this transaction was not released by qstate swap (no Tensorust fee transfer)", 404);
    const record = {
      type: "qstate-swap-executed/v1", chain, signature: sig, slot: tx.slot, fee_payer: payer, status: "success",
      release_id: r?.id ?? null, release_match: Boolean(r && r.taker === payer), source: r?.source ?? null, policy_id: r?.policy_id ?? null, approved: r?.approved ?? null,
      sell_token: r?.sell_token ?? null, buy_token: r?.buy_token ?? null, sell_amount: r?.sell_amount ?? null, fee_transfers: fees, explorer: c.explorer + sig,
    };
    const out = sign(record, `qstate-swap executed solana ${sig.slice(0, 24)}`);
    await saveExecuted(r, sig, out);
    return { status: 200, body: out };
  }
  throw new SwapError(`receipts for ${c.label} transactions are not supported; use the destination or origin EVM/Solana transaction`);
}

// ------------------------------------------------------------------ CoW order submission (optional pass-through)
import { recoverTypedDataAddress } from "viem";
import { COW_ORDER_TYPES, COW_SETTLEMENT, cowAppData } from "./sources.js";
import { FEE_BPS } from "./config.js";
import { screenAddresses } from "./sanctions.js";

/** Check a signed CoW order carries the Tensorust partner fee and the taker's signature, submit it, link it to the release. */
export async function submitCowOrder(input) {
  await migrate();
  const chain = chainOf(input?.chain);
  if (!chain || !CHAINS[chain].cow) throw new SwapError("chain must be a CoW Protocol chain");
  const c = CHAINS[chain];
  const order = input.order ?? {};
  const sig = String(input.signature ?? "");
  const from = String(input.from ?? "").toLowerCase();
  if (!/^0x[0-9a-fA-F]{130}$/.test(sig)) throw new SwapError("signature must be a 65-byte EIP-712 signature (0x + 130 hex)");
  await screenAddresses([from, order.receiver]);
  const appData = input.app_data ?? cowAppData(FEE_BPS);
  let app;
  try { app = JSON.parse(appData); } catch { throw new SwapError("app_data must be the JSON string returned with the quote"); }
  if (![RECIPIENT.evm, RECIPIENT.ops].map((a) => a.toLowerCase()).includes(String(app?.metadata?.partnerFee?.recipient ?? "").toLowerCase())) throw new SwapError("app_data must carry the Tensorust partner fee returned with the quote");
  const domain = { name: "Gnosis Protocol", version: "v2", chainId: c.id, verifyingContract: COW_SETTLEMENT };
  let signer;
  try {
    signer = (await recoverTypedDataAddress({ domain, types: COW_ORDER_TYPES, primaryType: "Order", message: { ...order, sellAmount: BigInt(order.sellAmount), buyAmount: BigInt(order.buyAmount), feeAmount: BigInt(order.feeAmount ?? 0), validTo: Number(order.validTo) }, signature: sig })).toLowerCase();
  } catch (e) { throw new SwapError(`order or signature malformed: ${e?.shortMessage ?? e?.message ?? e}`); }
  if (signer !== from) throw new SwapError(`signature recovers ${signer}, not from=${from}`, 403);
  const body = { ...order, appData, signingScheme: "eip712", signature: sig, from, ...(input.quote_id_cow ? { quoteId: input.quote_id_cow } : {}) };
  const r = await getJson(`https://api.cow.fi/${c.cow}/api/v1/orders`, { method: "POST", body, timeoutMs: 15000 });
  if (!r.ok) return { status: r.status || 502, body: { error: "CoW order book rejected the order", cow: r.json } };
  const uid = String(r.json).toLowerCase();
  if (input.quote_id) await db()`update qswap_release set order_uid = ${uid} where id = ${String(input.quote_id)} and source = 'cow' and taker = ${from}`;
  return { status: 201, body: { order_uid: uid, explorer: `https://explorer.cow.fi/${c.cow === "mainnet" ? "" : c.cow + "/"}orders/${uid}`, next: `When it fills, POST {chain:"${chain}", order_uid:"${uid}", quote_id} to ${BASE}/api/swap/receipt.` } };
}
