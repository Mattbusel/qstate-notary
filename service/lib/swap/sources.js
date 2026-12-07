// Aggregator adapters. Each one asks a public aggregator for a quote with the Tensorust integrator fee set through that
// aggregator's official fee parameter, and returns unsigned transaction data (or an EIP-712 order) for the caller's own
// wallet. Amounts are base-unit integer strings. Nothing here signs or broadcasts.
import { encodeFunctionData, hashTypedData } from "viem";
import { CHAINS, KEYS, NATIVE, RECIPIENT, SOURCES, WSOL, ZERO } from "./config.js";
import { SwapError, bps, getJson } from "./util.js";
import { feeRecipientEvm, kyberFee, relayAppFees, splitFor } from "./partners.js";

const now = () => Math.floor(Date.now() / 1000);
const isNative = (t) => String(t).toLowerCase() === NATIVE.toLowerCase();
const minOut = (amt, slip) => ((BigInt(amt) * BigInt(10000 - slip)) / 10000n).toString();
const fail = (source, msg, status = 502) => { const e = new SwapError(`${source}: ${msg}`, status); e.source = source; return e; };

/** Take the fee in the sell token when it is a major asset, else in the buy token if that is major, else the sell token. */
export function feeSide(chain, sell, buy) {
  const m = (CHAINS[chain]?.majors ?? []).map((x) => x.toLowerCase());
  const maj = (t) => isNative(t) || m.includes(String(t).toLowerCase());
  if (maj(sell)) return "sell";
  if (maj(buy)) return "buy";
  return "sell";
}

const feeBlock = (source, { token, amount, side, bpsv, recipient, note }) => ({
  bps: bpsv, percent: `${(bpsv / 100).toFixed(2)}%`, recipient: recipient ?? SOURCES[source].recipient(), token, amount: amount?.toString?.() ?? amount ?? null,
  side, collected_by: SOURCES[source].fee, ...(note ? { note } : {}),
});

// ------------------------------------------------------------------ KyberSwap (EVM, same chain). No key, KyberSwap takes no cut.

export async function kyberswap(ctx) {
  const c = CHAINS[ctx.chain];
  const side = feeSide(ctx.chain, ctx.sell_token, ctx.buy_token);
  const h = { "x-client-id": KEYS.kyberClient() };
  const kf = kyberFee(splitFor(ctx.partner, "kyberswap", ctx.fee_bps), ctx.fee_bps, ctx.partner); // several receivers when a partner has a wallet
  const q = new URLSearchParams({ tokenIn: ctx.sell_token, tokenOut: ctx.buy_token, amountIn: ctx.sell_amount, feeAmount: kf.feeAmount, isInBps: "true", chargeFeeBy: side === "sell" ? "currency_in" : "currency_out", feeReceiver: kf.feeReceiver, gasInclude: "true" });
  const r = await getJson(`https://aggregator-api.kyberswap.com/${c.kyber}/api/v1/routes?${q}`, { headers: h });
  if (!r.ok || r.json?.code !== 0 || !r.json?.data?.routeSummary) throw fail("kyberswap", r.json?.message ?? `HTTP ${r.status}`);
  const rs = r.json.data.routeSummary;
  let tx = null, built = null;
  if (ctx.build) {
    const b = await getJson(`https://aggregator-api.kyberswap.com/${c.kyber}/api/v1/route/build`, { method: "POST", headers: h, body: { routeSummary: rs, sender: ctx.taker, recipient: ctx.recipient, slippageTolerance: ctx.slippage_bps, deadline: now() + 1200, source: KEYS.kyberClient(), enableGasEstimation: false } });
    if (!b.ok || b.json?.code !== 0 || !b.json?.data?.data) throw fail("kyberswap", `build: ${b.json?.message ?? `HTTP ${b.status}`}`);
    built = b.json.data;
    tx = { chainId: c.id, from: ctx.taker, to: built.routerAddress, data: built.data, value: isNative(ctx.sell_token) ? BigInt(built.transactionValue ?? ctx.sell_amount).toString() : "0", gas: built.gas ? String(Math.ceil(Number(built.gas) * 1.25)) : undefined };
  }
  const out = (built?.amountOut ?? rs.amountOut).toString();
  const feeToken = side === "sell" ? ctx.sell_token : ctx.buy_token;
  const feeAmt = side === "sell" ? bps(ctx.sell_amount, ctx.fee_bps) : (BigInt(out) * BigInt(ctx.fee_bps)) / BigInt(10000 - ctx.fee_bps);
  return {
    source: "kyberswap", kind: "transaction", buy_amount: out, min_buy_amount: minOut(out, ctx.slippage_bps),
    fee: feeBlock("kyberswap", { recipient: feeRecipientEvm(ctx.partner, "kyberswap"), token: feeToken, amount: feeAmt, side, bpsv: ctx.fee_bps }),
    tx, allowance: isNative(ctx.sell_token) ? null : { token: ctx.sell_token, spender: built?.routerAddress ?? r.json.data.routerAddress, amount: ctx.sell_amount },
    usd: { sell: rs.amountInUsd != null ? Number(rs.amountInUsd) : null, buy: rs.amountOutUsd != null ? Number(rs.amountOutUsd) : null },
    route: { router: r.json.data.routerAddress, gas: rs.gas },
  };
}

// ------------------------------------------------------------------ 0x Swap API v2 (EVM, same chain). Needs ZEROX_API_KEY.

export async function zerox(ctx) {
  const key = KEYS.zerox();
  if (!key) throw fail("0x", "not configured (ZEROX_API_KEY)", 501);
  const c = CHAINS[ctx.chain];
  const side = feeSide(ctx.chain, ctx.sell_token, ctx.buy_token);
  const feeToken = side === "sell" ? ctx.sell_token : ctx.buy_token;
  const q = new URLSearchParams({ chainId: String(c.id), sellToken: ctx.sell_token, buyToken: ctx.buy_token, sellAmount: ctx.sell_amount, taker: ctx.taker, slippageBps: String(ctx.slippage_bps), swapFeeRecipient: feeRecipientEvm(ctx.partner, "0x"), swapFeeBps: String(ctx.fee_bps), swapFeeToken: feeToken });
  if (ctx.recipient && ctx.recipient !== ctx.taker) q.set("recipient", ctx.recipient);
  const r = await getJson(`https://api.0x.org/swap/allowance-holder/${ctx.build ? "quote" : "price"}?${q}`, { headers: { "0x-api-key": key, "0x-version": "v2" } });
  if (!r.ok || r.json?.liquidityAvailable === false || !r.json?.buyAmount) throw fail("0x", r.json?.liquidityAvailable === false ? "no liquidity" : (r.json?.message ?? r.json?.name ?? `HTTP ${r.status}`));
  const j = r.json;
  const t = j.transaction;
  return {
    source: "0x", kind: "transaction", buy_amount: j.buyAmount, min_buy_amount: j.minBuyAmount ?? minOut(j.buyAmount, ctx.slippage_bps),
    fee: feeBlock("0x", { recipient: feeRecipientEvm(ctx.partner, "0x"), token: j.fees?.integratorFee?.token ?? feeToken, amount: j.fees?.integratorFee?.amount ?? null, side, bpsv: ctx.fee_bps, note: j.fees?.zeroExFee ? `0x also charges its own fee on this trade: ${j.fees.zeroExFee.amount} of ${j.fees.zeroExFee.token}.` : "On non-custom 0x plans, positive slippage (trade surplus) goes to 0x." }),
    tx: t ? { chainId: c.id, from: ctx.taker, to: t.to, data: t.data, value: String(t.value ?? "0"), gas: t.gas ? String(t.gas) : undefined, gasPrice: t.gasPrice ? String(t.gasPrice) : undefined, note: t.gasPrice ? "Some 0x liquidity sources reject transactions priced above gasPrice; keep the gas price at or below it." : undefined } : null,
    allowance: isNative(ctx.sell_token) ? null : { token: ctx.sell_token, spender: j.issues?.allowance?.spender ?? j.allowanceTarget ?? t?.to, amount: ctx.sell_amount },
    route: { fills: j.route?.fills?.map((f) => f.source) },
  };
}

// ------------------------------------------------------------------ Velora / ParaSwap (EVM, same chain). Velora keeps 15% of the partner fee.

export async function velora(ctx) {
  const c = CHAINS[ctx.chain];
  if (ctx.sell_info?.decimals == null || ctx.buy_info?.decimals == null) throw fail("velora", "token decimals unknown", 422);
  const q = new URLSearchParams({ srcToken: ctx.sell_token, destToken: ctx.buy_token, amount: ctx.sell_amount, srcDecimals: String(ctx.sell_info.decimals), destDecimals: String(ctx.buy_info.decimals), side: "SELL", network: String(c.id), userAddress: ctx.taker, partner: "tensorust", partnerAddress: RECIPIENT.ops, partnerFeeBps: String(ctx.fee_bps), slippage: String(ctx.slippage_bps), version: "6.2" });
  if (ctx.recipient && ctx.recipient !== ctx.taker) q.set("receiver", ctx.recipient);
  const r = await getJson(`https://api.paraswap.io/${ctx.build ? "swap" : "prices"}?${q}`);
  const pr = r.json?.priceRoute;
  if (!r.ok || !pr?.destAmount) throw fail("velora", r.json?.error ?? `HTTP ${r.status}`);
  const gross = BigInt(pr.destAmount);
  const net = gross - bps(gross, ctx.fee_bps);
  const tp = r.json.txParams;
  return {
    source: "velora", kind: "transaction", buy_amount: net.toString(), min_buy_amount: minOut(net, ctx.slippage_bps),
    fee: feeBlock("velora", { token: ctx.buy_token, amount: bps(gross, ctx.fee_bps), side: "buy", bpsv: ctx.fee_bps, note: "Velora credits 85% of the partner fee to the partner in its FeeClaimer contract (0x00700052c0608f670705380a4900e0a8080010cc on Base) and keeps 15%; the partner withdraws later." }),
    tx: tp ? { chainId: c.id, from: ctx.taker, to: tp.to, data: tp.data, value: String(tp.value ?? "0"), gasPrice: tp.gasPrice ? String(tp.gasPrice) : undefined } : null,
    allowance: isNative(ctx.sell_token) ? null : { token: ctx.sell_token, spender: pr.tokenTransferProxy ?? pr.contractAddress, amount: ctx.sell_amount },
    usd: { sell: pr.srcUSD != null ? Number(pr.srcUSD) : null, buy: pr.destUSD != null ? Number(pr.destUSD) * (1 - ctx.fee_bps / 10000) : null },
  };
}

// ------------------------------------------------------------------ CoW Protocol (EVM intent order, EIP-712). No key.

export const COW_SETTLEMENT = "0x9008D19f58AAbD9eD0D60971565AA8510560ab41";
export const COW_VAULT_RELAYER = "0xC92E8bdf79f0507f65a392b0ab4667716BFE0110";
export const COW_ORDER_TYPES = {
  Order: [
    { name: "sellToken", type: "address" }, { name: "buyToken", type: "address" }, { name: "receiver", type: "address" },
    { name: "sellAmount", type: "uint256" }, { name: "buyAmount", type: "uint256" }, { name: "validTo", type: "uint32" },
    { name: "appData", type: "bytes32" }, { name: "feeAmount", type: "uint256" }, { name: "kind", type: "string" },
    { name: "partiallyFillable", type: "bool" }, { name: "sellTokenBalance", type: "string" }, { name: "buyTokenBalance", type: "string" },
  ],
};
export const cowAppData = (feeBps, extra = {}, recipient = RECIPIENT.evm) => JSON.stringify({ appCode: "tensorust-qstate-swap", metadata: { partnerFee: { volumeBps: Math.min(feeBps, 100), recipient }, ...extra }, version: "1.16.0" });

export async function cow(ctx) {
  const c = CHAINS[ctx.chain];
  if (!c.cow) throw fail("cow", `CoW Protocol does not run on ${c.label}`, 422);
  if (isNative(ctx.sell_token)) throw fail("cow", "CoW orders sell ERC-20 tokens; wrap the native coin first or use another source", 422);
  const feeBps = Math.min(ctx.fee_bps, 100);
  const appData = cowAppData(feeBps, {}, feeRecipientEvm(ctx.partner, "cow"));
  const body = { sellToken: ctx.sell_token, buyToken: ctx.buy_token, sellAmountBeforeFee: ctx.sell_amount, kind: "sell", from: ctx.taker, receiver: ctx.recipient, appData, signingScheme: "eip712", priceQuality: "optimal", validFor: 1800 };
  const r = await getJson(`https://api.cow.fi/${c.cow}/api/v1/quote`, { method: "POST", body, timeoutMs: 15000 });
  const qt = r.json?.quote;
  if (!r.ok || !qt) throw fail("cow", r.json?.description ?? r.json?.errorType ?? `HTTP ${r.status}`);
  // The quote's buyAmount is after network costs. Partner fee = volumeBps of the pre-network-cost buy amount; then slippage.
  if (r.json.verified === false) ctx.warnings.push("CoW could not verify this quote by simulation (usually: the taker does not yet hold the sell balance or allowance), so the price may be optimistic and the order may not fill. Re-quote after approving the vault relayer.");
  const sellBefore = BigInt(qt.sellAmount) + BigInt(qt.feeAmount);
  const buyAfterNet = BigInt(qt.buyAmount);
  const buyBefore = (buyAfterNet * sellBefore) / BigInt(qt.sellAmount);
  const partner = bps(buyBefore, feeBps);
  const net = buyAfterNet - partner;
  const minBuy = BigInt(minOut(net, ctx.slippage_bps));
  const order = {
    sellToken: qt.sellToken, buyToken: qt.buyToken, receiver: qt.receiver ?? ctx.recipient, sellAmount: sellBefore.toString(), buyAmount: minBuy.toString(),
    validTo: qt.validTo, appData: qt.appDataHash, feeAmount: "0", kind: "sell", partiallyFillable: false, sellTokenBalance: "erc20", buyTokenBalance: "erc20",
  };
  const domain = { name: "Gnosis Protocol", version: "v2", chainId: c.id, verifyingContract: COW_SETTLEMENT };
  const digest = hashTypedData({ domain, types: COW_ORDER_TYPES, primaryType: "Order", message: { ...order, sellAmount: BigInt(order.sellAmount), buyAmount: BigInt(order.buyAmount), feeAmount: 0n } });
  return {
    source: "cow", kind: "eip712-order", buy_amount: net.toString(), min_buy_amount: minBuy.toString(),
    fee: feeBlock("cow", { recipient: feeRecipientEvm(ctx.partner, "cow"), token: ctx.buy_token, amount: partner, side: "buy", bpsv: feeBps, note: `CoW also charges its protocol fee (${r.json.protocolFeeBps ?? "?"} bps on this quote), already inside the quoted amount.` }),
    tx: null,
    order: {
      typed_data: { domain, types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "chainId", type: "uint256" }, { name: "verifyingContract", type: "address" }], ...COW_ORDER_TYPES }, primaryType: "Order", message: order },
      digest, app_data: appData, app_data_hash: qt.appDataHash, quote_id: r.json.id, valid_to: qt.validTo,
      submit: { url: `https://api.cow.fi/${c.cow}/api/v1/orders`, body_template: { ...order, appData, appDataHash: qt.appDataHash, signingScheme: "eip712", signature: "<the wallet's EIP-712 signature over typed_data>", from: ctx.taker, quoteId: r.json.id }, or_via_us: "POST https://qstate.tensorust.com/api/swap/cow-order {chain, order: typed_data.message, signature, from} (records the order for its notary receipt)" },
    },
    allowance: { token: ctx.sell_token, spender: COW_VAULT_RELAYER, amount: order.sellAmount },
  };
}

// ------------------------------------------------------------------ Jupiter Swap API v2 /build (Solana). Jupiter takes no fee on /build.

const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

async function solRpc(method, params) {
  for (const url of CHAINS.solana.rpc) {
    const r = await getJson(url, { method: "POST", body: { jsonrpc: "2.0", id: 1, method, params }, timeoutMs: 8000 });
    if (r.ok && r.json && !r.json.error) return r.json.result;
  }
  throw fail("jupiter", `Solana RPC ${method} failed`);
}

export async function jupiter(ctx) {
  const web3 = await import("@solana/web3.js");
  const { PublicKey, TransactionInstruction, TransactionMessage, VersionedTransaction, AddressLookupTableAccount, ComputeBudgetProgram } = web3;
  const side = feeSide("solana", ctx.sell_token, ctx.buy_token);
  const feeMint = side === "sell" ? ctx.sell_token : ctx.buy_token;
  const mintInfo = await solRpc("getAccountInfo", [feeMint, { encoding: "base64", dataSlice: { offset: 0, length: 0 } }]);
  const tokenProgram = mintInfo?.value?.owner === TOKEN_2022 ? TOKEN_2022 : TOKEN_PROGRAM;
  const owner = new PublicKey(RECIPIENT.solana);
  const [feeAccount] = PublicKey.findProgramAddressSync([owner.toBuffer(), new PublicKey(tokenProgram).toBuffer(), new PublicKey(feeMint).toBuffer()], new PublicKey(ATA_PROGRAM));
  const q = new URLSearchParams({ inputMint: ctx.sell_token, outputMint: ctx.buy_token, amount: ctx.sell_amount, taker: ctx.taker, slippageBps: String(ctx.slippage_bps), platformFeeBps: String(ctx.fee_bps), feeAccount: feeAccount.toBase58(), maxBytes: "1100" });
  if (ctx.recipient && ctx.recipient !== ctx.taker) q.set("receiver", ctx.recipient);
  const key = KEYS.jupiter();
  const r = await getJson(`https://api.jup.ag/swap/v2/build?${q}`, { headers: key ? { "x-api-key": key } : {}, timeoutMs: 15000 });
  const j = r.json;
  if (!r.ok || !j?.outAmount || !j.swapInstruction) throw fail("jupiter", j?.error ?? j?.errorMessage ?? `HTTP ${r.status}`);
  const feeAcctInfo = await solRpc("getAccountInfo", [feeAccount.toBase58(), { encoding: "base64", dataSlice: { offset: 0, length: 0 } }]);
  const feeAccountExists = Boolean(feeAcctInfo?.value);
  let tx = null;
  if (ctx.build) {
    const ix = (i) => new TransactionInstruction({ programId: new PublicKey(i.programId), keys: i.accounts.map((a) => ({ pubkey: new PublicKey(a.pubkey), isSigner: a.isSigner, isWritable: a.isWritable })), data: Buffer.from(i.data, "base64") });
    const taker = new PublicKey(ctx.taker);
    const ixs = [];
    const cuPrice = (j.computeBudgetInstructions ?? []).map(ix);
    // The Tensorust fee account must exist before the swap: create it idempotently, rent paid by the taker (~0.00204 SOL,
    // only the first time anyone swaps with this fee mint), the same rule 0x's Solana API applies to fee accounts.
    if (!feeAccountExists) ixs.push(new TransactionInstruction({ programId: new PublicKey(ATA_PROGRAM), data: Buffer.from([1]), keys: [
      { pubkey: taker, isSigner: true, isWritable: true }, { pubkey: feeAccount, isSigner: false, isWritable: true }, { pubkey: owner, isSigner: false, isWritable: false },
      { pubkey: new PublicKey(feeMint), isSigner: false, isWritable: false }, { pubkey: new PublicKey("11111111111111111111111111111111"), isSigner: false, isWritable: false }, { pubkey: new PublicKey(tokenProgram), isSigner: false, isWritable: false }] }));
    for (const i of j.setupInstructions ?? []) ixs.push(ix(i));
    ixs.push(ix(j.swapInstruction));
    if (j.cleanupInstruction) ixs.push(ix(j.cleanupInstruction));
    for (const i of j.otherInstructions ?? []) ixs.push(ix(i));
    const alts = Object.entries(j.addressesByLookupTableAddress ?? {}).map(([k, addrs]) => new AddressLookupTableAccount({ key: new PublicKey(k), state: { deactivationSlot: BigInt("18446744073709551615"), lastExtendedSlot: 0, lastExtendedSlotStartIndex: 0, authority: undefined, addresses: addrs.map((a) => new PublicKey(a)) } }));
    const blockhash = new PublicKey(Uint8Array.from(j.blockhashWithMetadata.blockhash)).toBase58();
    const build = (cuLimit) => new VersionedTransaction(new TransactionMessage({ payerKey: taker, recentBlockhash: blockhash, instructions: [ComputeBudgetProgram.setComputeUnitLimit({ units: cuLimit }), ...cuPrice, ...ixs] }).compileToV0Message(alts));
    let cu = 400000;
    try {
      const sim = await solRpc("simulateTransaction", [Buffer.from(build(1_400_000).serialize()).toString("base64"), { encoding: "base64", sigVerify: false, replaceRecentBlockhash: true, commitment: "processed" }]);
      if (sim?.value?.unitsConsumed) cu = Math.min(1_400_000, Math.ceil(sim.value.unitsConsumed * 1.2) + 1000);
      if (sim?.value?.err) ctx.warnings.push(`Solana simulation of this transaction for the taker reported ${JSON.stringify(sim.value.err)} (often: the taker lacks the sell balance or SOL for fees).`);
    } catch { /* keep the default limit */ }
    const vt = build(cu);
    tx = { chain: "solana", encoding: "base64", serialized: Buffer.from(vt.serialize()).toString("base64"), version: 0, signer: ctx.taker, last_valid_block_height: j.blockhashWithMetadata.lastValidBlockHeight, compute_unit_limit: cu };
  }
  const gross = BigInt(j.outAmount);
  const feeAmt = side === "sell" ? bps(ctx.sell_amount, ctx.fee_bps) : (gross * BigInt(ctx.fee_bps)) / BigInt(10000 - ctx.fee_bps);
  return {
    source: "jupiter", kind: "solana-transaction", buy_amount: j.outAmount, min_buy_amount: j.otherAmountThreshold,
    fee: feeBlock("jupiter", { token: feeMint, amount: feeAmt, side, bpsv: ctx.fee_bps, note: feeAccountExists ? `Fee token account ${feeAccount.toBase58()}.` : `Fee token account ${feeAccount.toBase58()} does not exist yet; the transaction creates it first (rent ~0.00204 SOL paid by the taker, once per fee token).` }),
    tx, allowance: null, route: { labels: (j.routePlan ?? []).map((p) => p.swapInfo?.label) },
  };
}

// ------------------------------------------------------------------ Relay (cross-chain + same-chain). Needs RELAY_API_KEY.

export async function relay(ctx) {
  const key = KEYS.relay();
  if (!key) throw fail("relay", "not configured (RELAY_API_KEY)", 501);
  const oc = CHAINS[ctx.chain], dc = CHAINS[ctx.dest_chain ?? ctx.chain];
  const cur = (chain, t) => CHAINS[chain].kind === "evm" ? (isNative(t) ? ZERO : t) : CHAINS[chain].kind === "solana" ? (t === WSOL ? "11111111111111111111111111111111" : t) : t;
  const body = { user: ctx.taker, recipient: ctx.recipient, originChainId: oc.relay, destinationChainId: dc.relay, originCurrency: cur(ctx.chain, ctx.sell_token), destinationCurrency: cur(ctx.dest_chain ?? ctx.chain, ctx.buy_token), amount: ctx.sell_amount, tradeType: "EXACT_INPUT", slippageTolerance: String(ctx.slippage_bps), appFees: relayAppFees(splitFor(ctx.partner, "relay", ctx.fee_bps), ctx.fee_bps, ctx.partner), referrer: "tensorust.com" };
  const r = await getJson("https://api.relay.link/quote/v3", { method: "POST", body, headers: { "x-api-key": key }, timeoutMs: 15000 });
  if (!r.ok || !r.json?.steps) throw fail("relay", r.json?.message ?? `HTTP ${r.status}`);
  const j = r.json;
  const txs = [];
  const push = (s, d) => txs.push({ step: s.id, description: s.description, chainId: d.chainId, from: d.from, to: d.to, data: d.data, value: String(d.value ?? "0"), gas: d.gas ? String(d.gas) : undefined });
  for (const s of j.steps) {
    if (s.kind !== "transaction") continue;
    if (s.data?.to) push(s, s.data);
    for (const it of s.items ?? []) if (it.data?.to) push(s, it.data);
  }
  const requestId = j.steps.map((s) => s.requestId ?? s.check?.endpoint?.match(/requestId=(0x[0-9a-f]+)/i)?.[1]).find(Boolean);
  const app = j.fees?.app;
  if (app && String(app.amount ?? "0") === "0") ctx.warnings.push("Relay reports no app fee for this route (same-chain fees under $0.025 are skipped).");
  return {
    source: "relay", kind: "transaction-steps", buy_amount: j.details?.currencyOut?.amount, min_buy_amount: j.details?.currencyOut?.minimumAmount ?? j.details?.currencyOut?.amount,
    fee: feeBlock("relay", { token: app?.currency?.address ?? ctx.sell_token, amount: app?.amount ?? null, side: "sell", bpsv: ctx.fee_bps, note: app?.usd ? `about $${Math.abs(Number(app.usd)).toFixed(2)}, credited in USDC to the Relay app balance of ${RECIPIENT.ops}` : undefined }),
    tx: txs[txs.length - 1] ?? null, steps: txs, allowance: null, request_id: requestId,
    usd: { sell: j.details?.currencyIn?.amountUsd ? Number(j.details.currencyIn.amountUsd) : null, buy: j.details?.currencyOut?.amountUsd ? Number(j.details.currencyOut.amountUsd) : null },
  };
}

// ------------------------------------------------------------------ LI.FI (cross-chain + same-chain). Needs LIFI_INTEGRATOR set up in portal.li.fi.

export async function lifi(ctx) {
  const integrator = KEYS.lifiIntegrator();
  if (!integrator) throw fail("lifi", "not configured (LIFI_INTEGRATOR)", 501);
  const oc = CHAINS[ctx.chain], dc = CHAINS[ctx.dest_chain ?? ctx.chain];
  const tok = (chain, t) => CHAINS[chain].kind === "evm" && isNative(t) ? ZERO : t;
  const q = new URLSearchParams({ fromChain: String(oc.lifi), toChain: String(dc.lifi), fromToken: tok(ctx.chain, ctx.sell_token), toToken: tok(ctx.dest_chain ?? ctx.chain, ctx.buy_token), fromAmount: ctx.sell_amount, fromAddress: ctx.taker, toAddress: ctx.recipient, integrator, fee: String(ctx.fee_bps / 10000), slippage: String(ctx.slippage_bps / 10000) });
  const key = KEYS.lifi();
  const r = await getJson(`https://li.quest/v1/quote?${q}`, { headers: key ? { "x-lifi-api-key": key } : {}, timeoutMs: 15000 });
  const j = r.json;
  if (!r.ok || !j?.estimate) throw fail("lifi", j?.message ?? `HTTP ${r.status}`);
  const fc = (j.estimate.feeCosts ?? []).find((f) => /integrator/i.test(f.name ?? "") || /integrator/i.test(f.description ?? ""));
  const t = j.transactionRequest;
  return {
    source: "lifi", kind: "transaction", buy_amount: j.estimate.toAmount, min_buy_amount: j.estimate.toAmountMin,
    fee: feeBlock("lifi", { token: fc?.token?.address ?? ctx.sell_token, amount: fc?.feeSplit?.integratorFee ?? fc?.amount ?? bps(ctx.sell_amount, ctx.fee_bps), side: "sell", bpsv: ctx.fee_bps, note: fc?.feeSplit?.lifiFee ? `LI.FI adds its own fee on top (${fc.feeSplit.lifiFee} of the same token on this quote, 25 bps on the standard plan); already inside the quoted output.` : "LI.FI's own fee (25 bps on the standard plan) is already inside the quoted output." }),
    tx: t ? { chainId: t.chainId, from: t.from, to: t.to, data: t.data, value: BigInt(t.value ?? "0").toString(), gas: t.gasLimit ? BigInt(t.gasLimit).toString() : undefined } : null,
    allowance: isNative(ctx.sell_token) ? null : { token: ctx.sell_token, spender: j.estimate.approvalAddress, amount: ctx.sell_amount },
    usd: { sell: j.estimate.fromAmountUSD ? Number(j.estimate.fromAmountUSD) : null, buy: j.estimate.toAmountUSD ? Number(j.estimate.toAmountUSD) : null },
  };
}

// ------------------------------------------------------------------ deBridge DLN (cross-chain). No key. Affiliate fee paid at order claim on EVM.

const DLN_CHAIN = { ethereum: 1, base: 8453, arbitrum: 42161, optimism: 10, polygon: 137, bsc: 56, avalanche: 43114, linea: 59144, solana: 7565164 };

export async function debridge(ctx) {
  const dest = ctx.dest_chain;
  if (!dest || dest === ctx.chain) throw fail("debridge", "deBridge DLN here is for cross-chain swaps (set dest_chain)", 422);
  if (!DLN_CHAIN[ctx.chain] || !DLN_CHAIN[dest]) throw fail("debridge", "chain not supported by deBridge DLN", 422);
  const tok = (chain, t) => CHAINS[chain].kind === "evm" && isNative(t) ? ZERO : t;
  const q = new URLSearchParams({ srcChainId: String(DLN_CHAIN[ctx.chain]), srcChainTokenIn: tok(ctx.chain, ctx.sell_token), srcChainTokenInAmount: ctx.sell_amount, dstChainId: String(DLN_CHAIN[dest]), dstChainTokenOut: tok(dest, ctx.buy_token), dstChainTokenOutAmount: "auto", dstChainTokenOutRecipient: ctx.recipient, srcChainOrderAuthorityAddress: ctx.taker, dstChainOrderAuthorityAddress: ctx.recipient, affiliateFeePercent: String(ctx.fee_bps / 100), affiliateFeeRecipient: CHAINS[ctx.chain].kind === "evm" ? feeRecipientEvm(ctx.partner, "debridge") : RECIPIENT.solana, senderAddress: ctx.taker, referralCode: "0" });
  const r = await getJson(`https://dln.debridge.finance/v1.0/dln/order/create-tx?${q}`, { timeoutMs: 15000 });
  const j = r.json;
  if (!r.ok || !j?.estimation) throw fail("debridge", j?.errorMessage ?? j?.message ?? `HTTP ${r.status}`);
  const aff = (j.estimation.costsDetails ?? []).find((c) => c.type === "AffiliateFee");
  const out = j.estimation.dstChainTokenOut;
  const t = j.tx;
  return {
    source: "debridge", kind: CHAINS[ctx.chain].kind === "evm" ? "transaction" : "solana-transaction", buy_amount: out?.amount, min_buy_amount: out?.recommendedAmount ?? out?.amount,
    fee: { bps: ctx.fee_bps, percent: `${(ctx.fee_bps / 100).toFixed(2)}%`, recipient: CHAINS[ctx.chain].kind === "evm" ? feeRecipientEvm(ctx.partner, "debridge") : RECIPIENT.solana, token: ctx.sell_token, amount: aff?.payload?.feeAmount ?? null, side: "sell", collected_by: "affiliateFeePercent + affiliateFeeRecipient on DLN create-tx; on EVM the DLN contract transfers the affiliate fee to the recipient when a solver claims the order (Solana: withdrawn later)." },
    tx: t && CHAINS[ctx.chain].kind === "evm" ? { chainId: CHAINS[ctx.chain].id, from: ctx.taker, to: t.to, data: t.data, value: String(t.value ?? "0") } : t ? { chain: "solana", encoding: "hex", serialized: t.data, signer: ctx.taker } : null,
    allowance: CHAINS[ctx.chain].kind === "evm" && !isNative(ctx.sell_token) ? { token: ctx.sell_token, spender: t?.allowanceTarget ?? t?.to, amount: ctx.sell_amount } : null,
    order_id: j.orderId, note: "deBridge adds its own fixed protocol fee in the native coin (included in tx.value).",
  };
}

// ------------------------------------------------------------------ NEAR Intents 1Click (cross-chain incl. native BTC). Deposit-address flow.

const NEAR_BC = { ethereum: "eth", base: "base", arbitrum: "arb", optimism: "op", polygon: "pol", bsc: "bsc", avalanche: "avax", solana: "sol", bitcoin: "btc" };
let nearTokens = null;
async function nearAsset(chain, token) {
  if (!nearTokens || nearTokens.at < Date.now() - 3600_000) {
    const r = await getJson("https://1click.chaindefuser.com/v0/tokens");
    if (!r.ok || !Array.isArray(r.json)) throw fail("near-intents", "token list unavailable");
    nearTokens = { at: Date.now(), list: r.json };
  }
  const bc = NEAR_BC[chain];
  const native = chain === "bitcoin" || (CHAINS[chain]?.kind === "evm" && isNative(token)) || (chain === "solana" && token === WSOL);
  const t = nearTokens.list.find((x) => x.blockchain === bc && (native ? !x.contractAddress : String(x.contractAddress ?? "").toLowerCase() === String(token).toLowerCase()));
  if (!t) throw fail("near-intents", `token ${token} on ${chain} is not supported by 1Click`, 422);
  return t.assetId;
}

export async function nearIntents(ctx) {
  const dest = ctx.dest_chain ?? ctx.chain;
  const [originAsset, destinationAsset] = await Promise.all([nearAsset(ctx.chain, ctx.sell_token), nearAsset(dest, ctx.buy_token)]);
  const body = { dry: !ctx.build, swapType: "EXACT_INPUT", slippageTolerance: ctx.slippage_bps, originAsset, depositType: "ORIGIN_CHAIN", destinationAsset, amount: ctx.sell_amount, refundTo: ctx.taker, refundType: "ORIGIN_CHAIN", recipient: ctx.recipient, recipientType: "DESTINATION_CHAIN", deadline: new Date(Date.now() + 3600_000).toISOString(), referral: "tensorust", appFees: [{ recipient: RECIPIENT.ops.toLowerCase(), fee: ctx.fee_bps }] };
  // 1Click fee rules (fee-config docs, Dec 2026): with a partner key the app fee is split 50/50 with 1Click (1Click's half
  // at least 20 bps); without a key 1Click adds 25 bps for the user. The 1ClickSwap API Terms (Schedule 1 s2.1) say
  // "No AppFee applies to Unregistered Developers", so the registered key is used; QSWAP_NEAR_USE_KEY=0 drops it.
  const jwt = process.env.QSWAP_NEAR_USE_KEY === "0" ? undefined : process.env.NEAR_INTENTS_JWT?.trim();
  const r = await getJson("https://1click.chaindefuser.com/v0/quote", { method: "POST", body, headers: jwt ? { authorization: `Bearer ${jwt}` } : {}, timeoutMs: 20000 });
  const q = r.json?.quote;
  if (!r.ok || !q) throw fail("near-intents", r.json?.message ?? `HTTP ${r.status}`);
  let tx = null;
  if (ctx.build && q.depositAddress && CHAINS[ctx.chain]?.kind === "evm") {
    tx = isNative(ctx.sell_token)
      ? { chainId: CHAINS[ctx.chain].id, from: ctx.taker, to: q.depositAddress, data: "0x", value: ctx.sell_amount }
      : { chainId: CHAINS[ctx.chain].id, from: ctx.taker, to: ctx.sell_token, value: "0", data: encodeFunctionData({ abi: [{ type: "function", name: "transfer", inputs: [{ name: "to", type: "address" }, { name: "amount", type: "uint256" }], outputs: [{ type: "bool" }], stateMutability: "nonpayable" }], functionName: "transfer", args: [q.depositAddress, BigInt(ctx.sell_amount)] }) };
  }
  return {
    source: "near-intents", kind: tx ? "transaction" : "deposit-address", buy_amount: q.amountOut, min_buy_amount: q.minAmountOut ?? q.amountOut,
    fee: { bps: ctx.fee_bps, percent: `${(ctx.fee_bps / 100).toFixed(2)}%`, recipient: RECIPIENT.ops, token: ctx.sell_token, amount: bps(ctx.sell_amount, ctx.fee_bps).toString(), side: "sell", collected_by: `appFees [{recipient, fee}] on the 1Click quote, deducted from the input before the swap runs, credited to ${RECIPIENT.ops} in NEAR Intents.${jwt ? " Under Tensorust's 1Click partner key the fee is shared 50/50 with 1Click (1Click's half at least 20 bps); the user pays the 0.85% once." : " 1Click adds its own 25 bps on top; already inside the quoted output."}` },
    tx, deposit: q.depositAddress ? { address: q.depositAddress, amount: ctx.sell_amount, chain: ctx.chain, memo: q.depositMemo ?? undefined, deadline: q.deadline } : null,
    allowance: null, usd: { sell: q.amountInUsd ? Number(q.amountInUsd) : null, buy: q.amountOutUsd ? Number(q.amountOutUsd) : null },
  };
}

// ------------------------------------------------------------------ THORChain (native cross-chain incl. BTC). Affiliate paid in RUNE.

const THORNODE = process.env.THORNODE_URL?.trim() || "https://gateway.liquify.com/chain/thorchain_api";
const THOR_CHAIN = { ethereum: "ETH", base: "BASE", bsc: "BSC", avalanche: "AVAX", bitcoin: "BTC" };
const thorAsset = (chain, token) => {
  const p = THOR_CHAIN[chain];
  if (!p) throw fail("thorchain", `${chain} is not a THORChain chain`, 422);
  if (chain === "bitcoin") return "BTC.BTC";
  const nat = { ETH: "ETH", BASE: "ETH", BSC: "BNB", AVAX: "AVAX" }[p];
  if (isNative(token)) return `${p}.${nat}`;
  return `${p}.${String(token).toUpperCase().replace(/^0X/, "0X")}`; // THORNode accepts CHAIN.0xCONTRACT for listed pools when the symbol is unknown
};

export async function thorchain(ctx) {
  const aff = process.env.QSWAP_THOR_AFFILIATE?.trim();
  if (!aff) throw fail("thorchain", "not configured (QSWAP_THOR_AFFILIATE)", 501);
  const dest = ctx.dest_chain ?? ctx.chain;
  const dec = ctx.sell_info?.decimals ?? (ctx.chain === "bitcoin" ? 8 : null);
  if (dec == null) throw fail("thorchain", "sell token decimals unknown", 422);
  const amt1e8 = dec >= 8 ? BigInt(ctx.sell_amount) / 10n ** BigInt(dec - 8) : BigInt(ctx.sell_amount) * 10n ** BigInt(8 - dec);
  const q = new URLSearchParams({ from_asset: thorAsset(ctx.chain, ctx.sell_token), to_asset: thorAsset(dest, ctx.buy_token), amount: amt1e8.toString(), destination: ctx.recipient, affiliate: aff, affiliate_bps: String(ctx.fee_bps), streaming_interval: "1", tolerance_bps: String(Math.max(ctx.slippage_bps, 100)) });
  if (ctx.chain !== "bitcoin") q.set("refund_address", ctx.taker);
  const r = await getJson(`${THORNODE}/thorchain/quote/swap?${q}`, { headers: { "x-client-id": "tensorust" }, timeoutMs: 15000 });
  const j = r.json;
  if (!r.ok || !j?.memo) throw fail("thorchain", j?.message ?? `HTTP ${r.status}`);
  const outDec = ctx.buy_info?.decimals ?? (dest === "bitcoin" ? 8 : 8);
  const to1e8 = (v) => (outDec >= 8 ? BigInt(v) * 10n ** BigInt(outDec - 8) : BigInt(v) / 10n ** BigInt(8 - outDec)).toString();
  let tx = null;
  if (ctx.build && CHAINS[ctx.chain]?.kind === "evm" && j.router) {
    const abi = [{ type: "function", name: "depositWithExpiry", stateMutability: "payable", inputs: [{ name: "vault", type: "address" }, { name: "asset", type: "address" }, { name: "amount", type: "uint256" }, { name: "memo", type: "string" }, { name: "expiration", type: "uint256" }], outputs: [] }];
    const nat = isNative(ctx.sell_token);
    tx = { chainId: CHAINS[ctx.chain].id, from: ctx.taker, to: j.router, value: nat ? ctx.sell_amount : "0", data: encodeFunctionData({ abi, functionName: "depositWithExpiry", args: [j.inbound_address, nat ? ZERO : ctx.sell_token, BigInt(ctx.sell_amount), j.memo, BigInt(now() + 3600)] }) };
  }
  return {
    source: "thorchain", kind: tx ? "transaction" : "deposit-address", buy_amount: to1e8(j.expected_amount_out), min_buy_amount: to1e8(j.expected_amount_out),
    fee: { bps: ctx.fee_bps, percent: `${(ctx.fee_bps / 100).toFixed(2)}%`, recipient: aff, token: j.fees?.asset ?? thorAsset(dest, ctx.buy_token), amount: j.fees?.affiliate ?? null, amount_units: "THORChain 1e8 units of fee.token; paid out in RUNE", side: "sell", collected_by: "affiliate + affiliate_bps in the swap memo; THORChain converts the affiliate share to RUNE and pays the THOR address once it passes the outbound-fee threshold." },
    tx, deposit: ctx.chain === "bitcoin" || !tx ? { address: j.inbound_address, memo: j.memo, amount: ctx.sell_amount, chain: ctx.chain, expiry: j.expiry, note: ctx.chain === "bitcoin" ? "Send BTC to address with memo as an OP_RETURN output, from the taker's wallet." : undefined } : null,
    allowance: CHAINS[ctx.chain]?.kind === "evm" && !isNative(ctx.sell_token) ? { token: ctx.sell_token, spender: j.router, amount: ctx.sell_amount } : null,
    warnings: j.warning ? [j.warning] : [],
  };
}

// NEAR Intents 1Click is switched off (Dec 7 2026): its terms (4.1(a)) forbid exposing the API to third parties as a
// service, proxy, wrapper or gateway, which is what qstate swap does. nearIntents() stays for reference only.
export const ADAPTERS = { "0x": zerox, kyberswap, velora, cow, jupiter, relay, lifi, debridge, thorchain };
