// Deposit addresses (Relay): pay or convert by sending funds to an address. POST creates one, GET reports what arrived
// and what was delivered, with a post-quantum notary receipt for every filled deposit.
import { CHAINS, FEE_BASIS, FEE_BPS, KEYS } from "./config.js";
import { db, migrate } from "./db.js";
import { parseDeposit, relayDepositBody } from "./deposit-core.js";
import { feeShare } from "./partners.js";
import { screenAddresses } from "./sanctions.js";
import { SwapError, canonicalJson, getJson, sha256hex, tokenInfo, usdValue } from "./util.js";
import { notarize } from "../notary.mjs";
import { key as notaryKey, BASE } from "../service.js";

const RELAY = "https://api.relay.link";

async function migrateDeposits() {
  await migrate();
  const sql = db();
  await sql`create table if not exists qswap_deposit (
    deposit_address text not null,
    request_id text primary key,
    chain text not null, dest_chain text not null, sell_token text not null, buy_token text not null,
    mode text not null, amount text not null, single_use boolean not null,
    recipient text not null, refund_to text not null,
    partner text, partner_bps int not null default 0, partner_paid text,
    usd numeric, created_at timestamptz not null default now())`;
  await sql`create index if not exists qswap_deposit_addr on qswap_deposit (deposit_address)`;
  await sql`create table if not exists qswap_deposit_fill (
    request_id text primary key,
    deposit_address text not null,
    status text not null,
    in_tx text, out_tx text, usd numeric,
    partner text, partner_bps int not null default 0, partner_paid text,
    receipt jsonb, filled_at timestamptz not null default now())`;
}

export async function createDeposit(input) {
  const key = KEYS.relay();
  if (!key) throw new SwapError("deposit addresses are not configured on this deployment (RELAY_API_KEY)", 501);
  const warnings = [];
  const d = parseDeposit(input ?? {}, warnings);
  await screenAddresses([d.recipient, d.refund_to]);
  const body = relayDepositBody(d);
  const r = await getJson(`${RELAY}/quote/v3`, { method: "POST", body, headers: { "x-api-key": key }, timeoutMs: 20000 });
  if (!r.ok || !r.json?.steps?.length) throw new SwapError(`Relay: ${r.json?.message ?? `HTTP ${r.status}`}`, r.status >= 400 && r.status < 500 ? 422 : 502, { errorCode: r.json?.errorCode });
  const j = r.json;
  const step = j.steps.find((s) => s.depositAddress?.address) ?? j.steps[0];
  const addr = step.depositAddress?.address;
  if (!addr) throw new SwapError("Relay returned no deposit address for this route", 502);
  const inAmt = j.details?.currencyIn?.amount ?? (d.mode === "convert" ? d.amount : null);
  const outAmt = j.details?.currencyOut?.amount ?? null;
  const [sInfo] = await Promise.all([tokenInfo(d.chain, [d.sell_token]).then((x) => x[d.sell_token]).catch(() => null)]);
  const usd = j.details?.currencyIn?.amountUsd ? Number(j.details.currencyIn.amountUsd) : inAmt ? usdValue(inAmt, sInfo) : null;

  await migrateDeposits();
  await db()`insert into qswap_deposit (deposit_address, request_id, chain, dest_chain, sell_token, buy_token, mode, amount, single_use, recipient, refund_to, partner, partner_bps, partner_paid, usd)
    values (${addr}, ${j.requestId}, ${d.chain}, ${d.dest_chain}, ${d.sell_token}, ${d.buy_token}, ${d.mode}, ${d.amount}, ${d.single_use}, ${d.recipient}, ${d.refund_to}, ${d.split.partner}, ${d.split.partner_bps}, ${d.split.paid}, ${usd})
    on conflict (request_id) do nothing`;

  const app = j.fees?.app;
  const share = feeShare(d.split, d.partner, "relay");
  const sym = (c) => CHAINS[c].label;
  return { status: 201, body: {
    deposit: {
      address: addr, chain: d.chain, token: d.sell_token, type: step.depositAddress.type,
      amount: d.mode === "exact_output" ? inAmt : null,
      instructions: d.mode === "exact_output"
        ? `Send exactly ${inAmt} base units of ${j.details?.currencyIn?.currency?.symbol ?? d.sell_token} on ${sym(d.chain)} to ${addr}, once. The recipient then gets exactly ${d.amount} of ${j.details?.currencyOut?.currency?.symbol ?? d.buy_token} on ${sym(d.dest_chain)}. Less is refunded in full to refund_to, more fills the invoice and refunds the surplus. A plain transfer from any wallet or exchange works.`
        : `Send ${j.details?.currencyIn?.currency?.symbol ?? d.sell_token} on ${sym(d.chain)} to ${addr}${d.single_use ? " once" : " (reusable: every deposit converts to the same recipient)"}. Each deposit converts at the rate when it arrives and is delivered to ${d.recipient} on ${sym(d.dest_chain)}. Deposits too small to cover network costs are refunded to refund_to.`,
    },
    request_id: j.requestId,
    mode: d.mode,
    sell: { chain: d.chain, token: d.sell_token, amount: inAmt, amount_formatted: j.details?.currencyIn?.amountFormatted ?? null, symbol: j.details?.currencyIn?.currency?.symbol, usd },
    buy: { chain: d.dest_chain, token: d.buy_token, amount: outAmt, amount_formatted: j.details?.currencyOut?.amountFormatted ?? null, min_amount: j.details?.currencyOut?.minimumAmount ?? outAmt, decimals: j.details?.currencyOut?.currency?.decimals ?? null, symbol: j.details?.currencyOut?.currency?.symbol, recipient: d.recipient },
    refund_to: d.refund_to,
    fee: { bps: FEE_BPS, percent: `${(FEE_BPS / 100).toFixed(2)}%`, amount: app?.amount ?? null, token: app?.currency?.address ?? j.fees?.currency?.address ?? null, usd: app?.usd ? Math.abs(Number(app.usd)) : null, collected_by: "Relay appFees on the deposit's order; each recipient claims its own Relay app balance in USDC.", ...(share ? { share } : {}) },
    time_estimate_s: j.details?.timeEstimate ?? null,
    status: `${BASE}/api/swap/deposit?address=${addr}`,
    disclosure: `Tensorust LLC charges ${(FEE_BPS / 100).toFixed(2)}% of each converted deposit through Relay's app-fee parameter; it is already inside the quoted output.${share ? ` ${share.partner_name} receives ${share.partner_bps} bps of it.` : ""} Basis: ${FEE_BASIS} Neither Tensorust nor the integrating project holds the funds: the deposit address belongs to Relay's protocol, Relay's solver delivers to the recipient, and failed or excess deposits go back to refund_to.`,
    ...(warnings.length ? { warnings } : {}),
  } };
}

async function relayRequests(addr, key) {
  const q = new URLSearchParams({ depositAddress: addr, includePendingRequests: "true", sortBy: "updatedAt", sortDirection: "desc", limit: "20" });
  const r = await getJson(`${RELAY}/requests/v3?${q}`, { headers: { "x-api-key": key }, timeoutMs: 15000 });
  if (!r.ok) throw new SwapError(`Relay: ${r.json?.message ?? `HTTP ${r.status}`}`, 502);
  return r.json?.requests ?? [];
}

const pick = (o, ...paths) => { for (const p of paths) { const v = p.split(".").reduce((a, k) => a?.[k], o); if (v != null) return v; } return null; };

/** What arrived at a deposit address and what was delivered; a PQ receipt per filled deposit (issued once, then cached). */
export async function depositStatus(params) {
  const key = KEYS.relay();
  if (!key) throw new SwapError("deposit addresses are not configured on this deployment (RELAY_API_KEY)", 501);
  await migrateDeposits();
  const sql = db();
  let addr = String(params.address ?? "").trim();
  if (!addr && params.request_id) addr = (await sql`select deposit_address from qswap_deposit where request_id = ${String(params.request_id)}`)[0]?.deposit_address ?? "";
  if (!addr) throw new SwapError("address (the deposit address) or request_id is required");
  const rows = await sql`select * from qswap_deposit where deposit_address = ${addr} order by created_at asc`;
  if (!rows.length) throw new SwapError("this deposit address was not created through qstate swap", 404);
  const dep = rows[0];
  const reqs = await relayRequests(addr, key);
  const deposits = [];
  for (const q of reqs) {
    const status = q.status;
    const inTx = pick(q, "depositAddress.depositTxHash", "data.inTxs.0.txHash");
    const outTx = pick(q, "data.outTxs.0.txHash");
    const inAmt = pick(q, "data.route.actual.origin.inputCurrency.amount", "data.route.quoted.origin.inputCurrency.amount");
    const outAmt = pick(q, "data.route.actual.destination.outputCurrency.amount", "data.route.quoted.destination.outputCurrency.amount");
    const usd = Number(pick(q, "data.route.actual.origin.inputCurrency.amountUsd", "data.route.quoted.origin.inputCurrency.amountUsd")) || null;
    const fail = pick(q, "data.failReason", "failReason");
    const item = { request_id: q.id, status, in_tx: inTx, out_tx: outTx, sell_amount: inAmt, buy_amount: outAmt, usd, updated_at: q.updatedAt, fail_reason: fail && fail !== "N/A" ? fail : undefined };
    if (status === "success") {
      const prior = await sql`select receipt from qswap_deposit_fill where request_id = ${q.id}`;
      if (prior[0]?.receipt) item.receipt = prior[0].receipt;
      else {
        const record = { type: "qstate-swap-deposit-filled/v1", request_id: q.id, deposit_address: addr, chain: dep.chain, dest_chain: dep.dest_chain, sell_token: dep.sell_token, buy_token: dep.buy_token, sell_amount: inAmt, buy_amount: outAmt, recipient: dep.recipient, in_tx: inTx, out_tx: outTx, fee_bps: FEE_BPS, partner: dep.partner, partner_bps: dep.partner_bps };
        const digest = sha256hex(canonicalJson(record));
        let receipt = null;
        try { receipt = { record, record_sha256: digest, receipt: notarize(notaryKey(), { hash: digest, hash_alg: "sha256", context: `qstate-swap deposit fill ${String(q.id).slice(0, 24)}` }, BASE) }; } catch { /* receipt optional */ }
        await sql`insert into qswap_deposit_fill (request_id, deposit_address, status, in_tx, out_tx, usd, partner, partner_bps, partner_paid, receipt)
          values (${q.id}, ${addr}, ${status}, ${inTx}, ${outTx}, ${usd}, ${dep.partner}, ${dep.partner_bps}, ${dep.partner_paid}, ${receipt ? JSON.stringify(receipt) : null}::jsonb)
          on conflict (request_id) do nothing`;
        item.receipt = receipt;
      }
    }
    deposits.push(item);
  }
  const filled = deposits.filter((x) => x.status === "success");
  return { status: 200, body: {
    address: addr, chain: dep.chain, token: dep.sell_token, dest_chain: dep.dest_chain, buy_token: dep.buy_token, recipient: dep.recipient, mode: dep.mode, single_use: dep.single_use,
    paid: dep.mode === "exact_output" ? filled.length > 0 : undefined,
    deposits,
    note: deposits.length ? undefined : "No deposit seen yet. Bitcoin deposits show as pending from the mempool and fill after confirmation.",
  } };
}
