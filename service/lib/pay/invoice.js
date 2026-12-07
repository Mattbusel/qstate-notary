// Tensorust Pay invoices: create (store plugin), pay (hosted page picks the buyer's coin and gets a deposit address),
// status (page, plugin polling) and the signed invoice.paid webhook. Settlement runs on the qstate swap deposit-address
// rail (Relay strict exact-output addresses), so the store's wallet receives exactly the payout amount and nobody here
// holds funds.
import { CHAINS } from "../swap/config.js";
import { db } from "../swap/db.js";
import { createDeposit, depositStatus } from "../swap/deposit.js";
import { screenAddresses } from "../swap/sanctions.js";
import { SwapError, getJson, tokenInfo } from "../swap/util.js";
import { BASE } from "../service.js";
import {
  ASSETS, FIAT, INVOICE_LIMITS, PAY_FEE_BPS, PAY_FEE_TEXT, apiKeyHash, assetOf, bearerKey, fiatToUsdMicros, formatUnits, isInvoiceId,
  newApiKey, newInvoiceId, newStoreId, newWebhookSecret, SENDER_REFUND, parseInvoice, parseStore, paymentUri, payoutUnits, publicAssets,
  publicInvoice, publicStore, refundFor, signWebhook, webhookEvent,
} from "./core.js";

let ready = null;
function migratePay() {
  if (!ready) {
    const sql = db();
    ready = (async () => {
      await sql`create table if not exists qpay_invoice (
        id text primary key,
        status text not null default 'open',
        currency text not null, fiat_amount text not null, usd numeric,
        payout_asset text not null, payout_address text not null, payout_amount text not null, payout_price_usd numeric,
        order_id text, reference text, description text, merchant_name text,
        webhook_url text, webhook_secret text, return_url text, cancel_url text, partner text,
        expires_at timestamptz not null, created_at timestamptz not null default now(), checked_at timestamptz,
        paid_at timestamptz, paid_asset text, paid_deposit_address text, paid_request_id text, in_tx text, out_tx text, receipt_sha256 text,
        webhook_delivered_at timestamptz, webhook_attempts int not null default 0, webhook_last_at timestamptz, webhook_last_error text)`;
      await sql`create table if not exists qpay_attempt (
        deposit_address text primary key,
        invoice_id text not null,
        asset text not null, refund_to text not null,
        amount text not null, amount_formatted text, symbol text, usd numeric, fee_usd numeric,
        status text not null default 'awaiting', request_id text, in_tx text, out_tx text,
        created_at timestamptz not null default now())`;
      await sql`create index if not exists qpay_attempt_invoice on qpay_attempt (invoice_id, created_at)`;
      await sql`create table if not exists qpay_store (
        id text primary key, name text not null,
        api_key_sha256 text not null unique, webhook_secret text not null,
        payout_asset text not null, payout_address text not null, webhook_url text, partner text,
        created_at timestamptz not null default now())`;
      await sql`alter table qpay_invoice add column if not exists store_id text`;
      await sql`create index if not exists qpay_invoice_sweep on qpay_invoice (status, expires_at) where status <> 'paid' or webhook_delivered_at is null`;
    })().catch((e) => { ready = null; throw e; });
  }
  return ready;
}

const allowPrivate = () => process.env.QPAY_ALLOW_PRIVATE_URLS === "1";

/** USD value of one unit of a fiat currency (ECB reference rate via Frankfurter). */
async function usdPerUnit(currency) {
  if (currency === "USD") return 1;
  const r = await getJson(`https://api.frankfurter.dev/v1/latest?base=${currency}&symbols=USD`, { timeoutMs: 6000 });
  const v = Number(r.json?.rates?.USD);
  if (!r.ok || !(v > 0)) throw new SwapError(`no exchange rate for ${currency} right now; try again shortly`, 503);
  return v;
}

/** The store whose API key is in the Authorization header; null without one, 401 for an unknown key. */
async function storeFor(authorization) {
  const key = bearerKey(authorization);
  if (!key) return null;
  await migratePay();
  const s = (await db()`select * from qpay_store where api_key_sha256 = ${apiKeyHash(key)}`)[0];
  if (!s) throw new SwapError("unknown API key", 401);
  return s;
}

/** Register a store: returns its API key and webhook signing secret once (only the key's hash is kept). */
export async function createStore(input) {
  const s = parseStore(input, { allowPrivate: allowPrivate() });
  await screenAddresses([s.payout_address]);
  const id = newStoreId(), api_key = newApiKey(), webhook_secret = newWebhookSecret();
  await migratePay();
  const rows = await db()`insert into qpay_store (id, name, api_key_sha256, webhook_secret, payout_asset, payout_address, webhook_url, partner)
    values (${id}, ${s.name}, ${apiKeyHash(api_key)}, ${webhook_secret}, ${s.payout_asset}, ${s.payout_address}, ${s.webhook_url}, ${s.partner}) returning *`;
  return { status: 201, body: { store: publicStore(rows[0]), api_key, webhook_secret, note: "Save api_key and webhook_secret now: they are shown only once. Send the key as Authorization: Bearer <api_key> when creating invoices; webhooks for this store's invoices are signed with webhook_secret." } };
}

export async function getStore(authorization) {
  const s = await storeFor(authorization);
  if (!s) throw new SwapError("Authorization: Bearer <api_key> is required", 401);
  return { status: 200, body: { store: publicStore(s) } };
}

export async function createInvoice(input, authorization) {
  const store = await storeFor(authorization);
  const p = parseInvoice(input, { allowPrivate: allowPrivate(), store });
  const asset = assetOf(p.payout_asset);
  await screenAddresses([p.payout_address]);
  const rate = await usdPerUnit(p.currency);
  const usdMicros = fiatToUsdMicros(p.fiat_cents, p.currency, rate);
  if (usdMicros > BigInt(INVOICE_LIMITS.max_fiat_usd) * 1_000_000n) throw new SwapError(`invoices are limited to $${INVOICE_LIMITS.max_fiat_usd.toLocaleString("en-US")}`);
  let price = null;
  if (!asset.stable) {
    const info = await tokenInfo(asset.chain, [normTokenId(asset)]).catch(() => ({}));
    price = Object.values(info)[0]?.price ?? null;
  }
  const units = payoutUnits(usdMicros, asset, price);
  if (units <= 0n) throw new SwapError("amount is too small to pay out");
  const id = newInvoiceId();
  const usd = Number(usdMicros) / 1e6;
  await migratePay();
  const rows = await db()`insert into qpay_invoice (id, currency, fiat_amount, usd, payout_asset, payout_address, payout_amount, payout_price_usd,
      order_id, reference, description, merchant_name, webhook_url, webhook_secret, return_url, cancel_url, partner, store_id, expires_at)
    values (${id}, ${p.currency}, ${p.fiat_amount}, ${usd}, ${p.payout_asset}, ${p.payout_address}, ${units.toString()}, ${price},
      ${p.order_id}, ${p.reference}, ${p.description}, ${p.merchant_name}, ${p.webhook_url}, ${p.webhook_secret}, ${p.return_url}, ${p.cancel_url}, ${p.partner},
      ${p.store_id}, now() + ${`${p.expires_in_minutes} minutes`}::interval)
    returning *`;
  const inv = rows[0];
  return { status: 201, body: { ...publicInvoice(inv, BASE), ...(p.currency !== "USD" ? { fx: { usd_per_unit: rate, source: "European Central Bank reference rate (frankfurter.dev)" } } : {}), ...(p.warnings.length ? { warnings: p.warnings } : {}) } };
}

// The qstate swap token id for tokenInfo (DefiLlama): native EVM coin = 0xeeee..., Solana SOL = wSOL mint.
function normTokenId(a) {
  if (a.chain === "bitcoin") return "btc";
  if (a.chain === "tron") return a.token === "TRX" ? "trx" : a.token;
  if (a.chain === "solana") return a.token === "SOL" ? "So11111111111111111111111111111111111111112" : a.token;
  return a.token === "native" ? "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" : a.token;
}

async function load(id) {
  if (!isInvoiceId(id)) throw new SwapError("id must be an invoice id (inv_...)", 400);
  await migratePay();
  const inv = (await db()`select * from qpay_invoice where id = ${id}`)[0];
  if (!inv) throw new SwapError("invoice not found", 404);
  return inv;
}

const RELAY_DONE = new Set(["success"]);
const RELAY_REFUND = new Set(["refund", "refunded", "failure", "failed"]);

/** Re-check every payment address of an open invoice against Relay; mark it paid on the first successful fill. */
async function refresh(inv) {
  const sql = db();
  const attempts = await sql`select * from qpay_attempt where invoice_id = ${inv.id} order by created_at asc`;
  const ageAfterExpiry = Date.now() - new Date(inv.expires_at).getTime();
  // A deposit can arrive after the price window (the address is still valid on Relay's side), so keep watching addresses
  // for two days after expiry. Throttle Relay lookups to one per invoice every 6 seconds across all callers.
  if (inv.status !== "paid" && attempts.length && ageAfterExpiry < 2 * 86400_000) {
    const claim = await sql`update qpay_invoice set checked_at = now() where id = ${inv.id} and (checked_at is null or checked_at < now() - interval '6 seconds') returning id`;
    if (claim.length) {
      for (const at of attempts) {
        let st;
        try { st = (await depositStatus({ address: at.deposit_address })).body; } catch (e) { console.error("pay refresh:", e?.message ?? e); continue; }
        const deps = st.deposits ?? [];
        const done = deps.find((d) => RELAY_DONE.has(d.status) && (d.buy_amount == null || BigInt(d.buy_amount) >= BigInt(inv.payout_amount)));
        const latest = deps[0];
        const status = done ? "paid" : latest ? (RELAY_REFUND.has(latest.status) ? "refunded" : "detected") : "awaiting";
        const d = done ?? latest;
        if (status !== at.status) await sql`update qpay_attempt set status = ${status}, request_id = ${d?.request_id ?? null}, in_tx = ${d?.in_tx ?? null}, out_tx = ${d?.out_tx ?? null} where deposit_address = ${at.deposit_address}`;
        if (done) {
          const paid = await sql`update qpay_invoice set status = 'paid', paid_at = now(), paid_asset = ${at.asset}, paid_deposit_address = ${at.deposit_address},
              paid_request_id = ${done.request_id}, in_tx = ${done.in_tx}, out_tx = ${done.out_tx}, receipt_sha256 = ${done.receipt?.record_sha256 ?? null}
            where id = ${inv.id} and status <> 'paid' returning *`;
          if (paid[0]) inv = paid[0];
          break;
        }
      }
    }
  }
  if (inv.status === "open" && ageAfterExpiry > 0) {
    const ex = await sql`update qpay_invoice set status = 'expired' where id = ${inv.id} and status = 'open' returning *`;
    if (ex[0]) inv = ex[0];
  }
  if (inv.status === "paid") inv = await deliverWebhook(inv);
  return inv;
}

/** POST invoice.paid to the store, signed; retried on later status checks (at most 20 tries, 30 s apart). */
async function deliverWebhook(inv) {
  if (!inv.webhook_url || inv.webhook_delivered_at || inv.webhook_attempts >= 20) return inv;
  const sql = db();
  const claim = await sql`update qpay_invoice set webhook_attempts = webhook_attempts + 1, webhook_last_at = now()
    where id = ${inv.id} and webhook_delivered_at is null and (webhook_last_at is null or webhook_last_at < now() - interval '30 seconds') returning *`;
  if (!claim[0]) return inv;
  const body = JSON.stringify(webhookEvent({ ...claim[0] }));
  let err = null;
  try {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 10000);
    const r = await fetch(inv.webhook_url, { method: "POST", body, signal: ctl.signal, headers: { "content-type": "application/json", "user-agent": "TensorustPay-Webhook/1.0 (+https://qstate.tensorust.com/pay/)", "x-tensorust-event": "invoice.paid", "x-tensorust-signature": signWebhook(inv.webhook_secret, body) } });
    clearTimeout(t);
    if (!r.ok) err = `HTTP ${r.status}`;
  } catch (e) { err = String(e?.name === "AbortError" ? "timeout" : e?.message ?? e).slice(0, 200); }
  const rows = err
    ? await sql`update qpay_invoice set webhook_last_error = ${err} where id = ${inv.id} returning *`
    : await sql`update qpay_invoice set webhook_delivered_at = now(), webhook_last_error = null where id = ${inv.id} returning *`;
  return rows[0] ?? inv;
}

async function attemptsView(inv) {
  const rows = await db()`select * from qpay_attempt where invoice_id = ${inv.id} order by created_at desc`;
  const { default: QR } = await import("qrcode");
  return Promise.all(rows.map(async (a) => {
    const asset = ASSETS[a.asset];
    const uri = paymentUri(a.asset, a.deposit_address, a.amount);
    return {
      asset: a.asset, name: asset.name, symbol: a.symbol ?? asset.symbol, chain: asset.chain, chain_label: CHAINS[asset.chain].label,
      address: a.deposit_address, amount: a.amount, amount_formatted: a.amount_formatted ?? formatUnits(a.amount, asset.decimals), usd: a.usd == null ? null : Number(a.usd),
      fee_usd: a.fee_usd == null ? null : Number(a.fee_usd), refund_to: a.refund_to, status: a.status, in_tx: a.in_tx, out_tx: a.out_tx,
      payment_uri: uri, qr_svg: await QR.toString(uri, { type: "svg", margin: 1, errorCorrectionLevel: "M" }),
      created_at: new Date(a.created_at).toISOString(),
    };
  }));
}

/** The hourly cron: re-check invoices with payment addresses that nobody is polling, and retry undelivered webhooks. */
export async function sweep({ budgetMs = 45000 } = {}) {
  await migratePay();
  const t0 = Date.now();
  const due = await db()`select i.* from qpay_invoice i
    where (i.status <> 'paid' and i.expires_at > now() - interval '2 days' and exists (select 1 from qpay_attempt a where a.invoice_id = i.id))
       or (i.status = 'paid' and i.webhook_url is not null and i.webhook_delivered_at is null and i.webhook_attempts < 20)
    order by i.checked_at asc nulls first limit 60`;
  let checked = 0, paid = 0;
  for (const inv of due) {
    if (Date.now() - t0 > budgetMs) break;
    try { const r = await refresh(inv); checked++; if (r.status === "paid" && inv.status !== "paid") paid++; } catch (e) { console.error("pay sweep:", inv.id, e?.message ?? e); }
  }
  return { status: 200, body: { due: due.length, checked, newly_paid: paid } };
}

export async function invoiceStatus(params) {
  let inv = await load(String(params.id ?? "").trim());
  inv = await refresh(inv);
  const body = publicInvoice(inv, BASE);
  if (params.attempts !== "0") body.attempts = await attemptsView(inv);
  if (inv.webhook_url) body.webhook = { delivered: !!inv.webhook_delivered_at, attempts: inv.webhook_attempts, last_error: inv.webhook_last_error ?? null };
  return { status: 200, body };
}

/** The buyer picked a coin: create (or reuse) a single-use deposit address that pays the invoice exactly. */
export async function createAttempt(input) {
  let inv = await load(String(input?.invoice ?? input?.id ?? "").trim());
  inv = await refresh(inv);
  if (inv.status === "paid") throw new SwapError("this invoice is already paid", 409);
  if (inv.status !== "open") throw new SwapError("this invoice has expired; return to the store and start the payment again", 410);
  const asset = assetOf(input?.asset, "asset");
  if (asset.key === inv.payout_asset) throw new SwapError(`The store is paid in ${asset.name}, so a payment address is not needed for it: choose another coin or chain (for example ${asset.symbol} on a different network).`, 422);
  const refund_to = refundFor(asset, input?.refund_to);
  const sql = db();
  const prior = await sql`select * from qpay_attempt where invoice_id = ${inv.id} order by created_at desc`;
  const reuse = prior.find((a) => a.asset === asset.key && a.refund_to === refund_to && a.status === "awaiting" && Date.now() - new Date(a.created_at).getTime() < 15 * 60_000);
  if (!reuse) {
    if (prior.length >= INVOICE_LIMITS.max_attempts) throw new SwapError("too many payment addresses for this invoice; return to the store and start again", 429);
    const r = await createDeposit({ chain: asset.chain, sell_token: asset.token, dest_chain: ASSETS[inv.payout_asset].chain, buy_token: ASSETS[inv.payout_asset].token, recipient: inv.payout_address, refund_to, buy_amount: inv.payout_amount, partner: inv.partner ?? undefined });
    const b = r.body;
    await sql`insert into qpay_attempt (deposit_address, invoice_id, asset, refund_to, amount, amount_formatted, symbol, usd, fee_usd)
      values (${b.deposit.address}, ${inv.id}, ${asset.key}, ${refund_to}, ${b.deposit.amount ?? b.sell.amount}, ${b.sell.amount_formatted}, ${b.sell.symbol ?? asset.symbol}, ${b.sell.usd}, ${b.fee.usd})
      on conflict (deposit_address) do nothing`;
  }
  const attempts = await attemptsView(inv);
  return { status: reuse ? 200 : 201, body: { invoice: publicInvoice(inv, BASE), attempt: attempts.find((a) => a.asset === asset.key && a.refund_to === refund_to), notes: [
    "Send exactly the amount shown, once, on the network shown. Less is refunded in full; more pays the invoice and the surplus is refunded.",
    !Object.values(SENDER_REFUND).includes(refund_to) ? "Refunds go to the refund address you entered." : "Refunds go back to the address that sent the payment. Send from a wallet you control, not straight from an exchange.",
    `The amount includes Tensorust LLC's ${PAY_FEE_TEXT} fee and network and routing costs, quoted live by Relay.`,
  ] } };
}

export function assetsInfo() {
  return { status: 200, body: {
    assets: publicAssets(), currencies: FIAT,
    fee: { bps: PAY_FEE_BPS, percent: PAY_FEE_TEXT, paid_by: "buyer", how: "Charged through Relay's app fee on each payment; the buyer's quote includes it with network and routing costs, and the store receives the full payout amount." },
    limits: INVOICE_LIMITS,
    docs: `${BASE}/pay/`,
  } };
}
