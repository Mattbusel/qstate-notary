// Tensorust Pay: crypto checkout on the qstate swap deposit-address rail. The parts with no I/O (asset list, input
// checks, fiat-to-crypto amounts, webhook signatures, payment URIs) so the unit tests run without node_modules.
//
// Flow: a store creates an invoice (fiat amount + its payout wallet, coin and chain). The buyer opens the hosted page,
// picks the coin and chain they hold, and gets a single-use Relay deposit address that delivers exactly the invoice's
// payout amount to the store's wallet (Relay EXACT_OUTPUT, strict). Tensorust's 0.85% rides in Relay's app fee, so the
// buyer's quote already includes it. Nothing here holds funds.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { CHAINS, FEE_BPS } from "../swap/config.js";
import { SwapError, normAddr } from "../swap/util.js";

export const PAY_FEE_BPS = FEE_BPS;
export const PAY_FEE_TEXT = `${(FEE_BPS / 100).toFixed(2)}%`;

// Assets a store can be paid out in and a buyer can pay with. Every entry was quoted through a Relay strict
// exact-output deposit address on 2026-12-07 (POL and AVAX are left out: Relay deposit addresses refuse them as input).
// token: the qstate swap token id (EVM lowercase address or "native", Solana mint or "SOL", "BTC", Tron "TRX" or T-address).
const A = (symbol, chain, token, decimals, stable, name) => ({ symbol, chain, token, decimals, stable, name: name ?? `${symbol} on ${CHAINS[chain].label}` });
export const ASSETS = {
  "usdc-base": A("USDC", "base", "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", 6, true),
  "usdc-arbitrum": A("USDC", "arbitrum", "0xaf88d065e77c8cc2239327c5edb3a432268e5831", 6, true),
  "usdc-ethereum": A("USDC", "ethereum", "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", 6, true),
  "usdc-optimism": A("USDC", "optimism", "0x0b2c639c533813f4aa9d7837caf62653d097ff85", 6, true),
  "usdc-polygon": A("USDC", "polygon", "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359", 6, true),
  "usdc-solana": A("USDC", "solana", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", 6, true),
  "usdc-bsc": A("USDC", "bsc", "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d", 18, true),
  "usdc-avalanche": A("USDC", "avalanche", "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e", 6, true),
  "usdt-ethereum": A("USDT", "ethereum", "0xdac17f958d2ee523a2206206994597c13d831ec7", 6, true),
  "usdt-tron": A("USDT", "tron", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", 6, true, "USDT on Tron (TRC-20)"),
  "usdt-arbitrum": A("USDT", "arbitrum", "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", 6, true),
  "usdt-bsc": A("USDT", "bsc", "0x55d398326f99059ff775485246999027b3197955", 18, true),
  "usdt-polygon": A("USDT", "polygon", "0xc2132d05d31c914a87c6611c10748aeb04b58e8f", 6, true),
  "usdt-solana": A("USDT", "solana", "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", 6, true),
  "btc-bitcoin": A("BTC", "bitcoin", "BTC", 8, false, "Bitcoin (BTC)"),
  "eth-ethereum": A("ETH", "ethereum", "native", 18, false),
  "eth-base": A("ETH", "base", "native", 18, false),
  "eth-arbitrum": A("ETH", "arbitrum", "native", 18, false),
  "eth-optimism": A("ETH", "optimism", "native", 18, false),
  "sol-solana": A("SOL", "solana", "SOL", 9, false, "Solana (SOL)"),
  "bnb-bsc": A("BNB", "bsc", "native", 18, false),
  "trx-tron": A("TRX", "tron", "TRX", 6, false, "Tron (TRX)"),
};

/** Chains where Relay can refund the sending address itself (its "native-currency address" refundTo); Tron cannot. */
export const SENDER_REFUND = {
  evm: "0x0000000000000000000000000000000000000000",
  bitcoin: "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqmql8k8",
  solana: "11111111111111111111111111111111",
};

export function assetOf(key, field = "asset") {
  const k = String(key ?? "").trim().toLowerCase();
  const a = ASSETS[k];
  if (!a) throw new SwapError(`${field} must be one of: ${Object.keys(ASSETS).join(", ")}`);
  return { key: k, ...a };
}

export const publicAssets = () => Object.entries(ASSETS).map(([key, a]) => ({ key, ...a, chain_label: CHAINS[a.chain].label, refund_address_required: !SENDER_REFUND[CHAINS[a.chain].kind] }));

// Fiat currencies the store's price can be in. USD needs no rate; the rest convert to USD at the European Central Bank
// reference rate (Frankfurter API, free, no key).
export const FIAT = ["USD", "EUR", "GBP", "CAD", "AUD", "CHF", "JPY", "CNY", "HKD", "SGD", "NZD", "SEK", "NOK", "DKK", "PLN", "CZK", "HUF", "RON", "ISK", "TRY", "ILS", "INR", "IDR", "KRW", "MXN", "BRL", "MYR", "PHP", "THB", "ZAR"];

export const INVOICE_LIMITS = { min_minutes: 10, max_minutes: 1440, default_minutes: 60, max_attempts: 12, max_fiat_usd: 1_000_000 };

const str = (v, max, field, required = false) => {
  const s = v == null ? "" : String(v).trim();
  if (required && !s) throw new SwapError(`${field} is required`);
  if (s.length > max) throw new SwapError(`${field} is longer than ${max} characters`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(s)) throw new SwapError(`${field} contains control characters`);
  return s || null;
};

/** A URL the service may redirect a buyer to or post a webhook to: http(s), no credentials, no private hosts. */
export function checkUrl(v, field, { allowPrivate = false } = {}) {
  const s = str(v, 2000, field);
  if (!s) return null;
  let u;
  try { u = new URL(s); } catch { throw new SwapError(`${field} must be an absolute http(s) URL`); }
  if (!/^https?:$/.test(u.protocol)) throw new SwapError(`${field} must be an http(s) URL`);
  if (u.username || u.password) throw new SwapError(`${field} must not contain credentials`);
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (isPrivateHost(h) && !allowPrivate) throw new SwapError(`${field} must be a public host (got ${h})`);
  return u.toString();
}

/** Hosts the service must never call (loopback, private ranges, link-local, single-label intranet names). */
export function isPrivateHost(host) {
  const h = String(host).toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h === "0.0.0.0" || h === "::1" ||
    /^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^169\.254\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || /^(fc|fd|fe80)/.test(h) || !h.includes(".") && !h.includes(":");
}

/** Decimal string ("49.99") to an integer count of 10^-scale units, exact. */
export function decimalUnits(v, scale, field = "amount") {
  const s = String(v ?? "").trim();
  if (!/^\d{1,15}(\.\d+)?$/.test(s)) throw new SwapError(`${field} must be a positive decimal number such as 49.99`);
  const [i, f = ""] = s.split(".");
  if (f.length > scale && /[1-9]/.test(f.slice(scale))) throw new SwapError(`${field} has more than ${scale} decimal places`);
  const units = BigInt(i) * 10n ** BigInt(scale) + BigInt((f + "0".repeat(scale)).slice(0, scale) || "0");
  if (units <= 0n) throw new SwapError(`${field} must be greater than zero`);
  return units;
}

/** Integer base units to a decimal string without trailing zeros. */
export function formatUnits(units, decimals) {
  const n = BigInt(units);
  const d = BigInt(decimals);
  const i = n / 10n ** d;
  const f = (n % 10n ** d).toString().padStart(Number(d), "0").replace(/0+$/, "");
  return f ? `${i}.${f}` : `${i}`;
}

/**
 * Validate an invoice request from a store plugin.
 *   amount + currency: the order total in fiat (currency defaults to USD).
 *   payout: { asset, address }: what the store receives and where (asset key from ASSETS).
 *   order_id, reference, description, merchant_name: shown on the payment page and echoed in the webhook.
 *   webhook_url + webhook_secret: where to POST invoice.paid, signed with HMAC-SHA256 over the secret (16+ characters).
 *   return_url, cancel_url: where the payment page sends the buyer afterwards.
 *   expires_in_minutes: how long the price holds for new payment addresses (10 to 1440, default 60).
 * With a store (the request carried the store's API key): payout, webhook_url, merchant_name and partner default to the
 * store's settings, and webhooks are signed with the store's webhook secret (a webhook_secret in the body is ignored).
 */
export function parseInvoice(input, { allowPrivate = false, store = null } = {}) {
  const i = input ?? {};
  const currency = String(i.currency ?? "USD").trim().toUpperCase();
  if (!FIAT.includes(currency)) throw new SwapError(`currency must be one of: ${FIAT.join(", ")}`);
  const cents = decimalUnits(i.amount, 2, "amount");
  const p = i.payout ?? {};
  const asked = p.asset ?? i.payout_asset ?? p.address ?? i.payout_address;
  const payout = assetOf(store && asked == null ? store.payout_asset : p.asset ?? i.payout_asset, "payout.asset");
  const address = normAddr(payout.chain, store && asked == null ? store.payout_address : p.address ?? i.payout_address, "payout.address");
  // A webhook URL on a private host (a platform running on localhost in development) is dropped with a warning instead of
  // failing the payment: the service never calls private hosts, and the store can poll the invoice status instead.
  const warnings = [];
  let webhook_url = checkUrl(i.webhook_url ?? store?.webhook_url, "webhook_url", { allowPrivate: true });
  if (webhook_url && !allowPrivate && isPrivateHost(new URL(webhook_url).hostname)) {
    warnings.push(`webhook_url (${new URL(webhook_url).host}) is not reachable from the internet, so no webhook will be sent for this invoice; poll GET /api/pay/invoice?id= for its status.`);
    webhook_url = null;
  }
  const webhook_secret = store ? store.webhook_secret : str(i.webhook_secret, 200, "webhook_secret");
  if (webhook_url && (!webhook_secret || webhook_secret.length < 16)) throw new SwapError("webhook_secret (16 or more characters) is required with webhook_url");
  const minutes = i.expires_in_minutes == null || i.expires_in_minutes === "" ? INVOICE_LIMITS.default_minutes : Number(i.expires_in_minutes);
  if (!Number.isInteger(minutes) || minutes < INVOICE_LIMITS.min_minutes || minutes > INVOICE_LIMITS.max_minutes) throw new SwapError(`expires_in_minutes must be a whole number from ${INVOICE_LIMITS.min_minutes} to ${INVOICE_LIMITS.max_minutes}`);
  return {
    currency, fiat_cents: cents, fiat_amount: formatUnits(cents, 2),
    payout_asset: payout.key, payout_address: address,
    order_id: str(i.order_id, 120, "order_id"), reference: str(i.reference, 120, "reference"),
    description: str(i.description, 300, "description"), merchant_name: str(i.merchant_name, 120, "merchant_name") ?? store?.name ?? null,
    webhook_url, webhook_secret: webhook_url ? webhook_secret : null,
    // Return and cancel URLs are only links for the buyer's browser, so private hosts (local development) are fine.
    return_url: checkUrl(i.return_url, "return_url", { allowPrivate: true }), cancel_url: checkUrl(i.cancel_url, "cancel_url", { allowPrivate: true }),
    expires_in_minutes: minutes, partner: str(i.partner, 40, "partner") ?? store?.partner ?? null, store_id: store?.id ?? null,
    warnings,
  };
}

// Stores: a store registers once and gets an API key (creates its invoices) and a webhook signing secret, the model
// payment-processor integrations expect (Hyperswitch, Invoice Ninja). Only the API key's SHA-256 is kept.
const token = (prefix, bytes = 30) => `${prefix}${randomBytes(bytes).toString("base64url").replace(/[-_]/g, "x")}`;
export const newStoreId = () => token("st_", 15);
export const newApiKey = () => token("tpk_");
export const newWebhookSecret = () => token("whsec_");
export const isStoreId = (s) => /^st_[A-Za-z0-9]{20}$/.test(String(s ?? ""));
export const apiKeyHash = (k) => createHash("sha256").update(String(k)).digest("hex");

/** The API key from an Authorization header ("Bearer tpk_..."), or null when there is none. */
export function bearerKey(header) {
  const h = String(header ?? "").trim();
  if (!h) return null;
  const m = /^Bearer\s+(tpk_[A-Za-z0-9]{40})$/i.exec(h);
  if (!m) throw new SwapError("Authorization must be \"Bearer tpk_...\" (a Tensorust Pay store API key)", 401);
  return m[1];
}

/** Validate a store registration: name, payout { asset, address }, optional default webhook_url and partner. */
export function parseStore(input, { allowPrivate = false } = {}) {
  const i = input ?? {};
  const p = i.payout ?? {};
  const payout = assetOf(p.asset ?? i.payout_asset, "payout.asset");
  return {
    name: str(i.name, 120, "name", true),
    payout_asset: payout.key,
    payout_address: normAddr(payout.chain, p.address ?? i.payout_address, "payout.address"),
    webhook_url: checkUrl(i.webhook_url, "webhook_url", { allowPrivate }),
    partner: str(i.partner, 40, "partner"),
  };
}

/** The store as its owner sees it (never the key or the secret). */
export function publicStore(s) {
  const a = ASSETS[s.payout_asset];
  return {
    id: s.id, name: s.name,
    payout: { asset: s.payout_asset, name: a?.name, address: s.payout_address },
    webhook_url: s.webhook_url ?? null, partner: s.partner ?? null,
    created_at: new Date(s.created_at).toISOString(),
  };
}

/**
 * Payout amount in the payout asset's base units for a USD value. Stablecoins settle 1 USD = 1 token (the convention
 * every stablecoin checkout uses, and what a store expects to see); others divide by the live USD price.
 * usdMicros: USD in 10^-6 units. priceUsd: price of one token (ignored for stablecoins).
 */
export function payoutUnits(usdMicros, asset, priceUsd) {
  const a = typeof asset === "string" ? assetOf(asset) : asset;
  const usd = BigInt(usdMicros);
  if (a.stable) return usd * 10n ** BigInt(a.decimals) / 1_000_000n;
  if (!(priceUsd > 0)) throw new SwapError(`no live price for ${a.symbol}; try again shortly`, 503);
  // price as an integer of 10^-12 USD keeps 12 significant digits of the quote.
  const p = BigInt(Math.round(priceUsd * 1e12));
  return usd * 10n ** BigInt(a.decimals) * 1_000_000n / p;
}

/** Fiat cents to USD micros at `usdPerUnit` (1 unit of the fiat currency in USD). */
export function fiatToUsdMicros(cents, currency, usdPerUnit) {
  if (currency === "USD") return BigInt(cents) * 10_000n;
  if (!(usdPerUnit > 0)) throw new SwapError(`no exchange rate for ${currency}; try again shortly`, 503);
  return BigInt(cents) * BigInt(Math.round(usdPerUnit * 1e8)) / 10_000n; // cents x (rate x 1e8) / 1e4 = USD x 1e6
}

export const newInvoiceId = () => `inv_${randomBytes(15).toString("base64url").replace(/[-_]/g, "x")}`;
export const isInvoiceId = (s) => /^inv_[A-Za-z0-9]{20}$/.test(String(s ?? ""));

/** Webhook signature header: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>. */
export function signWebhook(secret, body, t = Math.floor(Date.now() / 1000)) {
  const v1 = createHmac("sha256", secret).update(`${t}.${body}`).digest("hex");
  return `t=${t},v1=${v1}`;
}

/** Verify a signature header (the reference check the store plugins implement). */
export function verifyWebhook(secret, body, header, { toleranceS = 86400, now = Math.floor(Date.now() / 1000) } = {}) {
  const parts = Object.fromEntries(String(header ?? "").split(",").map((x) => x.trim().split("=")).filter((x) => x.length === 2));
  const t = Number(parts.t);
  if (!Number.isInteger(t) || !/^[0-9a-f]{64}$/.test(parts.v1 ?? "")) return false;
  if (Math.abs(now - t) > toleranceS) return false;
  const want = Buffer.from(signWebhook(secret, body, t).split("v1=")[1], "hex");
  return timingSafeEqual(want, Buffer.from(parts.v1, "hex"));
}

/** What the buyer's wallet can scan. BIP21 for Bitcoin, Solana Pay for Solana; plain address elsewhere (EIP-681 chain ids are ignored by many wallets, and a wrong-chain deposit is not filled automatically). */
export function paymentUri(asset, address, amountUnits) {
  const a = typeof asset === "string" ? assetOf(asset) : asset;
  const amt = formatUnits(amountUnits, a.decimals);
  if (a.chain === "bitcoin") return `bitcoin:${address}?amount=${amt}`;
  if (a.chain === "solana") return a.token === "SOL" ? `solana:${address}?amount=${amt}` : `solana:${address}?amount=${amt}&spl-token=${a.token}`;
  return address;
}

/** Relay's refundTo for a buyer deposit: the buyer's own address if given, else the sending address (not on Tron). */
export function refundFor(asset, refundTo) {
  const a = typeof asset === "string" ? assetOf(asset) : asset;
  const kind = CHAINS[a.chain].kind;
  if (refundTo != null && String(refundTo).trim() !== "") return normAddr(a.chain, refundTo, "refund_to");
  if (!SENDER_REFUND[kind]) throw new SwapError(`refund_to (your ${CHAINS[a.chain].label} address for refunds) is required when paying on ${CHAINS[a.chain].label}`);
  return SENDER_REFUND[kind];
}

/** The webhook body for a paid invoice (stable field names; the plugins read these). */
export function webhookEvent(inv, now = new Date()) {
  return {
    type: "invoice.paid",
    created: now.toISOString(),
    invoice: publicInvoice(inv),
  };
}

/** The invoice as the payment page and stores see it (no webhook secret or URL). */
export function publicInvoice(inv, base = "https://qstate.tensorust.com") {
  const a = ASSETS[inv.payout_asset];
  return {
    id: inv.id,
    status: inv.status,
    store: inv.store_id ?? null,
    order_id: inv.order_id ?? null,
    reference: inv.reference ?? null,
    description: inv.description ?? null,
    merchant_name: inv.merchant_name ?? null,
    amount: inv.fiat_amount, currency: inv.currency,
    payout: { asset: inv.payout_asset, symbol: a?.symbol, chain: a?.chain, name: a?.name, address: inv.payout_address, amount: inv.payout_amount, amount_formatted: a ? formatUnits(inv.payout_amount, a.decimals) : null, decimals: a?.decimals, rate_usd: inv.payout_price_usd == null ? null : Number(inv.payout_price_usd) },
    usd: inv.usd == null ? null : Number(inv.usd),
    expires_at: new Date(inv.expires_at).toISOString(),
    created_at: new Date(inv.created_at).toISOString(),
    paid_at: inv.paid_at ? new Date(inv.paid_at).toISOString() : null,
    payment: inv.status === "paid" ? { asset: inv.paid_asset, deposit_address: inv.paid_deposit_address, request_id: inv.paid_request_id, in_tx: inv.in_tx, out_tx: inv.out_tx, receipt_sha256: inv.receipt_sha256 ?? null } : null,
    pay_url: `${base}/pay/${inv.id}`,
    return_url: inv.return_url ?? null, cancel_url: inv.cancel_url ?? null,
    fee: { bps: PAY_FEE_BPS, percent: PAY_FEE_TEXT, paid_by: "buyer", note: `Tensorust LLC's ${PAY_FEE_TEXT} fee is part of the amount the buyer sends, with network and routing costs; the store receives the full payout amount.` },
  };
}
