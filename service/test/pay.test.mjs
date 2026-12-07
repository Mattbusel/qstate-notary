// Unit tests for Tensorust Pay (invoice checks, fiat-to-crypto amounts, webhook signatures, payment URIs). No network.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ASSETS, SENDER_REFUND, assetOf, checkUrl, decimalUnits, fiatToUsdMicros, formatUnits, isInvoiceId, newInvoiceId, parseInvoice,
  paymentUri, payoutUnits, publicInvoice, refundFor, signWebhook, verifyWebhook, webhookEvent,
  apiKeyHash, bearerKey, isPrivateHost, isStoreId, newApiKey, newStoreId, newWebhookSecret, parseStore, publicStore,
} from "../lib/pay/core.js";
import { CHAINS, FEE_BPS } from "../lib/swap/config.js";

const W = "0x1111111111111111111111111111111111111111";
const base = { amount: "49.99", payout: { asset: "usdc-base", address: W } };

test("every asset is on a chain the deposit rail serves", () => {
  for (const [k, a] of Object.entries(ASSETS)) {
    assert.ok(CHAINS[a.chain]?.relay, `${k}: chain ${a.chain} has no Relay id`);
    assert.match(k, /^[a-z]+-[a-z]+$/);
    assert.ok(a.decimals >= 6 && a.decimals <= 18, k);
  }
  assert.equal(ASSETS["usdc-bsc"].decimals, 18, "BNB Chain USDC has 18 decimals");
  assert.throws(() => assetOf("pol-polygon"), /asset must be one of/);
});

test("invoice input: amounts, currencies, addresses, URLs, webhook secret", () => {
  const p = parseInvoice({ ...base, order_id: 42, currency: "eur" });
  assert.equal(p.fiat_cents, 4999n);
  assert.equal(p.currency, "EUR");
  assert.equal(p.payout_address, W);
  assert.equal(p.order_id, "42");
  assert.equal(p.expires_in_minutes, 60);
  assert.throws(() => parseInvoice({ ...base, amount: "0" }), /greater than zero/);
  assert.throws(() => parseInvoice({ ...base, amount: "1.999" }), /decimal places/);
  assert.equal(parseInvoice({ ...base, amount: "1.9900" }).fiat_cents, 199n);
  assert.throws(() => parseInvoice({ ...base, amount: "-5" }), /positive decimal/);
  assert.throws(() => parseInvoice({ ...base, currency: "XYZ" }), /currency/);
  assert.throws(() => parseInvoice({ ...base, payout: { asset: "btc-bitcoin", address: W } }), /Bitcoin address/);
  assert.throws(() => parseInvoice({ ...base, payout: { asset: "usdt-tron", address: W } }), /Tron address/);
  assert.throws(() => parseInvoice({ ...base, webhook_url: "https://shop.example/hook" }), /webhook_secret/);
  assert.throws(() => parseInvoice({ ...base, webhook_url: "https://shop.example/hook", webhook_secret: "short" }), /webhook_secret/);
  assert.ok(parseInvoice({ ...base, webhook_url: "https://shop.example/?wc-api=tensorust_pay", webhook_secret: "x".repeat(32) }).webhook_url);
  assert.throws(() => parseInvoice({ ...base, expires_in_minutes: 5 }), /expires_in_minutes/);
  assert.throws(() => parseInvoice({ ...base, description: "a\u0000b" }), /control characters/);
});

test("URLs: http(s) only, no credentials, no private hosts unless allowed", () => {
  assert.equal(checkUrl("https://shop.example/x?y=1", "u"), "https://shop.example/x?y=1");
  for (const bad of ["ftp://shop.example/", "javascript:alert(1)", "https://u:p@shop.example/", "http://localhost/x", "http://127.0.0.1/", "http://10.0.0.5/", "http://192.168.1.2/", "http://169.254.169.254/", "http://[::1]/", "http://intranet/"]) {
    assert.throws(() => checkUrl(bad, "u"), undefined, bad);
  }
  assert.equal(checkUrl("http://localhost:8080/?wc-api=tensorust_pay", "u", { allowPrivate: true }), "http://localhost:8080/?wc-api=tensorust_pay");
});

test("payout amounts: stablecoins 1:1, others at the live price, BNB Chain stables at 18 decimals", () => {
  const usd = fiatToUsdMicros(4999n, "USD");
  assert.equal(usd, 49_990_000n);
  assert.equal(payoutUnits(usd, "usdc-base"), 49_990_000n);
  assert.equal(payoutUnits(usd, "usdt-bsc"), 49_990_000_000_000_000_000n);
  assert.equal(payoutUnits(100_000_000n, "btc-bitcoin", 100_000), 100_000n, "$100 at $100k/BTC = 0.001 BTC");
  assert.equal(payoutUnits(50_000_000n, "eth-base", 2500), 20_000_000_000_000_000n, "$50 at $2,500 = 0.02 ETH");
  assert.throws(() => payoutUnits(usd, "sol-solana", null), /no live price/);
  assert.equal(fiatToUsdMicros(10000n, "EUR", 1.08), 108_000_000n, "€100 at 1.08 = $108");
  assert.throws(() => fiatToUsdMicros(100n, "EUR", 0), /exchange rate/);
});

test("decimal helpers round-trip", () => {
  assert.equal(decimalUnits("0.5", 6), 500000n);
  assert.equal(formatUnits(500000n, 6), "0.5");
  assert.equal(formatUnits(49_990_000n, 6), "49.99");
  assert.equal(formatUnits(1_000_000_000n, 9), "1");
});

test("webhook signatures verify, and fail on any change, wrong secret or stale timestamp", () => {
  const secret = "s".repeat(32);
  const body = JSON.stringify({ type: "invoice.paid", invoice: { id: "inv_x" } });
  const h = signWebhook(secret, body, 1_800_000_000);
  assert.match(h, /^t=1800000000,v1=[0-9a-f]{64}$/);
  assert.ok(verifyWebhook(secret, body, h, { now: 1_800_000_100 }));
  assert.ok(!verifyWebhook(secret, body + " ", h, { now: 1_800_000_100 }));
  assert.ok(!verifyWebhook("t".repeat(32), body, h, { now: 1_800_000_100 }));
  assert.ok(!verifyWebhook(secret, body, h, { now: 1_800_000_000 + 86400 * 2 }));
  assert.ok(!verifyWebhook(secret, body, "garbage", { now: 1_800_000_100 }));
});

test("refunds go to the sender on EVM, Bitcoin and Solana; Tron needs a refund address", () => {
  assert.equal(refundFor("usdc-arbitrum"), SENDER_REFUND.evm);
  assert.equal(refundFor("btc-bitcoin", ""), SENDER_REFUND.bitcoin);
  assert.equal(refundFor("sol-solana"), SENDER_REFUND.solana);
  assert.throws(() => refundFor("usdt-tron"), /refund_to/);
  assert.equal(refundFor("usdt-tron", "TLsV52sRDL79HXGGm9yzwKibb6BeruhUzy"), "TLsV52sRDL79HXGGm9yzwKibb6BeruhUzy");
  assert.equal(refundFor("eth-base", W.toUpperCase().replace("0X", "0x")), W);
});

test("payment URIs: BIP21, Solana Pay, plain address elsewhere", () => {
  assert.equal(paymentUri("btc-bitcoin", "bc1qxyz", 110867n), "bitcoin:bc1qxyz?amount=0.00110867");
  assert.equal(paymentUri("usdc-solana", "Dep1", 25_264_211n), "solana:Dep1?amount=25.264211&spl-token=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
  assert.equal(paymentUri("sol-solana", "Dep2", 818_493_245n), "solana:Dep2?amount=0.818493245");
  assert.equal(paymentUri("usdt-tron", "TDep", 1n), "TDep");
  assert.equal(paymentUri("eth-base", W, 1n), W);
});

test("public invoice and webhook body never carry the webhook secret; the fee is stated", () => {
  const inv = { id: newInvoiceId(), status: "paid", fiat_amount: "49.99", currency: "USD", usd: "49.99", payout_asset: "usdc-base", payout_address: W, payout_amount: "49990000",
    webhook_url: "https://shop.example/h", webhook_secret: "secret-secret-secret", expires_at: new Date(), created_at: new Date(), paid_at: new Date(), out_tx: "0xabc" };
  assert.ok(isInvoiceId(inv.id), inv.id);
  const pub = JSON.stringify(webhookEvent(inv));
  assert.ok(!pub.includes("secret-secret-secret") && !pub.includes("shop.example/h"));
  const p = publicInvoice(inv);
  assert.equal(p.payout.amount_formatted, "49.99");
  assert.equal(p.fee.bps, FEE_BPS);
  assert.equal(p.payment.out_tx, "0xabc");
  assert.match(p.pay_url, /\/pay\/inv_/);
});

test("stores: keys, Authorization header, registration checks, and what the owner sees", () => {
  const key = newApiKey();
  assert.match(key, /^tpk_[A-Za-z0-9]{40}$/);
  assert.match(newWebhookSecret(), /^whsec_[A-Za-z0-9]{40}$/);
  assert.ok(isStoreId(newStoreId()));
  assert.notEqual(newApiKey(), key);
  assert.equal(bearerKey(`Bearer ${key}`), key);
  assert.equal(bearerKey(`bearer  ${key}`), key);
  assert.equal(bearerKey(""), null);
  assert.equal(bearerKey(undefined), null);
  assert.throws(() => bearerKey("Basic abc"), (e) => e.status === 401);
  assert.throws(() => bearerKey("Bearer tpk_short"), (e) => e.status === 401);
  assert.equal(apiKeyHash("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  const s = parseStore({ name: " Shop ", payout: { asset: "USDT-TRON", address: "TLsV52sRDL79HXGGm9yzwKibb6BeruhUzy" }, webhook_url: "https://shop.example/hook" });
  assert.deepEqual(s, { name: "Shop", payout_asset: "usdt-tron", payout_address: "TLsV52sRDL79HXGGm9yzwKibb6BeruhUzy", webhook_url: "https://shop.example/hook", partner: null });
  assert.throws(() => parseStore({ payout: { asset: "usdc-base", address: W } }), /name is required/);
  assert.throws(() => parseStore({ name: "x", payout: { asset: "usdc-base", address: "TLsV52sRDL79HXGGm9yzwKibb6BeruhUzy" } }), /payout.address/);
  assert.throws(() => parseStore({ name: "x", payout: { asset: "usdc-base", address: W }, webhook_url: "http://10.0.0.2/h" }), /public host/);
  const pub = JSON.stringify(publicStore({ id: "st_x", name: "Shop", api_key_sha256: "h".repeat(64), webhook_secret: "whsec_zzz", payout_asset: "usdc-base", payout_address: W, created_at: new Date() }));
  assert.ok(!pub.includes("whsec_zzz") && !pub.includes("h".repeat(64)));
});

test("invoices for a store: payout, webhook URL, name and partner default to the store; the store's secret signs", () => {
  const store = { id: "st_abc", name: "Shop", payout_asset: "usdt-tron", payout_address: "TLsV52sRDL79HXGGm9yzwKibb6BeruhUzy", webhook_url: "https://shop.example/hook", webhook_secret: "whsec_" + "a".repeat(40), partner: "hyperswitch" };
  const p = parseInvoice({ amount: "10" }, { store });
  assert.equal(p.payout_asset, "usdt-tron");
  assert.equal(p.payout_address, store.payout_address);
  assert.equal(p.webhook_url, store.webhook_url);
  assert.equal(p.webhook_secret, store.webhook_secret);
  assert.equal(p.merchant_name, "Shop");
  assert.equal(p.partner, "hyperswitch");
  assert.equal(p.store_id, "st_abc");
  const q = parseInvoice({ amount: "10", payout: { asset: "usdc-base", address: W }, webhook_url: "https://other.example/h", webhook_secret: "ignored-ignored-ignored", merchant_name: "Shop EU", partner: "invoiceninja" }, { store });
  assert.equal(q.payout_asset, "usdc-base");
  assert.equal(q.webhook_url, "https://other.example/h");
  assert.equal(q.webhook_secret, store.webhook_secret, "a store's webhooks are always signed with its own secret");
  assert.equal(q.merchant_name, "Shop EU");
  assert.equal(q.partner, "invoiceninja");
  assert.equal(parseInvoice({ amount: "10", ...base }).store_id, null);
  assert.equal(publicInvoice({ id: "inv_x", status: "open", store_id: "st_abc", payout_asset: "usdc-base", payout_amount: "1", expires_at: new Date(), created_at: new Date() }).store, "st_abc");
});

test("private hosts: webhook URLs are dropped with a warning, return and cancel links are kept", () => {
  const p = parseInvoice({ ...base, webhook_url: "http://localhost:8080/webhooks/merchant_1/mca_1", webhook_secret: "x".repeat(32), return_url: "http://localhost:8080/payments/pay_1/redirect", cancel_url: "http://127.0.0.1:3000/cart" });
  assert.equal(p.webhook_url, null);
  assert.match(p.warnings[0], /not reachable from the internet/);
  assert.equal(p.return_url, "http://localhost:8080/payments/pay_1/redirect");
  assert.equal(p.cancel_url, "http://127.0.0.1:3000/cart");
  assert.deepEqual(parseInvoice({ ...base, webhook_url: "https://shop.example/hook", webhook_secret: "x".repeat(32) }).warnings, []);
  assert.equal(parseInvoice({ ...base, webhook_url: "http://localhost/h", webhook_secret: "x".repeat(32) }, { allowPrivate: true }).webhook_url, "http://localhost/h");
  assert.throws(() => parseInvoice({ ...base, webhook_url: "ftp://shop.example/h", webhook_secret: "x".repeat(32) }), /http/);
  for (const h of ["localhost", "10.1.2.3", "192.168.0.1", "[::1]", "intranet", "172.16.0.1"]) assert.ok(isPrivateHost(h), h);
  for (const h of ["shop.example", "8.8.8.8", "172.32.0.1"]) assert.ok(!isPrivateHost(h), h);
});
