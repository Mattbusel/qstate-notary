// Unit tests for the partner revenue share and deposit-address requests (no network, no database).
import { test } from "node:test";
import assert from "node:assert/strict";
import { MAX_PARTNER_BPS, feeShare, kyberFee, partners, relayAppFees, resolvePartner, splitFor } from "../lib/swap/partners.js";
import { RELAY_BTC, parseDeposit, relayDepositBody } from "../lib/swap/deposit-core.js";
import { FEE_BPS, RECIPIENT } from "../lib/swap/config.js";

const W = "0x1111111111111111111111111111111111111111";
const env = (o) => ({ QSWAP_PARTNERS: JSON.stringify(o) });

test("a partner gets at most half of the fee", () => {
  assert.equal(MAX_PARTNER_BPS, Math.floor(FEE_BPS / 2));
  assert.throws(() => partners(env({ big: { share_bps: MAX_PARTNER_BPS + 1, evm: W } })), /share_bps/);
  assert.throws(() => partners(env({ "Bad Id": { share_bps: 10 } })), /partner id/);
  assert.throws(() => partners(env({ x1: { share_bps: 10, evm: "0x12" } })), /evm/);
  const list = partners(env({ acme: { name: "Acme", share_bps: 42, evm: W.toUpperCase().replace("0X", "0x") } }));
  assert.equal(list.acme.evm, W);
  assert.ok(list.shkeeper, "built-in partners stay listed");
});

test("split: on-chain for KyberSwap and Relay when the partner has a wallet, ledger otherwise", () => {
  const list = partners(env({ acme: { share_bps: 42, evm: W }, nowallet: { share_bps: 42 } }));
  const s = splitFor(list.acme, "kyberswap");
  assert.deepEqual(s, { partner: "acme", tensorust_bps: FEE_BPS - 42, partner_bps: 42, paid: "onchain" });
  assert.equal(s.tensorust_bps + s.partner_bps, FEE_BPS, "the user pays the fee once");
  assert.equal(splitFor(list.acme, "relay").paid, "onchain");
  assert.equal(splitFor(list.acme, "0x").paid, "ledger");
  assert.equal(splitFor(list.acme, "jupiter").paid, "ledger");
  assert.equal(splitFor(list.nowallet, "kyberswap").paid, "ledger");
  assert.deepEqual(splitFor(null, "kyberswap"), { partner: null, tensorust_bps: FEE_BPS, partner_bps: 0, paid: null });
  assert.equal(splitFor(list.acme, "cow", 50).partner_bps, 25, "never more than half of a smaller fee");
});

test("KyberSwap and Relay fee parameters carry both recipients", () => {
  const list = partners(env({ acme: { share_bps: 42, evm: W } }));
  const p = list.acme;
  assert.deepEqual(kyberFee(splitFor(p, "kyberswap"), FEE_BPS, p), { feeAmount: `${FEE_BPS - 42},42`, feeReceiver: `${RECIPIENT.evm},${W}` });
  assert.deepEqual(kyberFee(splitFor(null, "kyberswap")), { feeAmount: String(FEE_BPS), feeReceiver: RECIPIENT.evm });
  assert.deepEqual(relayAppFees(splitFor(p, "relay"), FEE_BPS, p), [{ recipient: RECIPIENT.ops, fee: String(FEE_BPS - 42) }, { recipient: W, fee: "42" }]);
  assert.deepEqual(relayAppFees(null), [{ recipient: RECIPIENT.ops, fee: String(FEE_BPS) }]);
  assert.match(feeShare(splitFor(p, "0x"), p, "0x").how, /ledger|\/api\/swap\/partners/);
});

test("unknown partner ids do not break a quote", () => {
  const warnings = [];
  assert.equal(resolvePartner("nobody", warnings, partners(env({}))), null);
  assert.match(warnings[0], /not registered/);
  assert.equal(resolvePartner(undefined, warnings), null);
});

test("deposit: BTC to USDT on Arbitrum, reusable conversion address", () => {
  const d = parseDeposit({ chain: "bitcoin", sell_token: "BTC", dest_chain: "arbitrum", buy_token: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", recipient: W, refund_to: "bc1q0c0hu8cqzy3rx3z4vemc3xd2h0xdmmhlllq3n4", sell_amount: "1000000" });
  const b = relayDepositBody(d);
  assert.equal(b.originChainId, 8253038);
  assert.equal(b.originCurrency, RELAY_BTC);
  assert.equal(b.destinationChainId, 42161);
  assert.equal(b.tradeType, "EXACT_INPUT");
  assert.equal(b.strict, false);
  assert.equal(b.useDepositAddress, true);
  assert.equal(b.user, "bc1q0c0hu8cqzy3rx3z4vemc3xd2h0xdmmhlllq3n4");
  assert.deepEqual(b.appFees, [{ recipient: RECIPIENT.ops, fee: String(FEE_BPS) }]);
});

test("deposit: invoice (exact output) is single-use and EXACT_OUTPUT", () => {
  const d = parseDeposit({ chain: "base", sell_token: "native", buy_token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", recipient: W, refund_to: W, buy_amount: "25000000" });
  const b = relayDepositBody(d);
  assert.equal(b.tradeType, "EXACT_OUTPUT");
  assert.equal(b.strict, true);
  assert.equal(b.amount, "25000000");
  assert.equal(b.originCurrency, "0x0000000000000000000000000000000000000000");
  assert.equal(b.destinationChainId, 8453);
});

test("deposit: input checks", () => {
  const base = { chain: "base", sell_token: "native", buy_token: "native", recipient: W, refund_to: W, sell_amount: "1" };
  assert.throws(() => parseDeposit(base), /same/);
  assert.throws(() => parseDeposit({ ...base, buy_token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", refund_to: "nope" }), /refund_to/);
  assert.throws(() => parseDeposit({ ...base, chain: "bitcoin", sell_token: "BTC", dest_chain: "base", buy_token: "native", refund_to: W }), /refund_to must be a Bitcoin address/);
  assert.throws(() => parseDeposit({ ...base, buy_token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", sell_amount: undefined }), /sell_amount/);
});

test("deposit: USDT on Tron to USDT on Arbitrum", () => {
  const d = parseDeposit({ chain: "tron", sell_token: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", dest_chain: "arbitrum", buy_token: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", recipient: W, refund_to: "TMU5sNt14d6B6nX3wuJs9rCKHLcKbHU9No", sell_amount: "100000000", partner: "shkeeper" });
  const b = relayDepositBody(d);
  assert.equal(b.originChainId, 728126428);
  assert.equal(b.originCurrency, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t");
  assert.equal(relayDepositBody(parseDeposit({ chain: "trx", sell_token: "TRX", dest_chain: "arbitrum", buy_token: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", recipient: W, refund_to: "TMU5sNt14d6B6nX3wuJs9rCKHLcKbHU9No", sell_amount: "1" })).originCurrency, "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb");
  // SHKeeper has no wallet registered yet, so its share is owed from the ledger, not split by Relay.
  assert.deepEqual(b.appFees, [{ recipient: RECIPIENT.ops, fee: String(FEE_BPS) }]);
  assert.equal(d.split.paid, "ledger");
  assert.throws(() => parseDeposit({ chain: "tron", sell_token: "TRX", dest_chain: "arbitrum", buy_token: "native", recipient: W, refund_to: W, sell_amount: "1" }), /Tron address/);
});
