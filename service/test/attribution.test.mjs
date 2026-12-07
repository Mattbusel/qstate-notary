// Unit tests for the Base Builder Code (ERC-8021) suffix (no network).
import { test } from "node:test";
import assert from "node:assert/strict";
import { BUILDER_CODE, attributionInfo, dataSuffix, withBuilderCode } from "../lib/swap/attribution.js";

const MARKER = "80218021802180218021802180218021";
const tx = { chainId: 8453, from: "0x1111111111111111111111111111111111111111", to: "0x6131B5fae19EA4f9D964eAc0408E4408b66337b5", data: "0xe21fd0e9" + "00".repeat(64), value: "0", gas: "200000" };

test("suffix matches ox's Attribution.toDataSuffix vector", () => {
  // ox docs: toDataSuffix({codes: ['baseapp', 'morpho']}) = 0x626173656170702c6d6f7270686f0e0080218021802180218021802180218021
  assert.equal(dataSuffix(["baseapp", "morpho"]), "626173656170702c6d6f7270686f0e00" + MARKER);
  assert.equal(dataSuffix(["bc_lcib7n7a"]), "62635f6c636962376e37610b00" + MARKER);
});

test("appended on Base for call-style sources only", () => {
  assert.equal(BUILDER_CODE, "bc_lcib7n7a");
  for (const src of ["0x", "kyberswap", "velora", "lifi", "debridge"]) {
    const t = withBuilderCode("base", src, tx);
    assert.ok(t.data.endsWith(dataSuffix([BUILDER_CODE])), src);
    assert.ok(t.data.startsWith(tx.data), "original calldata untouched");
    assert.ok(BigInt(t.gas) > BigInt(tx.gas), "gas limit padded");
    assert.ok(attributionInfo("base", src, tx));
  }
  for (const src of ["relay", "cow", "thorchain", "jupiter"]) assert.equal(withBuilderCode("base", src, tx), tx, src);
  assert.equal(withBuilderCode("arbitrum", "kyberswap", tx), tx, "Base only");
  assert.equal(attributionInfo("arbitrum", "kyberswap", tx), null);
});

test("idempotent and tolerant of missing fields", () => {
  const once = withBuilderCode("base", "0x", tx);
  assert.equal(withBuilderCode("base", "0x", once), once);
  const noGas = withBuilderCode("base", "0x", { ...tx, gas: undefined });
  assert.equal(noGas.gas, undefined);
  assert.equal(withBuilderCode("base", "0x", null), null);
  assert.equal(withBuilderCode("base", "0x", { ...tx, data: "not hex" }).data, "not hex");
});
