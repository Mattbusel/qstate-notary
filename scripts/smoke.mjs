// End-to-end check of core/notary.mjs against the built WASM: notarize, batch, verify, tamper, timing.
import { randomBytes, createHash } from "node:crypto";
import * as n from "../core/notary.mjs";

const t0 = performance.now();
const key = n.notaryKey(randomBytes(32).toString("hex"));
const t1 = performance.now();
console.log("suite", key.suite, "|", key.suite_name, "| pk bytes", key.public_key.length, "| keygen ms", (t1 - t0).toFixed(0));

const h = createHash("sha256").update("hello qstate").digest("hex");
const s0 = performance.now();
const r = n.notarize(key, { hash: h, hash_alg: "sha256", context: "smoke test" }, "https://example.test");
const s1 = performance.now();
console.log("single sign ms", (s1 - s0).toFixed(0), "| sig bytes", r.signature_bytes, "| receipt json bytes", JSON.stringify(r).length);
const v = n.verifyReceipt(r, key.public_key, { hash: h });
const v1 = performance.now();
console.log("verify ms", (v1 - s1).toFixed(0), JSON.stringify({ valid: v.valid, sig: v.signature, fields: v.fields_match }));
if (!v.valid) throw new Error("single receipt did not verify");

const bad = { ...r, hash: "00".repeat(32) };
if (n.verifyReceipt(bad, key.public_key).valid) throw new Error("edited field verified");
const badMsg = { ...r, message: r.message.replace("context=smoke test", "context=smoke tesT") };
if (n.verifyReceipt(badMsg, key.public_key).valid) throw new Error("edited message verified");
const other = n.notaryKey(randomBytes(32).toString("hex"));
if (n.verifyReceipt(r, other.public_key).valid) throw new Error("wrong key verified");

for (const size of [1, 2, 3, 7, 8, 37, 1000]) {
  const hs = Array.from({ length: size }, (_, i) => createHash("sha256").update(`item ${i}`).digest("hex"));
  const b0 = performance.now();
  const { receipt, items } = n.notarizeBatch(key, { hashes: hs, context: `batch ${size}` });
  const b1 = performance.now();
  // root must equal the reference recursive definition
  if (n.merkleRoot(hs.map((x) => Buffer.from(x, "hex"))).toString("hex") !== receipt.root) throw new Error("root mismatch");
  for (const it of items) {
    if (n.auditPath(it.index, hs.map((x) => Buffer.from(x, "hex"))).map((b) => b.toString("hex")).join() !== it.audit_path.join()) throw new Error("path mismatch");
    const ok = n.verifyReceipt(receipt, key.public_key, it);
    if (!ok.valid) throw new Error(`batch ${size} item ${it.index} failed: ${JSON.stringify(ok)}`);
  }
  if (size > 1) {
    const it = { ...items[0], hash: items[1].hash };
    if (n.verifyReceipt(receipt, key.public_key, it).valid) throw new Error("wrong leaf verified");
  }
  console.log(`batch ${size}: sign ms ${(b1 - b0).toFixed(0)}, all ${size} inclusion proofs verified`);
}

const gen = n.verifySignature({ public_key: key.public_key_hex, message: r.message, context: n.FIPS_CONTEXT, signature: r.signature });
if (!gen.valid) throw new Error("generic verify failed");
console.log("generic verify", JSON.stringify(gen));
console.log("canonical", n.canonicalJson({ b: [1, { z: 1, a: "x" }], a: null }));
console.log("suites", n.qstate().list_suites().split("\n").length);
// Fixtures for the Rust offline verifier (verify/), checked by CI.
import("node:fs").then(({ mkdirSync, writeFileSync }) => {
  mkdirSync("fixtures", { recursive: true });
  writeFileSync("fixtures/pk.hex", key.public_key_hex);
  writeFileSync("fixtures/single.json", JSON.stringify(r));
  writeFileSync("fixtures/tampered.json", JSON.stringify(badMsg));
  const hs = Array.from({ length: 37 }, (_, i) => createHash("sha256").update(`fixture ${i}`).digest("hex"));
  const b = n.notarizeBatch(key, { hashes: hs, context: "fixture batch" });
  writeFileSync("fixtures/batch.json", JSON.stringify(b));
  writeFileSync("fixtures/item.json", JSON.stringify(b.items[21]));
  writeFileSync("fixtures/item-wrong.json", JSON.stringify({ ...b.items[21], index: 20 }));
  console.log("fixtures written; single hash", h);
  console.log("SMOKE OK");
});
