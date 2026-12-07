#!/usr/bin/env node
// Offline approver tool for qstate swap spending policies. Keys never leave this machine.
//
//   node scripts/qswap-approver.mjs keygen approver1.seed          # new 32-byte seed file + prints public key / fingerprint
//   node scripts/qswap-approver.mjs pubkey approver1.seed          # public key (hex) and fingerprint
//   node scripts/qswap-approver.mjs sign approver1.seed message.txt # {fingerprint, signature} for a policy or approval message
//   node scripts/qswap-approver.mjs sign approver1.seed - < message.txt
//
// Signing is qstate::hybrid::sign (crates.io qstate 0.1.0 compiled to WASM): ML-DSA-87 (FIPS 204) and SLH-DSA (FIPS 205)
// over the message under the FIPS context "tensorust.qstate-swap.v1". Default suite mldsa87+slh-shake-256f; pass
// --suite mldsa87+slh-shake-128f (or another mldsa87+slh-* suite) for smaller, faster signatures.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { randomBytes } from "node:crypto";
import * as q from "../core/pkg/qstate_notary_wasm.js";

q.initSync({ module: readFileSync(new URL("../core/pkg/qstate_notary_wasm_bg.wasm", import.meta.url)) });
const CONTEXT = "tensorust.qstate-swap.v1";
const args = process.argv.slice(2);
const si = args.indexOf("--suite");
const suite = si >= 0 ? args.splice(si, 2)[1] : "mldsa87+slh-shake-256f";
if (!/^mldsa87\+slh-/.test(suite)) { console.error("qstate swap approvers use hybrid ML-DSA-87 + SLH-DSA suites (mldsa87+slh-*)"); process.exit(2); }
const [cmd, seedFile, msgFile] = args;
const hex = (b) => Buffer.from(b).toString("hex");
const readSeed = (f) => {
  const s = readFileSync(f, "utf8").trim();
  if (!/^[0-9a-f]{64}$/i.test(s)) throw new Error(`${f} must hold a 32-byte seed as 64 hex characters`);
  return Buffer.from(s, "hex");
};
const pub = (seed) => { const pk = q.public_key(seed, suite); return { suite: q.public_key_suite(pk), fingerprint: hex(q.fingerprint(pk)), public_key: hex(pk) }; };

if (cmd === "keygen" && seedFile) {
  if (existsSync(seedFile)) { console.error(`${seedFile} exists; refusing to overwrite a key`); process.exit(2); }
  const seed = randomBytes(32);
  writeFileSync(seedFile, hex(seed) + "\n", { mode: 0o600 });
  console.log(JSON.stringify({ seed_file: seedFile, ...pub(seed) }, null, 1));
} else if (cmd === "pubkey" && seedFile) {
  console.log(JSON.stringify(pub(readSeed(seedFile)), null, 1));
} else if (cmd === "sign" && seedFile && msgFile) {
  const message = msgFile === "-" ? readFileSync(0, "utf8") : readFileSync(msgFile, "utf8");
  const seed = readSeed(seedFile);
  const m = message.replace(/\r\n/g, "\n").replace(/\n$/, "");
  const sig = q.sign(seed, suite, new TextEncoder().encode(m), new TextEncoder().encode(CONTEXT));
  console.log(JSON.stringify({ fingerprint: pub(seed).fingerprint, signature: Buffer.from(sig).toString("base64") }));
} else {
  console.error("usage: qswap-approver.mjs keygen|pubkey <seed-file> | sign <seed-file> <message-file|->  [--suite mldsa87+slh-...]");
  process.exit(2);
}
