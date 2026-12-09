// qstate notary core: receipt format, RFC 9162 Merkle batches, verification.
// All signing and signature verification is the qstate crate (crates.io 0.1.0) compiled to WASM (../wasm).
// Shared by the HTTP/MCP service (Vercel) and the Apify Actors; keep the copies identical (scripts/sync-core.mjs).
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import * as q from "./pkg/qstate_notary_wasm.js";

let ready = false;
export function qstate() {
  if (!ready) {
    q.initSync({ module: readFileSync(new URL("./pkg/qstate_notary_wasm_bg.wasm", import.meta.url)) });
    ready = true;
  }
  return q;
}

export const RECEIPT_FORMAT = "qstate-notary/v1";
// FIPS 204/205 context string passed to both ML-DSA and SLH-DSA by qstate::hybrid::sign / verify.
export const FIPS_CONTEXT = "tensorust.qstate-notary.v1";
export const MERKLE = "rfc9162-sha256";
export const MAX_BATCH = 1000;
export const MAX_CONTEXT = 256;
// Digest algorithms a caller may declare, with their output length in bytes. The notary signs the digest bytes it is
// given; it does not see the document.
export const HASH_ALGS = {
  sha256: 32, "sha3-256": 32, "blake2s-256": 32, blake3: 32, "sha512-256": 32,
  sha384: 48, "sha3-384": 48,
  sha512: 64, "sha3-512": 64, "blake2b-512": 64,
};

const enc = new TextEncoder();
const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (s) => Buffer.from(s, "hex");
const sha256 = (...parts) => { const h = createHash("sha256"); for (const p of parts) h.update(p); return h.digest(); };

export class InputError extends Error {}

// ------------------------------------------------------------------ keys

let keyCache = null;
/** The notary key from a 32-byte seed (hex). Never returns the seed. */
export function notaryKey(seedHex) {
  if (keyCache && keyCache.seedHex === seedHex) return keyCache.key;
  if (!/^[0-9a-fA-F]{64}$/.test(seedHex ?? "")) throw new Error("notary seed missing or not 32 bytes of hex");
  const w = qstate();
  const seed = unhex(seedHex);
  const pk = w.public_key(seed, "");
  const fp = w.fingerprint(pk);
  const key = {
    seed,
    public_key: Buffer.from(pk),
    public_key_hex: hex(pk),
    fingerprint: hex(fp),
    suite: w.public_key_suite(pk),
    suite_name: w.suite_name(w.public_key_suite(pk)),
  };
  keyCache = { seedHex, key };
  return key;
}

export function publicKeyDoc(key, base) {
  return {
    issuer: "Tensorust LLC qstate notary",
    suite: key.suite,
    suite_name: key.suite_name,
    fingerprint: key.fingerprint,
    public_key_hex: key.public_key_hex,
    public_key_bytes: key.public_key.length,
    encoding: "qstate HybridPublicKey::to_bytes (version byte, suite code, ML-DSA-87 verifying key 2592 bytes, SLH-DSA-SHAKE-256f verifying key 64 bytes)",
    fips_context: FIPS_CONTEXT,
    receipt_format: RECEIPT_FORMAT,
    library: { crate: "qstate", version: "0.1.0", crates_io: "https://crates.io/crates/qstate", source: "https://github.com/Mattbusel/qstate", status: "experimental research software, not audited" },
    ...(base ? { url: `${base}/api/key` } : {}),
  };
}

// ------------------------------------------------------------------ input checks

export function checkAlg(alg) {
  const a = String(alg ?? "sha256").trim().toLowerCase();
  if (!(a in HASH_ALGS)) throw new InputError(`hash_alg must be one of: ${Object.keys(HASH_ALGS).join(", ")}`);
  return a;
}

export function checkHash(h, alg) {
  const s = String(h ?? "").trim().toLowerCase().replace(/^0x/, "");
  const n = HASH_ALGS[alg];
  if (!new RegExp(`^[0-9a-f]{${n * 2}}$`).test(s)) throw new InputError(`hash must be ${n * 2} hex characters (a ${alg} digest of your data)`);
  return s;
}

export function checkContext(c) {
  const s = c == null ? "" : String(c);
  if (s.length > MAX_CONTEXT) throw new InputError(`context is at most ${MAX_CONTEXT} characters`);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(s)) throw new InputError("context may not contain control characters or newlines");
  return s;
}

// ------------------------------------------------------------------ Merkle tree (RFC 9162 section 2.1, SHA-256)

const leafHash = (d) => sha256(Buffer.from([0]), d);
const nodeHash = (l, r) => sha256(Buffer.from([1]), l, r);
const split = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; }; // largest power of two smaller than n

/** MTH(D[n]) over leaf byte strings. */
export function merkleRoot(leaves) {
  if (leaves.length === 0) return sha256();
  if (leaves.length === 1) return leafHash(leaves[0]);
  const k = split(leaves.length);
  return nodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

/** PATH(m, D[n]): the audit path for leaf m, bottom-up. */
export function auditPath(m, leaves) {
  if (leaves.length <= 1) return [];
  const k = split(leaves.length);
  if (m < k) return [...auditPath(m, leaves.slice(0, k)), merkleRoot(leaves.slice(k))];
  return [...auditPath(m - k, leaves.slice(k)), merkleRoot(leaves.slice(0, k))];
}

/** Build the tree once: root plus every leaf's audit path, O(n log n). */
export function merkleAll(leaves) {
  const n = leaves.length;
  const paths = Array.from({ length: n }, () => []);
  const rec = (lo, hi) => {
    if (hi - lo === 1) return leafHash(leaves[lo]);
    const k = split(hi - lo);
    const l = rec(lo, lo + k), r = rec(lo + k, hi);
    for (let i = lo; i < lo + k; i++) paths[i].push(r);
    for (let i = lo + k; i < hi; i++) paths[i].push(l);
    return nodeHash(l, r);
  };
  if (n === 0) return { root: sha256(), paths };
  return { root: rec(0, n), paths };
}

/** RFC 9162 section 2.1.3.2: verify an inclusion proof. */
export function verifyInclusion(leafBytes, index, size, path, rootBytes) {
  if (!(Number.isInteger(index) && Number.isInteger(size)) || index < 0 || index >= size) return false;
  let fn = index, sn = size - 1;
  let r = leafHash(leafBytes);
  for (const p of path) {
    const pb = Buffer.isBuffer(p) ? p : unhex(p);
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = nodeHash(pb, r);
      if ((fn & 1) === 0) while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else {
      r = nodeHash(r, pb);
    }
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && r.equals(Buffer.isBuffer(rootBytes) ? rootBytes : unhex(rootBytes));
}

// ------------------------------------------------------------------ receipts

/** The exact bytes that are signed: fixed field order, one "key=value" per line, LF, no trailing newline. */
export function canonicalMessage(fields) {
  const order = fields.type === "batch"
    ? ["type", "hash_alg", "merkle", "count", "root", "context", "time", "nonce", "key"]
    : ["type", "hash_alg", "hash", "context", "time", "nonce", "key"];
  return [RECEIPT_FORMAT, ...order.map((k) => `${k}=${fields[k] ?? ""}`)].join("\n");
}

export function parseMessage(msg) {
  const lines = String(msg).split("\n");
  if (lines[0] !== RECEIPT_FORMAT) return null;
  const f = {};
  for (const l of lines.slice(1)) {
    const i = l.indexOf("=");
    if (i < 1) return null;
    f[l.slice(0, i)] = l.slice(i + 1);
  }
  return f;
}

function signFields(key, fields) {
  const message = canonicalMessage(fields);
  const sig = qstate().sign(key.seed, "", enc.encode(message), enc.encode(FIPS_CONTEXT));
  return { message, signature: Buffer.from(sig).toString("base64"), signature_bytes: sig.length };
}

function stamp() {
  return { time: new Date().toISOString(), nonce: randomBytes(16).toString("hex") };
}

function receiptEnvelope(key, fields, signed, base) {
  return {
    receipt_format: RECEIPT_FORMAT,
    ...fields,
    suite: key.suite,
    issuer: "Tensorust LLC qstate notary",
    public_key_fingerprint: key.fingerprint,
    ...(base ? { public_key_url: `${base}/api/key` } : {}),
    fips_context: FIPS_CONTEXT,
    message: signed.message,
    signature: signed.signature,
    signature_bytes: signed.signature_bytes,
    note: "time is the notary's clock (UTC) at signing, attested by this signature; it is not an RFC 3161 token or a blockchain anchor. qstate is experimental research software, not audited.",
  };
}

/** One digest, one hybrid signature. */
export function notarize(key, { hash, hash_alg, context }, base) {
  const alg = checkAlg(hash_alg);
  const h = checkHash(hash, alg);
  const ctx = checkContext(context);
  const fields = { type: "single", hash_alg: alg, hash: h, context: ctx, ...stamp(), key: key.fingerprint };
  return receiptEnvelope(key, fields, signFields(key, fields), base);
}

/** Up to MAX_BATCH digests, one hybrid signature over their RFC 9162 Merkle root, one inclusion proof per digest. */
export function notarizeBatch(key, { hashes, hash_alg, context }, base, max = MAX_BATCH) {
  const alg = checkAlg(hash_alg);
  if (!Array.isArray(hashes) || hashes.length === 0) throw new InputError("hashes must be a non-empty array of hex digests");
  if (hashes.length > max) throw new InputError(`at most ${max} hashes per batch`);
  const hs = hashes.map((h, i) => { try { return checkHash(h, alg); } catch (e) { throw new InputError(`hashes[${i}]: ${e.message}`); } });
  const ctx = checkContext(context);
  const leaves = hs.map(unhex);
  const { root, paths } = merkleAll(leaves);
  const fields = { type: "batch", hash_alg: alg, merkle: MERKLE, count: String(hs.length), root: hex(root), context: ctx, ...stamp(), key: key.fingerprint };
  const receipt = receiptEnvelope(key, fields, signFields(key, fields), base);
  const items = hs.map((h, i) => ({ index: i, hash: h, audit_path: paths[i].map(hex) }));
  return { receipt, items };
}

const FIELD_CHECK = ["type", "hash_alg", "hash", "merkle", "count", "root", "context", "time", "nonce"];

/**
 * Verify a receipt. publicKey: Buffer of the encoded qstate public key the caller trusts (normally the notary's).
 * Optional item {hash, index, audit_path} for a batch receipt checks that digest's inclusion.
 */
export function verifyReceipt(receipt, publicKey, item) {
  const w = qstate();
  const out = { valid: false, signature: { ml_dsa: false, slh_dsa: false }, fields_match: false };
  if (!receipt || typeof receipt !== "object" || typeof receipt.message !== "string" || typeof receipt.signature !== "string") {
    return { ...out, error: "receipt must be an object with message and signature (as returned by notarize)" };
  }
  const f = parseMessage(receipt.message);
  if (!f) return { ...out, error: `message is not a ${RECEIPT_FORMAT} message` };
  let sigBytes;
  try { sigBytes = Buffer.from(receipt.signature, "base64"); } catch { return { ...out, error: "signature is not base64" }; }
  let bits;
  try { bits = w.verify(publicKey, enc.encode(receipt.message), enc.encode(FIPS_CONTEXT), sigBytes); }
  catch (e) { return { ...out, error: `signature could not be decoded: ${e?.message ?? e}` }; }
  const fp = w.fingerprint(publicKey);
  const keyMatch = f.key === hex(fp);
  // Every field the receipt states must equal the signed message, so a reader of the JSON sees what was signed.
  const mismatched = FIELD_CHECK.filter((k) => k in f && k in receipt && String(receipt[k]) !== f[k]);
  const res = {
    valid: false,
    signature: { ml_dsa: (bits & 1) === 1, slh_dsa: (bits & 2) === 2 },
    key_matches_message: keyMatch,
    fields_match: mismatched.length === 0,
    ...(mismatched.length ? { mismatched_fields: mismatched } : {}),
    signed: f,
  };
  res.valid = bits === 3 && keyMatch && mismatched.length === 0;
  if (item && f.type === "batch") {
    try {
      const alg = f.hash_alg;
      const h = checkHash(item.hash, alg);
      const inc = verifyInclusion(unhex(h), Number(item.index), Number(f.count), (item.audit_path ?? []).map(String), f.root);
      res.inclusion = inc;
      res.valid = res.valid && inc;
    } catch (e) {
      res.inclusion = false; res.valid = false; res.error = `item: ${e.message}`;
    }
  } else if (item && (f.type === "single" || f.type === "run")) {
    res.hash_matches = String(item.hash ?? "").toLowerCase().replace(/^0x/, "") === f.hash;
    res.valid = res.valid && res.hash_matches;
  }
  return res;
}

/** Verify any qstate signature (any of its 51 suites) over a message under a FIPS context string. */
export function verifySignature({ public_key, message, message_encoding, context, signature }) {
  const w = qstate();
  const pk = decodeBytes(public_key, "public_key");
  const sig = decodeBytes(signature, "signature");
  const msg = message_encoding === "hex" ? decodeBytes(message, "message", "hex") : message_encoding === "base64" ? decodeBytes(message, "message", "base64") : Buffer.from(String(message ?? ""), "utf8");
  const ctx = Buffer.from(String(context ?? ""), "utf8");
  if (ctx.length > 255) throw new InputError("context is at most 255 bytes (FIPS 204/205)");
  let suite, sigSuite, bits;
  try { suite = w.public_key_suite(pk); } catch (e) { throw new InputError(`public_key: ${e?.message ?? e}`); }
  try { sigSuite = w.signature_suite(sig); } catch (e) { throw new InputError(`signature: ${e?.message ?? e}`); }
  bits = w.verify(pk, msg, ctx, sig);
  return { valid: bits === 3, suite, signature_suite: sigSuite, halves: { ml_dsa: (bits & 1) === 1, slh_dsa: (bits & 2) === 2 }, public_key_fingerprint: hex(w.fingerprint(pk)) };
}

function decodeBytes(v, name, force) {
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) return Buffer.from(v);
  const s = String(v ?? "").trim();
  if (!s) throw new InputError(`${name} is required`);
  if (force === "hex" || (!force && /^(0x)?[0-9a-fA-F]+$/.test(s) && s.replace(/^0x/, "").length % 2 === 0)) return unhex(s.replace(/^0x/, ""));
  return Buffer.from(s, "base64");
}

/** RFC 8785-style canonical JSON (sorted keys; JSON.stringify number and string forms), for hashing structured items. */
export function canonicalJson(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(",")}}`;
}

export const sha256Hex = (bytes) => sha256(bytes).toString("hex");

// ------------------------------------------------------------------ Tensorust Actor run receipts
// A Tensorust Apify Actor ends each run by hashing every dataset row (sha256 of its canonical JSON), building an
// RFC 9162 Merkle tree over those digests sorted ascending (row order never matters), and writing a run manifest
// (Actor, build, run, input hash, row count, Merkle root, the run's own counts of new / repeat / free rows). The
// SHA-256 of the manifest's canonical JSON is signed here as a type=run receipt. Only Tensorust's Actors can request
// type=run receipts (authenticated endpoint); the paid notary issues single/batch only, so the two never collide.

export const RUN_FORMAT = "tensorust-run/v1";
export const RUN_RECORD_KEY = "RUN_RECEIPT";

export function notarizeRun(key, { hash, context }, base) {
  const h = checkHash(hash, "sha256");
  const ctx = checkContext(context);
  if (!ctx.startsWith(`${RUN_FORMAT} `)) throw new InputError(`context must start with "${RUN_FORMAT} "`);
  const fields = { type: "run", hash_alg: "sha256", hash: h, context: ctx, ...stamp(), key: key.fingerprint };
  return receiptEnvelope(key, fields, signFields(key, fields), base);
}

// ------------------------------------------------------------------ Bitcoin anchoring (OpenTimestamps)
// Each run receipt's signed message is timestamped on public OpenTimestamps calendars, which commit it to the Bitcoin
// blockchain within hours. After that, nobody (Tensorust included) can produce a receipt for this run dated earlier,
// or quietly re-sign a different manifest for it. The proof is a standard detached .ots file over the UTF-8 bytes of
// receipt.message: save the message to a file, then `ots upgrade` and `ots verify` with the OpenTimestamps client.

export const OTS_CALENDARS = [
  "https://a.pool.opentimestamps.org",
  "https://b.pool.opentimestamps.org",
  "https://a.pool.eternitywall.com",
  "https://ots.btc.catallaxy.com",
];
const OTS_MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");

/** Submit sha256(message) to the calendars; returns an anchor object with a detached .ots proof (pending). */
export async function otsAnchor(message, { timeoutMs = 5000, calendars = OTS_CALENDARS } = {}) {
  const digest = sha256(Buffer.from(String(message), "utf8"));
  const results = await Promise.all(calendars.map(async (url) => {
    try {
      const r = await fetch(`${url}/digest`, { method: "POST", body: digest, headers: { Accept: "application/vnd.opentimestamps.v1", "User-Agent": "tensorust-qstate-notary" }, signal: AbortSignal.timeout(timeoutMs) });
      if (!r.ok) return null;
      const b = Buffer.from(await r.arrayBuffer());
      return b.length > 0 && b.length < 10_000 ? { url, b } : null;
    } catch { return null; }
  }));
  const ok = results.filter(Boolean);
  const base = { method: "opentimestamps", of: "sha256 of the UTF-8 bytes of receipt.message", digest: hex(digest) };
  if (!ok.length) return { ...base, status: "unavailable", calendars: [] };
  // Detached timestamp file: magic, major version 1, file hash op sha256 (0x08), the digest, then the timestamp
  // with one branch per calendar (0xff before every branch but the last).
  const parts = [OTS_MAGIC, Buffer.from([0x01, 0x08]), digest];
  ok.forEach((x, i) => { if (i < ok.length - 1) parts.push(Buffer.from([0xff])); parts.push(x.b); });
  return {
    ...base,
    status: "pending",
    calendars: ok.map((x) => x.url),
    ots: Buffer.concat(parts).toString("base64"),
    howToVerify: "Save receipt.message to message.txt (UTF-8, no trailing newline) and the base64-decoded ots to message.txt.ots; run `ots upgrade message.txt.ots` (after a few hours the calendars return the Bitcoin attestation) then `ots verify message.txt.ots`.",
  };
}

/** Structural check of an anchor: the .ots file commits to sha256(receipt.message). Full Bitcoin check: `ots verify`. */
export function checkAnchor(receipt) {
  const a = receipt?.anchor;
  if (!a || !a.ots) return null;
  try {
    const f = Buffer.from(a.ots, "base64");
    const want = sha256(Buffer.from(String(receipt.message), "utf8"));
    return f.subarray(0, OTS_MAGIC.length).equals(OTS_MAGIC) && f[OTS_MAGIC.length] === 0x01 && f[OTS_MAGIC.length + 1] === 0x08
      && f.subarray(OTS_MAGIC.length + 2, OTS_MAGIC.length + 34).equals(want);
  } catch { return false; }
}

/** Leaf digests of a dataset: sha256(canonical JSON of each item), sorted ascending. */
export function datasetLeaves(items) {
  return items.map((it) => sha256(Buffer.from(canonicalJson(it), "utf8"))).sort(Buffer.compare);
}
export const datasetRoot = (items) => hex(merkleRoot(datasetLeaves(items)));
export const manifestHash = (manifest) => sha256Hex(Buffer.from(canonicalJson(manifest), "utf8"));

/** Audit path of one dataset item (sorted-leaf index), for showing that a single row belongs to a signed run. */
export function datasetInclusion(items, item) {
  const leaves = datasetLeaves(items);
  const d = sha256(Buffer.from(canonicalJson(item), "utf8"));
  const index = leaves.findIndex((l) => l.equals(d));
  if (index < 0) return null;
  return { hash: hex(d), index, size: leaves.length, audit_path: auditPath(index, leaves).map(hex) };
}

/**
 * Check a Tensorust Actor run end to end. record: the run's RUN_RECEIPT record ({manifest, receipt}).
 * items (optional): every item of the run's dataset. input (optional): the run's INPUT record.
 */
export function verifyRun(record, publicKey, { items, input } = {}) {
  const out = { valid: false, checks: {} };
  if (!record || typeof record !== "object" || !record.manifest || !record.receipt) {
    return { ...out, error: `not a ${RUN_RECORD_KEY} record: needs manifest and receipt` };
  }
  const m = record.manifest;
  const mh = manifestHash(m);
  const r = verifyReceipt(record.receipt, publicKey, { hash: mh });
  out.checks.signature = r.signature;
  out.checks.receipt_type_run = r.signed?.type === "run";
  out.checks.manifest_hash = r.hash_matches === true;
  out.checks.receipt_valid = r.valid === true;
  if (items) {
    const root = datasetRoot(items);
    out.checks.dataset_rows = items.length === Number(m.dataset?.rows);
    out.checks.dataset_root = root === m.dataset?.root;
    if (!out.checks.dataset_root) out.dataset_root_computed = root;
  }
  if (input !== undefined && m.input?.sha256) {
    out.checks.input_hash = sha256Hex(Buffer.from(canonicalJson(input ?? {}), "utf8")) === m.input.sha256;
  }
  const anchored = checkAnchor(record.receipt);
  if (anchored !== null) out.checks.anchor_commits_to_receipt = anchored;
  out.valid = Object.values(out.checks).every((v) => v === true || (typeof v === "object" && v.ml_dsa && v.slh_dsa));
  if (record.receipt.anchor) out.anchor = { method: record.receipt.anchor.method, status: record.receipt.anchor.status, calendars: record.receipt.anchor.calendars, digest: record.receipt.anchor.digest };
  out.signed = r.signed ?? null;
  out.manifest = m;
  if (r.error) out.error = r.error;
  return out;
}
