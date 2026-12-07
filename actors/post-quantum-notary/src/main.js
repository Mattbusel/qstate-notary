// Post-Quantum Notary (Apify Actor). Hashes web pages, files, texts, hex digests or dataset items, then signs ONE receipt
// over the RFC 9162 Merkle root of all of them with the Tensorust qstate notary key: ML-DSA-87 (FIPS 204) AND
// SLH-DSA-SHAKE-256f (FIPS 205). Every row carries its own inclusion proof, so each item verifies on its own, offline.
// Optional: one standalone receipt per item (perItemReceipts). Charges: receipt-signed per signature, item-notarized per
// row. Error rows are free.
import { createHash } from "node:crypto";
import { Actor, log } from "apify";
import * as n from "./notary.mjs";

const NODE_ALG = { sha256: "sha256", "sha3-256": "sha3-256", sha384: "sha384", "sha3-384": "sha3-384", sha512: "sha512", "sha3-512": "sha3-512", "blake2b-512": "blake2b512", "blake2s-256": "blake2s256", "sha512-256": "sha512-256" };
const MAX_ITEMS = 100_000;
const MAX_FILE_BYTES = 200 * 1024 * 1024;
const MAX_SNAPSHOT_BYTES = 9 * 1024 * 1024;
const PUBLIC_KEY_URL = "https://qstate.tensorust.com/api/key";

await Actor.init();
const started = Date.now();
const input = (await Actor.getInput()) ?? {};
const errors = [];
const errorRow = (source, ref, message) => errors.push({ type: "error", source, sourceRef: ref, error: message, charged: false });

const seedHex = (process.env.QSTATE_NOTARY_SEED ?? "").trim();
let key;
try { key = n.notaryKey(seedHex); } catch {
  await Actor.fail("Notary key is not configured on this Actor. Nothing was charged.");
}

const alg = (() => { try { return n.checkAlg(input.hashAlgorithm ?? "sha256"); } catch (e) { return null; } })();
if (!alg) {
  await Actor.pushData({ type: "error", error: `hashAlgorithm must be one of ${Object.keys(n.HASH_ALGS).join(", ")}`, charged: false });
  await Actor.exit({ statusMessage: "Invalid hashAlgorithm. One free error row written; nothing was charged." });
}
let context;
try { context = n.checkContext(input.context ?? ""); } catch (e) {
  await Actor.pushData({ type: "error", error: `context: ${e.message}`, charged: false });
  await Actor.exit({ statusMessage: "Invalid context. One free error row written; nothing was charged." });
}
const maxItems = Math.max(1, Math.min(Number(input.maxItems) || 10_000, MAX_ITEMS));
const storeSnapshots = input.storeSnapshots !== false;
const perItem = input.perItemReceipts === true;
const kv = await Actor.openKeyValueStore();

const nodeAlg = NODE_ALG[alg];
const canHash = Boolean(nodeAlg);
const digest = (bytes) => createHash(nodeAlg).update(bytes).digest("hex");

// ------------------------------------------------------------------ collect items (hash only, no charge yet)
const items = [];
const add = (it) => { if (items.length < maxItems) items.push(it); };

for (const [i, h] of (input.hashes ?? []).entries()) {
  try { add({ source: "hash", sourceRef: `hashes[${i}]`, hash: n.checkHash(h, alg) }); } catch (e) { errorRow("hash", `hashes[${i}]`, e.message); }
}

const needsHashing = (input.texts?.length || input.urls?.length || input.datasetId);
if (needsHashing && !canHash) {
  errorRow("input", "hashAlgorithm", `${alg} can be used for supplied hashes only; texts, URLs and datasets are hashed with sha256, sha3-256, sha384, sha3-384, sha512, sha3-512, sha512-256, blake2b-512 or blake2s-256.`);
} else if (needsHashing) {
  for (const [i, t] of (input.texts ?? []).entries()) {
    if (typeof t !== "string") { errorRow("text", `texts[${i}]`, "not a string"); continue; }
    add({ source: "text", sourceRef: `texts[${i}]`, preview: t.slice(0, 120), bytes: Buffer.byteLength(t, "utf8"), hash: digest(Buffer.from(t, "utf8")) });
  }

  const urls = (input.urls ?? []).map((u) => (typeof u === "string" ? u : u?.url)).filter(Boolean);
  for (const [i, url] of urls.entries()) {
    if (items.length >= maxItems) break;
    try {
      const u = new URL(url);
      if (!/^https?:$/.test(u.protocol)) throw new Error("only http and https URLs");
      const ctl = AbortSignal.timeout(60_000);
      const res = await fetch(u, { signal: ctl, redirect: "follow", headers: { "user-agent": "Mozilla/5.0 (compatible; TensorustQstateNotary/1.0; +https://qstate.tensorust.com/)" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const h = createHash(nodeAlg);
      const chunks = [];
      let size = 0;
      for await (const c of res.body) {
        size += c.length;
        if (size > MAX_FILE_BYTES) throw new Error(`larger than ${MAX_FILE_BYTES / 1024 / 1024} MB`);
        h.update(c);
        if (storeSnapshots && size <= MAX_SNAPSHOT_BYTES) chunks.push(c);
      }
      const it = { source: "url", sourceRef: url, finalUrl: res.url, httpStatus: res.status, contentType: res.headers.get("content-type"), bytes: size, fetchedAt: new Date().toISOString(), hash: h.digest("hex") };
      if (storeSnapshots && size <= MAX_SNAPSHOT_BYTES) {
        const k = `SNAPSHOT-${String(i).padStart(5, "0")}`;
        await kv.setValue(k, Buffer.concat(chunks), { contentType: res.headers.get("content-type") || "application/octet-stream" });
        it.snapshotKey = k;
        it.snapshotUrl = kv.getPublicUrl(k);
      }
      add(it);
    } catch (e) {
      errorRow("url", url, String(e?.message ?? e).slice(0, 300));
    }
  }

  if (input.datasetId && items.length < maxItems) {
    const fields = Array.isArray(input.datasetFields) && input.datasetFields.length ? input.datasetFields : null;
    try {
      const client = Actor.newClient();
      let offset = 0;
      while (items.length < maxItems) {
        const page = await client.dataset(input.datasetId).listItems({ offset, limit: Math.min(1000, maxItems - items.length), clean: true });
        if (!page.items.length) break;
        for (const [j, row] of page.items.entries()) {
          const picked = fields ? Object.fromEntries(fields.filter((f) => f in row).map((f) => [f, row[f]])) : row;
          const canon = n.canonicalJson(picked);
          add({ source: "dataset", sourceRef: `${input.datasetId}#${offset + j}`, datasetItemIndex: offset + j, bytes: Buffer.byteLength(canon, "utf8"), hash: digest(Buffer.from(canon, "utf8")) });
        }
        offset += page.items.length;
        if (offset >= page.total) break;
      }
    } catch (e) {
      errorRow("dataset", input.datasetId, `could not read the dataset: ${String(e?.message ?? e).slice(0, 300)}`);
    }
  }
}

if (!items.length) {
  if (!errors.length) errorRow("input", null, "Nothing to notarize: give urls, texts, hashes or a datasetId.");
  await Actor.pushData(errors);
  await kv.setValue("RUN_SUMMARY", { items: 0, errors: errors.length, charged: false, seconds: (Date.now() - started) / 1000 });
  await Actor.exit({ statusMessage: `No valid items. ${errors.length} free error row(s); nothing was charged.` });
}

// ------------------------------------------------------------------ budget, sign, charge, push
const charging = Actor.getChargingManager();
const ppe = charging.getPricingInfo().isPayPerEvent;
let affordable = items.length;
if (ppe) {
  // One receipt-signed per signature: one for the batch, or one per item in perItemReceipts mode.
  const maxSig = charging.calculateMaxEventChargeCountWithinLimit("receipt-signed");
  if (maxSig < 1) {
    await Actor.pushData(errors);
    await Actor.exit({ statusMessage: "Your maximum charge for this run does not cover one signed receipt. Nothing was charged." });
  }
  const prices = charging.getPricingInfo().perEventPrices ?? {};
  const pSig = prices["receipt-signed"] ?? 0, pItem = prices["item-notarized"] ?? 0;
  const spent = Object.entries(prices).reduce((s, [e, p]) => s + p * charging.getChargedEventCount(e), 0);
  const remaining = charging.getMaxTotalChargeUsd() - spent;
  const perItemCost = pItem + (perItem ? pSig : 0);
  const budget = remaining - (perItem ? 0 : pSig);
  if (Number.isFinite(remaining) && perItemCost > 0) affordable = Math.max(0, Math.min(items.length, Math.floor((budget + 1e-9) / perItemCost)));
  if (affordable < 1) {
    await Actor.pushData(errors);
    await Actor.exit({ statusMessage: "Your maximum charge for this run does not cover one signed receipt plus one item. Nothing was charged." });
  }
  if (affordable < items.length) log.warning(`Spending limit covers ${affordable} of ${items.length} items; notarizing the first ${affordable}.`);
}
const todo = items.slice(0, Math.max(affordable, 1));

const rows = [];
if (!perItem) {
  const t0 = Date.now();
  const { receipt, items: proofs } = n.notarizeBatch(key, { hashes: todo.map((t) => t.hash), hash_alg: alg, context }, "https://qstate.tensorust.com", MAX_ITEMS);
  log.info(`Signed one receipt over ${todo.length} items in ${Date.now() - t0} ms (Merkle root ${receipt.root}).`);
  await kv.setValue("RECEIPT", receipt);
  const receiptUrl = kv.getPublicUrl("RECEIPT");
  await Actor.charge({ eventName: "receipt-signed", count: 1 });
  for (const [i, t] of todo.entries()) {
    const p = proofs[i];
    const ok = n.verifyInclusion(Buffer.from(p.hash, "hex"), p.index, todo.length, p.audit_path, receipt.root);
    rows.push({ type: "item", ...t, hashAlgorithm: alg, leafIndex: p.index, auditPath: p.audit_path, merkleRoot: receipt.root, batchSize: todo.length, notarizedAt: receipt.time, context, receiptUrl, notaryKeyFingerprint: key.fingerprint, suite: key.suite, inclusionVerified: ok });
  }
} else {
  for (const t of todo) {
    const r = n.notarize(key, { hash: t.hash, hash_alg: alg, context }, "https://qstate.tensorust.com");
    const res = await Actor.charge({ eventName: "receipt-signed", count: 1 });
    rows.push({ type: "item", ...t, hashAlgorithm: alg, notarizedAt: r.time, context, notaryKeyFingerprint: key.fingerprint, suite: key.suite, receipt: r });
    if (res?.eventChargeLimitReached) break;
  }
}

let pushed = 0;
for (let i = 0; i < rows.length; i += 500) {
  const res = await Actor.pushData(rows.slice(i, i + 500), "item-notarized");
  pushed += Math.min(500, rows.length - i);
  if (res?.eventChargeLimitReached) { log.warning("Spending limit reached; stopping."); break; }
}
if (errors.length) await Actor.pushData(errors);

await kv.setValue("PUBLIC_KEY", { ...n.publicKeyDoc(key), url: PUBLIC_KEY_URL });
const summary = {
  items: pushed, errors: errors.length, mode: perItem ? "per-item receipts" : "one receipt, Merkle inclusion proof per item",
  hashAlgorithm: alg, context, notaryKeyFingerprint: key.fingerprint, suite: key.suite,
  skippedOverLimit: items.length - todo.length, seconds: (Date.now() - started) / 1000, finishedAt: new Date().toISOString(),
};
await kv.setValue("RUN_SUMMARY", summary);
await Actor.exit({ statusMessage: `Notarized ${pushed} item(s) under ${perItem ? `${pushed} receipts` : "one post-quantum receipt (RECEIPT in the key-value store)"}${errors.length ? `; ${errors.length} free error row(s)` : ""}.` });
