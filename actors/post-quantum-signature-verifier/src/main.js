// Post-Quantum Signature Verifier (Apify Actor). Verifies qstate notary receipts (single and batch, with per-item
// Merkle inclusion proofs) and any qstate hybrid or single-algorithm signature (51 suites: ML-DSA-44/65/87 with any
// SLH-DSA parameter set, or either alone). Charges one "verification" per verdict; undecodable input rows are free.
import { readFileSync } from "node:fs";
import { Actor, log } from "apify";
import * as n from "./notary.mjs";

const NOTARY = JSON.parse(readFileSync(new URL("./notary-key.json", import.meta.url), "utf8"));
const MAX_ROWS = 100_000;

await Actor.init();
const started = Date.now();
const input = (await Actor.getInput()) ?? {};
// trustedSigner (was publicKey before 1.0.3; the old name still works).
const trustedSigner = input.trustedSigner || input.publicKey;
const out = [];
const free = [];
const bad = (ref, error) => free.push({ type: "error", ref, valid: null, error, charged: false });

let trustedKey;
try {
  trustedKey = Buffer.from(String(trustedSigner || NOTARY.public_key_hex).trim().replace(/^0x/, ""), "hex");
  n.qstate().public_key_suite(trustedKey);
} catch (e) {
  await Actor.pushData({ type: "error", ref: "trustedSigner", error: `trustedSigner is not an encoded qstate public key: ${e?.message ?? e}`, charged: false });
  await Actor.exit({ statusMessage: "Invalid trustedSigner. One free error row; nothing was charged." });
}
const keyLabel = trustedSigner ? "public key from input" : `Tensorust notary key ${NOTARY.fingerprint}`;

const receiptCache = new Map();
async function loadReceipt(src) {
  if (src && typeof src === "object") return src.receipt && src.items ? src.receipt : src;
  const url = String(src ?? "");
  if (!url) throw new Error("no receipt or receiptUrl");
  if (!receiptCache.has(url)) {
    receiptCache.set(url, (async () => {
      const r = await fetch(url, { signal: AbortSignal.timeout(30_000) });
      if (!r.ok) throw new Error(`receipt download failed: HTTP ${r.status}`);
      const j = await r.json();
      return j.receipt && j.items ? j.receipt : j;
    })());
  }
  return receiptCache.get(url);
}

function verdict(ref, receipt, item) {
  const r = n.verifyReceipt(receipt, trustedKey, item);
  if (r.error && r.signature && !r.signature.ml_dsa && !r.signature.slh_dsa && !r.signed) return { free: true, row: { type: "error", ref, valid: null, error: r.error, charged: false } };
  return { free: false, row: {
    type: item ? "item" : "receipt", ref, valid: r.valid,
    mlDsa: r.signature?.ml_dsa ?? false, slhDsa: r.signature?.slh_dsa ?? false,
    keyMatchesMessage: r.key_matches_message ?? false, fieldsMatch: r.fields_match ?? false,
    inclusion: r.inclusion ?? null, hashMatches: r.hash_matches ?? null,
    receiptType: r.signed?.type ?? null, hash: item?.hash ?? r.signed?.hash ?? null, merkleRoot: r.signed?.root ?? null,
    notarizedAt: r.signed?.time ?? null, context: r.signed?.context ?? null, checkedAgainst: keyLabel, error: r.error ?? null,
  } };
}

// 1. A receipt given directly or by URL, optionally with batch items.
if (input.receipt || input.receiptUrl) {
  try {
    const receipt = await loadReceipt(input.receipt ?? input.receiptUrl);
    const items = Array.isArray(input.items) ? input.items : [];
    if (!items.length) { const v = verdict("receipt", receipt); (v.free ? free : out).push(v.row); }
    for (const [i, it] of items.slice(0, MAX_ROWS).entries()) {
      const item = { hash: it.hash, index: it.index ?? it.leafIndex, audit_path: it.audit_path ?? it.auditPath };
      const v = verdict(`items[${i}]`, receipt, item); (v.free ? free : out).push(v.row);
    }
  } catch (e) { bad("receipt", String(e?.message ?? e).slice(0, 300)); }
}

// 2. Rows from a Post-Quantum Notary run (dataset): each row's hash, leafIndex and auditPath against its receiptUrl.
if (input.datasetId) {
  try {
    const client = Actor.newClient();
    let offset = 0;
    while (out.length + free.length < MAX_ROWS) {
      const page = await client.dataset(input.datasetId).listItems({ offset, limit: 1000, clean: true });
      if (!page.items.length) break;
      for (const [j, row] of page.items.entries()) {
        const ref = `${input.datasetId}#${offset + j}`;
        if (row.type === "error") continue;
        try {
          if (row.receipt) { const v = verdict(ref, row.receipt, { hash: row.hash }); (v.free ? free : out).push(v.row); continue; }
          const receipt = await loadReceipt(input.receipt ?? input.receiptUrl ?? row.receiptUrl);
          const v = verdict(ref, receipt, { hash: row.hash, index: row.leafIndex, audit_path: row.auditPath });
          (v.free ? free : out).push(v.row);
        } catch (e) { bad(ref, String(e?.message ?? e).slice(0, 300)); }
      }
      offset += page.items.length;
      if (offset >= page.total) break;
    }
  } catch (e) { bad(input.datasetId, `could not read the dataset: ${String(e?.message ?? e).slice(0, 300)}`); }
}

// 4. Tensorust Actor runs (txp/1): the run's RUN_RECEIPT, every dataset item and the INPUT record.
//    Sources: the run's dataset + key-value store (pickers, readable under limited permissions), a run id (works
//    when this run may read it), or public URLs of the receipt and the items (data handed over by someone else).
const MAX_RUN_ROWS = 1_000_000;
async function allItems(dsClient) {
  const items = [];
  for (let offset = 0; items.length < MAX_RUN_ROWS;) {
    const page = await dsClient.listItems({ offset, limit: 1000 });
    items.push(...page.items);
    offset += page.items.length;
    if (!page.items.length || offset >= page.total) break;
  }
  return items;
}
async function fetchJson(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(120_000) });
  if (!r.ok) throw new Error(`download failed: HTTP ${r.status} for ${url}`);
  return r.json();
}
function runVerdict(ref, record, items, inputRec) {
  const r = n.verifyRun(record, trustedKey, { items, input: inputRec });
  const m = record?.manifest ?? {};
  if (r.error && !r.signed) return { free: true, row: { type: "error", ref, valid: null, error: r.error, charged: false } };
  return { free: false, row: {
    type: "run", ref, valid: r.valid,
    mlDsa: r.checks.signature?.ml_dsa ?? false, slhDsa: r.checks.signature?.slh_dsa ?? false,
    receiptType: r.signed?.type ?? null, hash: record.manifestSha256 ?? null, hashMatches: r.checks.manifest_hash ?? null,
    merkleRoot: m.dataset?.root ?? null, datasetRootMatches: r.checks.dataset_root ?? null,
    rows: Array.isArray(items) ? items.length : null, rowsInManifest: m.dataset?.rows ?? null, rowCountMatches: r.checks.dataset_rows ?? null,
    inputMatches: r.checks.input_hash ?? null, anchorCommitsToReceipt: r.checks.anchor_commits_to_receipt ?? null,
    anchor: r.anchor ?? null, actor: m.actor ?? null, build: m.build ?? null, runId: m.runId ?? null,
    changes: m.changes ?? null, notarizedAt: r.signed?.time ?? null, context: r.signed?.context ?? null, checkedAgainst: keyLabel,
    error: r.error ?? (r.valid ? null : "one or more checks failed: see the *Matches fields"),
  } };
}
async function verifyStores(ref, dsId, kvId) {
  const client = Actor.newClient();
  const kv = client.keyValueStore(kvId);
  const rec = await kv.getRecord("RUN_RECEIPT");
  if (!rec) throw new Error("no RUN_RECEIPT record in this key-value store (is it the default store of a Tensorust Actor run?)");
  const inp = await kv.getRecord(rec.value?.manifest?.input?.record || "INPUT").catch(() => null);
  const items = await allItems(client.dataset(dsId || rec.value?.manifest?.datasetId));
  return runVerdict(ref, rec.value, items, inp ? inp.value : undefined);
}
if (input.runStoreId || input.runDatasetId) {
  try {
    if (!input.runStoreId) throw new Error("pick the run's key-value store too (it holds RUN_RECEIPT)");
    const v = await verifyStores(`run storage ${input.runStoreId}`, input.runDatasetId, input.runStoreId);
    (v.free ? free : out).push(v.row);
  } catch (e) { bad("runStoreId", String(e?.message ?? e).slice(0, 300)); }
}
for (const runId of [...new Set([input.runId, ...(input.runIds ?? [])].filter(Boolean).map((x) => String(x).trim()))].slice(0, 100)) {
  try {
    const run = await Actor.newClient().run(runId).get();
    if (!run) throw new Error("run not found");
    const v = await verifyStores(`run ${runId}`, run.defaultDatasetId, run.defaultKeyValueStoreId);
    (v.free ? free : out).push(v.row);
  } catch (e) {
    const msg = String(e?.message ?? e).slice(0, 200);
    bad(`run ${runId}`, /403|permission|insufficient/i.test(msg)
      ? `This Actor runs with limited permissions and can't open run ${runId} by id. Pick the run's dataset and key-value store in the inputs above instead (Tensorust run: dataset / key-value store). (${msg})`
      : msg);
  }
}
if (input.runReceiptUrl) {
  try {
    let rec = await fetchJson(input.runReceiptUrl);
    if (rec?.data?.value) rec = rec.data.value;
    const items = input.runItemsUrl ? await fetchJson(input.runItemsUrl) : undefined;
    if (items !== undefined && !Array.isArray(items)) throw new Error("runItemsUrl must return a JSON array of the run's dataset items");
    const v = runVerdict(`receipt ${input.runReceiptUrl}`, rec, items, undefined);
    (v.free ? free : out).push(v.row);
  } catch (e) { bad("runReceiptUrl", String(e?.message ?? e).slice(0, 300)); }
}

// 3. Any qstate signatures.
for (const [i, s] of (input.signatures ?? []).slice(0, MAX_ROWS).entries()) {
  try {
    const r = n.verifySignature({ public_key: s.publicKey ?? s.public_key, message: s.message, message_encoding: s.messageEncoding ?? s.message_encoding, context: s.context, signature: s.signature });
    out.push({ type: "signature", ref: `signatures[${i}]`, valid: r.valid, mlDsa: r.halves.ml_dsa, slhDsa: r.halves.slh_dsa, suite: r.suite, signatureSuite: r.signature_suite, publicKeyFingerprint: r.public_key_fingerprint, error: null });
  } catch (e) { bad(`signatures[${i}]`, String(e?.message ?? e).slice(0, 300)); }
}

if (!out.length && !free.length) bad("input", "Nothing to verify: give a receipt or receiptUrl (with optional items), a datasetId from a Post-Quantum Notary run, a Tensorust Actor run (its dataset + key-value store, or runReceiptUrl + runItemsUrl), or signatures.");

let pushed = 0;
for (let i = 0; i < out.length; i += 500) {
  const res = await Actor.pushData(out.slice(i, i + 500), "verification");
  pushed += Math.min(500, out.length - i);
  if (res?.eventChargeLimitReached) { log.warning("Spending limit reached; stopping."); break; }
}
if (free.length) await Actor.pushData(free);
const valid = out.slice(0, pushed).filter((r) => r.valid).length;
await Actor.setValue("RUN_SUMMARY", { verified: pushed, valid, invalid: pushed - valid, freeErrorRows: free.length, checkedAgainst: keyLabel, seconds: (Date.now() - started) / 1000, finishedAt: new Date().toISOString() });
await Actor.exit({ statusMessage: `${pushed} verification(s): ${valid} valid, ${pushed - valid} invalid${free.length ? `; ${free.length} free error row(s)` : ""}.` });
