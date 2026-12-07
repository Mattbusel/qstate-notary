// qstate notary service: prices, x402 terms with Bazaar discovery, and the shared request handling.
import { discovery, json, requirePayment, receiptHeader, CORS } from "./x402.js";
import * as n from "./notary.mjs";

export const BASE = "https://qstate.tensorust.com";
export const NOTARIZE_URL = `${BASE}/api/notarize`;
export const BATCH_URL = `${BASE}/api/notarize/batch`;
// Prices (USD cents). Single receipt at the upper median of the x402 notary/timestamp endpoints in the CDP Bazaar on
// 2026-12-07 ($0.002 to $0.02, median $0.005 to $0.01): one receipt carries two FIPS signatures, the heavier being
// SLH-DSA-SHAKE-256f (~50 KB). Batch: one signature covers up to 1,000 digests, $0.0001 per digest at full size.
export const PRICE = { notarize: 1, batch: 10 };
const TAGS = ["post-quantum", "notary", "timestamp", "signature", "ml-dsa"];

const EXAMPLE_HASH = "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4";
const RECEIPT_EXAMPLE = {
  receipt_format: "qstate-notary/v1", type: "single", hash_alg: "sha256", hash: EXAMPLE_HASH, context: "invoice-2026-0042.pdf",
  time: "2026-12-07T12:00:00.000Z", nonce: "3f0c...", key: "<notary key fingerprint>", suite: "mldsa87+slh-shake-256f",
  public_key_url: `${BASE}/api/key`, fips_context: n.FIPS_CONTEXT, message: "qstate-notary/v1\ntype=single\nhash_alg=sha256\nhash=...", signature: "<base64, 54,485 bytes decoded>", signature_bytes: 54485,
};

export function notarizeTerms() {
  return (async () => ({
    cents: PRICE.notarize, resource: NOTARIZE_URL, tags: TAGS,
    description: "Post-quantum notary receipt for a digest: Tensorust's qstate key signs hash + UTC time + your context with ML-DSA-87 (FIPS 204) AND SLH-DSA-SHAKE-256f (FIPS 205); valid only if both verify. Verifiable offline with the open-source qstate crate or free at /api/verify.",
    extensions: await discovery("notarize", {
      method: "POST", bodyType: "json",
      input: { hash: EXAMPLE_HASH, hash_alg: "sha256", context: "invoice-2026-0042.pdf" },
      inputSchema: { properties: {
        hash: { type: "string", description: "Hex digest of your data (the notary never sees the data). 64 hex chars for sha256." },
        hash_alg: { type: "string", description: "sha256 (default), sha3-256, blake3, blake2s-256, sha512-256, sha384, sha3-384, sha512, sha3-512, blake2b-512" },
        context: { type: "string", description: "Optional label signed with the hash, up to 256 characters, no newlines" },
      }, required: ["hash"] },
      output: { example: RECEIPT_EXAMPLE },
    }),
  }))();
}

export function batchTerms() {
  return (async () => ({
    cents: PRICE.batch, resource: BATCH_URL, tags: TAGS,
    description: "Post-quantum notary for up to 1,000 digests in one call: one hybrid ML-DSA-87 + SLH-DSA-SHAKE-256f signature over their RFC 9162 Merkle root, plus an inclusion proof per digest. Each digest is verifiable on its own, offline.",
    extensions: await discovery("batch", {
      method: "POST", bodyType: "json",
      input: { hashes: [EXAMPLE_HASH, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"], hash_alg: "sha256", context: "nightly build artifacts" },
      inputSchema: { properties: {
        hashes: { type: "array", items: { type: "string" }, description: "1 to 1,000 hex digests, all of hash_alg" },
        hash_alg: { type: "string", description: "sha256 (default) or another supported digest" },
        context: { type: "string", description: "Optional label signed with the root, up to 256 characters" },
      }, required: ["hashes"] },
      output: { example: { receipt: { ...RECEIPT_EXAMPLE, type: "batch", merkle: n.MERKLE, count: "2", root: "<hex>" }, items: [{ index: 0, hash: EXAMPLE_HASH, audit_path: ["<hex>"] }] } },
    }),
  }))();
}

export function key() {
  return n.notaryKey(process.env.QSTATE_NOTARY_SEED?.trim());
}

/** Read a JSON body. Empty body or {} means "no input" (the Bazaar validator probes that way). */
export async function readBody(req) {
  if (req.method !== "POST") return { empty: true };
  const text = (await req.text()).trim();
  if (!text) return { empty: true };
  let body;
  try { body = JSON.parse(text); } catch { return { error: "Body must be JSON." }; }
  if (!body || typeof body !== "object" || Array.isArray(body)) return { error: "Body must be a JSON object." };
  if (Object.keys(body).length === 0) return { empty: true };
  return { body };
}

export const options = () => new Response(null, { status: 204, headers: CORS });

/** Paid endpoint flow: validate input first (free 400), then 402 until paid, then sign, settle, respond. */
export async function paid(req, termsFn, validate, work) {
  const b = await readBody(req);
  if (b.error) return json({ error: b.error }, 400);
  if (!b.empty) {
    try { validate(b.body); } catch (e) { if (e instanceof n.InputError) return json({ error: e.message, docs: `${BASE}/` }, 400); throw e; }
  }
  const p = await termsFn();
  const gate = await requirePayment(req, p, { docs: `${BASE}/`, free: { public_key: `${BASE}/api/key`, verify: `${BASE}/api/verify` } });
  if ("response" in gate) return gate.response;
  if (b.empty) return json({ error: "Payment verified but the body is empty: send the input with the payment. Nothing was charged." }, 400);
  let out;
  try { out = work(b.body); } catch (e) {
    if (e instanceof n.InputError) return json({ error: e.message + " Nothing was charged." }, 400);
    console.error("notary: signing failed:", e?.message ?? e);
    return json({ error: "Signing failed. Nothing was charged." }, 500);
  }
  const s = await gate.settle();
  if (!s.ok) return json({ error: `Payment settlement failed: ${s.reason} No receipt was issued and nothing was charged.` }, 402);
  return json(out, 200, { "PAYMENT-RESPONSE": await receiptHeader(s.receipt) });
}
