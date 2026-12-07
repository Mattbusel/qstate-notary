// Remote MCP server (Streamable HTTP, stateless, JSON responses): https://qstate.tensorust.com/api/mcp
// Paid tools (notarize_hash $0.01, notarize_batch $0.10) use the x402 MCP transport: the unpaid call returns x402 terms
// as an isError tool result; an x402 MCP client signs them and retries with the payment in params._meta["x402/payment"].
// Free tools: get_public_key, verify_receipt, verify_signature, sha256_text.
import { createHash } from "node:crypto";
import { CORS, discovery, mcpPayment, mcpQuote, mcpPaid, payInfo } from "../lib/x402.js";
import { key, BASE, PRICE } from "../lib/service.js";
import * as n from "../lib/notary.mjs";

const MCP_URL = `${BASE}/api/mcp`;
const VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const SERVER = { name: "qstate-notary", title: "qstate post-quantum notary (Tensorust)", version: "0.1.0", websiteUrl: `${BASE}/` };
const INSTRUCTIONS = "Post-quantum notary built on the open-source qstate crate. notarize_hash signs a digest of your data together with the notary's UTC time and your context string, using ML-DSA-87 (FIPS 204) AND SLH-DSA-SHAKE-256f (FIPS 205); a receipt is valid only if both signatures verify. notarize_batch covers up to 1,000 digests with one signature over an RFC 9162 Merkle root plus an inclusion proof per digest. Both are paid per call in USDC on Base over x402 ($0.01 and $0.10). verify_receipt, verify_signature, get_public_key and sha256_text are free. Keep the full receipt JSON: it is the proof. qstate is experimental research software and has not been audited.";

const RO = { readOnlyHint: true, destructiveHint: false, openWorldHint: false, idempotentHint: true };
const HASH_PROPS = {
  hash_alg: { type: "string", enum: Object.keys(n.HASH_ALGS), description: "Digest algorithm of the hash(es). Default sha256." },
  context: { type: "string", maxLength: n.MAX_CONTEXT, description: "Optional label signed together with the digest (file name, invoice number, commit id). No newlines." },
};
const NOTARIZE_SCHEMA = { type: "object", additionalProperties: false, properties: { hash: { type: "string", description: "Hex digest of your data, e.g. a SHA-256 (64 hex characters). The notary never sees the data itself; use sha256_text to hash text." }, ...HASH_PROPS }, required: ["hash"] };
const BATCH_SCHEMA = { type: "object", additionalProperties: false, properties: { hashes: { type: "array", minItems: 1, maxItems: n.MAX_BATCH, items: { type: "string" }, description: "1 to 1,000 hex digests of the same algorithm" }, ...HASH_PROPS }, required: ["hashes"] };

const TOOLS = [
  { name: "notarize_hash", title: "Notarize a digest (post-quantum receipt)", annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false, idempotentHint: false },
    description: `Issue a post-quantum notary receipt for one digest: the Tensorust qstate key signs hash + hash_alg + your context + the notary's UTC time + a random nonce with ML-DSA-87 (FIPS 204) AND SLH-DSA-SHAKE-256f (FIPS 205). Returns the receipt JSON (about 73 KB, mostly the base64 signature); store it whole, it is the proof. Verifiable offline with the qstate crate or free with verify_receipt. Costs $${(PRICE.notarize / 100).toFixed(2)} per call in USDC on Base over x402 (the tool answers with x402 payment terms that an x402 MCP client pays; you are charged only when the receipt is signed).`,
    inputSchema: NOTARIZE_SCHEMA },
  { name: "notarize_batch", title: "Notarize up to 1,000 digests (one signature, Merkle proofs)", annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false, idempotentHint: false },
    description: `Notarize 1 to 1,000 digests in one call: one hybrid ML-DSA-87 + SLH-DSA-SHAKE-256f signature over their RFC 9162 (Certificate Transparency) SHA-256 Merkle root, plus an inclusion proof (audit path) for every digest, so each one can be verified on its own. Costs $${(PRICE.batch / 100).toFixed(2)} per call in USDC on Base over x402.`,
    inputSchema: BATCH_SCHEMA },
  { name: "verify_receipt", title: "Verify a notary receipt", annotations: RO,
    description: "Verify a receipt from notarize_hash or notarize_batch against the notary public key: both signature halves (ML-DSA-87 and SLH-DSA-SHAKE-256f), that every field shown matches the signed message, and for a batch receipt the inclusion proof of one item {hash, index, audit_path}. Free.",
    inputSchema: { type: "object", properties: { receipt: { type: "object", description: "The receipt JSON exactly as issued" }, item: { type: "object", description: "Batch only: {hash, index, audit_path} from the batch's items", properties: { hash: { type: "string" }, index: { type: "integer" }, audit_path: { type: "array", items: { type: "string" } } } }, public_key: { type: "string", description: "Optional hex public key to check against instead of the notary key" } }, required: ["receipt"] } },
  { name: "verify_signature", title: "Verify any qstate signature", annotations: RO,
    description: "Verify a qstate hybrid or single-algorithm signature (any of its 51 suites: ML-DSA-44/65/87 paired with any SLH-DSA parameter set, or either alone) over a message under a FIPS 204/205 context string. Returns the verdict and each half's result. Free.",
    inputSchema: { type: "object", properties: { public_key: { type: "string", description: "Encoded qstate public key, hex or base64" }, message: { type: "string" }, message_encoding: { type: "string", enum: ["utf8", "hex", "base64"], description: "Default utf8" }, context: { type: "string", description: "FIPS context string the signer used (up to 255 bytes); empty if none" }, signature: { type: "string", description: "Encoded qstate signature, hex or base64" } }, required: ["public_key", "message", "signature"] } },
  { name: "get_public_key", title: "Notary public key", annotations: RO,
    description: "The notary's qstate public key (hex), fingerprint, suite, FIPS context string, receipt format and payment terms. Free.",
    inputSchema: { type: "object", properties: {} } },
  { name: "sha256_text", title: "SHA-256 of text", annotations: RO,
    description: "SHA-256 (hex) of a UTF-8 string, to notarize text without hashing it yourself. The text is hashed and discarded, never stored. For files, hash locally and send only the digest. Free.",
    inputSchema: { type: "object", properties: { text: { type: "string", maxLength: 1000000 } }, required: ["text"] } },
];

const toolTerms = (tool) => (async () => {
  const isBatch = tool === "notarize_batch";
  return {
    cents: isBatch ? PRICE.batch : PRICE.notarize, resource: MCP_URL, tags: ["post-quantum", "notary", "timestamp", "signature", "mcp"],
    description: isBatch
      ? "MCP tool notarize_batch: one post-quantum (ML-DSA-87 + SLH-DSA-SHAKE-256f) signature over the RFC 9162 Merkle root of up to 1,000 digests, with an inclusion proof per digest."
      : "MCP tool notarize_hash: post-quantum notary receipt (ML-DSA-87 + SLH-DSA-SHAKE-256f via the qstate crate) over a digest, the notary's UTC time and your context.",
    extensions: await discovery(`mcp-${tool}`, { toolName: tool, transport: "streamable-http", inputSchema: isBatch ? BATCH_SCHEMA : NOTARIZE_SCHEMA, example: isBatch ? { hashes: ["2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"] } : { hash: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", context: "hello" }, output: { example: { receipt_format: n.RECEIPT_FORMAT, type: isBatch ? "batch" : "single" } } }),
  };
})();

const text = (s) => ({ type: "text", text: s });
const fail = (s) => ({ isError: true, content: [text(s)] });

function receiptResult(out, kind) {
  const r = kind === "batch" ? out.receipt : out;
  const summary = `Receipt issued (${r.type}): ${kind === "batch" ? `${r.count} digests, Merkle root ${r.root}` : `${r.hash_alg} ${r.hash}`}, time ${r.time}, nonce ${r.nonce}, notary key ${r.public_key_fingerprint}, suite ${r.suite}, signature ${r.signature_bytes} bytes. The full JSON is in the next content item and in structuredContent: store it whole, it is the proof. Verify free with verify_receipt or offline with the qstate crate.`;
  return { content: [text(summary), { type: "resource", resource: { uri: `qstate-receipt://${r.nonce}`, mimeType: "application/json", text: JSON.stringify(out) } }], structuredContent: out };
}

async function callTool(name, args, params, req) {
  args = args ?? {};
  switch (name) {
    case "get_public_key": {
      const k = key();
      const doc = { ...n.publicKeyDoc(k, BASE), payment: payInfo() };
      return { content: [text(JSON.stringify(doc))], structuredContent: doc };
    }
    case "sha256_text": {
      if (typeof args.text !== "string") return fail("text (string) is required");
      const h = createHash("sha256").update(args.text, "utf8").digest("hex");
      return { content: [text(h)], structuredContent: { sha256: h, bytes: Buffer.byteLength(args.text, "utf8") } };
    }
    case "verify_receipt": {
      const pk = args.public_key ? Buffer.from(String(args.public_key).replace(/^0x/, ""), "hex") : key().public_key;
      const r = n.verifyReceipt(args.receipt, pk, args.item);
      return { content: [text(JSON.stringify(r))], structuredContent: r };
    }
    case "verify_signature": {
      const r = n.verifySignature(args);
      return { content: [text(JSON.stringify(r))], structuredContent: r };
    }
    case "notarize_hash":
    case "notarize_batch": {
      const batch = name === "notarize_batch";
      // Validate before quoting, so nobody pays for input that cannot be signed.
      try {
        const a = n.checkAlg(args.hash_alg);
        if (batch) {
          if (!Array.isArray(args.hashes) || !args.hashes.length || args.hashes.length > n.MAX_BATCH) throw new n.InputError(`hashes must be an array of 1 to ${n.MAX_BATCH} hex digests`);
          args.hashes.forEach((h, i) => { try { n.checkHash(h, a); } catch (e) { throw new n.InputError(`hashes[${i}]: ${e.message}`); } });
        } else n.checkHash(args.hash, a);
        n.checkContext(args.context);
      } catch (e) {
        if (e instanceof n.InputError) return fail(e.message);
        throw e;
      }
      const p = await toolTerms(name);
      const payment = await mcpPayment(params, req);
      if (!payment) return mcpQuote(p);
      return mcpPaid(p, payment, async () => {
        try {
          return batch ? receiptResult(n.notarizeBatch(key(), args, BASE), "batch") : receiptResult(n.notarize(key(), args, BASE), "single");
        } catch (e) {
          return fail(`Signing failed: ${e?.message ?? e}. Nothing was charged.`);
        }
      });
    }
    default:
      return null;
  }
}

const rpcResult = (id, result) => ({ jsonrpc: "2.0", id, result });
const rpcError = (id, code, message) => ({ jsonrpc: "2.0", id: id ?? null, error: { code, message } });

async function handle(msg, req) {
  if (!msg || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") return rpcError(msg?.id, -32600, "Invalid Request");
  const isNote = msg.id === undefined || msg.id === null;
  const { method, params } = msg;
  if (method.startsWith("notifications/")) return null;
  let res;
  switch (method) {
    case "initialize": {
      const asked = params?.protocolVersion;
      res = { protocolVersion: VERSIONS.includes(asked) ? asked : VERSIONS[0], capabilities: { tools: { listChanged: false } }, serverInfo: SERVER, instructions: INSTRUCTIONS };
      break;
    }
    case "ping": res = {}; break;
    case "tools/list": res = { tools: TOOLS }; break;
    case "resources/list": res = { resources: [] }; break;
    case "resources/templates/list": res = { resourceTemplates: [] }; break;
    case "prompts/list": res = { prompts: [] }; break;
    case "tools/call": {
      try {
        const r = await callTool(params?.name, params?.arguments, params, req);
        if (!r) return rpcError(msg.id, -32602, `Unknown tool: ${params?.name}`);
        res = r;
      } catch (e) {
        if (e instanceof n.InputError) res = fail(e.message);
        else { console.error("mcp tool failed:", e?.message ?? e); res = fail(`Tool error: ${String(e?.message ?? e).slice(0, 300)}`); }
      }
      break;
    }
    default:
      return isNote ? null : rpcError(msg.id, -32601, `Method not found: ${method}`);
  }
  return isNote ? null : rpcResult(msg.id, res);
}

const H = { ...CORS, "content-type": "application/json; charset=utf-8", "Cache-Control": "no-store" };

export async function POST(req) {
  let body;
  try { body = await req.json(); } catch { return new Response(JSON.stringify(rpcError(null, -32700, "Parse error")), { status: 400, headers: H }); }
  if (Array.isArray(body)) {
    const out = (await Promise.all(body.map((m) => handle(m, req)))).filter(Boolean);
    return out.length ? new Response(JSON.stringify(out), { status: 200, headers: H }) : new Response(null, { status: 202, headers: CORS });
  }
  const out = await handle(body, req);
  return out ? new Response(JSON.stringify(out), { status: 200, headers: H }) : new Response(null, { status: 202, headers: CORS });
}

export function GET() {
  return new Response(JSON.stringify({ error: "This MCP endpoint speaks Streamable HTTP with JSON responses: POST JSON-RPC here. No SSE stream.", server: SERVER, tools: TOOLS.map((t) => t.name), docs: `${BASE}/#mcp` }), { status: 405, headers: { ...H, Allow: "POST, OPTIONS" } });
}
export const DELETE = () => new Response(null, { status: 405, headers: { ...CORS, Allow: "POST, OPTIONS" } });
export const OPTIONS = () => new Response(null, { status: 204, headers: CORS });
