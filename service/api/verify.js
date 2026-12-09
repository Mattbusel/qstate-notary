// POST /api/verify: free. Either {receipt, item?, public_key?} for a notary receipt (defaults to the notary key), or
// {public_key, message, context, signature} for any qstate signature of any of its 51 suites.
import { json } from "../lib/x402.js";
import { key, readBody, options, BASE } from "../lib/service.js";
import * as n from "../lib/notary.mjs";

export async function POST(req) {
  const b = await readBody(req);
  if (b.error) return json({ error: b.error }, 400);
  if (b.empty) return json({ error: "Send {receipt} (from /api/notarize or /api/notarize/batch, optionally with item {hash, index, audit_path}), {run} (a Tensorust Actor RUN_RECEIPT record, optionally with items and input) or {public_key, message, context, signature}.", docs: `${BASE}/` }, 400);
  const body = b.body;
  try {
    if (body.run) {
      // A Tensorust Actor RUN_RECEIPT record, optionally with the run's dataset items and INPUT record.
      const r = n.verifyRun(body.run, key().public_key, { items: Array.isArray(body.items) ? body.items : undefined, input: body.input });
      return json({ ...r, checked_against: `notary key ${key().fingerprint}` });
    }
    if (body.receipt) {
      const pk = body.public_key ? Buffer.from(String(body.public_key).replace(/^0x/, ""), "hex") : key().public_key;
      const r = n.verifyReceipt(body.receipt, pk, body.item ?? (body.hash ? { hash: body.hash } : undefined));
      return json({ ...r, checked_against: body.public_key ? "public_key you supplied" : `notary key ${key().fingerprint}` });
    }
    if (body.signature && body.public_key) return json(n.verifySignature(body));
    return json({ error: "Send {receipt} or {public_key, message, context, signature}." }, 400);
  } catch (e) {
    if (e instanceof n.InputError) return json({ error: e.message }, 400);
    console.error("verify failed:", e?.message ?? e);
    return json({ valid: false, error: String(e?.message ?? e).slice(0, 300) }, 400);
  }
}
export const OPTIONS = options;
export const GET = () => json({ usage: "POST JSON {receipt, item?} or {public_key, message, context, signature}. Free.", docs: `${BASE}/` });
