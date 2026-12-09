// POST /api/actor-receipt: signs the manifest hash of a Tensorust Apify Actor run (type=run receipt).
// Only Tensorust's own Actors hold the bearer secret (ACTOR_RECEIPT_SECRET, a secret environment variable on each
// Actor version), so a type=run receipt means "a Tensorust Actor produced this run". Not sold; verification is free
// at /api/verify.
import { timingSafeEqual } from "node:crypto";
import { json } from "../lib/x402.js";
import { key, readBody, options, BASE } from "../lib/service.js";
import * as n from "../lib/notary.mjs";

function authorized(req) {
  const want = process.env.ACTOR_RECEIPT_SECRET?.trim();
  const got = (req.headers.get("authorization") ?? "").replace(/^Bearer\s+/i, "").trim();
  if (!want || !got) return false;
  const a = Buffer.from(want);
  const b = Buffer.from(got);
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function POST(req) {
  if (!authorized(req)) {
    return json({ error: "Run receipts are issued only to Tensorust Actors. Verify any receipt free at /api/verify.", docs: `${BASE}/actors` }, 401);
  }
  const b = await readBody(req);
  if (b.error) return json({ error: b.error }, 400);
  if (b.empty) return json({ error: "Send {hash, context}." }, 400);
  try {
    const receipt = n.notarizeRun(key(), b.body, BASE);
    // Anchor the signed message to Bitcoin through OpenTimestamps (never blocks the receipt: 5 s cap, may be "unavailable").
    receipt.anchor = await n.otsAnchor(receipt.message).catch((e) => ({ method: "opentimestamps", status: "unavailable", error: String(e?.message ?? e).slice(0, 200) }));
    return json(receipt);
  } catch (e) {
    if (e instanceof n.InputError) return json({ error: e.message }, 400);
    console.error("actor-receipt: signing failed:", e?.message ?? e);
    return json({ error: "Signing failed." }, 500);
  }
}
export const OPTIONS = options;
export const GET = () => json({ usage: "Issued to Tensorust Apify Actors only. Verify a run receipt free: POST /api/verify {run: <RUN_RECEIPT record>, items?: [...dataset items]}.", docs: `${BASE}/actors` });
