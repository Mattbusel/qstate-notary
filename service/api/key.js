// GET /api/key: the notary public key and how to verify receipts. Free.
import { json, payInfo } from "../lib/x402.js";
import { key, BASE, PRICE, options } from "../lib/service.js";
import * as n from "../lib/notary.mjs";

export function GET() {
  let k;
  try { k = key(); } catch { return json({ error: "Notary key not configured." }, 503); }
  return json({
    ...n.publicKeyDoc(k, BASE),
    endpoints: {
      notarize: { method: "POST", url: `${BASE}/api/notarize`, price_usd: (PRICE.notarize / 100).toFixed(2) },
      notarize_batch: { method: "POST", url: `${BASE}/api/notarize/batch`, price_usd: (PRICE.batch / 100).toFixed(2), max_hashes: n.MAX_BATCH },
      verify: { method: "POST", url: `${BASE}/api/verify`, price_usd: "0.00" },
      mcp: { transport: "streamable-http", url: `${BASE}/api/mcp` },
    },
    payment: payInfo(),
  }, 200, { "Cache-Control": "public, max-age=300" });
}
export const OPTIONS = options;
