import { json, x402Config } from "../lib/x402.js";
import { key } from "../lib/service.js";
export function GET() {
  let fp = null;
  try { fp = key().fingerprint; } catch { /* not configured */ }
  const c = x402Config();
  return json({ ok: Boolean(fp && c), key_fingerprint: fp, payments: c ? { network: c.network, facilitator: c.facilitatorUrl } : null });
}
