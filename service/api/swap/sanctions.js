// GET /api/swap/sanctions: which OFAC SDN list version qstate swap screens against (no addresses returned).
// GET /api/swap/sanctions?refresh=1 with Authorization: Bearer $CRON_SECRET (the daily Vercel cron): reload SDN.XML.
import { handle, options } from "../../lib/swap/http.js";
import { refreshSanctions, sanctionsStatus } from "../../lib/swap/sanctions.js";
import { SwapError } from "../../lib/swap/util.js";
export const GET = (req) => handle(async () => {
  const u = new URL(req.url);
  if (u.searchParams.get("refresh") === "1") {
    const secret = process.env.CRON_SECRET?.trim();
    if (!secret || req.headers.get("authorization") !== `Bearer ${secret}`) throw new SwapError("unauthorized", 401);
    return { status: 200, body: { refreshed: await refreshSanctions() } };
  }
  return { status: 200, body: await sanctionsStatus() };
});
export const OPTIONS = options;
