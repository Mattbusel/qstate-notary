// Tensorust Pay. GET /api/pay/sweep with Authorization: Bearer $CRON_SECRET (the hourly Vercel cron): re-check open
// invoices that have payment addresses and retry undelivered invoice.paid webhooks.
import { handle } from "../../lib/swap/http.js";
import { sweep } from "../../lib/pay/invoice.js";
import { SwapError } from "../../lib/swap/util.js";
export const GET = (req) => handle(async () => {
  const secret = process.env.CRON_SECRET?.trim();
  if (!secret || req.headers.get("authorization") !== `Bearer ${secret}`) throw new SwapError("unauthorized", 401);
  return sweep();
});
