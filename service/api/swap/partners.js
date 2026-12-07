// GET /api/swap/partners: revenue-share partners. GET /api/swap/partners?id=<id>: that partner's routed volume, share
// paid inside the swaps, share owed from the ledger and weekly payouts.
import { handle, options } from "../../lib/swap/http.js";
import { partnerLedger } from "../../lib/swap/ledger.js";
export const GET = (req) => handle(async () => partnerLedger(Object.fromEntries(new URL(req.url).searchParams.entries())));
export const OPTIONS = options;
