// POST /api/swap/quote: quote + unsigned transaction with the Tensorust integrator fee; spending-policy gate.
// ?dry=1 (or {"dry": true}) prices without releasing a transaction.
import { body, handle, options } from "../../lib/swap/http.js";
import { quoteSwap } from "../../lib/swap/quote.js";
const run = (req) => handle(async () => {
  const b = await body(req);
  const dry = new URL(req.url).searchParams.get("dry") === "1" || b.dry === true || b.dry === "1" || req.method === "GET";
  return quoteSwap(b, { dry });
});
export const POST = run;
export const GET = run;
export const OPTIONS = options;
