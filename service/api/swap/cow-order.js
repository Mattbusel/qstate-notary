// POST /api/swap/cow-order: submit a taker-signed CoW order that carries the Tensorust partner fee.
import { body, handle, options } from "../../lib/swap/http.js";
import { submitCowOrder } from "../../lib/swap/receipt.js";
export const POST = (req) => handle(async () => submitCowOrder(await body(req)));
export const OPTIONS = options;
