// POST /api/swap/receipt: post-quantum notary receipt for an executed swap (free).
import { body, handle, options } from "../../lib/swap/http.js";
import { swapReceipt } from "../../lib/swap/receipt.js";
export const POST = (req) => handle(async () => swapReceipt(await body(req)));
export const OPTIONS = options;
