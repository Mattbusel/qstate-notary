// POST /api/swap/zora-coin: unsigned Zora coin deploy with Tensorust as platform referrer.
import { body, handle, options } from "../../lib/swap/http.js";
import { zoraCreateCoin } from "../../lib/swap/zora.js";
export const POST = (req) => handle(async () => zoraCreateCoin(await body(req)));
export const OPTIONS = options;
