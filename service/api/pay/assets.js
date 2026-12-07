// Tensorust Pay. GET /api/pay/assets: payout and payment assets, price currencies, the fee and invoice limits.
import { handle, options } from "../../lib/swap/http.js";
import { assetsInfo } from "../../lib/pay/invoice.js";
export const GET = () => handle(async () => assetsInfo());
export const OPTIONS = options;
