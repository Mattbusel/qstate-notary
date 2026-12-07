// GET /api/swap: what qstate swap does, the fee and its basis, every source and fee recipient.
import { json } from "../../lib/x402.js";
import { serviceInfo } from "../../lib/swap/quote.js";
import { options } from "../../lib/swap/http.js";
export const GET = () => json(serviceInfo());
export const OPTIONS = options;
