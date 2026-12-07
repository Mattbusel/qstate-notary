// Tensorust Pay. POST /api/pay/checkout {invoice, asset, refund_to?}: the buyer picked a coin and chain; returns a
// single-use deposit address (Relay strict, exact output) that delivers the invoice's payout amount to the store.
import { body, handle, options } from "../../lib/swap/http.js";
import { createAttempt } from "../../lib/pay/invoice.js";
export const POST = (req) => handle(async () => createAttempt(await body(req)));
export const OPTIONS = options;
