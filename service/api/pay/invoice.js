// Tensorust Pay. POST /api/pay/invoice: a store creates an invoice (fiat amount, payout asset and wallet, order id,
// signed webhook); with Authorization: Bearer <store API key> the store's payout and webhook settings apply.
// GET /api/pay/invoice?id=inv_...: status, payment addresses and the paid transaction.
import { body, handle, options } from "../../lib/swap/http.js";
import { createInvoice, invoiceStatus } from "../../lib/pay/invoice.js";
export const POST = (req) => handle(async () => createInvoice(await body(req), req.headers.get("authorization")));
export const GET = (req) => handle(async () => invoiceStatus(Object.fromEntries(new URL(req.url).searchParams.entries())));
export const OPTIONS = options;
