// POST /api/swap/deposit: a Relay deposit address that converts what is sent to it (any supported token, EVM chains,
// Solana or Bitcoin) and delivers to a recipient, exact output for invoices or reusable for auto-conversion.
// GET /api/swap/deposit?address=<deposit address>: what arrived, what was delivered, a PQ receipt per filled deposit.
import { body, handle, options } from "../../lib/swap/http.js";
import { createDeposit, depositStatus } from "../../lib/swap/deposit.js";
export const POST = (req) => handle(async () => createDeposit(await body(req)));
export const GET = (req) => handle(async () => depositStatus(Object.fromEntries(new URL(req.url).searchParams.entries())));
export const OPTIONS = options;
