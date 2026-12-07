// Tensorust Pay. POST /api/pay/stores {name, payout: {asset, address}, webhook_url?, partner?}: register a store; the
// response carries its API key and webhook signing secret (shown once). GET with Authorization: Bearer <api key>: the store.
import { body, handle, options } from "../../lib/swap/http.js";
import { createStore, getStore } from "../../lib/pay/invoice.js";
export const POST = (req) => handle(async () => createStore(await body(req)));
export const GET = (req) => handle(async () => getStore(req.headers.get("authorization")));
export const OPTIONS = options;
