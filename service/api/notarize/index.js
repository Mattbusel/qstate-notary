// POST /api/notarize: one digest in, one post-quantum notary receipt out. $0.01 in USDC on Base over x402.
import { paid, notarizeTerms, key, BASE, options } from "../../lib/service.js";
import * as n from "../../lib/notary.mjs";

const validate = (b) => { const a = n.checkAlg(b.hash_alg); n.checkHash(b.hash, a); n.checkContext(b.context); };
const handle = (req) => paid(req, notarizeTerms, validate, (b) => n.notarize(key(), b, BASE));

export const POST = handle;
export const GET = handle;
export const OPTIONS = options;
