// POST /api/notarize/batch: up to 1,000 digests, one hybrid signature over their RFC 9162 Merkle root, an inclusion proof
// per digest. $0.10 in USDC on Base over x402.
import { paid, batchTerms, key, BASE, options } from "../../lib/service.js";
import * as n from "../../lib/notary.mjs";

const validate = (b) => {
  const a = n.checkAlg(b.hash_alg);
  if (!Array.isArray(b.hashes) || b.hashes.length === 0) throw new n.InputError("hashes must be a non-empty array of hex digests");
  if (b.hashes.length > n.MAX_BATCH) throw new n.InputError(`at most ${n.MAX_BATCH} hashes per batch`);
  b.hashes.forEach((h, i) => { try { n.checkHash(h, a); } catch (e) { throw new n.InputError(`hashes[${i}]: ${e.message}`); } });
  n.checkContext(b.context);
};
const handle = (req) => paid(req, batchTerms, validate, (b) => n.notarizeBatch(key(), b, BASE));

export const POST = handle;
export const GET = handle;
export const OPTIONS = options;
