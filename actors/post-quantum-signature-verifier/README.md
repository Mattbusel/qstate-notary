# Post-Quantum Signature Verifier: ML-DSA, SLH-DSA & Receipts

Check post-quantum signatures in bulk, with each half reported separately. Verifies:

- **qstate notary receipts** (from the **Post-Quantum Notary** Actor or https://qstate.tensorust.com): the hybrid ML-DSA-87 + SLH-DSA-SHAKE-256f signature, that every field shown matches the signed message, that the receipt names the expected key, and for batch receipts each item's RFC 9162 Merkle inclusion proof.
- **Any qstate signature** in all 51 of its suites: ML-DSA-44, ML-DSA-65 or ML-DSA-87 (NIST FIPS 204) paired with any of the 12 SLH-DSA parameter sets (NIST FIPS 205), or either algorithm alone.

Verification is done by [qstate](https://github.com/Mattbusel/qstate), an open-source (MIT) Rust library, compiled to WebAssembly. Nothing is sent anywhere: receipts are checked inside your run against a public key you control (default: the Tensorust notary key, fingerprint `df61d8eb9f99059c5b256b1abe624cabe599bae391961653e6ef1fd422fe806a`, published at https://qstate.tensorust.com/api/key).

## Quick start
- **Check a receipt:** paste its URL (for example the `RECEIPT` record of a notary run) or the JSON. Add batch items `{hash, index, audit_path}` to check that they are in the batch.
- **Check a whole notary run:** pick the run's dataset. Every row's digest and audit path is checked against its receipt.
- **Check qstate signatures:** give `[{publicKey, message, context, signature}]` (hex or base64).

Each verdict row says `valid`, plus `mlDsa` and `slhDsa` (each half), `inclusion` (batch items), `fieldsMatch` and the signed time and context.

## Why per-half results
A hybrid signature is only as useful as its weakest check. This Actor evaluates both halves every time (no short-circuit, as in qstate) and reports each, so you can see exactly which part failed: a corrupted SLH-DSA half, a relabelled suite, a field edited after signing, or a digest that was never in the batch.

## Pricing (pay per event)
| Event | Price |
|---|---|
| Verification (one verdict row) | $0.0015 (lower on higher Apify plans) |

Rows the Actor cannot decode at all (not a receipt, bad base64) are free. A signature that decodes but does not verify is a verdict and is charged. Examples: 1 receipt $0.0015; a 1,000-row notary run $1.50.

## API and integrations
- `POST https://api.apify.com/v2/acts/tensorust~post-quantum-signature-verifier/run-sync-get-dataset-items?token=...`
- Zapier, Make and n8n through the Apify integration; chain it after a Post-Quantum Notary run to re-check receipts before you rely on them.
- Without Apify: `POST https://qstate.tensorust.com/api/verify` (free) or the offline command-line verifier in https://github.com/Mattbusel/qstate-notary/tree/main/verify.

## FAQ
**Does it support raw FIPS 204/205 signatures from other libraries?** It verifies qstate signatures, which sign a domain-separated message that binds the suite. A bare ML-DSA or SLH-DSA signature made over the raw message by another library will not verify here.

**Which key is trusted?** The one you give in `publicKey`, otherwise the Tensorust notary key. A receipt only proves something if you trust the key it verifies against.

## Honest limits
- qstate is experimental research software and has not been audited; the RustCrypto `ml-dsa` and `slh-dsa` crates it builds on state that they have not been independently audited.
- A valid receipt proves that the digest was presented to the notary at the stated time with that context; it says nothing about who created the data.

## Measured runs (Apify platform, 256 MB, 2026-12-07)
| Run | Verdicts | Result | Run time |
|---|---|---|---|
| Prefill: sample batch receipt + 2 items (run R1Neq43UjzYHWnN4r) | 2 | 2 valid | 1.1 s |
| All rows of a Post-Quantum Notary run (dataset) | 3 | 3 valid | 1.7 s |
| Batch item with a wrong index | 1 | invalid: both signature halves valid, inclusion false | 1.8 s |
| Not a receipt + a malformed public key | 0 | 2 free error rows, nothing charged | 1.8 s |
