# Post-Quantum Notary: Signed Receipts for Pages, Files & Data

Prove what a web page, file, text or dataset contained, and when, with a receipt that stays unforgeable after quantum computers arrive. Each run hashes your items and signs **one receipt** over all of them with **ML-DSA-87** (NIST FIPS 204, lattice) **and** **SLH-DSA-SHAKE-256f** (NIST FIPS 205, hash-based). The receipt is valid only if both signatures verify. Every item gets its own Merkle inclusion proof, so each one can be checked on its own, offline, years from now.

Signing uses [qstate](https://github.com/Mattbusel/qstate), an open-source (MIT) Rust library, compiled to WebAssembly. Anyone can verify a receipt without Tensorust: with the qstate crate, with the free command-line verifier in [qstate-notary](https://github.com/Mattbusel/qstate-notary/tree/main/verify), with the free [verify API](https://qstate.tensorust.com/), or with the companion Actor **Post-Quantum Signature Verifier**.

## What you can notarize
- **Web pages and files (URLs):** downloaded, hashed, and a copy of the exact bytes (up to 9 MB each) saved next to the receipt. Use it for evidence capture: terms of service, prices, press statements, listings, competitor claims.
- **Any Apify dataset:** pick the output of any scraper run; every item is serialized as canonical JSON (sorted keys) and hashed. Seal what you scraped before you hand it to a client, a court or an auditor.
- **Texts:** contracts, approvals, model outputs, log lines.
- **Digests you computed yourself:** hash a file locally and send only the hash; the data never leaves your machine.

## Quick start
1. Paste URLs, texts or hashes, or pick a dataset.
2. Optional: set a context label (case number, invoice, build id). It is signed with the digests.
3. Run. Results:
   - **Dataset:** one row per item with its digest, leaf index, Merkle root and audit path (`inclusionVerified` is checked before the row is written).
   - **Key-value store:** `RECEIPT` (the signed receipt), `PUBLIC_KEY`, `RUN_SUMMARY`, and `SNAPSHOT-00000`... for URLs.

Keep the `RECEIPT` record and the rows (or export them). Together they are the proof.

## Why post-quantum, and why two signatures
A receipt signed with RSA or ECDSA can be forged by anyone with a large enough quantum computer, and evidence often has to hold up for a decade or more. This notary uses the two NIST post-quantum signature standards together, at their highest security levels, built on different mathematics (module lattices and hash functions). If you only need a timestamp for this week, a classical notary is cheaper; this Actor is for records that must stay trustworthy for a long time.

## What makes it different
- **Post-quantum and hybrid:** two FIPS signatures per receipt (4,627-byte ML-DSA-87 plus 49,856-byte SLH-DSA-SHAKE-256f), not a classical signature.
- **One signature for a whole run:** a single receipt covers up to 100,000 items through an RFC 9162 (Certificate Transparency) Merkle tree; each row carries the audit path that ties it to the signed root.
- **Verifiable without us:** open-source verifier, open receipt format, public key published at https://qstate.tensorust.com/api/key. No account or API call is needed to check a receipt.
- **Exact bytes kept:** URL snapshots are stored with the receipt, so you can show what the digest was computed over.
- **Canonical JSON for datasets:** the same item hashes the same way anywhere (sorted keys), so a third party can recompute your digests from the exported data.

## Pricing (pay per event)
| Event | Price | When |
|---|---|---|
| Receipt signed | $0.01 | once per run (or once per item with "One standalone receipt per item") |
| Item notarized | $0.0015 | per item row (lower on higher Apify plans) |

Error rows (bad URL, bad hash) are free. Worked examples at the base price:
| Run | Cost |
|---|---|
| 5 web pages | $0.01 + 5 x $0.0015 = $0.0175 |
| 1,000 dataset items | $0.01 + 1,000 x $0.0015 = $1.51 |
| 10 items, one receipt each | 10 x ($0.01 + $0.0015) = $0.115 |

The run stops cleanly at your maximum charge.

## Receipt format
`RECEIPT.message` holds the signed text: `qstate-notary/v1`, then `type=batch`, `hash_alg`, `merkle=rfc9162-sha256`, `count`, `root`, `context`, `time` (UTC, the notary's clock), `nonce` and `key` (notary key fingerprint), one per line. `RECEIPT.signature` is the base64 qstate hybrid signature over that text with FIPS context string `tensorust.qstate-notary.v1`. Leaf hash: SHA-256(0x00 || digest); node hash: SHA-256(0x01 || left || right); proofs verify exactly as RFC 9162 section 2.1.3.2.

Verify offline in Rust:
```rust
let pk  = qstate::HybridPublicKey::from_bytes(&hex_decode(PUBLIC_KEY_HEX))?;
let sig = qstate::HybridSignature::from_bytes(&base64_decode(&receipt.signature))?;
assert!(qstate::verify(&pk, receipt.message.as_bytes(), b"tensorust.qstate-notary.v1", &sig));
```

## API, MCP and integrations
- **Apify API:** `POST https://api.apify.com/v2/acts/tensorust~post-quantum-notary/run-sync-get-dataset-items?token=...` with the input JSON.
- **Zapier, Make, n8n:** use the Apify integration and pick this Actor; pass a datasetId from a previous step to seal its output automatically.
- **MCP:** add the Apify MCP server and call this Actor as a tool, or use the notary's own remote MCP server at `https://qstate.tensorust.com/api/mcp` (pay per call over x402).
- **Without Apify:** `POST https://qstate.tensorust.com/api/notarize` ($0.01 per receipt in USDC on Base over x402).

## FAQ
**Is the time a legal timestamp?** It is the notary's clock (UTC) at signing, attested by the signature. It is not an RFC 3161 timestamp token and not a blockchain anchor.

**Does Tensorust see my data?** For URLs and texts the Actor computes the digest inside your run. Only digests and the Merkle root are signed. If you send hashes, the data never leaves your machine.

**Can I check one item without the others?** Yes. Each row's audit path plus the signed root proves that item's digest was in the batch.

**What if Tensorust disappears?** Receipts verify offline with the open-source code and the published public key; nothing calls home.

## Honest limits
- qstate is experimental research software and has not been audited. The RustCrypto `ml-dsa` and `slh-dsa` crates it builds on state that they have not been independently audited.
- Both halves of the notary key derive from one 32-byte seed through SHAKE256 (qstate documents exactly what the combination claims).
- A receipt proves that a digest was presented to the notary at that time with that context. It does not prove who created the data or that a web page showed the same content to every visitor.
- Pages that need a browser or a login are fetched as plain HTTP; what you get is what the server returned to this request.

## Measured runs (Apify platform, 512 MB, 2026-12-07)
| Run | Items | Total run time | Signing | Peak memory |
|---|---|---|---|---|
| Prefill: 2 web pages + 1 text (run zgRq9eAmVzAghmMHm) | 3 | 2.9 s | 363 to 386 ms | |
| 10,000 supplied SHA-256 digests (run J4EhCXH0Yk0G0LPLS) | 10,000 | 7.7 s | 423 ms (one signature) | 74 MB |
| Spending cap $0.016 on 5 texts (run tztexFskUFC5Zc9Sq) | 3 | 1.7 s | 386 ms | |

The cap run notarized exactly the 3 items the cap covered and stopped. Runs with only bad input (bad digest, ftp:// URL, HTTP 404) finish SUCCEEDED with free error rows and no charge. Every item row is checked against the signed root before it is written (`inclusionVerified`), and the companion verifier re-checked a notary run's rows independently (3 of 3 valid).
