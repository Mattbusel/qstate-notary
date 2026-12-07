# qstate-notary

Post-quantum notary receipts built on [qstate](https://github.com/Mattbusel/qstate) ([crates.io](https://crates.io/crates/qstate)). A receipt is a signature with ML-DSA-87 (FIPS 204) **and** SLH-DSA-SHAKE-256f (FIPS 205) over a digest, a context string, the notary's UTC time and a nonce; it is valid only if both halves verify.

Live service: **https://qstate.tensorust.com** (Tensorust LLC)

| Channel | What | Price |
|---|---|---|
| HTTP, x402 (USDC on Base) | `POST /api/notarize` (one digest), `POST /api/notarize/batch` (up to 1,000 digests, one signature over an RFC 9162 Merkle root, an inclusion proof per digest) | $0.01 / $0.10 per call |
| HTTP, free | `POST /api/verify`, `GET /api/key` | free |
| MCP (Streamable HTTP) | `https://qstate.tensorust.com/api/mcp`: `notarize_hash`, `notarize_batch` (x402 MCP transport), `verify_receipt`, `verify_signature`, `get_public_key`, `sha256_text` | same |
| Apify Store | [Post-Quantum Notary](https://apify.com/tensorust/post-quantum-notary) (web pages, files, texts, digests, datasets), [Post-Quantum Signature Verifier](https://apify.com/tensorust/post-quantum-signature-verifier) | pay per event |

Notary key fingerprint: `df61d8eb9f99059c5b256b1abe624cabe599bae391961653e6ef1fd422fe806a` (full key at `/api/key`).

## Layout
- `wasm/`: the qstate crate behind a small wasm-bindgen API (sign, verify, public key, fingerprint, suites). `cargo test --release` runs the round trip natively.
- `core/notary.mjs`: receipt format, RFC 9162 Merkle tree and proofs, receipt and signature verification. Shared by the service and the Actors (`node scripts/sync-core.mjs`).
- `service/`: Vercel functions (REST, MCP, x402 terms with Bazaar discovery) and the docs page.
- `actors/`: the two Apify Actors.
- `verify/`: offline command-line verifier in Rust, using the qstate crate directly.
- `scripts/smoke.mjs`: end-to-end check of the WASM build (CI runs it, then checks its receipts with `verify/`).

## Verify a receipt offline
```
cargo run --release --manifest-path verify/Cargo.toml -- notary-pk.hex receipt.json [--hash <hex>]
cargo run --release --manifest-path verify/Cargo.toml -- notary-pk.hex batch.json --item item.json
```
`notary-pk.hex` is `public_key_hex` from https://qstate.tensorust.com/api/key. Exit code 0 = valid.

The signed text is the receipt's `message` (`qstate-notary/v1` followed by `key=value` lines); the signature is `qstate::hybrid::sign` over it with FIPS context `tensorust.qstate-notary.v1`. Batch leaves are the digest bytes, leaf hash `SHA-256(0x00 || d)`, node hash `SHA-256(0x01 || l || r)` (RFC 9162 section 2.1).

## Limits
- `time` is the notary's clock, attested by the signature; not an RFC 3161 token or a blockchain anchor.
- qstate is experimental research software and has not been audited; neither have the RustCrypto `ml-dsa` and `slh-dsa` crates it uses. Both halves of a qstate key derive from one seed through SHAKE256 (see qstate's `hybrid` module docs for what the combination claims).

MIT licensed.
