# Changelog

## 1.0 update (2026-12-09)
- New: verify **Tensorust Actor runs** (txp/1 `RUN_RECEIPT`): signature, manifest hash, and the Merkle root and row count recomputed from every dataset item, plus the input hash. Inputs: the run's key-value store and dataset (pickers), or public URLs of the receipt and items. One verification per run.
- Shows the run receipt's Bitcoin anchor (OpenTimestamps) and checks that its proof commits to the signed receipt (`anchorCommitsToReceipt`).

## 1.0 (2026-12-07)
- First release. Verifies qstate notary receipts (single and batch with RFC 9162 inclusion proofs, from a receipt, a receipt URL or a Post-Quantum Notary dataset) and any qstate signature in its 51 suites, with per-half ML-DSA and SLH-DSA results.
- Verification: qstate 0.1.0 (crates.io) compiled to WebAssembly.
- README: measured platform runs.
