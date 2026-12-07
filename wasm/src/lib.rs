//! Thin WASM layer over the `qstate` crate (crates.io 0.1.0) for the Tensorust post-quantum notary.
//! All cryptography is qstate's: `HybridSecretKey::from_seed`, `hybrid::sign`, `hybrid::verify_report`.
//! Default suite: ML-DSA-87 (FIPS 204) AND SLH-DSA-SHAKE-256f (FIPS 205); a signature is valid only if both halves verify.

use std::cell::RefCell;

use qstate::hybrid::{self, HybridSignature};
use qstate::{HybridPublicKey, HybridSecretKey, MasterSeed, SignatureSuite};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

thread_local! {
    // (suite id, seed tag) -> derived secret key, so repeated calls skip key derivation.
    static KEY: RefCell<Option<(String, [u8; 32], HybridSecretKey)>> = const { RefCell::new(None) };
}

fn err(e: impl core::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

fn parse_suite(suite: &str) -> Result<SignatureSuite, JsError> {
    if suite.is_empty() || suite == "default" {
        return Ok(SignatureSuite::DEFAULT);
    }
    suite.parse::<SignatureSuite>().map_err(err)
}

fn with_key<T>(seed: &[u8], suite: &str, f: impl FnOnce(&HybridSecretKey) -> Result<T, JsError>) -> Result<T, JsError> {
    let suite = parse_suite(suite)?;
    let seed_copy = Zeroizing::new(seed.to_vec());
    let master = MasterSeed::from_slice(&seed_copy).map_err(err)?;
    KEY.with(|cell| {
        let mut slot = cell.borrow_mut();
        let sid = suite.id();
        let hit = match slot.as_ref() {
            Some((s, tag, _)) => *s == sid && *tag == seed_tag(&seed_copy),
            None => false,
        };
        if !hit {
            let sk = HybridSecretKey::from_seed(&master, suite);
            *slot = Some((sid, seed_tag(&seed_copy), sk));
        }
        f(&slot.as_ref().expect("key cached").2)
    })
}

// Cache tag (never leaves WASM memory): qstate's domain-separated SHA3-256 of the seed under a cache-only label.
fn seed_tag(seed: &[u8]) -> [u8; 32] {
    qstate::hash::sha3_256_ds("notary-wasm-cache", &[seed])
}

/// The default suite id, e.g. "ml-dsa-87+slh-dsa-shake-256f".
#[wasm_bindgen]
pub fn default_suite() -> String {
    SignatureSuite::DEFAULT.id()
}

/// Human-readable suite name for a suite id ("" = default).
#[wasm_bindgen]
pub fn suite_name(suite: &str) -> Result<String, JsError> {
    Ok(parse_suite(suite)?.name())
}

/// Every suite id qstate supports, newline-separated.
#[wasm_bindgen]
pub fn list_suites() -> String {
    SignatureSuite::list_all().iter().map(|s| s.id()).collect::<Vec<_>>().join("\n")
}

/// Encoded public key (qstate `HybridPublicKey::to_bytes`) for a 32-byte master seed.
#[wasm_bindgen]
pub fn public_key(seed: &[u8], suite: &str) -> Result<Vec<u8>, JsError> {
    with_key(seed, suite, |sk| Ok(sk.public_key().to_bytes()))
}

/// Sign `msg` under FIPS context `ctx` (hedged, OS randomness). Returns `HybridSignature::to_bytes`.
#[wasm_bindgen]
pub fn sign(seed: &[u8], suite: &str, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, JsError> {
    with_key(seed, suite, |sk| Ok(hybrid::sign(sk, msg, ctx).map_err(err)?.to_bytes()))
}

/// Fingerprint (32 bytes) of an encoded public key.
#[wasm_bindgen]
pub fn fingerprint(pk: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(HybridPublicKey::from_bytes(pk).map_err(err)?.fingerprint().to_vec())
}

/// Suite id of an encoded public key.
#[wasm_bindgen]
pub fn public_key_suite(pk: &[u8]) -> Result<String, JsError> {
    Ok(HybridPublicKey::from_bytes(pk).map_err(err)?.suite().id())
}

/// Suite id of an encoded signature.
#[wasm_bindgen]
pub fn signature_suite(sig: &[u8]) -> Result<String, JsError> {
    Ok(HybridSignature::from_bytes(sig).map_err(err)?.suite.id())
}

/// Verify. Returns a bitmask: bit 0 = ML-DSA half verified (or correctly absent), bit 1 = SLH-DSA half verified
/// (or correctly absent). 3 = valid. Decoding errors are thrown.
#[wasm_bindgen]
pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<u8, JsError> {
    let pk = HybridPublicKey::from_bytes(pk).map_err(err)?;
    let sig = HybridSignature::from_bytes(sig).map_err(err)?;
    let r = hybrid::verify_report(&pk, msg, ctx, &sig);
    Ok((r.ml_dsa as u8) | ((r.slh_dsa as u8) << 1))
}
