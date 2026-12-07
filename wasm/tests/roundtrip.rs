// Host-side check of the exported functions (runs natively with `cargo test --release`).
use qstate_notary_wasm::*;

fn ok<T, E>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(_) => panic!("unexpected error"),
    }
}

#[test]
fn sign_verify_roundtrip_default_suite() {
    let seed = [7u8; 32];
    let pk = ok(public_key(&seed, ""));
    assert_eq!(ok(public_key_suite(&pk)), default_suite());
    let msg = b"qstate-notary/v1\ntype=single\nhash=00";
    let ctx = b"tensorust.qstate-notary.v1";
    let sig = ok(sign(&seed, "", msg, ctx));
    assert_eq!(ok(signature_suite(&sig)), default_suite());
    assert_eq!(ok(verify(&pk, msg, ctx, &sig)), 3);
    assert_eq!(ok(verify(&pk, b"other", ctx, &sig)), 0);
    assert_eq!(ok(verify(&pk, msg, b"other-ctx", &sig)), 0);
    let mut bad = sig.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(ok(verify(&pk, msg, ctx, &bad)), 1);
    assert_eq!(ok(fingerprint(&pk)).len(), 32);
    assert!(list_suites().lines().count() >= 51);
}
