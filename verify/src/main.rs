//! Offline verifier for qstate notary receipts (`qstate-notary/v1`).
//!
//! Usage:
//!   qstate-notary-verify <public_key.hex> <receipt.json> [--item <item.json>] [--hash <hex>]
//!
//! `public_key.hex` is the notary public key from https://qstate.tensorust.com/api/key (`public_key_hex`); pin it.
//! A batch response's `receipt` is the receipt; pass one of its `items` with --item to check that digest's
//! RFC 9162 inclusion proof. Exit code 0 = valid, 1 = invalid, 2 = usage or input error.

use std::process::ExitCode;

use base64::Engine as _;
use qstate::hash::{from_hex, to_hex};
use qstate::{HybridPublicKey, HybridSignature};
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIPS_CONTEXT: &[u8] = b"tensorust.qstate-notary.v1";
const FORMAT: &str = "qstate-notary/v1";

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::from(0),
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn fields(message: &str) -> Result<Vec<(String, String)>, String> {
    let mut lines = message.split('\n');
    if lines.next() != Some(FORMAT) {
        return Err(format!("message does not start with {FORMAT}"));
    }
    lines
        .map(|l| l.split_once('=').map(|(k, v)| (k.to_owned(), v.to_owned())).ok_or_else(|| format!("bad line: {l}")))
        .collect()
}

fn field<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str())
}

fn leaf_hash(d: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update([0u8]).chain_update(d).finalize().into()
}

fn node_hash(l: &[u8], r: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update([1u8]).chain_update(l).chain_update(r).finalize().into()
}

/// RFC 9162 section 2.1.3.2.
fn verify_inclusion(leaf: &[u8], index: u64, size: u64, path: &[Vec<u8>], root: &[u8]) -> bool {
    if index >= size {
        return false;
    }
    let (mut fn_, mut sn) = (index, size - 1);
    let mut r = leaf_hash(leaf);
    for p in path {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && r.as_slice() == root
}

fn run() -> Result<bool, String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        return Err("usage: qstate-notary-verify <public_key.hex> <receipt.json> [--item <item.json>] [--hash <hex>]".into());
    }
    let pk_hex = read(&args[1])?;
    let pk_bytes = from_hex(pk_hex.trim()).ok_or("public key file is not hex")?;
    let pk = HybridPublicKey::from_bytes(&pk_bytes).map_err(|e| format!("public key: {e}"))?;
    let mut receipt: Value = serde_json::from_str(&read(&args[2])?).map_err(|e| format!("receipt: {e}"))?;
    // Accept a whole batch response ({receipt, items}) as well as a bare receipt.
    if receipt.get("receipt").is_some() {
        receipt = receipt["receipt"].clone();
    }
    let (mut item, mut want_hash) = (None, None);
    let mut i = 3;
    while i < args.len() {
        match (args[i].as_str(), args.get(i + 1)) {
            ("--item", Some(p)) => item = Some(serde_json::from_str::<Value>(&read(p)?).map_err(|e| format!("item: {e}"))?),
            ("--hash", Some(h)) => want_hash = Some(h.trim().to_lowercase()),
            _ => return Err(format!("unknown argument {}", args[i])),
        }
        i += 2;
    }

    let message = receipt["message"].as_str().ok_or("receipt has no message")?;
    let sig_b64 = receipt["signature"].as_str().ok_or("receipt has no signature")?;
    let sig_bytes = base64::engine::general_purpose::STANDARD.decode(sig_b64).map_err(|e| format!("signature base64: {e}"))?;
    let sig = HybridSignature::from_bytes(&sig_bytes).map_err(|e| format!("signature: {e}"))?;
    let report = qstate::hybrid::verify_report(&pk, message.as_bytes(), FIPS_CONTEXT, &sig);
    let f = fields(message)?;

    let key_ok = field(&f, "key") == Some(to_hex(&pk.fingerprint()).as_str());
    // Every field the JSON shows must equal the signed message.
    let mut mismatch = Vec::new();
    for (k, v) in &f {
        if let Some(j) = receipt.get(k) {
            let js = j.as_str().map(str::to_owned).unwrap_or_else(|| j.to_string());
            if k != "key" && js != *v {
                mismatch.push(k.clone());
            }
        }
    }
    let mut ok = report.valid() && key_ok && mismatch.is_empty();
    println!("signature   ML-DSA-87: {}  SLH-DSA-SHAKE-256f: {}", report.ml_dsa, report.slh_dsa);
    println!("notary key  {}", if key_ok { "matches the message" } else { "DOES NOT match the message" });
    if !mismatch.is_empty() {
        println!("fields      differ from the signed message: {}", mismatch.join(", "));
    }
    for k in ["type", "hash_alg", "hash", "count", "root", "context", "time", "nonce"] {
        if let Some(v) = field(&f, k) {
            println!("{k:<11} {v}");
        }
    }

    match field(&f, "type") {
        Some("batch") => {
            if let Some(it) = item {
                let h = it["hash"].as_str().ok_or("item has no hash")?.to_lowercase();
                let leaf = from_hex(&h).ok_or("item hash is not hex")?;
                let idx = it["index"].as_u64().ok_or("item has no index")?;
                let size: u64 = field(&f, "count").and_then(|c| c.parse().ok()).ok_or("batch message has no count")?;
                let root = from_hex(field(&f, "root").ok_or("batch message has no root")?).ok_or("root is not hex")?;
                let path: Vec<Vec<u8>> = it["audit_path"].as_array().ok_or("item has no audit_path")?.iter().map(|p| p.as_str().and_then(from_hex).ok_or("audit path entry is not hex")).collect::<Result<_, _>>()?;
                let inc = verify_inclusion(&leaf, idx, size, &path, &root);
                println!("inclusion   item {idx} ({h}): {inc}");
                ok &= inc;
                if let Some(w) = &want_hash {
                    ok &= *w == h;
                }
            }
        }
        Some("single") => {
            if let Some(w) = &want_hash {
                let m = field(&f, "hash") == Some(w.as_str());
                println!("hash        {}", if m { "matches --hash" } else { "DOES NOT match --hash" });
                ok &= m;
            }
        }
        _ => return Err("unknown receipt type".into()),
    }
    println!("{}", if ok { "VALID" } else { "INVALID" });
    Ok(ok)
}
