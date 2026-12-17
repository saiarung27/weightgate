#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use p256::ecdsa::signature::Signer as _;
use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
use sha2::{Digest as _, Sha256};
use weightgate::{Gate, KeySpec, LicensePolicy, OnMissing, Policy};

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

pub fn fx(rel: &str) -> PathBuf {
    fixtures().join(rel)
}

pub fn pem(name: &str) -> String {
    fs::read_to_string(fx(&format!("keys/{name}.pub.pem"))).unwrap()
}

pub fn priv_pem(name: &str) -> String {
    fs::read_to_string(fx(&format!("keys/{name}.priv.pem"))).unwrap()
}

/// A policy that trusts `keys` and accepts any license (integrity tests).
pub fn open_policy(keys: &[&str]) -> Policy {
    Policy {
        trusted_keys: keys.iter().map(|k| KeySpec { id: (*k).to_owned(), pem: pem(k) }).collect(),
        license: LicensePolicy { allow: None, deny: vec![], on_missing: OnMissing::Allow },
        ..Policy::default()
    }
}

pub fn gate(keys: &[&str]) -> Gate {
    Gate::new(open_policy(keys)).unwrap()
}

pub fn copy_tree(src: &Path, dst: &Path) {
    if src.is_file() {
        fs::copy(src, dst).unwrap();
        return;
    }
    fs::create_dir_all(dst).unwrap();
    for e in fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        copy_tree(&e.path(), &dst.join(e.file_name()));
    }
}

/// Copies a fixture model into a fresh temp dir; returns (guard, path).
pub fn scratch(model_rel: &str) -> (tempfile::TempDir, PathBuf) {
    let td = tempfile::tempdir().unwrap();
    let src = fx(model_rel);
    let dst = td.path().join(src.file_name().unwrap());
    copy_tree(&src, &dst);
    (td, dst)
}

pub fn read_bundle(sig_rel: &str) -> serde_json::Value {
    serde_json::from_slice(&fs::read(fx(sig_rel)).unwrap()).unwrap()
}

pub fn payload_of(bundle: &serde_json::Value) -> serde_json::Value {
    let b64 = bundle["dsseEnvelope"]["payload"].as_str().unwrap();
    serde_json::from_slice(&base64::engine::general_purpose::STANDARD.decode(b64).unwrap()).unwrap()
}

pub fn write_json(dir: &Path, name: &str, v: &serde_json::Value) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, serde_json::to_vec(v).unwrap()).unwrap();
    p
}

fn pae(payload: &[u8]) -> Vec<u8> {
    let t = "application/vnd.in-toto+json";
    let mut v = format!("DSSEv1 {} {} {} ", t.len(), t, payload.len()).into_bytes();
    v.extend_from_slice(payload);
    v
}

/// Signs an arbitrary in-toto statement with a fixture P-256 key, producing
/// a bundle in the reference's exact shape. Lets tests feed the verifier
/// manifests that are authentic but hostile.
pub fn sign_statement(statement: &serde_json::Value, key: &str) -> serde_json::Value {
    let sk = p256::ecdsa::SigningKey::from_pkcs8_pem(&priv_pem(key)).unwrap();
    let payload = serde_json::to_vec(statement).unwrap();
    let sig: p256::ecdsa::Signature = sk.sign(&pae(&payload));
    let spki = sk.verifying_key().to_public_key_der().unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let pem = {
        let body = b64.encode(spki.as_bytes());
        let mut s = String::from("-----BEGIN PUBLIC KEY-----\n");
        for c in body.as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(c).unwrap());
            s.push('\n');
        }
        s.push_str("-----END PUBLIC KEY-----\n");
        s
    };
    serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": { "publicKey": { "hint": hex::encode(Sha256::digest(pem.as_bytes())) }, "tlogEntries": [] },
        "dsseEnvelope": {
            "payload": b64.encode(&payload),
            "payloadType": "application/vnd.in-toto+json",
            "signatures": [{ "sig": b64.encode(sig.to_der().as_bytes()), "keyid": "" }]
        }
    })
}

/// A well-formed OMS v1.0 statement over `resources` (name, hex digest).
pub fn statement(resources: &[(&str, String)], serialization: serde_json::Value) -> serde_json::Value {
    let alg = match serialization["method"].as_str() {
        Some("shards") => format!(
            "{}-sharded-{}",
            serialization["hash_type"].as_str().unwrap(),
            serialization["shard_size"].as_f64().unwrap() as u64
        ),
        _ => serialization["hash_type"].as_str().unwrap().to_owned(),
    };
    let mut root = Sha256::new();
    let res: Vec<serde_json::Value> = resources
        .iter()
        .map(|(n, d)| {
            root.update(hex::decode(d).unwrap());
            serde_json::json!({ "name": n, "algorithm": alg, "digest": d })
        })
        .collect();
    serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "crafted", "digest": { "sha256": hex::encode(root.finalize()) } }],
        "predicateType": "https://model_signing/signature/v1.0",
        "predicate": { "serialization": serialization, "resources": res }
    })
}

pub fn files_ser() -> serde_json::Value {
    serde_json::json!({ "method": "files", "hash_type": "sha256", "allow_symlinks": false, "ignore_paths": [".git"] })
}

pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
