//! Manifests that are signed by a trusted key but malformed or hostile.
//! A compromised or buggy signing pipeline must not be able to make the
//! verifier read outside the model folder or accept partial coverage.

mod common;

use std::fs;

use common::*;
use serde_json::json;
use weightgate::{Error, Mismatch};

fn dir_resources() -> Vec<(&'static str, String)> {
    let m = fx("models/dir-model");
    ["README.md", "config.json", "tokenizer.json", "weights/blob.bin", "weights/model.safetensors"]
        .into_iter()
        .map(|n| (n, sha256_hex(&fs::read(m.join(n)).unwrap())))
        .collect()
}

fn check_crafted(st: &serde_json::Value) -> weightgate::Result<weightgate::Report> {
    let td = tempfile::tempdir().unwrap();
    let sig = write_json(td.path(), "crafted.sig", &sign_statement(st, "p256"));
    gate(&["p256"]).check(fx("models/dir-model"), &sig)
}

#[test]
fn crafted_valid_manifest_matches_reference_format() {
    let r = check_crafted(&statement(&dir_resources(), files_ser())).unwrap();
    assert_eq!(r.files.len(), 5);
}

#[test]
fn unknown_predicate_fields_are_ignored_per_oms() {
    let mut st = statement(&dir_resources(), files_ser());
    st["predicate"]["model_card"] = json!({"anything": 1});
    check_crafted(&st).unwrap();
}

#[test]
fn traversal_and_odd_names_are_rejected() {
    for bad in ["../outside", "/etc/passwd", "a/./b", "a//b", "weights/", "a\\b", ""] {
        let mut res = dir_resources();
        res.push((bad, "00".repeat(32)));
        let err = check_crafted(&statement(&res, files_ser())).unwrap_err();
        assert!(matches!(err, Error::MalformedSignature(_)), "{bad:?}: {err}");
    }
}

#[test]
fn structural_lies_are_rejected() {
    // Duplicate resource.
    let mut res = dir_resources();
    res.push(res[0].clone());
    assert!(matches!(check_crafted(&statement(&res, files_ser())).unwrap_err(), Error::MalformedSignature(_)));

    // Subject digest that does not cover the resources.
    let mut st = statement(&dir_resources(), files_ser());
    st["subject"][0]["digest"]["sha256"] = "ab".repeat(32).into();
    assert!(matches!(check_crafted(&st).unwrap_err(), Error::MalformedSignature(_)));

    // Two subjects.
    let mut st = statement(&dir_resources(), files_ser());
    let s = st["subject"][0].clone();
    st["subject"].as_array_mut().unwrap().push(s);
    assert!(matches!(check_crafted(&st).unwrap_err(), Error::MalformedSignature(_)));

    // No resources at all would "verify" an empty folder.
    let st = statement(&[], files_ser());
    assert!(matches!(check_crafted(&st).unwrap_err(), Error::MalformedSignature(_)));

    // Uppercase digest is not reference output.
    let mut res = dir_resources();
    res[0].1 = res[0].1.to_uppercase();
    let mut st = statement(&[], files_ser());
    st["predicate"]["resources"] =
        json!(res.iter().map(|(n, d)| json!({"name": n, "algorithm": "sha256", "digest": d})).collect::<Vec<_>>());
    assert!(matches!(check_crafted(&st).unwrap_err(), Error::MalformedSignature(_)));

    // Algorithm that does not match the declared hash type.
    let mut st = statement(&dir_resources(), files_ser());
    st["predicate"]["resources"][0]["algorithm"] = "blake3".into();
    assert!(matches!(check_crafted(&st).unwrap_err(), Error::MalformedSignature(_)));

    // A single-file entry mixed with folder entries.
    let mut res = dir_resources();
    res.push((".", "00".repeat(32)));
    assert!(matches!(check_crafted(&statement(&res, files_ser())).unwrap_err(), Error::MalformedSignature(_)));
}

#[test]
fn unsupported_formats_fail_closed() {
    let mut st = statement(&dir_resources(), files_ser());
    st["predicateType"] = "https://model_signing/Digests/v0.1".into();
    assert!(matches!(check_crafted(&st).unwrap_err(), Error::Unsupported(_)));

    let mut ser = files_ser();
    ser["hash_type"] = "blake2b".into();
    let st = statement(&dir_resources(), ser);
    assert!(matches!(check_crafted(&st).unwrap_err(), Error::Unsupported(_)));

    let mut ser = files_ser();
    ser["method"] = "tensors".into();
    let st = statement(&dir_resources(), ser);
    assert!(matches!(check_crafted(&st).unwrap_err(), Error::Unsupported(_)));
}

#[test]
fn ignore_paths_cannot_escape_or_hide_signed_files() {
    for bad in ["../x", "/abs", "a/../b"] {
        let mut ser = files_ser();
        ser["ignore_paths"] = json!([bad]);
        let err = check_crafted(&statement(&dir_resources(), ser)).unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{bad}: {err}");
    }
    // Ignoring a file the manifest also lists makes that file "missing".
    let mut ser = files_ser();
    ser["ignore_paths"] = json!(["config.json"]);
    let err = check_crafted(&statement(&dir_resources(), ser)).unwrap_err();
    assert!(matches!(err, Error::IntegrityMismatch(Mismatch::Missing(_))), "{err}");
}

fn sign_raw(raw: &str) -> serde_json::Value {
    use base64::Engine as _;
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::DecodePrivateKey;
    let st: serde_json::Value = serde_json::from_str(raw).unwrap();
    let mut b = sign_statement(&st, "p256");
    let sk = p256::ecdsa::SigningKey::from_pkcs8_pem(&priv_pem("p256")).unwrap();
    let t = "application/vnd.in-toto+json";
    let mut pae = format!("DSSEv1 {} {} {} ", t.len(), t, raw.len()).into_bytes();
    pae.extend_from_slice(raw.as_bytes());
    let sig: p256::ecdsa::Signature = sk.sign(&pae);
    let b64 = base64::engine::general_purpose::STANDARD;
    b["dsseEnvelope"]["payload"] = b64.encode(raw.as_bytes()).into();
    b["dsseEnvelope"]["signatures"][0]["sig"] = b64.encode(sig.to_der().as_bytes()).into();
    b
}

#[test]
fn duplicate_keys_inside_the_predicate_are_rejected() {
    let st = statement(&dir_resources(), files_ser());
    let raw = serde_json::to_string(&st).unwrap();
    for (from, to) in [
        ("\"method\":", "\"method\":\"shards\",\"method\":"),
        ("\"resources\":", "\"resources\":[],\"resources\":"),
        ("\"digest\":\"", "\"digest\":\"00\",\"digest\":\""),
    ] {
        assert!(raw.contains(from), "{from}");
        let td = tempfile::tempdir().unwrap();
        let sig = write_json(td.path(), "dup.sig", &sign_raw(&raw.replacen(from, to, 1)));
        let err = gate(&["p256"]).check(fx("models/dir-model"), &sig).unwrap_err();
        assert!(matches!(err, Error::MalformedSignature(_)), "{to}: {err}");
    }
}

#[test]
fn duplicate_json_keys_are_rejected() {
    // Parsers disagree on duplicate keys (Python keeps the last one). Refuse
    // them so a payload cannot mean different things to different tools.
    let st = statement(&dir_resources(), files_ser());
    let mut raw = serde_json::to_string(&st).unwrap();
    raw = raw.replacen("\"predicateType\":", "\"predicateType\":\"https://example.com/other\",\"predicateType\":", 1);
    // Sign the raw bytes with duplicates intact.
    let bundle = {
        let mut b = sign_statement(&st, "p256");
        use base64::Engine as _;
        use p256::ecdsa::signature::Signer as _;
        use p256::pkcs8::DecodePrivateKey;
        let sk = p256::ecdsa::SigningKey::from_pkcs8_pem(&priv_pem("p256")).unwrap();
        let t = "application/vnd.in-toto+json";
        let mut pae = format!("DSSEv1 {} {} {} ", t.len(), t, raw.len()).into_bytes();
        pae.extend_from_slice(raw.as_bytes());
        let sig: p256::ecdsa::Signature = sk.sign(&pae);
        let b64 = base64::engine::general_purpose::STANDARD;
        b["dsseEnvelope"]["payload"] = b64.encode(raw.as_bytes()).into();
        b["dsseEnvelope"]["signatures"][0]["sig"] = b64.encode(sig.to_der().as_bytes()).into();
        b
    };
    let td = tempfile::tempdir().unwrap();
    let sig = write_json(td.path(), "dup.sig", &bundle);
    let err = gate(&["p256"]).check(fx("models/dir-model"), &sig).unwrap_err();
    assert!(matches!(err, Error::MalformedSignature(_)), "{err}");
}

fn blake3_shards(data: &[u8], size: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    loop {
        let end = (start + size).min(data.len());
        out.push(hex::encode(blake3::hash(&data[start..end]).as_bytes()));
        if end == data.len() {
            return out;
        }
        start = end;
    }
}

#[test]
fn blake3_shards_verify_and_catch_boundary_truncation() {
    // The reference never emits blake3 shards (it falls back to files), but
    // the format allows them, so weightgate verifies them correctly.
    let m = fx("models/dir-model");
    let mut names: Vec<String> = Vec::new();
    let mut digests: Vec<String> = Vec::new();
    for n in ["README.md", "config.json", "tokenizer.json", "weights/blob.bin", "weights/model.safetensors"] {
        let data = fs::read(m.join(n)).unwrap();
        let mut start = 0;
        for d in blake3_shards(&data, 300) {
            let end = (start + 300).min(data.len());
            names.push(format!("{n}:{start}:{end}"));
            digests.push(d);
            start = end;
        }
    }
    let res: Vec<(&str, String)> = names.iter().map(String::as_str).zip(digests).collect();
    let ser = json!({"method": "shards", "hash_type": "blake3", "shard_size": 300.0, "allow_symlinks": false, "ignore_paths": []});
    let st = statement(&res, ser);
    let td = tempfile::tempdir().unwrap();
    let sig = write_json(td.path(), "b3.sig", &sign_statement(&st, "p256"));
    gate(&["p256"]).check(&m, &sig).unwrap();

    let (_t, copy) = scratch("models/dir-model");
    let p = copy.join("weights/blob.bin");
    let b = fs::read(&p).unwrap();
    fs::write(&p, &b[..600]).unwrap();
    let err = gate(&["p256"]).check(&copy, &sig).unwrap_err();
    assert!(matches!(err, Error::IntegrityMismatch(Mismatch::Shards(_))), "{err}");
}

#[test]
fn bad_shard_names_and_sizes_are_rejected() {
    for (name, size) in [("a:00:10", json!(300)), ("a:10:5", json!(300)), ("a:1", json!(300)), ("a:0:10", json!(300.5))]
    {
        let ser = json!({"method": "shards", "hash_type": "sha256", "shard_size": size, "allow_symlinks": false});
        let mut st = statement(&[], files_ser());
        st["predicate"]["serialization"] = ser;
        st["predicate"]["resources"] =
            json!([{"name": name, "algorithm": "sha256-sharded-300", "digest": "00".repeat(32)}]);
        // Recompute the subject so only the shard name/size is wrong.
        st["subject"][0]["digest"]["sha256"] = sha256_hex(&[0u8; 32]).into();
        let err = check_crafted(&st).unwrap_err();
        assert!(matches!(err, Error::MalformedSignature(_)), "{name} {size}: {err}");
    }
}
