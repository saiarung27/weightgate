//! Every signature here was produced by the OpenSSF reference signer
//! (model-signing 1.1.1, see tools/gen_fixtures.py). weightgate must accept
//! each one with the right key, and refuse every tampered variant.

mod common;

use std::fs;

use common::*;
use weightgate::{Error, Gate, Mismatch, Policy};

#[derive(serde::Deserialize)]
struct Index {
    cases: Vec<Case>,
}

#[derive(serde::Deserialize)]
struct Case {
    signature: String,
    model: String,
    key: String,
    reference_verifies: bool,
}

fn cases() -> Vec<Case> {
    let idx: Index = serde_json::from_slice(&fs::read(fx("index.json")).unwrap()).unwrap();
    assert!(idx.cases.len() >= 12, "fixture index looks truncated");
    idx.cases
}

fn key_name(case: &Case) -> &str {
    case.key.trim_start_matches("keys/").trim_end_matches(".pub.pem")
}

#[test]
fn accepts_every_reference_signature() {
    for c in cases() {
        let g = gate(&[key_name(&c)]);
        let report = g.check(fx(&c.model), fx(&c.signature)).unwrap_or_else(|e| panic!("{}: {e}", c.signature));
        let claimed = payload_of(&read_bundle(&c.signature));
        assert_eq!(report.root_digest, claimed["subject"][0]["digest"]["sha256"].as_str().unwrap(), "{}", c.signature);
        assert_eq!(report.signer.id, key_name(&c));
        // Shard signatures cannot be verified by the reference 1.1.1 itself
        // (it writes shard_size as 300.0 and crashes reading it back);
        // weightgate checks the reference signer's digests directly.
        if !c.reference_verifies {
            assert!(c.signature.contains("shards"), "{}", c.signature);
        }
    }
}

#[test]
fn same_result_single_and_multi_threaded() {
    for c in cases() {
        let g1 = gate(&[key_name(&c)]).threads(1);
        let g8 = gate(&[key_name(&c)]).threads(8);
        assert_eq!(
            g1.check(fx(&c.model), fx(&c.signature)).unwrap(),
            g8.check(fx(&c.model), fx(&c.signature)).unwrap()
        );
    }
}

#[test]
fn refuses_untrusted_key() {
    for c in cases() {
        let err = gate(&["other-p256"]).check(fx(&c.model), fx(&c.signature)).unwrap_err();
        assert!(matches!(err, Error::UntrustedSignature(_)), "{}: {err}", c.signature);
    }
}

#[test]
fn refuses_untrusted_key_even_without_hint() {
    let td = tempfile::tempdir().unwrap();
    let mut b = read_bundle("sigs/dir-model.p256.sig");
    b["verificationMaterial"]["publicKey"]["hint"] = serde_json::Value::Null;
    let sig = write_json(td.path(), "nohint.sig", &b);
    gate(&["p256"]).check(fx("models/dir-model"), &sig).unwrap();
    let err = gate(&["other-p256", "p384"]).check(fx("models/dir-model"), &sig).unwrap_err();
    assert!(matches!(err, Error::UntrustedSignature(_)), "{err}");
}

#[test]
fn several_trusted_keys_pick_the_right_one() {
    let r = gate(&["other-p256", "p384", "p256"]).check(fx("models/dir-model"), fx("sigs/dir-model.p256.sig")).unwrap();
    assert_eq!(r.signer.id, "p256");
}

/// Dir-model signatures that differ in hashing/serialization.
const DIR_SIGS: &[&str] = &[
    "sigs/dir-model.p256.sig",
    "sigs/dir-model.blake3.sig",
    "sigs/dir-model.shards.sig",
    "sigs/dir-model.blake3-shards-requested.sig",
];

fn check_dir(sig: &str, model: &std::path::Path) -> weightgate::Result<weightgate::Report> {
    gate(&["p256"]).check(model, fx(sig))
}

#[test]
fn flipped_byte_is_caught() {
    for sig in DIR_SIGS {
        for file in ["weights/blob.bin", "README.md", "weights/model.safetensors"] {
            let (_td, m) = scratch("models/dir-model");
            let p = m.join(file);
            let mut b = fs::read(&p).unwrap();
            let last = b.len() - 1;
            b[last] ^= 1;
            fs::write(&p, b).unwrap();
            let err = check_dir(sig, &m).unwrap_err();
            assert!(
                matches!(err, Error::IntegrityMismatch(Mismatch::Digest(ref f)) if f == file),
                "{sig} {file}: {err}"
            );
        }
    }
}

#[test]
fn appended_and_truncated_bytes_are_caught() {
    for sig in DIR_SIGS {
        for grow in [true, false] {
            let (_td, m) = scratch("models/dir-model");
            let p = m.join("weights/blob.bin");
            let mut b = fs::read(&p).unwrap();
            if grow {
                b.push(0);
            } else {
                b.pop();
            }
            fs::write(&p, b).unwrap();
            let err = check_dir(sig, &m).unwrap_err();
            assert!(
                matches!(err, Error::IntegrityMismatch(Mismatch::Digest(_) | Mismatch::Shards(_))),
                "{sig} grow={grow}: {err}"
            );
        }
    }
}

/// Cutting a file exactly at a shard boundary leaves every remaining shard
/// with its signed digest; only the shard count gives it away.
#[test]
fn truncation_at_a_shard_boundary_is_caught() {
    let sig = "sigs/dir-model.shards.sig";
    let (_td, m) = scratch("models/dir-model");
    let p = m.join("weights/blob.bin"); // 768 bytes, shard_size 300
    let b = fs::read(&p).unwrap();
    fs::write(&p, &b[..600]).unwrap();
    let err = check_dir(sig, &m).unwrap_err();
    assert!(matches!(err, Error::IntegrityMismatch(Mismatch::Shards(_))), "{sig}: {err}");
    let td = tempfile::tempdir().unwrap();
    let p = td.path().join("t.gguf");
    let b = fs::read(fx("models/single/tiny-apache.gguf")).unwrap(); // shard_size 64
    fs::write(&p, &b[..128]).unwrap();
    let err = gate(&["p256"]).check(&p, fx("sigs/tiny-apache.gguf.shards.sig")).unwrap_err();
    assert!(matches!(err, Error::IntegrityMismatch(Mismatch::Shards(_))), "{err}");
}

#[test]
fn missing_renamed_and_extra_files_are_caught() {
    for sig in DIR_SIGS {
        let (_td, m) = scratch("models/dir-model");
        fs::remove_file(m.join("config.json")).unwrap();
        let err = check_dir(sig, &m).unwrap_err();
        assert!(matches!(err, Error::IntegrityMismatch(Mismatch::Missing(ref v)) if v == &["config.json"]), "{err}");

        let (_td, m) = scratch("models/dir-model");
        fs::rename(m.join("config.json"), m.join("config2.json")).unwrap();
        assert!(matches!(check_dir(sig, &m).unwrap_err(), Error::IntegrityMismatch(Mismatch::Missing(_))));

        let (_td, m) = scratch("models/dir-model");
        fs::write(m.join("weights/adapter.bin"), b"extra").unwrap();
        let err = check_dir(sig, &m).unwrap_err();
        assert!(
            matches!(err, Error::IntegrityMismatch(Mismatch::Unexpected(ref v)) if v == &["weights/adapter.bin"]),
            "{err}"
        );
        // ...unless the policy explicitly allows unsigned files, which are
        // then never opened.
        let mut p = open_policy(&["p256"]);
        p.allow_unsigned_files = true;
        let r = Gate::new(p).unwrap().check(&m, fx(sig)).unwrap();
        assert!(r.files.iter().all(|f| f.path != "weights/adapter.bin"));
    }
}

#[test]
fn signed_ignore_paths_are_component_wise() {
    let (_td, m) = scratch("models/dir-model");
    fs::create_dir_all(m.join(".git/objects")).unwrap();
    fs::write(m.join(".git/objects/x"), b"ignored").unwrap();
    fs::write(m.join(".gitignore"), b"ignored").unwrap();
    check_dir("sigs/dir-model.p256.sig", &m).unwrap();
    fs::write(m.join(".gitkeep"), b"not ignored").unwrap();
    assert!(matches!(
        check_dir("sigs/dir-model.p256.sig", &m).unwrap_err(),
        Error::IntegrityMismatch(Mismatch::Unexpected(_))
    ));
}

#[test]
fn empty_directories_do_not_matter() {
    let (_td, m) = scratch("models/dir-model");
    fs::create_dir_all(m.join("empty/nested")).unwrap();
    check_dir("sigs/dir-model.p256.sig", &m).unwrap();
}

#[cfg(unix)]
#[test]
fn symlinks_and_special_files_are_refused() {
    use std::os::unix::fs::symlink;
    // A symlink standing in for a signed file, with identical content.
    let (_td, m) = scratch("models/dir-model");
    let outside = m.parent().unwrap().join("config.json");
    fs::copy(m.join("config.json"), &outside).unwrap();
    fs::remove_file(m.join("config.json")).unwrap();
    symlink(&outside, m.join("config.json")).unwrap();
    assert!(matches!(check_dir("sigs/dir-model.p256.sig", &m).unwrap_err(), Error::UnsafeLayout(_)));

    // A symlinked folder, even under an ignored path.
    let (_td, m) = scratch("models/dir-model");
    fs::create_dir(m.join(".git")).unwrap();
    symlink("/etc", m.join(".git/escape")).unwrap();
    assert!(matches!(check_dir("sigs/dir-model.p256.sig", &m).unwrap_err(), Error::UnsafeLayout(_)));

    // The model path itself being a symlink.
    let (td, m) = scratch("models/dir-model");
    let link = td.path().join("link");
    symlink(&m, &link).unwrap();
    assert!(matches!(check_dir("sigs/dir-model.p256.sig", &link).unwrap_err(), Error::UnsafeLayout(_)));

    // A FIFO would block a naive reader forever.
    let (_td, m) = scratch("models/dir-model");
    let st = std::process::Command::new("mkfifo").arg(m.join("pipe")).status().unwrap();
    assert!(st.success());
    assert!(matches!(check_dir("sigs/dir-model.p256.sig", &m).unwrap_err(), Error::UnsafeLayout(_)));
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_names_are_refused() {
    use std::os::unix::ffi::OsStrExt;
    let (_td, m) = scratch("models/dir-model");
    fs::write(m.join(std::ffi::OsStr::from_bytes(b"bad\xff")), b"x").unwrap();
    assert!(matches!(check_dir("sigs/dir-model.p256.sig", &m).unwrap_err(), Error::UnsafeLayout(_)));
}

#[test]
fn file_versus_folder_shape_is_checked() {
    // Single-file signature against a folder that contains that file.
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("m");
    fs::create_dir(&dir).unwrap();
    fs::copy(fx("models/single/tiny-apache.gguf"), dir.join("tiny-apache.gguf")).unwrap();
    let err = gate(&["p256"]).check(&dir, fx("sigs/tiny-apache.gguf.sig")).unwrap_err();
    assert!(matches!(err, Error::IntegrityMismatch(Mismatch::Shape(_))), "{err}");
    // Folder signature against a single file.
    let err = gate(&["p256"]).check(fx("models/dir-model/config.json"), fx("sigs/dir-model.p256.sig")).unwrap_err();
    assert!(matches!(err, Error::IntegrityMismatch(Mismatch::Shape(_))), "{err}");
}

#[test]
fn single_file_rename_does_not_matter_but_content_does() {
    let td = tempfile::tempdir().unwrap();
    let renamed = td.path().join("whatever.gguf");
    fs::copy(fx("models/single/tiny-apache.gguf"), &renamed).unwrap();
    gate(&["p256"]).check(&renamed, fx("sigs/tiny-apache.gguf.sig")).unwrap();
    gate(&["p256"]).check(&renamed, fx("sigs/tiny-apache.gguf.shards.sig")).unwrap();
    let err = gate(&["p256"]).check(fx("models/single/tiny-llama.gguf"), fx("sigs/tiny-apache.gguf.sig")).unwrap_err();
    assert!(matches!(err, Error::IntegrityMismatch(Mismatch::Digest(_))), "{err}");
}

#[test]
fn signature_inside_model_folder_is_skipped() {
    gate(&["p256"]).check(fx("models/with-sig-inside"), fx("models/with-sig-inside/model.sig")).unwrap();
    // Also when the signer did not list it in ignore_paths (as the
    // reference CLI does, the signature file itself is never hashed).
    let (_td, m) = scratch("models/dir-model");
    fs::copy(fx("sigs/dir-model.p256.sig"), m.join("weights.sig")).unwrap();
    gate(&["p256"]).check(&m, m.join("weights.sig")).unwrap();
    // But a second, unrelated .sig file is just an unexpected file.
    fs::copy(fx("sigs/dir-model.p384.sig"), m.join("other.sig")).unwrap();
    assert!(matches!(
        gate(&["p256"]).check(&m, m.join("weights.sig")).unwrap_err(),
        Error::IntegrityMismatch(Mismatch::Unexpected(_))
    ));
}

// ------------------------------------------------- signature tampering ----

fn with_bundle(edit: impl FnOnce(&mut serde_json::Value)) -> Error {
    let td = tempfile::tempdir().unwrap();
    let mut b = read_bundle("sigs/dir-model.p256.sig");
    edit(&mut b);
    let sig = write_json(td.path(), "edited.sig", &b);
    gate(&["p256"]).check(fx("models/dir-model"), &sig).unwrap_err()
}

#[test]
fn bundle_tampering_is_refused() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;

    // Change the signed payload (drop a file from the manifest).
    let e = with_bundle(|b| {
        let mut p = payload_of(b);
        p["predicate"]["resources"].as_array_mut().unwrap().remove(0);
        b["dsseEnvelope"]["payload"] = b64.encode(serde_json::to_vec(&p).unwrap()).into();
    });
    assert!(matches!(e, Error::UntrustedSignature(_)), "{e}");

    let e = with_bundle(|b| b["dsseEnvelope"]["payloadType"] = "application/json".into());
    assert!(matches!(e, Error::MalformedSignature(_)), "{e}");

    let e = with_bundle(|b| b["mediaType"] = "application/vnd.dev.sigstore.bundle.v0.2+json".into());
    assert!(matches!(e, Error::Unsupported(_)), "{e}");

    let e = with_bundle(|b| {
        let s = b["dsseEnvelope"]["signatures"][0].clone();
        b["dsseEnvelope"]["signatures"].as_array_mut().unwrap().push(s);
    });
    assert!(matches!(e, Error::Unsupported(_)), "{e}");

    let e = with_bundle(|b| b["dsseEnvelope"]["signatures"] = serde_json::json!([]));
    assert!(matches!(e, Error::Unsupported(_)), "{e}");

    // A key bundle that also claims a certificate is ambiguous: refused.
    let e = with_bundle(|b| b["verificationMaterial"]["certificate"] = serde_json::json!({"rawBytes": "AAAA"}));
    assert!(matches!(e, Error::MalformedSignature(_)), "{e}");

    let e = with_bundle(|b| b["verificationMaterial"]["tlogEntries"] = serde_json::json!([{}]));
    assert!(matches!(e, Error::Unsupported(_)), "{e}");

    let e = with_bundle(|b| b["dsseEnvelope"]["signatures"][0]["sig"] = "AAAA".into());
    assert!(matches!(e, Error::UntrustedSignature(_)), "{e}");

    let e = with_bundle(|b| b["verificationMaterial"]["publicKey"]["hint"] = "00".repeat(32).into());
    assert!(matches!(e, Error::UntrustedSignature(_)), "{e}");
}

#[test]
fn truncated_and_garbage_signature_files_are_refused() {
    let full = fs::read(fx("sigs/dir-model.p256.sig")).unwrap();
    let td = tempfile::tempdir().unwrap();
    let p = td.path().join("t.sig");
    for n in [0, 1, full.len() / 2, full.len() - 1] {
        fs::write(&p, &full[..n]).unwrap();
        assert!(gate(&["p256"]).check(fx("models/dir-model"), &p).is_err(), "len {n}");
    }
    let err = gate(&["p256"]).check(fx("models/dir-model"), td.path().join("absent.sig")).unwrap_err();
    assert!(matches!(err, Error::Io { .. }), "{err}");
}

#[test]
fn signature_swapped_from_another_model_is_refused() {
    let err = gate(&["p256"]).check(fx("models/single/tiny-apache.gguf"), fx("sigs/tiny-llama.gguf.sig")).unwrap_err();
    assert!(matches!(err, Error::IntegrityMismatch(Mismatch::Digest(_))), "{err}");
}

#[test]
fn policy_without_keys_is_rejected() {
    let err = Gate::new(Policy::default()).unwrap_err();
    assert!(matches!(err, Error::InvalidPolicy(_)), "{err}");
    let mut p = open_policy(&["p256"]);
    p.trusted_keys.push(p.trusted_keys[0].clone());
    assert!(matches!(Gate::new(p).unwrap_err(), Error::InvalidPolicy(_)));
}

/// OpenSSL (and so the reference) accepts both low-S and high-S ECDSA
/// signatures; weightgate must too, or some valid signatures would fail.
#[test]
fn high_s_and_low_s_signatures_both_verify() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let b = read_bundle("sigs/dir-model.p256.sig");
    let der = b64.decode(b["dsseEnvelope"]["signatures"][0]["sig"].as_str().unwrap()).unwrap();
    let sig = p256::ecdsa::Signature::from_der(&der).unwrap();
    let (r, s) = sig.split_scalars();
    let low = p256::ecdsa::Signature::from_scalars(r.to_bytes(), s.to_bytes()).unwrap().normalize_s();
    let (lr, ls) = low.split_scalars();
    let high = p256::ecdsa::Signature::from_scalars(lr.to_bytes(), (-*ls).to_bytes()).unwrap();
    assert_ne!(low, high);
    for variant in [low, high] {
        let td = tempfile::tempdir().unwrap();
        let mut b2 = b.clone();
        b2["dsseEnvelope"]["signatures"][0]["sig"] = b64.encode(variant.to_der().as_bytes()).into();
        let p = write_json(td.path(), "v.sig", &b2);
        gate(&["p256"]).check(fx("models/dir-model"), &p).unwrap();
    }
}

/// Built without the keyless feature, a keyless signature is refused as
/// unsupported rather than skipped.
#[cfg(not(feature = "keyless"))]
#[test]
fn keyless_bundles_are_unsupported_without_the_feature() {
    let dir = fx("oms-upstream/v1.1.0-sigstore");
    let err = gate(&["p256"]).check(&dir, dir.join("model.sig")).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
}
