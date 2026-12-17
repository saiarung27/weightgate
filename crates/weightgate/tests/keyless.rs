//! Keyless (Sigstore) and upstream-compatibility tests, using the OpenSSF
//! model-transparency project's own backward-compatibility fixtures: real
//! models signed on the Sigstore public-good instance with model-signing
//! 1.0.0, 1.0.1 and 1.1.0.
#![cfg(feature = "keyless")]

mod common;

use std::fs;
use std::path::PathBuf;

use common::*;
use weightgate::{
    Error, Gate, IdentitySpec, KeySpec, LicensePolicy, Mismatch, OnMissing, Policy, SignerKind, SigstorePolicy,
    TrustedRootSpec,
};

const IBM_ID: &str = "stefanb@us.ibm.com";
const IBM_ISSUER: &str = "https://sigstore.verify.ibm.com/oauth2";

fn up(rel: &str) -> PathBuf {
    fx(&format!("oms-upstream/{rel}"))
}

fn ident(identity: Option<&str>, regex: Option<&str>, issuer: &str) -> IdentitySpec {
    IdentitySpec {
        id: "upstream-ci".into(),
        issuer: issuer.into(),
        identity: identity.map(Into::into),
        identity_regex: regex.map(Into::into),
    }
}

fn keyless_policy(identities: Vec<IdentitySpec>, root: &str) -> Policy {
    Policy {
        license: LicensePolicy { allow: None, deny: vec![], on_missing: OnMissing::Allow },
        ignore_paths: vec!["ignore-me".into()],
        sigstore: Some(SigstorePolicy { trusted_root: TrustedRootSpec::Named(root.into()), identities }),
        ..Policy::default()
    }
}

fn ibm_gate() -> Gate {
    Gate::new(keyless_policy(vec![ident(Some(IBM_ID), None, IBM_ISSUER)], "production")).unwrap()
}

const VERSIONS: &[&str] = &["v1.0.0", "v1.0.1", "v1.1.0"];

#[test]
fn upstream_keyless_signatures_verify() {
    for v in VERSIONS {
        let dir = up(&format!("{v}-sigstore"));
        let r = ibm_gate().check(&dir, dir.join("model.sig")).unwrap_or_else(|e| panic!("{v}: {e}"));
        assert_eq!(r.signer.kind, SignerKind::Sigstore);
        assert_eq!(r.signer.id, "upstream-ci");
        assert_eq!(r.signer.identity.as_deref(), Some(IBM_ID));
        assert_eq!(r.signer.issuer.as_deref(), Some(IBM_ISSUER));
        let t = r.signer.signed_at.as_deref().unwrap();
        assert!(t.starts_with("2025-"), "{v}: signed at {t}");
        assert_eq!(r.files.len(), 2);
    }
}

#[test]
fn identity_regex_is_anchored() {
    let dir = up("v1.1.0-sigstore");
    let sig = dir.join("model.sig");
    let ok = |re: &str| {
        Gate::new(keyless_policy(vec![ident(None, Some(re), IBM_ISSUER)], "production")).unwrap().check(&dir, &sig)
    };
    ok(r"[a-z]+@us\.ibm\.com").unwrap();
    // A pattern that matches only part of the identity must not pass.
    for partial in ["stefanb", r"us\.ibm\.com", r".*@ibm\.com"] {
        assert!(matches!(ok(partial).unwrap_err(), Error::UntrustedSignature(_)), "{partial}");
    }
}

#[test]
fn wrong_identity_or_issuer_is_refused() {
    let dir = up("v1.1.0-sigstore");
    let sig = dir.join("model.sig");
    for spec in [
        ident(Some("someone@us.ibm.com"), None, IBM_ISSUER),
        ident(Some(IBM_ID), None, "https://accounts.google.com"),
        ident(Some(IBM_ID), None, "https://sigstore.verify.ibm.com/oauth2/"),
    ] {
        let e = Gate::new(keyless_policy(vec![spec], "production")).unwrap().check(&dir, &sig).unwrap_err();
        assert!(matches!(e, Error::UntrustedSignature(_)), "{e}");
    }
    // The right signer among several is found.
    let g = Gate::new(keyless_policy(
        vec![ident(Some("a@b.c"), None, IBM_ISSUER), ident(Some(IBM_ID), None, IBM_ISSUER)],
        "production",
    ))
    .unwrap();
    g.check(&dir, &sig).unwrap();
}

#[test]
fn staging_root_does_not_trust_production_signatures() {
    let dir = up("v1.1.0-sigstore");
    let e = Gate::new(keyless_policy(vec![ident(Some(IBM_ID), None, IBM_ISSUER)], "staging"))
        .unwrap()
        .check(&dir, dir.join("model.sig"))
        .unwrap_err();
    assert!(matches!(e, Error::UntrustedSignature(_)), "{e}");
}

#[test]
fn keyless_signature_with_key_only_policy_is_refused() {
    let dir = up("v1.1.0-sigstore");
    let e = gate(&["p256"]).check(&dir, dir.join("model.sig")).unwrap_err();
    assert!(matches!(e, Error::UntrustedSignature(ref m) if m.contains("Sigstore")), "{e}");
}

#[test]
fn tampered_keyless_model_is_caught() {
    let (_td, m) = scratch("oms-upstream/v1.1.0-sigstore");
    fs::write(m.join("signme-2"), b"changed\n").unwrap();
    let e = ibm_gate().check(&m, m.join("model.sig")).unwrap_err();
    assert!(matches!(e, Error::IntegrityMismatch(Mismatch::Digest(_))), "{e}");

    // Without the verify-time ignore path, the extra ignore-me file in the
    // v1.0.1 folder is an unexpected file.
    let dir = up("v1.0.1-sigstore");
    let mut p = keyless_policy(vec![ident(Some(IBM_ID), None, IBM_ISSUER)], "production");
    p.ignore_paths.clear();
    let e = Gate::new(p).unwrap().check(&dir, dir.join("model.sig")).unwrap_err();
    assert!(matches!(e, Error::IntegrityMismatch(Mismatch::Unexpected(_))), "{e}");
}

#[test]
fn tampered_keyless_bundle_is_refused() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let orig: serde_json::Value = serde_json::from_slice(&fs::read(up("v1.1.0-sigstore/model.sig")).unwrap()).unwrap();
    let dir = up("v1.1.0-sigstore");
    let mut cases: Vec<(&str, serde_json::Value)> = Vec::new();

    // Re-point the statement at different resources (payload edit).
    let mut b = orig.clone();
    let mut p = payload_of(&b);
    p["predicate"]["resources"].as_array_mut().unwrap().pop();
    b["dsseEnvelope"]["payload"] = b64.encode(serde_json::to_vec(&p).unwrap()).into();
    cases.push(("payload", b));

    // Flip a bit in the DSSE signature.
    let mut b = orig.clone();
    let mut sig = b64.decode(b["dsseEnvelope"]["signatures"][0]["sig"].as_str().unwrap()).unwrap();
    let n = sig.len();
    sig[n - 3] ^= 1;
    b["dsseEnvelope"]["signatures"][0]["sig"] = b64.encode(sig).into();
    cases.push(("signature", b));

    // Drop the transparency-log entry.
    let mut b = orig.clone();
    b["verificationMaterial"]["tlogEntries"] = serde_json::json!([]);
    cases.push(("tlog", b));

    // Swap in the certificate from another upstream bundle (same signer,
    // different key): the DSSE signature no longer matches.
    let mut b = orig.clone();
    let other: serde_json::Value = serde_json::from_slice(&fs::read(up("v1.0.0-sigstore/model.sig")).unwrap()).unwrap();
    b["verificationMaterial"]["certificate"] = other["verificationMaterial"]["certificate"].clone();
    cases.push(("certificate", b));

    for (what, b) in cases {
        let td = tempfile::tempdir().unwrap();
        let sig = write_json(td.path(), "model.sig", &b);
        let e = ibm_gate().check(&dir, &sig).unwrap_err();
        assert!(matches!(e, Error::UntrustedSignature(_) | Error::MalformedSignature(_)), "{what}: {e}");
    }
}

#[test]
fn upstream_key_signatures_verify() {
    let pem = fs::read_to_string(up("keys/signing-key-pub.pem")).unwrap();
    let g = Gate::new(Policy {
        trusted_keys: vec![KeySpec { id: "upstream-key".into(), pem }],
        license: LicensePolicy { allow: None, deny: vec![], on_missing: OnMissing::Allow },
        ignore_paths: vec!["ignore-me".into()],
        ..Policy::default()
    })
    .unwrap();
    // v1.0.0 signed a single file.
    let r = g.check(up("v1.0.0-elliptic-key/signme-1"), up("v1.0.0-elliptic-key/model.sig")).unwrap();
    assert_eq!(r.signer.kind, SignerKind::Key);
    for v in ["v1.0.1", "v1.1.0"] {
        let dir = up(&format!("{v}-elliptic-key"));
        g.check(&dir, dir.join("model.sig")).unwrap_or_else(|e| panic!("{v}: {e}"));
    }
}

#[test]
fn private_ca_certificate_signatures_are_refused_not_skipped() {
    // OMS "certificate" signing (a private CA chain, no transparency log)
    // is not supported yet. It must be refused even when Sigstore is on.
    let dir = up("v1.1.0-certificate");
    let e = ibm_gate().check(&dir, dir.join("model.sig")).unwrap_err();
    assert!(matches!(e, Error::UntrustedSignature(_)), "{e}");
}

#[test]
fn keyless_policy_validation() {
    let bad = |p: Policy| assert!(matches!(Gate::new(p).unwrap_err(), Error::InvalidPolicy(_)));
    bad(keyless_policy(vec![], "production"));
    bad(keyless_policy(vec![ident(None, None, IBM_ISSUER)], "production"));
    bad(keyless_policy(vec![ident(Some(IBM_ID), Some(".*"), IBM_ISSUER)], "production"));
    bad(keyless_policy(vec![ident(Some(IBM_ID), None, "")], "production"));
    bad(keyless_policy(vec![ident(None, Some("("), IBM_ISSUER)], "production"));
    bad(keyless_policy(vec![ident(Some(IBM_ID), None, IBM_ISSUER)], "prod"));
    let mut p = keyless_policy(vec![ident(Some(IBM_ID), None, IBM_ISSUER)], "production");
    p.sigstore.as_mut().unwrap().trusted_root = TrustedRootSpec::Inline(serde_json::json!({"not": "a root"}));
    bad(p);
    // Policy JSON round-trip, including an inline root.
    let json = format!(
        r#"{{"version":1,"sigstore":{{"trusted_root":{},"identities":[{{"id":"x","issuer":"{IBM_ISSUER}","identity":"{IBM_ID}"}}]}},"ignore_paths":["ignore-me"],"license":{{"on_missing":"allow"}}}}"#,
        sigstore_verify::trust_root::SIGSTORE_PRODUCTION_TRUSTED_ROOT
    );
    let g = Gate::from_policy_json(&json).unwrap();
    let dir = up("v1.1.0-sigstore");
    g.check(&dir, dir.join("model.sig")).unwrap();
}

#[test]
fn policy_digest_covers_sigstore_settings() {
    let a = Gate::new(keyless_policy(vec![ident(Some(IBM_ID), None, IBM_ISSUER)], "production")).unwrap();
    let b = Gate::new(keyless_policy(vec![ident(Some("x@y.z"), None, IBM_ISSUER)], "production")).unwrap();
    let c = Gate::new(keyless_policy(vec![ident(Some(IBM_ID), None, IBM_ISSUER)], "staging")).unwrap();
    assert_ne!(a.policy_sha256(), b.policy_sha256());
    assert_ne!(a.policy_sha256(), c.policy_sha256());
}

#[test]
fn keyless_receipt_records_identity() {
    use std::collections::BTreeMap;
    let dir = up("v1.1.0-sigstore");
    let signer = weightgate::SoftwareSigner::from_pkcs8_pem(&priv_pem("other-p256")).unwrap();
    let d = ibm_gate().check_and_sign(&dir, dir.join("model.sig"), &BTreeMap::new(), &signer).unwrap();
    d.result.unwrap();
    let key = weightgate::TrustedKey::from_pem("device", &pem("other-p256")).unwrap();
    let v = weightgate::verify_receipt(d.receipt_json.as_bytes(), &key).unwrap();
    let m = v.predicate.model.unwrap();
    assert_eq!(m.signer_kind, "sigstore");
    assert_eq!(m.signer_identity.as_deref(), Some(IBM_ID));
    assert_eq!(m.signer_issuer.as_deref(), Some(IBM_ISSUER));
    assert!(m.signed_at.is_some());
}
