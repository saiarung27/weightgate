mod common;

use std::collections::BTreeMap;
use std::fs;

use common::*;
use weightgate::{verify_receipt, Error, Gate, LicensePolicy, OnMissing, ReceiptSigner, SoftwareSigner, TrustedKey};

fn license_gate(allow: Option<&[&str]>, deny: &[&str], on_missing: OnMissing) -> Gate {
    let mut p = open_policy(&["p256"]);
    p.license = LicensePolicy {
        allow: allow.map(|a| a.iter().map(|s| s.to_string()).collect()),
        deny: deny.iter().map(|s| s.to_string()).collect(),
        on_missing,
    };
    Gate::new(p).unwrap()
}

#[test]
fn licenses_are_read_from_signed_files() {
    let g = license_gate(None, &[], OnMissing::Allow);
    let r = g.check(fx("models/single/tiny-llama.gguf"), fx("sigs/tiny-llama.gguf.sig")).unwrap();
    assert_eq!(r.licenses.len(), 1);
    assert_eq!(r.licenses[0].id, "llama3.2");
    assert_eq!(r.licenses[0].source, "tiny-llama.gguf#general.license");

    let r = g.check(fx("models/single/tiny.safetensors"), fx("sigs/tiny.safetensors.sig")).unwrap();
    assert_eq!(r.licenses[0].id, "llama3.1");

    let r = g.check(fx("models/dir-model"), fx("sigs/dir-model.p256.sig")).unwrap();
    let mut got: Vec<(String, String)> = r.licenses.iter().map(|c| (c.id.clone(), c.source.clone())).collect();
    got.sort();
    assert_eq!(
        got,
        vec![
            ("apache-2.0".into(), "README.md#license".into()),
            ("apache-2.0".into(), "weights/model.safetensors#__metadata__.license".into()),
        ]
    );

    // Sharded hashing reads the license from the same pass.
    let r = g.check(fx("models/single/tiny-apache.gguf"), fx("sigs/tiny-apache.gguf.shards.sig")).unwrap();
    assert_eq!(r.licenses[0].id, "apache-2.0");
}

#[test]
fn license_policy_decides() {
    let strict = license_gate(Some(&["apache-2.0", "mit"]), &[], OnMissing::Deny);
    strict.check(fx("models/single/tiny-apache.gguf"), fx("sigs/tiny-apache.gguf.sig")).unwrap();
    let e = strict.check(fx("models/single/tiny-llama.gguf"), fx("sigs/tiny-llama.gguf.sig")).unwrap_err();
    assert!(matches!(e, Error::LicenseRefused(_)), "{e}");
    let e = strict.check(fx("models/single/tiny-nolicense.gguf"), fx("sigs/tiny-nolicense.gguf.sig")).unwrap_err();
    assert!(matches!(e, Error::LicenseRefused(_)), "{e}");

    let lenient = license_gate(None, &["llama3.2"], OnMissing::Allow);
    lenient.check(fx("models/single/tiny-nolicense.gguf"), fx("sigs/tiny-nolicense.gguf.sig")).unwrap();
    let e = lenient.check(fx("models/single/tiny-llama.gguf"), fx("sigs/tiny-llama.gguf.sig")).unwrap_err();
    assert!(matches!(e, Error::LicenseRefused(_)), "{e}");
}

#[test]
fn integrity_is_checked_before_license() {
    // A tampered file must be reported as tampering, not as a license issue.
    let strict = license_gate(Some(&["mit"]), &[], OnMissing::Deny);
    let (_td, m) = scratch("models/dir-model");
    fs::write(m.join("README.md"), "---\nlicense: mit\n---\n").unwrap();
    let e = strict.check(&m, fx("sigs/dir-model.p256.sig")).unwrap_err();
    assert!(matches!(e, Error::IntegrityMismatch(_)), "{e}");
}

fn signer() -> SoftwareSigner {
    SoftwareSigner::from_pkcs8_pem(&priv_pem("other-p256")).unwrap()
}

fn receipt_key() -> TrustedKey {
    TrustedKey::from_pem("device", &pem("other-p256")).unwrap()
}

#[test]
fn receipts_for_loads_and_refusals_verify() {
    let g = gate(&["p256"]);
    let ctx = BTreeMap::from([("app".to_owned(), "com.example.notes".to_owned())]);

    let d = g.check_and_sign(fx("models/dir-model"), fx("sigs/dir-model.p256.sig"), &ctx, &signer()).unwrap();
    let report = d.result.unwrap();
    let v = verify_receipt(d.receipt_json.as_bytes(), &receipt_key()).unwrap();
    assert_eq!(v.predicate.outcome, "loaded");
    assert_eq!(v.subject_sha256, report.root_digest);
    let model = v.predicate.model.unwrap();
    assert_eq!(model.file_count, 5);
    assert_eq!(model.signer_id, "p256");
    assert_eq!(v.predicate.policy_sha256, g.policy_sha256());
    assert_eq!(v.predicate.context, ctx);
    assert!(v.predicate.checked_at.ends_with('Z'));

    let (_td, m) = scratch("models/dir-model");
    fs::write(m.join("config.json"), b"{}").unwrap();
    let d = g.check_and_sign(&m, fx("sigs/dir-model.p256.sig"), &ctx, &signer()).unwrap();
    assert!(d.result.is_err());
    let v = verify_receipt(d.receipt_json.as_bytes(), &receipt_key()).unwrap();
    assert_eq!(v.predicate.outcome, "refused");
    assert_eq!(v.predicate.refusal.unwrap().code, "integrity_mismatch");
    assert!(v.predicate.model.is_none());
    let sig_sha = sha256_hex(&fs::read(fx("sigs/dir-model.p256.sig")).unwrap());
    assert_eq!(v.subject_sha256, sig_sha);
    assert_eq!(v.predicate.signature_sha256.unwrap(), sig_sha);
}

#[test]
fn tampered_or_misattributed_receipts_fail() {
    let g = gate(&["p256"]);
    let d =
        g.check_and_sign(fx("models/dir-model"), fx("sigs/dir-model.p256.sig"), &BTreeMap::new(), &signer()).unwrap();
    // Wrong key.
    let wrong = TrustedKey::from_pem("x", &pem("p256")).unwrap();
    assert!(verify_receipt(d.receipt_json.as_bytes(), &wrong).is_err());
    // Edited payload: flip "loaded" to "refused".
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut env: serde_json::Value = serde_json::from_str(&d.receipt_json).unwrap();
    let body = String::from_utf8(b64.decode(env["payload"].as_str().unwrap()).unwrap()).unwrap();
    env["payload"] = b64.encode(body.replace("\"loaded\"", "\"refused\"")).into();
    assert!(verify_receipt(&serde_json::to_vec(&env).unwrap(), &receipt_key()).is_err());
}

/// A platform signer that returns raw r||s (some HSMs do) still works.
struct RawSigner(SoftwareSigner);
impl ReceiptSigner for RawSigner {
    fn public_key_spki_der(&self) -> Vec<u8> {
        self.0.public_key_spki_der()
    }
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let der = self.0.sign(m)?;
        let s = p256::ecdsa::Signature::from_der(&der).map_err(|e| e.to_string())?;
        Ok(s.to_bytes().to_vec())
    }
}

/// A misconfigured platform signer: signs with a different key than it
/// advertises. Must be caught at issue time.
struct LyingSigner;
impl ReceiptSigner for LyingSigner {
    fn public_key_spki_der(&self) -> Vec<u8> {
        signer().public_key_spki_der()
    }
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        SoftwareSigner::from_pkcs8_pem(&priv_pem("p256")).unwrap().sign(m)
    }
}

#[test]
fn platform_signer_shapes() {
    let g = gate(&["p256"]);
    let d = g
        .check_and_sign(fx("models/dir-model"), fx("sigs/dir-model.p256.sig"), &BTreeMap::new(), &RawSigner(signer()))
        .unwrap();
    verify_receipt(d.receipt_json.as_bytes(), &receipt_key()).unwrap();

    let e = g
        .check_and_sign(fx("models/dir-model"), fx("sigs/dir-model.p256.sig"), &BTreeMap::new(), &LyingSigner)
        .unwrap_err();
    assert!(matches!(e, Error::Receipt(_)), "{e}");

    // Receipts must be P-256 (the curve phone keystores support).
    assert!(SoftwareSigner::from_pkcs8_pem(&priv_pem("p384")).is_err());
}

/// Two-step receipts: the platform signs outside any callback (for example
/// after a biometric prompt), then the receipt is finished.
#[test]
fn two_step_receipt() {
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
    use weightgate::PendingReceipt;
    let g = gate(&["p256"]);
    let ctx = BTreeMap::from([("app".to_owned(), "x".to_owned())]);
    let (result, pending) = g.check_for_receipt(fx("models/dir-model"), fx("sigs/dir-model.p256.sig"), &ctx).unwrap();
    result.unwrap();

    // Round-trip through the FFI token form.
    let pending = PendingReceipt::from_token(&pending.to_token()).unwrap();
    let sk = p256::ecdsa::SigningKey::from_pkcs8_pem(&priv_pem("other-p256")).unwrap();
    let spki = sk.verifying_key().to_public_key_der().unwrap();
    let sig: p256::ecdsa::Signature = sk.sign(&pending.message());
    let env = pending.finish(spki.as_bytes(), sig.to_der().as_bytes()).unwrap();
    let v = verify_receipt(env.as_bytes(), &receipt_key()).unwrap();
    assert_eq!(v.predicate.outcome, "loaded");
    assert_eq!(v.predicate.context, ctx);

    // A signature from another key, or over other bytes, is refused.
    let other = p256::ecdsa::SigningKey::from_pkcs8_pem(&priv_pem("p256")).unwrap();
    let bad: p256::ecdsa::Signature = other.sign(&pending.message());
    assert!(pending.finish(spki.as_bytes(), bad.to_der().as_bytes()).is_err());
    let bad: p256::ecdsa::Signature = sk.sign(b"something else");
    assert!(pending.finish(spki.as_bytes(), bad.to_der().as_bytes()).is_err());
    // Tokens that are not receipt bodies are refused.
    assert!(PendingReceipt::from_token("not base64!").is_err());
    assert!(PendingReceipt::from_token("e30=").is_err()); // "{}"
}
