//! Entry points for the cargo-fuzz targets in `fuzz/`. Not a public API:
//! each one feeds untrusted bytes to one parser and ignores the result.
//! The only property under test is that nothing panics, hangs or allocates
//! without bound.

use std::sync::OnceLock;

use crate::keys::TrustedKey;

const FIXTURE_KEY: &str = include_str!("../../../tests/fixtures/keys/p256.pub.pem");

fn key() -> &'static [TrustedKey] {
    static K: OnceLock<Vec<TrustedKey>> = OnceLock::new();
    K.get_or_init(|| vec![TrustedKey::from_pem("fuzz", FIXTURE_KEY).expect("fixture key")])
}

/// Sigstore bundle + DSSE parsing and key-based authentication.
pub fn bundle(data: &[u8]) {
    let _ = crate::bundle::authenticate(data, key(), None);
}

/// Keyless dispatch, bundle parsing and Sigstore verification.
#[cfg(feature = "keyless")]
pub fn keyless_bundle(data: &[u8]) {
    static K: OnceLock<crate::keyless::Keyless> = OnceLock::new();
    let k = K.get_or_init(|| {
        crate::keyless::Keyless::new(&crate::policy::SigstorePolicy {
            trusted_root: crate::policy::TrustedRootSpec::Named("production".into()),
            identities: vec![crate::policy::IdentitySpec {
                id: "fuzz".into(),
                issuer: "https://token.actions.githubusercontent.com".into(),
                identity: Some("x".into()),
                identity_regex: None,
            }],
        })
        .expect("production root")
    });
    let _ = crate::bundle::authenticate(data, key(), Some(k));
}

/// OMS in-toto statement parsing.
pub fn manifest(data: &[u8]) {
    let _ = crate::manifest::parse(data);
}

/// License sniffers. The first byte picks GGUF, safetensors or model card.
pub fn license(data: &[u8]) {
    let Some((&which, rest)) = data.split_first() else { return };
    let kind = match which % 3 {
        0 => crate::license::Sniff::Gguf,
        1 => crate::license::Sniff::Safetensors,
        _ => crate::license::Sniff::ModelCard,
    };
    let _ = crate::license::sniff(kind, &mut &rest[..], "fuzz");
}

/// Receipt envelope verification and pending-receipt tokens.
pub fn receipt(data: &[u8]) {
    let _ = crate::receipt::verify_receipt(data, &key()[0]);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = crate::receipt::PendingReceipt::from_token(s);
    }
}

/// Policy JSON.
pub fn policy(data: &[u8]) {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(p) = crate::policy::Policy::from_json(s) {
            let _ = p.validate();
        }
    }
}
