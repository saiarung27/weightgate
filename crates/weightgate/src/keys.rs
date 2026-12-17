//! Trusted public keys (ECDSA P-256, P-384, P-521).
//!
//! These are the curves OpenSSF Model Signing allows for key-based signing.
//! Each curve uses its own hash, as the reference does: P-256 with SHA-256,
//! P-384 with SHA-384 and P-521 with SHA-512.

use base64::Engine as _;
use p256::ecdsa::signature::Verifier as _;
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use sha2::{Digest as _, Sha256};

use crate::error::{Error, Result};

#[derive(Clone)]
enum Curve {
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
}

/// A public key the gate trusts, with a name you choose.
#[derive(Clone)]
pub struct TrustedKey {
    id: String,
    curve: Curve,
    spki_der: Vec<u8>,
}

impl std::fmt::Debug for TrustedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedKey")
            .field("id", &self.id)
            .field("curve", &self.curve_name())
            .field("spki_sha256", &self.spki_sha256_hex())
            .finish()
    }
}

impl TrustedKey {
    /// Parses a PEM `PUBLIC KEY` (SubjectPublicKeyInfo).
    pub fn from_pem(id: impl Into<String>, pem: &str) -> Result<Self> {
        let id = id.into();
        if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_pem(pem) {
            return Self::build(id, Curve::P256(k));
        }
        if let Ok(k) = p384::ecdsa::VerifyingKey::from_public_key_pem(pem) {
            return Self::build(id, Curve::P384(k));
        }
        if let Ok(k) = p521::ecdsa::VerifyingKey::from_public_key_pem(pem) {
            return Self::build(id, Curve::P521(k));
        }
        Err(Error::InvalidKey(format!(
            "key {id:?} is not a PEM SubjectPublicKeyInfo for ECDSA P-256, P-384 or P-521"
        )))
    }

    /// Parses a DER SubjectPublicKeyInfo.
    pub fn from_spki_der(id: impl Into<String>, der: &[u8]) -> Result<Self> {
        let id = id.into();
        if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_der(der) {
            return Self::build(id, Curve::P256(k));
        }
        if let Ok(k) = p384::ecdsa::VerifyingKey::from_public_key_der(der) {
            return Self::build(id, Curve::P384(k));
        }
        if let Ok(k) = p521::ecdsa::VerifyingKey::from_public_key_der(der) {
            return Self::build(id, Curve::P521(k));
        }
        Err(Error::InvalidKey(format!(
            "key {id:?} is not a DER SubjectPublicKeyInfo for ECDSA P-256, P-384 or P-521"
        )))
    }

    fn build(id: String, curve: Curve) -> Result<Self> {
        if id.is_empty() {
            return Err(Error::InvalidKey("key id must not be empty".into()));
        }
        // Re-encode so that the fingerprint and the OMS hint never depend on
        // how the caller's PEM happened to be formatted (compressed points,
        // line lengths, trailing whitespace).
        let doc = match &curve {
            Curve::P256(k) => k.to_public_key_der(),
            Curve::P384(k) => k.to_public_key_der(),
            Curve::P521(k) => k.to_public_key_der(),
        }
        .map_err(|e| Error::InvalidKey(format!("cannot encode key {id:?}: {e}")))?;
        Ok(Self {
            id,
            curve,
            spki_der: doc.as_bytes().to_vec(),
        })
    }

    /// The name given to this key.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// `"P-256"`, `"P-384"` or `"P-521"`.
    pub fn curve_name(&self) -> &'static str {
        match self.curve {
            Curve::P256(_) => "P-256",
            Curve::P384(_) => "P-384",
            Curve::P521(_) => "P-521",
        }
    }

    /// The key as DER SubjectPublicKeyInfo (uncompressed point).
    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// Hex SHA-256 of the DER SubjectPublicKeyInfo. Stable key fingerprint.
    pub fn spki_sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(&self.spki_der))
    }

    /// The `publicKey.hint` the OMS reference writes into bundles: hex
    /// SHA-256 of the key's PEM text as Python `cryptography` serializes it
    /// (64-column base64, LF line ends, trailing newline).
    pub fn oms_hint(&self) -> String {
        hex::encode(Sha256::digest(canonical_pem(&self.spki_der).as_bytes()))
    }

    /// Verifies a DER-encoded ECDSA signature over `message`.
    ///
    /// High-S signatures are accepted, as OpenSSL (and therefore the
    /// reference verifier) accepts them.
    pub(crate) fn verify_der(&self, message: &[u8], der_sig: &[u8]) -> bool {
        match &self.curve {
            Curve::P256(k) => p256::ecdsa::DerSignature::from_bytes(der_sig)
                .map(|s| k.verify(message, &s).is_ok())
                .unwrap_or(false),
            Curve::P384(k) => p384::ecdsa::DerSignature::from_bytes(der_sig)
                .map(|s| k.verify(message, &s).is_ok())
                .unwrap_or(false),
            Curve::P521(k) => p521::ecdsa::DerSignature::from_bytes(der_sig)
                .map(|s| k.verify(message, &s).is_ok())
                .unwrap_or(false),
        }
    }

    pub(crate) fn is_p256(&self) -> bool {
        matches!(self.curve, Curve::P256(_))
    }
}

/// PEM exactly as Python `cryptography` writes a SubjectPublicKeyInfo.
pub(crate) fn canonical_pem(spki_der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(spki_der);
    let mut out = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        // base64 output is ASCII, so every chunk is valid UTF-8.
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END PUBLIC KEY-----\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const P256_PEM: &str = include_str!("../../../tests/fixtures/keys/p256.pub.pem");

    #[test]
    fn parses_and_reencodes_p256() {
        let k = TrustedKey::from_pem("k", P256_PEM).unwrap();
        assert_eq!(k.curve_name(), "P-256");
        assert_eq!(canonical_pem(k.spki_der()), P256_PEM);
    }

    #[test]
    fn rejects_garbage_and_empty_id() {
        assert!(TrustedKey::from_pem("k", "not a key").is_err());
        assert!(TrustedKey::from_pem("", P256_PEM).is_err());
    }

    #[test]
    fn bad_signature_bytes_never_verify() {
        let k = TrustedKey::from_pem("k", P256_PEM).unwrap();
        assert!(!k.verify_der(b"msg", b""));
        assert!(!k.verify_der(b"msg", &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]));
    }
}
