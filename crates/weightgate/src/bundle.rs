//! Sigstore bundle (v0.3) and DSSE envelope handling for key-based OMS
//! signatures.

use base64::Engine as _;
use serde::Deserialize;

use crate::error::{Error, Result};
use crate::gate::SignerInfo;
use crate::keys::TrustedKey;

pub(crate) const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
pub(crate) const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// Largest signature file read. A manifest for 200,000 files is ~40 MB of
/// JSON once base64-encoded; anything bigger is refused before parsing.
pub(crate) const MAX_SIGNATURE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BundleJson {
    media_type: String,
    verification_material: VerificationMaterialJson,
    dsse_envelope: Option<EnvelopeJson>,
    message_signature: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerificationMaterialJson {
    public_key: Option<PublicKeyIdJson>,
    certificate: Option<serde_json::Value>,
    x509_certificate_chain: Option<serde_json::Value>,
    #[serde(default)]
    tlog_entries: Vec<serde_json::Value>,
    timestamp_verification_data: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct PublicKeyIdJson {
    hint: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EnvelopeJson {
    pub(crate) payload: String,
    pub(crate) payload_type: String,
    pub(crate) signatures: Vec<EnvelopeSigJson>,
}

#[derive(Deserialize)]
pub(crate) struct EnvelopeSigJson {
    pub(crate) sig: String,
    #[allow(dead_code)]
    pub(crate) keyid: Option<String>,
}

/// The authenticated payload and who signed it.
pub(crate) struct Authenticated {
    pub(crate) payload: Vec<u8>,
    pub(crate) signer: SignerInfo,
}

#[cfg(feature = "keyless")]
pub(crate) type KeylessRef<'a> = Option<&'a crate::keyless::Keyless>;
#[cfg(not(feature = "keyless"))]
pub(crate) type KeylessRef<'a> = Option<&'a std::convert::Infallible>;

/// DSSE pre-authentication encoding (DSSE v1.0.0 protocol).
pub(crate) fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!("DSSEv1 {} {} {} ", payload_type.len(), payload_type, payload.len()).into_bytes();
    out.extend_from_slice(payload);
    out
}

/// DSSE allows standard or URL-safe base64. Accept either, padded or not.
pub(crate) fn decode_b64(field: &str, s: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    for engine in [&STANDARD, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        if let Ok(v) = engine.decode(s) {
            return Ok(v);
        }
    }
    Err(Error::MalformedSignature(format!("{field} is not valid base64")))
}

/// Parses a bundle and authenticates it: key-based bundles against the
/// trusted keys, certificate (keyless) bundles through Sigstore.
///
/// Fails closed: a key-based bundle carrying transparency-log entries or
/// timestamps is refused rather than half-checked, and a certificate bundle
/// is refused unless the policy trusts Sigstore identities.
pub(crate) fn authenticate(bytes: &[u8], keys: &[TrustedKey], keyless: KeylessRef<'_>) -> Result<Authenticated> {
    let bundle: BundleJson =
        serde_json::from_slice(bytes).map_err(|e| Error::MalformedSignature(format!("not a Sigstore bundle: {e}")))?;
    let vm = &bundle.verification_material;
    if vm.certificate.is_some() || vm.x509_certificate_chain.is_some() {
        if vm.public_key.is_some() {
            return Err(Error::MalformedSignature("bundle carries both a key hint and a certificate".into()));
        }
        return authenticate_keyless(bytes, keyless);
    }

    if bundle.media_type != BUNDLE_MEDIA_TYPE {
        return Err(Error::Unsupported(format!(
            "bundle media type {:?}, expected {BUNDLE_MEDIA_TYPE:?}",
            bundle.media_type
        )));
    }
    if keys.is_empty() {
        return Err(Error::UntrustedSignature("this is a key-based signature and the policy trusts no keys".into()));
    }
    if !vm.tlog_entries.is_empty() || vm.timestamp_verification_data.is_some() {
        return Err(Error::Unsupported(
            "bundle carries transparency-log or timestamp data, which weightgate does not verify".into(),
        ));
    }
    if bundle.message_signature.is_some() {
        return Err(Error::Unsupported("message signatures are not OMS; expected a DSSE envelope".into()));
    }
    let env = bundle.dsse_envelope.ok_or_else(|| Error::MalformedSignature("bundle has no DSSE envelope".into()))?;
    if env.payload_type != IN_TOTO_PAYLOAD_TYPE {
        return Err(Error::MalformedSignature(format!(
            "DSSE payload type {:?}, expected {IN_TOTO_PAYLOAD_TYPE:?}",
            env.payload_type
        )));
    }
    if env.signatures.len() != 1 {
        return Err(Error::Unsupported(format!(
            "envelope has {} signatures; OMS key signing produces exactly one",
            env.signatures.len()
        )));
    }

    let payload = decode_b64("DSSE payload", &env.payload)?;
    let sig = decode_b64("DSSE signature", &env.signatures[0].sig)?;
    let message = pae(&env.payload_type, &payload);

    // The hint narrows which trusted keys to try. It is not trusted on its
    // own: the signature check below is what authenticates.
    let hint = vm.public_key.as_ref().and_then(|p| p.hint.as_deref()).filter(|h| !h.is_empty());
    let candidates: Vec<&TrustedKey> = match hint {
        Some(h) => {
            let h = h.to_ascii_lowercase();
            let matched: Vec<&TrustedKey> = keys.iter().filter(|k| k.oms_hint() == h).collect();
            if matched.is_empty() {
                return Err(Error::UntrustedSignature(format!(
                    "the bundle names key {h}, which is not one of the {} trusted keys",
                    keys.len()
                )));
            }
            matched
        }
        None => keys.iter().collect(),
    };

    for key in candidates {
        if key.verify_der(&message, &sig) {
            return Ok(Authenticated { payload, signer: SignerInfo::from_key(key) });
        }
    }
    Err(Error::UntrustedSignature("the DSSE signature does not verify under any trusted key".into()))
}

#[cfg(feature = "keyless")]
fn authenticate_keyless(bytes: &[u8], keyless: KeylessRef<'_>) -> Result<Authenticated> {
    let k = keyless.ok_or_else(|| {
        Error::UntrustedSignature(
            "this is a Sigstore keyless signature and the policy trusts no Sigstore identities".into(),
        )
    })?;
    let (payload, signer) = k.authenticate(bytes)?;
    Ok(Authenticated { payload, signer })
}

#[cfg(not(feature = "keyless"))]
fn authenticate_keyless(_bytes: &[u8], _keyless: KeylessRef<'_>) -> Result<Authenticated> {
    Err(Error::Unsupported("Sigstore keyless signature, but weightgate was built without the keyless feature".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pae_matches_dsse_spec_example() {
        // https://github.com/secure-systems-lab/dsse/blob/v1.0.0/protocol.md#test-vectors
        let got = pae("http://example.com/HelloWorld", b"hello world");
        assert_eq!(got, b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec());
    }

    #[test]
    fn b64_variants() {
        assert_eq!(decode_b64("x", "aGk=").unwrap(), b"hi");
        assert_eq!(decode_b64("x", "aGk").unwrap(), b"hi");
        assert_eq!(decode_b64("x", "-_8=").unwrap(), vec![0xfb, 0xff]);
        assert!(decode_b64("x", "!!").is_err());
    }

    #[test]
    fn refuses_non_bundles() {
        let keys: Vec<TrustedKey> = vec![];
        for bad in [
            &b"not json"[..],
            br#"{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}"#,
            br#"{"mediaType":"x","verificationMaterial":{}}"#,
        ] {
            assert!(authenticate(bad, &keys, None).is_err());
        }
    }
}
