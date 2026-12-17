//! Signed load receipts: a record, signed on the device, of what was checked
//! and what was decided.
//!
//! A receipt is an in-toto Statement in a DSSE envelope, signed with ECDSA
//! P-256 / SHA-256: the one scheme both the iOS Secure Enclave and Android
//! Keystore can do with a non-exportable key. Receipts are issued for
//! refusals too, so "we refused a tampered model on this device" is as
//! provable as "we loaded this model".

use std::collections::BTreeMap;
use std::path::Path;
use std::time::SystemTime;

use base64::Engine as _;
use p256::ecdsa::signature::Signer as _;
use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::bundle::{self, IN_TOTO_PAYLOAD_TYPE};
use crate::error::{Error, Result};
use crate::gate::{Gate, Report};
use crate::keys::TrustedKey;
use crate::license::LicenseClaim;
use crate::manifest::{HashAlg, Method, STATEMENT_TYPE};

/// Predicate type of weightgate receipts.
pub const RECEIPT_PREDICATE_TYPE: &str = "https://github.com/saiarung27/weightgate/receipt/v1";

/// Largest receipt accepted by [`verify_receipt`].
const MAX_RECEIPT_BYTES: usize = 1 << 20;

/// Signs receipts. Implement this over the platform keystore so the
/// receipt key never leaves secure hardware.
pub trait ReceiptSigner {
    /// DER SubjectPublicKeyInfo of the P-256 key.
    fn public_key_spki_der(&self) -> Vec<u8>;
    /// ECDSA P-256 with SHA-256 over `message`. Return DER (what
    /// `SecKeyCreateSignature(.ecdsaSignatureMessageX962SHA256)` and
    /// Android `SHA256withECDSA` produce) or raw 64-byte `r || s`.
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, String>;
}

/// A receipt signer holding a P-256 key in memory. For servers, CI and
/// tests; on phones, prefer a hardware-backed [`ReceiptSigner`].
pub struct SoftwareSigner {
    key: p256::ecdsa::SigningKey,
}

impl std::fmt::Debug for SoftwareSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SoftwareSigner(P-256)")
    }
}

impl SoftwareSigner {
    /// Loads a PKCS#8 PEM P-256 private key (`BEGIN PRIVATE KEY`).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        p256::ecdsa::SigningKey::from_pkcs8_pem(pem)
            .map(|key| SoftwareSigner { key })
            .map_err(|_| Error::InvalidKey("receipt key must be a PKCS#8 PEM ECDSA P-256 private key".into()))
    }
}

impl ReceiptSigner for SoftwareSigner {
    fn public_key_spki_der(&self) -> Vec<u8> {
        self.key.verifying_key().to_public_key_der().map(|d| d.as_bytes().to_vec()).unwrap_or_default()
    }
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, String> {
        let sig: p256::ecdsa::Signature = self.key.sign(message);
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

/// The verified model, as recorded in a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptModel {
    /// Model name from the signature.
    pub name: String,
    /// OMS root digest.
    pub root_digest: String,
    /// Policy id of the key or Sigstore identity that signed the model.
    pub signer_id: String,
    /// `key` or `sigstore`.
    pub signer_kind: String,
    /// Key signatures: fingerprint of the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_spki_sha256: Option<String>,
    /// Keyless: verified certificate identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_identity: Option<String>,
    /// Keyless: verified OIDC issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_issuer: Option<String>,
    /// Keyless: authenticated signing time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<String>,
    /// `files` or `shards`.
    pub method: String,
    /// Digest algorithm.
    pub hash: String,
    /// Number of files verified.
    pub file_count: usize,
    /// Licenses found.
    pub licenses: Vec<ReceiptLicense>,
}

/// A license line in a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptLicense {
    /// License id.
    pub id: String,
    /// Where it was found.
    pub source: String,
}

/// Why a model was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    /// Stable code, see [`Error::code`].
    pub code: String,
    /// Human-readable detail.
    pub detail: String,
}

/// Name and version of the verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierInfo {
    /// Always `weightgate`.
    pub name: String,
    /// Crate version.
    pub version: String,
}

/// The body of a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptPredicate {
    /// `loaded` or `refused`.
    pub outcome: String,
    /// Present when refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<Refusal>,
    /// Present when loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ReceiptModel>,
    /// Hex SHA-256 of the signature file, when it could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_sha256: Option<String>,
    /// Digest of the effective policy.
    pub policy_sha256: String,
    /// Which verifier decided.
    pub verifier: VerifierInfo,
    /// When, as RFC 3339 UTC.
    pub checked_at: String,
    /// Caller-supplied context (app id, app version, device class...).
    /// Do not put personal data here; receipts are meant to be shared.
    #[serde(default)]
    pub context: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct Subject {
    name: String,
    digest: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    #[serde(rename = "_type")]
    type_: String,
    subject: Vec<Subject>,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    predicate: ReceiptPredicate,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    payload: String,
    payload_type: String,
    signatures: Vec<EnvelopeSig>,
}

#[derive(Serialize, Deserialize)]
struct EnvelopeSig {
    keyid: String,
    sig: String,
}

/// A decision plus its signed receipt (a DSSE envelope, as JSON).
#[derive(Debug)]
pub struct Decision {
    /// The gate's verdict. `Err` means do not load.
    pub result: Result<Report>,
    /// The signed receipt for this decision.
    pub receipt_json: String,
}

impl Gate {
    /// Like [`Gate::check`], and also signs a receipt of the decision.
    ///
    /// The receipt is produced for refusals as well. If signing fails, the
    /// error is returned and nothing is loaded: an app that requires
    /// receipts should not load models it cannot account for.
    pub fn check_and_sign(
        &self,
        model: impl AsRef<Path>,
        signature: impl AsRef<Path>,
        context: &BTreeMap<String, String>,
        signer: &dyn ReceiptSigner,
    ) -> Result<Decision> {
        let (result, facts) = self.check_with_facts(model.as_ref(), signature.as_ref());
        let receipt_json = issue(&result, facts.sha256, self.policy_sha256(), context, signer, SystemTime::now())?;
        Ok(Decision { result, receipt_json })
    }
}

impl Gate {
    /// Like [`Gate::check`], and also returns the receipt body to sign
    /// later (see [`PendingReceipt`]).
    pub fn check_for_receipt(
        &self,
        model: impl AsRef<Path>,
        signature: impl AsRef<Path>,
        context: &BTreeMap<String, String>,
    ) -> Result<(Result<Report>, PendingReceipt)> {
        let (result, facts) = self.check_with_facts(model.as_ref(), signature.as_ref());
        let pending = prepare(&result, facts.sha256, self.policy_sha256(), context, SystemTime::now())?;
        Ok((result, pending))
    }
}

fn method_name(m: Method) -> &'static str {
    match m {
        Method::Files => "files",
        Method::Shards { .. } => "shards",
    }
}

fn hash_name(h: HashAlg) -> &'static str {
    h.name()
}

fn normalize_sig(der_or_raw: Vec<u8>) -> Result<p256::ecdsa::DerSignature> {
    if let Ok(s) = p256::ecdsa::DerSignature::from_bytes(&der_or_raw) {
        return Ok(s);
    }
    p256::ecdsa::Signature::from_slice(&der_or_raw)
        .map(|s| s.to_der())
        .map_err(|_| Error::Receipt("signer returned neither a DER nor a raw 64-byte P-256 signature".into()))
}

/// Builds and signs a receipt. Exposed for callers that run the check
/// themselves; most should use [`Gate::check_and_sign`].
pub fn issue(
    result: &Result<Report>,
    signature_sha256: Option<[u8; 32]>,
    policy_sha256: &str,
    context: &BTreeMap<String, String>,
    signer: &dyn ReceiptSigner,
    now: SystemTime,
) -> Result<String> {
    let pending = prepare(result, signature_sha256, policy_sha256, context, now)?;
    let sig = signer.sign(&pending.message()).map_err(Error::Receipt)?;
    pending.finish(&signer.public_key_spki_der(), &sig)
}

/// A receipt body waiting for a signature from a platform key.
///
/// Use this when signing can't happen inside a callback, for example an
/// Android Keystore key that needs a biometric prompt: get
/// [`PendingReceipt::message`], sign it with ECDSA P-256 / SHA-256 however
/// the platform allows, then call [`PendingReceipt::finish`]. To carry it
/// across an FFI boundary, use [`PendingReceipt::to_token`] and
/// [`PendingReceipt::from_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReceipt {
    payload: Vec<u8>,
}

impl PendingReceipt {
    /// The exact bytes to sign (the DSSE pre-authentication encoding).
    pub fn message(&self) -> Vec<u8> {
        bundle::pae(IN_TOTO_PAYLOAD_TYPE, &self.payload)
    }

    /// The receipt body (an in-toto statement, JSON).
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// An opaque string form, for passing through FFI.
    pub fn to_token(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.payload)
    }

    /// Parses [`PendingReceipt::to_token`] output.
    pub fn from_token(token: &str) -> Result<Self> {
        let payload = bundle::decode_b64("receipt token", token).map_err(|e| Error::Receipt(e.to_string()))?;
        // Refuse anything that is not a weightgate receipt body.
        let st: Statement = serde_json::from_slice(&payload)
            .map_err(|e| Error::Receipt(format!("receipt token is not a receipt body: {e}")))?;
        if st.predicate_type != RECEIPT_PREDICATE_TYPE {
            return Err(Error::Receipt("receipt token is not a weightgate receipt body".into()));
        }
        Ok(PendingReceipt { payload })
    }

    /// Wraps the signed body in a DSSE envelope. `signature` is ECDSA P-256
    /// over [`PendingReceipt::message`], DER or raw 64-byte `r || s`, and
    /// must verify under `signer_spki_der` (checked here, so a platform key
    /// wired up wrong fails now rather than at audit time).
    pub fn finish(&self, signer_spki_der: &[u8], signature: &[u8]) -> Result<String> {
        let key = TrustedKey::from_spki_der("receipt-signer", signer_spki_der)
            .map_err(|_| Error::Receipt("receipt signer's public key is not a valid SubjectPublicKeyInfo".into()))?;
        if !key.is_p256() {
            return Err(Error::Receipt("receipt signer must use ECDSA P-256".into()));
        }
        let sig = normalize_sig(signature.to_vec())?;
        let message = self.message();
        if !key.verify_der(&message, sig.as_bytes()) {
            return Err(Error::Receipt("receipt signature does not verify under the signer's own public key".into()));
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        let env = Envelope {
            payload: b64.encode(&self.payload),
            payload_type: IN_TOTO_PAYLOAD_TYPE.to_owned(),
            signatures: vec![EnvelopeSig { keyid: key.spki_sha256_hex(), sig: b64.encode(sig.as_bytes()) }],
        };
        serde_json::to_string(&env).map_err(|e| Error::Receipt(e.to_string()))
    }
}

/// Builds the receipt body for a decision without signing it.
pub fn prepare(
    result: &Result<Report>,
    signature_sha256: Option<[u8; 32]>,
    policy_sha256: &str,
    context: &BTreeMap<String, String>,
    now: SystemTime,
) -> Result<PendingReceipt> {
    let sig_hex = signature_sha256.map(hex::encode);
    let (subject, predicate_core) = match result {
        Ok(r) => (
            Subject {
                name: r.model_name.clone(),
                digest: BTreeMap::from([("sha256".to_owned(), r.root_digest.clone())]),
            },
            (
                "loaded",
                None,
                Some(ReceiptModel {
                    name: r.model_name.clone(),
                    root_digest: r.root_digest.clone(),
                    signer_id: r.signer.id.clone(),
                    signer_kind: match r.signer.kind {
                        crate::gate::SignerKind::Key => "key".to_owned(),
                        crate::gate::SignerKind::Sigstore => "sigstore".to_owned(),
                    },
                    signer_spki_sha256: r.signer.spki_sha256.clone(),
                    signer_identity: r.signer.identity.clone(),
                    signer_issuer: r.signer.issuer.clone(),
                    signed_at: r.signer.signed_at.clone(),
                    method: method_name(r.method).to_owned(),
                    hash: hash_name(r.hash).to_owned(),
                    file_count: r.files.len(),
                    licenses: r
                        .licenses
                        .iter()
                        .map(|LicenseClaim { id, source }| ReceiptLicense { id: id.clone(), source: source.clone() })
                        .collect(),
                }),
            ),
        ),
        Err(e) => (
            // A refused model is identified by its signature file; nothing
            // inside an unverified signature is put in the subject.
            Subject {
                name: "signature".to_owned(),
                digest: BTreeMap::from([(
                    "sha256".to_owned(),
                    sig_hex.clone().unwrap_or_else(|| hex::encode(Sha256::digest(b""))),
                )]),
            },
            ("refused", Some(Refusal { code: e.code().to_owned(), detail: e.to_string() }), None),
        ),
    };
    let (outcome, refusal, model) = predicate_core;
    let statement = Statement {
        type_: STATEMENT_TYPE.to_owned(),
        subject: vec![subject],
        predicate_type: RECEIPT_PREDICATE_TYPE.to_owned(),
        predicate: ReceiptPredicate {
            outcome: outcome.to_owned(),
            refusal,
            model,
            signature_sha256: sig_hex,
            policy_sha256: policy_sha256.to_owned(),
            verifier: VerifierInfo { name: "weightgate".into(), version: env!("CARGO_PKG_VERSION").into() },
            checked_at: crate::time::rfc3339(now),
            context: context.clone(),
        },
    };
    let payload = serde_json::to_vec(&statement).map_err(|e| Error::Receipt(e.to_string()))?;
    Ok(PendingReceipt { payload })
}

/// A receipt that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReceipt {
    /// Subject name.
    pub subject_name: String,
    /// Subject SHA-256 (model root digest, or signature-file digest if refused).
    pub subject_sha256: String,
    /// The receipt body.
    pub predicate: ReceiptPredicate,
}

/// Verifies a receipt against the device's receipt key.
pub fn verify_receipt(envelope_json: &[u8], key: &TrustedKey) -> Result<VerifiedReceipt> {
    if envelope_json.len() > MAX_RECEIPT_BYTES {
        return Err(Error::Receipt("receipt too large".into()));
    }
    let env: Envelope =
        serde_json::from_slice(envelope_json).map_err(|e| Error::Receipt(format!("not a DSSE envelope: {e}")))?;
    if env.payload_type != IN_TOTO_PAYLOAD_TYPE {
        return Err(Error::Receipt("unexpected payload type".into()));
    }
    if env.signatures.len() != 1 {
        return Err(Error::Receipt("expected exactly one signature".into()));
    }
    let payload = bundle::decode_b64("receipt payload", &env.payload).map_err(|e| Error::Receipt(e.to_string()))?;
    let sig =
        bundle::decode_b64("receipt signature", &env.signatures[0].sig).map_err(|e| Error::Receipt(e.to_string()))?;
    if !key.verify_der(&bundle::pae(&env.payload_type, &payload), &sig) {
        return Err(Error::Receipt("receipt signature does not verify under the given key".into()));
    }
    let st: Statement =
        serde_json::from_slice(&payload).map_err(|e| Error::Receipt(format!("receipt body is malformed: {e}")))?;
    if st.type_ != STATEMENT_TYPE || st.predicate_type != RECEIPT_PREDICATE_TYPE {
        return Err(Error::Receipt("not a weightgate receipt".into()));
    }
    let [subject] = <[Subject; 1]>::try_from(st.subject).map_err(|_| Error::Receipt("expected one subject".into()))?;
    let subject_sha256 =
        subject.digest.get("sha256").cloned().ok_or_else(|| Error::Receipt("subject has no sha256".into()))?;
    Ok(VerifiedReceipt { subject_name: subject.name, subject_sha256, predicate: st.predicate })
}
