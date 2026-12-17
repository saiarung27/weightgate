//! Sigstore keyless signatures (Fulcio certificate + Rekor transparency log).
//!
//! The cryptographic checks are done by `sigstore-verify` from the official
//! sigstore-rust project, which runs the Sigstore conformance suite in its
//! CI: certificate chain to the trusted root at the verified signing time,
//! code-signing EKU, embedded SCT, Rekor inclusion proof and checkpoint (or
//! inclusion promise), RFC 3161 timestamps, and the DSSE signature with the
//! certificate's key. weightgate adds the authorization step: the verified
//! certificate identity and OIDC issuer must match one the policy trusts.
//!
//! Everything is offline. The trusted root (Fulcio CAs, Rekor and CT log
//! keys, TSAs) comes from the policy: the copy of Sigstore's production root
//! that ships with this build, or one the app provides.

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use sigstore_verify::trust_root::TrustedRoot;
use sigstore_verify::types::{Artifact, ArtifactDigest, Bundle, Sha256Hash, SignatureContent};
use sigstore_verify::{VerificationPolicy, Verifier};

use crate::bundle::IN_TOTO_PAYLOAD_TYPE;
use crate::error::{Error, Result};
use crate::gate::{SignerInfo, SignerKind};
use crate::policy::{SigstorePolicy, TrustedRootSpec};

enum Matcher {
    Exact(String),
    Regex(regex::Regex),
}

struct Allowed {
    id: String,
    issuer: String,
    matcher: Matcher,
}

/// A prepared keyless verifier.
pub(crate) struct Keyless {
    verifier: Verifier,
    allowed: Vec<Allowed>,
    /// Hex SHA-256 of the trusted root in force, for the policy digest.
    pub(crate) root_sha256: String,
}

impl std::fmt::Debug for Keyless {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyless")
            .field("root_sha256", &self.root_sha256)
            .field("identities", &self.allowed.len())
            .finish()
    }
}

impl Keyless {
    pub(crate) fn new(p: &SigstorePolicy) -> Result<Self> {
        let invalid = |m: String| Error::InvalidPolicy(format!("sigstore: {m}"));
        let root_json: String = match &p.trusted_root {
            TrustedRootSpec::Named(n) if n == "production" => {
                sigstore_verify::trust_root::SIGSTORE_PRODUCTION_TRUSTED_ROOT.to_owned()
            }
            TrustedRootSpec::Named(n) if n == "staging" => {
                sigstore_verify::trust_root::SIGSTORE_STAGING_TRUSTED_ROOT.to_owned()
            }
            TrustedRootSpec::Named(n) => {
                return Err(invalid(format!(
                    "trusted_root {n:?}: use \"production\", \"staging\" or a trusted_root.json object"
                )))
            }
            TrustedRootSpec::Inline(v) => serde_json::to_string(v).map_err(|e| invalid(e.to_string()))?,
        };
        let root = TrustedRoot::from_json(&root_json).map_err(|e| invalid(format!("trusted root: {e}")))?;
        let verifier = Verifier::new(&root).map_err(|e| invalid(format!("trusted root: {e}")))?;
        if p.identities.is_empty() {
            return Err(invalid("identities is empty: no keyless signature could ever be accepted".into()));
        }
        let mut allowed = Vec::with_capacity(p.identities.len());
        for spec in &p.identities {
            if spec.id.is_empty() || spec.issuer.is_empty() {
                return Err(invalid("every identity needs a non-empty id and issuer".into()));
            }
            let matcher = match (&spec.identity, &spec.identity_regex) {
                (Some(exact), None) if !exact.is_empty() => Matcher::Exact(exact.clone()),
                (None, Some(re)) if !re.is_empty() => Matcher::Regex(
                    regex::RegexBuilder::new(&format!("^(?:{re})$"))
                        .size_limit(1 << 20)
                        .build()
                        .map_err(|e| invalid(format!("identity_regex for {:?}: {e}", spec.id)))?,
                ),
                _ => {
                    return Err(invalid(format!(
                        "identity {:?} needs exactly one of identity or identity_regex",
                        spec.id
                    )))
                }
            };
            allowed.push(Allowed { id: spec.id.clone(), issuer: spec.issuer.clone(), matcher });
        }
        Ok(Keyless { verifier, allowed, root_sha256: hex::encode(Sha256::digest(root_json.as_bytes())) })
    }

    /// Verifies a keyless bundle and returns the authenticated DSSE payload.
    pub(crate) fn authenticate(&self, bytes: &[u8]) -> Result<(Vec<u8>, SignerInfo)> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::MalformedSignature("bundle is not UTF-8".into()))?;
        let bundle =
            Bundle::from_json(text).map_err(|e| Error::MalformedSignature(format!("not a Sigstore bundle: {e}")))?;
        let env = match &bundle.content {
            SignatureContent::DsseEnvelope(env) => env,
            _ => return Err(Error::Unsupported("message signatures are not OMS; expected a DSSE envelope".into())),
        };
        if env.payload_type != IN_TOTO_PAYLOAD_TYPE {
            return Err(Error::MalformedSignature(format!(
                "DSSE payload type {:?}, expected {IN_TOTO_PAYLOAD_TYPE:?}",
                env.payload_type
            )));
        }
        let payload = env.payload.as_bytes().to_vec();

        // The statement's subject is the OMS root digest. It is read here
        // only to bind the verification to it; the verifier then checks that
        // the signed statement names exactly this digest.
        let root = subject_digest(&payload)?;
        let digest =
            Sha256Hash::from_hex(&root).map_err(|e| Error::MalformedSignature(format!("subject digest: {e}")))?;

        let result = self
            .verifier
            .verify(Artifact::from_digest(ArtifactDigest::sha256(digest)), &bundle, &VerificationPolicy::any_identity())
            .map_err(|e| Error::UntrustedSignature(format!("Sigstore verification failed: {e}")))?;

        // any_identity() demands every check; insist the result says so.
        if !(result.certificate_verified() && result.sct_verified() && result.tlog_verified())
            || result.verified_timestamps().is_empty()
        {
            return Err(Error::UntrustedSignature("Sigstore verification was incomplete".into()));
        }
        let identity = result
            .identity()
            .map(|s| s.as_str().to_owned())
            .ok_or_else(|| Error::UntrustedSignature("certificate has no identity".into()))?;
        let issuer = result
            .issuer()
            .map(str::to_owned)
            .ok_or_else(|| Error::UntrustedSignature("certificate has no OIDC issuer".into()))?;

        let id = self
            .allowed
            .iter()
            .find(|a| {
                a.issuer == issuer
                    && match &a.matcher {
                        Matcher::Exact(e) => *e == identity,
                        Matcher::Regex(r) => r.is_match(&identity),
                    }
            })
            .map(|a| a.id.clone())
            .ok_or_else(|| {
                Error::UntrustedSignature(format!("signed by {identity} via {issuer}, which the policy does not trust"))
            })?;
        // Earliest authenticated signing time (Rekor integrated time or a
        // verified RFC 3161 timestamp).
        let signed_at = result
            .verified_timestamps()
            .iter()
            .map(|t| t.as_second())
            .min()
            .and_then(|s| u64::try_from(s).ok())
            .map(|s| crate::time::rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_secs(s)));
        Ok((
            payload,
            SignerInfo {
                id,
                kind: SignerKind::Sigstore,
                curve: None,
                spki_sha256: None,
                identity: Some(identity),
                issuer: Some(issuer),
                signed_at,
            },
        ))
    }
}

fn subject_digest(payload: &[u8]) -> Result<String> {
    #[derive(Deserialize)]
    struct Subject {
        digest: std::collections::BTreeMap<String, String>,
    }
    #[derive(Deserialize)]
    struct Statement {
        subject: Vec<Subject>,
    }
    let st: Statement = serde_json::from_slice(payload)
        .map_err(|e| Error::MalformedSignature(format!("payload is not an in-toto statement: {e}")))?;
    match st.subject.as_slice() {
        [s] => s
            .digest
            .get("sha256")
            .cloned()
            .ok_or_else(|| Error::MalformedSignature("subject has no sha256 digest".into())),
        other => Err(Error::MalformedSignature(format!("expected exactly one subject, got {}", other.len()))),
    }
}

/// Runs the Sigstore conformance suite's `bundle-verify` cases. Set
/// `WEIGHTGATE_SIGSTORE_CONFORMANCE` to a checkout's
/// `test/assets/bundle-verify` folder (CONTRIBUTING.md names the tested commit).
///
/// * Every case goes through the exact `sigstore-verify` build weightgate
///   links, the way the official adapter calls it.
/// * The DSSE + certificate cases, the shape OMS keyless signing produces,
///   also go through weightgate's own keyless layer with its policy
///   matching. A case named `*_fail` must be refused; any other must verify.
#[cfg(test)]
mod conformance {
    use super::*;
    use crate::policy::IdentitySpec;
    use sigstore_verify::types::DerPublicKey;
    use sigstore_verify::PublicKeyVerificationPolicy;
    use std::path::{Path, PathBuf};

    const DEFAULT_IDENTITY: &str = "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main";
    const DEFAULT_ISSUER: &str = "https://token.actions.githubusercontent.com";

    /// Cases sigstore-verify 0.18.0 does not pass yet: message signatures
    /// (hashedrekord) over SHA-384 digests, added to the suite in v0.0.30
    /// (Dec 2026, after the version sigstore-rust tests against). OMS always
    /// signs DSSE envelopes, so weightgate never takes this path; the DSSE
    /// P-384 cases pass. If one of these starts passing, the test fails so
    /// the list gets trimmed.
    const KNOWN_LIBRARY_GAPS: &[&str] =
        &["bundle-rekor1-ecdsa-p384", "happy-path-v0.3-ephemeral-ecdsa-p384", "managed-key-happy-path-ecdsa-p384"];

    fn read_opt(p: &Path) -> Option<String> {
        std::fs::read_to_string(p).ok().map(|s| s.trim().to_owned())
    }

    fn root_json(case: &Path) -> String {
        read_opt(&case.join("trusted_root.json"))
            .unwrap_or_else(|| sigstore_verify::trust_root::SIGSTORE_PRODUCTION_TRUSTED_ROOT.to_owned())
    }

    /// The official adapter's behaviour, against our linked build.
    fn library_accepts(case: &Path, base: &Path) -> bool {
        let run = || -> std::result::Result<(), String> {
            let root = TrustedRoot::from_json(&root_json(case)).map_err(|e| e.to_string())?;
            let text = std::fs::read_to_string(case.join("bundle.sigstore.json")).map_err(|e| e.to_string())?;
            let bundle = Bundle::from_json(&text).map_err(|e| e.to_string())?;
            let artifact =
                std::fs::read(if case.join("artifact").exists() { case.join("artifact") } else { base.join("a.txt") })
                    .map_err(|e| e.to_string())?;
            let verifier = Verifier::new(&root).map_err(|e| e.to_string())?;
            match read_opt(&case.join("key.pub")) {
                Some(pem) => {
                    let key = DerPublicKey::from_pem(&pem).map_err(|e| e.to_string())?;
                    verifier.verify(Artifact::from_blob(&artifact), &bundle, &PublicKeyVerificationPolicy::new(key))
                }
                None => {
                    let id = read_opt(&case.join("identity")).unwrap_or_else(|| DEFAULT_IDENTITY.into());
                    let iss = read_opt(&case.join("issuer")).unwrap_or_else(|| DEFAULT_ISSUER.into());
                    verifier.verify(Artifact::from_blob(&artifact), &bundle, &VerificationPolicy::new(id, iss))
                }
            }
            .map(|_| ())
            .map_err(|e| e.to_string())
        };
        let r = run();
        if let Err(e) = &r {
            if std::env::var_os("WG_CONF_DEBUG").is_some() {
                eprintln!("  {}: {e}", case.file_name().unwrap().to_string_lossy());
            }
        }
        r.is_ok()
    }

    fn is_dsse_with_certificate(case: &Path) -> bool {
        let Ok(text) = std::fs::read_to_string(case.join("bundle.sigstore.json")) else { return false };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return false };
        let vm = &v["verificationMaterial"];
        v.get("dsseEnvelope").is_some() && (vm.get("certificate").is_some() || vm.get("x509CertificateChain").is_some())
    }

    /// weightgate's own keyless layer (identity matching included).
    fn weightgate_accepts(case: &Path) -> std::result::Result<(), String> {
        let identity = read_opt(&case.join("identity")).unwrap_or_else(|| DEFAULT_IDENTITY.into());
        let issuer = read_opt(&case.join("issuer")).unwrap_or_else(|| DEFAULT_ISSUER.into());
        let root: serde_json::Value = serde_json::from_str(&root_json(case)).map_err(|e| e.to_string())?;
        let k = Keyless::new(&SigstorePolicy {
            trusted_root: TrustedRootSpec::Inline(root),
            identities: vec![IdentitySpec { id: "c".into(), issuer, identity: Some(identity), identity_regex: None }],
        })
        .map_err(|e| e.to_string())?;
        let bytes = std::fs::read(case.join("bundle.sigstore.json")).map_err(|e| e.to_string())?;
        k.authenticate(&bytes).map(|_| ()).map_err(|e| e.to_string())
    }

    #[test]
    fn sigstore_conformance_bundle_verify() {
        let Some(base) = std::env::var_os("WEIGHTGATE_SIGSTORE_CONFORMANCE").map(PathBuf::from) else {
            eprintln!("WEIGHTGATE_SIGSTORE_CONFORMANCE not set; skipping (see CONTRIBUTING.md)");
            return;
        };
        let mut cases: Vec<PathBuf> = std::fs::read_dir(&base)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.join("bundle.sigstore.json").exists())
            .collect();
        cases.sort();
        assert!(cases.len() >= 80, "expected the full suite, found {} cases", cases.len());
        let (mut lib_ok, mut ours_n, mut failures) = (0, 0, Vec::new());
        for case in &cases {
            let name = case.file_name().unwrap().to_string_lossy().into_owned();
            let should_pass = !name.ends_with("_fail");
            let as_expected = library_accepts(case, &base) == should_pass;
            if KNOWN_LIBRARY_GAPS.contains(&name.as_str()) {
                assert!(!is_dsse_with_certificate(case), "{name} is an OMS-shaped case; it cannot be a tolerated gap");
                if as_expected {
                    failures.push(format!("{name} now passes upstream: remove it from KNOWN_LIBRARY_GAPS"));
                }
            } else if as_expected {
                lib_ok += 1;
            } else {
                failures.push(format!("sigstore-verify: {name}"));
            }
            if is_dsse_with_certificate(case) {
                ours_n += 1;
                let got = weightgate_accepts(case);
                if got.is_ok() != should_pass {
                    failures.push(format!("weightgate keyless: {name}: {got:?}"));
                }
            }
        }
        eprintln!(
            "sigstore-verify: {lib_ok}/{} cases as expected (+{} known upstream gaps); weightgate keyless layer: {ours_n} DSSE+certificate cases",
            cases.len() - KNOWN_LIBRARY_GAPS.len(),
            KNOWN_LIBRARY_GAPS.len()
        );
        assert!(failures.is_empty(), "conformance failures:\n{}", failures.join("\n"));
    }
}
