//! The policy an app ships with: which keys to trust and which licenses to
//! accept.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{Error, Result};
use crate::keys::TrustedKey;
use crate::license::LicensePolicy;

/// Default cap on entries in a model folder.
pub const DEFAULT_MAX_FILES: usize = 200_000;

/// A gate policy. Usually loaded from JSON shipped inside the app:
///
/// ```json
/// {
///   "version": 1,
///   "trusted_keys": [{ "id": "release-2026", "pem": "-----BEGIN PUBLIC KEY-----\n..." }],
///   "license": { "allow": ["apache-2.0", "mit"], "deny": ["cc-by-nc-4.0"], "on_missing": "deny" },
///   "allow_unsigned_files": false
/// }
/// ```
///
/// Unknown fields are rejected, so a typo cannot silently weaken a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Must be 1.
    pub version: u32,
    /// Keys whose signatures are accepted.
    #[serde(default)]
    pub trusted_keys: Vec<KeySpec>,
    /// License rules.
    #[serde(default)]
    pub license: LicensePolicy,
    /// If true, files in the model folder that the signature does not list
    /// are left unopened instead of refusing the model. Off by default: an
    /// extra file is often how a tampered loader config gets in.
    #[serde(default)]
    pub allow_unsigned_files: bool,
    /// Refuse folders with more entries than this.
    #[serde(default = "default_max_files")]
    pub max_files: usize,
    /// Extra paths (relative to the model folder) to leave out, on top of
    /// the signer's own `ignore_paths`, like the reference CLI's
    /// `--ignore-paths`. Ignored files are never opened or reported.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_paths: Vec<String>,
    /// Sigstore keyless signers to accept (requires the `keyless` feature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sigstore: Option<SigstorePolicy>,
}

/// Keyless (Sigstore) trust settings.
///
/// ```json
/// "sigstore": {
///   "trusted_root": "production",
///   "identities": [{
///     "id": "release-ci",
///     "issuer": "https://token.actions.githubusercontent.com",
///     "identity_regex": "https://github\\.com/acme/models/\\.github/workflows/release\\.yml@refs/tags/v.*"
///   }]
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigstorePolicy {
    /// `"production"` (the Sigstore public-good root shipped with this
    /// build), `"staging"`, or a full `trusted_root.json` object. Sigstore
    /// rotates keys over time: ship an up-to-date root with your app.
    pub trusted_root: TrustedRootSpec,
    /// Signers to accept. At least one.
    pub identities: Vec<IdentitySpec>,
}

/// Where the Sigstore trusted root comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TrustedRootSpec {
    /// `"production"` or `"staging"`.
    Named(String),
    /// A `trusted_root.json` document.
    Inline(serde_json::Value),
}

/// One trusted keyless signer: an OIDC issuer plus the certificate identity
/// (an email, or a CI workflow URI), given exactly or as a regex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySpec {
    /// Your name for this signer; reported in results and receipts.
    pub id: String,
    /// OIDC issuer, compared exactly, e.g.
    /// `https://token.actions.githubusercontent.com`.
    pub issuer: String,
    /// Exact certificate identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    /// Regular expression the whole identity must match (it is anchored for
    /// you). Escape dots: an unescaped `.` matches any character.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_regex: Option<String>,
}

fn default_max_files() -> usize {
    DEFAULT_MAX_FILES
}

/// A trusted key in a policy file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySpec {
    /// Your name for the key; reported in results and receipts.
    pub id: String,
    /// PEM `PUBLIC KEY` (ECDSA P-256, P-384 or P-521).
    pub pem: String,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            version: 1,
            trusted_keys: Vec::new(),
            license: LicensePolicy::default(),
            allow_unsigned_files: false,
            max_files: DEFAULT_MAX_FILES,
            ignore_paths: Vec::new(),
            sigstore: None,
        }
    }
}

impl Policy {
    /// Parses a JSON policy.
    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json).map_err(|e| Error::InvalidPolicy(e.to_string()))
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(Error::InvalidPolicy(format!("unsupported policy version {}", self.version)));
        }
        if self.max_files == 0 {
            return Err(Error::InvalidPolicy("max_files must be positive".into()));
        }
        for p in &self.ignore_paths {
            crate::paths::parse_ignore(p)
                .map_err(|_| Error::InvalidPolicy(format!("ignore path {p:?} is not a plain relative path")))?;
        }
        self.license.validate()
    }
}

/// SHA-256 over the effective policy: the license rules, flags and the
/// fingerprints of every trusted key, in a fixed order. Independent of PEM
/// formatting and of the order keys were listed in.
pub(crate) fn effective_digest(policy: &Policy, keys: &[TrustedKey], sigstore_root_sha256: Option<&str>) -> String {
    #[derive(Serialize)]
    struct Effective<'a> {
        version: u32,
        trusted_key_spki_sha256: Vec<String>,
        license: &'a LicensePolicy,
        allow_unsigned_files: bool,
        max_files: usize,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        ignore_paths: Vec<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sigstore_trusted_root_sha256: Option<&'a str>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        sigstore_identities: Vec<&'a IdentitySpec>,
    }
    let mut ids: Vec<&IdentitySpec> = policy.sigstore.iter().flat_map(|s| &s.identities).collect();
    ids.sort_by(|a, b| {
        (&a.id, &a.issuer, &a.identity, &a.identity_regex).cmp(&(&b.id, &b.issuer, &b.identity, &b.identity_regex))
    });
    let mut fps: Vec<String> = keys.iter().map(TrustedKey::spki_sha256_hex).collect();
    fps.sort();
    fps.dedup();
    let eff = Effective {
        version: policy.version,
        trusted_key_spki_sha256: fps,
        license: &policy.license,
        allow_unsigned_files: policy.allow_unsigned_files,
        max_files: policy.max_files,
        ignore_paths: {
            let mut v: Vec<&str> = policy.ignore_paths.iter().map(String::as_str).collect();
            v.sort_unstable();
            v.dedup();
            v
        },
        sigstore_trusted_root_sha256: sigstore_root_sha256,
        sigstore_identities: ids,
    };
    // Serializing a struct of strings, bools and integers cannot fail.
    let bytes = serde_json::to_vec(&eff).unwrap_or_default();
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_fields_and_versions() {
        assert!(Policy::from_json(r#"{"version":1,"alow_unsigned_files":true}"#).is_err());
        assert!(Policy::from_json(r#"{"version":1,"license":{"alow":[]}}"#).is_err());
        let p = Policy::from_json(r#"{"version":2}"#).unwrap();
        assert!(p.validate().is_err());
        let p = Policy::from_json(r#"{"version":1}"#).unwrap();
        p.validate().unwrap();
        assert_eq!(p.license.on_missing, crate::license::OnMissing::Deny);
        assert!(!p.allow_unsigned_files);
    }
}
