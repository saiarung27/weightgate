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
        self.license.validate()
    }
}

/// SHA-256 over the effective policy: the license rules, flags and the
/// fingerprints of every trusted key, in a fixed order. Independent of PEM
/// formatting and of the order keys were listed in.
pub(crate) fn effective_digest(policy: &Policy, keys: &[TrustedKey]) -> String {
    #[derive(Serialize)]
    struct Effective<'a> {
        version: u32,
        trusted_key_spki_sha256: Vec<String>,
        license: &'a LicensePolicy,
        allow_unsigned_files: bool,
        max_files: usize,
    }
    let mut fps: Vec<String> = keys.iter().map(TrustedKey::spki_sha256_hex).collect();
    fps.sort();
    fps.dedup();
    let eff = Effective {
        version: policy.version,
        trusted_key_spki_sha256: fps,
        license: &policy.license,
        allow_unsigned_files: policy.allow_unsigned_files,
        max_files: policy.max_files,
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
