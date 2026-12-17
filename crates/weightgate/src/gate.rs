//! The gate: one call that decides whether a model may load.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::bundle::{self, MAX_SIGNATURE_BYTES};
use crate::error::{Error, Mismatch, Result};
use crate::filehash::{self, Hashed};
use crate::keys::TrustedKey;
use crate::license::LicenseClaim;
use crate::manifest::{self, Expected, HashAlg, Method, SignedManifest};
use crate::policy::{self, Policy};
use crate::walk::{self, Found, WalkOptions};

/// How many names to list in a missing/unexpected-files error.
const LIST_LIMIT: usize = 5;

/// Checks models against a policy. Build one at app start and reuse it; it
/// is `Send + Sync`.
#[derive(Debug, Clone)]
pub struct Gate {
    policy: Policy,
    keys: Vec<TrustedKey>,
    #[cfg(feature = "keyless")]
    keyless: Option<std::sync::Arc<crate::keyless::Keyless>>,
    policy_sha256: String,
    threads: usize,
}

/// How a model was signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SignerKind {
    /// A public key pinned in the policy.
    Key,
    /// A Sigstore keyless signature (Fulcio certificate, Rekor log).
    Sigstore,
}

/// Who signed a verified model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignerInfo {
    /// The id the policy gave this key or identity.
    pub id: String,
    /// Key or Sigstore keyless.
    pub kind: SignerKind,
    /// Key signatures: `P-256`, `P-384` or `P-521`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    /// Key signatures: hex SHA-256 of the key's DER SubjectPublicKeyInfo.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
    /// Keyless: the verified certificate identity (email or URI).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    /// Keyless: the verified OIDC issuer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Keyless: the earliest authenticated signing time (RFC 3339 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<String>,
}

impl SignerInfo {
    pub(crate) fn from_key(k: &TrustedKey) -> Self {
        SignerInfo {
            id: k.id().to_owned(),
            kind: SignerKind::Key,
            curve: Some(k.curve_name().to_owned()),
            spki_sha256: Some(k.spki_sha256_hex()),
            identity: None,
            issuer: None,
            signed_at: None,
        }
    }
}

/// One verified file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileReport {
    /// Path relative to the model folder, or `.` for a single-file model.
    pub path: String,
    /// Size in bytes when checked.
    pub size: u64,
}

/// Everything known about a model that passed the gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// The model name recorded in the signature (informational).
    pub model_name: String,
    /// The OMS root digest: SHA-256 over all signed digests. Use it to
    /// identify this exact model build.
    pub root_digest: String,
    /// Who signed it.
    pub signer: SignerInfo,
    /// How it was hashed.
    pub method: Method,
    /// Which digest.
    pub hash: HashAlg,
    /// Every file that was verified.
    pub files: Vec<FileReport>,
    /// Licenses found in the signed files.
    pub licenses: Vec<LicenseClaim>,
    /// Digest of the effective policy that accepted the model.
    pub policy_sha256: String,
}

/// Facts about the signature file, kept for receipts even when the check
/// fails.
#[derive(Debug, Clone, Default)]
pub(crate) struct SigFacts {
    pub(crate) sha256: Option<[u8; 32]>,
}

impl Gate {
    /// Builds a gate from a policy. The policy must name at least one key.
    pub fn new(policy: Policy) -> Result<Self> {
        Self::with_keys(policy, Vec::new())
    }

    /// Builds a gate from a policy plus keys supplied in code (for example
    /// read from the app bundle). Keys in the policy are added first.
    pub fn with_keys(policy: Policy, mut extra: Vec<TrustedKey>) -> Result<Self> {
        policy.validate()?;
        let mut keys = Vec::new();
        for k in &policy.trusted_keys {
            keys.push(TrustedKey::from_pem(k.id.clone(), &k.pem)?);
        }
        keys.append(&mut extra);
        let mut ids = BTreeSet::new();
        for k in &keys {
            if !ids.insert(k.id().to_owned()) {
                return Err(Error::InvalidPolicy(format!("duplicate key id {:?}", k.id())));
            }
        }
        #[cfg(feature = "keyless")]
        let keyless = policy.sigstore.as_ref().map(crate::keyless::Keyless::new).transpose()?.map(std::sync::Arc::new);
        #[cfg(feature = "keyless")]
        let root_sha256 = keyless.as_ref().map(|k| k.root_sha256.clone());
        #[cfg(not(feature = "keyless"))]
        let root_sha256: Option<String> = match policy.sigstore {
            Some(_) => {
                return Err(Error::InvalidPolicy(
                    "the policy trusts Sigstore identities but weightgate was built without the keyless feature".into(),
                ))
            }
            None => None,
        };
        if keys.is_empty() && root_sha256.is_none() {
            return Err(Error::InvalidPolicy(
                "no trusted keys or Sigstore identities: nothing could ever verify".into(),
            ));
        }
        let policy_sha256 = policy::effective_digest(&policy, &keys, root_sha256.as_deref());
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(4);
        Ok(Gate {
            policy,
            keys,
            #[cfg(feature = "keyless")]
            keyless,
            policy_sha256,
            threads,
        })
    }

    /// Parses a JSON policy and builds a gate.
    pub fn from_policy_json(json: &str) -> Result<Self> {
        Self::new(Policy::from_json(json)?)
    }

    /// Sets how many files are hashed in parallel (default: up to 4).
    #[must_use]
    pub fn threads(mut self, n: usize) -> Self {
        self.threads = n.max(1);
        self
    }

    /// The policy in force.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The trusted keys.
    pub fn keys(&self) -> &[TrustedKey] {
        &self.keys
    }

    /// Hex SHA-256 of the effective policy (see [`Report::policy_sha256`]).
    pub fn policy_sha256(&self) -> &str {
        &self.policy_sha256
    }

    /// Verifies `model` (a file or folder) against `signature`.
    ///
    /// `Ok` means: the signature is from a trusted key, the files on disk
    /// are exactly the signed files with the signed contents, and the
    /// license policy accepts the model. Anything else is an `Err` and the
    /// model must not be loaded.
    pub fn check(&self, model: impl AsRef<Path>, signature: impl AsRef<Path>) -> Result<Report> {
        self.check_with_facts(model.as_ref(), signature.as_ref()).0
    }

    pub(crate) fn check_with_facts(&self, model: &Path, signature: &Path) -> (Result<Report>, SigFacts) {
        let mut facts = SigFacts::default();
        let r = self.check_inner(model, signature, &mut facts);
        (r, facts)
    }

    fn check_inner(&self, model: &Path, signature: &Path, facts: &mut SigFacts) -> Result<Report> {
        let sig_bytes = read_capped(signature, MAX_SIGNATURE_BYTES)?;
        facts.sha256 = Some(Sha256::digest(&sig_bytes).into());

        #[cfg(feature = "keyless")]
        let keyless = self.keyless.as_deref();
        #[cfg(not(feature = "keyless"))]
        let keyless = None;
        let auth = bundle::authenticate(&sig_bytes, &self.keys, keyless)?;
        let m = manifest::parse(&auth.payload)?;

        let skip_rel = signature_inside(model, signature);
        // Signed ignore paths plus the policy's own; a single-file model has
        // nothing to ignore.
        let mut ignore = Vec::new();
        if !m.single_file {
            ignore.extend(m.ignore.iter().cloned());
            for p in &self.policy.ignore_paths {
                ignore.push(crate::paths::parse_ignore(p)?);
            }
        }
        let found = walk::walk(
            model,
            &WalkOptions { ignore: &ignore, skip_rel: skip_rel.as_deref(), max_files: self.policy.max_files },
        )?;

        let is_single = found.len() == 1 && found[0].rel == crate::paths::SINGLE_FILE;
        if is_single != m.single_file {
            return Err(Error::IntegrityMismatch(Mismatch::Shape(if m.single_file {
                "the signature covers a single file but the model is a folder".into()
            } else {
                "the signature covers a folder but the model is a single file".into()
            })));
        }

        let work = match_files(&m, found, self.policy.allow_unsigned_files)?;
        let sniff_name_single = model.file_name().and_then(|n| n.to_str()).unwrap_or("").to_owned();
        let hashed = self.hash_all(&m, &work, &sniff_name_single)?;

        let mut files = Vec::with_capacity(work.len());
        let mut licenses = Vec::new();
        for ((f, _), h) in work.iter().zip(hashed) {
            files.push(FileReport { path: f.rel.clone(), size: h.size });
            licenses.extend(h.licenses);
        }
        self.policy.license.evaluate(&licenses)?;

        Ok(Report {
            model_name: m.model_name.clone(),
            root_digest: hex::encode(m.root_digest),
            signer: auth.signer,
            method: m.method,
            hash: m.hash,
            files,
            licenses,
            policy_sha256: self.policy_sha256.clone(),
        })
    }

    fn hash_all(&self, m: &SignedManifest, work: &[(Found, Expected)], single_name: &str) -> Result<Vec<Hashed>> {
        let n = work.len();
        let threads = self.threads.min(n).max(1);
        let next = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let slots: Vec<Mutex<Option<Result<Hashed>>>> = (0..n).map(|_| Mutex::new(None)).collect();
        let job = || {
            while !stop.load(Ordering::Relaxed) {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    break;
                }
                let (f, exp) = &work[i];
                let name = if m.single_file { single_name } else { f.rel.rsplit('/').next().unwrap_or("") };
                let r = filehash::check_file(f, exp, m.method, m.hash, name);
                if r.is_err() {
                    stop.store(true, Ordering::Relaxed);
                }
                if let Ok(mut slot) = slots[i].lock() {
                    *slot = Some(r);
                }
            }
        };
        if threads == 1 {
            job();
        } else {
            std::thread::scope(|s| {
                for _ in 0..threads {
                    s.spawn(job);
                }
            });
        }
        let mut out = Vec::with_capacity(n);
        let mut first_err = None;
        for slot in slots {
            match slot.into_inner().ok().flatten() {
                Some(Ok(h)) => out.push(h),
                Some(Err(e)) => {
                    first_err.get_or_insert(e);
                }
                None => {}
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        if out.len() != n {
            return Err(Error::UnsafeLayout("hashing did not complete".into()));
        }
        Ok(out)
    }
}

/// Pairs files on disk with signed entries. Never opens anything.
fn match_files(m: &SignedManifest, found: Vec<Found>, allow_unsigned: bool) -> Result<Vec<(Found, Expected)>> {
    let on_disk: BTreeSet<&str> = found.iter().map(|f| f.rel.as_str()).collect();
    let missing: Vec<String> =
        m.files.keys().filter(|k| !on_disk.contains(k.as_str())).take(LIST_LIMIT).cloned().collect();
    if !missing.is_empty() {
        return Err(Error::IntegrityMismatch(Mismatch::Missing(missing)));
    }
    if !allow_unsigned {
        let extra: Vec<String> =
            found.iter().filter(|f| !m.files.contains_key(&f.rel)).take(LIST_LIMIT).map(|f| f.rel.clone()).collect();
        if !extra.is_empty() {
            return Err(Error::IntegrityMismatch(Mismatch::Unexpected(extra)));
        }
    }
    Ok(found.into_iter().filter_map(|f| m.files.get(&f.rel).cloned().map(|e| (f, e))).collect())
}

/// If the signature file sits inside the model folder, its relative name,
/// so the walk skips it (as the reference CLI does).
fn signature_inside(model: &Path, signature: &Path) -> Option<String> {
    let model: PathBuf = std::fs::canonicalize(model).ok()?;
    if !model.is_dir() {
        return None;
    }
    let sig = std::fs::canonicalize(signature).ok()?;
    let rel = sig.strip_prefix(&model).ok()?;
    let parts: Option<Vec<&str>> = rel.components().map(|c| c.as_os_str().to_str()).collect();
    Some(parts?.join("/"))
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let f = File::open(path).map_err(|e| Error::io(path.display(), e))?;
    let mut buf = Vec::new();
    f.take(cap + 1).read_to_end(&mut buf).map_err(|e| Error::io(path.display(), e))?;
    if buf.len() as u64 > cap {
        return Err(Error::MalformedSignature(format!("signature file is larger than {cap} bytes")));
    }
    Ok(buf)
}
