//! The OMS v1.0 in-toto statement: what files the signer vouched for.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::error::{Error, Result};
use crate::paths::{self, SINGLE_FILE};

pub(crate) const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub(crate) const PREDICATE_TYPE: &str = "https://model_signing/signature/v1.0";
const PREDICATE_TYPE_PRE_1_0: &str = "https://model_signing/Digests/v0.1";

/// Digest algorithm for file contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HashAlg {
    /// SHA-256 (the OMS default).
    Sha256,
    /// BLAKE3, 32-byte output.
    Blake3,
}

impl HashAlg {
    /// The name OMS uses for this algorithm.
    pub fn name(self) -> &'static str {
        match self {
            HashAlg::Sha256 => "sha256",
            HashAlg::Blake3 => "blake3",
        }
    }
}

/// How the signer cut the model into hashed pieces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "method", rename_all = "lowercase")]
pub enum Method {
    /// One digest per file.
    Files,
    /// One digest per fixed-size byte range of each file.
    Shards {
        /// Shard length in bytes; the last shard of a file may be shorter.
        shard_size: u64,
    },
}

/// What the signature says one file must hash to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Expected {
    Whole([u8; 32]),
    /// Keyed by (start, end) byte offsets.
    Shards(BTreeMap<(u64, u64), [u8; 32]>),
}

/// A validated, authenticated manifest.
#[derive(Debug, Clone)]
pub(crate) struct SignedManifest {
    pub(crate) model_name: String,
    pub(crate) root_digest: [u8; 32],
    pub(crate) method: Method,
    pub(crate) hash: HashAlg,
    pub(crate) ignore: Vec<Vec<String>>,
    pub(crate) single_file: bool,
    /// Relative path (or "." for a single-file model) to expected digests.
    pub(crate) files: BTreeMap<String, Expected>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatementJson {
    #[serde(rename = "_type")]
    type_: String,
    subject: Vec<SubjectJson>,
    predicate_type: String,
    // Kept raw so the predicate type is checked first, then parsed into
    // structs that reject duplicate keys.
    predicate: Box<serde_json::value::RawValue>,
}

#[derive(Deserialize)]
struct SubjectJson {
    name: String,
    digest: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct PredicateJson {
    serialization: SerializationJson,
    resources: Vec<ResourceJson>,
}

#[derive(Deserialize)]
struct SerializationJson {
    method: String,
    hash_type: String,
    allow_symlinks: serde_json::Value,
    #[serde(default)]
    ignore_paths: Vec<String>,
    shard_size: Option<serde_json::Number>,
}

#[derive(Deserialize)]
struct ResourceJson {
    name: String,
    algorithm: String,
    digest: String,
}

fn malformed(msg: impl Into<String>) -> Error {
    Error::MalformedSignature(msg.into())
}

fn parse_digest(what: &str, hex_str: &str) -> Result<[u8; 32]> {
    // The reference writes lowercase hex; anything else is not its output.
    if hex_str.len() != 64 || !hex_str.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(malformed(format!("{what}: digest is not 64 lowercase hex characters")));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut out).map_err(|_| malformed(format!("{what}: bad hex")))?;
    Ok(out)
}

/// Canonical decimal u64: no sign, no leading zeros (except "0").
fn parse_offset(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The reference writes `shard_size` through a protobuf `Struct`, so it
/// arrives as a JSON float (`300.0`). Accept any number that is a positive
/// whole value.
fn parse_shard_size(n: &serde_json::Number) -> Result<u64> {
    let v = if let Some(u) = n.as_u64() {
        u
    } else if let Some(f) = n.as_f64() {
        if !(f.is_finite() && f.fract() == 0.0 && f > 0.0 && f <= 9_007_199_254_740_992.0) {
            return Err(malformed(format!("shard_size {n} is not a positive whole number")));
        }
        f as u64
    } else {
        return Err(malformed(format!("shard_size {n} is not a positive whole number")));
    };
    if v == 0 {
        return Err(malformed("shard_size must be positive"));
    }
    Ok(v)
}

/// The (start, end) ranges the reference cuts a file of `size` bytes into.
/// An empty file is one empty shard `0:0`, matching the reference.
pub(crate) fn shard_ranges(size: u64, shard_size: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::with_capacity(size.div_ceil(shard_size).max(1) as usize);
    let mut start = 0u64;
    loop {
        let end = start.saturating_add(shard_size).min(size);
        out.push((start, end));
        if end >= size {
            return out;
        }
        start = end;
    }
}

pub(crate) fn parse(payload: &[u8]) -> Result<SignedManifest> {
    let st: StatementJson =
        serde_json::from_slice(payload).map_err(|e| malformed(format!("payload is not an in-toto statement: {e}")))?;
    if st.type_ != STATEMENT_TYPE {
        return Err(malformed(format!("statement type {:?}, expected {STATEMENT_TYPE:?}", st.type_)));
    }
    if st.predicate_type == PREDICATE_TYPE_PRE_1_0 {
        return Err(Error::Unsupported(
            "pre-1.0 OMS signature (v0.2 format); re-sign with model-signing 1.0 or later".into(),
        ));
    }
    if st.predicate_type != PREDICATE_TYPE {
        return Err(Error::Unsupported(format!("predicate type {:?}, expected {PREDICATE_TYPE:?}", st.predicate_type)));
    }
    let [subject] = <[SubjectJson; 1]>::try_from(st.subject)
        .map_err(|v| malformed(format!("expected exactly one subject, got {}", v.len())))?;
    let root_hex = subject.digest.get("sha256").ok_or_else(|| malformed("subject has no sha256 digest"))?;
    let root_digest = parse_digest("subject", root_hex)?;

    let pred: PredicateJson =
        serde_json::from_str(st.predicate.get()).map_err(|e| malformed(format!("predicate is not OMS v1.0: {e}")))?;
    let ser = pred.serialization;

    let hash = match ser.hash_type.as_str() {
        "sha256" => HashAlg::Sha256,
        "blake3" => HashAlg::Blake3,
        // model-signing 1.1.1 writes "blake2b" here but its own verifier
        // only accepts "blake2", so no blake2 signature verifies anywhere.
        other => {
            return Err(Error::Unsupported(format!("hash type {other:?} (weightgate verifies sha256 and blake3)")))
        }
    };
    let method = match (ser.method.as_str(), &ser.shard_size) {
        ("files", None) => Method::Files,
        ("shards", Some(n)) => Method::Shards { shard_size: parse_shard_size(n)? },
        ("files", Some(_)) => return Err(malformed("files serialization must not carry shard_size")),
        ("shards", None) => return Err(malformed("shards serialization without shard_size")),
        (other, _) => return Err(Error::Unsupported(format!("serialization method {other:?}"))),
    };
    // Recorded for completeness; weightgate never follows symlinks either way.
    match &ser.allow_symlinks {
        serde_json::Value::Bool(_) => {}
        _ => return Err(malformed("allow_symlinks is not a boolean")),
    }
    let ignore = ser.ignore_paths.iter().map(|p| paths::parse_ignore(p)).collect::<Result<Vec<_>>>()?;

    if pred.resources.is_empty() {
        return Err(malformed("manifest lists no files"));
    }
    let expected_alg = match method {
        Method::Files => hash.name().to_owned(),
        Method::Shards { shard_size } => format!("{}-sharded-{shard_size}", hash.name()),
    };

    let mut root = Sha256::new();
    let mut seen = BTreeSet::new();
    let mut files: BTreeMap<String, Expected> = BTreeMap::new();
    for r in &pred.resources {
        if r.algorithm != expected_alg {
            return Err(malformed(format!("resource {:?} uses {:?}, expected {expected_alg:?}", r.name, r.algorithm)));
        }
        let digest = parse_digest(&r.name, &r.digest)?;
        root.update(digest);
        if !seen.insert(r.name.as_str()) {
            return Err(malformed(format!("resource {:?} listed twice", r.name)));
        }
        match method {
            Method::Files => {
                if r.name != SINGLE_FILE {
                    paths::validate_relative(&r.name)?;
                }
                files.insert(r.name.clone(), Expected::Whole(digest));
            }
            Method::Shards { .. } => {
                let mut parts = r.name.rsplitn(3, ':');
                let (end, start, path) = match (parts.next(), parts.next(), parts.next()) {
                    (Some(e), Some(s), Some(p)) => (e, s, p),
                    _ => return Err(malformed(format!("shard name {:?} is not path:start:end", r.name))),
                };
                let (start, end) = match (parse_offset(start), parse_offset(end)) {
                    (Some(s), Some(e)) if s <= e => (s, e),
                    _ => return Err(malformed(format!("shard name {:?} has bad offsets", r.name))),
                };
                if path != SINGLE_FILE {
                    paths::validate_relative(path)?;
                }
                let entry = files.entry(path.to_owned()).or_insert_with(|| Expected::Shards(BTreeMap::new()));
                if let Expected::Shards(m) = entry {
                    m.insert((start, end), digest);
                }
            }
        }
    }
    if root.finalize().as_slice() != root_digest {
        return Err(malformed("subject digest does not match the listed resources"));
    }

    let single_file = files.contains_key(SINGLE_FILE);
    if single_file && files.len() != 1 {
        return Err(malformed("single-file manifest lists more than one file"));
    }

    Ok(SignedManifest { model_name: subject.name, root_digest, method, hash, ignore, single_file, files })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shard_ranges_match_reference_endpoints() {
        assert_eq!(shard_ranges(0, 10), vec![(0, 0)]);
        assert_eq!(shard_ranges(5, 10), vec![(0, 5)]);
        assert_eq!(shard_ranges(10, 10), vec![(0, 10)]);
        assert_eq!(shard_ranges(11, 10), vec![(0, 10), (10, 11)]);
        assert_eq!(shard_ranges(768, 300), vec![(0, 300), (300, 600), (600, 768)]);
        assert_eq!(shard_ranges(u64::MAX, u64::MAX), vec![(0, u64::MAX)]);
    }

    #[test]
    fn offsets_are_canonical() {
        assert_eq!(parse_offset("0"), Some(0));
        assert_eq!(parse_offset("300"), Some(300));
        for bad in ["", "01", "+1", "-1", " 1", "1e3", "18446744073709551616"] {
            assert_eq!(parse_offset(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn shard_size_accepts_reference_float() {
        let n = |s: &str| serde_json::from_str::<serde_json::Number>(s).unwrap();
        assert_eq!(parse_shard_size(&n("300.0")).unwrap(), 300);
        assert_eq!(parse_shard_size(&n("300")).unwrap(), 300);
        for bad in ["0", "0.0", "300.5", "-1", "1e300"] {
            assert!(parse_shard_size(&n(bad)).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod robustness {
    use base64::Engine as _;

    #[test]
    fn parser_never_panics_on_mutated_payloads() {
        let sig = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/sigs/dir-model.shards.sig"))
            .unwrap();
        let b: serde_json::Value = serde_json::from_slice(&sig).unwrap();
        let payload =
            base64::engine::general_purpose::STANDARD.decode(b["dsseEnvelope"]["payload"].as_str().unwrap()).unwrap();
        super::parse(&payload).unwrap();
        let mut x: u64 = 0x1234_5678_9abc_def1;
        for _ in 0..20_000 {
            let mut v = payload.clone();
            for _ in 0..3 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = (x as usize) % v.len();
                v[i] = (x >> 32) as u8;
            }
            let _ = super::parse(&v);
        }
    }
}
