//! License detection from signed bytes, and the license policy.
//!
//! Licenses are read only from files the signature covers, and from the same
//! bytes that are hashed (the parsers below read through the hashing
//! reader), so a license claim cannot be swapped between check and use.
//!
//! Sources, in the order a model usually carries them:
//! * GGUF metadata `general.license` (and `general.license.name`)
//! * safetensors header `__metadata__.license`
//! * Hugging Face model card (`README.md`) front matter `license:`
//!   (and `license_name:` when the license is `other`)

use std::io::{self, Read};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// A license found in a signed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LicenseClaim {
    /// Lowercased, trimmed license identifier, e.g. `apache-2.0`, `llama3.2`.
    pub id: String,
    /// Where it was found, e.g. `model.gguf#general.license`.
    pub source: String,
}

/// What to do with the licenses found in a verified model.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicensePolicy {
    /// If set, every license found must be in this list. If absent, any
    /// license not in `deny` is accepted.
    #[serde(default)]
    pub allow: Option<Vec<String>>,
    /// Licenses that are always refused.
    #[serde(default)]
    pub deny: Vec<String>,
    /// What to do when the model carries no license at all.
    #[serde(default)]
    pub on_missing: OnMissing,
}

/// Behaviour when no license is found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnMissing {
    /// Refuse the model (default: unknown terms are not accepted silently).
    #[default]
    Deny,
    /// Load it anyway.
    Allow,
}

pub(crate) fn normalize(id: &str) -> String {
    id.trim().trim_matches(|c| c == '"' || c == '\'').trim().to_ascii_lowercase()
}

impl LicensePolicy {
    pub(crate) fn validate(&self) -> Result<()> {
        let all = self.allow.iter().flatten().chain(&self.deny);
        for id in all {
            if normalize(id).is_empty() {
                return Err(Error::InvalidPolicy("empty license id in policy".into()));
            }
        }
        Ok(())
    }

    /// Applies the policy. Every distinct license found must pass, so a
    /// model whose README says `apache-2.0` but whose GGUF says
    /// `llama3.2` is judged on both.
    pub(crate) fn evaluate(&self, claims: &[LicenseClaim]) -> Result<()> {
        if claims.is_empty() {
            return match self.on_missing {
                OnMissing::Allow => Ok(()),
                OnMissing::Deny => Err(Error::LicenseRefused(
                    "no license found in the signed files and the policy denies unlicensed models".into(),
                )),
            };
        }
        let deny: Vec<String> = self.deny.iter().map(|s| normalize(s)).collect();
        let allow: Option<Vec<String>> = self.allow.as_ref().map(|v| v.iter().map(|s| normalize(s)).collect());
        for c in claims {
            if deny.contains(&c.id) {
                return Err(Error::LicenseRefused(format!("{} ({}) is denied", c.id, c.source)));
            }
            if let Some(allow) = &allow {
                if !allow.contains(&c.id) {
                    return Err(Error::LicenseRefused(format!("{} ({}) is not in the allowed list", c.id, c.source)));
                }
            }
        }
        Ok(())
    }
}

/// Which parser to run on a file, chosen by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sniff {
    Gguf,
    Safetensors,
    ModelCard,
}

pub(crate) fn sniffer_for(file_name: &str, rel: &str) -> Option<Sniff> {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".gguf") {
        Some(Sniff::Gguf)
    } else if lower.ends_with(".safetensors") {
        Some(Sniff::Safetensors)
    } else if rel.eq_ignore_ascii_case("README.md") {
        // Only the model card at the root speaks for the model.
        Some(Sniff::ModelCard)
    } else {
        None
    }
}

/// Runs a sniffer. Parse problems are not errors: the bytes are still
/// authenticated by the digest; the file just yields no license.
pub(crate) fn sniff<R: Read>(kind: Sniff, r: &mut R, source: &str) -> Vec<LicenseClaim> {
    let found = match kind {
        Sniff::Gguf => gguf_license(r),
        Sniff::Safetensors => safetensors_license(r),
        Sniff::ModelCard => model_card_license(r),
    };
    found
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(field, value)| {
            let id = normalize(&value);
            (!id.is_empty()).then(|| LicenseClaim { id, source: format!("{source}#{field}") })
        })
        .collect()
}

// ---------------------------------------------------------------- GGUF ----

const GGUF_MAX_KV: u64 = 1 << 20;
const GGUF_MAX_KEY: u64 = 1 << 16;
const GGUF_MAX_LICENSE: u64 = 4096;
const GGUF_MAX_ARRAY_DEPTH: u32 = 4;

fn read_u32<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn skip<R: Read>(r: &mut R, mut n: u64) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    while n > 0 {
        let want = n.min(buf.len() as u64) as usize;
        r.read_exact(&mut buf[..want])?;
        n -= want as u64;
    }
    Ok(())
}

fn read_bounded_string<R: Read>(r: &mut R, len: u64, cap: u64) -> io::Result<Option<String>> {
    if len > cap {
        skip(r, len)?;
        return Ok(None);
    }
    let mut v = vec![0u8; len as usize];
    r.read_exact(&mut v)?;
    Ok(String::from_utf8(v).ok())
}

fn gguf_scalar_size(t: u32) -> Option<u64> {
    match t {
        0 | 1 | 7 => Some(1), // u8, i8, bool
        2 | 3 => Some(2),     // u16, i16
        4..=6 => Some(4),     // u32, i32, f32
        10..=12 => Some(8),   // u64, i64, f64
        _ => None,
    }
}

fn gguf_skip_value<R: Read>(r: &mut R, t: u32, depth: u32) -> io::Result<()> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "bad GGUF value");
    if let Some(n) = gguf_scalar_size(t) {
        return skip(r, n);
    }
    match t {
        8 => {
            let len = read_u64(r)?;
            skip(r, len)
        }
        9 => {
            if depth >= GGUF_MAX_ARRAY_DEPTH {
                return Err(bad());
            }
            let elem = read_u32(r)?;
            let count = read_u64(r)?;
            if let Some(n) = gguf_scalar_size(elem) {
                skip(r, count.checked_mul(n).ok_or_else(bad)?)
            } else {
                for _ in 0..count {
                    gguf_skip_value(r, elem, depth + 1)?;
                }
                Ok(())
            }
        }
        _ => Err(bad()),
    }
}

/// Reads GGUF v2/v3 metadata up to the end of the key-value section.
fn gguf_license<R: Read>(r: &mut R) -> io::Result<Vec<(String, String)>> {
    let mut magic = [0u8; 4];
    r.read_exact(&mut magic)?;
    if &magic != b"GGUF" {
        return Ok(vec![]);
    }
    let version = read_u32(r)?;
    if !(version == 2 || version == 3) {
        return Ok(vec![]); // v1 used 32-bit lengths; big-endian files read as a huge version.
    }
    let _tensor_count = read_u64(r)?;
    let kv_count = read_u64(r)?;
    if kv_count > GGUF_MAX_KV {
        return Ok(vec![]);
    }
    let mut out = Vec::new();
    for _ in 0..kv_count {
        let klen = read_u64(r)?;
        let key = read_bounded_string(r, klen, GGUF_MAX_KEY)?;
        let t = read_u32(r)?;
        match key.as_deref() {
            Some(k @ ("general.license" | "general.license.name")) if t == 8 => {
                let len = read_u64(r)?;
                if let Some(v) = read_bounded_string(r, len, GGUF_MAX_LICENSE)? {
                    out.push((k.to_owned(), v));
                }
            }
            _ => gguf_skip_value(r, t, 0)?,
        }
    }
    // general.license is the identifier; general.license.name is a display
    // name. Prefer the identifier when both exist.
    if out.iter().any(|(k, _)| k == "general.license") {
        out.retain(|(k, _)| k == "general.license");
    }
    Ok(out)
}

// --------------------------------------------------------- safetensors ----

/// The safetensors format caps its header at 100 MB; phones get a lower cap.
const SAFETENSORS_MAX_HEADER: u64 = 16 * 1024 * 1024;

fn safetensors_license<R: Read>(r: &mut R) -> io::Result<Vec<(String, String)>> {
    let n = read_u64(r)?;
    if n > SAFETENSORS_MAX_HEADER {
        return Ok(vec![]);
    }
    let mut header = vec![0u8; n as usize];
    r.read_exact(&mut header)?;
    let v: serde_json::Value = match serde_json::from_slice(&header) {
        Ok(v) => v,
        Err(_) => return Ok(vec![]),
    };
    Ok(v.get("__metadata__")
        .and_then(|m| m.get("license"))
        .and_then(|l| l.as_str())
        .map(|s| vec![("__metadata__.license".to_owned(), s.to_owned())])
        .unwrap_or_default())
}

// ---------------------------------------------------------- model card ----

const MODEL_CARD_MAX: u64 = 256 * 1024;

fn model_card_license<R: Read>(r: &mut R) -> io::Result<Vec<(String, String)>> {
    let mut buf = Vec::new();
    r.take(MODEL_CARD_MAX).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    Ok(front_matter_license(&text))
}

/// Minimal reader for the `license` keys of a model card's YAML front
/// matter. Handles `license: x`, `license: [a, b]` and block lists.
pub(crate) fn front_matter_license(text: &str) -> Vec<(String, String)> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines();
    if lines.next().map(str::trim_end) != Some("---") {
        return vec![];
    }
    let mut values: Vec<String> = Vec::new();
    let mut license_name: Option<String> = None;
    let mut in_license_list = false;
    for line in lines {
        let trimmed_end = line.trim_end();
        if trimmed_end == "---" || trimmed_end == "..." {
            break;
        }
        if in_license_list {
            if let Some(item) = line.trim_start().strip_prefix("- ") {
                values.push(strip_yaml_scalar(item));
                continue;
            }
            in_license_list = false;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            continue; // nested keys belong to some other mapping
        }
        if let Some(rest) = line.strip_prefix("license:") {
            let rest = strip_comment(rest).trim();
            if rest.is_empty() {
                in_license_list = true;
            } else if let Some(inner) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                values.extend(inner.split(',').map(strip_yaml_scalar));
            } else {
                values.push(strip_yaml_scalar(rest));
            }
        } else if let Some(rest) = line.strip_prefix("license_name:") {
            license_name = Some(strip_yaml_scalar(strip_comment(rest)));
        }
    }
    values
        .into_iter()
        .filter(|v| !v.is_empty())
        .map(|v| match (&*v, &license_name) {
            ("other", Some(name)) if !name.is_empty() => ("license_name".to_owned(), format!("other:{name}")),
            _ => ("license".to_owned(), v),
        })
        .collect()
}

fn strip_comment(s: &str) -> &str {
    match s.find(" #") {
        Some(i) => &s[..i],
        None => s,
    }
}

fn strip_yaml_scalar(s: &str) -> String {
    s.trim().trim_matches(|c| c == '"' || c == '\'').trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(ids: &[&str]) -> Vec<LicenseClaim> {
        ids.iter().map(|id| LicenseClaim { id: (*id).into(), source: "t".into() }).collect()
    }

    #[test]
    fn policy_allow_deny_missing() {
        let p = LicensePolicy {
            allow: Some(vec!["Apache-2.0".into(), "mit".into()]),
            deny: vec!["cc-by-nc-4.0".into()],
            on_missing: OnMissing::Deny,
        };
        p.evaluate(&claims(&["apache-2.0"])).unwrap();
        p.evaluate(&claims(&["apache-2.0", "mit"])).unwrap();
        assert!(p.evaluate(&claims(&["llama3.2"])).is_err());
        assert!(p.evaluate(&claims(&["apache-2.0", "llama3.2"])).is_err());
        assert!(p.evaluate(&claims(&["cc-by-nc-4.0"])).is_err());
        assert!(p.evaluate(&[]).is_err());

        let open = LicensePolicy { allow: None, deny: vec!["cc-by-nc-4.0".into()], on_missing: OnMissing::Allow };
        open.evaluate(&claims(&["anything"])).unwrap();
        open.evaluate(&[]).unwrap();
        assert!(open.evaluate(&claims(&["cc-by-nc-4.0"])).is_err());
    }

    #[test]
    fn front_matter_forms() {
        let f = |s: &str| front_matter_license(s).into_iter().map(|(_, v)| v).collect::<Vec<_>>();
        assert_eq!(f("---\nlicense: apache-2.0\n---\n"), vec!["apache-2.0"]);
        assert_eq!(f("---\nlicense: \"mit\" # note\ntags: [x]\n---\n"), vec!["mit"]);
        assert_eq!(f("---\nlicense: [mit, apache-2.0]\n---\n"), vec!["mit", "apache-2.0"]);
        assert_eq!(f("---\nlicense:\n- mit\n- bsd-3-clause\nother: 1\n---\n"), vec!["mit", "bsd-3-clause"]);
        assert_eq!(f("---\nlicense: other\nlicense_name: acme-v1\n---\n"), vec!["other:acme-v1"]);
        assert_eq!(f("---\nmeta:\n  license: nested\n---\n"), Vec::<String>::new());
        assert_eq!(f("# no front matter\nlicense: mit\n"), Vec::<String>::new());
        assert_eq!(f("---\ntitle: x\n---\nlicense: mit\n"), Vec::<String>::new());
    }

    fn gguf(kvs: &[(&str, u32, Vec<u8>)]) -> Vec<u8> {
        let mut v = b"GGUF".to_vec();
        v.extend(3u32.to_le_bytes());
        v.extend(0u64.to_le_bytes());
        v.extend((kvs.len() as u64).to_le_bytes());
        for (k, t, val) in kvs {
            v.extend((k.len() as u64).to_le_bytes());
            v.extend(k.as_bytes());
            v.extend(t.to_le_bytes());
            v.extend(val);
        }
        v
    }

    fn gstr(s: &str) -> Vec<u8> {
        let mut v = (s.len() as u64).to_le_bytes().to_vec();
        v.extend(s.as_bytes());
        v
    }

    #[test]
    fn gguf_finds_license_after_big_arrays() {
        let mut arr = 8u32.to_le_bytes().to_vec(); // array of strings
        arr.extend(3u64.to_le_bytes());
        for s in ["a", "bb", "ccc"] {
            arr.extend(gstr(s));
        }
        let mut nested = 9u32.to_le_bytes().to_vec(); // array of arrays of u32
        nested.extend(1u64.to_le_bytes());
        nested.extend(4u32.to_le_bytes());
        nested.extend(2u64.to_le_bytes());
        nested.extend([0u8; 8]);
        let file = gguf(&[
            ("tokenizer.ggml.tokens", 9, arr),
            ("x.nested", 9, nested),
            ("general.alignment", 4, 32u32.to_le_bytes().to_vec()),
            ("general.license", 8, gstr("Llama3.2")),
        ]);
        let got = sniff(Sniff::Gguf, &mut &file[..], "m.gguf");
        assert_eq!(got, vec![LicenseClaim { id: "llama3.2".into(), source: "m.gguf#general.license".into() }]);
    }

    #[test]
    fn gguf_hostile_inputs_do_not_panic_or_allocate() {
        // Claimed huge string and array lengths must fail on EOF, not allocate.
        let huge_key = {
            let mut v = b"GGUF".to_vec();
            v.extend(3u32.to_le_bytes());
            v.extend(0u64.to_le_bytes());
            v.extend(1u64.to_le_bytes());
            v.extend(u64::MAX.to_le_bytes());
            v
        };
        assert!(sniff(Sniff::Gguf, &mut &huge_key[..], "x").is_empty());
        let mut huge_arr = 4u32.to_le_bytes().to_vec();
        huge_arr.extend(u64::MAX.to_le_bytes());
        let f = gguf(&[("a", 9, huge_arr)]);
        assert!(sniff(Sniff::Gguf, &mut &f[..], "x").is_empty());
        let f = gguf(&[("general.license", 8, (u64::MAX).to_le_bytes().to_vec())]);
        assert!(sniff(Sniff::Gguf, &mut &f[..], "x").is_empty());
        let mut deep = Vec::new();
        for _ in 0..10 {
            deep.extend(9u32.to_le_bytes());
            deep.extend(1u64.to_le_bytes());
        }
        let f = gguf(&[("a", 9, deep)]);
        assert!(sniff(Sniff::Gguf, &mut &f[..], "x").is_empty());
        for n in 0..f.len() {
            let _ = sniff(Sniff::Gguf, &mut &f[..n], "x");
        }
    }

    #[test]
    fn safetensors_metadata() {
        let header = br#"{"__metadata__":{"license":"MIT"},"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#;
        let mut f = (header.len() as u64).to_le_bytes().to_vec();
        f.extend(header);
        f.extend([0u8; 4]);
        let got = sniff(Sniff::Safetensors, &mut &f[..], "w.safetensors");
        assert_eq!(got[0].id, "mit");
        let mut big = u64::MAX.to_le_bytes().to_vec();
        big.extend(b"{}");
        assert!(sniff(Sniff::Safetensors, &mut &big[..], "x").is_empty());
    }
}

#[cfg(test)]
mod robustness {
    use super::*;

    /// xorshift64*, so the corpus is reproducible without a dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
    }

    fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
        let mut v = base.to_vec();
        for _ in 0..(1 + rng.next() % 8) {
            if v.is_empty() {
                break;
            }
            let i = (rng.next() as usize) % v.len();
            match rng.next() % 4 {
                0 => v[i] ^= 1 << (rng.next() % 8),
                1 => v[i] = 0xff,
                2 => v.truncate(i),
                _ => v.insert(i, rng.next() as u8),
            }
        }
        v
    }

    #[test]
    fn sniffers_never_panic_on_mutated_inputs() {
        let gguf =
            std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/models/single/tiny-llama.gguf"))
                .unwrap();
        let st =
            std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/models/single/tiny.safetensors"))
                .unwrap();
        let card = b"---\nlicense: [mit, apache-2.0]\nlicense_name: x\n---\n".to_vec();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..20_000 {
            for (kind, base) in [(Sniff::Gguf, &gguf), (Sniff::Safetensors, &st), (Sniff::ModelCard, &card)] {
                let input = mutate(&mut rng, base);
                let _ = sniff(kind, &mut &input[..], "x");
            }
        }
    }
}
