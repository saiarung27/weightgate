//! Relative POSIX paths as they appear in signed manifests.
//!
//! weightgate never opens a path that came out of a signature. It walks the
//! model folder itself and matches what it finds against the signed names, so
//! a hostile name such as `../../etc/passwd` can only ever fail to match.
//! Validation here exists to reject malformed manifests early and to make
//! matching unambiguous.

use crate::error::{Error, Result};

/// The name the reference gives the only resource of a single-file model.
pub(crate) const SINGLE_FILE: &str = ".";

/// Checks a manifest path: relative, `/`-separated, no empty, `.` or `..`
/// components, no backslashes or NUL bytes.
pub(crate) fn validate_relative(path: &str) -> Result<()> {
    let bad = |why: &str| Err(Error::MalformedSignature(format!("invalid path {path:?}: {why}")));
    if path.is_empty() {
        return bad("empty");
    }
    if path.starts_with('/') {
        return bad("absolute");
    }
    if path.contains('\\') || path.contains('\0') {
        return bad("backslash or NUL");
    }
    for comp in path.split('/') {
        match comp {
            "" => return bad("empty component"),
            "." | ".." => return bad("dot component"),
            _ => {}
        }
    }
    Ok(())
}

/// Parses one `ignore_paths` entry into components. A trailing `/` is
/// tolerated. Absolute or `..` entries are refused rather than guessed at.
pub(crate) fn parse_ignore(entry: &str) -> Result<Vec<String>> {
    let trimmed = entry.strip_suffix('/').unwrap_or(entry);
    validate_relative(trimmed)
        .map_err(|_| Error::Unsupported(format!("ignore path {entry:?} is not a plain relative path")))?;
    Ok(trimmed.split('/').map(str::to_owned).collect())
}

/// True when `rel` equals an ignore entry or lies under it, compared by
/// whole components (as Python's `PurePath.is_relative_to` does): ignoring
/// `.git` ignores `.git/config` but not `.github`.
pub(crate) fn is_ignored(rel: &str, ignore: &[Vec<String>]) -> bool {
    let comps: Vec<&str> = rel.split('/').collect();
    ignore.iter().any(|ig| {
        ig.len() <= comps.len() && ig.iter().zip(&comps).all(|(a, b)| a == b)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates() {
        for ok in ["a", "a/b", ".git", "weights/model.safetensors", "a b/c:d"] {
            validate_relative(ok).unwrap();
        }
        for bad in ["", "/a", "a//b", "a/", "./a", "a/../b", "..", ".", "a\\b", "a\0b"] {
            assert!(validate_relative(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn ignore_is_component_wise() {
        let ig = vec![parse_ignore(".git").unwrap(), parse_ignore("docs/").unwrap()];
        assert!(is_ignored(".git", &ig));
        assert!(is_ignored(".git/config", &ig));
        assert!(is_ignored("docs/a.md", &ig));
        assert!(!is_ignored(".github/x", &ig));
        assert!(!is_ignored(".gitignore", &ig));
        assert!(!is_ignored("documents", &ig));
        assert!(!is_ignored("a/.git", &ig));
    }

    #[test]
    fn ignore_refuses_escape() {
        assert!(parse_ignore("/etc").is_err());
        assert!(parse_ignore("../x").is_err());
        assert!(parse_ignore("").is_err());
    }
}
