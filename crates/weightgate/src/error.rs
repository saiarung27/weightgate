//! Errors. Every error means "do not load this model".
//!
//! There is no "verified with warnings" state: [`crate::Gate::check`] either
//! returns a [`crate::Report`] or one of these.

use std::fmt;

/// Why a model was refused, or why the gate could not be built.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A file could not be read.
    #[error("cannot read {path}: {source}")]
    Io {
        /// The path that failed.
        path: String,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },

    /// The signature file is not a well-formed OpenSSF Model Signing bundle.
    #[error("malformed signature: {0}")]
    MalformedSignature(String),

    /// The signature is well formed but uses a feature weightgate does not
    /// verify (for example Sigstore keyless signing). Refused, never skipped.
    #[error("unsupported signature: {0}")]
    Unsupported(String),

    /// No trusted key produced this signature.
    #[error("signature is not from a trusted key: {0}")]
    UntrustedSignature(String),

    /// The files on disk do not match the signed manifest.
    #[error("model does not match its signature: {0}")]
    IntegrityMismatch(Mismatch),

    /// The model folder contains something weightgate will not open:
    /// symlinks, special files, names that are not UTF-8, or a file that
    /// changed while it was being checked.
    #[error("unsafe model layout: {0}")]
    UnsafeLayout(String),

    /// The signature and files are fine, but the license policy refuses the
    /// model.
    #[error("license refused: {0}")]
    LicenseRefused(String),

    /// The policy itself is invalid.
    #[error("invalid policy: {0}")]
    InvalidPolicy(String),

    /// A public or private key could not be parsed.
    #[error("invalid key: {0}")]
    InvalidKey(String),

    /// A receipt could not be produced or does not verify.
    #[error("receipt error: {0}")]
    Receipt(String),
}

impl Error {
    /// A short, stable code for logs, receipts and the C API.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Io { .. } => "io",
            Error::MalformedSignature(_) => "malformed_signature",
            Error::Unsupported(_) => "unsupported_signature",
            Error::UntrustedSignature(_) => "untrusted_signature",
            Error::IntegrityMismatch(_) => "integrity_mismatch",
            Error::UnsafeLayout(_) => "unsafe_layout",
            Error::LicenseRefused(_) => "license_refused",
            Error::InvalidPolicy(_) => "invalid_policy",
            Error::InvalidKey(_) => "invalid_key",
            Error::Receipt(_) => "receipt",
        }
    }

    pub(crate) fn io(path: impl fmt::Display, source: std::io::Error) -> Self {
        Error::Io {
            path: path.to_string(),
            source,
        }
    }
}

/// How the files on disk differ from the signed manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mismatch {
    /// The model is a single file but the signature covers a folder, or the
    /// other way round.
    Shape(String),
    /// Signed files that are not on disk (first few, sorted).
    Missing(Vec<String>),
    /// Files on disk that the signature does not cover (first few, sorted).
    Unexpected(Vec<String>),
    /// A file's content does not hash to the signed digest.
    Digest(String),
    /// A file's shard layout does not match its size and the signed shard
    /// size (the file was truncated or extended).
    Shards(String),
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mismatch::Shape(s) => write!(f, "{s}"),
            Mismatch::Missing(p) => write!(f, "signed files missing from disk: {}", p.join(", ")),
            Mismatch::Unexpected(p) => {
                write!(f, "files on disk not covered by the signature: {}", p.join(", "))
            }
            Mismatch::Digest(p) => write!(f, "content of {p} does not match the signed digest"),
            Mismatch::Shards(p) => write!(f, "shard layout of {p} does not match the signature"),
        }
    }
}

/// Result alias used throughout the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;
