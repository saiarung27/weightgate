//! # weightgate
//!
//! Check an AI model on the device, right before it loads:
//!
//! 1. its [OpenSSF Model Signing](https://github.com/sigstore/model-transparency)
//!    signature verifies under a key your app trusts,
//! 2. the files on disk are exactly the signed files, byte for byte (no
//!    missing files, no extra files, no symlinks),
//! 3. the license the signed files carry is one your policy accepts,
//!
//! and optionally sign a receipt of the decision with a device key.
//!
//! ```no_run
//! use weightgate::Gate;
//!
//! let gate = Gate::from_policy_json(include_str!("../../../examples/policy.json"))?;
//! match gate.check("models/tiny-llama.gguf", "models/tiny-llama.gguf.sig") {
//!     Ok(report) => println!("load {} ({})", report.model_name, report.root_digest),
//!     Err(why) => eprintln!("refused: {why}"),
//! }
//! # Ok::<(), weightgate::Error>(())
//! ```
//!
//! Models can be signed with a key pinned in your policy, or keyless with
//! Sigstore (a GitHub Actions workflow or an email identity), the OpenSSF
//! default. Keyless verification is offline against a trusted root you ship.
//!
//! weightgate is fail-closed: anything it does not fully verify (private-CA
//! certificate signatures, unknown hash types, pre-1.0 signatures, symlinks)
//! is refused, never skipped.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod bundle;
mod error;
mod filehash;
mod gate;
#[cfg(feature = "keyless")]
mod keyless;
mod keys;
mod license;
mod manifest;
mod paths;
mod policy;
mod receipt;
mod time;
mod walk;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;

pub use error::{Error, Mismatch, Result};
pub use gate::{FileReport, Gate, Report, SignerInfo, SignerKind};
pub use keys::TrustedKey;
pub use license::{LicenseClaim, LicensePolicy, OnMissing};
pub use manifest::{HashAlg, Method};
pub use policy::{IdentitySpec, KeySpec, Policy, SigstorePolicy, TrustedRootSpec, DEFAULT_MAX_FILES};
pub use receipt::{
    issue as issue_receipt, prepare as prepare_receipt, verify_receipt, Decision, PendingReceipt, ReceiptLicense,
    ReceiptModel, ReceiptPredicate, ReceiptSigner, Refusal, SoftwareSigner, VerifiedReceipt, VerifierInfo,
    RECEIPT_PREDICATE_TYPE,
};
