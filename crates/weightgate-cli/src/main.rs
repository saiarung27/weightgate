//! `weightgate`: verify an OpenSSF-signed model and its license before use.
//!
//! Exit status: 0 verified, 1 refused, 2 bad usage or configuration.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use weightgate::{
    verify_receipt, Gate, IdentitySpec, LicensePolicy, OnMissing, Policy, Report, SigstorePolicy, SoftwareSigner,
    TrustedKey, TrustedRootSpec,
};

#[derive(Parser)]
#[command(name = "weightgate", version, about = "Verify OpenSSF-signed AI models before they load")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

// Parsed once per run; boxing the large variant would buy nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Cmd {
    /// Verify a model file or folder against its OMS signature.
    Verify(VerifyArgs),
    /// Work with signed load receipts.
    #[command(subcommand)]
    Receipt(ReceiptCmd),
}

#[derive(clap::Args)]
struct VerifyArgs {
    /// Model file or folder.
    model: PathBuf,
    /// OMS signature (Sigstore bundle). Default: <model>.sig next to a file
    /// model, or model.sig inside a folder model.
    #[arg(long, short = 's')]
    signature: Option<PathBuf>,
    /// Trusted public key (PEM). Repeat for several.
    #[arg(long, short = 'k')]
    key: Vec<PathBuf>,
    /// Policy file (JSON). Keys given with --key are added to its keys;
    /// the license flags below cannot be combined with it.
    #[arg(long, short = 'p')]
    policy: Option<PathBuf>,
    /// Accept only these licenses (repeatable). Without it, any license not
    /// denied is accepted.
    #[arg(long = "allow-license", conflicts_with = "policy")]
    allow_license: Vec<String>,
    /// Refuse these licenses (repeatable).
    #[arg(long = "deny-license", conflicts_with = "policy")]
    deny_license: Vec<String>,
    /// Accept models that carry no license metadata (refused by default).
    #[arg(long, conflicts_with = "policy")]
    allow_missing_license: bool,
    /// Leave unsigned extra files alone instead of refusing the model.
    #[arg(long, conflicts_with = "policy")]
    allow_unsigned_files: bool,
    /// Extra path to leave out, relative to the model folder (repeatable).
    #[arg(long = "ignore-path", conflicts_with = "policy")]
    ignore_path: Vec<String>,
    /// Accept a Sigstore keyless signature from this exact certificate
    /// identity (email or workflow URI). Needs --issuer.
    #[arg(long, requires = "issuer", conflicts_with_all = ["policy", "identity_regex"])]
    identity: Option<String>,
    /// Like --identity, but a regular expression the whole identity must match.
    #[arg(long, requires = "issuer", conflicts_with = "policy")]
    identity_regex: Option<String>,
    /// OIDC issuer of the keyless signer, e.g. https://token.actions.githubusercontent.com
    #[arg(long, conflicts_with = "policy")]
    issuer: Option<String>,
    /// Sigstore trusted root: "production" (default), "staging", or a
    /// trusted_root.json file.
    #[arg(long, conflicts_with = "policy")]
    trusted_root: Option<String>,
    /// Print the result as JSON.
    #[arg(long)]
    json: bool,
    /// Write a signed receipt of the decision here.
    #[arg(long, requires = "receipt_key")]
    receipt: Option<PathBuf>,
    /// P-256 PKCS#8 PEM private key that signs the receipt.
    #[arg(long, requires = "receipt")]
    receipt_key: Option<PathBuf>,
    /// Context recorded in the receipt, as key=value (repeatable).
    #[arg(long = "context", value_parser = parse_kv, requires = "receipt")]
    context: Vec<(String, String)>,
    /// Files hashed in parallel.
    #[arg(long)]
    threads: Option<usize>,
}

#[derive(Subcommand)]
enum ReceiptCmd {
    /// Verify a receipt and print what it records.
    Verify {
        /// Receipt file (DSSE envelope JSON).
        receipt: PathBuf,
        /// The device's receipt public key (PEM).
        #[arg(long, short = 'k')]
        key: PathBuf,
        /// Print as JSON.
        #[arg(long)]
        json: bool,
    },
}

fn parse_kv(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .filter(|(k, _)| !k.is_empty())
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .ok_or_else(|| format!("expected key=value, got {s:?}"))
}

struct Fail(u8, String);

fn read(path: &Path) -> Result<String, Fail> {
    std::fs::read_to_string(path).map_err(|e| Fail(2, format!("cannot read {}: {e}", path.display())))
}

fn default_signature(model: &Path) -> PathBuf {
    if model.is_dir() {
        model.join("model.sig")
    } else {
        let mut s = model.as_os_str().to_owned();
        s.push(".sig");
        PathBuf::from(s)
    }
}

fn build_gate(a: &VerifyArgs) -> Result<Gate, Fail> {
    let config = |e: weightgate::Error| Fail(2, e.to_string());
    let mut keys = Vec::new();
    for (i, k) in a.key.iter().enumerate() {
        // "release.pub.pem" -> "release"
        let id = k
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n.trim_end_matches(".pem").trim_end_matches(".pub").to_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("key{i}"));
        keys.push(TrustedKey::from_pem(id, &read(k)?).map_err(config)?);
    }
    let policy = match &a.policy {
        Some(p) => Policy::from_json(&read(p)?).map_err(config)?,
        None => Policy {
            license: LicensePolicy {
                allow: (!a.allow_license.is_empty()).then(|| a.allow_license.clone()),
                deny: a.deny_license.clone(),
                on_missing: if a.allow_missing_license { OnMissing::Allow } else { OnMissing::Deny },
            },
            allow_unsigned_files: a.allow_unsigned_files,
            ignore_paths: a.ignore_path.clone(),
            sigstore: sigstore_from_flags(a)?,
            ..Policy::default()
        },
    };
    let mut gate = Gate::with_keys(policy, keys).map_err(config)?;
    if let Some(t) = a.threads {
        gate = gate.threads(t);
    }
    Ok(gate)
}

fn sigstore_from_flags(a: &VerifyArgs) -> Result<Option<SigstorePolicy>, Fail> {
    let Some(issuer) = &a.issuer else {
        return Ok(None);
    };
    if a.identity.is_none() && a.identity_regex.is_none() {
        return Err(Fail(2, "--issuer needs --identity or --identity-regex".into()));
    }
    let trusted_root = match a.trusted_root.as_deref() {
        None | Some("production") => TrustedRootSpec::Named("production".into()),
        Some("staging") => TrustedRootSpec::Named("staging".into()),
        Some(path) => {
            let text = read(Path::new(path))?;
            TrustedRootSpec::Inline(
                serde_json::from_str(&text).map_err(|e| Fail(2, format!("{path} is not JSON: {e}")))?,
            )
        }
    };
    Ok(Some(SigstorePolicy {
        trusted_root,
        identities: vec![IdentitySpec {
            id: "cli".into(),
            issuer: issuer.clone(),
            identity: a.identity.clone(),
            identity_regex: a.identity_regex.clone(),
        }],
    }))
}

fn print_report(r: &Report) {
    println!("✔ verified {}", r.model_name);
    let sg = &r.signer;
    match sg.kind {
        weightgate::SignerKind::Key => println!(
            "  signer    {} ({}, spki sha256 {})",
            sg.id,
            sg.curve.as_deref().unwrap_or("?"),
            sg.spki_sha256.as_deref().map(|s| &s[..16.min(s.len())]).unwrap_or("?")
        ),
        weightgate::SignerKind::Sigstore => {
            println!(
                "  signer    {} (Sigstore: {} via {})",
                sg.id,
                sg.identity.as_deref().unwrap_or("?"),
                sg.issuer.as_deref().unwrap_or("?")
            );
            if let Some(t) = &sg.signed_at {
                println!("  signed    {t} (verified timestamp)");
            }
        }
    }
    println!("  digest    {}", r.root_digest);
    let method = match r.method {
        weightgate::Method::Files => "files".to_owned(),
        weightgate::Method::Shards { shard_size } => format!("shards of {shard_size} bytes"),
    };
    let bytes: u64 = r.files.iter().map(|f| f.size).sum();
    println!("  files     {} ({} bytes, {method}, {})", r.files.len(), bytes, r.hash.name());
    if r.licenses.is_empty() {
        println!("  licenses  none found");
    }
    for (i, l) in r.licenses.iter().enumerate() {
        println!("  {}  {} ({})", if i == 0 { "licenses" } else { "        " }, l.id, l.source);
    }
}

fn verify(a: VerifyArgs) -> Result<u8, Fail> {
    let gate = build_gate(&a)?;
    let sig = a.signature.clone().unwrap_or_else(|| default_signature(&a.model));
    let (result, receipt) = match (&a.receipt, &a.receipt_key) {
        (Some(out), Some(key)) => {
            let signer = SoftwareSigner::from_pkcs8_pem(&read(key)?).map_err(|e| Fail(2, e.to_string()))?;
            let ctx: BTreeMap<String, String> = a.context.iter().cloned().collect();
            let d = gate.check_and_sign(&a.model, &sig, &ctx, &signer).map_err(|e| Fail(2, e.to_string()))?;
            std::fs::write(out, &d.receipt_json)
                .map_err(|e| Fail(2, format!("cannot write {}: {e}", out.display())))?;
            (d.result, Some(out.clone()))
        }
        _ => (gate.check(&a.model, &sig), None),
    };
    let code = match &result {
        Ok(report) => {
            if a.json {
                println!("{}", serde_json::json!({ "outcome": "loaded", "report": report }));
            } else {
                print_report(report);
            }
            0
        }
        Err(e) => {
            if a.json {
                println!("{}", serde_json::json!({ "outcome": "refused", "code": e.code(), "detail": e.to_string() }));
            } else {
                println!("✘ refused: {e}");
            }
            1
        }
    };
    if let (Some(out), false) = (receipt, a.json) {
        println!("  receipt   {}", out.display());
    }
    Ok(code)
}

fn receipt_verify(path: &Path, key: &Path, json: bool) -> Result<u8, Fail> {
    let key = TrustedKey::from_pem("receipt", &read(key)?).map_err(|e| Fail(2, e.to_string()))?;
    let bytes = std::fs::read(path).map_err(|e| Fail(2, format!("cannot read {}: {e}", path.display())))?;
    match verify_receipt(&bytes, &key) {
        Ok(v) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "subject": { "name": v.subject_name, "sha256": v.subject_sha256 }, "predicate": v.predicate })
                );
            } else {
                let p = &v.predicate;
                println!("✔ receipt verified: {} at {}", p.outcome, p.checked_at);
                println!("  subject   {} {}", v.subject_name, v.subject_sha256);
                if let Some(r) = &p.refusal {
                    println!("  refusal   {}: {}", r.code, r.detail);
                }
                println!("  policy    {}", p.policy_sha256);
                for (k, val) in &p.context {
                    println!("  context   {k}={val}");
                }
            }
            Ok(0)
        }
        Err(e) => {
            println!("✘ receipt does not verify: {e}");
            Ok(1)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match cli.cmd {
        Cmd::Verify(a) => verify(a),
        Cmd::Receipt(ReceiptCmd::Verify { receipt, key, json }) => receipt_verify(&receipt, &key, json),
    };
    match r {
        Ok(code) => ExitCode::from(code),
        Err(Fail(code, msg)) => {
            eprintln!("weightgate: {msg}");
            ExitCode::from(code)
        }
    }
}
