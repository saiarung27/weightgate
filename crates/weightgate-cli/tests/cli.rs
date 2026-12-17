use std::path::{Path, PathBuf};
use std::process::Command;

fn fx(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(rel)
}

fn wg(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_weightgate")).args(args).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn verify_ok_refused_and_usage_exit_codes() {
    let model = fx("models/dir-model");
    let sig = fx("sigs/dir-model.p256.sig");
    let key = fx("keys/p256.pub.pem");
    let (code, out, _) = wg(&["verify", s(&model), "-s", s(&sig), "-k", s(&key)]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("✔ verified dir-model"), "{out}");
    assert!(out.contains("apache-2.0 (README.md#license)"), "{out}");

    let other = fx("keys/other-p256.pub.pem");
    let (code, out, _) = wg(&["verify", s(&model), "-s", s(&sig), "-k", s(&other), "--json"]);
    assert_eq!(code, 1);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["outcome"], "refused");
    assert_eq!(v["code"], "untrusted_signature");

    let (code, _, err) = wg(&["verify", s(&model), "-s", s(&sig)]);
    assert_eq!(code, 2, "no keys must be a configuration error: {err}");

    let gguf = fx("models/single/tiny-llama.gguf");
    let gsig = fx("sigs/tiny-llama.gguf.sig");
    let (code, out, _) = wg(&["verify", s(&gguf), "-s", s(&gsig), "-k", s(&key), "--allow-license", "apache-2.0"]);
    assert_eq!(code, 1);
    assert!(out.contains("license refused"), "{out}");
}

#[test]
fn receipt_round_trip() {
    let td = tempfile::tempdir().unwrap();
    let receipt = td.path().join("r.json");
    let (code, out, err) = wg(&[
        "verify",
        s(&fx("models/dir-model")),
        "-s",
        s(&fx("sigs/dir-model.p256.sig")),
        "-k",
        s(&fx("keys/p256.pub.pem")),
        "--receipt",
        s(&receipt),
        "--receipt-key",
        s(&fx("keys/other-p256.priv.pem")),
        "--context",
        "app=demo",
    ]);
    assert_eq!(code, 0, "{out}{err}");
    let (code, out, _) = wg(&["receipt", "verify", s(&receipt), "-k", s(&fx("keys/other-p256.pub.pem"))]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("loaded") && out.contains("app=demo"), "{out}");
    let (code, _, _) = wg(&["receipt", "verify", s(&receipt), "-k", s(&fx("keys/p256.pub.pem"))]);
    assert_eq!(code, 1);
}

#[test]
fn keyless_verify_from_flags() {
    let dir = fx("oms-upstream/v1.1.0-sigstore");
    let sig = dir.join("model.sig");
    let base = ["verify", s(&dir), "-s", s(&sig), "--allow-missing-license"];
    let (code, out, err) =
        wg(&[&base[..], &["--identity", "stefanb@us.ibm.com", "--issuer", "https://sigstore.verify.ibm.com/oauth2"]]
            .concat());
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("Sigstore: stefanb@us.ibm.com via https://sigstore.verify.ibm.com/oauth2"), "{out}");
    assert!(out.contains("signed    2025-"), "{out}");
    let (code, out, _) =
        wg(&[&base[..], &["--identity", "mallory@us.ibm.com", "--issuer", "https://sigstore.verify.ibm.com/oauth2"]]
            .concat());
    assert_eq!(code, 1, "{out}");
    let (code, _, err) = wg(&[&base[..], &["--issuer", "https://sigstore.verify.ibm.com/oauth2"]].concat());
    assert_eq!(code, 2, "{err}");
}
