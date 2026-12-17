//! Compiles tests/c/smoke.c against include/weightgate.h with a C compiler
//! (strict warnings) and runs it against the static library.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Builds the static library in its own target dir (so this nested cargo
/// call never waits on the outer one's lock) and returns its path.
fn build_staticlib(crate_dir: &Path) -> PathBuf {
    let target = crate_dir.join("../../target/c-abi-test");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let status = Command::new(cargo)
        .args(["build", "--quiet", "-p", "weightgate-ffi", "--lib", "--target-dir"])
        .arg(&target)
        .current_dir(crate_dir)
        .status()
        .unwrap();
    assert!(status.success(), "building the static library failed");
    target.join("debug/libweightgate_ffi.a")
}

#[test]
fn c_program_links_and_passes() {
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    if Command::new(&cc).arg("--version").output().is_err() {
        eprintln!("skipping: no C compiler ({cc})");
        return;
    }
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let staticlib = build_staticlib(crate_dir);
    let out = tempfile::tempdir().unwrap();
    let exe = out.path().join("smoke");
    let status = Command::new(&cc)
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic"])
        .arg("-I")
        .arg(crate_dir.join("include"))
        .arg(crate_dir.join("tests/c/smoke.c"))
        .arg(&staticlib)
        .args(["-lpthread", "-ldl", "-lm"])
        .arg("-o")
        .arg(&exe)
        .status()
        .unwrap();
    assert!(status.success(), "C compile failed");
    let fixtures = crate_dir.join("../../tests/fixtures");
    let run = Command::new(&exe).arg(&fixtures).output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success(), "{stdout}{}", String::from_utf8_lossy(&run.stderr));
    assert!(stdout.contains("c smoke ok"));
}
