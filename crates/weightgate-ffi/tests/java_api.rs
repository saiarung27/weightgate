//! Builds the JNI library, compiles bindings/java with `javac --release 8
//! -Werror`, and runs its test against the fixtures on a real JVM.

use std::path::Path;
use std::process::Command;

#[test]
fn java_api_on_jvm() {
    if Command::new("javac").arg("-version").output().is_err() {
        eprintln!("skipping: no JDK on PATH");
        return;
    }
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = crate_dir.join("../..");
    let target = root.join("target/java-api-test");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let st = Command::new(cargo)
        .args(["build", "--quiet", "-p", "weightgate-ffi", "--lib", "--features", "jni", "--target-dir"])
        .arg(&target)
        .current_dir(crate_dir)
        .status()
        .unwrap();
    assert!(st.success(), "building the JNI library failed");

    let classes = tempfile::tempdir().unwrap();
    let mut sources = Vec::new();
    collect_java(&root.join("bindings/java/src"), &mut sources);
    assert!(sources.len() >= 6, "java sources not found");
    let st = Command::new("javac")
        .args(["--release", "8", "-Xlint:all,-options", "-Werror", "-d"])
        .arg(classes.path())
        .args(&sources)
        .status()
        .unwrap();
    assert!(st.success(), "javac failed");

    let out = Command::new("java")
        .arg(format!("-Djava.library.path={}", target.join("debug").display()))
        .arg("-cp")
        .arg(classes.path())
        .arg("io.github.saiarung27.weightgate.WeightGateTest")
        .arg(root.join("tests/fixtures"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("java api ok"), "{stdout}");
}

fn collect_java(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            collect_java(&p, out);
        } else if p.extension().is_some_and(|x| x == "java") {
            out.push(p);
        }
    }
}
