#!/usr/bin/env bash
# Runs every check weightgate relies on. This repository ships no CI: run
# this before a release, or wire it into the CI of your choice.
#
#   tools/check.sh            # format, lints, all tests (incl. C and Java)
#   tools/check.sh --full     # also conformance, differential and fuzzing
#
# --full needs:
#   WEIGHTGATE_SIGSTORE_CONFORMANCE  path to sigstore-conformance's
#                                    test/assets/bundle-verify (see CONTRIBUTING.md)
#   PYTHON                           a Python with model-signing==1.1.1 (default: python3)
#   cargo-fuzz                       on PATH (`cargo install cargo-fuzz`)
# Missing pieces are reported as SKIPPED, never silently passed.
set -euo pipefail
cd "$(dirname "$0")/.."

full=0
[ "${1:-}" = "--full" ] && full=1
skipped=()
step() { printf '\n== %s\n' "$*"; }

step "format"
cargo fmt --all --check

step "clippy (default, no keyless, JNI)"
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p weightgate --no-default-features --all-targets -- -D warnings
cargo clippy -p weightgate-ffi --features jni --all-targets -- -D warnings

step "tests (workspace: core, keyless, CLI, C ABI, Java API)"
command -v javac >/dev/null || skipped+=("Java API test (no JDK on PATH; the test prints 'skipping')")
cargo test --workspace

step "tests without the keyless feature"
cargo test -p weightgate --no-default-features

if [ "$full" = 1 ]; then
  step "Sigstore conformance"
  if [ -n "${WEIGHTGATE_SIGSTORE_CONFORMANCE:-}" ]; then
    cargo test -p weightgate --lib conformance -- --nocapture
  else
    skipped+=("Sigstore conformance (set WEIGHTGATE_SIGSTORE_CONFORMANCE)")
  fi

  step "differential vs the OpenSSF reference"
  py="${PYTHON:-python3}"
  if "$py" -c 'import model_signing' 2>/dev/null; then
    cargo build --release -p weightgate-cli
    "$py" tools/differential.py --iterations 3000 --seed "$RANDOM"
  else
    skipped+=("differential test ($py has no model_signing)")
  fi

  step "fuzzing (30 s per target)"
  if command -v cargo-fuzz >/dev/null; then
    san=()
    [[ "$(rustc --version)" == *nightly* ]] || san=(--sanitizer none)
    fuzz/seed.sh
    for t in bundle keyless_bundle manifest license receipt policy; do
      (cd fuzz && cargo fuzz run "${san[@]}" -O "$t" "corpus/$t" -- -max_total_time=30 -rss_limit_mb=2048 -timeout=10)
    done
  else
    skipped+=("fuzzing (cargo-fuzz not installed)")
  fi
fi

printf '\n== done\n'
if [ "${#skipped[@]}" -gt 0 ]; then
  printf 'SKIPPED:\n'
  printf '  - %s\n' "${skipped[@]}"
fi
