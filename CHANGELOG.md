# Changelog

## 0.1.0 (unreleased)

First version.

- Verifies OpenSSF Model Signing v1.0 key-based signatures (ECDSA P-256, P-384, P-521).
- Exact file-set and content checks for `files` and `shards` serialization, SHA-256 and BLAKE3.
- Refuses symlinks, special files, non-UTF-8 names, and files that change during the check.
- Reads licenses from GGUF metadata, safetensors headers and model-card front matter, in the same pass as hashing; allow/deny/missing policy.
- Signs load receipts (DSSE + in-toto, ECDSA P-256) through a pluggable signer, for refusals as well as loads.
- `weightgate` CLI, and a C ABI (`weightgate.h`) for iOS and Android.
- Interop fixtures from the reference signer, a differential test against the reference verifier, and adversarial tests for manifests signed by a trusted key.
- Sigstore keyless signatures (Fulcio + Rekor v1/v2 + TSA), verified offline with sigstore-verify; identity/issuer policy with exact or anchored-regex matching; `keyless` cargo feature (default).
- Policy `ignore_paths` (like the reference CLI's `--ignore-paths`).
- Two-step receipts (`PendingReceipt`) for platform keys behind a biometric prompt.
- Java/Kotlin API for Android (JNI, AAR with R8 rules) and Swift package for iOS/macOS (Secure Enclave receipt signer).
- Six cargo-fuzz targets with a seed script.
- `tools/check.sh` runs every check locally; the repository ships no CI.
- Release workflow: CLI binaries, C libraries, XCFramework, AAR; checksums signed with Sigstore; GitHub build-provenance attestations.
