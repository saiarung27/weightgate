# weightgate: check a model before your app loads it

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> **Status: early, v0.1.0 and unreleased.** Treat this as early security software, not a finished product: read [Not covered](#not-covered) and the threat model in [DESIGN.md](DESIGN.md) before you rely on it. This repository ships no CI by design; `tools/check.sh` runs every check locally.

Apps are starting to ship their own small open-weight models, downloaded after install and kept on the device. Anything that can write to that folder can swap the model, or add a file the loader will pick up, and nothing notices.

weightgate checks the model on the device, right before it loads:

1. **Signature.** The model's [OpenSSF Model Signing](https://github.com/sigstore/model-transparency) (OMS) signature verifies: under a key your app pins, or keyless through [Sigstore](https://www.sigstore.dev/) from a CI workflow or email identity your app trusts.
2. **Exact files.** The files on disk are exactly the signed files, byte for byte. No missing files, no extra files, no symlinks.
3. **License.** The license inside the signed files (GGUF metadata, safetensors header, model card) is one your policy accepts.
4. **Receipt** (optional). A record of the decision, signed with a device key, for refusals as well as loads.

It's a Rust library with Swift (iOS/macOS), Java/Kotlin (Android) and C interfaces, plus a command-line tool. Verification is fully offline: no network, no account, no telemetry.

```console
$ weightgate verify models/tiny-llama.gguf -k release.pub.pem --allow-license llama3.2
✔ verified tiny-llama.gguf
  signer    release (P-256, spki sha256 00179bed1e289cd9)
  digest    ff90978380720047beb9fd0e7bed15f6ad585cce11fd9cc898aee8922a2ea7b3
  files     1 (240 bytes, files, sha256)
  licenses  llama3.2 (tiny-llama.gguf#general.license)

$ printf 'x' >> models/tiny-llama.gguf     # one byte appended
$ weightgate verify models/tiny-llama.gguf -k release.pub.pem --allow-license llama3.2
✘ refused: model does not match its signature: content of tiny-llama.gguf does not match the signed digest
```

Exit status: `0` verified, `1` refused, `2` bad usage or configuration.

A model signed keylessly by a CI workflow or a person verifies the same way, offline. This one was signed by the OpenSSF project's own test identity:

```console
$ weightgate verify model -s model/model.sig --issuer https://sigstore.verify.ibm.com/oauth2 \
    --identity stefanb@us.ibm.com --ignore-path ignore-me --allow-missing-license
✔ verified v1.1.0-sigstore
  signer    cli (Sigstore: stefanb@us.ibm.com via https://sigstore.verify.ibm.com/oauth2)
  signed    2025-10-10T02:12:20Z (verified timestamp)
  digest    61d4849d9d90076d6215f4d525f13d6574af8e3f67aef3e6f36fc40a14fdd226
  files     2 (16 bytes, files, sha256)
  licenses  none found
```

## How it fits in

Sign models with the official OpenSSF tool when you publish them. weightgate verifies them where they run.

```sh
pip install model-signing
# keyless, e.g. in GitHub Actions (permissions: id-token: write)
model_signing sign sigstore ./my-model --signature my-model.sig --use_ambient_credentials
# or with your own key
model_signing sign key ./my-model --private_key release.priv.pem --signature my-model.sig
```

Your app ships a policy and calls weightgate before handing the model to llama.cpp, MLC, ExecuTorch or whatever runtime it uses. Only a pass means load.

## Use it

### Policy

```json
{
  "version": 1,
  "sigstore": {
    "trusted_root": "production",
    "identities": [{
      "id": "release-ci",
      "issuer": "https://token.actions.githubusercontent.com",
      "identity_regex": "https://github\\.com/acme/models/\\.github/workflows/release\\.yml@refs/tags/v.*"
    }]
  },
  "trusted_keys": [{ "id": "release-2026", "pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n" }],
  "license": { "allow": ["apache-2.0", "mit", "llama3.2"], "deny": ["cc-by-nc-4.0"], "on_missing": "deny" },
  "allow_unsigned_files": false,
  "ignore_paths": []
}
```

- **`sigstore`**: keyless signers, matched on the verified OIDC issuer and certificate identity (`identity` for an exact match, `identity_regex` for a pattern, which is anchored for you). `trusted_root` is `"production"` (Sigstore's public-good root as shipped in this build), `"staging"`, or a full `trusted_root.json` object. Sigstore rotates keys over time, so ship an up-to-date root with app updates.
- **`trusted_keys`**: ECDSA P-256/P-384/P-521 public keys. Use either or both.
- **`license`**: every license found must pass. A model whose README says `apache-2.0` but whose GGUF says `llama3.2` is judged on both. A model with no license metadata is refused unless `on_missing` is `allow`.
- **`ignore_paths`**: extra local files to leave out, like the reference CLI's `--ignore-paths`. A signed file can't be hidden this way: it would count as missing.

Unknown fields are rejected, so a typo can't weaken the policy without you noticing.

### iOS and macOS (Swift)

Add the package in `bindings/swift`. Its `WeightgateFFI.xcframework` is in each release, or you can build it with `tools/build-xcframework.sh`.

```swift
import Weightgate

let gate = try WeightGate(policyJSON: policyJSON)          // once, at app start
let verdict = try gate.check(model: modelURL, signature: signatureURL)
guard verdict.isLoaded else { return log(verdict.code, verdict.detail) }
loadModel(modelURL)

// Optional: a receipt signed in the Secure Enclave.
let signer = try SecureEnclaveReceiptSigner.loadOrCreate(tag: "com.example.weightgate")
let (decision, receiptJSON) = try gate.checkAndSign(model: modelURL, signature: signatureURL, signer: signer)
```

### Android (Kotlin or Java)

Add `weightgate-<version>.aar` from a release, or build it with `tools/build-android.sh` and `tools/package-android-aar.sh`. It includes the R8 keep rules the JNI layer needs.

```kotlin
import io.github.saiarung27.weightgate.WeightGate

val gate = WeightGate.fromPolicyJson(policyJson)            // once; thread-safe
val result = gate.check(modelDir.path, signatureFile.path)
if (result.isLoaded) loadModel(modelDir) else Log.w("weightgate", "${result.code()}: ${result.detail()}")
```

For a receipt signed with an Android Keystore key that requires a fingerprint or face check, use the two-step flow: `gate.checkForReceipt(...)` returns the bytes to sign, you sign them inside the `BiometricPrompt` callback, then call `pending.finish(publicKey.encoded, signature)`. Keys without user authentication can use `JcaReceiptSigner.fromAndroidKeyStore(alias)` with `checkAndSign`.

### Rust and C

```rust
let gate = weightgate::Gate::from_policy_json(include_str!("policy.json"))?;
match gate.check("models/tiny-llama.gguf", "models/tiny-llama.gguf.sig") {
    Ok(report) => load_model(&report),          // report.root_digest identifies this exact build
    Err(why) => log::warn!("refused: {why}"),   // why.code() is stable, e.g. "integrity_mismatch"
}
```

The C interface is in [`weightgate.h`](crates/weightgate-ffi/include/weightgate.h). Only `WG_OK` means load.

### Receipts

```sh
weightgate verify ./my-model -s my-model.sig -k release.pub.pem \
  --receipt receipt.json --receipt-key device.priv.pem --context app=com.example.notes
weightgate receipt verify receipt.json -k device.pub.pem
```

A receipt is an in-toto statement in a DSSE envelope, signed with ECDSA P-256, the curve that phone secure hardware supports. It records the outcome (`loaded`, or `refused` with a reason code), the model's root digest, the signer (key fingerprint, or Sigstore identity, issuer and verified signing time), the licenses found, a digest of the policy that decided, the time and your context fields. For a refusal, the subject is the signature file's digest, because nothing in an unverified signature is trusted. Receipts can be signed in one step, with a callback, or in two steps, for keys behind a biometric prompt. The signature is checked against the key before the receipt is returned.

## What's checked, exactly

- **Key signatures:** OMS v1.0 bundles (Sigstore bundle v0.3, DSSE, in-toto), ECDSA P-256, P-384 and P-521, with each curve's own hash, the same as the reference.
- **Keyless signatures:** verified with [`sigstore-verify`](https://github.com/sigstore/sigstore-rust) from Sigstore's own Rust project. It checks the certificate chain to the trusted root at the verified signing time, the code-signing usage, the embedded SCT, Rekor v1 and v2 log inclusion and checkpoints, RFC 3161 timestamps, and the DSSE signature. weightgate then authorizes the verified identity and issuer against your policy.
- **Files:** whole files or shards, SHA-256 or BLAKE3. Shard layouts are recomputed from each file's size, so a file cut exactly at a shard boundary is still caught.
- **Layout:** weightgate walks the folder itself and never opens a path taken from a signature, so names like `../../x` can only fail to match. Symlinks, FIFOs and other special files are refused anywhere in the tree. Files are opened with `O_NOFOLLOW`, and each one's device, inode and size are checked again after opening.
- **Licenses** are read in the same pass, from the same bytes that are hashed.

**Fail closed.** Anything weightgate doesn't fully verify is refused, never skipped: private-CA certificate signatures (OMS `sign certificate`), pre-1.0 signatures, BLAKE2 hashes, and envelopes with more than one signature.

## Tested against the reference

- **Reference signer.** Every key-signature fixture is made by the official signer (`model-signing` 1.1.1, [`tools/gen_fixtures.py`](tools/gen_fixtures.py)), never by weightgate.
- **Upstream compatibility data.** The OpenSSF project's own key- and keyless-signed models from model-signing 1.0.0, 1.0.1 and 1.1.0 verify ([`tests/fixtures/oms-upstream`](tests/fixtures/oms-upstream)).
- **Sigstore conformance suite** (`bundle-verify`, 80 cases):
  - All 16 cases in the DSSE-with-certificate form that OMS keyless signing produces pass through weightgate's own keyless layer.
  - 77 of 80 cases pass through the linked `sigstore-verify` build.
  - The other 3 are plain message signatures over SHA-384, added to the suite in December 2026. `sigstore-verify` 0.18.0 doesn't handle them yet, and OMS never produces them. The test fails if they start passing, so the exception doesn't go stale.
- **Differential test.** [`tools/differential.py`](tools/differential.py) applies random tampering and checks that weightgate and the reference accept and refuse exactly the same cases. 12,400 cases so far with no disagreements.
- **Adversarial manifests.** Signatures from a trusted key over hostile manifests are refused: path traversal, duplicate entries, lying root digests, duplicate JSON keys, bad shard names.
- **Fuzzing.** Six coverage-guided fuzz targets cover the bundle, keyless, manifest, license, receipt and policy parsers. In development they ran about 60 million inputs with no crash.
- **Mutation checks.** Switching off any one of the digest, signature, extra-file, shard-layout, issuer, identity or regex-anchoring checks makes the suite fail.
- **Platform APIs.**
  - The C interface is tested by a C program built with `-Wall -Wextra -Werror -pedantic`.
  - The Java API is tested on a JVM, including 16 concurrent checks.
  - The Swift package, the iOS build and the Android build are not tested in this repository. They need a Mac with Xcode or the Android NDK; `tools/build-xcframework.sh`, `tools/build-android.sh` and `swift test` in `bindings/swift` build and test them.

The work also turned up quirks in the reference 1.1.1, listed in [DESIGN.md](DESIGN.md#reference-quirks).

## Size and speed

- **Speed.** On an x86 server core with SHA extensions, a 1 GiB file verifies in about 0.83 s with 13 MB peak memory. Phones will be slower; ARMv8 SHA-2 instructions are used where available.
- **Size.** The stripped Linux shared library is about 1.3 MB without keyless support and 6.4 MB with it; the difference is mostly the aws-lc crypto library that `sigstore-verify` uses. If your app only uses pinned keys, build with `--no-default-features` to leave it out.

## Verify a release

Every release's `checksums.txt` is signed keylessly by the release workflow, and every file has a GitHub build-provenance attestation:

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/saiarung27/weightgate/\.github/workflows/release\.yml@refs/tags/v'
sha256sum -c checksums.txt --ignore-missing
gh attestation verify weightgate-v0.1.0-x86_64-unknown-linux-gnu.tar.gz -R saiarung27/weightgate
```

## Not covered

weightgate proves who signed a model and that nobody changed it since. It does not prove the model is safe: a signed model can still be poisoned. It also can't stop an attacker who can rewrite your app binary (and with it the policy), or who swaps a file after the check and before your runtime opens it. Keep models in your app's private storage. [DESIGN.md](DESIGN.md) has the full threat model.

## Build from source

Rust 1.88 or newer:

```sh
cargo test --workspace                       # unit, interop, keyless, adversarial, CLI, C and Java tests
cargo build --release -p weightgate-cli      # target/release/weightgate
tools/check.sh                               # every check this repository relies on (see CONTRIBUTING.md)
```

This repository does not run CI. Wire `tools/check.sh` into whichever CI you use.

## License

MIT. `tests/fixtures/oms-upstream` is Apache-2.0 (from sigstore/model-transparency).
