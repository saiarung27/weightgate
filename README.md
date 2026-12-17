# weightgate: check a model before your app loads it

[![CI](https://github.com/saiarung27/weightgate/actions/workflows/ci.yml/badge.svg)](https://github.com/saiarung27/weightgate/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Apps are starting to ship their own small open-weight models, downloaded after install and kept on the device. Anything that can write to that folder can swap the model, or add a file the loader will pick up, and nothing notices.

weightgate checks the model on the device, right before it loads:

1. **Signature.** The model's [OpenSSF Model Signing](https://github.com/sigstore/model-transparency) (OMS) signature verifies under a key your app trusts.
2. **Exact files.** The files on disk are exactly the signed files, byte for byte. No missing files, no extra files, no symlinks.
3. **License.** The license inside the signed files (GGUF metadata, safetensors header, model card) is one your policy accepts.
4. **Receipt** (optional). A record of the decision, signed with a device key, for refusals as well as loads.

It's one Rust library with a C interface for iOS and Android, plus a command-line tool. No network, no account, no telemetry.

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

## How it fits in

You sign models with the official OpenSSF tool when you publish them. weightgate verifies them where they run.

```sh
pip install model-signing
model_signing sign key ./my-model --private_key release.priv.pem --signature my-model.sig
```

Your app ships the public key and a policy, and calls weightgate before handing the model to llama.cpp, MLC, ExecuTorch or whatever runtime it uses. Only an `Ok` means load.

## Use it

### Rust

```rust
use weightgate::Gate;

let gate = Gate::from_policy_json(include_str!("policy.json"))?;
match gate.check("models/tiny-llama.gguf", "models/tiny-llama.gguf.sig") {
    Ok(report) => load_model(&report),          // report.root_digest identifies this exact build
    Err(why) => log::warn!("refused: {why}"),   // why.code() is stable, e.g. "integrity_mismatch"
}
```

### iOS and Android (C interface)

Build `libweightgate_ffi` for the device (`cargo build --release -p weightgate-ffi --target aarch64-apple-ios`, or `aarch64-linux-android` with the NDK linker) and include [`weightgate.h`](crates/weightgate-ffi/include/weightgate.h):

```c
wg_gate *gate = wg_gate_new(policy_json, &err);
char *result = NULL;
if (wg_gate_check(gate, model_path, sig_path, &result) == WG_OK) {
    /* load the model */
}
wg_string_free(result);
```

Only `WG_OK` means load. For receipts, `wg_gate_check_and_sign` takes a callback that signs with a P-256 key in the Secure Enclave (`SecKeyCreateSignature` with `.ecdsaSignatureMessageX962SHA256`) or Android Keystore (`SHA256withECDSA`), so the receipt key never leaves secure hardware.

> The C interface is tested here by a C program built with `-Wall -Wextra -Werror -pedantic`. CI builds it for iOS and Android. Swift and Kotlin wrappers aren't written yet.

### Policy

```json
{
  "version": 1,
  "trusted_keys": [{ "id": "release-2026", "pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n" }],
  "license": { "allow": ["apache-2.0", "mit", "llama3.2"], "deny": ["cc-by-nc-4.0"], "on_missing": "deny" },
  "allow_unsigned_files": false
}
```

Unknown fields are rejected, so a typo can't weaken the policy without you noticing. Every license found must pass: a model whose README says `apache-2.0` but whose GGUF says `llama3.2` is judged on both. A model with no license metadata is refused unless `on_missing` is `allow`.

### Receipts

```sh
weightgate verify ./my-model -s my-model.sig -k release.pub.pem \
  --receipt receipt.json --receipt-key device.priv.pem --context app=com.example.notes
weightgate receipt verify receipt.json -k device.pub.pem
```

A receipt is an in-toto statement in a DSSE envelope. It records the outcome (`loaded` or `refused` with a reason code), the model's root digest and signer, the licenses found, a digest of the policy that decided, the time and your context fields. For a refusal, the subject is the signature file's digest, because nothing in an unverified signature is trusted.

## What's checked, exactly

- **Signatures:** OMS v1.0 key-based bundles (Sigstore bundle v0.3, DSSE, in-toto), ECDSA P-256, P-384 and P-521, with each curve's own hash, the same as the reference. The bundle's key hint has to match a trusted key, and the signature has to verify.
- **Serialization:** whole files or shards, SHA-256 or BLAKE3. Shard layouts are recomputed from each file's size, so a file cut exactly at a shard boundary is still caught.
- **Layout:** weightgate walks the folder itself and never opens a path taken from a signature, so names like `../../x` can only fail to match. Symlinks, FIFOs and other special files are refused anywhere in the tree. Files are opened with `O_NOFOLLOW`, and each one's device, inode and size are checked again after opening.
- **Licenses** are read in the same pass, from the same bytes that are hashed.

**Fail closed.** Anything weightgate doesn't fully verify is refused, never skipped: Sigstore keyless signatures and certificate chains, transparency-log entries, pre-1.0 signatures, BLAKE2 hashes, and envelopes with more than one signature.

## Tested against the reference

- Every fixture signature is made by the official signer (`model-signing` 1.1.1, [`tools/gen_fixtures.py`](tools/gen_fixtures.py)), never by weightgate.
- A [differential test](tools/differential.py) applies random tampering (flipped bits, appended, truncated, deleted, renamed or extra files, swapped contents, symlinks, edited signatures) and checks that weightgate and the reference accept and refuse exactly the same cases. 7,400 cases across seven seeds: no disagreements. CI runs 3,000 more on every push.
- Signatures from a trusted key over hostile manifests (path traversal, duplicate entries, lying root digests, duplicate JSON keys, bad shard names) are all refused.
- Randomized inputs are fed to the GGUF, safetensors and manifest parsers to check they never panic.
- Mutation-checked: switching off any one of the digest, signature, extra-file or shard-layout checks makes the suite fail.

Along the way this found two bugs in the reference 1.1.1, both noted in [DESIGN.md](DESIGN.md#reference-quirks): it can't verify its own shard signatures, and it signs BLAKE2 with a hash name its verifier rejects.

## Performance

On an x86 server core with SHA extensions, a 1 GiB file verifies in about 0.83 s with 13 MB peak memory. The reference Python verifier takes about 0.92 s. Phones will be slower; ARMv8 SHA-2 instructions are used where the CPU has them. Folders are hashed with up to 4 files in parallel. The stripped Linux shared library is about 1.3 MB.

## Not covered

weightgate proves who signed a model and that nobody changed it since. It does not prove the model is safe: a signed model can still be poisoned. It also can't stop an attacker who can rewrite your app binary (and with it the trusted key), or who swaps a file after the check and before your runtime opens it. Keep models in your app's private storage. [DESIGN.md](DESIGN.md) has the full threat model.

## Build from source

Rust 1.88 or newer:

```sh
cargo test --workspace                       # unit, interop, adversarial, CLI and C ABI tests
cargo build --release -p weightgate-cli      # target/release/weightgate
```

## License

MIT
