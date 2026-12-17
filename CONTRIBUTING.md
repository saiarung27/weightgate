# Contributing

Thanks for helping. A few rules keep weightgate trustworthy:

- **Fail closed.** If weightgate can't fully verify something, it refuses it. A new format or field is supported only once it is verified end to end and tested.
- **Fixtures come from the reference signer.** Don't hand-write or self-sign interop fixtures. Regenerate them with `tools/gen_fixtures.py` and commit keys, models and signatures together.
- **Every security check needs a test that fails without it.** Switch the check off, watch a test go red, then switch it back on.
- **Run the differential test** when you touch verification:

```sh
python3 -m venv .venv && .venv/bin/pip install 'model-signing==1.1.1' certifi pyopenssl
cargo build --release -p weightgate-cli
.venv/bin/python tools/differential.py --iterations 2000 --seed 7
```

Keyless changes should pass the Sigstore conformance cases. The tested commit is
`c1624868f2fc2ad15a67159304d70e8d74703294` (conformance v0.0.30+):

```sh
git clone https://github.com/sigstore/sigstore-conformance /tmp/conformance
git -C /tmp/conformance checkout c1624868f2fc2ad15a67159304d70e8d74703294
WEIGHTGATE_SIGSTORE_CONFORMANCE=/tmp/conformance/test/assets/bundle-verify \
  cargo test -p weightgate --lib conformance -- --nocapture
```

Parser changes should survive a fuzz run (`cargo install cargo-fuzz`; on stable add `--sanitizer none`):

```sh
fuzz/seed.sh && cd fuzz && cargo fuzz run manifest corpus/manifest -- -max_total_time=120
```

This repository runs no CI. Before sending a pull request, run:

```sh
tools/check.sh          # format, lints, all tests including C and Java
tools/check.sh --full   # plus conformance, differential and fuzzing
```

Anything `--full` cannot run is listed as SKIPPED at the end. The Swift package and the iOS and Android builds need a Mac with Xcode or the Android NDK:

```sh
tools/build-xcframework.sh --macos && (cd bindings/swift && swift test)
ANDROID_NDK_HOME=/path/to/ndk tools/build-android.sh target/android-jni
```
