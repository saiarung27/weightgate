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

Keyless changes should pass the Sigstore conformance cases:

```sh
git clone https://github.com/sigstore/sigstore-conformance /tmp/conformance
WEIGHTGATE_SIGSTORE_CONFORMANCE=/tmp/conformance/test/assets/bundle-verify \
  cargo test -p weightgate --lib conformance -- --nocapture
```

Parser changes should survive a fuzz run (`cargo install cargo-fuzz`; on stable add `--sanitizer none`):

```sh
fuzz/seed.sh && cd fuzz && cargo fuzz run manifest corpus/manifest -- -max_total_time=120
```

Before sending a pull request:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
