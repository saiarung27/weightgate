# Design notes

## 1. Threat model

**Protected asset:** the model your app is about to load, and your app's
decision to load it.

**Attacker can:**

- write to the folder the model is stored in or downloaded to (a compromised
  CDN or mirror, a man-in-the-middle on an unpinned download, a malicious app
  with shared-storage access, a rooted-device malware that only touches
  files);
- replace, extend, truncate, rename or add files, including symlinks, FIFOs
  and loader config files;
- hand you a valid signature for a *different* model, or edit any byte of the
  signature bundle;
- (in the "compromised signing pipeline" case) get a trusted key to sign a
  hostile manifest.

**weightgate guarantees** that if `check` returns `Ok`:

1. the signature bundle was produced by one of the policy's trusted keys,
   or is a Sigstore keyless signature whose certificate chains to the
   policy's trusted root and whose verified identity and OIDC issuer match
   one the policy trusts;
2. the set of non-ignored regular files in the model folder equals the set
   the manifest lists, and every file (or shard) hashes to its signed digest;
3. every license found in those signed bytes passes the policy;
4. nothing outside the model folder was opened, whatever the manifest says.

**Out of scope:**

- *Model safety.* A signature says who produced the model and that nobody
  changed it since. It says nothing about poisoning, backdoors or unsafe
  deserialization in the runtime.
- *An attacker who can modify your app binary* (and with it the trusted key or
  the policy). Use platform code signing for that.
- *Changes after the check.* weightgate hashes, then returns; your runtime
  opens the files later. An attacker with write access in that window can swap
  them. weightgate narrows the window it controls (see §3), but keep models in
  app-private storage, verify immediately before loading, and don't verify a
  folder other apps can write to.
- *Freshness and revocation.* A validly signed old model still verifies. Pin
  the root digest in your config if you need "exactly this build".
- *A compromised CI identity.* Keyless trust is trust in an identity: anyone
  who can run the trusted workflow (or sign in as the trusted email) can sign
  models you will load. Pin the workflow file and ref as tightly as you can
  (`.../release.yml@refs/tags/v.*`, not `.../.*`).
- *A stale trusted root.* The Sigstore trusted root is shipped with the app.
  If Sigstore rotates a key and the app's root is older, new signatures are
  refused (fail closed) until the app updates its root.

## 2. Format handled

OMS v1.0 as produced by `model_signing sign key` and `model_signing sign
sigstore`. Key-based bundles:

```
Sigstore bundle (mediaType application/vnd.dev.sigstore.bundle.v0.3+json)
├─ verificationMaterial.publicKey.hint = hex SHA-256 of the signer's PEM
└─ dsseEnvelope
   ├─ payloadType = application/vnd.in-toto+json
   ├─ signatures[0].sig = DER ECDSA over PAE(payloadType, payload)
   └─ payload = in-toto Statement v1
      ├─ subject[0].digest.sha256 = SHA-256(concat(resource digests, in listed order))
      └─ predicate (https://model_signing/signature/v1.0)
         ├─ serialization {method: files|shards, hash_type, allow_symlinks, ignore_paths, shard_size}
         └─ resources [{name, algorithm, digest}]
```

Curves and hashes: P-256/SHA-256, P-384/SHA-384, P-521/SHA-512, the same as
the reference. High-S signatures are accepted, as OpenSSL accepts them.

Keyless bundles carry a Fulcio certificate (`certificate`, or
`x509CertificateChain` in older bundles), Rekor log entries and optional
RFC 3161 timestamps instead of a key hint. Their cryptography is verified by
`sigstore-verify` (sigstore/sigstore-rust) against the policy's trusted root:
chain and validity at the authenticated signing time, code-signing EKU, SCT,
Rekor v1 inclusion promise and proof or Rekor v2 checkpoint, timestamps, and
the DSSE signature with the certificate key, and that the log entry matches
this envelope. weightgate passes the statement's subject digest as the
artifact; the binding to the files on disk comes from its own manifest check
afterwards. It requires that the result reports the certificate, SCT and log
all verified, with at least one authenticated timestamp, and matches the
verified SAN and issuer against the policy. The payload it then parses is the
one that was verified.

A bundle with both a key hint and a certificate is refused as ambiguous.

A single-file model has one resource named `.` (or `.:start:end` for shards).
Shard names are `path:start:end`. The ranges are recomputed from the file's
current size and `shard_size`, and must match the signed set exactly.

## 3. Verification order and why

1. Read the signature (capped at 64 MiB) and authenticate the DSSE envelope.
   Nothing in the payload is used before this succeeds.
2. Parse the statement. Malformed or unsupported content is refused:
   duplicate JSON keys, non-canonical offsets, uppercase hex, paths with `..`
   or a leading `/`, absolute ignore paths, `hash_type` other than
   `sha256`/`blake3`.
3. Walk the model folder with `lstat`. Symlinks and special files anywhere
   (including under ignored paths, like the reference) are refused. Names
   must be UTF-8 and pass the same path rules as manifest names. The walk
   never uses a path taken from the signature.
4. Compare names: anything missing is refused, and so is anything extra
   (unless `allow_unsigned_files` is set; extra files are then never opened).
5. Hash each file in one pass: open with `O_NOFOLLOW`, `fstat`, and require
   the same device, inode and size the walk saw. The bytes stream through the
   hasher (one hasher per shard) and through the license parser at once, so
   the license claim comes from exactly the bytes that were hashed. Reading
   must end at the size `fstat` reported.
6. Apply the license policy to all claims.

The signature file itself is skipped by the walk when it sits inside the
model folder, as the reference CLI does.

## 4. Licenses

| Source | Field | Notes |
|---|---|---|
| GGUF v2/v3 | `general.license` (falls back to `general.license.name`) | Parsed by streaming. Skipped values are read and hashed, never buffered. Bounds: 2^20 KVs, 64 KiB keys, 4 KiB license value, array nesting depth 4. |
| safetensors | `__metadata__.license` | Header capped at 16 MiB (the format allows 100 MB). |
| `README.md` at the model root | YAML front matter `license:` / `license_name:` | Scalar, inline list and block list forms. `license: other` with `license_name: x` becomes `other:x`. |

Ids are trimmed and lowercased. A parse problem yields no license from that
file; it never fails verification, because the bytes are still authenticated.

## 5. Receipts

Receipts can be signed three ways, all producing the same envelope:
`check_and_sign` with a `ReceiptSigner` callback; `check_for_receipt`, which
returns a `PendingReceipt` whose message is signed later (for keys behind a
biometric prompt) and then `finish`ed; or the matching C, Java and Swift
calls. `finish` verifies the signature against the given key before building
the envelope.


A receipt is a DSSE envelope over an in-toto Statement with predicate type
`https://github.com/saiarung27/weightgate/receipt/v1`, signed with ECDSA
P-256/SHA-256. P-256 is the only curve both iOS Secure Enclave and Android
Keystore can sign with using a non-exportable key. The issuer verifies its own
signature before returning a receipt, which catches a platform signer wired
to the wrong key. If a receipt is required and can't be signed, the decision is an
error and the model must not load.

For a refusal, the subject is the signature file's SHA-256. Nothing from an
unauthenticated payload goes into a receipt.

The policy digest in reports and receipts is SHA-256 over the *effective*
policy: version, sorted trusted-key fingerprints, license rules and flags.
It does not depend on PEM formatting or key order.

## 6. Where weightgate is stricter than the reference

| Case | Reference 1.1.1 | weightgate |
|---|---|---|
| Signer set `allow_symlinks: true` and the model has symlinks | follows them | refuses |
| Private-CA certificate signatures (`sign certificate`) | verifies | refuses (not implemented yet) |
| Pre-1.0 (`Digests/v0.1`) signatures, buggy pre-1.0 PAE | verifies for compatibility | refuses |
| Duplicate JSON keys in the payload | last value wins | refuses |
| More than one DSSE signature | uses the first | refuses |
| Empty manifest | verifies an empty folder | refuses |

The differential test excludes only the first row, plus shard signatures,
which the reference can't verify (below).

## Sigstore conformance

The keyless path is checked against the Sigstore conformance suite's
`bundle-verify` cases, at the commit named in CONTRIBUTING.md. All 16 DSSE-with-certificate cases,
the shape OMS keyless signing produces, pass through weightgate's own layer.
Through the linked `sigstore-verify` 0.18.0, 77 of 80 cases pass. The other
3 are message signatures (hashedrekord) over SHA-384 digests, added to the
suite in v0.0.30 after the version sigstore-rust tests against. OMS never
produces them; they are listed in `KNOWN_LIBRARY_GAPS` and the test fails
if they start passing.

## Reference quirks

Found while building the fixtures (`model-signing` 1.1.1):

- **Shards can't be verified.** The signer writes `shard_size` through a
  protobuf `Struct`, so it comes out as a JSON float (`300.0`). The verifier
  then calls `range()` with it and raises `TypeError`. weightgate accepts any
  JSON number that is a positive whole value, and checks the shard digests the
  reference signer wrote.
- **BLAKE2 can't be verified.** The signer records `hash_type: "blake2b"`; the
  verifier only knows `"blake2"`. weightgate refuses BLAKE2 as unsupported.
- **BLAKE3 shards become files.** Requesting shard serialization with BLAKE3
  silently produces a whole-file (`files`) signature.

## 7. Platform layers

- **C** (`weightgate.h`): every entry point catches panics; strings out are
  freed with `wg_string_free`, bytes with `wg_bytes_free`.
- **JNI / Java** (`--features jni`, `io.github.saiarung27.weightgate`): the
  gate handle is guarded by a read-write lock, so checks run concurrently and
  `close()` waits for them. Errors become `WeightGateException`; a refused
  model is a result, not an exception. The AAR ships R8 keep rules, because
  renaming the native-method class would break JNI lookup.
- **Swift**: a thin wrapper over the C API; `SecureEnclaveReceiptSigner`
  turns the Secure Enclave's raw P-256 point into the DER SubjectPublicKeyInfo
  receipts expect.

## 8. Performance

One read per file, 1 MiB buffers, up to 4 files hashed in parallel (set with
`Gate::threads`). SHA-256 uses CPU SHA instructions where available (x86 SHA
extensions, ARMv8 SHA-2). Memory doesn't grow with model size: a 1 GiB file
verifies in about 13 MB of resident memory.
