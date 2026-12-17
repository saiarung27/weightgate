# Upstream OMS compatibility fixtures

Copied unchanged from [sigstore/model-transparency](https://github.com/sigstore/model-transparency)
`scripts/tests/` at commit `a8f6a4f143ac4b5da663d005f27f66b953d54dba`, under the
Apache License 2.0 (see `LICENSE-model-transparency`). They are the OpenSSF
project's own backward-compatibility test data:

| Folder | Signed with | Expected signer |
|---|---|---|
| `v1.x-sigstore` | Sigstore keyless, public-good instance | `stefanb@us.ibm.com` via `https://sigstore.verify.ibm.com/oauth2` |
| `v1.x-elliptic-key` | ECDSA key | `keys/signing-key-pub.pem` |
| `v1.1.0-certificate` | private-CA certificate chain | refused by weightgate (not supported yet) |

`v1.0.0-elliptic-key` signs the single file `signme-1`. The `v1.0.1` folders contain
an `ignore-me` file that the signature does not cover; the upstream tests pass
`--ignore-paths ignore-me` at verify time, so the weightgate tests do the same.
