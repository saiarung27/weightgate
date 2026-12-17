#!/usr/bin/env python3
"""Regenerate weightgate's interop fixtures with the official OpenSSF signer.

Every signature under tests/fixtures/ is produced by `model-signing` (the
OpenSSF Model Signing reference implementation), never by weightgate itself,
so the Rust test suite checks weightgate against the reference format rather
than against its own idea of it.

Usage (from the repo root):

    python3 -m venv .venv && .venv/bin/pip install 'model-signing==1.1.1' certifi pyopenssl
    .venv/bin/python tools/gen_fixtures.py

The script is deterministic except for ECDSA nonces and fresh keys, so a
regeneration changes the .sig and .pem files. Commit them together.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import struct
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import model_signing

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
KEYS = FIX / "keys"
MODELS = FIX / "models"
SIGS = FIX / "sigs"

CURVES = {
    "p256": ec.SECP256R1(),
    "p384": ec.SECP384R1(),
    "p521": ec.SECP521R1(),
    "other-p256": ec.SECP256R1(),
}


# --------------------------------------------------------------------------
# Model files
# --------------------------------------------------------------------------

GGUF_TYPE_UINT32 = 4
GGUF_TYPE_STRING = 8
GGML_TYPE_F32 = 0


def gguf_string(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("<Q", len(b)) + b


def gguf_file(metadata: dict[str, str | int]) -> bytes:
    """A minimal, valid GGUF v3 file with one 4-element f32 tensor."""
    kv = b""
    for key, value in metadata.items():
        kv += gguf_string(key)
        if isinstance(value, str):
            kv += struct.pack("<I", GGUF_TYPE_STRING) + gguf_string(value)
        else:
            kv += struct.pack("<I", GGUF_TYPE_UINT32) + struct.pack("<I", value)
    header = b"GGUF" + struct.pack("<IQQ", 3, 1, len(metadata)) + kv
    tensor_info = gguf_string("w") + struct.pack("<I", 1) + struct.pack("<Q", 4)
    tensor_info += struct.pack("<I", GGML_TYPE_F32) + struct.pack("<Q", 0)
    body = header + tensor_info
    body += b"\x00" * ((-len(body)) % 32)  # default general.alignment
    return body + struct.pack("<4f", 0.5, -1.0, 2.0, 0.25)


def safetensors_file(license_id: str) -> bytes:
    header = {
        "__metadata__": {"license": license_id, "format": "pt"},
        "w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
    }
    raw = json.dumps(header, separators=(",", ":")).encode()
    raw += b" " * ((-len(raw)) % 8)
    return struct.pack("<Q", len(raw)) + raw + struct.pack("<2f", 1.0, 2.0)


def write_models() -> None:
    shutil.rmtree(MODELS, ignore_errors=True)

    d = MODELS / "dir-model"
    (d / "weights").mkdir(parents=True)
    (d / "README.md").write_text(
        "---\nlicense: apache-2.0\nlibrary_name: llama.cpp\n---\n# dir-model\n\nTest fixture.\n"
    )
    (d / "config.json").write_text(json.dumps({"hidden_size": 8, "vocab_size": 16}) + "\n")
    (d / "tokenizer.json").write_text(json.dumps({"version": "1.0", "vocab": {"a": 0}}) + "\n")
    (d / "weights" / "model.safetensors").write_bytes(safetensors_file("apache-2.0"))
    # Larger than the shard size used below, so it splits into several shards.
    (d / "weights" / "blob.bin").write_bytes(bytes(range(256)) * 3)

    s = MODELS / "single"
    s.mkdir(parents=True)
    (s / "tiny-apache.gguf").write_bytes(
        gguf_file({"general.architecture": "llama", "general.name": "tiny", "general.license": "apache-2.0", "general.alignment": 32})
    )
    (s / "tiny-llama.gguf").write_bytes(
        gguf_file({"general.architecture": "llama", "general.name": "tiny", "general.license": "llama3.2", "general.alignment": 32})
    )
    (s / "tiny-nolicense.gguf").write_bytes(
        gguf_file({"general.architecture": "llama", "general.name": "tiny", "general.alignment": 32})
    )
    (s / "tiny.safetensors").write_bytes(safetensors_file("llama3.1"))

    # A model directory that carries its own signature inside it.
    i = MODELS / "with-sig-inside"
    i.mkdir(parents=True)
    (i / "model.gguf").write_bytes(
        gguf_file({"general.architecture": "llama", "general.license": "mit", "general.alignment": 32})
    )


# --------------------------------------------------------------------------
# Keys and signatures
# --------------------------------------------------------------------------


def write_keys() -> None:
    shutil.rmtree(KEYS, ignore_errors=True)
    KEYS.mkdir(parents=True)
    for name, curve in CURVES.items():
        priv = ec.generate_private_key(curve)
        (KEYS / f"{name}.priv.pem").write_bytes(
            priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (KEYS / f"{name}.pub.pem").write_bytes(
            priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )


def sign(model: pathlib.Path, sig: pathlib.Path, key: str, hashing: model_signing.hashing.Config | None = None) -> None:
    cfg = model_signing.signing.Config().use_elliptic_key_signer(private_key=KEYS / f"{key}.priv.pem")
    if hashing is not None:
        cfg = cfg.set_hashing_config(hashing)
    cfg.sign(model, sig)


def verify_reference(model: pathlib.Path, sig: pathlib.Path, key: str) -> None:
    model_signing.verifying.Config().use_elliptic_key_verifier(
        public_key=KEYS / f"{key}.pub.pem"
    ).verify(model, sig)


def write_signatures() -> list[dict]:
    shutil.rmtree(SIGS, ignore_errors=True)
    SIGS.mkdir(parents=True)
    d = MODELS / "dir-model"
    s = MODELS / "single"
    cases: list[tuple[str, pathlib.Path, str, model_signing.hashing.Config | None]] = [
        ("dir-model.p256.sig", d, "p256", None),
        ("dir-model.p384.sig", d, "p384", None),
        ("dir-model.p521.sig", d, "p521", None),
        ("dir-model.blake3.sig", d, "p256", model_signing.hashing.Config().use_file_serialization(hashing_algorithm="blake3")),
        ("dir-model.shards.sig", d, "p256", model_signing.hashing.Config().use_shard_serialization(shard_size=300)),
        # The reference silently falls back to whole-file serialization when
        # shards are requested with blake3, so this is a "files" signature.
        ("dir-model.blake3-shards-requested.sig", d, "p256", model_signing.hashing.Config().use_shard_serialization(hashing_algorithm="blake3", shard_size=300)),
        ("tiny-apache.gguf.sig", s / "tiny-apache.gguf", "p256", None),
        ("tiny-llama.gguf.sig", s / "tiny-llama.gguf", "p256", None),
        ("tiny-nolicense.gguf.sig", s / "tiny-nolicense.gguf", "p256", None),
        ("tiny.safetensors.sig", s / "tiny.safetensors", "p256", None),
        ("tiny-apache.gguf.shards.sig", s / "tiny-apache.gguf", "p256", model_signing.hashing.Config().use_shard_serialization(shard_size=64)),
    ]
    index = []
    for sig_name, model, key, hashing in cases:
        sig = SIGS / sig_name
        sign(model, sig, key, hashing)
        # Record whether the reference verifier accepts its own output. In
        # model-signing 1.1.1 it does not for shard serialization: the signer
        # writes shard_size as a JSON float (300.0) and the verifier then
        # crashes in range(). weightgate checks the reference *signer's*
        # digests for these cases instead.
        try:
            verify_reference(model, sig, key)
            ref = {"reference_verifies": True}
        except Exception as e:  # noqa: BLE001 - we record any reference failure
            ref = {"reference_verifies": False, "reference_error": f"{type(e).__name__}: {e}"}
        index.append({"signature": f"sigs/{sig_name}", "model": str(model.relative_to(FIX)), "key": f"keys/{key}.pub.pem", **ref})

    # Signature stored inside the model directory. The CLI's default flow:
    # the signature path is excluded from hashing via ignore_paths.
    i = MODELS / "with-sig-inside"
    sig = i / "model.sig"
    hashing = model_signing.hashing.Config().set_ignored_paths(paths=["model.sig"])
    sign(i, sig, "p256", hashing)
    verify_reference(i, sig, "p256")
    index.append({"signature": "models/with-sig-inside/model.sig", "model": "models/with-sig-inside", "key": "keys/p256.pub.pem", "reference_verifies": True})
    return index


def main() -> int:
    write_models()
    write_keys()
    index = write_signatures()
    (FIX / "index.json").write_text(
        json.dumps({"generator": f"model-signing {model_signing.__version__}", "cases": index}, indent=2) + "\n"
    )
    print(f"wrote {len(index)} reference-signed cases with model-signing {model_signing.__version__}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
