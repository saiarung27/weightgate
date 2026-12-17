#!/usr/bin/env python3
"""Differential test: weightgate vs the OpenSSF reference verifier.

Applies random mutations to copies of the reference-signed fixtures and
checks that `weightgate verify` and `model_signing` (1.1.1) accept and refuse
exactly the same cases.

Excluded, because the reference cannot be the oracle there:
  * shard signatures (the reference crashes verifying its own shards);
  * symlinks when the signer allowed them (weightgate refuses all symlinks).

Usage (from the repo root, after `cargo build --release -p weightgate-cli`):

    .venv/bin/python tools/differential.py --iterations 400 --seed 1
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile
from collections import Counter

import model_signing

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
BIN = ROOT / "target" / "release" / "weightgate"


def reference_accepts(model: pathlib.Path, sig: pathlib.Path, key: pathlib.Path) -> bool:
    try:
        model_signing.verifying.Config().use_elliptic_key_verifier(public_key=key).verify(model, sig)
        return True
    except Exception:  # noqa: BLE001 - any failure is a refusal
        return False


def weightgate_accepts(model: pathlib.Path, sig: pathlib.Path, key: pathlib.Path) -> tuple[bool, str]:
    r = subprocess.run(
        [str(BIN), "verify", str(model), "-s", str(sig), "-k", str(key), "--allow-missing-license", "--json"],
        capture_output=True,
        text=True,
    )
    if r.returncode not in (0, 1):
        raise SystemExit(f"weightgate usage error: {r.stderr}")
    detail = json.loads(r.stdout).get("code", "loaded") if r.stdout.strip() else r.stderr
    return r.returncode == 0, detail


def files_of(model: pathlib.Path) -> list[pathlib.Path]:
    if model.is_file():
        return [model]
    return sorted(p for p in model.rglob("*") if p.is_file())


# ------------------------------------------------------------- mutations ---


def m_identity(rng, model, sig):
    return "identity"


def m_flip(rng, model, sig):
    f = rng.choice(files_of(model))
    b = bytearray(f.read_bytes())
    if not b:
        return "flip(empty)"
    i = rng.randrange(len(b))
    b[i] ^= 1 << rng.randrange(8)
    f.write_bytes(bytes(b))
    return "flip"


def m_append(rng, model, sig):
    f = rng.choice(files_of(model))
    with open(f, "ab") as h:
        h.write(os.urandom(rng.randint(1, 64)))
    return "append"


def m_truncate(rng, model, sig):
    f = rng.choice(files_of(model))
    b = f.read_bytes()
    f.write_bytes(b[: rng.randrange(len(b))] if b else b)
    return "truncate"


def m_delete(rng, model, sig):
    if model.is_file():
        return m_flip(rng, model, sig)
    rng.choice(files_of(model)).unlink()
    return "delete"


def m_extra(rng, model, sig):
    if model.is_file():
        return m_append(rng, model, sig)
    name = rng.choice(["extra.bin", "weights/extra.bin", ".git/objects/ab", ".github/x.yml", ".gitkeep", "a/b/c.txt"])
    p = model / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(os.urandom(8))
    return f"extra({name.split('/')[0]})"


def m_rename(rng, model, sig):
    if model.is_file():
        return m_flip(rng, model, sig)
    f = rng.choice(files_of(model))
    f.rename(f.with_name(f.name + ".renamed"))
    return "rename"


def m_empty_dir(rng, model, sig):
    if model.is_file():
        return "identity"
    (model / "empty" / "dir").mkdir(parents=True, exist_ok=True)
    return "empty_dir"


def m_swap_content(rng, model, sig):
    fs = files_of(model)
    if len(fs) < 2:
        return m_flip(rng, model, sig)
    a, b = rng.sample(fs, 2)
    a.write_bytes(b.read_bytes())
    return "swap_content"


def m_symlink(rng, model, sig):
    if model.is_file():
        return m_flip(rng, model, sig)
    f = rng.choice(files_of(model))
    target = f.parent / (f.name + ".real")
    f.rename(target)
    f.symlink_to(target.name)
    return "symlink"


def m_sig_payload(rng, model, sig):
    b = json.loads(sig.read_text())
    raw = bytearray(base64.b64decode(b["dsseEnvelope"]["payload"]))
    raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
    b["dsseEnvelope"]["payload"] = base64.b64encode(bytes(raw)).decode()
    sig.write_text(json.dumps(b))
    return "sig_payload"


def m_sig_bytes(rng, model, sig):
    b = json.loads(sig.read_text())
    raw = bytearray(base64.b64decode(b["dsseEnvelope"]["signatures"][0]["sig"]))
    raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
    b["dsseEnvelope"]["signatures"][0]["sig"] = base64.b64encode(bytes(raw)).decode()
    sig.write_text(json.dumps(b))
    return "sig_bytes"


MUTATIONS = [
    m_identity, m_flip, m_append, m_truncate, m_delete, m_extra, m_rename,
    m_empty_dir, m_swap_content, m_symlink, m_sig_payload, m_sig_bytes,
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=300)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    if not BIN.exists():
        print(f"missing {BIN}; run: cargo build --release -p weightgate-cli", file=sys.stderr)
        return 2

    index = json.loads((FIX / "index.json").read_text())
    cases = [c for c in index["cases"] if c["reference_verifies"] and "shards" not in c["signature"]]
    rng = random.Random(args.seed)
    tally: Counter[tuple[str, bool]] = Counter()
    disagreements = []
    for i in range(args.iterations):
        case = rng.choice(cases)
        mutation = rng.choice(MUTATIONS)
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            src = FIX / case["model"]
            model = td / src.name
            if src.is_dir():
                shutil.copytree(src, model)
            else:
                shutil.copy(src, model)
            sig_src = FIX / case["signature"]
            # Keep the signature outside the model so both verifiers hash the same set.
            sig = td / "model.sig"
            shutil.copy(sig_src, sig)
            if sig_src.parent == src:  # with-sig-inside: drop the in-folder copy
                (model / sig_src.name).unlink()
                # the signed ignore_paths still names it; nothing else changes
            key = FIX / case["key"]
            label = mutation(rng, model, sig)
            ref = reference_accepts(model, sig, key)
            ours, detail = weightgate_accepts(model, sig, key)
            tally[(label, ref)] += 1
            if ref != ours:
                disagreements.append((i, case["signature"], label, ref, ours, detail))

    print(f"{args.iterations} cases, seed {args.seed}, reference model-signing {model_signing.__version__}")
    for (label, accepted), n in sorted(tally.items()):
        print(f"  {label:18} {'accepted' if accepted else 'refused':8} x{n}")
    if disagreements:
        print(f"\n{len(disagreements)} DISAGREEMENTS:")
        for d in disagreements:
            print("  iter={} sig={} mutation={} reference={} weightgate={} ({})".format(*d))
        return 1
    print("\nweightgate and the reference agree on every case.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
