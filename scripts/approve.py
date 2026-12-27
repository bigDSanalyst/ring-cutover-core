#!/usr/bin/env python3
"""For the approvers of a record. `show` compares it with your own copy of the bundle, prints what else it says and
writes the bytes to sign to stdout. `add` checks the signature that your token has made and puts it into the record."""
import cutover_gate as gate  # first, because it stops Python from importing anything else from this directory

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent


def stop(message):
    """A record can hold characters that make a terminal hide this, so all but plain text shows as a code."""
    sys.exit("STOP: " + message.encode("unicode_escape").decode())


def show(a, record, payload):
    own = {"manifests_sha384": gate.manifests_sha384(HERE.parent / "manifests"),
           "scripts_sha384": gate.scripts_sha384(HERE)}
    for name, value in own.items():
        if record.get(name) != value:
            stop(f"{name} does not fit your own copy, which has {value}")
    for check in record["checks"]:
        name = check.get("artifact_file")
        if name is not None and gate.sha384_file((a.artifacts_dir / name).resolve()) != check.get("artifact_sha384"):
            stop(f"the record means another {name} than the one in {a.artifacts_dir}")
    rest = {k: v for k, v in record.items() if k not in (*own, "quorum_signatures")}
    print("Manifests, scripts and artifacts are the same as yours. This is all else that you sign:\n", file=sys.stderr)
    # In JSON, each value stays on its line, and all but plain characters show as codes.
    print(json.dumps(rest, indent=2), file=sys.stderr)
    print("\nSHA-384 of the bytes to sign:", hashlib.sha384(payload).hexdigest(), file=sys.stderr, flush=True)
    sys.stdout.buffer.write(payload)


def add(a, record, payload):
    signature, key = a.signature.read_bytes(), (a.pubkeys_dir / f"{a.approver}.mldsa87.pub").read_bytes()
    with gate.load_oqs().Signature(gate.REQUIRED_SIG_ALG) as verifier:
        if not verifier.verify(payload, signature, key):
            stop(f"this signature does not fit the record and the key of {a.approver}")
    entry = {"approver": a.approver, "alg": gate.REQUIRED_SIG_ALG, "sig_b64": base64.b64encode(signature).decode()}
    others = [s for s in record.get("quorum_signatures") or [] if s["approver"] != a.approver]
    record["quorum_signatures"] = [*others, entry]
    a.record.write_text(yaml.safe_dump(record, sort_keys=False), encoding="utf-8")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--record", required=True, type=Path)
    steps = ap.add_subparsers(required=True)
    step = steps.add_parser("show")
    step.set_defaults(do=show)
    step.add_argument("--artifacts-dir", required=True, type=Path)
    step = steps.add_parser("add")
    step.set_defaults(do=add)
    for name in ("--approver", "--signature", "--pubkeys-dir"):
        step.add_argument(name, required=True, type=str if name == "--approver" else Path)
    a = ap.parse_args()
    try:
        record = gate._load_yaml_strict(a.record.read_text(encoding="utf-8"))
        a.do(a, record, gate.canonical_payload_bytes(record))
    except Exception as exc:  # such as a malformed record or a missing file
        stop(f"{type(exc).__name__}: {exc}")
