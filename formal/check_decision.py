#!/usr/bin/env python3
"""Check a decision of scripts/cutover_gate.py without trusting the gate: do the rules accept this record?

It reads the files that the gate has read and finds out the facts by itself. For the signatures it uses OpenSSL instead
of liboqs. It prints the facts as a Lean file with the theorem `accepted` or `refused`, and every kernel that comes with
Lean has to check the proof. Two facts are in none of the files, the time and the last sequence number. The gate prints
them.

Exit codes: 0 the rules accept the record; 1 they refuse it; 2 no proof, for example because a field or a tool is missing.
"""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import yaml
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey
except ImportError as exc:
    print(f"NO PROOF: {exc}", file=sys.stderr)
    sys.exit(2)  # Python itself would exit with 1, which means "refused" here.

FORMAL = Path(__file__).resolve().parent
RINGS = {prefix + ring for prefix in ("r", "ring")
         for ring in ("0-identity", "1-store-ot", "2-inventory", "3-pii", "4-edge")}
SCRIPTS = ("cutover_gate.py", "epoch-flip.sh", "validate-cnp.sh")


class StrictLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        pairs = [(self.construct_object(key, deep=True), self.construct_object(value, deep=True)) for key, value in node.value]
        if len(dict(pairs)) < len(pairs):
            raise ValueError(f"duplicate key in {pairs}")
        return dict(pairs)


class Lean(str):
    """A piece of Lean, as opposed to a string."""


EPOCHS = {"t": Lean(".t"), "t-plus-1": Lean(".tPlus1")}


def lean(value) -> str:
    """A Python value in Lean's notation. What comes from a file can only become a literal here, never code."""
    if isinstance(value, (list, tuple)):
        start, end = "[]" if isinstance(value, list) else "()"
        return start + ", ".join(map(lean, value)) + end
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (int, Lean)):
        return str(value)
    if isinstance(value, str):
        # Lean has no escape for characters beyond U+FFFF. They can stay as they are.
        plain = (c if " " <= c <= "~" and c not in '"\\' or c > "\uffff" else f"\\u{ord(c):04x}" for c in value)
        return '"' + "".join(plain) + '"'
    raise TypeError(f"{value!r} is neither text nor a whole number")


def struct(**fields) -> Lean:
    return Lean("{ " + ", ".join(f"{name} := {lean(value)}" for name, value in fields.items()) + " }")


def define(name: str, kind: str, **fields) -> str:
    return f"def {name} : {kind} where\n" + "".join(f"  {field} := {lean(v)}\n" for field, v in fields.items()) + "\n"


def sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def microseconds(time: str) -> int:
    """Since 1970. Raises an exception if the time has no time zone."""
    since = datetime.fromisoformat(time.strip().replace("Z", "+00:00")) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return since // timedelta(microseconds=1)


def signed(key: bytes, signature: bytes, payload: bytes) -> bool:
    try:
        MLDSA87PublicKey.from_public_bytes(key).verify(signature, payload)
    except (InvalidSignature, ValueError):  # ValueError: these bytes are no key
        return False
    return True


def facts(a) -> str:
    """The `Env` and the `Record` of RingCutover/GateStateMachine.lean. This decides nothing."""
    record = yaml.load(a.record.read_bytes(), Loader=StrictLoader)
    payload = json.dumps({k: v for k, v in record.items() if k != "quorum_signatures"},
                         sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    manifests = {p.name: p.read_bytes() for p in sorted(a.manifests_dir.iterdir())}
    policies = {(doc["metadata"]["namespace"], doc["metadata"]["name"]): doc["spec"] for data in manifests.values()
                for doc in yaml.load_all(data, Loader=StrictLoader) if doc and doc["kind"] == "CiliumNetworkPolicy"}
    artifacts = a.artifacts_dir.resolve()

    def epoch(namespace, name):
        return EPOCHS[policies[namespace, name]["ingress"][0]["fromEndpoints"][0]["matchLabels"]["epoch"]]

    def check(c):
        if not c["id"].strip():
            raise ValueError("a check without an id")
        run = {"[run]": True, "[manual]": False}[c["tag"]]
        file = (artifacts / c["artifact_file"]).resolve() if run else None
        ok = run and artifacts in file.parents and file.is_file() and sha384(file.read_bytes()) == c["artifact_sha384"]
        return struct(id=c["id"], passed=c["status"] == "PASS", run=run, artifactOk=ok)

    def sig(s):
        file = a.pubkeys_dir / f"{s['approver']}.mldsa87.pub"
        key = file.read_bytes() if file.is_file() else b""
        ok = s["alg"] == "ML-DSA-87" and signed(key, base64.b64decode(s["sig_b64"], validate=True), payload)
        return struct(approver=s["approver"], key=sha384(key), valid=ok)

    if not isinstance(record["degraded_or_look"], list):
        raise TypeError("degraded_or_look is not a list")
    return define(
        "env", "Env",
        now=microseconds(a.now),
        minQuorum=a.min_quorum,
        maxTtlMinutes=a.max_ttl_minutes,
        trusted=list(json.loads(a.trusted_keys.read_bytes()).items()),
    ) + define(
        "record", "Record",
        schemaVersion=record["schemaVersion"],
        ringKnown=record["ring"].strip().lower() in RINGS,
        target=Lean(f"some {EPOCHS[record['target_epoch']]}" if record["target_epoch"] in EPOCHS else "none"),
        seq=record["cutover_seq"],
        expires=microseconds(record["expires_at"]),
        manifestHashOk=record["manifests_sha384"] == sha384(
            b"".join(name.encode() + b"\0" + data + b"\0" for name, data in manifests.items())),
        scriptsHashOk=record["scripts_sha384"] == {s: sha384((a.scripts_dir / s).read_bytes()) for s in SCRIPTS},
        manifests=struct(r0=epoch("ring0-identity", "r0-allow-r4-edge"), r2=epoch("ring2-inventory", "r2-allow-r4-edge")),
        degraded=len(record["degraded_or_look"]),
        checks=[check(c) for c in record["checks"]],
        sigs=[sig(s) for s in record["quorum_signatures"]],
    )


def run(*command, **options) -> str:
    """What a command prints. Raises an exception if it fails."""
    return subprocess.run(command, cwd=FORMAL, check=True, encoding="utf-8", **{"stdout": subprocess.PIPE, **options}).stdout


def prove(source: str, name: str) -> None:
    """Raises an exception unless every kernel accepts the theorem."""
    with tempfile.TemporaryDirectory() as tmp:
        file, export = Path(tmp, "Decision.lean"), Path(tmp, "export.ndjson")
        file.write_text(source, encoding="utf-8")
        run("lake", "env", "lean", "-R", tmp, "-o", file.with_suffix(".olean"), file)
        library, prefix = run("lake", "env", "printenv", "LEAN_PATH").strip(), run("lean", "--print-prefix").strip()
        export.write_text(run(f"{prefix}/bin/leanexport", "Decision", "--", name, env={
            **os.environ, "LEAN_PATH": f"{library}:{tmp}", "LEAN_ABORT_ON_PANIC": "1"}), encoding="utf-8")
        run("bash", "check_kernels.sh", export, stdout=2)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("record", "artifacts-dir", "pubkeys-dir", "trusted-keys", "manifests-dir"):
        ap.add_argument(f"--{name}", required=True, type=Path)
    ap.add_argument("--scripts-dir", default=FORMAL.parent / "scripts", type=Path)
    ap.add_argument("--now", required=True, help="when the gate decided")
    ap.add_argument("--last-seq", required=True, type=int, help="the sequence number before this decision")
    ap.add_argument("--min-quorum", default=2, type=int)
    ap.add_argument("--max-ttl-minutes", default=15, type=int)
    args = ap.parse_args(argv)
    try:
        source = "import RingCutover\nopen RingCutover\n\n" + facts(args)
        claim = f"accepts env {args.last_seq} record"
        run("lake", "build", "RingCutover")
        verdict = run("lake", "env", "lean", "--stdin", input=f"{source}#eval {claim}\n").strip()
        name = {"true": "accepted", "false": "refused"}[verdict]
        source += f"theorem {name} : {claim} = {verdict} := by decide +kernel\n"
        prove(source, name)
    except Exception as exc:
        print(getattr(exc, "stdout", None) or "", f"NO PROOF: {exc!r}", file=sys.stderr)
        return 2
    print(source, end="")
    print(f"{name.upper()}: every kernel agrees.", file=sys.stderr)
    return 0 if name == "accepted" else 1


if __name__ == "__main__":
    sys.exit(main())
