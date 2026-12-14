#!/usr/bin/env python3
"""
cutover_gate.py -- v12 fail-closed DFIR ring cutover gate.
ASD ISM (post-2030) & NSA CNSA 2.0 aligned: ML-DSA-87 + SHA-384.
Holds exclusive flock across verify -> validate -> seq-consume -> epoch-flip
so concurrent runs cannot double-flip and barrier timeouts cannot be replayed.
"""
import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

INNER_RINGS = {"R0-identity", "R1-store-ot", "R2-inventory", "R3-pii"}
KNOWN_RINGS = INNER_RINGS | {"R4-edge"}
RING_ALIASES = {}
for _r in KNOWN_RINGS:
    RING_ALIASES[_r.lower()] = _r
    RING_ALIASES["ring" + _r[1:].lower()] = _r
LEGAL_EPOCHS = {"t", "t-plus-1"}
ALLOWED_TAGS = {"[run]", "[manual]"}
APPROVER_RE = re.compile(r"^[A-Za-z0-9_-]+$")
HEX_SHA384_RE = re.compile(r"^[0-9a-f]{96}$")
DEFAULT_MAX_TTL_MIN = 15
REQUIRED_SIG_ALG = "ML-DSA-87"


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys."""


def _no_dup_mapping(loader, node, deep=False):
    mapping = {}
    for k_node, v_node in node.value:
        k = loader.construct_object(k_node, deep=deep)
        if k in mapping:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {k!r}", k_node.start_mark
            )
        mapping[k] = loader.construct_object(v_node, deep=deep)
    return mapping


_StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_dup_mapping
)


def _load_yaml_strict(text: str) -> dict:
    return yaml.load(text, Loader=_StrictLoader)


def sha384_file(path: Path) -> str:
    h = hashlib.sha384()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def manifests_sha384(root: Path) -> str:
    """Deterministic SHA-384 over flat *.yaml under root; rejects subdirectories fail-closed."""
    subdirs = [p for p in root.iterdir() if p.is_dir()]
    if subdirs:
        raise ValueError(f"Subdirectories not allowed in manifests_dir: {[d.name for d in subdirs]}")
    files = sorted(p for p in root.glob("*.yaml") if p.is_file())
    if not files:
        raise ValueError(f"No *.yaml manifests found under {root}")
    h = hashlib.sha384()
    for p in files:
        h.update(p.name.encode("utf-8"))
        h.update(b"\x00")
        h.update(p.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()


def canonical_payload_bytes(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k != "quorum_signatures"}
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def load_oqs():
    try:
        import oqs
    except ImportError:
        print("FATAL: liboqs-python (oqs) required for ML-DSA-87.", file=sys.stderr)
        sys.exit(10)
    return oqs


def _read_last_seq(state_file: Path) -> int:
    data = json.loads(state_file.read_text(encoding="utf-8"))
    v = data.get("last_seq") if isinstance(data, dict) else None
    if not isinstance(v, int) or isinstance(v, bool):
        raise ValueError(f"Corrupted state file {state_file}: last_seq missing or not int")
    return v


def _write_seq_unlocked(state_file: Path, seq: int) -> None:
    """Atomic fsync+replace write; caller must hold exclusive flock on state_file.lock."""
    last = _read_last_seq(state_file)
    if seq <= last:
        raise ValueError(f"Replay detected: cutover_seq={seq} <= last_seq={last}")
    tmp = state_file.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as tf:
        tf.write(json.dumps({"last_seq": seq}) + "\n")
        tf.flush()
        os.fsync(tf.fileno())
    tmp.replace(state_file)


def _advance_state_atomic(state_file: Path, seq: int) -> None:
    lock_path = state_file.with_suffix(".lock")
    with open(lock_path, "w", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            _write_seq_unlocked(state_file, seq)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def _load_trusted_keys(p: Path) -> dict:
    if not p.is_file():
        raise ValueError(f"Trusted key manifest not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data:
        raise ValueError("trusted_keys must be a non-empty approver->sha384 object")
    return data


def verify_attestation(
    record_path: Path,
    artifacts_dir: Path,
    pubkeys_dir: Path,
    trusted_keys_path: Path,
    state_file: Path,
    manifests_dir: Path,
    min_quorum: int,
    max_ttl_minutes: int = DEFAULT_MAX_TTL_MIN,
    init_state: bool = False,
    now_utc: datetime = None,
) -> tuple:
    if min_quorum < 2:
        raise ValueError(f"min_quorum must be >= 2 (got {min_quorum})")
    if max_ttl_minutes < 1 or max_ttl_minutes > 60:
        raise ValueError(f"max_ttl_minutes must be in [1, 60] (got {max_ttl_minutes})")

    record = _load_yaml_strict(record_path.read_text(encoding="utf-8"))
    if not isinstance(record, dict):
        raise ValueError("Attestation YAML must be a mapping.")

    ring = record.get("ring")
    if not isinstance(ring, str) or not ring.strip():
        raise ValueError("Attestation missing 'ring'.")
    ring = ring.strip()
    if ring not in KNOWN_RINGS:
        ring = RING_ALIASES.get(ring.lower(), ring)
    if ring not in KNOWN_RINGS:
        raise ValueError(f"Unknown ring {ring!r}")

    target_epoch = record.get("target_epoch", "")
    if target_epoch not in LEGAL_EPOCHS:
        raise ValueError(f"Illegal target_epoch: {target_epoch!r}")

    # state_file: fail-closed missing (no disk write before sig verify)
    if not state_file.is_file():
        if not init_state:
            raise ValueError(
                f"state_file {state_file} does not exist; pass --init-state to bootstrap "
                "a new environment (one-time)."
            )
        last_seq = 0
    elif init_state:
        raise ValueError(f"--init-state refused: state_file {state_file} already exists")
    else:
        last_seq = _read_last_seq(state_file)

    seq = record.get("cutover_seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        raise ValueError(f"cutover_seq must be a positive integer (got {seq!r})")
    if seq <= last_seq:
        raise ValueError(f"Replay detected: cutover_seq={seq} <= last_seq={last_seq}")

    # expires_at: required, tz-aware, and within max TTL
    exp_raw = record.get("expires_at")
    if not isinstance(exp_raw, str) or not exp_raw.strip():
        raise ValueError("expires_at is required.")
    try:
        exp_dt = datetime.fromisoformat(exp_raw.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid expires_at {exp_raw!r}: {exc}") from exc
    if exp_dt.tzinfo is None:
        raise ValueError(f"expires_at must be tz-aware: {exp_raw!r}")
    now = now_utc if now_utc is not None else datetime.now(timezone.utc)
    if now > exp_dt:
        raise ValueError(f"Attestation expired at {exp_raw!r}")
    if exp_dt - now > timedelta(minutes=max_ttl_minutes):
        raise ValueError(
            f"expires_at too far in the future: {exp_raw!r} exceeds {max_ttl_minutes}m cap"
        )

    # manifests_sha384 binding
    signed_mhash = record.get("manifests_sha384")
    if not isinstance(signed_mhash, str) or not HEX_SHA384_RE.fullmatch(signed_mhash):
        raise ValueError("manifests_sha384 is required (96 lowercase hex chars).")
    actual_mhash = manifests_sha384(manifests_dir)
    if actual_mhash != signed_mhash:
        raise ValueError(
            f"manifests_sha384 mismatch: signed={signed_mhash}, on-disk={actual_mhash}"
        )

    # degraded_or_look fail-closed BEFORE crypto
    if "degraded_or_look" not in record:
        raise ValueError("degraded_or_look is required (explicit [] means no degradation).")
    degraded = record["degraded_or_look"]
    if not isinstance(degraded, list):
        raise ValueError("degraded_or_look must be a list.")
    if ring in INNER_RINGS and degraded:
        raise ValueError(f"Inner ring {ring} cannot cut over with degraded_or_look={degraded}")

    # checks
    checks = record.get("checks", [])
    if not checks:
        raise ValueError("Attestation contains zero checks.")
    seen = set()
    for chk in checks:
        if not isinstance(chk, dict):
            raise ValueError(f"Malformed check: {chk!r}")
        cid = chk.get("id")
        if not isinstance(cid, str) or not cid.strip():
            raise ValueError(f"Check without id: {chk!r}")
        if cid in seen:
            raise ValueError(f"Duplicate check id {cid!r}")
        seen.add(cid)
        if chk.get("status") != "PASS":
            raise ValueError(f"Check {cid} did not PASS (status={chk.get('status')!r})")
        tag = chk.get("tag")
        if tag not in ALLOWED_TAGS:
            raise ValueError(f"Check {cid} illegal tag {tag!r}; allowed {sorted(ALLOWED_TAGS)}")
        if tag == "[run]":
            rel = chk.get("artifact_file")
            exp_h = chk.get("artifact_sha384", "")
            if not isinstance(rel, str) or not rel or not exp_h:
                raise ValueError(f"[run] check {cid} missing artifact_file or artifact_sha384")
            root = artifacts_dir.resolve()
            ap = (root / rel).resolve()
            if root not in ap.parents:
                raise ValueError(f"Check {cid} artifact escapes artifacts_dir")
            if not ap.is_file():
                raise ValueError(f"Artifact not found: {ap}")
            act = sha384_file(ap)
            if act != exp_h:
                raise ValueError(f"SHA-384 mismatch on {cid}: expected {exp_h}, got {act}")
    if not any(c.get("tag") == "[run]" for c in checks):
        raise ValueError("Attestation carries no [run] evidence.")

    # signatures (ML-DSA-87 only)
    trusted = _load_trusted_keys(trusted_keys_path)
    sigs = record.get("quorum_signatures", [])
    if not isinstance(sigs, list):
        raise ValueError("quorum_signatures must be a list.")
    verified = set()
    payload = canonical_payload_bytes(record)
    if sigs:
        oqs = load_oqs()
        with oqs.Signature(REQUIRED_SIG_ALG) as verifier:
            for entry in sigs:
                if not isinstance(entry, dict):
                    raise ValueError(f"Malformed sig entry: {entry!r}")
                approver = entry.get("approver", "")
                alg = entry.get("alg", "")
                sig_b64 = entry.get("sig_b64", "")
                if not isinstance(approver, str) or not APPROVER_RE.fullmatch(approver):
                    raise ValueError(f"Illegal approver name {approver!r} (allowed: [A-Za-z0-9_-]+)")
                if alg != REQUIRED_SIG_ALG:
                    raise ValueError(f"Approver {approver} unsupported alg {alg!r} (required: {REQUIRED_SIG_ALG})")
                if approver in verified:
                    raise ValueError(f"Duplicate signature from {approver}")
                if approver not in trusted:
                    raise ValueError(f"Approver {approver} not in pinned trusted_keys")
                pk_path = pubkeys_dir / f"{approver}.mldsa87.pub"
                if not pk_path.is_file():
                    raise ValueError(f"Trusted pubkey missing for {approver}")
                actual_pk = sha384_file(pk_path)
                if actual_pk != trusted[approver]:
                    raise ValueError(f"pubkey SHA-384 mismatch for {approver}")
                if not verifier.verify(payload, base64.b64decode(sig_b64, validate=True), pk_path.read_bytes()):
                    raise ValueError(f"Invalid {REQUIRED_SIG_ALG} signature for {approver}")
                verified.add(approver)
    if len(verified) < min_quorum:
        raise ValueError(f"Quorum not met: {len(verified)} verified, {min_quorum} required")

    if init_state and not state_file.is_file():
        state_file.write_text(json.dumps({"last_seq": 0}) + "\n", encoding="utf-8")

    return target_epoch, seq


def main() -> int:
    ap = argparse.ArgumentParser(description="Fail-closed DFIR ring cutover gate (v12, ML-DSA-87 + SHA-384).")
    ap.add_argument("--record", required=True, type=Path)
    ap.add_argument("--artifacts-dir", required=True, type=Path)
    ap.add_argument("--pubkeys-dir", required=True, type=Path)
    ap.add_argument("--trusted-keys", required=True, type=Path)
    ap.add_argument("--state-file", required=True, type=Path)
    ap.add_argument("--manifests-dir", required=True, type=Path)
    ap.add_argument("--epoch-flip-script", default=None, type=Path)
    ap.add_argument("--min-quorum", default=2, type=int)
    ap.add_argument("--max-ttl-minutes", default=DEFAULT_MAX_TTL_MIN, type=int)
    ap.add_argument("--init-state", action="store_true")
    ap.add_argument("--execute", action="store_true")
    args = ap.parse_args()

    repo = Path(__file__).resolve().parent.parent
    flip_script = args.epoch_flip_script or (repo / "scripts" / "epoch-flip.sh")

    # Hold exclusive lock across verify -> validate -> seq-consume -> epoch-flip
    lock_path = args.state_file.with_suffix(".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "w", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            try:
                epoch, seq = verify_attestation(
                    args.record, args.artifacts_dir, args.pubkeys_dir,
                    args.trusted_keys, args.state_file, args.manifests_dir,
                    args.min_quorum, args.max_ttl_minutes, args.init_state,
                )
            except Exception as exc:
                print(f"GATE BLOCKED: {exc}", file=sys.stderr)
                return 1

            print(f"ATTESTATION VERIFIED: epoch={epoch} seq={seq} alg={REQUIRED_SIG_ALG}")

            val = subprocess.run(["bash", str(repo / "scripts" / "validate-cnp.sh"), str(args.manifests_dir)])
            if val.returncode != 0:
                print("GATE BLOCKED: validate-cnp.sh failed.", file=sys.stderr)
                return 2

            if not args.execute:
                print("DRY-RUN COMPLETE: pass --execute to invoke epoch-flip.sh.")
                return 0

            # Consume cutover_seq BEFORE invoking epoch-flip.sh (under exclusive flock):
            # prevents concurrent double-flip AND prevents replay after a barrier timeout.
            _write_seq_unlocked(args.state_file, seq)

            flip = subprocess.run(["bash", str(flip_script), epoch])
            if flip.returncode != 0:
                print(
                    f"WARNING: epoch-flip.sh exited {flip.returncode}; cutover_seq={seq} "
                    "has been consumed (non-replayable). Inspect r2/r0 r4-edge policies before issuing a new seq.",
                    file=sys.stderr,
                )
                return flip.returncode
            return 0
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


if __name__ == "__main__":
    sys.exit(main())
