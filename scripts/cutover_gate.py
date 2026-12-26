#!/usr/bin/env python3
"""
cutover_gate.py -- v12.6 fail-closed DFIR ring cutover gate.
ASD ISM (post-2030) & NSA CNSA 2.0 aligned: ML-DSA-87 + SHA-384.
Holds exclusive flock across private snapshot (manifests, scripts) -> verify -> validate -> seq-consume -> epoch-flip.
"""
import os
import sys

# Python looks for imports next to this file first. Nobody has signed, say, a yaml.py that lies there.
sys.path[:] = [p for p in sys.path if p != os.path.dirname(os.path.realpath(__file__))]

import argparse
import atexit
import stat
import base64
import contextlib
import fcntl
import hashlib
import json
import re
import signal
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

INNER_RINGS = {"R0-identity", "R1-store-ot", "R2-inventory", "R3-pii"}
KNOWN_RINGS = INNER_RINGS | {"R4-edge"}
RING_ALIASES = {}
for _r in KNOWN_RINGS:
    RING_ALIASES[_r.lower()] = _r
    RING_ALIASES["ring" + _r[1:].lower()] = _r
SCHEMA_VERSION = 1  # of the signed record; a change to its fields, or to what they mean, needs a new number
LEGAL_EPOCHS = {"t", "t-plus-1"}
ALLOWED_TAGS = {"[run]", "[manual]"}
APPROVER_RE = re.compile(r"^[A-Za-z0-9_-]+$")
HEX_SHA384_RE = re.compile(r"^[0-9a-f]{96}$")
DEFAULT_MAX_TTL_MIN = 15
REQUIRED_SIG_ALG = "ML-DSA-87"
SCRIPTS = ("cutover_gate.py", "epoch-flip.sh", "validate-cnp.sh")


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


def _read_regular_nofollow(path: Path) -> bytes:
    # O_NONBLOCK: opening a FIFO must fail the S_ISREG check below, not hang while the lock is held.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"Cannot open regular file without following symlinks ({path}): {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Non-regular file rejected: {path}")
        chunks = []
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def sha384_file(path: Path) -> str:
    return hashlib.sha384(_read_regular_nofollow(path)).hexdigest()


def manifests_sha384(root: Path) -> str:
    """Deterministic SHA-384 over flat *.yaml under root; rejects dotfiles, symlinks, subdirs, non-yaml."""
    files = []
    for p in sorted(root.iterdir()):
        if p.is_symlink() or p.is_dir() or not p.is_file():
            raise ValueError(f"Non-regular entry not allowed in manifests_dir: {p.name}")
        if p.name.startswith(".") or not p.name.endswith(".yaml"):
            raise ValueError(f"Unexpected file in manifests_dir: {p.name}")
        files.append(p)
    if not files:
        raise ValueError(f"No *.yaml manifests found under {root}")
    h = hashlib.sha384()
    for p in files:
        h.update(p.name.encode("utf-8"))
        h.update(b"\x00")
        h.update(_read_regular_nofollow(p))
        h.update(b"\x00")
    return h.hexdigest()


def scripts_sha384(root: Path) -> dict:
    """SHA-384 of each script that takes part in a cutover, as listed in SHA384SUMS."""
    return {name: sha384_file(root / name) for name in SCRIPTS}


def _extract_manifests_epoch(root: Path) -> str:
    """Read the r4-edge ingress epoch from r0-identity.yaml and r2-inventory.yaml; fail closed if missing or mismatched."""
    found = {}
    for fname, pol_name in (("r0-identity.yaml", "r0-allow-r4-edge"), ("r2-inventory.yaml", "r2-allow-r4-edge")):
        p = root / fname
        if not p.is_file():
            raise ValueError(f"Missing required manifest for epoch binding: {fname}")
        for doc in yaml.load_all(_read_regular_nofollow(p).decode("utf-8"), Loader=_StrictLoader):
            if isinstance(doc, dict) and doc.get("kind") == "CiliumNetworkPolicy" and (doc.get("metadata") or {}).get("name") == pol_name:
                try:
                    ep = doc["spec"]["ingress"][0]["fromEndpoints"][0]["matchLabels"]["epoch"]
                except (KeyError, IndexError, TypeError) as exc:
                    raise ValueError(f"Cannot extract epoch from {fname}/{pol_name}: {exc}") from exc
                found[pol_name] = ep
    if set(found.keys()) != {"r0-allow-r4-edge", "r2-allow-r4-edge"}:
        raise ValueError(f"Missing r4-edge ingress policies in manifests_dir: {sorted(found.keys())}")
    if len(set(found.values())) != 1:
        raise ValueError(f"Manifests r0/r2 r4-edge policies disagree on epoch: {found}")
    return next(iter(found.values()))


def canonical_payload_bytes(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k != "quorum_signatures"}
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def _say(message: str) -> None:
    """Print to stderr. If that fails (log disk full, reader gone), the exit code still has to be the right one."""
    with contextlib.suppress(OSError):
        print(message, file=sys.stderr)


def _let_go_of_dead_logs() -> None:
    """Python flushes both streams once more when it ends. If it cannot, it exits with 120 instead of our code."""
    for stream in filter(None, (sys.stdout, sys.stderr)):
        try:
            stream.flush()
        except OSError:
            os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())


def _outlast_the_flip():
    """From here on, a closed terminal, Ctrl-C or kill no longer ends the gate: it has to say how the flip ended.

    What this returns takes that back. The flip script's process calls it, because the script may stop until its first patch.
    """
    before = {sig: signal.signal(sig, signal.SIG_IGN) for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM)}
    return lambda: [signal.signal(sig, handler) for sig, handler in before.items()]


def load_oqs():
    try:
        import oqs
    except ImportError:
        _say("FATAL: liboqs-python (oqs) required for ML-DSA-87.")
        sys.exit(10)
    return oqs


def _read_last_seq(state_file: Path) -> int:
    data = json.loads(_read_regular_nofollow(state_file).decode("utf-8"))
    v = data.get("last_seq") if isinstance(data, dict) else None
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise ValueError(f"Corrupted state file {state_file}: last_seq missing or not int")
    return v


def _nofollow(path, flags):
    """Opener for open(): refuses a symlink. Writing through one would empty the file it points to."""
    return os.open(path, flags | os.O_NOFOLLOW, 0o666)


def _write_seq_unlocked(state_file: Path, seq: int) -> None:
    """Atomic fsync+replace write; caller must hold exclusive flock on state_file.lock."""
    last = _read_last_seq(state_file)
    if seq <= last:
        raise ValueError(f"Replay detected: cutover_seq={seq} <= last_seq={last}")
    tmp = state_file.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8", opener=_nofollow) as tf:
        tf.write(json.dumps({"last_seq": seq}) + "\n")
        tf.flush()
        os.fsync(tf.fileno())
    tmp.replace(state_file)


def _advance_state_atomic(state_file: Path, seq: int) -> None:
    lock_path = state_file.with_suffix(".lock")
    with open(lock_path, "w", encoding="utf-8", opener=_nofollow) as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            _write_seq_unlocked(state_file, seq)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def _load_trusted_keys(p: Path) -> dict:
    if not p.is_file():
        raise ValueError(f"Trusted key manifest not found: {p}")
    data = json.loads(_read_regular_nofollow(p).decode("utf-8"))
    if not isinstance(data, dict) or not data:
        raise ValueError("trusted_keys must be a non-empty approver->sha384 object")
    seen_hashes = {}
    for approver, digest in data.items():
        if not isinstance(digest, str) or not HEX_SHA384_RE.fullmatch(digest):
            raise ValueError(f"Invalid SHA-384 digest in trusted_keys for {approver!r}")
        if digest in seen_hashes:
            raise ValueError(
                f"Duplicate public key hash in trusted_keys: {approver!r} shares key with {seen_hashes[digest]!r}"
            )
        seen_hashes[digest] = approver
    return data


def _snapshot_manifests(src: Path, dst: Path) -> None:
    """Copy flat regular *.yaml manifests into a private 0700 directory (eliminates TOCTOU)."""
    dst.mkdir(mode=0o700, parents=True, exist_ok=True)
    for p in sorted(src.iterdir()):
        if p.is_symlink() or p.is_dir() or not p.is_file():
            raise ValueError(f"Non-regular entry not allowed in manifests_dir: {p.name}")
        if p.name.startswith(".") or not p.name.endswith(".yaml"):
            raise ValueError(f"Unexpected file in manifests_dir: {p.name}")
        (dst / p.name).write_bytes(_read_regular_nofollow(p))


def _snapshot_scripts(src: Path, dst: Path) -> None:
    """Likewise the scripts: bash reads a script while running it, so a change would take effect even then."""
    dst.mkdir(mode=0o700)
    for name in SCRIPTS:
        (dst / name).write_bytes(_read_regular_nofollow(src / name))


def verify_attestation(
    record_path: Path,
    artifacts_dir: Path,
    pubkeys_dir: Path,
    trusted_keys_path: Path,
    state_file: Path,
    manifests_dir: Path,
    scripts_dir: Path,
    min_quorum: int,
    max_ttl_minutes: int = DEFAULT_MAX_TTL_MIN,
    init_state: bool = False,
    now_utc: datetime = None,
) -> tuple:
    if min_quorum < 2:
        raise ValueError(f"min_quorum must be >= 2 (got {min_quorum})")
    if max_ttl_minutes < 1 or max_ttl_minutes > 60:
        raise ValueError(f"max_ttl_minutes must be in [1, 60] (got {max_ttl_minutes})")

    record = _load_yaml_strict(_read_regular_nofollow(record_path).decode("utf-8"))
    if not isinstance(record, dict):
        raise ValueError("Attestation YAML must be a mapping.")

    version = record.get("schemaVersion")
    if type(version) is not int or version != SCHEMA_VERSION:  # to Python, true and 1.0 are equal to 1
        raise ValueError(f"schemaVersion must be {SCHEMA_VERSION} (got {version!r})")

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

    signed_mhash = record.get("manifests_sha384")
    if not isinstance(signed_mhash, str) or not HEX_SHA384_RE.fullmatch(signed_mhash):
        raise ValueError("manifests_sha384 is required (96 lowercase hex chars).")
    actual_mhash = manifests_sha384(manifests_dir)
    if actual_mhash != signed_mhash:
        raise ValueError(
            f"manifests_sha384 mismatch: signed={signed_mhash}, on-disk={actual_mhash}"
        )

    signed_scripts, actual_scripts = record.get("scripts_sha384"), scripts_sha384(scripts_dir)
    if actual_scripts != signed_scripts:
        raise ValueError(f"scripts_sha384 mismatch: signed={signed_scripts}, on-disk={actual_scripts}")

    # Unconditional degraded_or_look block (epoch-flip.sh always patches R0 and R2)
    if "degraded_or_look" not in record:
        raise ValueError("degraded_or_look is required (explicit [] means no degradation).")
    degraded = record["degraded_or_look"]
    if not isinstance(degraded, list):
        raise ValueError("degraded_or_look must be a list.")
    if degraded:
        raise ValueError(f"Ring {ring} cannot cut over with degraded_or_look={degraded}")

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

    trusted = _load_trusted_keys(trusted_keys_path)
    sigs = record.get("quorum_signatures", [])
    if not isinstance(sigs, list):
        raise ValueError("quorum_signatures must be a list.")
    verified_approvers = set()
    verified_key_hashes = set()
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
                if approver in verified_approvers:
                    raise ValueError(f"Duplicate signature from {approver}")
                if approver not in trusted:
                    raise ValueError(f"Approver {approver} not in pinned trusted_keys")
                pk_path = pubkeys_dir / f"{approver}.mldsa87.pub"
                if not pk_path.is_file():
                    raise ValueError(f"Trusted pubkey missing for {approver}")
                pk_bytes = _read_regular_nofollow(pk_path)

                actual_pk = hashlib.sha384(pk_bytes).hexdigest()
                if actual_pk != trusted[approver]:
                    raise ValueError(f"pubkey SHA-384 mismatch for {approver}")
                if actual_pk in verified_key_hashes:
                    raise ValueError(f"Duplicate public key hash used by {approver}")
                if not verifier.verify(payload, base64.b64decode(sig_b64, validate=True), pk_bytes):
                    raise ValueError(f"Invalid {REQUIRED_SIG_ALG} signature for {approver}")
                verified_approvers.add(approver)
                verified_key_hashes.add(actual_pk)
    if len(verified_key_hashes) < min_quorum:
        raise ValueError(f"Quorum not met: {len(verified_key_hashes)} verified, {min_quorum} required")

    # Bind signed target_epoch to the signed manifests' r4-edge epoch
    manifests_epoch = _extract_manifests_epoch(manifests_dir)
    if manifests_epoch != target_epoch:
        raise ValueError(
            f"target_epoch mismatch with signed manifests: target_epoch={target_epoch!r}, manifests_epoch={manifests_epoch!r}"
        )

    if init_state and not state_file.is_file():
        with open(state_file, "w", encoding="utf-8", opener=_nofollow) as sf:
            sf.write(json.dumps({"last_seq": 0}) + "\n")

    return target_epoch, seq


def _post_consume_exit(flip_returncode: int) -> int:
    """Exit code once cutover_seq is consumed: 0, or 21..255 for any flip failure.

    subprocess reports death by signal N as -N, and the OS truncates exit codes to 8 bits, so a
    plain `20 + returncode` could come out as 0, 1 or 2. Signals are mapped to 128+N as in bash.
    Modelled by `gateExit` in formal/RingCutover/GateStateMachine.lean.
    """
    if flip_returncode == 0:
        return 0
    code = flip_returncode if flip_returncode > 0 else 128 - flip_returncode
    return min(20 + code, 255)


def run_cli(argv=None, _scripts_dir: Path = None, _require_cluster: bool = None) -> int:
    ap = argparse.ArgumentParser(description="Fail-closed DFIR ring cutover gate (v12.6, ML-DSA-87 + SHA-384).")
    ap.add_argument("--record", required=True, type=Path)
    ap.add_argument("--artifacts-dir", required=True, type=Path)
    ap.add_argument("--pubkeys-dir", required=True, type=Path)
    ap.add_argument("--trusted-keys", required=True, type=Path)
    ap.add_argument("--state-file", required=True, type=Path)
    ap.add_argument("--manifests-dir", required=True, type=Path)
    ap.add_argument("--min-quorum", default=2, type=int)
    ap.add_argument("--max-ttl-minutes", default=DEFAULT_MAX_TTL_MIN, type=int)
    ap.add_argument("--init-state", action="store_true")
    ap.add_argument("--execute", action="store_true")
    args = ap.parse_args(argv)

    scripts_dir = _scripts_dir or Path(__file__).resolve().parent
    req_cluster = args.execute if _require_cluster is None else _require_cluster

    lock_path = args.state_file.with_suffix(".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        lock = open(lock_path, "w", encoding="utf-8", opener=_nofollow)
    except OSError as exc:
        _say(f"GATE BLOCKED: {exc}")
        return 1
    with lock as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            # A snapshot that cannot be deleted must not hide how the flip ended.
            with tempfile.TemporaryDirectory(prefix="cutover-", ignore_cleanup_errors=True) as snap_root:
                snap_dir = Path(snap_root) / "manifests"
                snap_scripts = Path(snap_root) / "scripts"
                try:
                    _snapshot_manifests(args.manifests_dir, snap_dir)
                    _snapshot_scripts(scripts_dir, snap_scripts)
                    now = datetime.now(timezone.utc)
                    epoch, seq = verify_attestation(
                        args.record, args.artifacts_dir, args.pubkeys_dir,
                        args.trusted_keys, args.state_file, snap_dir, snap_scripts,
                        args.min_quorum, args.max_ttl_minutes, args.init_state, now,
                    )
                    last_seq = _read_last_seq(args.state_file)
                except Exception as exc:
                    _say(f"GATE BLOCKED: {exc}")
                    return 1

                val_cmd = ["bash", str(snap_scripts / "validate-cnp.sh")]
                if req_cluster:
                    val_cmd.append("--require-cluster")
                val_cmd.append(str(snap_dir))
                val = subprocess.run(val_cmd)
                if val.returncode != 0:
                    _say("GATE BLOCKED: validate-cnp.sh failed.")
                    return 2

                try:
                    # What formal/check_decision.py needs to know besides the files that the gate has read.
                    # Flushed, so that a full log disk stops the gate here, before anything has changed.
                    print(f"ATTESTATION VERIFIED: epoch={epoch} seq={seq} alg={REQUIRED_SIG_ALG} last_seq={last_seq} "
                          f"now={now.isoformat()} min_quorum={args.min_quorum} max_ttl_minutes={args.max_ttl_minutes}",
                          flush=True)
                    if not args.execute:
                        print("DRY-RUN COMPLETE: pass --execute to invoke epoch-flip.sh.")
                        return 0
                    _write_seq_unlocked(args.state_file, seq)
                except (OSError, ValueError) as exc:
                    _say(f"GATE BLOCKED: cutover_seq={seq} not consumed, nothing flipped: {exc}")
                    return 1

                try:
                    flip = subprocess.run(["bash", str(snap_scripts / "epoch-flip.sh"), epoch, str(snap_dir)],
                                          preexec_fn=_outlast_the_flip()).returncode
                except OSError as exc:
                    _say(f"ERROR: could not start epoch-flip.sh: {exc}")
                    flip = 1
                code = _post_consume_exit(flip)
                if code != 0:
                    _say(f"WARNING: epoch-flip.sh exited {flip} (gate exit {code}); cutover_seq={seq} has been consumed "
                         "(non-replayable). Inspect r2/r0 r4-edge policies before issuing a new seq.")
                return code
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def main() -> int:
    atexit.register(_let_go_of_dead_logs)
    return run_cli()


if __name__ == "__main__":
    sys.exit(main())
