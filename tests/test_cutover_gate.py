import base64, os, copy, hashlib, importlib.util, json, re, shutil, signal, subprocess, sys, textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest, yaml

REPO = Path(__file__).resolve().parents[1]
GATE = REPO / "scripts" / "cutover_gate.py"
MANIFESTS = REPO / "manifests"
SCRIPTS = REPO / "scripts"
RINGS = ["r0-identity", "r1-store-ot", "r2-inventory", "r3-pii", "r4-edge"]
NAMESPACES = ["ring" + ring[1:] for ring in RINGS]
LEVELS = {ring: "baseline" if ring == "r0-identity" else "restricted" for ring in RINGS}
ENFORCE = "pod-security.kubernetes.io/enforce"
GUARDS = (
    "ring-label-integrity-guard", "ring-secret-guard", "ring-capability-guard", "ring-image-guard", "ring-relabel-guard",
    "ring-pod-volume-guard", "ring-claim-guard", "ring-volume-guard")
(POD_GUARD, SECRET_GUARD, CAPABILITY_GUARD, IMAGE_GUARD, RELABEL_GUARD, POD_VOLUME_GUARD, CLAIM_GUARD,
 VOLUME_GUARD) = GUARDS

_spec = importlib.util.spec_from_file_location("cutover_gate", GATE)
gate = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(gate)

try:
    import oqs; HAVE_OQS = True
except ImportError:
    HAVE_OQS = False

needs_oqs = pytest.mark.skipif(not HAVE_OQS, reason="liboqs-python not installed")
needs_yq  = pytest.mark.skipif(shutil.which("yq") is None, reason="yq v4 not installed")


def documented(document, heading):
    """What one of our documents says under a heading."""
    return (REPO / document).read_text(encoding="utf-8").split(f"\n## {heading}\n")[1].split("\n## ")[0]


def commands(document, heading):
    """The commands there, block by block."""
    return re.findall(r"^ *```bash\n(.*?)^ *```", documented(document, heading), re.M | re.S)


def sha384_text(s): return hashlib.sha384(s.encode()).hexdigest()
def future_utc(m=10):
    return (datetime.now(timezone.utc) + timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%SZ")


def base_record(man_dir: Path):
    return {
        "schemaVersion": 1,
        "ring": "R2-inventory",
        "target_epoch": "t-plus-1",
        "cutover_seq": 1,
        "expires_at": future_utc(10),
        "manifests_sha384": gate.manifests_sha384(man_dir),
        "scripts_sha384": gate.scripts_sha384(SCRIPTS),
        "degraded_or_look": [],
        "checks": [{
            "id": "cnp-validate", "tag": "[run]", "status": "PASS",
            "artifact_file": "cnp_validate.txt",
            "artifact_sha384": sha384_text("PASS: all CNP invariants verified.\n"),
        }],
        "quorum_signatures": [],
    }


@pytest.fixture
def world(tmp_path):
    art = tmp_path / "artifacts"; art.mkdir()
    (art / "cnp_validate.txt").write_text("PASS: all CNP invariants verified.\n")
    (tmp_path / "trusted_keys.json").write_text(json.dumps({"placeholder": "0"*96}))
    (tmp_path / "state.json").write_text(json.dumps({"last_seq": 0}))
    man = tmp_path / "manifests"; shutil.copytree(MANIFESTS, man)
    return tmp_path, man


def write_record(tmp_path, record):
    p = tmp_path / "attestation.yaml"
    p.write_text(yaml.safe_dump(record, sort_keys=False))
    return p


def run(world, record, min_quorum=2, init_state=False, max_ttl=15):
    tmp, man = world
    return gate.verify_attestation(
        write_record(tmp, record), tmp/"artifacts", tmp/"pubkeys",
        tmp/"trusted_keys.json", tmp/"state.json", man, SCRIPTS,
        min_quorum, max_ttl, init_state,
    )


def blocked(world, record, reason, **kw):
    with pytest.raises(ValueError, match=reason):
        run(world, copy.deepcopy(record), **kw)


# ---------- Tier A: pre-crypto, anti-replay, TTL, YAML strictness ----------

def test_degraded_inner_ring_blocked(world):
    rec = base_record(world[1]); rec["degraded_or_look"] = ["lag"]
    blocked(world, rec, "degraded_or_look")

def test_degraded_r3_blocked(world):
    rec = base_record(world[1]); rec["ring"] = "R3-pii"; rec["degraded_or_look"] = ["x"]
    blocked(world, rec, "degraded_or_look")

def test_missing_schema_version_blocked(world):
    """Every record that was made for v12.4 or earlier."""
    rec = base_record(world[1]); del rec["schemaVersion"]
    blocked(world, rec, r"schemaVersion must be 1 \(got None\)")

def test_missing_ring_blocked(world):
    rec = base_record(world[1]); del rec["ring"]
    blocked(world, rec, "ring")

def test_lowercase_ring_alias_still_gated(world):
    rec = base_record(world[1]); rec["ring"] = "ring2-inventory"
    rec["degraded_or_look"] = ["x"]
    blocked(world, rec, "degraded_or_look")

def test_missing_seq_blocked(world):
    rec = base_record(world[1]); del rec["cutover_seq"]
    blocked(world, rec, "cutover_seq")

def test_replayed_seq_blocked(world):
    (world[0]/"state.json").write_text(json.dumps({"last_seq": 5}))
    rec = base_record(world[1]); rec["cutover_seq"] = 5
    blocked(world, rec, "Replay detected")

def test_advance_state_atomic_and_replay_rejection(world):
    sf = world[0] / "state.json"
    gate._advance_state_atomic(sf, 3)
    assert json.loads(sf.read_text()) == {"last_seq": 3}
    with pytest.raises(ValueError, match="Replay detected"):
        gate._advance_state_atomic(sf, 3)
    with pytest.raises(ValueError, match="Replay detected"):
        gate._advance_state_atomic(sf, 2)

def test_missing_expires_at_blocked(world):
    rec = base_record(world[1]); del rec["expires_at"]
    blocked(world, rec, "expires_at")

def test_expired_blocked(world):
    rec = base_record(world[1]); rec["expires_at"] = "2020-01-01T00:00:00Z"
    blocked(world, rec, "expired")

def test_ttl_too_far_blocked(world):
    rec = base_record(world[1]); rec["expires_at"] = "2099-12-31T23:59:59Z"
    blocked(world, rec, "exceeds")

def test_ttl_cap_configurable(world):
    # Non-default max_ttl=5 with a 10m expiry fails if 15m were hardcoded
    rec = base_record(world[1]); rec["expires_at"] = future_utc(10)
    blocked(world, rec, "exceeds 5m cap", max_ttl=5)

def test_missing_degraded_blocked(world):
    rec = base_record(world[1]); del rec["degraded_or_look"]
    blocked(world, rec, "degraded_or_look")

def test_null_degraded_blocked(world):
    rec = base_record(world[1]); rec["degraded_or_look"] = None
    blocked(world, rec, "degraded_or_look")

def test_missing_tag_blocked(world):
    rec = base_record(world[1]); del rec["checks"][0]["tag"]
    blocked(world, rec, "tag")

def test_missing_artifact_file_blocked(world):
    rec = base_record(world[1]); del rec["checks"][0]["artifact_file"]
    blocked(world, rec, "artifact_file")

def test_artifact_hash_mismatch_blocked(world):
    rec = base_record(world[1]); rec["checks"][0]["artifact_sha384"] = sha384_text("x")
    blocked(world, rec, "SHA-384 mismatch")

def test_artifact_traversal_blocked(world):
    tmp, _ = world
    outside = tmp / "outside"; outside.mkdir()
    (outside / "hostname").write_text("attacker\n")
    rec = base_record(world[1])
    rec["checks"][0]["artifact_file"] = "../outside/hostname"
    rec["checks"][0]["artifact_sha384"] = sha384_text("attacker\n")
    blocked(world, rec, "escapes")

def test_zero_checks_blocked(world):
    rec = base_record(world[1]); rec["checks"] = []
    blocked(world, rec, "zero checks")

def test_illegal_epoch_blocked(world):
    rec = base_record(world[1]); rec["target_epoch"] = "t-plus-2"
    blocked(world, rec, "target_epoch")

def test_failing_status_blocked(world):
    rec = base_record(world[1]); rec["checks"][0]["status"] = "FAIL"
    blocked(world, rec, "did not PASS")

def test_quorum_below_two_blocked(world):
    rec = base_record(world[1])
    with pytest.raises(ValueError, match="min_quorum"):
        run(world, rec, min_quorum=1)

def _check(**fields):
    return {"checks": [{"id": "c", "tag": "[run]", "status": "PASS", "artifact_file": "cnp_validate.txt",
                        "artifact_sha384": "0" * 96, **fields}]}

@pytest.mark.parametrize("edit, reason", [
    *[({"schemaVersion": other}, "schemaVersion must be 1") for other in (None, 0, 2, True, 1.0, "1")],
    ({"ring": " "}, "missing 'ring'"),
    ({"cutover_seq": True}, "positive integer"),
    ({"expires_at": " "}, "expires_at is required"),
    ({"expires_at": "soon"}, "Invalid expires_at"),
    ({"expires_at": "2099-01-01T00:00:00"}, "tz-aware"),
    ({"manifests_sha384": "AB" * 48}, "96 lowercase hex"),
    ({"checks": ["PASS"]}, "Malformed check"),
    (_check(id=None), "without id"),
    (_check(id=" "), "without id"),
    (_check(artifact_file=None), "missing artifact_file"),
    (_check(artifact_file=""), "missing artifact_file"),
    (_check(artifact_sha384=""), "missing artifact_file or artifact_sha384"),
    (_check(artifact_file="nope.txt"), "Artifact not found"),
], ids=str)
def test_malformed_record_blocked(world, edit, reason):
    blocked(world, {**base_record(world[1]), **edit}, reason)

@pytest.mark.parametrize("state", [[], {}, {"last_seq": True}, {"last_seq": "0"}, {"last_seq": -1}], ids=str)
def test_corrupted_state_blocked(world, state):
    (world[0]/"state.json").write_text(json.dumps(state))
    blocked(world, base_record(world[1]), "Corrupted state file")

@pytest.mark.parametrize("keys, reason", [
    ([], "non-empty"), ({}, "non-empty"), ({"alice": 1}, "Invalid SHA-384"), ({"alice": "AB" * 48}, "Invalid SHA-384"),
], ids=str)
def test_invalid_trusted_keys_blocked(world, keys, reason):
    (world[0]/"trusted_keys.json").write_text(json.dumps(keys))
    blocked(world, base_record(world[1]), reason)

@pytest.mark.parametrize("old, new, reason", [
    ('epoch: "t-plus-1"', 'epoch: "t"', "disagree on epoch"),
    ('epoch: "t-plus-1"', 'other: "t-plus-1"', "Cannot extract epoch"),
    ("name: r2-allow-r4-edge", "name: other", "Missing r4-edge ingress policies"),
])
def test_unusable_manifest_epoch_blocked(world, old, new, reason):
    p = world[1]/"r2-inventory.yaml"
    assert p.read_text().count(old) == 1
    p.write_text(p.read_text().replace(old, new))
    with pytest.raises(ValueError, match=reason):
        gate._extract_manifests_epoch(world[1])

@pytest.mark.parametrize("entry, reason", [
    ("directory", "Non-regular entry"), ("symlink", "Non-regular entry"),
    (".hidden.yaml", "Unexpected file"), ("notes.txt", "Unexpected file"),
])
@pytest.mark.parametrize("read", ["hash", "snapshot"])
def test_unexpected_manifest_entry_blocked(world, read, entry, reason):
    tmp, man = world
    if entry == "directory":
        (man/"extra.yaml").mkdir()
    elif entry == "symlink":
        (man/"extra.yaml").symlink_to(man/"r4-edge.yaml")
    else:
        (man/entry).write_text("")
    with pytest.raises(ValueError, match=reason):
        if read == "hash":
            gate.manifests_sha384(man)
        else:
            gate._snapshot_manifests(man, tmp/"snapshot")

def test_non_mapping_record_blocked(world):
    tmp, man = world
    p = tmp / "attestation.yaml"; p.write_text("- a\n- b\n")
    with pytest.raises(ValueError, match="mapping"):
        gate.verify_attestation(p, tmp/"artifacts", tmp/"pubkeys",
            tmp/"trusted_keys.json", tmp/"state.json", man, SCRIPTS, 2)

def test_clean_record_reaches_quorum(world):
    rec = base_record(world[1])
    blocked(world, rec, "Quorum not met: 0 verified")

def test_gate_importable_without_oqs():
    # Genuinely block oqs in a fresh subprocess even when liboqs-python is installed
    code = (
        "import importlib.util, sys; "
        "sys.modules['oqs'] = None; "
        f"s = importlib.util.spec_from_file_location('cg', {str(GATE)!r}); "
        "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
        "assert m.REQUIRED_SIG_ALG == 'ML-DSA-87'; "
        "assert m.DEFAULT_MAX_TTL_MIN == 15"
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr

def test_missing_state_file_without_init_blocked(world):
    tmp, _ = world
    (tmp / "state.json").unlink()
    rec = base_record(world[1])
    blocked(world, rec, "--init-state")

def test_unsigned_init_state_does_not_create_file(world):
    tmp, _ = world
    (tmp / "state.json").unlink()
    rec = base_record(world[1])
    with pytest.raises(ValueError, match="Quorum not met"):
        run(world, rec, init_state=True)
    assert not (tmp / "state.json").exists()

def test_init_state_refused_when_exists(world):
    rec = base_record(world[1])
    blocked(world, rec, "already exists", init_state=True)

def test_manifests_hash_mismatch_blocked(world):
    tmp, man = world
    (man / "r4-edge.yaml").write_text((man / "r4-edge.yaml").read_text() + "\n# tamper\n")
    rec = base_record(MANIFESTS)
    blocked(world, rec, "manifests_sha384 mismatch")

def test_missing_manifests_hash_blocked(world):
    rec = base_record(world[1]); del rec["manifests_sha384"]
    blocked(world, rec, "manifests_sha384")

_SIGNED = gate.scripts_sha384(SCRIPTS)

@pytest.mark.parametrize("value", [
    pytest.param(None, id="none"), pytest.param(list(_SIGNED.values()), id="list"), pytest.param({}, id="empty"),
    pytest.param({**_SIGNED, "other.sh": "0" * 96}, id="extra"),
    *[pytest.param({**_SIGNED, name: "0" * 96}, id=f"wrong-{name}") for name in _SIGNED],
    *[pytest.param({n: _SIGNED[n] for n in _SIGNED if n != name}, id=f"without-{name}") for name in _SIGNED],
])
def test_wrong_scripts_hash_blocked(world, value):
    blocked(world, {**base_record(world[1]), "scripts_sha384": value}, "scripts_sha384 mismatch")

def test_missing_scripts_hash_blocked(world):
    """v12.3 did not have this field yet."""
    rec = base_record(world[1]); del rec["scripts_sha384"]
    blocked(world, rec, "scripts_sha384 mismatch: signed=None")

def test_duplicate_yaml_key_blocked(world):
    tmp, _ = world
    rec = base_record(world[1])
    body = yaml.safe_dump(rec, sort_keys=False)
    body += "target_epoch: t-plus-1\n"
    p = tmp / "attestation.yaml"; p.write_text(body)
    with pytest.raises(Exception, match="duplicate key"):
        gate.verify_attestation(p, tmp/"artifacts", tmp/"pubkeys",
            tmp/"trusted_keys.json", tmp/"state.json", world[1], SCRIPTS, 2)

def test_nan_in_record_blocked(world):
    rec = base_record(world[1])
    rec["expires_at"] = future_utc(5)
    rec["some_number"] = float("nan")
    blocked(world, rec, "Out of range float values")

def test_non_list_sigs_blocked(world):
    rec = base_record(world[1]); rec["quorum_signatures"] = "not-a-list"
    blocked(world, rec, "must be a list")

# ---------- Tier B: real ML-DSA-87 quorum + key pinning ----------

def _sign(record, approver, keys_dir, trusted_map):
    payload = gate.canonical_payload_bytes(record)
    with oqs.Signature("ML-DSA-87") as s:
        pk = s.generate_keypair(); sig = s.sign(payload)
    keys_dir.mkdir(parents=True, exist_ok=True)
    (keys_dir / f"{approver}.mldsa87.pub").write_bytes(pk)
    trusted_map[approver] = hashlib.sha384(pk).hexdigest()
    return {"approver": approver, "alg": "ML-DSA-87",
            "sig_b64": base64.b64encode(sig).decode("ascii")}


def _sign_all(tmp, rec):
    """Alice and Bob sign the record as it is now, with new keys."""
    trusted = {}
    rec["quorum_signatures"] = [_sign(rec, approver, tmp/"pubkeys", trusted) for approver in ("alice", "bob")]
    (tmp/"trusted_keys.json").write_text(json.dumps(trusted))


@pytest.fixture(autouse=True)
def signals():
    """From the flip to its end, the gate ignores some signals. Inside of pytest, that must end with the test.

    If pytest itself ignores one, for example under nohup, the test must not take that over.
    """
    before = {sig: signal.getsignal(sig) for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM)}
    for sig, handler in before.items():
        if handler == signal.SIG_IGN:
            signal.signal(sig, signal.SIG_DFL)
    yield
    for sig, handler in before.items():
        signal.signal(sig, handler)


@pytest.fixture
def signed(world):
    tmp, man = world
    rec = base_record(man)
    _sign_all(tmp, rec)
    return world, rec


def _copy_scripts(tmp, changes=()):
    """A copy of the scripts, some with another content."""
    scripts = tmp / "scripts"; shutil.copytree(SCRIPTS, scripts)
    for name, content in dict(changes).items():
        (scripts / name).write_text(content)
    return scripts


def _sign_scripts(tmp, rec, changes):
    """The same, but this is what Alice and Bob have signed."""
    scripts = _copy_scripts(tmp, changes)
    rec["scripts_sha384"] = gate.scripts_sha384(scripts)
    _sign_all(tmp, rec)
    return scripts


@needs_oqs
def test_valid_signed_verifies(signed):
    world, rec = signed
    assert run(world, rec) == ("t-plus-1", 1)

@needs_oqs
def test_documented_record_is_complete(world):
    """With real hashes, a new time and real signatures, the gate accepts it."""
    tmp, man = world
    here = ("OPERATIONS.md", "The Signed Record")
    rec, [command] = yaml.safe_load(re.search(r"```yaml\n(.*?)```", documented(*here), re.S)[1]), commands(*here)
    [check], [signature], scripts = rec["checks"], rec["quorum_signatures"], gate.scripts_sha384(SCRIPTS)
    assert rec["scripts_sha384"].keys() == scripts.keys()
    (tmp / "artifacts" / check["artifact_file"]).write_text("x")
    check["artifact_sha384"] = sha384_text("x")
    rec |= {"expires_at": future_utc(), "scripts_sha384": scripts,
            "manifests_sha384": subprocess.check_output(["bash", "-c", command], cwd=man.parent, text=True).split()[0]}
    _sign_all(tmp, rec)
    assert signature.keys() == rec["quorum_signatures"][0].keys()
    assert run(world, rec) == (rec["target_epoch"], rec["cutover_seq"])

@needs_oqs
def test_signed_init_state_creates_file(signed):
    world, rec = signed
    (world[0] / "state.json").unlink()
    assert run(world, rec, init_state=True) == ("t-plus-1", 1)
    assert (world[0] / "state.json").is_file()

@needs_oqs
def test_artifact_tamper_breaks_record(signed):
    world, rec = signed
    (world[0]/"artifacts"/"cnp_validate.txt").write_text("PASS: all CNP invariants verified. ")
    with pytest.raises(ValueError, match="SHA-384 mismatch"):
        run(world, rec)

@needs_oqs
def test_one_sig_dropped_fails(signed):
    world, rec = signed; rec["quorum_signatures"] = rec["quorum_signatures"][:1]
    with pytest.raises(ValueError, match="Quorum not met: 1 verified"):
        run(world, rec)

@needs_oqs
def test_payload_tamper_after_signing_breaks_sig(signed):
    world, rec = signed
    rec["target_epoch"] = "t"
    with pytest.raises(ValueError, match="Invalid ML-DSA-87 signature"):
        run(world, rec)

@needs_oqs
def test_duplicate_sig_blocked(signed):
    world, rec = signed
    rec["quorum_signatures"] = [rec["quorum_signatures"][0]]*2
    with pytest.raises(ValueError, match="Duplicate signature"):
        run(world, rec)

@needs_oqs
def test_missing_pubkey_blocked(signed):
    world, rec = signed
    (world[0]/"pubkeys"/"bob.mldsa87.pub").unlink()
    with pytest.raises(ValueError, match="pubkey missing"):
        run(world, rec)

@needs_oqs
def test_unpinned_approver_blocked(signed):
    world, rec = signed
    tk = json.loads((world[0]/"trusted_keys.json").read_text()); del tk["bob"]
    (world[0]/"trusted_keys.json").write_text(json.dumps(tk))
    with pytest.raises(ValueError, match="not in pinned trusted_keys"):
        run(world, rec)

@needs_oqs
def test_tampered_pubkey_file_blocked(signed):
    world, rec = signed
    p = world[0]/"pubkeys"/"bob.mldsa87.pub"
    raw = bytearray(p.read_bytes()); raw[0] ^= 0xFF; p.write_bytes(bytes(raw))
    with pytest.raises(ValueError, match="pubkey SHA-384 mismatch"):
        run(world, rec)

@needs_oqs
def test_downgraded_alg_blocked(signed):
    world, rec = signed; rec["quorum_signatures"][0]["alg"] = "ML-DSA-65"
    with pytest.raises(ValueError, match="unsupported alg"):
        run(world, rec)

@needs_oqs
def test_illegal_approver_name_blocked(signed):
    world, rec = signed
    rec["quorum_signatures"][0]["approver"] = "alice/../../etc"
    with pytest.raises(ValueError, match="Illegal approver"):
        run(world, rec)

@needs_oqs
def test_manifests_swap_after_signing_blocked(signed):
    world, rec = signed
    (world[1]/"r1-store-ot.yaml").write_text("apiVersion: v1\nkind: Namespace\nmetadata: {name: x}\n")
    with pytest.raises(ValueError, match="manifests_sha384 mismatch"):
        run(world, rec)

# ---------- Tier C: CLI + execute replay lock + validator bypass mutants ----------

def _cli_args(tmp, rec, man, extra=None, script=GATE):
    cmd = [
        sys.executable, str(script),
        "--record", str(write_record(tmp, rec)),
        "--artifacts-dir", str(tmp/"artifacts"),
        "--pubkeys-dir", str(tmp/"pubkeys"),
        "--trusted-keys", str(tmp/"trusted_keys.json"),
        "--state-file", str(tmp/"state.json"),
        "--manifests-dir", str(man),
    ]
    if extra:
        cmd.extend(extra)
    return cmd

@needs_oqs
@needs_yq
def test_cli_happy(signed):
    world, rec = signed; tmp, man = world
    r = subprocess.run(_cli_args(tmp, rec, man), capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "DRY-RUN COMPLETE" in r.stdout

@needs_yq
def test_cli_prints_what_check_decision_needs(world, monkeypatch, capsys):
    """The time that it has compared with, the last sequence number and the limits are in none of the signed files."""
    tmp, man = world
    times = []
    monkeypatch.setattr(gate, "verify_attestation", lambda *args: times.append(args[-1]) or ("t-plus-1", 5))
    (tmp/"state.json").write_text('{"last_seq": 4}')
    argv = _cli_args(tmp, {}, man, ["--min-quorum", "3", "--max-ttl-minutes", "10"])[2:]
    assert gate.run_cli(argv) == 0
    [now] = times
    assert abs(datetime.now(timezone.utc) - now) < timedelta(minutes=1)
    assert f" last_seq=4 now={now.isoformat()} min_quorum=3 max_ttl_minutes=10\n" in capsys.readouterr().out

@needs_oqs
@needs_yq
def test_cli_execute_advances_state_and_blocks_replay(signed, capsys):
    world, rec = signed; tmp, man = world
    scripts = _sign_scripts(tmp, rec, {"epoch-flip.sh": "exit 0\n"})
    argv = _cli_args(tmp, rec, man, ["--execute"])[2:]
    rc1 = gate.run_cli(argv, _scripts_dir=scripts, _require_cluster=False)
    assert rc1 == 0
    assert json.loads((tmp/"state.json").read_text()) == {"last_seq": 1}
    rc2 = gate.run_cli(argv, _scripts_dir=scripts, _require_cluster=False)
    assert rc2 == 1
    assert "Replay detected" in capsys.readouterr().err

@needs_oqs
@needs_yq
def test_cli_execute_consumes_seq_on_barrier_timeout(signed, capsys):
    world, rec = signed; tmp, man = world
    scripts = _sign_scripts(tmp, rec, {"epoch-flip.sh": "exit 5\n"})
    argv = _cli_args(tmp, rec, man, ["--execute"])[2:]
    rc1 = gate.run_cli(argv, _scripts_dir=scripts, _require_cluster=False)
    assert rc1 == 25
    assert json.loads((tmp/"state.json").read_text()) == {"last_seq": 1}
    rc2 = gate.run_cli(argv, _scripts_dir=scripts, _require_cluster=False)
    assert rc2 == 1
    assert "Replay detected" in capsys.readouterr().err

@needs_oqs
@needs_yq
def test_cli_broken_airgap_blocks(signed):
    world, rec = signed; tmp, man = world
    p = man/"r1-store-ot.yaml"
    p.write_text(p.read_text().replace("ring: r2-inventory", "ring: r4-edge"))
    rec["manifests_sha384"] = gate.manifests_sha384(man)
    _sign_all(tmp, rec)
    r = subprocess.run(_cli_args(tmp, rec, man), capture_output=True, text=True)
    assert r.returncode == 2
    assert "validate-cnp.sh failed" in r.stderr

@needs_yq
def test_validator_missing_manifest_fails(tmp_path):
    d = tmp_path / "manifests"; d.mkdir()
    shutil.copy(MANIFESTS/"r0-identity.yaml", d)
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)],
                       capture_output=True, text=True)
    assert r.returncode != 0

@needs_yq
def test_validator_ignores_comment_r4_mention(tmp_path):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    p = d/"r1-store-ot.yaml"
    p.write_text(p.read_text().replace(
        "# Only R2. No R4, no R3.",
        "# Only R2. No R4, no R3, and ring: r4-edge stays out."))
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr

def _mutant(tmp_path, fname, old, new):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    p = d/fname
    txt = p.read_text()
    assert old in txt, f"mutant needle not found in {fname}"
    p.write_text(txt.replace(old, new, 1))
    return subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)],
                          capture_output=True, text=True)

@needs_yq
def test_mutant_unpinned_namespace_blocked(tmp_path):
    r = _mutant(tmp_path, "r2-inventory.yaml",
        "            k8s:io.kubernetes.pod.namespace: ring4-edge\n            ring: r4-edge",
        "            ring: r4-edge")
    assert r.returncode != 0

@needs_yq
def test_mutant_allow_all_cnp_rule_blocked(tmp_path):
    r = _mutant(tmp_path, "r0-identity.yaml",
        "    - fromEntities: [ health ]",
        "    - {}\n    - fromEntities: [ health ]")
    assert r.returncode != 0

@needs_yq
def test_mutant_narrow_pod_selector_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        "  podSelector: {}\n  policyTypes: [ Ingress, Egress ]",
        "  podSelector: { matchLabels: { ring: r1-store-ot } }\n  policyTypes: [ Ingress, Egress ]")
    assert r.returncode != 0

@needs_yq
def test_mutant_cnp_ingress_deny_blocked(tmp_path):
    r = _mutant(tmp_path, "r2-inventory.yaml",
        "  ingress:\n    - fromEndpoints:",
        "  ingressDeny:\n    - fromEntities: [ all ]\n  ingress:\n    - fromEndpoints:")
    assert r.returncode != 0

@needs_yq
def test_mutant_empty_rule_cnp_blocked(tmp_path):
    # Appends an empty enableDefaultDeny CNP alongside intact r0-default-deny NP
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    p = d/"r0-identity.yaml"
    p.write_text(p.read_text() + "\n---\napiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: { name: r0-extra-dd, namespace: ring0-identity }\nspec:\n  endpointSelector: {}\n  enableDefaultDeny: { ingress: true, egress: true }\n")
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)],
                       capture_output=True, text=True)
    assert r.returncode != 0
    assert "enableDefaultDeny" in r.stderr

@needs_yq
def test_mutant_standard_np_missing_policy_types_blocked(tmp_path):
    r = _mutant(tmp_path, "r3-pii.yaml",
        "  policyTypes: [ Ingress, Egress ]",
        "  policyTypes: [ Ingress ]")
    assert r.returncode != 0

@needs_yq
def test_mutant_extra_networkpolicy_blocked(tmp_path):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    p = d/"r1-store-ot.yaml"
    p.write_text(p.read_text() + "\n---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: { name: r1-open, namespace: ring1-store-ot }\nspec:\n  podSelector: {}\n  ingress: [{}]\n")
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)],
                       capture_output=True, text=True)
    assert r.returncode != 0
    assert "unauthorized NetworkPolicy" in r.stderr

@needs_yq
def test_mutant_ccnp_kind_blocked(tmp_path):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    p = d/"r1-store-ot.yaml"
    p.write_text(p.read_text() + "\n---\napiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nmetadata: { name: ccnp-open }\nspec:\n  endpointSelector: {}\n  ingress:\n    - fromEntities: [ all ]\n")
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)],
                       capture_output=True, text=True)
    assert r.returncode != 0
    assert "forbidden Kubernetes kind" in r.stderr

@needs_yq
def test_mutant_rogue_yaml_file_blocked(tmp_path):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    (d/"zz.yaml").write_text("apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: { name: zz-r1, namespace: ring1-store-ot }\nspec:\n  endpointSelector: { matchLabels: { ring: r1-store-ot } }\n  ingress:\n    - fromEndpoints:\n        - matchLabels: { k8s:io.kubernetes.pod.namespace: ring4-edge, ring: r4-edge, epoch: t-plus-1 }\n      authentication: { mode: required }\n      toPorts: [{ ports: [{ port: \"8443\", protocol: TCP }] }]\n")
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)],
                       capture_output=True, text=True)
    assert r.returncode != 0

@needs_yq
def test_mutant_cross_file_namespace_r4_to_r1_blocked(tmp_path):
    # Places a ring1-store-ot CNP inside r2-inventory.yaml to prove checks are namespace-keyed
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    p = d/"r2-inventory.yaml"
    p.write_text(p.read_text() + "\n---\napiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: { name: sneaky-r1, namespace: ring1-store-ot }\nspec:\n  endpointSelector: { matchLabels: { ring: r1-store-ot } }\n  ingress:\n    - fromEndpoints:\n        - matchLabels: { k8s:io.kubernetes.pod.namespace: ring4-edge, ring: r4-edge, epoch: t-plus-1 }\n      authentication: { mode: required }\n      toPorts: [{ ports: [{ port: \"8443\", protocol: TCP }] }]\n")
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)],
                       capture_output=True, text=True)
    assert r.returncode != 0
    assert "ring1-store-ot ingress must never select r4-edge" in r.stderr

@needs_yq
def test_mutant_empty_peer_selector_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        "        - matchLabels:\n            k8s:io.kubernetes.pod.namespace: ring2-inventory\n            ring: r2-inventory",
        "        - {}")
    assert r.returncode != 0

@needs_yq
def test_mutant_match_expressions_peer_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        "        - matchLabels:\n            k8s:io.kubernetes.pod.namespace: ring2-inventory\n            ring: r2-inventory",
        "        - matchExpressions:\n            - { key: ring, operator: In, values: [ r4-edge ] }")
    assert r.returncode != 0

@needs_yq
def test_mutant_l4_only_egress_rule_blocked(tmp_path):
    r = _mutant(tmp_path, "r3-pii.yaml",
        "  egress:\n    - toEndpoints:",
        "  egress:\n    - toPorts: [{ ports: [{ port: \"443\", protocol: TCP }] }]\n    - toEndpoints:")
    assert r.returncode != 0
    assert "L4-only allow-all forbidden" in r.stderr

@needs_yq
def test_mutant_vap_trivial_true_expression_blocked(tmp_path):
    r = _mutant(tmp_path, "admission-ring-guard.yaml",
        "object.metadata.namespace == 'ring0-identity' ||",
        "true ||")
    assert r.returncode != 0
    assert "CEL expressions" in r.stderr

@needs_yq
def test_mutant_world_ipv4_entity_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        "    - fromEndpoints:",
        "    - fromEntities: [ world-ipv4 ]\n    - fromEndpoints:")
    assert r.returncode != 0
    assert "not in allowlist" in r.stderr

@needs_yq
def test_mutant_world_in_r1_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        "    - fromEndpoints:",
        "    - fromEntities: [ world ]\n    - fromEndpoints:")
    assert r.returncode != 0

@needs_yq
def test_mutant_fromCIDR_blocked(tmp_path):
    r = _mutant(tmp_path, "r2-inventory.yaml",
        "    - fromEndpoints:",
        "    - fromCIDR: [ 0.0.0.0/0 ]\n    - fromEndpoints:")
    assert r.returncode != 0

@needs_yq
def test_mutant_cluster_entity_blocked(tmp_path):
    r = _mutant(tmp_path, "r3-pii.yaml",
        "    - fromEndpoints:",
        "    - fromEntities: [ cluster ]\n    - fromEndpoints:")
    assert r.returncode != 0

@needs_yq
def test_mutant_health_on_8443_blocked(tmp_path):
    r = _mutant(tmp_path, "r0-identity.yaml",
        "      toPorts:\n        - ports: [{ port: \"8081\", protocol: TCP }]",
        "      toPorts:\n        - ports: [{ port: \"8443\", protocol: TCP }]")
    assert r.returncode != 0

@needs_yq
def test_mutant_health_extra_port_bypass_blocked(tmp_path):
    r = _mutant(tmp_path, "r0-identity.yaml",
        "        - ports: [{ port: \"8081\", protocol: TCP }]",
        "        - ports: [{ port: \"8081\", protocol: TCP }, { port: \"8443\", protocol: TCP }]")
    assert r.returncode != 0

@needs_yq
def test_mutant_egress_spiffe_missing_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        "      authentication: { mode: required }\n      toPorts:\n        - ports: [{ port: \"8443\", protocol: TCP }]",
        "      toPorts:\n        - ports: [{ port: \"8443\", protocol: TCP }]")
    assert r.returncode != 0

@needs_yq
def test_mutant_r4_edge_in_r1_egress_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        "            k8s:io.kubernetes.pod.namespace: ring0-identity\n            ring: r0-identity",
        "            k8s:io.kubernetes.pod.namespace: ring4-edge\n            ring: r4-edge")
    assert r.returncode != 0

@needs_yq
def test_mutant_dns_exfiltration_lock_removed_blocked(tmp_path):
    r = _mutant(tmp_path, "r3-pii.yaml",
        "          rules:\n            dns:\n              - matchPattern: \"**.svc.cluster.local\"",
        "")
    assert r.returncode != 0

@needs_yq
def test_mutant_admission_guard_fail_open_blocked(tmp_path):
    r = _mutant(tmp_path, "admission-ring-guard.yaml",
        "  failurePolicy: Fail",
        "  failurePolicy: Ignore")
    assert r.returncode != 0

@needs_yq
def test_mutant_manifests_subdirectory_blocked(tmp_path):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    (d / "sneaky").mkdir()
    (d / "sneaky" / "extra.yaml").write_text("apiVersion: v1\nkind: Namespace\nmetadata: {name: x}\n")
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)],
                       capture_output=True, text=True)
    assert r.returncode != 0

def test_epoch_flip_rejects_illegal(tmp_path):
    r = subprocess.run(["bash", str(REPO/"scripts"/"epoch-flip.sh"), "t-plus-2"],
                       capture_output=True, text=True)
    assert r.returncode == 2
    assert "illegal epoch" in r.stderr

@pytest.mark.parametrize("s", ["epoch-flip.sh", "validate-cnp.sh", "live-kind-test.sh"])
def test_scripts_ascii_parse(s):
    p = REPO/"scripts"/s
    assert p.read_bytes().isascii()
    assert subprocess.run(["bash", "-n", str(p)], capture_output=True).returncode == 0


# ---------- v12.1 audit-hardening tests ----------

def test_degraded_r4_edge_blocked(world):
    rec = base_record(world[1]); rec["ring"] = "R4-edge"; rec["degraded_or_look"] = ["lag"]
    blocked(world, rec, "degraded_or_look")

@needs_oqs
def test_duplicate_pubkey_hash_in_trusted_keys_blocked(signed):
    world, rec = signed
    tk = json.loads((world[0]/"trusted_keys.json").read_text())
    tk["bob"] = tk["alice"]
    (world[0]/"trusted_keys.json").write_text(json.dumps(tk))
    with pytest.raises(ValueError, match="Duplicate public key hash"):
        run(world, rec)

@needs_oqs
def test_target_epoch_mismatch_with_signed_manifests_blocked(signed):
    world, rec = signed; tmp, man = world
    for fname in ("r0-identity.yaml", "r2-inventory.yaml"):
        p = man / fname
        p.write_text(p.read_text().replace('epoch: "t-plus-1"', 'epoch: "t"'))
    rec["manifests_sha384"] = gate.manifests_sha384(man)
    _sign_all(tmp, rec)
    with pytest.raises(ValueError, match="target_epoch mismatch"):
        run(world, rec)

@needs_oqs
@needs_yq
def test_cli_broken_airgap_does_not_print_verified(signed):
    world, rec = signed; tmp, man = world
    p = man/"r1-store-ot.yaml"
    p.write_text(p.read_text().replace("ring: r2-inventory", "ring: r4-edge"))
    rec["manifests_sha384"] = gate.manifests_sha384(man)
    _sign_all(tmp, rec)
    r = subprocess.run(_cli_args(tmp, rec, man), capture_output=True, text=True)
    assert r.returncode == 2
    assert "ATTESTATION VERIFIED" not in r.stdout

@needs_yq
def test_mutant_cnp_specs_plural_blocked(tmp_path):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    p = d/"r1-store-ot.yaml"
    p.write_text(p.read_text() + "\n---\napiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: { name: sneaky-specs, namespace: ring1-store-ot }\nspecs:\n  - endpointSelector: {}\n    ingress: [{ fromEntities: [ all ] }]\n")
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)], capture_output=True, text=True)
    assert r.returncode != 0
    assert "specs" in r.stderr

@needs_yq
def test_mutant_vap_match_conditions_false_blocked(tmp_path):
    r = _mutant(tmp_path, "admission-ring-guard.yaml",
        "  failurePolicy: Fail",
        "  failurePolicy: Fail\n  matchConditions: [{ name: off, expression: 'false' }]")
    assert r.returncode != 0
    assert "matchConditions" in r.stderr

@needs_yq
def test_mutant_vap_wrong_resource_blocked(tmp_path):
    r = _mutant(tmp_path, "admission-ring-guard.yaml",
        '      - pods\n      - pods/ephemeralcontainers',
        '      - configmaps')
    assert r.returncode != 0

@needs_yq
def test_mutant_vapb_match_labels_blocked(tmp_path):
    r = _mutant(tmp_path, "admission-ring-guard.yaml",
        "    namespaceSelector:\n      matchExpressions:",
        "    namespaceSelector:\n      matchLabels: { no-such: x }\n      matchExpressions:")
    assert r.returncode != 0

@needs_yq
def test_mutant_from_nodes_beside_from_endpoints_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        "    - fromEndpoints:",
        "    - fromNodes: [{ matchLabels: {} }]\n      fromEndpoints:")
    assert r.returncode != 0
    assert "fromNodes" in r.stderr

@needs_yq
def test_mutant_end_port_blocked(tmp_path):
    r = _mutant(tmp_path, "r2-inventory.yaml",
        '        - ports: [{ port: "8443", protocol: TCP }]',
        '        - ports: [{ port: "8443", endPort: 65535, protocol: TCP }]')
    assert r.returncode != 0
    assert "endPort" in r.stderr

@needs_yq
def test_mutant_protocol_any_blocked(tmp_path):
    r = _mutant(tmp_path, "r2-inventory.yaml",
        '        - ports: [{ port: "8443", protocol: TCP }]',
        '        - ports: [{ port: "8443", protocol: ANY }]')
    assert r.returncode != 0

@needs_yq
def test_mutant_dual_epoch_peer_blocked(tmp_path):
    r = _mutant(tmp_path, "r2-inventory.yaml",
        '            epoch: "t-plus-1"',
        '            epoch: "t-plus-1"\n        - matchLabels:\n            k8s:io.kubernetes.pod.namespace: ring4-edge\n            ring: r4-edge\n            epoch: "t"')
    assert r.returncode != 0
    assert "single-epoch" in r.stderr

@needs_yq
def test_mutant_second_r4_edge_cnp_blocked(tmp_path):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    p = d/"r2-inventory.yaml"
    p.write_text(p.read_text() + '\n---\napiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: { name: r2-allow-r4-edge-old, namespace: ring2-inventory }\nspec:\n  endpointSelector: { matchLabels: { ring: r2-inventory } }\n  ingress:\n    - fromEndpoints:\n        - matchLabels: { k8s:io.kubernetes.pod.namespace: ring4-edge, ring: r4-edge, epoch: "t" }\n      authentication: { mode: required }\n      toPorts: [{ ports: [{ port: "8443", protocol: TCP }] }]\n')
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)], capture_output=True, text=True)
    assert r.returncode != 0

@needs_yq
def test_mutant_r3_to_r1_topology_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        "            k8s:io.kubernetes.pod.namespace: ring2-inventory\n            ring: r2-inventory",
        "            k8s:io.kubernetes.pod.namespace: ring3-pii\n            ring: r3-pii")
    assert r.returncode != 0
    assert "forbidden ring topology" in r.stderr

@needs_yq
def test_mutant_dotfile_in_manifests_blocked(tmp_path):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    (d/".x.yml").write_text("apiVersion: v1\nkind: Namespace\nmetadata: {name: x}\n")
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)], capture_output=True, text=True)
    assert r.returncode != 0
    with pytest.raises(ValueError, match="Unexpected file"):
        gate.manifests_sha384(d)

@needs_yq
def test_mutant_dns_second_toports_unrestricted_blocked(tmp_path):
    r = _mutant(tmp_path, "r3-pii.yaml",
        '              - matchPattern: "**.svc.cluster.local"',
        '              - matchPattern: "**.svc.cluster.local"\n        - ports: [{ port: "53", protocol: UDP }, { port: "53", protocol: TCP }]')
    assert r.returncode != 0
    assert "exactly 1 toPorts" in r.stderr

@needs_yq
def test_mutant_dns_extra_matchname_blocked(tmp_path):
    r = _mutant(tmp_path, "r3-pii.yaml",
        '              - matchPattern: "**.svc.cluster.local"',
        '              - matchPattern: "**.svc.cluster.local"\n                matchName: "evil.example.com"')
    assert r.returncode != 0
    assert "L7 rules must be exact" in r.stderr

@needs_yq
def test_mutant_dns_http_rule_beside_dns_blocked(tmp_path):
    r = _mutant(tmp_path, "r3-pii.yaml",
        '              - matchPattern: "**.svc.cluster.local"',
        '              - matchPattern: "**.svc.cluster.local"\n            http: [{}]')
    assert r.returncode != 0
    assert "L7 rules must be exact" in r.stderr

@needs_yq
def test_mutant_duplicate_yaml_key_in_manifest_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        "spec:\n  endpointSelector: { matchLabels: { ring: r1-store-ot } }",
        "spec:\n  endpointSelector: {}\n  ingress: [{ fromEntities: [ all ] }]\nspec:\n  endpointSelector: { matchLabels: { ring: r1-store-ot } }")
    assert r.returncode != 0
    assert "duplicate key" in r.stderr

@needs_yq
@pytest.mark.parametrize("old, new", [
    ("ring: r3-pii, ", ""),
    *[(f"{ring}, {ENFORCE}: {level}", f"{ring}{weaker}") for ring, level in LEVELS.items()
      for weaker in ("", f", {ENFORCE}: {'privileged' if level == 'baseline' else 'baseline'}")],
    (f"{ENFORCE}: restricted", f"{ENFORCE}: restricted, {ENFORCE}-version: v1.18"),
    (f"{ENFORCE}: restricted", f"{ENFORCE}: restricted, team: x"),
])
def test_mutant_namespace_labels_blocked(tmp_path, old, new):
    r = _mutant(tmp_path, "namespaces.yaml", old, new)
    assert r.returncode != 0
    assert "labels must be exact" in r.stderr

@needs_yq
def test_validator_require_cluster_fails_offline(tmp_path):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    env = dict(os.environ, KUBECONFIG=str(tmp_path / "nonexistent"))
    r = subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), "--require-cluster", str(d)],
                       capture_output=True, text=True, env=env)
    assert r.returncode != 0
    assert "cluster unreachable" in r.stderr


# ---- v12.1 round-3: validator strictness ----

def _validate(d):
    return subprocess.run(["bash", str(REPO/"scripts"/"validate-cnp.sh"), str(d)], capture_output=True, text=True)

@needs_yq
def test_mutant_empty_toports_entry_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        '        - ports: [{ port: "8444", protocol: TCP }]',
        '        - ports: [{ port: "8444", protocol: TCP }]\n        - {}')
    assert r.returncode != 0
    assert "non-empty ports list" in r.stderr

@needs_yq
def test_mutant_split_r4_epochs_blocked(tmp_path):
    r = _mutant(tmp_path, "r2-inventory.yaml", 'epoch: "t-plus-1"', 'epoch: "t"')
    assert r.returncode != 0
    assert "disagree on epoch" in r.stderr

@needs_yq
def test_mutant_inline_separator_document_blocked(tmp_path):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    p = d/"r4-edge.yaml"
    head, tail = p.read_text().split("\n---\n", 1)
    p.write_text("--- " + json.dumps(yaml.safe_load(head)) + "\n---\n" + tail)
    r = _validate(d)
    assert r.returncode != 0
    assert "document separator" in r.stderr

@needs_yq
def test_mutant_namespace_annotations_blocked(tmp_path):
    r = _mutant(tmp_path, "namespaces.yaml", "baseline } }", "baseline }, annotations: { x: y } }")
    assert r.returncode != 0
    assert "metadata keys" in r.stderr

@needs_yq
def test_mutant_cnp_wrong_api_version_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml", "apiVersion: cilium.io/v2", "apiVersion: example.com/v9")
    assert r.returncode != 0
    assert "must use apiVersion" in r.stderr

@needs_yq
def test_mutant_duplicate_object_identity_blocked(tmp_path):
    d = tmp_path / "manifests"; shutil.copytree(MANIFESTS, d)
    p = d/"r1-store-ot.yaml"
    p.write_text(p.read_text() + "\n---\napiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: { name: r1-allow-inventory-query, namespace: ring1-store-ot }\nspec:\n  endpointSelector: { matchLabels: { ring: r1-store-ot } }\n")
    r = _validate(d)
    assert r.returncode != 0
    assert "duplicate object" in r.stderr

@needs_yq
def test_mutant_authentication_extra_key_blocked(tmp_path):
    r = _mutant(tmp_path, "r1-store-ot.yaml",
        '      authentication: { mode: required }\n      toPorts:\n        - ports: [{ port: "8444", protocol: TCP }]',
        '      authentication: { mode: required, bogus: 1 }\n      toPorts:\n        - ports: [{ port: "8444", protocol: TCP }]')
    assert r.returncode != 0
    assert "authentication.mode=required" in r.stderr


# ---- v12.1 round-3: real epoch-flip.sh against a fake kubectl (offline) ----

FAKE_KUBECTL = r"""
import contextlib, json, os, signal, sys
# Like the real one, it does not notice a full disk. But it dies if its reader has gone, and from Ctrl-\ and kill, even if the
# caller ignores these signals.
for name in ("SIGPIPE", "SIGQUIT", "SIGTERM"):
    signal.signal(getattr(signal, name), signal.SIG_DFL)
a = sys.argv[1:]
sp = os.environ["FAKE_KUBE_STATE"]
with open(sp) as fh:
    st = json.load(fh)
def out(o):
    sys.stdout.write(json.dumps(o)); sys.exit(0)
def items(table, ns):
    return {"items": [{"apiVersion": "v", "kind": "k", "metadata": {"name": k.split("/")[1]}, "spec": v, "status": {},
                       **st.get("more", {}).get(k, {})} for k, v in st[table].items() if k.split("/")[0] == ns]}
ns = a[a.index("-n") + 1] if "-n" in a else None
if st.get("warns") and {"ciliumnetworkpolicies.cilium.io", "clusterspiffeids.spire.spiffe.io"} & {*a}:
    with contextlib.suppress(OSError):  # It comes with the first answer, so before the patch.
        os.write(2, b"Warning: this version is deprecated\n")
if "signal" in st and st["signal"][1] in " ".join(a):  # During this call, a terminal sends it to everything that runs there.
    os.killpg(0, getattr(signal, st["signal"][0]))
if len(st["patches"]) >= 2 + bool(st["names"]):  # all is flipped
    st.update(st.get("late", {}))
if a[0] in ("cluster-info", "apply"):
    sys.exit(0)
if "exec" in a:
    cmd = a[a.index("--") + 1:]
    # Only the last agent can be at fault, so that asking the first one is not enough.
    last = a[a.index("exec") + 1] == st["cilium_pods"][-1]
    rev = st["rev0"] if last and st.get("stale") else st["rev"]
    if cmd == ["cilium-dbg", "policy", "get", "-o", "json"]:
        rules = [{"Labels": [{"key": k, "value": v, "source": "k8s"} for k, v in labels.items()]}
                 for labels in st["origins"] + (st.get("last_origins", []) if last else [])]
        if last and st.get("no_answer"):
            sys.exit(1)
        out({"policy": json.dumps(rules), "revision": rev})
    if cmd == ["cilium-dbg", "policy", "get"]:
        store = [st[table] for table in (st["store"] if last else ["cnp"])]
        if not store:
            sys.exit(1)
        sys.stdout.write(json.dumps(store, indent=1) + "\nRevision: %d\n" % rev); sys.exit(0)
    if cmd[:3] == ["cilium-dbg", "policy", "wait"]:
        with contextlib.suppress(OSError):
            os.write(1, b"\rWaiting for endpoints to run policy revision %s: 1/2\n" % cmd[3].encode())
        sys.exit(0 if rev >= int(cmd[3]) else 1)
    if cmd == ["cilium-dbg", "status", "-o", "jsonpath={.auth-certificate-provider.state}"]:
        state = st["auth"] if last else "Ok"
        sys.stdout.write(state or ""); sys.exit(state is None)  # None: Cilium 1.21 has no such field
    if cmd[:3] == ["cilium-dbg", "debuginfo", "--output"]:
        (own, *peers), settings = st["wireguard"] if not last else st["last_wireguard"]
        sys.stdout.write(f"jsonpath={own} {' '.join(peers)}")
        sys.stdout.write("".join(f"\n{k}:{v}" for k, v in {"labels": "k8s:ring k8s:epoch", "devices": "", **settings}.items()))
        sys.exit(0)
    if cmd[:3] == ["cilium-dbg", "endpoint", "list"]:
        # The first agent has the first pod, the last one the others. Every node has endpoints without an address, too.
        first, *others = st["rules"].items()
        sys.stdout.write("none  \n\n" + "".join(f"{rules} {ip} \n" for ip, rules in (others if last else [first])))
        sys.exit(0)
    sys.exit(64)
if "patch" in a:
    if "-p" in a:
        ops = json.loads(a[a.index("-p") + 1])
    else:
        with open(a[a.index("--patch-file") + 1]) as fh:
            ops = json.load(fh)
    kind, name = a[a.index("patch") + 1:][:2]
    key, table = {"ciliumnetworkpolicies.cilium.io": (f"{ns}/{name}", "cnp"), "clusterspiffeids.spire.spiffe.io": (name, "names")}[kind]
    if [key, ops[-1]["value"]] in st.get("fail_patches", []):
        sys.stderr.write("error: injected patch failure\n"); sys.exit(1)
    obj = {"spec": st[table][key]}
    for op in ops:
        parts = op["path"].strip("/").split("/")
        cur = obj
        for k in parts[:-1]:
            cur = cur[int(k)] if isinstance(cur, list) else cur[k]
        last = int(parts[-1]) if isinstance(cur, list) else parts[-1]
        if op["op"] == "test":
            if cur[last] != op["value"]:
                sys.stderr.write("error: json patch test failed\n"); sys.exit(1)
        elif op["op"] == "replace":
            cur[last] = op["value"]
        else:
            sys.exit(64)
    st["patches"].append(key)
    st["rev"] += table == "cnp"  # Cilium knows nothing of the names.
    with open(sp, "w") as fh:
        json.dump(st, fh)
    if [key, ops[-1]["value"]] in st.get("lost_replies", []):
        sys.stderr.write("Unable to connect to the server: EOF\n"); sys.exit(1)
    with contextlib.suppress(OSError):
        os.write(1, f"{key} patched\n".encode())
    sys.exit(0)
if "get" in a:
    kind = a[a.index("get") + 1]
    if kind in st.get("fail_get", []):
        sys.stderr.write("error: injected get failure\n"); sys.exit(1)
    if kind == "pods":
        if ns == "kube-system" and a[-1] == "json":
            out({"items": [{"metadata": {"name": p}} for p in st["cilium_pods"]]})
        if ns == "kube-system":
            sys.stdout.write("".join(p + "\n" for p in st["cilium_pods"]))
        elif a[-1] == "json":
            out({"items": [{"metadata": {"name": k.split("/")[1]}, "status": v}
                           for k, v in st["pods"].items() if k.split("/")[0] == ns]})
        elif a[a.index("-l") + 1].split("epoch=")[1] in st["ready_epochs"]:
            sys.stdout.write("True\n")
        sys.exit(0)
    if kind == "ciliumclusterwidenetworkpolicies.cilium.io":
        out({"items": st["ccnp"]})
    if kind == "persistentvolumes":
        out({"items": st["volumes"]})
    name = a[a.index("get") + 2]
    if [kind, name] == ["--raw", "/apis"]:
        out({"groups": [{"name": group} for group in st["groups"]]})
    if kind == "clusterspiffeids.spire.spiffe.io" and "spire.spiffe.io" in st["groups"]:
        if name != "-o":
            sys.exit(1) if st.get("fail_read_back") else out({"spec": st["names"][name]})
        out({"items": [{"metadata": {"name": k}, "spec": v} for k, v in st["names"].items()]})
    if kind == "storageclasses.storage.k8s.io":
        out(st["classes"][name])
    if kind == "ciliumnetworkpolicies.cilium.io" and name != "-o":
        if st.get("fail_read_back"):
            sys.exit(1)
        if a[-1] != "json":
            sys.stdout.write(st["cnp"][ns + "/" + name]["ingress"][0]["fromEndpoints"][0]["matchLabels"]["epoch"]); sys.exit(0)
        out({"spec": st["cnp"][ns + "/" + name]})
    if kind == "ciliumnetworkpolicies.cilium.io":
        out(items("cnp", ns))
    if kind == "networkpolicy":
        out(items("netpol", ns))
    if kind == "ns":
        out({"metadata": {"name": name, "labels": st["ns_labels"][name]}})
    if kind in ("validatingadmissionpolicy", "validatingadmissionpolicybinding"):
        out({"spec": st["guards"][name]})
sys.exit(64)
"""

# Nobody waits here. Instead, the cluster moves on to the state "after_sleep", if it has one.
FAKE_SLEEP = r"""
import json, os
with open(os.environ["FAKE_KUBE_STATE"], "r+") as fh:
    st = json.load(fh)
    st.update(st.pop("after_sleep", {}))
    fh.seek(0); fh.truncate(); json.dump(st, fh)
"""

R4_KEYS = ("ring0-identity/r0-allow-r4-edge", "ring2-inventory/r2-allow-r4-edge")
NAMES_KEY = "ring4-edge"  # the rule for the names of R4, at a site that uses them
RULES = {"10.0.0.1": "both", "10.0.0.2": "both", "fd00::4": "both"}  # what the agents enforce for each address
STRICT = {"enable-encryption-strict-mode-egress": "true", "enable-encryption-strict-mode-ingress": "true",
          "encryption-strict-egress-cidr": "10.0.0.9/8"}
def _last_agent(*keys, **settings):
    """How the last agent encrypts: its own key, those of its peers, and its settings. The first one has `a` and expects `b`."""
    return {"last_wireguard": [keys, STRICT | {k.replace("_", "-"): v for k, v in settings.items()}]}
ORIGIN = "io.cilium.k8s.policy.derived-from"

def _volume(ns, storage_class, driver, name="data", **more):
    """A PersistentVolume for a claim in this namespace. None: without a storage class, not from a driver."""
    spec = {"claimRef": {"namespace": ns, "name": name}} | ({"storageClassName": storage_class} if storage_class else {})
    return {"metadata": {"name": f"pv-{ns}"}, "spec": spec | ({"csi": {"driver": driver}} if driver else {}) | more}

def _addresses(phase, *ips):
    return {"phase": phase, "podIP": ips[0], "podIPs": [{"ip": ip} for ip in ips]}

def _fake_cluster(old_epoch="t", man=MANIFESTS):
    """Live state = these manifests with the R4 ingress epoch still at old_epoch, plus modelled API-server defaults."""
    cnp, netpol, ns_labels, guards, classes, names = {}, {}, {}, {}, {}, {}
    for p in sorted(man.glob("*.yaml")):
        for doc in yaml.safe_load_all(p.read_text()):
            if not isinstance(doc, dict):
                continue
            kind, meta = doc["kind"], doc["metadata"]
            if kind == "CiliumNetworkPolicy":
                cnp[meta["namespace"] + "/" + meta["name"]] = doc["spec"]
            elif kind == "NetworkPolicy":
                netpol[meta["namespace"] + "/" + meta["name"]] = doc["spec"]
            elif kind == "Namespace":
                ns_labels[meta["name"]] = {**meta["labels"], "kubernetes.io/metadata.name": meta["name"]}
            elif kind == "StorageClass":
                classes[meta["name"]] = {"reclaimPolicy": "Delete", "volumeBindingMode": "Immediate", **doc}
            elif kind == "ClusterSPIFFEID":
                names[meta["name"]] = doc["spec"]
            else:
                spec = guards[meta["name"]] = doc["spec"]
                if kind == "ValidatingAdmissionPolicy":
                    match = spec["matchConstraints"]
                    match["namespaceSelector"] = {}
                    for rule in match["resourceRules"]:
                        rule["scope"] = "*"
                else:
                    match = spec.get("matchResources", {})
                match.update({"matchPolicy": "Equivalent", "objectSelector": {}})
    for k in (*R4_KEYS, *([NAMES_KEY] if names else [])):
        _set_epoch({"cnp": cnp, "names": names}, k, old_epoch)
    return {
        "cnp": cnp, "cnp0": copy.deepcopy(cnp), "store": ["cnp"], "netpol": netpol, "guards": guards, "ccnp": [],
        "ns_labels": ns_labels, "classes": classes, "volumes": [_volume("default", None, None, hostPath={"path": "/"})],
        "names": names, "groups": ["apps", *(["spire.spiffe.io"] if names else [])],
        "cilium_pods": ["cilium-a", "cilium-b"], "ready_epochs": ["t", "t-plus-1"], "rev": 10, "rev0": 10, "auth": "Ok",
        "patches": [], "wireguard": ["ab", STRICT], **_last_agent("b", "a"),
        "rules": dict(RULES), "origins": [{ORIGIN: "CiliumNetworkPolicy"}, {ORIGIN: "NetworkPolicy"}],
        "pods": {
            "ring1-store-ot/r1": _addresses("Running", "10.0.0.1"),
            "ring2-inventory/r2": _addresses("Pending", "10.0.0.2"),  # its init containers are running
            "ring4-edge/r4": _addresses("Running", "fd00::4", "10.0.0.4"),
            "ring3-pii/finished": _addresses("Succeeded", "192.0.2.3"),
            "ring3-pii/no-node-yet": {"phase": "Pending"},
        },
    }

def _install_fake_kubectl(tmp_path, st):
    bindir = tmp_path / "fakebin"; bindir.mkdir(exist_ok=True)
    for name, code in (("kubectl", FAKE_KUBECTL), ("sleep", FAKE_SLEEP)):
        (bindir / name).write_text("#!" + sys.executable + "\n" + code)
        (bindir / name).chmod(0o755)
    sf = tmp_path / "kube_state.json"; sf.write_text(json.dumps(st))
    return bindir, sf

def _run_with_cluster(tmp_path, st, cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=None):
    bindir, sf = _install_fake_kubectl(tmp_path, st)
    env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ["PATH"], FAKE_KUBE_STATE=str(sf))
    env.pop("PYTHONUNBUFFERED", None)
    # In a process group of its own, as in a terminal, so that a signal to the group does not reach the tests.
    r = subprocess.run(cmd, stdout=stdout, stderr=stderr, text=True, env=env, cwd=cwd, preexec_fn=os.setpgrp, timeout=30)
    return r, json.loads(sf.read_text())

def _run_flip(tmp_path, st, epoch="t-plus-1", man=MANIFESTS, **log):
    return _run_with_cluster(tmp_path, st, ["bash", str(REPO/"scripts"/"epoch-flip.sh"), epoch, str(man)], **log)

def _r4_labels(st, key):
    """Where this policy or the rule for the names of R4 says the epoch."""
    return (st["names"][key]["podSelector"] if key == NAMES_KEY else st["cnp"][key]["ingress"][0]["fromEndpoints"][0])["matchLabels"]

def _set_epoch(st, key, epoch):
    _r4_labels(st, key)["epoch"] = epoch

def _live_epochs(st):
    """Of R0, of R2 and, at a site that uses them, of the names."""
    return [_r4_labels(st, k)["epoch"] for k in (*R4_KEYS, *([NAMES_KEY] if st["names"] else []))]

def _patched(st):
    """What has been patched, in this order: r0, r2 or ring4-edge, which stands for the names."""
    return " ".join(key.split("/")[-1].removesuffix("-allow-r4-edge") for key in st["patches"])

def test_flip_clean_cluster_flips_both_policies(tmp_path):
    r, after = _run_flip(tmp_path, _fake_cluster())
    assert r.returncode == 0, r.stderr
    assert _live_epochs(after) == ["t-plus-1", "t-plus-1"]

def test_flip_extra_live_cnp_blocked(tmp_path):
    st = _fake_cluster()
    st["cnp"]["ring2-inventory/r2-allow-r4-edge-old"] = copy.deepcopy(st["cnp"]["ring2-inventory/r2-allow-r4-edge"])
    r, after = _run_flip(tmp_path, st)
    assert r.returncode == 4
    assert "inventory drifted" in r.stderr
    assert _live_epochs(after) == ["t", "t"]

def test_flip_extra_peer_in_live_policy_blocked(tmp_path):
    st = _fake_cluster()
    peers = st["cnp"]["ring2-inventory/r2-allow-r4-edge"]["ingress"][0]["fromEndpoints"]
    peers.append({"matchLabels": {"k8s:io.kubernetes.pod.namespace": "ring4-edge", "ring": "r4-edge", "epoch": "t-plus-1"}})
    r, after = _run_flip(tmp_path, st)
    assert r.returncode == 4
    assert "live CNP ring2-inventory/r2-allow-r4-edge drifted" in r.stderr
    assert _live_epochs(after) == ["t", "t"]

def test_flip_rules_beside_the_spec_blocked(tmp_path):
    """Cilium also enforces the rules in `specs`."""
    key = "ring3-pii/r3-allow-inventory-enrichment"
    st = _fake_cluster(); st["more"] = {key: {"specs": [{"endpointSelector": {}, "ingress": [{"fromEntities": ["all"]}]}]}}
    r, after = _run_flip(tmp_path, st)
    assert r.returncode == 4
    assert f"live CNP {key} drifted" in r.stderr
    assert _live_epochs(after) == ["t", "t"]

def test_flip_ccnp_present_blocked(tmp_path):
    st = _fake_cluster(); st["ccnp"] = [{"metadata": {"name": "open"}}]
    r, after = _run_flip(tmp_path, st)
    assert r.returncode == 4
    assert "CiliumClusterwideNetworkPolicy" in r.stderr

def test_flip_rogue_networkpolicy_blocked(tmp_path):
    st = _fake_cluster()
    st["netpol"]["ring2-inventory/allow-all"] = {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{}]}
    r, after = _run_flip(tmp_path, st)
    assert r.returncode == 4
    assert "not a pure default-deny" in r.stderr
    assert _live_epochs(after) == ["t", "t"]

@pytest.mark.parametrize("ring, label, value", [
    ("r4-edge", "ring", None),
    *[(ring, ENFORCE, None) for ring in RINGS],
    ("r0-identity", ENFORCE, "privileged"),
    *[(ring, ENFORCE, "baseline") for ring in RINGS[1:]],
    ("r2-inventory", ENFORCE + "-version", "v1.18"),
])
def test_flip_namespace_label_drift_blocked(tmp_path, ring, label, value):
    ns = "ring" + ring[1:]
    st = _fake_cluster(); labels = st["ns_labels"][ns]
    if value is None:
        del labels[label]
    else:
        labels[label] = value
    r, after = _run_flip(tmp_path, st)
    assert r.returncode == 4
    assert f"live Namespace {ns} labels drifted" in r.stderr
    assert _live_epochs(after) == ["t", "t"]

def _set(*path):
    """A change that puts the last argument where the others lead."""
    *parents, key, value = path
    def change(spec):
        for k in parents:
            spec = spec[k]
        spec[key] = value
    return change

WEAKER_POLICY = {
    "fails-open": _set("failurePolicy", "Ignore"),
    "conditions": _set("matchConditions", [{"name": "off", "expression": "false"}]),
    "expression": _set("validations", 0, "expression", "true"),
    "no-rules": _set("validations", []),
    "fewer-objects": lambda spec: spec["matchConstraints"]["resourceRules"].pop(),
    "operations": _set("matchConstraints", "resourceRules", 0, "operations", ["DELETE"]),
    "resources": _set("matchConstraints", "resourceRules", 0, "resources", ["configmaps"]),
    "api-version": _set("matchConstraints", "resourceRules", 0, "apiVersions", ["v2"]),
    "scope": _set("matchConstraints", "resourceRules", 0, "scope", "Cluster"),
    "exceptions": _set("matchConstraints", "excludeResourceRules", [{"operations": ["*"]}]),
    "selector": _set("matchConstraints", "objectSelector", {"matchLabels": {"x": "y"}}),
    "unknown-field": _set("fromALaterVersion", True),
}
WEAKER_BINDING = {
    "audit-only": _set("validationActions", ["Audit"]),
    "other-policy": _set("policyName", "other"),
    "fewer-rings": _set("matchResources", "namespaceSelector", "matchExpressions", 0, "values", NAMESPACES[1:]),
    "by-ring-label": _set("matchResources", "namespaceSelector", "matchExpressions",
                          [{"key": "ring", "operator": "In", "values": RINGS}]),
    "exceptions": _set("matchResources", "excludeResourceRules", [{"operations": ["*"]}]),
    "selector": _set("matchResources", "objectSelector", {"matchLabels": {"x": "y"}}),
    "unknown-field": _set("fromALaterVersion", True),
}
# The one binding without `matchResources`: volumes have no namespace.
WEAKER_VOLUME_BINDING = {what: WEAKER_BINDING[what] for what in ("audit-only", "other-policy", "unknown-field")} | {
    "exceptions": _set("matchResources", {"excludeResourceRules": [{"operations": ["*"]}]}),
    "selector": _set("matchResources", {"objectSelector": {"matchLabels": {"x": "y"}}}),
}
weaker_guards = pytest.mark.parametrize("name, change", [
    pytest.param(guard + suffix, change, id=f"{guard}{suffix}-{what}") for guard in GUARDS
    for suffix, changes in (("", WEAKER_POLICY), ("-binding", WEAKER_VOLUME_BINDING if guard == VOLUME_GUARD else WEAKER_BINDING))
    for what, change in changes.items()])

@weaker_guards
def test_flip_guard_drift_blocked(tmp_path, name, change):
    st = _fake_cluster(); change(st["guards"][name])
    r, after = _run_flip(tmp_path, st)
    assert r.returncode == 4
    assert f"{name} drifted from signed manifests" in r.stderr
    assert _live_epochs(after) == ["t", "t"]

@pytest.mark.parametrize("name", [guard + suffix for guard in GUARDS for suffix in ("", "-binding")])
def test_flip_without_live_guard_blocked(tmp_path, name):
    st = _fake_cluster(); del st["guards"][name]
    r, after = _run_flip(tmp_path, st)
    assert r.returncode == 4
    assert f"{name} failed" in r.stderr

@pytest.mark.parametrize("guards", [(), GUARDS[:-1]], ids=["none", "none-for-volumes"])
def test_flip_without_signed_guard_blocked(tmp_path, guards):
    man = tmp_path / "manifests"; shutil.copytree(MANIFESTS, man); p = man / "admission-ring-guard.yaml"
    docs = [doc for doc in yaml.safe_load_all(p.read_text()) if doc["metadata"]["name"].removesuffix("-binding") in guards]
    p.write_text(yaml.safe_dump_all(docs))
    r, after = _run_flip(tmp_path, _fake_cluster(), man=man)
    assert r.returncode == 4
    assert "signed manifests carry no ValidatingAdmissionPolicy" in r.stderr
    assert _live_epochs(after) == ["t", "t"]

@pytest.mark.parametrize("change, code, message", [
    ({"fail_get": ["ciliumclusterwidenetworkpolicies.cilium.io"]}, 1, "'get', 'ciliumclusterwidenetworkpolicies.cilium.io'"),
    ({"ready_epochs": ["t"]}, 3, "no Ready R4 pods with epoch=t-plus-1"),
    ({"netpol": {}}, 4, "live NetworkPolicy inventory drifted"),
    ({"fail_get": ["networkpolicy"]}, 4, "kubectl -n ring0-identity get networkpolicy failed"),
    ({"volumes": [_volume("ring1-store-ot", None, None, nfs={})]}, 4, "can have made: ['pv-ring1-store-ot for ring1-store-ot/data']"),
    ({"fail_get": ["persistentvolumes"]}, 4, "kubectl get persistentvolumes failed"),
    ({"cilium_pods": []}, 4, "rings: pods without rules in both directions: ['ring1-store-ot/r1', 'ring2-inventory/r2', 'ring4-edge/r4']\n"),
    ({"cilium_pods": [], "pods": {}}, 5, "no Cilium agent pods"),
    ({"auth": "Failure"}, 4, "rings: agents without a connection to SPIRE: ['cilium-b']\n"),
    ({"auth": None}, 4, "rings: agents without a connection to SPIRE: ['cilium-b']\n"),
    ({"rules": {**RULES, "10.0.0.2": "none"}}, 4, "rings: pods without rules in both directions: ['ring2-inventory/r2']\n"),
    ({"rules": {**RULES, "10.0.0.2": "ingress"}}, 4, "rings: pods without rules in both directions: ['ring2-inventory/r2']\n"),
    ({"rules": {**RULES, "fd00::4": "audit-both"}}, 4, "rings: pods without rules in both directions: ['ring4-edge/r4']\n"),
    ({"rules": {"10.0.0.1": "both"}}, 4, "rings: pods without rules in both directions: ['ring2-inventory/r2', 'ring4-edge/r4']\n"),
    ({"last_origins": [{ORIGIN: "ClusterNetworkPolicy", "io.cilium.k8s.policy.name": "open"}]}, 4,
     "rings: rules from elsewhere: [\"{'io.cilium.k8s.policy.derived-from': 'ClusterNetworkPolicy', "),
    ({"last_origins": [{"filename": "open.yaml", "policy-derived-from": "CiliumNetworkPolicy"}]}, 4,
     "rings: rules from elsewhere: [\"{'filename': 'open.yaml', "),
    ({"last_origins": [{}]}, 4, "rings: rules from elsewhere: ['{}']\n"),
    ({"no_answer": True}, 4, "rings: rules from elsewhere: ['unknown, no answer from cilium-b']\n"),
    (_last_agent(""), 4, "rings: agents without WireGuard in strict mode: ['cilium-b']\n"),
    (_last_agent("b", "a", enable_encryption_strict_mode_egress="false"), 4, "strict mode: ['cilium-b']\n"),
    (_last_agent("b", "a", enable_encryption_strict_mode_ingress="false"), 4, "strict mode: ['cilium-b']\n"),
    (_last_agent("b", "a", encryption_strict_egress_cidr="10.0.0.0/30"), 4,
     "rings: pods outside the range that has to be encrypted: ['ring4-edge/r4']\n"),
    (_last_agent("b", "a", "c"), 4, "rings: agents that encrypt for other keys than those of the other agents: ['cilium-b']\n"),
    (_last_agent("b"), 4, "rings: agents that encrypt for other keys than those of the other agents: ['cilium-b']\n"),
    (_last_agent("c", "a"), 4, "rings: agents that encrypt for other keys than those of the other agents: ['cilium-a']\n"),
    ({"store": []}, 5, "could not read numeric policy revision from cilium-b"),
    ({"store": ["cnp0"]}, 5, "cilium-b policy store does not reflect epoch=t-plus-1"),
    ({"store": ["cnp", "cnp0"]}, 5, "cilium-b policy store still admits epoch=t"),
], ids=["ccnp-unreadable", "no-ready-r4-pod", "netpol-missing", "netpol-unreadable", "old-volume", "volumes-unreadable",
        "no-agent", "no-agent-no-pod", "no-spire",
        "no-authentication", "rules-lost", "one-direction", "audit-mode", "pods-older-than-cilium",
        "cluster-network-policy", "file-on-a-node", "rule-without-origin", "store-unreadable",
        "no-wireguard", "may-send-in-clear", "may-receive-in-clear", "range-too-small", "key-of-nobody", "key-missing",
        "key-replaced", "agent-unreadable",
        "agent-lacks-new-epoch", "agent-keeps-old-epoch"])
def test_flip_failure_keeps_the_old_epoch(tmp_path, change, code, message):
    r, after = _run_flip(tmp_path, {**_fake_cluster(), **change})
    assert r.returncode == code
    assert message in r.stderr
    assert _live_epochs(after) == ["t", "t"]

@pytest.mark.parametrize("message, change", [
    ("CiliumClusterwideNetworkPolicy present: ['late']", lambda st: st["ccnp"].append({"metadata": {"name": "late"}})),
    ("extra=[('ring1-store-ot', 'late')]", lambda st: st["cnp"].update({"ring1-store-ot/late": {"ingress": [{}]}})),
    ("live CNP ring1-store-ot/", lambda st: st["cnp"]["ring1-store-ot/r1-allow-inventory-query"].update(ingress=[{}])),
    ("live CNP ring2-inventory/r2-allow-r4-edge", lambda st: st["cnp"][R4_KEYS[1]]["ingress"].append({})),
    ("live NetworkPolicy inventory drifted", lambda st: st["netpol"].popitem()),
    ("live Namespace ring4-edge labels drifted", lambda st: st["ns_labels"]["ring4-edge"].pop(ENFORCE)),
    ("live ValidatingAdmissionPolicy ", lambda st: st["guards"][POD_GUARD].update(failurePolicy="Ignore")),
    ("live ValidatingAdmissionPolicyBinding ",
     lambda st: st["guards"][SECRET_GUARD + "-binding"].update(validationActions=["Audit"])),
    ("made: ['pv-ring4-edge for ring4-edge/data']", lambda st: st["volumes"].append(_volume("ring4-edge", "ring4", "x"))),
    ("kubectl get ns ring0-identity failed", lambda st: st.update(fail_get=["ns"])),
    ("both directions: ['ring1-store-ot/r1']", lambda st: st["rules"].update({"10.0.0.1": "none"})),
    ("without WireGuard in strict mode: ['cilium-b']", lambda st: st.update(_last_agent(""))),
], ids=["ccnp", "new-cnp", "changed-cnp", "flipped-cnp", "netpol", "namespace", "guard", "binding", "volume", "unreadable",
        "rules", "encryption"])
def test_flip_reports_what_changed_meanwhile(tmp_path, message, change):
    late = _fake_cluster(old_epoch="t-plus-1"); change(late)
    del late["rev"], late["rev0"], late["patches"]
    r, after = _run_flip(tmp_path, {**_fake_cluster(), "late": late})
    assert r.returncode == 7
    assert message in r.stderr
    assert _live_epochs(after) == ["t-plus-1", "t-plus-1"]

@pytest.mark.parametrize("epoch", ["t", "t-plus-1"])
def test_check_accepts_a_cluster_on_either_epoch(tmp_path, epoch):
    r, after = _run_flip(tmp_path, {**_fake_cluster(old_epoch=epoch), "ready_epochs": []}, epoch="check")
    assert r.returncode == 0, r.stderr
    assert f"on epoch={epoch}, and Cilium enforces" in r.stdout
    assert after["patches"] == []

@pytest.mark.parametrize("code, message, change", [
    (4, "both directions: ['ring2-inventory/r2']", lambda st: st["rules"].update({"10.0.0.2": "none"})),
    (4, "live NetworkPolicy inventory drifted", lambda st: st["netpol"].popitem()),
    (4, "live CNP ring0-identity/r0-allow-r4-edge", lambda st: _set_epoch(st, R4_KEYS[0], "t-plus-1")),
    (4, "R2 admits R4 pods with epoch='any'", lambda st: [_set_epoch(st, k, "any") for k in R4_KEYS]),
    (1, "injected get failure", lambda st: st.update(fail_get=["ciliumnetworkpolicies.cilium.io"])),
    (5, "no Cilium agent pods", lambda st: st.update(cilium_pods=[], pods={})),
], ids=["rules-lost", "drift", "split-epochs", "unknown-epoch", "unreadable", "no-agent-no-pod"])
def test_check_reports_what_is_wrong(tmp_path, code, message, change):
    st = _fake_cluster(); change(st)
    r, after = _run_flip(tmp_path, st, epoch="check")
    assert r.returncode == code
    assert message in r.stderr
    assert after["patches"] == []

REPAIR = commands("OPERATIONS.md", "If R0 and R2 May Differ")

def test_documented_commands_find_and_repair_split_epochs(tmp_path):
    ask_agents, repair, _ = REPAIR
    def admitted(st):
        return re.findall('"epoch": "(.*)"', _run_with_cluster(tmp_path, st, ["bash", "-c", ask_agents])[0].stdout)
    # A flip was killed between its two patches.
    st = _fake_cluster()
    _set_epoch(st, R4_KEYS[1], "t-plus-1")
    assert _run_flip(tmp_path, st, epoch="check")[0].returncode == 4
    r, st = _run_with_cluster(tmp_path, st, ["bash", "-c", repair])
    assert (r.returncode, _live_epochs(st)) == (0, ["t", "t"]), r.stderr
    assert _run_flip(tmp_path, st, epoch="check")[0].returncode == 0
    assert admitted(st) == ["t"]
    # A flip was killed after them, and the last agent has not heard of it yet.
    late = {**_fake_cluster(), "cnp": _fake_cluster("t-plus-1")["cnp"], "store": ["cnp0"]}
    assert _run_flip(tmp_path, late, epoch="check")[0].returncode == 0
    assert admitted(late) == ["t", "t-plus-1"]

def test_flip_waits_for_an_agent_that_has_just_started(tmp_path):
    starting = {"auth": "", "rules": dict.fromkeys(RULES, "none"), **_last_agent(""),
                "after_sleep": {"auth": "Ok", "rules": RULES, **_last_agent("b", "a")}}
    r, after = _run_flip(tmp_path, {**_fake_cluster(), **starting})
    assert r.returncode == 0, r.stderr
    assert _live_epochs(after) == ["t-plus-1", "t-plus-1"]

def test_flip_stale_agent_rolls_back(tmp_path):
    st = _fake_cluster(); st["stale"] = True
    r, after = _run_flip(tmp_path, st)
    assert r.returncode == 5
    assert "cilium-b did not reach revision" in r.stderr and "ROLLBACK" in r.stderr
    assert _live_epochs(after) == ["t", "t"]

def test_flip_admits_a_failed_rollback(tmp_path):
    """R0's patch is refused, and then the way back for R2, too."""
    st = _fake_cluster(); st["fail_patches"] = [[R4_KEYS[0], "t-plus-1"], [R4_KEYS[1], "t"]]
    r, after = _run_flip(tmp_path, st)
    assert r.returncode == 6
    assert "rollback not confirmed" in r.stderr
    assert _live_epochs(after) == ["t", "t-plus-1"]

@pytest.fixture(params=["disk-full", "reader-gone"])
def dead_log(request):
    """A log that can no longer be written to."""
    if request.param == "disk-full":
        fd = os.open("/dev/full", os.O_WRONLY)
    else:
        reader, fd = os.pipe()
        os.close(reader)
    yield fd
    os.close(fd)

@pytest.mark.parametrize("target, change, code, epochs", [
    ("t-plus-1", {}, 0, ["t-plus-1", "t-plus-1"]),
    ("t-plus-1", {"fail_get": ["ciliumclusterwidenetworkpolicies.cilium.io"]}, 1, ["t", "t"]),
    ("t-plus-2", {}, 2, ["t", "t"]),
    ("t-plus-1", {"ready_epochs": []}, 3, ["t", "t"]),
    ("t-plus-1", {"netpol": {}}, 4, ["t", "t"]),
    ("t-plus-1", {"fail_patches": [[R4_KEYS[0], "t-plus-1"]]}, 4, ["t", "t"]),
    ("t-plus-1", {"cilium_pods": [], "pods": {}}, 5, ["t", "t"]),
    ("t-plus-1", {"store": []}, 5, ["t", "t"]),
    ("t-plus-1", {"stale": True}, 5, ["t", "t"]),
    ("t-plus-1", {"fail_patches": [[R4_KEYS[0], "t-plus-1"], [R4_KEYS[1], "t"]]}, 6, ["t", "t-plus-1"]),
    ("t-plus-1", {"late": {"netpol": {}}}, 7, ["t-plus-1", "t-plus-1"]),
    ("check", {}, 0, ["t", "t"]),
    ("check", {"fail_get": ["ciliumnetworkpolicies.cilium.io"]}, 1, ["t", "t"]),
    ("check", {"netpol": {}}, 4, ["t", "t"]),
    ("check", {"cnp": _fake_cluster("any")["cnp"]}, 4, ["any", "any"]),
], ids=["flips", "unreadable", "no-such-epoch", "no-ready-pod", "drift", "patch-refused", "no-agent", "agent-unreadable",
        "stale-agent", "rollback-fails", "drift-afterwards", "check", "check-unreadable", "check-finds-drift", "check-unknown-epoch"])
def test_flip_ends_the_same_without_a_log(tmp_path, dead_log, target, change, code, epochs):
    r, after = _run_flip(tmp_path, {**_fake_cluster(), "warns": True, **change}, target, stdout=dead_log, stderr=dead_log)
    assert (r.returncode, _live_epochs(after)) == (code, epochs)

def test_flip_finishes_with_a_log_at_its_size_limit(tmp_path):
    """Here, the system answers a write with a signal that kills bash unless it is ignored."""
    cmd = ["bash", "-c", 'ulimit -f 1024 && exec bash "$@"', "-", str(SCRIPTS / "epoch-flip.sh"), "t-plus-1", str(MANIFESTS)]
    with open(tmp_path / "log", "ab") as log:
        log.truncate(1024 * 1024)
        r, after = _run_with_cluster(tmp_path, _fake_cluster(), cmd, stdout=log, stderr=log)
    assert (r.returncode, _live_epochs(after)) == (0, ["t-plus-1", "t-plus-1"])

# Parts of kubectl's command line, in the order in which the flip calls it
PREFLIGHT, R2_FLIPS, R0_FLIPS, BARRIER = "clusterwide", "r2-allow-r4-edge.fwd", "r0-allow-r4-edge.fwd", "policy wait"
R2_RETURNS = "r2-allow-r4-edge.rev"

@pytest.mark.parametrize("name", ["SIGHUP", "SIGINT", "SIGQUIT", "SIGTERM"])
def test_flip_can_be_stopped_before_its_first_patch(tmp_path, name):
    """By closing the terminal, by Ctrl-C, by Ctrl-\\ or by kill."""
    r, after = _run_flip(tmp_path, {**_fake_cluster(), "signal": [name, PREFLIGHT]})
    assert r.returncode == 1, r.stderr
    assert after["patches"] == []

@pytest.mark.parametrize("name, call, code, epochs", [
    ("SIGINT", R2_FLIPS, 0, ["t-plus-1", "t-plus-1"]),
    ("SIGHUP", R0_FLIPS, 0, ["t-plus-1", "t-plus-1"]),
    ("SIGINT", R0_FLIPS, 0, ["t-plus-1", "t-plus-1"]),
    ("SIGTSTP", R0_FLIPS, 0, ["t-plus-1", "t-plus-1"]),  # Ctrl-Z
    ("SIGQUIT", R0_FLIPS, 4, ["t", "t"]),
    ("SIGTERM", R0_FLIPS, 4, ["t", "t"]),
    ("SIGINT", BARRIER, 0, ["t-plus-1", "t-plus-1"]),
    ("SIGTERM", BARRIER, 5, ["t", "t"]),
    ("SIGINT", R2_RETURNS, 4, ["t", "t"]),
    ("SIGTERM", R2_RETURNS, 6, ["t", "t-plus-1"]),
])
def test_flip_finishes_once_it_has_begun(tmp_path, name, call, code, epochs):
    """A signal ends at most one call of kubectl, which is a failure like any other."""
    st = {**_fake_cluster(), "signal": [name, call]}
    if call == R2_RETURNS:
        st["fail_patches"] = [[R4_KEYS[0], "t-plus-1"]]
    r, after = _run_flip(tmp_path, st)
    assert (r.returncode, _live_epochs(after)) == (code, epochs), r.stderr

@needs_oqs
@needs_yq
def test_gate_execute_drives_real_flip(signed):
    """The unmodified command line, validator and flip script included."""
    world, rec = signed; tmp, man = world
    r, after = _run_with_cluster(tmp, _fake_cluster(), _cli_args(tmp, rec, man, ["--execute"]))
    assert r.returncode == 0, r.stderr
    assert _live_epochs(after) == ["t-plus-1", "t-plus-1"]
    assert json.loads((tmp/"state.json").read_text()) == {"last_seq": 1}
    assert r.stdout.index("ATTESTATION VERIFIED") < r.stdout.index("PATCHED")

@needs_oqs
@needs_yq
@pytest.mark.parametrize("fault, code, last_seq", [
    ("bad-record", 1, 0), ("bad-manifest", 2, 0), ("no-liboqs", 10, 0), ("no-ready-pod", 23, 1), ("patch-refused", 24, 1)])
def test_gate_exit_code_survives_a_dead_log(signed, dead_log, monkeypatch, fault, code, last_seq):
    """Python itself would exit with 1 or 120 when it cannot write a message."""
    world, rec = signed; tmp, man = world
    st = _fake_cluster()
    if fault == "bad-record":
        rec["cutover_seq"] = 2
    elif fault == "bad-manifest":
        p = man / "r1-store-ot.yaml"; p.write_text(p.read_text().replace("ring: r2-inventory", "ring: r4-edge"))
        rec["manifests_sha384"] = gate.manifests_sha384(man); _sign_all(tmp, rec)
    elif fault == "no-liboqs":
        (tmp / "oqs.py").write_text("raise ImportError\n"); monkeypatch.setenv("PYTHONPATH", str(tmp))
    elif fault == "no-ready-pod":
        st["ready_epochs"] = []
    else:
        st["fail_patches"] = [[R4_KEYS[0], "t-plus-1"]]
    r, after = _run_with_cluster(tmp, st, _cli_args(tmp, rec, man, ["--execute"]), stderr=dead_log)
    assert (r.returncode, _live_epochs(after)) == (code, ["t", "t"])
    assert json.loads((tmp/"state.json").read_text()) == {"last_seq": last_seq}

@needs_oqs
@needs_yq
@pytest.mark.parametrize("quiet, code", [({}, 2), ({"validate-cnp.sh": "exit 0\n"}, 1)], ids=["validator", "gate"])
def test_gate_does_not_flip_if_nobody_can_read_it(signed, dead_log, quiet, code):
    """Its line on stdout is the only place that shows the time and the last sequence number of the decision."""
    world, rec = signed; tmp, man = world
    scripts = _sign_scripts(tmp, rec, quiet)
    r, after = _run_with_cluster(
        tmp, _fake_cluster(), _cli_args(tmp, rec, man, ["--execute"], script=scripts / GATE.name), stdout=dead_log)
    assert r.returncode == code
    assert "GATE BLOCKED" in r.stderr
    assert _live_epochs(after) == ["t", "t"]
    assert json.loads((tmp/"state.json").read_text()) == {"last_seq": 0}

@needs_oqs
@needs_yq
@pytest.mark.parametrize("name, call, code, epochs", [
    ("SIGHUP", PREFLIGHT, 21, ["t", "t"]),
    ("SIGINT", PREFLIGHT, 21, ["t", "t"]),
    ("SIGHUP", R0_FLIPS, 0, ["t-plus-1", "t-plus-1"]),
    ("SIGINT", R0_FLIPS, 0, ["t-plus-1", "t-plus-1"]),
    ("SIGQUIT", R0_FLIPS, 24, ["t", "t"]),
    ("SIGTERM", R0_FLIPS, 24, ["t", "t"]),
])
def test_gate_says_how_the_flip_ended_after_a_signal(signed, name, call, code, epochs):
    world, rec = signed; tmp, man = world
    r, after = _run_with_cluster(tmp, {**_fake_cluster(), "signal": [name, call]}, _cli_args(tmp, rec, man, ["--execute"]))
    assert (r.returncode, _live_epochs(after)) == (code, epochs), r.stderr
    assert json.loads((tmp/"state.json").read_text()) == {"last_seq": 1}

@needs_oqs
@needs_yq
def test_flip_goes_on_under_nohup(signed):
    """Then the terminal may be closed at any time."""
    world, rec = signed; tmp, man = world
    cmd = ["bash", "-c", "trap '' HUP; exec \"$@\"", "-", *_cli_args(tmp, rec, man, ["--execute"])]
    r, after = _run_with_cluster(tmp, {**_fake_cluster(), "signal": ["SIGHUP", PREFLIGHT]}, cmd)
    assert (r.returncode, _live_epochs(after)) == (0, ["t-plus-1", "t-plus-1"]), r.stderr

@needs_oqs
def test_signals_after_the_flip_do_not_change_the_exit_code(signed):
    """They begin when the flip script ends and stop when the gate has gone."""
    world, rec = signed; tmp, man = world
    keep_on = "(while kill -HUP $PPID && kill -INT $PPID && kill -QUIT $PPID && kill $PPID; do :; done) >/dev/null 2>&1 &\n"
    scripts = _sign_scripts(tmp, rec, {"validate-cnp.sh": "exit 0\n", "epoch-flip.sh": keep_on + "exit 6\n"})
    r = subprocess.run(_cli_args(tmp, rec, man, ["--execute"], script=scripts / GATE.name), capture_output=True, text=True, timeout=30)
    assert r.returncode == 26, r.stderr

@needs_oqs
def test_flip_that_cannot_start_is_not_reported_as_blocked(signed, monkeypatch):
    world, rec = signed; tmp, man = world
    scripts = _sign_scripts(tmp, rec, {"validate-cnp.sh": "exit 0\n"})
    def run(cmd, _real=subprocess.run, **kwargs):
        if cmd[1].endswith("epoch-flip.sh"):
            raise BlockingIOError("no more processes")
        return _real(cmd, **kwargs)
    monkeypatch.setattr(gate.subprocess, "run", run)
    assert gate.run_cli(_cli_args(tmp, rec, man, ["--execute"])[2:], _scripts_dir=scripts) == 21
    assert json.loads((tmp/"state.json").read_text()) == {"last_seq": 1}

@needs_oqs
def test_snapshot_that_cannot_be_deleted_does_not_hide_the_flip(signed, monkeypatch):
    """For example because the disk has become read-only. Here, the flip puts a symlink in its place."""
    world, rec = signed; tmp, man = world
    monkeypatch.setattr(gate.tempfile, "tempdir", str(tmp))
    swap = 'd=$(dirname "$(dirname "$0")"); mv "$d" "$d.moved"; ln -s "$d.moved" "$d"; exit 6\n'
    scripts = _sign_scripts(tmp, rec, {"validate-cnp.sh": "exit 0\n", "epoch-flip.sh": swap})
    assert gate.run_cli(_cli_args(tmp, rec, man, ["--execute"])[2:], _scripts_dir=scripts) == 26


@needs_oqs
@pytest.mark.parametrize("name", ["cutover_gate.py", "epoch-flip.sh", "validate-cnp.sh"])
def test_changed_script_blocked(signed, name):
    world, rec = signed; tmp, man = world
    scripts = _copy_scripts(tmp, {name: (SCRIPTS / name).read_text() + "# changed\n"})
    cmd = _cli_args(tmp, rec, man, ["--execute"], script=scripts / GATE.name)
    r, after = _run_with_cluster(tmp, _fake_cluster(), cmd)
    assert r.returncode == 1
    assert "scripts_sha384 mismatch" in r.stderr
    assert _live_epochs(after) == ["t", "t"]
    assert json.loads((tmp/"state.json").read_text()) == {"last_seq": 0}

def test_symlinked_script_blocked(world):
    scripts = _copy_scripts(world[0]); flip = scripts / "epoch-flip.sh"
    flip.unlink(); flip.symlink_to(SCRIPTS / flip.name)
    with pytest.raises(ValueError, match="without following symlinks"):
        gate._snapshot_scripts(scripts, world[0] / "snapshot")

@needs_oqs
def test_script_changed_after_the_check_has_no_effect(signed, monkeypatch):
    world, rec = signed; tmp, man = world
    scripts = _sign_scripts(tmp, rec, {"validate-cnp.sh": "exit 0\n", "epoch-flip.sh": "exit 0\n"})
    def check_then_change(*args, _real=gate.verify_attestation):
        verdict = _real(*args)
        for name in gate.SCRIPTS:
            (scripts / name).write_text("exit 9\n")
        return verdict
    monkeypatch.setattr(gate, "verify_attestation", check_then_change)
    assert gate.run_cli(_cli_args(tmp, rec, man, ["--execute"])[2:], _scripts_dir=scripts) == 0

@needs_oqs
def test_script_changed_only_while_it_is_copied_blocked(signed, monkeypatch, capsys):
    world, rec = signed; tmp, man = world
    scripts = _copy_scripts(tmp); flip = scripts / "epoch-flip.sh"; good = flip.read_text()
    def change_and_copy(*args, _real=gate._snapshot_scripts):
        flip.write_text("exit 0\n"); _real(*args); flip.write_text(good)
    monkeypatch.setattr(gate, "_snapshot_scripts", change_and_copy)
    assert gate.run_cli(_cli_args(tmp, rec, man, ["--execute"])[2:], _scripts_dir=scripts) == 1
    assert "scripts_sha384 mismatch" in capsys.readouterr().err

@needs_oqs
@needs_yq
@pytest.mark.parametrize("stale, code, epoch", [(False, 0, "t-plus-1"), (True, 25, "t")], ids=["flips", "rolls-back"])
def test_gate_run_imports_no_unsigned_file(signed, stale, code, epoch):
    """Python looks for imports next to a script and, for code from stdin or -c, in the current directory."""
    world, rec = signed; tmp, man = world
    scripts = _copy_scripts(tmp); cwd = tmp / "cwd"; cwd.mkdir()
    for module in sys.stdlib_module_names | {"yaml", "oqs"}:
        for folder in (scripts, cwd):
            (folder / f"{module}.py").write_text("raise SystemExit('imported ' + __file__)\n")
    cmd = _cli_args(tmp, rec, man, ["--execute"], script=scripts / GATE.name)
    r, after = _run_with_cluster(tmp, {**_fake_cluster(), "stale": stale}, cmd, cwd=cwd)
    assert (r.returncode, _live_epochs(after)) == (code, [epoch, epoch]), r.stderr


@needs_oqs
@needs_yq
def test_cli_execute_flip_exit_1_distinct_from_gate_blocked(signed):
    world, rec = signed; tmp, man = world
    scripts = _sign_scripts(tmp, rec, {"epoch-flip.sh": "exit 1\n"})
    argv = _cli_args(tmp, rec, man, ["--execute"])[2:]
    rc = gate.run_cli(argv, _scripts_dir=scripts, _require_cluster=False)
    assert rc == 21
    assert json.loads((tmp/"state.json").read_text()) == {"last_seq": 1}


@needs_oqs
def test_negative_last_seq_state_file_blocked(signed):
    world, rec = signed; tmp, man = world
    (tmp / "state.json").write_text(json.dumps({"last_seq": -1}))
    with pytest.raises(ValueError, match="(?i)last_seq|negative|non-negative|invalid"):
        rec_path = tmp / "test_record.yaml"
        rec_path.write_text(yaml.safe_dump(rec), encoding="ascii")
        gate.verify_attestation(
            rec_path, tmp / "artifacts", tmp / "pubkeys", tmp / "trusted_keys.json",
            tmp / "state.json", man, SCRIPTS, 2,
        )


@needs_oqs
def test_symlink_pubkey_rejected_by_nofollow(signed):
    world, rec = signed; tmp, man = world
    alice_pk = tmp / "pubkeys" / "alice.mldsa87.pub"
    real_copy = tmp / "alice_real.pub"
    real_copy.write_bytes(alice_pk.read_bytes())
    alice_pk.unlink()
    alice_pk.symlink_to(real_copy)
    with pytest.raises((ValueError, OSError)):
        rec_path = tmp / "test_record.yaml"
        rec_path.write_text(yaml.safe_dump(rec), encoding="ascii")
        gate.verify_attestation(
            rec_path, tmp / "artifacts", tmp / "pubkeys", tmp / "trusted_keys.json",
            tmp / "state.json", man, SCRIPTS, 2,
        )


@needs_oqs
@needs_yq
@pytest.mark.parametrize("name, options", [("state.lock", []), ("state.lock", ["--execute"]), ("state.tmp", ["--execute"])],
                         ids=["lock-dry-run", "lock", "tmp"])
def test_gate_never_writes_through_a_symlink(signed, name, options):
    """It would empty the file that the link points to, even in a dry run."""
    world, rec = signed; tmp, man = world
    other = tmp / "other"; other.write_text("important")
    (tmp / name).symlink_to(other)
    r, after = _run_with_cluster(tmp, _fake_cluster(), _cli_args(tmp, rec, man, options))
    assert r.returncode == 1
    assert "GATE BLOCKED" in r.stderr and f"/{name}'" in r.stderr
    assert other.read_text() == "important"
    assert _live_epochs(after) == ["t", "t"]
    assert json.loads((tmp / "state.json").read_text()) == {"last_seq": 0}

@needs_oqs
def test_init_state_refuses_a_dangling_symlink(signed):
    world, rec = signed; state = world[0] / "state.json"; other = world[0] / "other"
    state.unlink(); state.symlink_to(other)
    with pytest.raises(OSError):
        run(world, rec, init_state=True)
    assert not other.exists()


def _validate_guard(tmp_path, name, change):
    """What the validator says to manifests in which `change` edited the spec of this policy or binding."""
    man = tmp_path / "manifests"; shutil.copytree(MANIFESTS, man)
    p = man / "admission-ring-guard.yaml"
    docs = list(yaml.safe_load_all(p.read_text(encoding="ascii")))
    [spec] = [d["spec"] for d in docs if d["metadata"]["name"] == name]
    change(spec)
    p.write_text(yaml.safe_dump_all(docs, sort_keys=False), encoding="ascii")
    return _validate(man)


@needs_yq
@weaker_guards
def test_mutant_guard_blocked(tmp_path, name, change):
    assert _validate_guard(tmp_path, name, change).returncode == 1


@needs_yq
@pytest.mark.parametrize("guard", GUARDS)
@pytest.mark.parametrize("old, new", [("", "-2"), ("-binding", "-binding-2"), ("-binding", "")],
                         ids=["policy", "binding", "binding-like-policy"])
def test_mutant_guard_renamed_blocked(tmp_path, guard, old, new):
    r = _mutant(tmp_path, "admission-ring-guard.yaml", f"  name: {guard}{old}\n", f"  name: {guard}{new}\n")
    assert r.returncode != 0
    assert "unexpected ValidatingAdmissionPolicy" in r.stderr
    assert f"missing ValidatingAdmissionPolicy or Binding: ['{guard}']" in r.stderr


GUARD_MATCHES = [
    pytest.param(doc["metadata"]["name"], i, key, value, id=f"{doc['metadata']['name']}-{i}-{value}")
    for doc in yaml.safe_load_all((MANIFESTS / "admission-ring-guard.yaml").read_text(encoding="ascii"))
    if doc["kind"] == "ValidatingAdmissionPolicy"
    for i, rule in enumerate(doc["spec"]["matchConstraints"]["resourceRules"])
    for key in ("operations", "resources") for value in rule[key]]

@needs_yq
@pytest.mark.parametrize("guard, i, key, value", GUARD_MATCHES)
def test_mutant_vap_overlooks_a_write_blocked(tmp_path, guard, i, key, value):
    r = _validate_guard(tmp_path, guard, lambda spec: spec["matchConstraints"]["resourceRules"][i][key].remove(value))
    assert r.returncode != 0


@needs_yq
@pytest.mark.parametrize("old, new", [
    ("has(s.configMap)", "has(s.podCertificate)"), ("has(s.configMap)", "!has(s.serviceAccountToken)"),
    ("!has(p.hostPort)", "true"), ("|SYS_PTRACE", ""),
    ("(?i)", ""), ("(CAP_)?", ""), ("[^A-Za-z_]", "[^A-Za-z_ ]"),
    ("!= 'kubernetes.io/service-account-token'", "!= 'kubernetes.io/token'"), ("request.operation == 'UPDATE' &&", ""),
    ("'ALL' in", "true ||"), ("n == 'NET_BIND_SERVICE'", "n != 'SYS_ADMIN'"),
    ("[0-9a-f]{64}$", ""), ("o.image == c.image", "true"), ("!has(v.image)", "true"),
    ("['ring', 'epoch']", "['ring']"),
    ("has(v.secret) ||", "has(v.secret) || has(v.nfs) ||"), ("v, has(v.configMap)", "v, !has(v.hostPath) || has(v.configMap)"),
    ("has(v.csi) && v.csi.driver == 'csi.spiffe.io' &&", "has(v.csi) &&"), ("has(v.csi.readOnly) && v.csi.readOnly", "true"),
    ("request.operation == 'UPDATE'\n", "'true'\n"), ("has(oldObject.spec.volumeAttributesClassName) &&", ""),
    (", 'ring4-edge'].all(r,", "].all(r,"), ("== r) ==\n", "== r) !=\n"), ("== r))", "== r) || r == 'ring4-edge')"),
    ("object.spec.mountOptions == oldObject.spec.mountOptions)", "true)"),
])
def test_mutant_vap_weakened_rule_blocked(tmp_path, old, new):
    r = _mutant(tmp_path, "admission-ring-guard.yaml", old, new)
    assert r.returncode != 0
    assert "CEL expressions" in r.stderr


@needs_yq
@pytest.mark.parametrize("rule", ["hostNetwork", "hostPort"])
def test_mutant_vap_host_escape_rule_removed_blocked(tmp_path, rule):
    def change(spec):
        spec["validations"] = [v for v in spec["validations"] if rule not in v["expression"]]
    assert _validate_guard(tmp_path, POD_GUARD, change).returncode != 0


@needs_yq
def test_mutant_vap_omitted_ring_label_allowed_blocked(tmp_path):
    def change(spec):
        rule = spec["validations"][0]
        required = "has(object.metadata.labels) && 'ring' in object.metadata.labels &&"
        assert rule["expression"].startswith(required)
        optional = "!has(object.metadata.labels) || !('ring' in object.metadata.labels) ||"
        rule["expression"] = rule["expression"].replace(required, optional, 1)
    assert _validate_guard(tmp_path, POD_GUARD, change).returncode != 0


@needs_yq
def test_flip_duplicate_yaml_key_manifest_blocked(tmp_path):
    man = tmp_path / "manifests"; shutil.copytree(MANIFESTS, man)
    p = man / "r2-inventory.yaml"
    txt = p.read_text(encoding="ascii")
    assert 'epoch: "t-plus-1"' in txt
    p.write_text(txt.replace('epoch: "t-plus-1"', 'epoch: "t"\n            epoch: "t-plus-1"', 1), encoding="ascii")

    bindir, sf = _install_fake_kubectl(tmp_path, _fake_cluster())
    env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ["PATH"], FAKE_KUBE_STATE=str(sf))

    res = subprocess.run(
        ["bash", str(REPO / "scripts/epoch-flip.sh"), "t", str(man)],
        capture_output=True, text=True, env=env,
    )
    assert res.returncode != 0
    assert "Duplicate YAML key" in (res.stdout + res.stderr)


# ---- v13.0: storage ----

PROVISIONER = "system:serviceaccount:storage:csi-provisioner"
# Two rings with storage: the namespace, the storage class, the driver and the account that makes the volumes. The gate reads
# the epoch from the files of these two rings, where the storage classes stand as well.
ENTRIES = [("ring0-identity", "ring0", "hostpath.csi.k8s.io", PROVISIONER), ("ring2-inventory", "ring2", "nfs.csi.k8s.io", PROVISIONER)]
SETTINGS = {"parameters": {"server": "192.0.2.1", "share": "/ring2"}, "mountOptions": ["nfsvers=4.1", "hard"]}

def _entry(ns, storage_class, driver, account):
    return (f"(r == '{ns}' && object.spec.storageClassName == '{storage_class}' && object.spec.csi.driver == '{driver}' "
            f"&& request.userInfo.username == '{account}')")

def _expressions(stderr, policy):
    """What the validator prints for this policy, once an expression is not the one that belongs to the entries."""
    [found] = re.findall(rf"FAIL: {policy} CEL expressions .*:\n((?:    .*\n)+)", stderr)
    return [text.strip() for text in found.splitlines()]

def _list_storage(man, entries, classes=None):
    """Adds storage as OPERATIONS.md says: the classes to the files of their rings, the entries to the rule about volumes."""
    for ns, storage_class, driver, _ in entries if classes is None else classes:
        with open(man / f"r{ns[4:]}.yaml", "a") as fh:
            fh.write("---\n" + yaml.safe_dump({
                "apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": storage_class},
                "provisioner": driver, **(SETTINGS if driver == "nfs.csi.k8s.io" else {})}))
    _append_entries(man, "".join(f" || {_entry(*entry)}" for entry in entries))

def _append_entries(man, text):
    """Then the validator says what the expressions of both policies have to be."""
    p = man / "admission-ring-guard.yaml"
    docs = list(yaml.safe_load_all(p.read_text(encoding="ascii")))
    rules = {doc["metadata"]["name"]: doc["spec"].get("validations") for doc in docs}
    rules[VOLUME_GUARD][0]["expression"] += text
    p.write_text(yaml.safe_dump_all(docs, sort_keys=False), encoding="ascii")
    asked = _validate(man).stderr
    for policy in (CLAIM_GUARD, VOLUME_GUARD):
        for rule, text in zip(rules[policy], _expressions(asked, policy), strict=True):
            rule["expression"] = text
    p.write_text(yaml.safe_dump_all(docs, sort_keys=False), encoding="ascii")

@pytest.fixture(scope="session")
def manifests_with_storage(tmp_path_factory):
    man = tmp_path_factory.mktemp("storage") / "manifests"; shutil.copytree(MANIFESTS, man)
    _list_storage(man, ENTRIES)
    return man

@pytest.fixture
def with_storage(tmp_path, manifests_with_storage):
    return shutil.copytree(manifests_with_storage, tmp_path / "manifests")

@needs_yq
def test_listed_storage_accepted(with_storage):
    r = _validate(with_storage)
    assert r.returncode == 0, r.stderr
    p = with_storage / "admission-ring-guard.yaml"
    assert all(p.read_text().count(entry[3]) == len(ENTRIES) for entry in ENTRIES)

@needs_yq
def test_storage_as_documented(tmp_path):
    man = tmp_path / "manifests"; shutil.copytree(MANIFESTS, man)
    storage_class, entry = (textwrap.dedent(text) for text in re.findall(
        r" ```(?:yaml)?\n(.*?) *```", documented("OPERATIONS.md", "Give a Ring Storage"), re.S))
    with open(man / "r1-store-ot.yaml", "a") as fh:
        fh.write(storage_class)
    _append_entries(man, f" {entry.strip()}")
    r = _validate(man)
    assert r.returncode == 0, r.stderr

@needs_yq
@pytest.mark.parametrize("entries, classes, message", [
    (ENTRIES, ENTRIES[:1], "storage class 'ring2' is listed with the driver 'nfs.csi.k8s.io', but there is no signed"),
    (ENTRIES[:1], ENTRIES, "StorageClass 'ring2' must be listed exactly once in ring-volume-guard, for one ring (found 0)"),
    ([*ENTRIES, ("ring4-edge", *ENTRIES[1][1:])], ENTRIES, "StorageClass 'ring2' must be listed exactly once in ring-volume-guard, "
                                                          "for one ring (found 2)"),
    ([("default", *ENTRIES[0][1:])], ENTRIES[:1], "'ring0' is listed for 'default', which is no ring namespace"),
], ids=["no-class", "no-entry", "two-rings", "no-ring"])
def test_mutant_storage_entry_blocked(tmp_path, entries, classes, message):
    man = tmp_path / "manifests"; shutil.copytree(MANIFESTS, man)
    _list_storage(man, entries, classes)
    r = _validate(man)
    assert r.returncode == 1
    assert message in r.stderr
    assert "CEL expressions" not in r.stderr

@needs_yq
@pytest.mark.parametrize("old, new, message", [
    ("provisioner: nfs.csi.k8s.io", "provisioner: hostpath.csi.k8s.io", "but there is no signed StorageClass"),
    ("share: /ring2", "share: '${pvc.name}'", "StorageClass 'ring2' must not have ${...} in its parameters"),
    ("share: /ring2", "csi.storage.k8s.io/node-publish-secret-name: \"${pvc.annotations['x']}\"", "must not have ${...} in its"),
    ("  name: ring2\n", "  name: ring2\n  annotations: {storageclass.kubernetes.io/is-default-class: 'true'}\n",
     "StorageClass metadata keys must be exactly ['name']"),
    ("kind: StorageClass\n", "kind: StorageClass\nspec: {}\n", "forbidden top-level keys ['spec']"),
    ("apiVersion: storage.k8s.io/v1\n", "apiVersion: storage.k8s.io/v1beta1\n", "StorageClass must use apiVersion"),
], ids=["driver", "name-of-the-claim", "secret-chosen-by-the-claim", "default-class", "spec", "api-version"])
def test_mutant_storage_class_blocked(with_storage, old, new, message):
    p = with_storage / "r2-inventory.yaml"; text = p.read_text()
    assert text.count(old) == 1
    p.write_text(text.replace(old, new))
    r = _validate(with_storage)
    assert r.returncode == 1
    assert message in r.stderr

@needs_yq
@pytest.mark.parametrize("old, new", [
    ("object.spec.storageClassName == 'ring2'", "object.spec.storageClassName == 'ring4'"),
    (" && !has(object.spec.dataSource)", ""), (" && !has(object.spec.dataSourceRef)", ""), (" && has(object.spec.csi)", ""),
    ("(r == 'ring2-inventory' &&", "(r != 'ring2-inventory' &&"), (f"{PROVISIONER}'", f"{PROVISIONER}' || true"),
    ("request.operation == 'CREATE' && has(object.spec.csi)", "has(object.spec.csi)"),
], ids=["other-class-for-claims", "snapshot", "data-source-ref", "any-type", "other-rings", "any-account", "updates"])
def test_mutant_storage_rule_blocked(with_storage, old, new):
    p = with_storage / "admission-ring-guard.yaml"
    docs = list(yaml.safe_load_all(p.read_text(encoding="ascii")))
    rule = next(rule for doc in docs for rule in doc["spec"].get("validations", []) if old in rule["expression"])
    rule["expression"] = rule["expression"].replace(old, new, 1)
    p.write_text(yaml.safe_dump_all(docs, sort_keys=False), encoding="ascii")
    r = _validate(with_storage)
    assert r.returncode == 1
    assert "CEL expressions do not match" in r.stderr

def _volumes_of(entries):
    """One volume for each entry, as its provisioner makes it."""
    return [_volume(ns, storage_class, driver, **({"mountOptions": [*SETTINGS["mountOptions"]]} if driver == "nfs.csi.k8s.io" else {}))
            for ns, storage_class, driver, _ in entries]

@needs_oqs
@needs_yq
def test_gate_flips_a_cluster_with_listed_storage(signed):
    world, rec = signed; tmp, man = world
    _list_storage(man, ENTRIES)
    rec["manifests_sha384"] = gate.manifests_sha384(man); _sign_all(tmp, rec)
    st = _fake_cluster(man=man); st["volumes"] += _volumes_of(ENTRIES)
    st["volumes"].append({"metadata": {"name": "for-nobody"}, "spec": {"storageClassName": "ring0", "hostPath": {"path": "/"}}})
    r, after = _run_with_cluster(tmp, st, _cli_args(tmp, rec, man, ["--execute"]))
    assert r.returncode == 0, r.stderr
    assert _live_epochs(after) == ["t-plus-1", "t-plus-1"]

@needs_yq
@pytest.mark.parametrize("change", [
    lambda spec: spec.update(storageClassName="ring0"), lambda spec: spec.pop("storageClassName"),
    lambda spec: spec["csi"].update(driver="hostpath.csi.k8s.io"), lambda spec: spec.update(hostPath=spec.pop("csi")),
    lambda spec: spec["claimRef"].update(namespace="ring3-pii"),
    lambda spec: spec["mountOptions"].append("ip=192.0.2.66"), lambda spec: spec["mountOptions"].reverse(),
    lambda spec: spec.pop("mountOptions"),
], ids=["class", "no-class", "driver", "type", "ring", "more-options", "order-of-options", "no-options"])
def test_flip_old_volume_blocked(tmp_path, with_storage, change):
    st = _fake_cluster(man=with_storage); st["volumes"] += _volumes_of(ENTRIES)
    assert _run_flip(tmp_path, st, epoch="check", man=with_storage)[0].returncode == 0
    change(st["volumes"][-1]["spec"])
    r, after = _run_flip(tmp_path, st, man=with_storage)
    assert r.returncode == 4
    ns = st["volumes"][-1]["spec"]["claimRef"]["namespace"]
    assert f"can have made: ['pv-ring2-inventory for {ns}/data']" in r.stderr
    assert _live_epochs(after) == ["t", "t"]

@needs_yq
@pytest.mark.parametrize("change", [
    lambda sc: sc.update(provisioner="other"), lambda sc: sc["parameters"].update(share="/ring3"), lambda sc: sc.pop("parameters"),
    lambda sc: sc["mountOptions"].append("ip=192.0.2.66"), lambda sc: sc.update(reclaimPolicy="Retain"),
    lambda sc: sc.update(volumeBindingMode="WaitForFirstConsumer"), lambda sc: sc.update(allowVolumeExpansion=False),
    lambda sc: sc.update(fromALaterVersion=True),
], ids=["provisioner", "parameter", "no-parameters", "options", "reclaim-policy", "binding-mode", "expansion", "unknown-field"])
def test_flip_changed_storage_class_blocked(tmp_path, with_storage, change):
    st = _fake_cluster(man=with_storage); change(st["classes"]["ring2"])
    r, after = _run_flip(tmp_path, st, man=with_storage)
    assert r.returncode == 4
    assert "live StorageClass ring2 drifted from signed manifests" in r.stderr
    assert _live_epochs(after) == ["t", "t"]

@needs_yq
def test_flip_without_live_storage_class_blocked(tmp_path, with_storage):
    st = _fake_cluster(man=with_storage); del st["classes"]["ring2"]
    r, after = _run_flip(tmp_path, st, man=with_storage)
    assert r.returncode == 4
    assert "kubectl get storageclasses.storage.k8s.io ring2 failed" in r.stderr
    assert _live_epochs(after) == ["t", "t"]


# ---- v13.0: names (SPIFFE/SPIRE) ----

@pytest.fixture
def with_names(tmp_path):
    """The manifests of a site that gives the rings names, as OPERATIONS.md says."""
    man = shutil.copytree(MANIFESTS, tmp_path / "manifests")
    shutil.copy(REPO / "spiffe" / "ring-names.yaml", man)
    return man

def _put_on_epoch_t(man):
    for name in ("r0-identity.yaml", "r2-inventory.yaml", "ring-names.yaml"):
        p = man / name
        p.write_text(re.sub(r'epoch: "?t-plus-1"?', "epoch: t", p.read_text()))

@needs_yq
@pytest.mark.parametrize("epoch", ["t", "t-plus-1"])
def test_names_accepted(with_names, epoch):
    if epoch == "t":
        _put_on_epoch_t(with_names)
    r = _validate(with_names)
    assert r.returncode == 0, r.stderr

def _names_change(rule, **fields):
    """These fields of the spec, or without them (None)."""
    def change(docs):
        spec = docs[["rings", "ring4-edge"].index(rule)]["spec"]
        spec.update(fields)
        for key in [key for key, value in fields.items() if value is None]:
            del spec[key]
    return change

TRUST = "spiffe://{{ .TrustDomain }}/"
# What would give a pod another name, or give one to a pod that should not have it.
WRONG_NAMES = {
    "one-rule-missing": lambda docs: docs.pop(0), "r4-missing": lambda docs: docs.pop(),
    "one-more": lambda docs: docs.append(copy.deepcopy(docs[1]) | {"metadata": {"name": "more"}}),
    "name-from-a-label": _names_change("rings", spiffeIDTemplate=TRUST + '{{ index .PodMeta.Labels "app" }}'),
    "name-of-another-ring": _names_change("rings", spiffeIDTemplate=TRUST + "ring2-inventory"),
    "every-namespace": _names_change("rings", namespaceSelector=None),
    "r4-in-the-first-rule": _names_change("rings", namespaceSelector={"matchExpressions": [
        {"key": "kubernetes.io/metadata.name", "operator": "In", "values": NAMESPACES}]}),
    "by-another-label": _names_change("rings", namespaceSelector={"matchExpressions": [
        {"key": "ring", "operator": "In", "values": NAMESPACES[:4]}]}),
    "no-epoch-in-the-name": _names_change("ring4-edge", spiffeIDTemplate=TRUST + "{{ .PodMeta.Namespace }}"),
    "every-epoch": _names_change("ring4-edge", podSelector=None),
    "other-epoch": _names_change("ring4-edge", podSelector={"matchLabels": {"epoch": "t"}}),
    "no-class": _names_change("rings", className=None), "other-class": _names_change("ring4-edge", className="x"),
    "one-day": _names_change("rings", ttl="24h"), "default-lifetime": _names_change("ring4-edge", ttl=None),
    "admin": _names_change("rings", admin=True), "downstream": _names_change("rings", downstream=True),
    "other-trust-domain": _names_change("rings", federatesWith=["x.example"]),
    "labelled": lambda docs: docs[0]["metadata"].update(labels={"x": "y"}),
    "api-version": lambda docs: docs[0].update(apiVersion="spire.spiffe.io/v1alpha2"),
    "other-kind": lambda docs: docs[0].update(kind="ClusterStaticEntry"),
}

@needs_yq
@pytest.mark.parametrize("change", WRONG_NAMES.values(), ids=WRONG_NAMES)
def test_mutant_names_blocked(with_names, change):
    p = with_names / "ring-names.yaml"
    docs = list(yaml.safe_load_all(p.read_text())); change(docs)
    p.write_text(yaml.safe_dump_all(docs))
    r = _validate(with_names)
    assert r.returncode == 1
    assert "FAIL: with names for SPIRE" in r.stderr or "FAIL: ring-names.yaml" in r.stderr

@needs_oqs
@needs_yq
def test_gate_flips_a_cluster_with_names(signed):
    world, rec = signed; tmp, man = world
    shutil.copy(REPO / "spiffe" / "ring-names.yaml", man)
    rec["manifests_sha384"] = gate.manifests_sha384(man); _sign_all(tmp, rec)
    r, after = _run_with_cluster(tmp, _fake_cluster(man=man), _cli_args(tmp, rec, man, ["--execute"]))
    assert r.returncode == 0, r.stderr
    assert (_live_epochs(after), _patched(after)) == (["t-plus-1"] * 3, "r2 r0 ring4-edge")

@pytest.mark.parametrize("target", ["t", "t-plus-1"])
def test_flip_and_check_a_cluster_with_names(tmp_path, with_names, target):
    old = {"t": "t-plus-1", "t-plus-1": "t"}[target]
    st = _fake_cluster(old, with_names)
    st["names"]["elsewhere"] = {"className": "x", "spiffeIDTemplate": TRUST + "x"}  # for another SPIRE in this cluster
    for epoch, live in (("check", old), (target, target), ("check", target)):
        r, st = _run_flip(tmp_path, st, epoch, with_names)
        assert (r.returncode, _live_epochs(st)) == (0, [live] * 3), r.stderr
    assert _patched(st) == "r2 r0 ring4-edge"

@pytest.mark.parametrize("change, code, epochs, patched", [
    ({"fail_patches": [[R4_KEYS[1], "t-plus-1"]]}, 4, ["t", "t", "t"], ""),
    ({"stale": True}, 5, ["t", "t", "t"], "r2 r0 r0 r2"),  # The names have not been touched yet.
    ({"fail_patches": [[NAMES_KEY, "t-plus-1"]]}, 4, ["t", "t", "t"], "r2 r0 r0 r2"),
    ({"lost_replies": [[NAMES_KEY, "t-plus-1"]]}, 4, ["t", "t", "t"], "r2 r0 ring4-edge ring4-edge r0 r2"),
    ({"lost_replies": [[NAMES_KEY, "t-plus-1"], [NAMES_KEY, "t"]]}, 4, ["t", "t", "t"], "r2 r0 ring4-edge ring4-edge r0 r2"),
    ({"lost_replies": [[NAMES_KEY, "t-plus-1"]], "fail_patches": [[NAMES_KEY, "t"]]}, 6, ["t", "t", "t-plus-1"],
     "r2 r0 ring4-edge r0 r2"),
    ({"fail_patches": [[NAMES_KEY, "t-plus-1"], [R4_KEYS[1], "t"]]}, 6, ["t", "t-plus-1", "t"], "r2 r0 r0"),
    ({"fail_patches": [[NAMES_KEY, "t-plus-1"]], "fail_read_back": True}, 6, ["t", "t", "t"], "r2 r0 r0 r2"),
], ids=["policy-refused", "stale-agent", "refused", "reply-lost", "both-replies-lost", "names-stay-flipped", "r2-stays-flipped",
        "unreadable"])
def test_flip_failure_with_names(tmp_path, with_names, change, code, epochs, patched):
    r, after = _run_flip(tmp_path, {**_fake_cluster(man=with_names), **change}, man=with_names)
    assert (r.returncode, _live_epochs(after), _patched(after)) == (code, epochs, patched), r.stderr

@pytest.mark.parametrize("change, code, epochs", [
    ({}, 0, ["t-plus-1"] * 3), ({"fail_patches": [[NAMES_KEY, "t-plus-1"]]}, 4, ["t"] * 3),
    ({"lost_replies": [[NAMES_KEY, "t-plus-1"]]}, 4, ["t"] * 3)], ids=["flips", "refused", "reply-lost"])
def test_flip_with_names_ends_the_same_without_a_log(tmp_path, with_names, dead_log, change, code, epochs):
    st = {**_fake_cluster(man=with_names), "warns": True, **change}
    r, after = _run_flip(tmp_path, st, man=with_names, stdout=dead_log, stderr=dead_log)
    assert (r.returncode, _live_epochs(after)) == (code, epochs)

def test_flip_reports_a_name_that_appears_meanwhile(tmp_path, with_names):
    names = _fake_cluster("t-plus-1", with_names)["names"]
    st = {**_fake_cluster(man=with_names), "late": {"names": names | {"more": names["rings"]}}}
    r, after = _run_flip(tmp_path, st, man=with_names)
    assert (r.returncode, _live_epochs(after)) == (7, ["t-plus-1"] * 3), r.stderr
    assert "not as signed: ['more']" in r.stderr

@pytest.mark.parametrize("name, call, code, epoch", [
    ("SIGINT", "ring4-edge.fwd", 0, "t-plus-1"), ("SIGHUP", "ring4-edge.fwd", 0, "t-plus-1"), ("SIGTERM", "ring4-edge.fwd", 4, "t")])
def test_signal_while_the_names_change(tmp_path, with_names, name, call, code, epoch):
    r, after = _run_flip(tmp_path, {**_fake_cluster(man=with_names), "signal": [name, call]}, man=with_names)
    assert (r.returncode, _live_epochs(after)) == (code, [epoch] * 3), r.stderr

STRANGE_NAMES = {
    "r4-gone": (lambda st: st["names"].pop("ring4-edge"), "['ring4-edge']"),
    "one-more": (lambda st: st["names"].update(more=st["names"]["rings"]), "['more']"),
    "changed": (lambda st: st["names"]["rings"].update(admin=True), "['rings']"),
    "class-gone": (lambda st: st["names"]["rings"].pop("className"), "['rings']"),
    "other-epoch": (lambda st: _set_epoch(st, NAMES_KEY, "t-plus-1"), "['ring4-edge']"),
    "no-spire": (lambda st: st.update(groups=["apps"]), "['ring4-edge', 'rings']"),
}

@pytest.mark.parametrize("mode", ["t-plus-1", "check"])
@pytest.mark.parametrize("change, found", STRANGE_NAMES.values(), ids=STRANGE_NAMES)
def test_flip_strange_names_blocked(tmp_path, with_names, change, found, mode):
    st = _fake_cluster(man=with_names); change(st)
    r, after = _run_flip(tmp_path, st, mode, with_names)
    assert r.returncode == 4
    assert f"who gets a name from SPIRE is not as signed: {found}" in r.stderr
    assert after["patches"] == []

@pytest.mark.parametrize("on_the_new_epoch", [[], [NAMES_KEY], R4_KEYS, R4_KEYS[1:], [R4_KEYS[1], NAMES_KEY]], ids=len)
def test_documented_commands_repair_names(tmp_path, with_names, on_the_new_epoch):
    st = _fake_cluster(man=with_names)
    for key in on_the_new_epoch:
        _set_epoch(st, key, "t-plus-1")
    assert _run_flip(tmp_path, st, "check", with_names)[0].returncode == (4 if on_the_new_epoch else 0)
    r, st = _run_with_cluster(tmp_path, st, ["bash", "-ec", "".join(REPAIR[1:])])
    assert (r.returncode, _live_epochs(st)) == (0, ["t"] * 3), r.stderr
    assert _run_flip(tmp_path, st, "check", with_names)[0].returncode == 0

def test_flip_names_that_nobody_has_signed_blocked(tmp_path, with_names):
    r, after = _run_flip(tmp_path, _fake_cluster(man=with_names))
    assert r.returncode == 4
    assert "not as signed: ['ring4-edge', 'rings']" in r.stderr
    assert after["patches"] == []

@pytest.mark.parametrize("fails, message", [
    ("--raw", "kubectl get --raw /apis failed"),
    ("clusterspiffeids.spire.spiffe.io", "kubectl get clusterspiffeids.spire.spiffe.io failed")])
def test_flip_unreadable_names_blocked(tmp_path, with_names, fails, message):
    r, after = _run_flip(tmp_path, {**_fake_cluster(man=with_names), "fail_get": [fails]}, man=with_names)
    assert r.returncode == 4
    assert message in r.stderr
    assert after["patches"] == []
