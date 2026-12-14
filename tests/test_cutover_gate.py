import base64, copy, hashlib, importlib.util, json, shutil, subprocess, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest, yaml

REPO = Path(__file__).resolve().parents[1]
GATE = REPO / "scripts" / "cutover_gate.py"
MANIFESTS = REPO / "manifests"

_spec = importlib.util.spec_from_file_location("cutover_gate", GATE)
gate = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(gate)

try:
    import oqs; HAVE_OQS = True
except ImportError:
    HAVE_OQS = False

needs_oqs = pytest.mark.skipif(not HAVE_OQS, reason="liboqs-python not installed")
needs_yq  = pytest.mark.skipif(shutil.which("yq") is None, reason="yq v4 not installed")


def sha384_text(s): return hashlib.sha384(s.encode()).hexdigest()
def future_utc(m=10):
    return (datetime.now(timezone.utc) + timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%SZ")


def base_record(man_dir: Path):
    return {
        "ring": "R2-inventory",
        "target_epoch": "t-plus-1",
        "cutover_seq": 1,
        "expires_at": future_utc(10),
        "manifests_sha384": gate.manifests_sha384(man_dir),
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
        tmp/"trusted_keys.json", tmp/"state.json", man,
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

def test_non_mapping_record_blocked(world):
    tmp, man = world
    p = tmp / "attestation.yaml"; p.write_text("- a\n- b\n")
    with pytest.raises(ValueError, match="mapping"):
        gate.verify_attestation(p, tmp/"artifacts", tmp/"pubkeys",
            tmp/"trusted_keys.json", tmp/"state.json", man, 2)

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

def test_duplicate_yaml_key_blocked(world):
    tmp, _ = world
    rec = base_record(world[1])
    body = yaml.safe_dump(rec, sort_keys=False)
    body += "target_epoch: t-plus-1\n"
    p = tmp / "attestation.yaml"; p.write_text(body)
    with pytest.raises(Exception, match="duplicate key"):
        gate.verify_attestation(p, tmp/"artifacts", tmp/"pubkeys",
            tmp/"trusted_keys.json", tmp/"state.json", world[1], 2)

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


@pytest.fixture
def signed(world):
    tmp, man = world
    rec = base_record(man); trusted = {}
    rec["quorum_signatures"] = [
        _sign(rec, "alice", tmp/"pubkeys", trusted),
        _sign(rec, "bob",   tmp/"pubkeys", trusted),
    ]
    (tmp / "trusted_keys.json").write_text(json.dumps(trusted))
    return world, rec


@needs_oqs
def test_valid_signed_verifies(signed):
    world, rec = signed
    assert run(world, rec) == ("t-plus-1", 1)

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

def _cli_args(tmp, rec, man, extra=None):
    cmd = [
        sys.executable, str(GATE),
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

@needs_oqs
@needs_yq
def test_cli_execute_advances_state_and_blocks_replay(signed):
    world, rec = signed; tmp, man = world
    mock_flip = tmp / "mock_flip.sh"
    mock_flip.write_text("#!/usr/bin/env bash\necho MOCK_FLIP:$1\nexit 0\n")
    r1 = subprocess.run(_cli_args(tmp, rec, man, ["--execute", "--epoch-flip-script", str(mock_flip)]),
                        capture_output=True, text=True)
    assert r1.returncode == 0, r1.stderr
    assert "MOCK_FLIP:t-plus-1" in r1.stdout
    assert json.loads((tmp/"state.json").read_text()) == {"last_seq": 1}
    # Second execution of the exact same record must fail closed as a replay
    r2 = subprocess.run(_cli_args(tmp, rec, man, ["--execute", "--epoch-flip-script", str(mock_flip)]),
                        capture_output=True, text=True)
    assert r2.returncode == 1
    assert "Replay detected" in r2.stderr

@needs_oqs
@needs_yq
def test_cli_execute_consumes_seq_on_barrier_timeout(signed):
    world, rec = signed; tmp, man = world
    mock_timeout = tmp / "mock_timeout.sh"
    mock_timeout.write_text("#!/usr/bin/env bash\nexit 5\n")
    r1 = subprocess.run(_cli_args(tmp, rec, man, ["--execute", "--epoch-flip-script", str(mock_timeout)]),
                        capture_output=True, text=True)
    assert r1.returncode == 5
    assert json.loads((tmp/"state.json").read_text()) == {"last_seq": 1}
    r2 = subprocess.run(_cli_args(tmp, rec, man, ["--execute", "--epoch-flip-script", str(mock_timeout)]),
                        capture_output=True, text=True)
    assert r2.returncode == 1
    assert "Replay detected" in r2.stderr

@needs_oqs
@needs_yq
def test_cli_broken_airgap_blocks(signed):
    world, rec = signed; tmp, man = world
    p = man/"r1-store-ot.yaml"
    p.write_text(p.read_text().replace("ring: r2-inventory", "ring: r4-edge"))
    rec["manifests_sha384"] = gate.manifests_sha384(man)
    trusted = json.loads((tmp/"trusted_keys.json").read_text())
    rec["quorum_signatures"] = [
        _sign(rec, "alice", tmp/"pubkeys", trusted),
        _sign(rec, "bob",   tmp/"pubkeys", trusted),
    ]
    (tmp/"trusted_keys.json").write_text(json.dumps(trusted))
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

@needs_yq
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
def test_mutant_namespace_missing_ring_label_blocked(tmp_path):
    r = _mutant(tmp_path, "namespaces.yaml",
        "metadata: { name: ring3-pii,       labels: { ring: r3-pii } }",
        "metadata: { name: ring3-pii }")
    assert r.returncode != 0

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
