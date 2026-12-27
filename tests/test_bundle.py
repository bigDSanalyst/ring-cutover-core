"""Evidence bundles: flips through the real gate, packed, signed and checked with the commands of the README, and then all
that someone could change afterwards.

Only the cluster is an imitation (see test_cutover_gate.py). Needs what formal/check_decision.py needs, liboqs and yq.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

from test_cutover_gate import MANIFESTS, REPO, _fake_cluster, _run_with_cluster, base_record, gate, sha384_text, write_record
from test_formal import needs_sandbox

RECEIPT = "I have checked the evidence bundle {}. Its time and number are right by my own clock and notes.\n"
_README = (REPO / "README.md").read_text(encoding="utf-8")
PACK, TO_SIGN, SIGN, VERIFY = re.findall(
    r"^```bash\n(.*?)^```", _README.split("\n## Keep the Evidence of a Flip\n")[1].split("\n## ")[0], re.M | re.S)


def sha384(data):
    return hashlib.sha384(data).hexdigest()


def edit(path, old, new):
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))


def sign_record(tmp, keys, record):
    payload = gate.canonical_payload_bytes(record)
    record["quorum_signatures"] = [
        {"approver": who, "alg": "ML-DSA-87", "sig_b64": base64.b64encode(keys[who].sign(payload)).decode()}
        for who in ("alice", "bob")]
    write_record(tmp, record)


def sign_receipt(keys, bundle, *approvers):
    for who in approvers:
        (bundle / f"receipt/{who}.sig").write_bytes(
            keys[who].sign(RECEIPT.format(sha384((bundle / "bundle.json").read_bytes())).encode()))


@pytest.fixture(scope="module")
def flips(tmp_path_factory):
    """Three flips, the last of which fails, each packed as the README says and with the receipts of two approvers."""
    tmp = tmp_path_factory.mktemp("site")
    shutil.copytree(REPO / "scripts", tmp / "scripts")
    shutil.copytree(MANIFESTS, tmp / "manifests")
    keys = {who: MLDSA87PrivateKey.generate() for who in ("alice", "bob", "carol")}
    (tmp / "pubkeys").mkdir()
    for who, key in keys.items():
        (tmp / f"pubkeys/{who}.mldsa87.pub").write_bytes(key.public_key().public_bytes_raw())
    (tmp / "pubkeys/alice.key").write_text("not for others")
    for name in ("trusted_keys.json", "my_keys.json"):
        (tmp / name).write_text(json.dumps({who: sha384(key.public_key().public_bytes_raw()) for who, key in keys.items()}))
    (tmp / "state.json").write_text('{"last_seq": 0}')
    (tmp / "artifacts/runs").mkdir(parents=True)
    (tmp / "artifacts/runs/7.txt").write_text("PASS")
    (tmp / "artifacts/latest.txt").symlink_to("runs/7.txt")
    (tmp / "artifacts/unrelated.txt").write_text("not for others")

    old, epochs = "t", {1: "t-plus-1", 2: "t", 3: "t-plus-1"}
    for number, epoch in epochs.items():
        for name in ("r0-identity.yaml", "r2-inventory.yaml"):
            edit(tmp / "manifests" / name, f'epoch: "{"t-plus-1" if number == 1 else old}"', f'epoch: "{epoch}"')
        if number > 1:  # From the second flip on, the site gives the rings names.
            rules = (REPO / "spiffe/ring-names.yaml").read_text()
            (tmp / "manifests/ring-names.yaml").write_text(rules.replace("epoch: t-plus-1", f"epoch: {epoch}"))
        record = {**base_record(tmp / "manifests"), "target_epoch": epoch, "cutover_seq": number}
        record["checks"] = [
            {"id": name, "tag": "[run]", "status": "PASS", "artifact_file": name, "artifact_sha384": sha384_text("PASS")}
            for name in ("latest.txt", "runs/../runs/7.txt")]
        record["checks"].append({"id": "by-hand", "tag": "[manual]", "status": "PASS", "artifact_file": "unrelated.txt"})
        sign_record(tmp, keys, record)
        cluster = _fake_cluster(old, tmp / "manifests")
        if number == 3:
            cluster["ready_epochs"] = []
        commands = PACK.replace("bundle-2", f"bundle-{number}").replace("bundle-1 ", f"bundle-{number - 1} ")
        r, _ = _run_with_cluster(tmp, cluster, ["bash", "-c", commands.replace("--previous bundle-0 ", "")], cwd=tmp)
        assert (r.returncode, r.stdout, r.stderr) == (0, "", ""), (tmp / "gate.txt").read_text()
        sign_receipt(keys, tmp / f"bundle-{number}", "bob", "carol")  # not the same two as for the record
        old = epoch
    return SimpleNamespace(tmp=tmp, keys=keys)


@pytest.fixture(scope="module")
def own(tmp_path_factory):
    """An auditor's copy of this repository. Only the kernels are left out, because they take long. test_readme runs them."""
    own = tmp_path_factory.mktemp("own")
    shutil.copytree(REPO / "scripts", own / "scripts")
    shutil.copytree(REPO / "formal", own / "formal", ignore=shutil.ignore_patterns(".lake", "__pycache__"))
    (own / "formal/.lake").symlink_to(REPO / "formal/.lake")
    (own / "formal/check_kernels.sh").write_text("exit 0\n")
    (own / "bin").mkdir()
    # Whoever checks a bundle may have a cluster of their own. It has nothing to do with this.
    (own / "bin/kubectl").write_text('#!/bin/bash\n[ "$KUBECONFIG" = /dev/null ] || touch "$0.asked"\nexit 1\n')
    (own / "bin/kubectl").chmod(0o755)
    return own


def verify(own, tmp, *arguments):
    """The exit code and all output, which must not hold anything that a terminal could act on."""
    r = subprocess.run([sys.executable, own / "formal/verify_bundle.py", "--trusted-keys", "my_keys.json", *arguments],
                       cwd=tmp, env={**os.environ, "PATH": f"{own}/bin:{os.environ['PATH']}"}, capture_output=True, timeout=60)
    text = r.stdout.decode("ascii") + r.stderr.decode("ascii")
    assert all(" " <= c <= "~" or c == "\n" for c in text)
    assert not (own / "bin/kubectl.asked").exists()
    return r.returncode, text


def verdict(own, tmp, *arguments):
    """The exit code and the last line."""
    code, text = verify(own, tmp, *arguments)
    return code, text.splitlines()[-1]


# ---------- What is right ----------

@needs_sandbox
def test_readme(flips):
    """Each step with the commands of the README, from the repository itself, with all kernels. Only the token is missing."""
    tmp = flips.tmp
    (tmp / "formal").symlink_to(REPO / "formal")
    sign_record_command = re.findall(r"^pkcs11-tool .*--sign.*$", _README, re.M)[0]
    assert SIGN.strip() == sign_record_command.replace("payload.bin", "receipt.bin")
    subprocess.run(["bash", "-ec", TO_SIGN], cwd=tmp, check=True)
    assert (tmp / "receipt.bin").read_text() == RECEIPT.format(sha384((tmp / "bundle-2/bundle.json").read_bytes()))

    r = subprocess.run(["bash", "-ec", VERIFY], cwd=tmp, capture_output=True, text=True)
    assert r.returncode == 0 and r.stderr.count("kernel accepts the solution") == 2 * 6, r.stderr
    example = re.search(r"^```text\n(.*?)^```", _README.split("\n## Keep the Evidence of a Flip\n")[1], re.M | re.S)[1]
    pattern = re.escape(example).replace("alice", "bob").replace("bob,\\ bob", "bob,\\ carol")
    pattern = re.sub(r"[0-9a-f]{96}", "[0-9a-f]{96}", pattern)
    pattern = re.sub(r"decided.*ago", r"decided at \\S+ \\S+\\+00:00, 0:0\\d:\\d\\d ago", pattern)
    assert re.search("^" + pattern, r.stdout, re.M), (pattern, r.stdout)


def test_a_failed_flip_belongs_to_the_chain(flips, own):
    code, text = verify(own, flips.tmp, "bundle-1", "bundle-2", "bundle-3")
    assert code == 0, text
    assert re.findall(r"^(bundle-\d): complete, .* \(number (\d), epoch (\S+)\)\.$", text, re.M) == [
        ("bundle-1", "1", "t-plus-1"), ("bundle-2", "2", "t"), ("bundle-3", "3", "t-plus-1")]
    assert re.findall(r"before it: (\S+)", text) == [
        "nothing,", *(sha384((flips.tmp / f"bundle-{n}/bundle.json").read_bytes()) for n in (1, 2))]
    assert re.findall(r"exit code (\d+)", text) == ["0", "0", "23"]
    assert text.count("receipt: bob, carol\n") == 3


def test_what_is_in_a_bundle(flips):
    bundle = flips.tmp / "bundle-1"
    there = {str(p.relative_to(bundle)) for p in bundle.rglob("*") if p.is_file()}
    assert there == {
        "bundle.json", "attestation.yaml", "gate.txt", "artifacts/latest.txt", "artifacts/runs/7.txt",
        *(f"manifests/{p.name}" for p in MANIFESTS.iterdir()), *(f"pubkeys/{who}.mldsa87.pub" for who in flips.keys),
        "receipt/bob.sig", "receipt/carol.sig"}
    assert not any(p.is_symlink() for p in bundle.rglob("*"))
    assert "not for others" not in "".join(p.read_text(errors="replace") for p in bundle.rglob("*") if p.is_file())


def test_after_leaves_out_what_was_checked_before(flips, own, tmp_path):
    tmp = copy_of(flips, tmp_path)
    shutil.rmtree(tmp / "bundle-1/receipt")
    code, text = verify(own, tmp, "--after", "bundle-1", "bundle-2")
    assert code == 0, text
    assert "bundle-1: not checked here, because of --after\nbundle-2: complete" in text
    assert verdict(own, tmp, "--after", "bundle-2", "bundle-2") == (
        1, "REJECTED bundle-2: it does not name the bundle before it")


def test_with_the_list_of_those_who_made_it_anything_fits(flips, own, tmp_path):
    """Why nobody may use a list of keys that came with a bundle."""
    (tmp_path / "my_keys.json").write_text(json.dumps({who: sha384(who.encode()) for who in flips.keys}))
    bundle = flips.tmp / "bundle-1"
    assert verdict(own, tmp_path, bundle) == (1, f"REJECTED {bundle}: the rules refuse its record")
    shutil.copy(flips.tmp / "my_keys.json", tmp_path)
    assert verify(own, tmp_path, bundle)[0] == 0


# ---------- What someone could change ----------

def copy_of(flips, tmp_path):
    for n in (1, 2, 3):
        shutil.copytree(flips.tmp / f"bundle-{n}", tmp_path / f"bundle-{n}")
    shutil.copy(flips.tmp / "my_keys.json", tmp_path)
    return tmp_path


def list_again(bundle, **changes):
    """Whoever changes a file can also correct the list of the hashes."""
    about = json.loads((bundle / "bundle.json").read_text())
    about["files"] = {str(p.relative_to(bundle)): sha384(p.read_bytes()) for p in bundle.rglob("*")
                      if p.is_file() and p.name != "bundle.json" and p.parent.name != "receipt"}
    (bundle / "bundle.json").write_text(json.dumps({**about, **changes}))


def says(old, new):
    """The gate has printed something else."""
    def change(bundle, keys):
        text = (bundle / "gate.txt").read_text()
        assert re.search(old, text)
        (bundle / "gate.txt").write_text(re.sub(old, lambda _: new, text, count=1))
        list_again(bundle)
    return change


def about(**changes):
    return lambda bundle, keys: list_again(bundle, **changes)


def approved(change):
    """Alice and Bob have signed a record that differs in this."""
    def new(bundle, keys):
        record = yaml.safe_load((bundle / "attestation.yaml").read_text())
        change(bundle, record)
        record["manifests_sha384"] = gate.manifests_sha384(bundle / "manifests")
        sign_record(bundle, keys, record)
        list_again(bundle)
        sign_receipt(keys, bundle, "bob", "carol")
    return new


def link(bundle, keys):
    """The right file, but behind a link. Whoever controls what is behind it could change it later."""
    (bundle / "gate.txt").rename(bundle.parent / "outside.txt")
    (bundle / "gate.txt").symlink_to("../outside.txt")


def link_listed_as_such(bundle, keys):
    link(bundle, keys)
    files = json.loads((bundle / "bundle.json").read_text())["files"]
    (bundle / "bundle.json").write_text(json.dumps(
        {**json.loads((bundle / "bundle.json").read_text()), "files": {**files, "gate.txt": "a link"}}))
    sign_receipt(keys, bundle, "bob", "carol")


def linked_directory(bundle, keys):
    (bundle / "artifacts").rename(bundle.parent / "outside")
    (bundle / "artifacts").symlink_to("../outside")


def key_twice(bundle, keys):
    edit(bundle / "bundle.json", '"schemaVersion": 1', '"schemaVersion": 1, "schemaVersion": 1')
    sign_receipt(keys, bundle, "bob", "carol")


def receipt_of_another_bundle(bundle, keys):
    shutil.copytree(bundle.parent / "bundle-1/receipt", bundle / "receipt", dirs_exist_ok=True)


def one_second_later(bundle, keys):
    now = re.search(r"now=(\S+)", (bundle / "gate.txt").read_text())[1]
    says(re.escape(now), (datetime.fromisoformat(now) + timedelta(seconds=1)).isoformat())(bundle, keys)


def other_name(bundle, keys):
    edit(bundle / "attestation.yaml", "approver: bob", "approver: carol")
    list_again(bundle)


def a_bit_of_a_receipt(bundle, keys):
    signature = (bundle / "receipt/carol.sig").read_bytes()
    (bundle / "receipt/carol.sig").write_bytes(bytes([signature[0] ^ 1]) + signature[1:])


def signatures_of_the_record(bundle, keys):
    payload = gate.canonical_payload_bytes(yaml.safe_load((bundle / "attestation.yaml").read_text()))
    for who in ("bob", "carol"):
        (bundle / f"receipt/{who}.sig").write_bytes(keys[who].sign(payload))


def one_key_under_two_names(bundle, keys):
    shutil.copy(bundle / "receipt/carol.sig", bundle / "receipt/eve.sig")
    (bundle / "receipt/bob.sig").unlink()
    shutil.copy(bundle / "pubkeys/carol.mldsa87.pub", bundle / "pubkeys/eve.mldsa87.pub")
    list_again(bundle)
    sign_receipt({"carol": keys["carol"], "eve": keys["carol"]}, bundle, "carol", "eve")
    trusted = json.loads((bundle.parent / "my_keys.json").read_text())
    (bundle.parent / "my_keys.json").write_text(json.dumps({**trusted, "eve": trusted["carol"]}))


def add_to(name, text):
    def change(bundle, *_):
        with open(bundle / name, "a", encoding="utf-8") as file:
            file.write(text)
    return change


def both(*changes):
    return lambda bundle, keys: [change(bundle, keys) for change in changes]


SOON = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
NO_FLIP = "this run of the gate did not get as far as a flip"
CHANGES = {
    # files
    "a-byte": (add_to("manifests/r2-inventory.yaml", " "), "not as listed: ['manifests/r2-inventory.yaml']"),
    "one-more-file": (add_to("manifests/notes.txt", ""), "not as listed: ['manifests/notes.txt']"),
    "hidden-file": (add_to(".notes", ""), "not as listed: ['.notes']"),
    "name-with-escapes": (add_to("\x1b[8m\u202e.txt", ""), r"not as listed: ['\\x1b[8m\\u202e.txt']"),
    "no-artifact": (lambda b, _: (b / "artifacts/runs/7.txt").unlink(), "not as listed: ['artifacts/runs/7.txt']"),
    "link": (link, "not plain files: ['gate.txt']"),
    "link-listed-as-such": (link_listed_as_such, "not plain files: ['gate.txt']"),
    "linked-directory": (linked_directory, "not plain files: ['artifacts']"),
    "pipe": (lambda b, _: os.mkfifo(b / "receipt/alice.sig"), "not plain files: ['receipt/alice.sig']"),
    "no-list": (lambda b, _: (b / "bundle.json").unlink(), "KeyError('bundle.json')"),
    "key-twice": (key_twice, "a key stands twice in bundle.json"),
    "schema-2": (about(schemaVersion=2), "not as listed: []"),
    # what the gate has printed
    "dry-run": (both(add_to("gate.txt", "DRY-RUN COMPLETE: pass --execute to invoke epoch-flip.sh.\n"), about()), NO_FLIP),
    "blocked": (about(gate_exit=1), NO_FLIP),
    "exit-code-256": (about(gate_exit=256), NO_FLIP),
    "no-line": (says("ATTESTATION VERIFIED: ", ""), NO_FLIP),
    "two-runs": (says("ATTESTATION VERIFIED: ", "ATTESTATION VERIFIED: \nATTESTATION VERIFIED: "), NO_FLIP),
    "other-record": (says(" seq=2 ", " seq=3 "), "what the gate printed belongs to another record"),
    "other-epoch": (says("epoch=t ", "epoch=t-plus-1 "), "what the gate printed belongs to another record"),
    "number-with-escapes": (says("last_seq=1", "last_seq=\x1b[8m"), r"ValueError("),
    "still-to-come": (says(r"now=\S+", f"now={SOON}"), "is still to come"),
    "no-time-zone": (says(r"now=\S+", "now=2026-12-27T10:00:00"), "TypeError("),
    # the chain
    "other-hash": (about(previous="0" * 96), "it does not name the bundle before it"),
    "says-it-is-the-first": (about(previous=None), "it does not name the bundle before it"),
    "no-hash": (about(previous="\x1b[8m"), "what stands for the bundle before it is no SHA-384"),
    "other-last-number": (says("last_seq=1", "last_seq=0"), "it follows number 0, not 1"),
    "earlier": (says(r"now=\S+", "now=2026-12-01T00:00:00+00:00"), "its time is not later than that of the bundle before it"),
    # the receipt
    "one-receipt": (lambda b, _: (b / "receipt/bob.sig").unlink(), "valid signatures only from ['carol']"),
    "a-bit-of-a-receipt": (a_bit_of_a_receipt, "valid signatures only from ['bob']"),
    "receipt-of-another-bundle": (receipt_of_another_bundle, "valid signatures only from []"),
    "signatures-of-the-record": (signatures_of_the_record, "valid signatures only from []"),
    "one-second-later": (one_second_later, "valid signatures only from []"),
    # the rules
    "comment": (both(add_to("manifests/r2-inventory.yaml", "# \n"), about()), "the rules refuse its record"),
    "name-of-another-approver": (other_name, "the rules refuse its record"),
    "one-key-under-two-names": (one_key_under_two_names, "the rules refuse its record"),
    "approved-too-late": (approved(lambda _, r: r.update(expires_at="2026-12-01T00:00:00Z")), "the rules refuse its record"),
    "approved-but-not-valid": (
        approved(lambda b, _: edit(b / "manifests/r2-inventory.yaml", "name: r2-allow-r4-edge", 'name: "\\e[8m"')),
        "validate-cnp.sh does not accept its manifests"),
}


@pytest.mark.parametrize("change, message", CHANGES.values(), ids=CHANGES)
def test_changes_are_found(flips, own, tmp_path, change, message):
    tmp = copy_of(flips, tmp_path)
    change(tmp / "bundle-2", flips.keys)
    code, text = verify(own, tmp, "--after", "bundle-1", "bundle-2")
    assert code == 1 and message in text.splitlines()[-1], text
    assert text.splitlines()[-1].startswith("REJECTED bundle-2: ") and "complete" not in text


def test_a_bundle_left_out_or_out_of_order(flips, own):
    for bundles in (("bundle-1", "bundle-3"), ("bundle-2", "bundle-1")):
        assert verdict(own, flips.tmp, *bundles) == (1, f"REJECTED {bundles[1]}: it does not name the bundle before it")


def test_a_wrong_exit_code_is_found(flips, own, tmp_path):
    """As with `gate ... | tee gate.txt`, where $? is the exit code of tee."""
    tmp = copy_of(flips, tmp_path)
    list_again(tmp / "bundle-3", gate_exit=0)
    assert verdict(own, tmp, "--after", "bundle-2", "--to-sign", "receipt.bin", "bundle-3") == (
        1, "REJECTED bundle-3: the gate printed exit code 23, not 0")
    assert not (tmp / "receipt.bin").exists()


@pytest.mark.parametrize("limits", [("--min-quorum", "3"), ("--max-ttl-minutes", "5")])
def test_the_limits_are_those_of_whoever_checks(flips, own, limits):
    assert verdict(own, flips.tmp, *limits, "bundle-1") == (1, "REJECTED bundle-1: the rules refuse its record")


def test_approvers_sign_the_scripts_of_this_version(flips, own, tmp_path):
    other = tmp_path / "other"
    shutil.copytree(own, other, symlinks=True)
    edit(other / "scripts/epoch-flip.sh", "\n", "\n\n")
    assert verdict(other, flips.tmp, "bundle-1") == (1, "REJECTED bundle-1: the rules refuse its record")


def test_without_a_proof(flips, own, tmp_path):
    tmp = copy_of(flips, tmp_path)
    approved(lambda _, record: record.update(expires_at="2026-12-27"))(tmp / "bundle-1", flips.keys)
    assert verdict(own, tmp, "bundle-1") == (2, "NO PROOF for bundle-1")


def test_only_the_last_receipt_may_be_missing(flips, own, tmp_path):
    tmp = copy_of(flips, tmp_path)
    for n in (1, 2):
        shutil.rmtree(tmp / f"bundle-{n}/receipt")
    assert verdict(own, tmp, "--to-sign", "receipt.bin", "bundle-1", "bundle-2") == (
        1, "REJECTED bundle-1: its receipt has valid signatures only from []")
    assert not (tmp / "receipt.bin").exists()
    code, text = verify(own, tmp, "--to-sign", "receipt.bin", "bundle-1")
    assert code == 0 and "receipt: not signed yet" in text
    assert (tmp / "receipt.bin").read_text() == RECEIPT.format(sha384((tmp / "bundle-1/bundle.json").read_bytes()))


def test_gate_refuses_signatures_of_a_receipt(flips, tmp_path):
    """And the receipt none of a record: see `signatures-of-the-record` above."""
    record = yaml.safe_load((flips.tmp / "bundle-1/attestation.yaml").read_text())
    for entry in record["quorum_signatures"]:
        text = RECEIPT.format(sha384((flips.tmp / "bundle-1/bundle.json").read_bytes())).encode()
        entry["sig_b64"] = base64.b64encode(flips.keys[entry["approver"]].sign(text)).decode()
    (tmp_path / "state.json").write_text('{"last_seq": 0}')
    bundle = flips.tmp / "bundle-1"
    with pytest.raises(ValueError, match="Invalid ML-DSA-87 signature for alice"):
        gate.verify_attestation(write_record(tmp_path, record), bundle / "artifacts", bundle / "pubkeys",
                                flips.tmp / "trusted_keys.json", tmp_path / "state.json", bundle / "manifests",
                                REPO / "scripts", 2)


# ---------- What cannot be packed ----------

PASSED = "ATTESTATION VERIFIED: epoch=t-plus-1 seq=1\n"


@pytest.mark.parametrize("said, code, artifact, message", [
    ("GATE BLOCKED: x\n", 1, "latest.txt", "nothing to pack"),
    ("GATE BLOCKED: validate-cnp.sh failed.\n", 2, "latest.txt", "nothing to pack"),
    (PASSED + "DRY-RUN COMPLETE: pass --execute to invoke epoch-flip.sh.\n", 0, "latest.txt", "nothing to pack"),
    (PASSED + "GATE BLOCKED: cutover_seq=1 not consumed\n", 1, "latest.txt", "nothing to pack"),
    (PASSED * 2, 0, "latest.txt", "nothing to pack"),
    (PASSED, 0, "../my_keys.json", "only a path inside"), (PASSED, 0, "runs/../../my_keys.json", "only a path inside"),
    (PASSED, 0, "/etc/hostname", "only a path inside"), (PASSED, 0, "missing.txt", "No such file"),
], ids=["blocked", "not-valid", "dry-run", "not-consumed", "two-runs", "outside", "outside-later", "absolute", "missing"])
def test_nothing_is_packed(flips, tmp_path, said, code, artifact, message):
    (tmp_path / "gate.txt").write_text(said)
    record = yaml.safe_load((flips.tmp / "bundle-1/attestation.yaml").read_text())
    record["checks"][0]["artifact_file"] = artifact
    r = pack(flips.tmp, write_record(tmp_path, record), tmp_path / "gate.txt", code, tmp_path / "new")
    assert r.returncode == 1 and message in r.stderr
    assert not (tmp_path / "new").exists()


def pack(tmp, record, said, code, out):
    return subprocess.run([
        sys.executable, REPO / "scripts/build_bundle.py", "--record", record, "--artifacts-dir", "artifacts", "--pubkeys-dir",
        "pubkeys", "--manifests-dir", "manifests", "--gate-output", said, "--gate-exit", str(code), "--out", out],
        cwd=tmp, capture_output=True, text=True)


def test_no_bundle_is_overwritten(flips, tmp_path):
    (tmp_path / "gate.txt").write_text(PASSED)
    bundle = copy_of(flips, tmp_path) / "bundle-1"
    r = pack(flips.tmp, bundle / "attestation.yaml", tmp_path / "gate.txt", 0, bundle)
    assert r.returncode == 1 and "File exists" in r.stderr
    assert (bundle / "gate.txt").read_bytes() == (flips.tmp / "bundle-1/gate.txt").read_bytes()
