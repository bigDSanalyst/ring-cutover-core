"""The approvers' side of a record: scripts/approve.py, signatures made by OpenSSL instead of liboqs, and the commands of the
README, step by step, with the keys in software tokens.

Needs liboqs and the Python package cryptography, 48 or later. Without a token, the last two tests are skipped. With one, they
also need yq, pkcs11-tool from OpenSC 0.27 or later and the Python package pexpect:
    export PKCS11_MODULE="$(bash tests/install_kryoptic.sh)"
"""
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

from test_cutover_gate import (  # noqa: F401 (world is a fixture)
    REPO, _copy_scripts, base_record, gate, run, sha384_text, world, write_record)

APPROVERS = ("alice", "bob")
README = (REPO / "README.md").read_text(encoding="utf-8").split("\n## Sign as an Approver\n")[1].split("\n## ")[0]


def approve(tmp, *arguments):
    """Runs the approver's own copy of the script, on the record in this directory."""
    r = subprocess.run([sys.executable, tmp / "scripts/approve.py", "--record", tmp / "attestation.yaml", *arguments],
                       capture_output=True, cwd=tmp / "artifacts")
    return r.returncode, r.stdout, r.stderr.decode("ascii")


def show(tmp):
    return approve(tmp, "show", "--artifacts-dir", tmp / "artifacts")


def add(tmp, approver, signature):
    (tmp / "signature").write_bytes(signature)
    code, _, text = approve(  # liboqs-python may write something, too
        tmp, "add", "--approver", approver, "--signature", tmp / "signature", "--pubkeys-dir", tmp / "pubkeys")
    return code, text


def record_in(tmp):
    return yaml.safe_load((tmp / "attestation.yaml").read_text())


@pytest.fixture
def asked(world):  # noqa: F811
    """A record to sign, next to the approver's own copy of the bundle, and a key of OpenSSL for each approver."""
    tmp, manifests = world
    _copy_scripts(tmp)
    record = base_record(manifests)
    (tmp / "artifacts/run-7.txt").write_text("PASS")
    (tmp / "artifacts/latest.txt").symlink_to("run-7.txt")  # the gate accepts that, too
    record["checks"] += [{"id": "by-hand", "tag": "[manual]", "status": "PASS"},
                         {"id": "latest", "tag": "[run]", "status": "PASS", "artifact_file": "latest.txt",
                          "artifact_sha384": sha384_text("PASS")}]
    write_record(tmp, record)
    keys = {who: MLDSA87PrivateKey.generate() for who in APPROVERS}
    public = {who: key.public_key().public_bytes_raw() for who, key in keys.items()}
    (tmp / "pubkeys").mkdir()
    for who, key in public.items():
        (tmp / f"pubkeys/{who}.mldsa87.pub").write_bytes(key)
    (tmp / "trusted_keys.json").write_text(json.dumps({who: hashlib.sha384(key).hexdigest() for who, key in public.items()}))
    return tmp, keys


# ---------- show ----------

def shown(text):
    """The part of the record that `show` prints."""
    return json.loads(text[text.index("\n{"):text.index("\n}") + 2])


def own_hashes(tmp):
    return {"manifests_sha384": gate.manifests_sha384(tmp / "manifests"),
            "scripts_sha384": gate.scripts_sha384(tmp / "scripts")}


def test_show_is_all_that_is_signed(asked):
    tmp, _ = asked
    code, payload, text = show(tmp)
    assert code == 0
    assert payload == gate.canonical_payload_bytes(record_in(tmp))
    assert payload == gate.canonical_payload_bytes({**own_hashes(tmp), **shown(text)})
    assert hashlib.sha384(payload).hexdigest() in text


def test_show_hides_no_character(asked):
    """A terminal acts on some characters and does not show others, and some look like a plain letter."""
    tmp, _ = asked
    every = "".join(map(chr, [*range(0x3000), 0xFEFF, 0xE0061, 0x1F600]))
    record = record_in(tmp)
    record["ring"] = "R2-inventory\u202e\x1b[2J\x7f\nring: R4-edge"
    record["checks"][0][every] = every
    write_record(tmp, record)
    code, payload, text = show(tmp)
    assert code == 0
    assert all(" " <= c <= "~" for line in text.splitlines() for c in line)
    assert payload == gate.canonical_payload_bytes({**own_hashes(tmp), **shown(text)})


def edit(path, old, new):
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))


def edit_record(old, new):
    return lambda tmp: edit(tmp / "attestation.yaml", old, new)


@pytest.mark.parametrize("change, message", [
    (lambda tmp: edit(tmp / "manifests/r2-inventory.yaml", '"t-plus-1"', '"t"'), "manifests_sha384 does not fit your own"),
    (lambda tmp: (tmp / "manifests/more.yaml").write_text(""), "manifests_sha384 does not fit your own"),
    *[(lambda tmp, name=name: edit(tmp / "scripts" / name, "\n", "\n\n"), "scripts_sha384 does not fit your own")
      for name in gate.SCRIPTS],
    (lambda tmp: (tmp / "artifacts/cnp_validate.txt").write_text("FAIL"), "the record means another cnp_validate.txt"),
    (lambda tmp: (tmp / "artifacts/run-7.txt").write_text("FAIL"), "the record means another latest.txt"),
    (lambda tmp: (tmp / "artifacts/cnp_validate.txt").unlink(), "Cannot open regular file"),
    (edit_record("artifact_sha384:", "other:"), "the record means another cnp_validate.txt"),
    (edit_record("artifact_file: cnp", r'artifact_file: "\e[2J\x7F\u202E" # cnp'), r"\x1b[2J\x7f\u202e"),
    (edit_record("checks:", "chekcs:"), "KeyError: 'checks'"),
    (edit_record("ring: R2-inventory", "ring: R2-inventory\nring: R4-edge"), "duplicate key 'ring'"),
    (lambda tmp: (tmp / "attestation.yaml").write_text("[]"), "AttributeError"),
], ids=["epoch", "additional-manifest", *gate.SCRIPTS, "artifact", "last-artifact", "no-artifact", "no-hash",
        "escape-characters", "no-checks", "duplicate-key", "a-list"])
def test_show_stops(asked, change, message):
    tmp, _ = asked
    change(tmp)
    code, payload, text = show(tmp)
    assert (code, payload) == (1, b"")
    assert text.startswith("STOP: ") and message in text
    assert text[-1] == "\n" and all(" " <= c <= "~" for c in text[:-1])


def test_nothing_else_is_imported_from_the_directory_of_the_scripts(asked):
    tmp, _ = asked
    for name in ("argparse", "base64", "hashlib", "json", "pathlib", "yaml"):
        (tmp / f"scripts/{name}.py").write_text("raise SystemExit('not signed')")
    assert show(tmp)[0] == 0


# ---------- add, and what the gate says ----------

def hash_ml_dsa(key, payload):
    """HashML-DSA with SHA-384 (FIPS 204, algorithm 4), with an empty context. OpenSSL signs what comes out of it as mu."""
    oid = bytes.fromhex("0609608648016503040202")  # of SHA-384
    message = b"\x01\x00" + oid + hashlib.sha384(payload).digest()
    tr = hashlib.shake_256(key.public_key().public_bytes_raw()).digest(64)
    return key.sign_mu(hashlib.shake_256(tr + message).digest(64))


def test_gate_accepts_signatures_of_openssl(asked):
    tmp, keys = asked
    for who in APPROVERS:
        assert add(tmp, who, keys[who].sign(show(tmp)[1])) == (0, "")
    record = record_in(tmp)
    assert [s["approver"] for s in record["quorum_signatures"]] == [*APPROVERS]
    assert run((tmp, tmp / "manifests"), record) == ("t-plus-1", 1)


@pytest.mark.parametrize("sign", [
    lambda key, payload: key.sign(payload, b"cutover"), hash_ml_dsa,
    lambda key, payload: key.sign(hashlib.sha384(payload).digest()),
    lambda key, payload: key.sign(hashlib.sha384(payload).hexdigest().encode()),
    lambda key, payload: key.sign(b""), lambda key, payload: MLDSA87PrivateKey.generate().sign(payload),
], ids=["context", "HashML-DSA", "hash", "hash-as-text", "empty-file", "other-key"])
def test_other_signatures_are_refused(asked, sign):
    tmp, keys = asked
    payload = show(tmp)[1]
    assert add(tmp, "bob", keys["bob"].sign(payload))[0] == 0
    before, signature = (tmp / "attestation.yaml").read_text(), sign(keys["alice"], payload)
    assert add(tmp, "alice", signature) == (1, "STOP: this signature does not fit the record and the key of alice\n")
    assert (tmp / "attestation.yaml").read_text() == before
    record = record_in(tmp)
    record["quorum_signatures"].append(
        {"approver": "alice", "alg": "ML-DSA-87", "sig_b64": base64.b64encode(signature).decode()})
    with pytest.raises(ValueError, match="Invalid ML-DSA-87 signature for alice"):
        run((tmp, tmp / "manifests"), record)


def test_hash_ml_dsa_is_what_it_says(asked):
    """The signature above has to fail for its kind, not for a mistake in how it was made. Without the hash, this way works."""
    tmp, keys = asked
    payload, key = show(tmp)[1], keys["alice"]
    tr = hashlib.shake_256(key.public_key().public_bytes_raw()).digest(64)
    assert add(tmp, "alice", key.sign_mu(hashlib.shake_256(tr + b"\x00\x00" + payload).digest(64)))[0] == 0


def test_add_after_a_change(asked):
    """A signature for the record as it was before no longer fits. The new one takes the place of the old one."""
    tmp, keys = asked
    old = {who: keys[who].sign(show(tmp)[1]) for who in APPROVERS}
    for who in APPROVERS:
        assert add(tmp, who, old[who])[0] == 0
    edit(tmp / "attestation.yaml", "cutover_seq: 1", "cutover_seq: 2")
    code, text = add(tmp, "alice", old["alice"])
    assert code == 1 and "does not fit the record" in text
    assert add(tmp, "alice", keys["alice"].sign(show(tmp)[1]))[0] == 0
    with pytest.raises(ValueError, match="Invalid ML-DSA-87 signature for bob"):
        run((tmp, tmp / "manifests"), record_in(tmp))
    assert add(tmp, "bob", keys["bob"].sign(show(tmp)[1]))[0] == 0
    assert run((tmp, tmp / "manifests"), record_in(tmp)) == ("t-plus-1", 2)


# ---------- The README, with a token ----------

PIN, OFFICER_PIN = "123456", "87654321"
needs_token = pytest.mark.skipif("PKCS11_MODULE" not in os.environ, reason="no token: see tests/install_kryoptic.sh")


class Token:
    """The token of one approver, in a directory of their own."""

    def __init__(self, directory, owner):
        self.directory = directory
        (directory / "token.conf").write_text(
            f'[[slots]]\nslot = 1\ndbtype = "sqlite"\ndbargs = "{directory / "token.sql"}"\n')
        self.env = {**os.environ, "MODULE": os.environ["PKCS11_MODULE"], "KRYOPTIC_CONF": str(directory / "token.conf")}
        self.run(f"pkcs11-tool --module $MODULE --init-token --label {owner} --so-pin {OFFICER_PIN}")
        self.run(f"pkcs11-tool --module $MODULE --login --login-type so --so-pin {OFFICER_PIN} --init-pin --pin {PIN}")

    def run(self, commands):
        """Runs the commands on a terminal, types the PIN whenever one asks for it, and returns the output."""
        import pexpect
        output, code = pexpect.run(shlex.join(["bash", "-ec", commands]), timeout=60, withexitstatus=True, cwd=self.directory,
                                   env=self.env, events=[(r"PIN[^\n]*: ", PIN + "\n")], encoding="utf-8")
        assert code == 0, output
        return output


def access_of_last_key(output):
    return re.findall(r"^ *Access: +(.*?)\s*$", output, re.M)[-1]


@needs_token
def test_readme_with_software_tokens(world):  # noqa: F811
    tmp, manifests = world
    make_key, show_record, sign, add_signature = re.findall(r"^```bash\n(.*?)^```", README, re.M | re.S)
    access = re.search(r"The second command has to print `Access: ([^`]*)`", README)[1]
    assert make_key.startswith("MODULE=/path/to/library.so\n")
    make_key = make_key.split("\n", 1)[1]
    write_record(tmp, base_record(manifests))
    (tmp / "pubkeys").mkdir()
    trusted, tokens = {}, {}

    for who in APPROVERS:
        own = tmp / who
        own.mkdir()
        tokens[who] = token = Token(own, who)
        output = token.run(make_key.replace("alice", who))
        assert access_of_last_key(output) == access
        trusted[who], name = output.split()[-2:]
        assert name == f"{who}.mldsa87.pub"
        shutil.copy(own / name, tmp / "pubkeys")
    (tmp / "trusted_keys.json").write_text(json.dumps(trusted))

    for who in APPROVERS:
        own = tmp / who
        for name in ("scripts", "manifests"):
            shutil.copytree(REPO / name, own / name)
        shutil.copytree(tmp / "artifacts", own / "artifacts")
        shutil.copy(tmp / "attestation.yaml", own)
        tokens[who].run(show_record)
        assert tokens[who].run(sign.replace("alice", who)).count("PIN:") == 2  # as the README says
        shutil.copy(own / f"{who}.sig", tmp)
        subprocess.run(["bash", "-ec", add_signature.replace("scripts/", f"{REPO}/scripts/").replace("alice", who)],
                       cwd=tmp, check=True)

    r = subprocess.run([sys.executable, REPO / "scripts/cutover_gate.py", *(
        f"--{name}={tmp / file}" for name, file in {
            "record": "attestation.yaml", "artifacts-dir": "artifacts", "pubkeys-dir": "pubkeys",
            "trusted-keys": "trusted_keys.json", "state-file": "state.json", "manifests-dir": "manifests"}.items())],
        capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "ATTESTATION VERIFIED: epoch=t-plus-1 seq=1" in r.stdout and "DRY-RUN COMPLETE" in r.stdout


@needs_token
def test_key_from_a_file_looks_different(tmp_path):
    """The second command of the README shows whether a key was made in the token."""
    token = Token(tmp_path, "alice")
    (tmp_path / "key.der").write_bytes(MLDSA87PrivateKey.generate().private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    token.run("pkcs11-tool --module $MODULE --login --write-object key.der --type privkey --id 01")
    output = token.run("pkcs11-tool --module $MODULE --login --list-objects --type privkey --id 01")
    assert access_of_last_key(output) == "sensitive"
