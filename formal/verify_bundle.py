#!/usr/bin/env python3
"""Check evidence bundles without the cluster, the gate or a network. Name them in their order, the oldest first.

Run it from your own copy of the version that made these flips, with your own list of the approvers' keys: a bundle
cannot vouch for itself. An approver adds --to-sign: if all is right and only the last receipt is still missing, it
writes the bytes to sign.

Exit codes: 0 everything is right; 1 something is not, or could not be checked; 2 check_decision.py found no proof.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import check_decision as decision

RECEIPT = "I have checked the evidence bundle {}. Its time and number are right by my own clock and notes.\n"
VALIDATOR = decision.FORMAL.parent / "scripts" / "validate-cnp.sh"


class Wrong(Exception):
    pass


def plain(text) -> str:
    """A bundle can hold characters that make a terminal hide what is wrong with it. So they show as codes."""
    return str(text).encode("unicode_escape").decode()


def run(*command, **environment) -> int:
    """The exit code. What the command says about the bundle goes to stderr."""
    r = subprocess.run(command, env={**os.environ, **environment}, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for line in r.stderr.decode("utf-8", "replace").splitlines():
        print(plain(line), file=sys.stderr)
    return r.returncode


def unique(pairs):
    if len(dict(pairs)) < len(pairs):
        raise Wrong("a key stands twice in bundle.json")
    return dict(pairs)


def read(bundle):
    """What a bundle says about itself, if its files belong together. This checks no signature."""
    files = {str(p.relative_to(bundle)): p for p in bundle.rglob("*") if p.is_symlink() or not p.is_dir()}
    # What is behind a link can change later, without a change of the bundle.
    if odd := sorted(name for name, p in files.items() if p.is_symlink() or not p.is_file()):
        raise Wrong(f"not plain files: {odd}")
    hashes = {name: decision.sha384(p.read_bytes()) for name, p in files.items() if not name.startswith("receipt/")}
    own, about = hashes.pop("bundle.json"), json.loads(files["bundle.json"].read_bytes(), object_pairs_hook=unique)
    if about["schemaVersion"] != 1 or hashes != about["files"]:
        raise Wrong(f"not as listed: {sorted({name for name, _ in hashes.items() ^ about['files'].items()})}")
    if about["previous"] is not None and not re.fullmatch("[0-9a-f]{96}", about["previous"]):
        raise Wrong("what stands for the bundle before it is no SHA-384")

    said = files["gate.txt"].read_text(encoding="utf-8", errors="replace").splitlines()
    lines = [line for line in said if line.startswith("ATTESTATION VERIFIED: ")]
    flipped = about["gate_exit"] == 0 or 20 < about["gate_exit"] < 256
    if len(lines) != 1 or not flipped or any(line.startswith("DRY-RUN COMPLETE: ") for line in said):
        raise Wrong("this run of the gate did not get as far as a flip")
    line = dict(word.split("=", 1) for word in lines[0].split()[2:])
    number, epoch = int(line["seq"]), line["epoch"]
    record = decision.yaml.load(files["attestation.yaml"].read_bytes(), Loader=decision.StrictLoader)
    if (number, epoch) != (record["cutover_seq"], record["target_epoch"]):
        raise Wrong("what the gate printed belongs to another record")
    for code in re.findall(r"^WARNING: epoch-flip\.sh exited .* \(gate exit (\d+)\)", "\n".join(said), re.M):
        if int(code) != about["gate_exit"]:
            raise Wrong(f"the gate printed exit code {code}, not {about['gate_exit']}")
    return {**about, "own": own, "number": number, "epoch": epoch, "last": int(line["last_seq"]),
            "now": datetime.fromisoformat(line["now"])}


def check(bundle, a, before):
    it = read(bundle)
    ago = datetime.now(timezone.utc) - it["now"]
    if ago < timedelta(minutes=-1):
        raise Wrong(f"its time {it['now']} is still to come")
    if before and it["previous"] != before["own"]:
        raise Wrong("it does not name the bundle before it")
    if before and it["last"] != before["number"]:
        raise Wrong(f"it follows number {it['last']}, not {before['number']}")
    if before and it["now"] <= before["now"]:
        raise Wrong("its time is not later than that of the bundle before it")

    if run("bash", VALIDATOR, bundle / "manifests", KUBECONFIG=os.devnull):  # no cluster
        raise Wrong("validate-cnp.sh does not accept its manifests")
    code = run(sys.executable, decision.__file__, "--record", bundle / "attestation.yaml",
               "--artifacts-dir", bundle / "artifacts", "--pubkeys-dir", bundle / "pubkeys",
               "--manifests-dir", bundle / "manifests", "--trusted-keys", a.trusted_keys,
               "--now", it["now"].isoformat(), "--last-seq", str(it["last"]), "--min-quorum", str(a.min_quorum),
               "--max-ttl-minutes", str(a.max_ttl_minutes))
    if code == 1:
        raise Wrong("the rules refuse its record")
    if code:
        print(plain(f"NO PROOF for {bundle}"), file=sys.stderr)
        sys.exit(2)

    text, unsigned, signers = RECEIPT.format(it["own"]).encode(), a.to_sign and bundle is a.bundles[-1], []
    for name, pinned in json.loads(a.trusted_keys.read_bytes()).items():  # no key stands twice here, or the rules refuse
        key, signature = bundle / "pubkeys" / f"{name}.mldsa87.pub", bundle / "receipt" / f"{name}.sig"
        if key.is_file() and signature.is_file() and decision.sha384(key.read_bytes()) == pinned:
            if decision.signed(key.read_bytes(), signature.read_bytes(), text):
                signers.append(name)
    if unsigned:
        a.to_sign.write_bytes(text)
    elif len(signers) < a.min_quorum:
        raise Wrong(f"its receipt has valid signatures only from {signers}")
    print(plain(f"{bundle}: complete, and the rules accept its record (number {it['number']}, epoch {it['epoch']})."),
          f"  before it: {it['previous'] or 'nothing, it says that it is the first'}",
          f"  only the gate says: exit code {it['gate_exit']}, decided at {it['now']}, "
          f"{timedelta(seconds=max(0, round(ago.total_seconds())))} ago by this clock",
          plain(f"  receipt: {'not signed yet' if unsigned else ', '.join(signers)}"), sep="\n", flush=True)
    return it


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("bundles", nargs="+", type=Path)
    ap.add_argument("--trusted-keys", required=True, type=Path, help="your own list, not one that came with a bundle")
    ap.add_argument("--after", type=Path, help="the bundle before these, from your own copy, if you have checked it already")
    ap.add_argument("--min-quorum", default=2, type=int, help="if your gate needs more than 2 approvers")
    ap.add_argument("--max-ttl-minutes", default=15, type=int, help="if your gate has another limit than 15")
    ap.add_argument("--to-sign", type=Path, help="for an approver: where to write the bytes of the receipt")
    a, before = ap.parse_args(), None
    bundle = a.after
    try:
        if a.after:
            before = read(a.after)
            print(plain(f"{a.after}: not checked here, because of --after"), flush=True)
        for bundle in a.bundles:
            before = check(bundle, a, before)
    except Exception as exc:
        sys.exit(plain(f"REJECTED {bundle}: {exc if isinstance(exc, Wrong) else repr(exc)}"))
    print("Not shown: that the times are true, that no later bundle exists, and what the cluster really did.")


if __name__ == "__main__":
    main()
