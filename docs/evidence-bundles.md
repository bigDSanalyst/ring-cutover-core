# Design: what a third party can check after a flip (evidence bundles)

As of 27 December 2026. This is a proposal for v13.0.0 and not part of the bundle: nothing here installs or checks it.

After a flip, the operator holds a signed record and what the gate has printed. Later, an auditor or a second site may want to check, without access to the cluster, that the flip was approved as the rules demand. `formal/check_decision.py` can already prove that, if someone hands over the right files with the right time and number. This page describes a package that keeps them together, the evidence bundle. To avoid a mix-up, the scripts and manifests of this repository are called "the release" here.

**In short:** an evidence bundle holds the files of one flip, and `verify_bundle.py` checks it on a computer without the cluster, the gate or a network. There are three rules:

1. **Root:** whoever checks uses their own copy of the release and their own list of the approvers' keys. A bundle cannot vouch for itself.
2. **Two signatures:** the approvers sign the record before the flip and a receipt after it. Only the receipt can cover what the gate has printed.
3. **Chain:** each bundle names the one before it. So their order is certain, and a flip that was left out in between shows.

What a bundle cannot show: that the stated time is true, that no later bundle exists, and what the cluster really did.

## Who signs what, and when

| | When | Who | What |
|---|---|---|---|
| 1 | before the flip | two approvers | sign the record ([how](pkcs11-boundary.md)) |
| 2 | the flip | the gate | checks these signatures, prints the time and the last number, and flips. It signs nothing. |
| 3 | right after | the operator | packs the bundle with `build_bundle.py` |
| 4 | right after | two approvers, not necessarily the same | check it with `verify_bundle.py`, each on their own computer, and sign the receipt |
| 5 | at any time | anyone with the release and the list of keys | checks it with `verify_bundle.py` |

So the approvers are needed twice. The flip does not wait for the receipt, but the later they sign it, the less it says about the time. What they confirm stands in the text that they sign, with the SHA-384 of `bundle.json`:

> I have checked the evidence bundle 5bde747a… Its time and number are right by my own clock and notes.

The bytes of a record start with `{`, so neither signature can pass for the other (tried in both directions).

The operator, with `bundle-1` from the flip before (the first one has no `--previous`):

```bash
python3 scripts/cutover_gate.py --record attestation.yaml --artifacts-dir artifacts --pubkeys-dir pubkeys \
  --trusted-keys trusted_keys.json --state-file state.json --manifests-dir manifests --execute > gate.txt 2>&1
code=$?
python3 scripts/build_bundle.py --record attestation.yaml --artifacts-dir artifacts --pubkeys-dir pubkeys \
  --manifests-dir manifests --gate-output gate.txt --gate-exit $code --previous bundle-1 --out bundle-2
```

Each approver. Only `alice.sig` goes back, into the directory `bundle-2/receipt`:

```bash
python3 formal/verify_bundle.py --trusted-keys my_keys.json --to-sign receipt.bin bundle-1 bundle-2
pkcs11-tool --module $MODULE --login --sign --mechanism ML-DSA --id 01 --input-file receipt.bin --output-file alice.sig
```

Whoever checks:

```bash
python3 formal/verify_bundle.py --trusted-keys my_keys.json bundle-1 bundle-2
```

## What a third party can check

| What can be checked | How |
|---|---|
| Two approvers have signed this record, with these manifests and artifacts, and the rules accept it at the stated time and number. | `check_decision.py` with your own list of keys, proven by all six kernels |
| They have signed the scripts of the release and no others. | the same, because it compares with your own copy |
| The manifests keep the rules of the rings. | `validate-cnp.sh` from your own copy |
| No file has been added, changed or left out. | the hash of each file, and the receipt over them |
| The bundles follow each other without a gap. | the hash of the bundle before, its number and its time |

| Only someone's word | Whose | What would make it checkable |
|---|---|---|
| the time of the decision | the gate's, confirmed by two approvers | a trusted timestamp |
| how the flip ended (`gate.txt` and the exit code) | the same | a state that the cluster itself signs. Nothing produces one today. |
| that this is the latest bundle | the operator's | a second place that gets every bundle right away |

**What the chain says about time.** Bundle 2 contains the hash of bundle 1, so it was packed later. The gate prints the last number that it has used, so a flip without a bundle leaves a gap in the numbers. And the stated time has to be later than the one before. But none of this says how long ago it was. So `verify_bundle.py` prints how old the stated time is by the clock of whoever runs it, and refuses one that is still to come. Whoever gets each bundle right after the flip can compare the two and has a limit that depends on nobody's word: the flip was before the bundle arrived.

## What was tried

Three flips in a row on a `kind` cluster (Kubernetes 1.37.0, Cilium 1.20.6), through the gate, with two approvers whose keys were in software tokens. Each ended with exit code 0, and both Cilium agents had the new epoch. Then the three bundles were checked from another copy of the release, without a network and with the cluster already deleted: accepted, in about 15 seconds each. After that, these were tried:

| Change | `verify_bundle.py` |
|---|---|
| one byte in a manifest | `not as listed: ['manifests/r2-inventory.yaml']` |
| a comment in a manifest, and the list of hashes corrected | `the rules refuse its record` |
| another last number in `gate.txt`, and the list corrected | `it follows number 0, not 1`, or without the bundle before it: `its receipt has valid signatures only from []` |
| one bit in a signature of the receipt | `its receipt has valid signatures only from ['bob']` |
| an additional file | `not as listed: ['manifests/notes.txt']` |
| bundle 2 left out | `it does not name the bundle before it` |
| a flip for which nobody has packed a bundle | `it follows number 2, not 1` |
| a dry run in place of a flip | `this run of the gate did not get as far as a flip` |
| approvers who had signed another `validate-cnp.sh` | `the rules refuse its record` |
| all of it signed with other keys | `the rules refuse its record` with your own list, **accepted with the list of those who made it** |

The last row is the reason for the first rule. A verifier that takes the list of keys from the bundle accepts anything that fits together in itself.

## What breaks

- **Nothing in the release.** The gate, the record and the proofs stay as they are. The two scripts only read what is there already. By itself, this would not need a new major version.
- **The approvers have to be reachable after the flip, too**, with their tokens.
- **They need more tools than for the record:** those of `check_decision.py`, among them Lean, and `yq`.
- **Others get to see the files.** The manifests show how the rings are built, and an artifact can contain names or addresses. `build_bundle.py` packs only the artifacts that the record names. Read them before you hand over a bundle.

## Options

| Who signs what the gate has printed | What stays open |
|---|---|
| **two approvers, after the flip** | they have to be there. In return, the time and the number are compared with clocks and notes that the operator does not control. |
| a key of the gate, in a token | nobody has to wait, but it is only the gate's word again: whoever controls its computer can have anything signed |
| an auditor, at each flip | the same as for the approvers, with one more person |
| nobody: only the signatures from before the flip | the time and the number could be changed at will, because they do not exist yet when the record is signed |

| Where a true time comes from | What it takes |
|---|---|
| **a second place that gets each bundle right away** | no new software. It notes the time of arrival. |
| a timestamp from outside (RFC 3161) over `bundle.json` | a request to a service right after the flip, and its certificate in the bundle. It shows that the bundle existed by then. |
| a public log (as with Sigstore) | the same, and a log that everybody can read |

## Recommendation

1. **A bundle for each flip**, also for one that failed after the gate had accepted the record. It has used up its number, so it would otherwise leave a gap.
2. **The receipt is signed by the approvers, right after the flip.** A key of the gate can come on top, but does not replace it.
3. **A copy goes to a second place right away.** That costs nothing, limits the time and shows when a later bundle is held back.
4. **A timestamp from outside** is the next step after that.
5. **`gate.txt` stays what it is:** the word of the gate. `verify_bundle.py` prints it as such.

## What has to be proven

Nothing new in the model. `check_decision.py` proves the decision, and the rest is ordinary code. It needs a test for each row of the table above and one for a bundle that is right. The verifier contains no second copy of the rules: it calls `check_decision.py` and `validate-cnp.sh`.

## What it does not stop

- **A wrong time that two approvers confirm.** The receipt shows who has vouched for the time, not that it was right.
- **A bundle that is held back.** Whoever gets a chain that is cut off at the end sees nothing wrong with it.
- **A gate that says something false about the cluster.** Only a look at the cluster would show that.
- **Two approvers who act together.** They can sign a record and a receipt for a flip that never took place. A bundle proves the paperwork, not the event.
- **A wrong list of keys.** Get it from the approvers themselves and never together with a bundle, and keep the old lists: when an approver has a new key, the older bundles still need the old one.

## The files

A bundle is a directory:

| | |
|---|---|
| `bundle.json` | the hash of each file, the hash of the `bundle.json` before, the exit code of the gate |
| `attestation.yaml`, `manifests/`, `artifacts/`, `pubkeys/` | what the gate has read |
| `gate.txt` | what it has printed |
| `receipt/alice.sig` and so on | the signatures of the receipt. They come later, so they are not in the list. |

The scripts of the release are not in it, and neither is the list of trusted keys: whoever checks has their own.

`scripts/build_bundle.py`:

```python
#!/usr/bin/env python3
"""Pack a flip into an evidence bundle: the files that the gate has read, what it has printed, the hash of each file and
the hash of the bundle before. For the operator, right after the flip."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import yaml


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("record", "artifacts-dir", "pubkeys-dir", "manifests-dir", "gate-output", "out"):
        ap.add_argument(f"--{name}", required=True, type=Path)
    ap.add_argument("--gate-exit", required=True, type=int)
    ap.add_argument("--previous", type=Path, help="the bundle before this one; only the first one has none")
    a = ap.parse_args()
    if "\nATTESTATION VERIFIED: " not in "\n" + a.gate_output.read_text(encoding="utf-8"):
        sys.exit("The gate has not accepted this record, so there is nothing to pack.")
    record = yaml.safe_load(a.record.read_bytes())
    previous = hashlib.sha384((a.previous / "bundle.json").read_bytes()).hexdigest() if a.previous else None

    sources = {"attestation.yaml": a.record, "gate.txt": a.gate_output}
    sources |= {f"manifests/{file.name}": file for file in a.manifests_dir.iterdir()}
    sources |= {f"pubkeys/{file.name}": file for file in a.pubkeys_dir.glob("*.mldsa87.pub")}
    for name in (check["artifact_file"] for check in record["checks"] if check["tag"] == "[run]"):
        sources[f"artifacts/{name}"] = a.artifacts_dir / name  # not the whole directory: the rest is nobody's business

    a.out.mkdir()  # fails if it is there
    hashes = {}
    for name, source in sources.items():
        data = source.read_bytes()
        (a.out / name).parent.mkdir(parents=True, exist_ok=True)
        (a.out / name).write_bytes(data)
        hashes[name] = hashlib.sha384(data).hexdigest()
    about = {"schemaVersion": 1, "previous": previous, "gate_exit": a.gate_exit, "files": hashes}
    (a.out / "bundle.json").write_text(json.dumps(about, indent=1) + "\n", encoding="utf-8")
    (a.out / "receipt").mkdir()


if __name__ == "__main__":
    main()
```

`formal/verify_bundle.py`:

```python
#!/usr/bin/env python3
"""Check evidence bundles without the cluster, the gate or a network. Name them in their order, the oldest first.

Run it from your own copy of the release, with your own list of the approvers' keys: a bundle cannot vouch for itself.
An approver adds --to-sign: if all is right and only the last receipt is still missing, it writes the bytes to sign.

Exit codes: 0 everything is right; 1 something is not, or could not be checked; 2 check_decision.py found no proof.
"""
import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import check_decision as decision

RECEIPT = "I have checked the evidence bundle {}. Its time and number are right by my own clock and notes.\n"
VALIDATOR = decision.FORMAL.parent / "scripts" / "validate-cnp.sh"


class Wrong(Exception):
    pass


def check(bundle, a, before, unsigned):
    """What the bundle says about itself, once everything in it fits together."""
    raw = (bundle / "bundle.json").read_bytes()
    about, own = json.loads(raw), decision.sha384(raw)
    there = {str(p.relative_to(bundle)): p for p in bundle.rglob("*") if p.is_symlink() or not p.is_dir()}
    hashes = {name: "a link" if p.is_symlink() else decision.sha384(p.read_bytes()) for name, p in there.items()
              if name != "bundle.json" and not name.startswith("receipt/")}
    if about["schemaVersion"] != 1 or hashes != about["files"]:
        raise Wrong(f"not as listed: {sorted({name for name, _ in hashes.items() ^ about['files'].items()})}")

    said = (bundle / "gate.txt").read_text(encoding="utf-8").splitlines()
    lines = [line for line in said if line.startswith("ATTESTATION VERIFIED: ")]
    flipped = about["gate_exit"] == 0 or 20 < about["gate_exit"] < 256
    if len(lines) != 1 or not flipped or any(line.startswith("DRY-RUN") for line in said):
        raise Wrong("this run of the gate did not get as far as a flip")
    line = dict(word.split("=", 1) for word in lines[0].split()[2:])
    record = decision.yaml.load((bundle / "attestation.yaml").read_bytes(), Loader=decision.StrictLoader)
    if (line["epoch"], line["seq"]) != (record["target_epoch"], str(record["cutover_seq"])):
        raise Wrong("what the gate printed belongs to another record")

    now = datetime.fromisoformat(line["now"])
    ago = round((datetime.now(timezone.utc) - now).total_seconds() / 60)
    if ago < -1:
        raise Wrong(f"its time {now} is still to come")
    if before and about["previous"] != before["own"]:
        raise Wrong("it does not name the bundle before it")
    if before and (int(line["last_seq"]) != before["seq"] or now <= before["now"]):
        raise Wrong(f"it follows number {line['last_seq']}, not {before['seq']}, or its time is not later")

    if subprocess.run(["bash", VALIDATOR, bundle / "manifests"], stdout=subprocess.DEVNULL,
                      env={**os.environ, "KUBECONFIG": os.devnull}).returncode:
        raise Wrong("validate-cnp.sh does not accept its manifests")
    code = subprocess.run([sys.executable, decision.__file__, "--record", bundle / "attestation.yaml",
                           "--artifacts-dir", bundle / "artifacts", "--pubkeys-dir", bundle / "pubkeys",
                           "--manifests-dir", bundle / "manifests", "--trusted-keys", a.trusted_keys,
                           "--now", line["now"], "--last-seq", line["last_seq"], "--min-quorum", str(a.min_quorum),
                           "--max-ttl-minutes", str(a.max_ttl_minutes)], stdout=subprocess.DEVNULL).returncode
    if code == 1:
        raise Wrong("the rules refuse its record")
    if code:
        print(f"NO PROOF for {bundle}", file=sys.stderr)
        sys.exit(2)

    text, signers = RECEIPT.format(own).encode(), {}
    for name, pinned in json.loads(a.trusted_keys.read_bytes()).items():
        key, signature = bundle / "pubkeys" / f"{name}.mldsa87.pub", bundle / "receipt" / f"{name}.sig"
        if key.is_file() and signature.is_file() and decision.sha384(key.read_bytes()) == pinned:
            if decision.signed(key.read_bytes(), signature.read_bytes(), text):
                signers[pinned] = name
    if unsigned:
        a.to_sign.write_bytes(text)
    elif len(signers) < a.min_quorum:
        raise Wrong(f"its receipt has valid signatures only from {sorted(signers.values())}")
    print(f"{bundle}: complete, and the rules accept its record (number {line['seq']}, epoch {line['epoch']}).\n"
          f"  before it: {about['previous'] or 'nothing, it says that it is the first'}\n"
          f"  only the gate says: exit code {about['gate_exit']}, decided at {now}, {ago} minutes ago by this clock\n"
          f"  receipt: {'not signed yet' if unsigned else ', '.join(sorted(signers.values()))}")
    return {"own": own, "seq": int(line["seq"]), "now": now}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("bundles", nargs="+", type=Path)
    ap.add_argument("--trusted-keys", required=True, type=Path, help="your own list, not one that came with a bundle")
    ap.add_argument("--min-quorum", default=2, type=int)
    ap.add_argument("--max-ttl-minutes", default=15, type=int)
    ap.add_argument("--to-sign", type=Path, help="for an approver: where to write the bytes of the receipt")
    a, before = ap.parse_args(), None
    for bundle in a.bundles:
        try:
            before = check(bundle, a, before, a.to_sign and bundle == a.bundles[-1])
        except Exception as exc:
            sys.exit(f"REJECTED {bundle}: {exc if isinstance(exc, Wrong) else repr(exc)}")
    print("Not shown: that the times are true, that no later bundle exists, and what the cluster really did.")


if __name__ == "__main__":
    main()
```

## Before it can become part of the bundle

1. The two scripts and the tests named above.
2. The README: how to pack, sign and check, and what a bundle does not show.
3. A decision on the second place, and later on the timestamp.

## Not tried yet

- Tokens made of hardware (see [the brief on the approvers' keys](pkcs11-boundary.md)).
- A timestamp or a public log: both need a request to a service at the flip.
- A state of the cluster that the cluster signs.
- The usual envelopes (an in-toto statement, DSSE, a Sigstore bundle). They exist, but ML-DSA-87 in them is still experimental: Sigstore's registry lists ML-DSA as not operational, its bundle format for post-quantum signatures and a public instance are planned for about the middle of 2027, and no in-toto or DSSE profile names ML-DSA yet. So this proposal uses plain files.

Sources for the last point, found by search on 27 December 2026 and not opened from here: [cosign #5269](https://github.com/sigstore/cosign/issues/5269), [sigstore-go #696](https://github.com/sigstore/sigstore-go/issues/696) and [Trail of Bits on cryptographic agility in Sigstore](https://blog.trailofbits.com/2026/01/29/building-cryptographic-agility-into-sigstore/).
