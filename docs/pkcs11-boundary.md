# Design: the approvers' keys (PKCS#11)

As of 27 December 2026. This is a proposal for v13.0.0 and not part of the bundle: nothing here installs or checks it.

The gate accepts a cutover only with the signatures of two approvers. The README says which bytes they sign, but not where their keys live or how to sign with them. This page says where the keys belong, what may pass between them and the gate, what that means for the approvers and what has to be tested.

**In short:** the key of an approver stays in a token of their own, and nothing in the bundle touches it. A token is a smart card, a USB device or a hardware security module (HSM), and PKCS#11 is the interface through which programs use one. There are three rules:

1. **Key:** each approver makes their key inside their own token. Two people look at what the token says about it before the gate trusts it.
2. **Signing:** each approver compares the record with their own copy of the bundle, on their own computer. Only then does the token sign. The gate cannot enforce this. It sees two valid signatures, not whether anyone has read the record.
3. **Boundary:** nothing in the bundle loads a PKCS#11 library or sees a PIN. It writes the bytes to sign into a file and checks the signature that comes back.

The gate and the record stay as they are. A signature from a token looks like any other, so the proofs and `check_decision.py` stay the same, too. By itself, this would not need a new major version.

## What is open today

Tried with the gate of v12.7.0:

| What happens | Who can cause it |
|---|---|
| Someone signs in the name of an approver. `liboqs` hands out the private key as 4896 bytes without any protection, and nothing in the bundle says where to keep them. | whoever can read that file or a backup of it |
| One person approves alone, with two keys under two names. The gate says `ATTESTATION VERIFIED`. | whoever writes `trusted_keys.json`, also by mistake: it is enough to list someone's spare key under a name of its own |
| An approver signs something else than they think. The bundle has no program that shows them what a record says and compares it. | whoever prepares the record |

The gate cannot notice any of this. A signature does not say where its key is, whose it is, or what its owner has seen.

## The boundary

| | |
|---|---|
| **To the token** | the bytes to sign: 832 for a record with one check, and about 200 for each further check |
| **From the token** | the signature with 4627 bytes, and once the public key with 2592 bytes |
| **Never across** | the private key, the PIN, the library of the token's maker |

Tried with the software token [Kryoptic](https://github.com/latchset/kryoptic) 1.5.5, the first row also with [wolfPKCS11](https://github.com/wolfSSL/wolfPKCS11). The two do not share their code for ML-DSA.

| Signature of the token | Gate |
|---|---|
| `CKM_ML_DSA` over the bytes, with or without fresh randomness, at once or in parts | accepted |
| with a context | refused |
| `CKM_HASH_ML_DSA` or `CKM_HASH_ML_DSA_SHA384` | refused |
| over the SHA-384 of the bytes instead of the bytes | refused |

A context would tie a signature to this one purpose. The gate does not ask for one, because all records would then need new signatures, and because the released versions of `pkcs11-tool` cannot set one yet. Instead, an approver uses this key only for records and for the receipts of [evidence bundles](evidence-bundles.md). The bytes of a record start with `{`, those of a receipt with `I have checked`, so neither signature can pass for the other (tried).

## How an approver works

`pkcs11-tool` is part of [OpenSC](https://github.com/OpenSC/OpenSC). It has to be version 0.27 or later and use OpenSSL 3.5 or later. Ubuntu 26.04 has both (`apt install opensc`), Ubuntu 24.04 does not. The commands below were tried as they stand here, those for the token also with the packages of Ubuntu 26.04.

**Once: make the key and have it trusted.** The tool asks for the PIN.

```bash
MODULE=/path/to/library.so  # from the maker of the token
pkcs11-tool --module $MODULE --login --keypairgen --key-type ML-DSA-87 --label cutover --id 01 --always-auth
pkcs11-tool --module $MODULE --login --list-objects --type privkey --id 01
pkcs11-tool --module $MODULE --read-object --type pubkey --id 01 --output-file alice.der
tail -c 2592 alice.der > alice.mldsa87.pub  # the key without the 22 bytes that say what kind of key it is
sha384sum alice.mldsa87.pub
```

A second person watches this. The second command has to print `Access: always authenticate, sensitive, always sensitive, never extractable, local`:

| | |
|---|---|
| `local` | made in this token |
| `always sensitive`, `never extractable` | was never outside of it |
| `always authenticate` | needs the PIN again for each signature |

A key that someone has brought into the token from a file shows only `sensitive` (tried). The hash goes into `trusted_keys.json` under the name of the approver, and the second person compares it there.

**For each record: compare, sign, send back.** The approver gets `attestation.yaml` and the artifacts. They have their own copy of the bundle, checked with `gh release verify-asset` and `sha384sum -c` and with the new epoch in the manifests.

```bash
python3 scripts/approve.py --record attestation.yaml show --artifacts-dir artifacts > payload.bin
pkcs11-tool --module $MODULE --login --sign --mechanism ML-DSA --id 01 --input-file payload.bin --output-file alice.sig
```

`show` stops if the manifests, scripts or artifacts are not the same as theirs. Otherwise it prints everything else that the record says: ring, epoch, number, time and checks. Hidden characters and foreign letters appear as codes such as `\u202E`. Only `alice.sig` goes back. Whoever runs the gate then puts it into the record:

```bash
python3 scripts/approve.py --record attestation.yaml add --approver alice --signature alice.sig --pubkeys-dir pubkeys
```

The approvers do not have to compare anything with each other. The gate checks each signature against the bytes of the one record that it gets, so signatures for two versions of a record never add up to a quorum. All of these were tried:

| What does not fit | `approve.py add` | Gate |
|---|---|---|
| Bob has signed another version of the record than Alice. | `this signature does not fit the record and the key of bob` | `Invalid ML-DSA-87 signature for bob` |
| The signature stands under Bob's name but comes from another key. | the same | the same |
| Bob's public key is not the one in `trusted_keys.json`. | does not look at the list | `pubkey SHA-384 mismatch for bob` |
| The name is not in `trusted_keys.json`. | does not look at the list | `Approver carol not in pinned trusted_keys` |

Nobody has to hurry. If `expires_at` is the end of the planned window, the approvers can sign hours before. The gate accepts the record only in the last 15 minutes before that time (tried).

## What breaks

- **Nothing that works today.** The old keys and records stay valid.
- **There is no backup of a key.** Whoever loses their token makes a new key in a new one, and it replaces the old one in `trusted_keys.json`, under the same name. With only two approvers, nobody can flip until then.
- **`pkcs11-tool --sign` does not look at `--label`.** It takes the first key that it finds (tried with 0.27.1), so it needs `--id`. `approve.py add` refuses a signature that was made with the wrong key.
- **`--pin` on the command line** puts the PIN into the list of processes and the history of the shell. Without it, the tool asks.

## Options

| Option | What stays open |
|---|---|
| key files, as today | whoever can read the file can sign, from anywhere and without a trace |
| software tokens | the same, with the PIN: a copy of the token's file signs as well (tried). Kryoptic locks after ten wrong PINs, but a new copy starts again at zero (tried). |
| one HSM for all approvers | whoever administers it can set a new PIN and sign for everyone |
| the gate asks the tokens itself | the library of the token's maker runs inside the program that decides, and that program sees the PINs |
| a cloud service such as AWS KMS | the account decides who signs, not a device in someone's hand. It has its own interface instead of PKCS#11 (not tried). |
| **a token for each approver** | what their token and their computer do (see below) |

## Which tokens can do it

As of December 2026. The first four rows are what the makers and projects say about their products; only the software tokens were tried here.

| Token | ML-DSA-87 |
|---|---|
| [Thales Luna HSM 7](https://thalesdocs.com/gphsm/luna/7/docs/network/Content/sdk/extensions/pqc/ML-DSA_programming_guide.htm) | yes, from firmware 7.9.0; a FIPS 140-3 certificate (5450) lists it. An officer may reset a user PIN only if a partition policy allows it, off by default. |
| Entrust nShield 5 | yes, from firmware 13.8 (Entrust); no certificate found. |
| [Marvell LiquidSecurity 2](https://investor.marvell.com/news-events/press-releases/detail/1048) | yes, certified (Marvell, 22 December 2026). |
| [AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html) | yes, ML_DSA_87, over a raw message up to 4096 bytes. A cloud service over the network, not a token in the pod. |
| software: Kryoptic 1.5.5, wolfPKCS11 | yes (tried) |

The one small token near this, a [YubiKey with ML-DSA](https://www.yubico.com/pqc-beta-program), is in a beta since 3 November 2026 and does ML-DSA-65, not 87. So there is no small and cheap token for this yet that anyone could name with certainty. Until there is one, a software token on a computer that serves nothing else is the next best: a small one that is offline and stays locked away. The three rules and the commands are the same, and moving to a real token later takes a new key and one changed line in `trusted_keys.json`.

## Recommendation

1. **A token for each approver, and at least three approvers.** Two signatures are enough for a flip, so a lost token does not stop anything.
2. **Both PINs belong to the approver.** A token has a second PIN for its security officer. Whoever knows that one can set a new user PIN and then sign, without the old one (tried: the gate accepted it).
3. **One token never stands under two names.** Two keys in one token were two approvers to the gate (tried). So the list of trusted keys is made by two people, from what they have seen: name, serial number of the token, and the hash.
4. **No change to the gate.** `approve.py` becomes part of the bundle.

## What has to be proven

Nothing new in the model. `accepts_quorum` says that acceptance needs two valid, pinned signatures by distinct approvers with distinct keys, whoever has made them. To the model, two names are two approvers. That they are two people is up to those who write the list, and that both have read the record is up to them.

New are tests: the gate accepts signatures that OpenSSL has made, and refuses those with a context, `HashML-DSA` and those over a hash. `approve.py` refuses other manifests, scripts and artifacts, another key and a changed record. And one complete round with a software token.

## What it does not stop

- **Someone who controls an approver's computer.** The token signs whatever it gets and shows nothing of it. Between `show` and the signature, someone else could swap the file. That is why it takes two approvers, with two computers.
- **Whoever can change `trusted_keys.json` or the gate**, as today.
- **Two approvers who act together**, or who sign without reading.
- **A token that lies.** What it says about a key is only its own word. PKCS#11 3.2 has no way to prove it, and each maker has a format of its own. An [IETF draft](https://datatracker.ietf.org/doc/draft-ietf-rats-pkix-key-attestation/) for a common one is not finished.
- **Copies between HSMs.** Some can copy keys to another one of the same maker, for example [Luna](https://thalesdocs.com/gphsm/luna/7/docs/usb/Content/admin_partition/policies/cloning_key_export.htm). The settings of the HSM decide that, not the words above.
- **The rest of the gate's cryptography.** The approvers' signatures can come from a certified module, but the gate still checks them with `liboqs`, which is not one.

## The file

`scripts/approve.py`. The approvers run it from their own copy of the bundle. The gate does not, so it does not belong to the scripts that they sign. It was tried with all steps above, up to the gate's `DRY-RUN COMPLETE`, and `check_decision.py` accepted the decision with all six kernels. It refused another manifest, script and artifact, a signature with another key and one with `HashML-DSA`.

```python
#!/usr/bin/env python3
"""For the approvers of a record. `show` compares it with your own copy of the bundle, prints what else it says and
writes the bytes to sign to stdout. `add` checks the signature that a token has made and puts it into the record."""
import cutover_gate as gate  # first, because it stops Python from importing anything else from this directory

import argparse
import base64
import hashlib
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent


def show(a, record, payload):
    own = {"manifests_sha384": gate.manifests_sha384(HERE.parent / "manifests"),
           "scripts_sha384": gate.scripts_sha384(HERE)}
    for name, value in own.items():
        if record.get(name) != value:
            sys.exit(f"STOP: {name} does not fit your own copy, which has {value}")
    for check in record["checks"]:
        name = check.get("artifact_file")
        if name is not None and gate.sha384_file(a.artifacts_dir / name) != check["artifact_sha384"]:
            sys.exit(f"STOP: the record means another {name} than the one in {a.artifacts_dir}")
    rest = {k: v for k, v in record.items() if k not in (*own, "quorum_signatures")}
    print("Manifests, scripts and artifacts are the same as yours. This is all else that you sign:\n", file=sys.stderr)
    print(yaml.safe_dump(rest, sort_keys=False), file=sys.stderr)
    print("SHA-384 of the bytes to sign:", hashlib.sha384(payload).hexdigest(), file=sys.stderr)
    sys.stdout.buffer.write(payload)


def add(a, record, payload):
    signature, key = a.signature.read_bytes(), (a.pubkeys_dir / f"{a.approver}.mldsa87.pub").read_bytes()
    with gate.load_oqs().Signature(gate.REQUIRED_SIG_ALG) as verifier:
        if not verifier.verify(payload, signature, key):
            sys.exit(f"STOP: this signature does not fit the record and the key of {a.approver}")
    entry = {"approver": a.approver, "alg": gate.REQUIRED_SIG_ALG, "sig_b64": base64.b64encode(signature).decode()}
    record["quorum_signatures"] = [*(record.get("quorum_signatures") or []), entry]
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
    record = gate._load_yaml_strict(a.record.read_text(encoding="utf-8"))
    a.do(a, record, gate.canonical_payload_bytes(record))
```

## Before it can become part of the bundle

1. `approve.py` and the tests named above.
2. The README: a section for the approvers.
3. A trial with real tokens. Nothing here was tried with hardware, nor with a PIN pad, an HSM over the network or a cloud service.
