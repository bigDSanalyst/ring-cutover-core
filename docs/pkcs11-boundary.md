# Design: the approvers' keys (PKCS#11)

As of 27 December 2026. Part of the bundle since v13.0.0. The commands are under [Sign as an Approver](../OPERATIONS.md#sign-as-an-approver).

The gate accepts a cutover only with the signatures of two approvers. This page says where their keys belong, what may pass between them and the gate, what that means for the approvers and what has been tried.

**In short:** the key of an approver stays in a token of their own, and nothing in the bundle touches it. A token is a smart card, a USB device or a hardware security module (HSM), and PKCS#11 is the interface through which programs use one. There are three rules:

1. **Key:** each approver makes their key inside their own token. Two people look at what the token says about it before the gate trusts it.
2. **Signing:** each approver compares the record with their own copy of the bundle, on their own computer. Only then does the token sign. The gate cannot enforce this. It sees two valid signatures, not whether anyone has read the record.
3. **Boundary:** nothing in the bundle loads a PKCS#11 library or sees a PIN. `scripts/approve.py` writes the bytes to sign into a file and checks the signature that comes back.

The gate and the record are the same as before. A signature from a token looks like any other, so the proofs and `check_decision.py` stay the same, too.

## What can go wrong

Tried with the gate of v12.7.0:

| What happens | Who can cause it | What helps |
|---|---|---|
| Someone signs in the name of an approver. `liboqs` hands out the private key as 4896 bytes without any protection. | whoever can read that file or a backup of it | a key that is made in a token and never leaves it |
| One person approves alone, with two keys under two names. The gate says `ATTESTATION VERIFIED`. | whoever writes `trusted_keys.json`, also by mistake: it is enough to list someone's spare key under a name of its own | two people make this list, from what they have seen |
| An approver signs something else than they think. | whoever prepares the record | `approve.py show` |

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

[Sign as an Approver](../OPERATIONS.md#sign-as-an-approver) has the commands. What a token says about a key, and what it means:

| | |
|---|---|
| `local` | made in this token |
| `always sensitive`, `never extractable` | was never outside of it |
| `always authenticate` | needs the PIN again for each signature |

A key that someone has brought into the token from a file shows only `sensitive` (tried).

`approve.py show` prints a record as JSON. There, each value stays on its line, and hidden characters and foreign letters appear as codes such as `\u202e`. So nothing in a record can pass for something else on the approver's screen.

The approvers do not have to compare anything with each other. The gate checks each signature against the bytes of the one record that it gets, so signatures for two versions of a record never add up to a quorum. All of these were tried:

| What does not fit | `approve.py add` | Gate |
|---|---|---|
| Bob has signed another version of the record than Alice. | `this signature does not fit the record and the key of bob` | `Invalid ML-DSA-87 signature for bob` |
| The signature stands under Bob's name but comes from another key. | the same | the same |
| Bob's public key is not the one in `trusted_keys.json`. | does not look at the list | `pubkey SHA-384 mismatch for bob` |
| The name is not in `trusted_keys.json`. | does not look at the list | `Approver carol not in pinned trusted_keys` |

`approve.py` does not belong to the scripts that the approvers sign. They run it from their own copy, and the gate does not use it.

## What breaks

- **Nothing that worked before.** Old keys stay valid.
- **There is no backup of a key.** Whoever loses their token makes a new key in a new one, and it replaces the old one in `trusted_keys.json`, under the same name. With only two approvers, nobody can flip until then.
- **`pkcs11-tool --sign` does not look at `--label`.** It takes the first key that it finds (tried with 0.27.1), so it needs `--id`. `approve.py add` refuses a signature that was made with the wrong key.
- **`--pin` on the command line** puts the PIN into the list of processes and the history of the shell. Without it, the tool asks.

## Options

| Option | What stays open |
|---|---|
| key files | whoever can read the file can sign, from anywhere and without a trace |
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
| [AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html) | yes, ML_DSA_87, over a raw message up to 4096 bytes. A cloud service over the network, not a token in someone's hand. |
| software: Kryoptic 1.5.5, wolfPKCS11 | yes (tried) |

The one small token near this, a [YubiKey with ML-DSA](https://www.yubico.com/pqc-beta-program), is in a beta since 3 November 2026 and does ML-DSA-65, not 87. So there is no small and cheap token for this yet that anyone could name with certainty. Until there is one, a software token on a computer that serves nothing else is the next best: a small one that is offline and stays locked away. The three rules and the commands are the same, and moving to a real token later takes a new key and one changed line in `trusted_keys.json`.

## Recommendation

1. **A token for each approver, and at least three approvers.** Two signatures are enough for a flip, so a lost token does not stop anything.
2. **Both PINs belong to the approver.** A token has a second PIN for its security officer. Whoever knows that one can set a new user PIN and then sign, without the old one (tried: the gate accepted it).
3. **One token never stands under two names.** Two keys in one token were two approvers to the gate (tried). So the list of trusted keys is made by two people, from what they have seen: name, serial number of the token, and the hash.
4. **No change to the gate.** Only `approve.py` is new.

## What it does not stop

- **Someone who controls an approver's computer.** The token signs whatever it gets and shows nothing of it. Between `show` and the signature, someone else could swap the file. That is why it takes two approvers, with two computers.
- **Whoever can change `trusted_keys.json` or the gate**, as before.
- **Two approvers who act together**, or who sign without reading.
- **A token that lies.** What it says about a key is only its own word. PKCS#11 3.2 has no way to prove it, and each maker has a format of its own. An [IETF draft](https://datatracker.ietf.org/doc/draft-ietf-rats-pkix-key-attestation/) for a common one is not finished.
- **Copies between HSMs.** Some can copy keys to another one of the same maker, for example [Luna](https://thalesdocs.com/gphsm/luna/7/docs/usb/Content/admin_partition/policies/cloning_key_export.htm). The settings of the HSM decide that, not the words above.
- **The rest of the gate's cryptography.** The approvers' signatures can come from a certified module, but the gate still checks them with `liboqs`, which is not one.

## What has been proven and tried

- The model needs nothing new. `accepts_quorum` says that acceptance needs two valid, pinned signatures by distinct approvers with distinct keys, whoever has made them. To the model, two names are two approvers. That they are two people is up to those who write the list, and that both have read the record is up to them.
- `tests/test_approve.py` runs in CI. The gate accepts signatures that OpenSSL has made, but none with a context, with `HashML-DSA` or over a hash. `approve.py` refuses other manifests, scripts and artifacts, another key and a changed record. Two approvers follow the documented commands on Ubuntu 26.04, with their keys in Kryoptic, up to the gate's `DRY-RUN COMPLETE`.
- For a record that was signed this way, `check_decision.py` accepted the decision with all six kernels (tried by hand).
- Not tried: hardware of any kind, PIN pads, HSMs over the network and cloud services.
