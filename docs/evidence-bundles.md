# Design: what a third party can check after a flip (evidence bundles)

As of 27 December 2026. Part of the bundle since v13.0.0. The commands are under [Keep the Evidence of a Flip](../OPERATIONS.md#keep-the-evidence-of-a-flip) and [Verify an Evidence Chain](../EVIDENCE.md#verify-an-evidence-chain).

After a flip, the operator holds a signed record and what the gate has printed. Later, an auditor or a second site may want to check, without access to the cluster, that the flip was approved as the rules demand. `formal/check_decision.py` can prove that, if someone hands over the right files with the right time and number. An evidence bundle keeps them together. To avoid a mix-up, the scripts and manifests of this repository are called "the release" here.

**In short:** an evidence bundle holds the files of one flip, and `formal/verify_bundle.py` checks it on a computer without the cluster, the gate or a network. There are three rules:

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

The bytes of a record start with `{`, so neither signature can pass for the other (tested in both directions).

Nobody signs two bundles with the same number. Otherwise there can be two chains, both with valid receipts.

## The files

A bundle is a directory:

| | |
|---|---|
| `bundle.json` | the hash of each file, the hash of the `bundle.json` before, the exit code of the gate |
| `attestation.yaml`, `manifests/`, `artifacts/`, `pubkeys/` | what the gate has read. Of the artifacts, only those that a `[run]` check names. |
| `gate.txt` | what it has printed |
| `receipt/alice.sig` and so on | the signatures of the receipt. They come later, so they are not in the list. |

The scripts of the release are not in it, and neither is the list of trusted keys: whoever checks has their own.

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

## What breaks

- **Nothing in the release.** The gate, the record and the proofs stay as they are. The two scripts only read what is there already.
- **The approvers have to be reachable after the flip, too**, with their tokens.
- **They need more tools than for the record:** those of `check_decision.py`, among them Lean, and `yq`.
- **Others get to see the files.** The manifests show how the rings are built, and an artifact can contain names or addresses. Read them before you hand over a bundle.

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

## What it does not stop

- **A wrong time that two approvers confirm.** The receipt shows who has vouched for the time, not that it was right.
- **A bundle that is held back.** Whoever gets a chain that is cut off at the end sees nothing wrong with it.
- **A gate that says something false about the cluster.** Only a look at the cluster would show that.
- **Two chains.** With three approvers, one who signs two bundles with the same number is enough: each of the other two signs one of them and does not know of the other (tried). Only someone who gets to see both notices.
- **Two approvers who act together.** They can sign a record and a receipt for a flip that never took place. A bundle proves the paperwork, not the event.
- **A wrong list of keys.** Get it from the approvers themselves and never together with a bundle, and keep the old lists: when an approver has a new key, the older bundles still need the old one.

## What has been tested and tried

The model needs nothing new: `check_decision.py` proves the decision, and the rest is ordinary code. `verify_bundle.py` has no second copy of the rules.

`tests/test_bundle.py` runs in CI. It makes three flips through the gate against an imitation of a cluster, one of which fails, with the documented commands. Then it changes the bundles. Some of these cases:

| Change | `verify_bundle.py` |
|---|---|
| one byte in a manifest | `not as listed: ['manifests/r2-inventory.yaml']` |
| a comment in a manifest, and the list of hashes corrected | `the rules refuse its record` |
| `gate.txt` behind a link | `not plain files: ['gate.txt']`. Otherwise, someone could change what is behind it after the receipt is signed. |
| another last number in `gate.txt`, and the list corrected | `it follows number 0, not 1`, or without the bundle before it: `its receipt has valid signatures only from []` |
| one bit in a signature of the receipt | `its receipt has valid signatures only from ['bob']` |
| bundle 2 left out | `it does not name the bundle before it` |
| a dry run in place of a flip | `this run of the gate did not get as far as a flip` |
| the exit code of `tee` instead of the gate's | `the gate printed exit code 23, not 0` |
| approvers who have signed other scripts | `the rules refuse its record` |
| all of it signed with other keys | `the rules refuse its record` with your own list, **accepted with the list of those who made it** |

The last row is the reason for the first rule. A verifier that takes the list of keys from the bundle accepts anything that fits together in itself. The files of a bundle can also hold characters that make a terminal hide a message. `verify_bundle.py` shows them as codes such as `\x1b`.

Tried by hand, with the first version of the two scripts: three flips in a row on a `kind` cluster (Kubernetes 1.37.0, Cilium 1.20.6), with two approvers whose keys were in software tokens. Then the three bundles were checked from another copy of the release, without a network and with the cluster already deleted.

Not tried:

- Tokens made of hardware (see [the design for the approvers' keys](pkcs11-boundary.md)).
- A timestamp or a public log: both need a request to a service at the flip.
- A state of the cluster that the cluster signs.
- The usual envelopes (an in-toto statement, DSSE, a Sigstore bundle). They exist, but ML-DSA-87 in them is still experimental: Sigstore's registry lists ML-DSA as not operational, its bundle format for post-quantum signatures and a public instance are planned for about the middle of 2027, and no in-toto or DSSE profile names ML-DSA yet. So a bundle uses plain files.

Sources for the last point, found by search on 27 December 2026 and not opened from here: [cosign #5269](https://github.com/sigstore/cosign/issues/5269), [sigstore-go #696](https://github.com/sigstore/sigstore-go/issues/696) and [Trail of Bits on cryptographic agility in Sigstore](https://blog.trailofbits.com/2026/01/29/building-cryptographic-agility-into-sigstore/).
