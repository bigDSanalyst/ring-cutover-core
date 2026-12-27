# Design: what a third party can check after a flip (evidence bundles)

As of 27 December 2026. This is a proposal for v13.0.0 and not part of the bundle: nothing here installs or checks it.

After a flip, the gate has printed a line and the operator holds the signed record. Someone who was not there, an auditor or a second site, wants to check later, offline, that the flip was approved and run as the rules require. Today `formal/check_decision.py` already proves the decision offline, from the files the gate read, with every Lean kernel. What is missing is a way to package one flip so that proof travels with it, links to the flip before, and is honest about the one thing it cannot show on its own: that the clock was not lied to.

An evidence bundle is a directory: the signed record, the public keys, the trusted-keys list, the manifests, the scripts, the artifacts, and the gate's own printed line and exit code, with a hash of every file, a receipt that the approvers sign over the whole, and the hash of the bundle before.

**In short:** a bundle carries one flip's proof and is tamper-evident as a whole. Three rules:

1. **The proof travels.** `check_decision.py` proves the decision from the bundle alone, with every kernel, taking the time and the last sequence number only from the gate's line.
2. **The whole is signed.** The approvers sign the bundle's digest. The gate's line is inside that digest, so the time and the sequence number it states cannot be rewritten without a new quorum.
3. **Honest about time.** A bundle cannot show by itself that the stated time was real, or that no earlier bundle was dropped. It says so, and names what would close each gap.

Tried: a real gated flip on a `kind` cluster (Kubernetes 1.37.0, Cilium 1.20.6), bundled, then verified on a machine with no cluster and no gate.

## What a third party can check offline today

`check_decision.py` reads the record and finds the facts for itself; for the signatures it uses OpenSSL, not the gate's liboqs. It writes a Lean file and every kernel must accept it. Tried on the bundle below, exit 0:

| Checkable offline, by `check_decision.py` | |
|---|---|
| the manifests are the ones the record names (`manifests_sha384`) | recomputed |
| the three signed scripts are the ones the record names (`scripts_sha384`) | recomputed |
| each `[run]` artifact is the one the record names | recomputed |
| a quorum of trusted keys signed the record (ML-DSA-87) | checked with OpenSSL |
| the record is within its TTL and the sequence number is new | from the gate's line |

| Only the operator's word, today | what would make it checkable |
|---|---|
| `now` (when the gate decided) | a trusted timestamp over the payload |
| `last_seq` (the sequence before this one) | the bundle's place in a chain |
| the flip's exit code and the "converged" line | a signed receipt from the cluster itself |
| the drift-check output | the same |
| the live state of the cluster at the moment of the flip | a fresh look, which is no longer offline |

The bundle's job is to carry the first column with the record so the proof travels, to turn `last_seq` into something a chain can check, and to be plain that the last three rows stay the operator's word.

## What was tried

A real flip on the cluster, through the gate, with two approvers whose keys were in software tokens (the same ceremony as the [PKCS#11 brief](pkcs11-boundary.md)):

| Step | Result |
|---|---|
| gated flip `t` to `t-plus-1`, `--execute --require-cluster` | gate exit 0; both Cilium agents converged; `ATTESTATION VERIFIED: ... seq=3 ... last_seq=2` |
| build the bundle (18 files) and take its digest | one SHA-384 over a sorted list of every file and the gate's line |
| the two approvers sign that digest with their tokens | a receipt of two ML-DSA-87 signatures |
| verify on a machine with no cluster and no gate, all kernels | `BUNDLE OK`: every file hash matched, the decision was proven, the receipt held |
| then three changes, each tried | each rejected (below) |

| Change made to the bundle | What the verifier said |
|---|---|
| one byte in a signed manifest file | `hash of manifests/r2-inventory.yaml differs`; `check_decision.py` also refused (the kernels proved `refused`) |
| `last_seq` rewritten in the gate line (a replay) | the receipt no longer held (the line is inside the digest), so the bundle was rejected before the decision was even reached |
| one byte in a receipt signature | `receipt has fewer than 2 valid signatures from trusted keys` |

## What breaks

- **Nothing in the running bundle.** The record, the gate and the proofs stay exactly as they are. A bundle is built after a flip from files that already exist; it signs nothing new into the flip itself.
- **The approvers sign a second time.** The receipt means a second, small ceremony after the flip: the approvers sign one digest. That is more work, and it needs their tokens again. The alternative is a key of the gate's own (in a token, as the PKCS#11 brief describes), which is more to hold but asks nothing of the approvers afterwards.
- **By itself, this would not need a new major version.** It reads the record and the gate's line and writes a directory. It changes neither the signed scripts nor the record's schema. A new verifier script and its tests are all it adds.

## Options

For the one thing that stays the operator's word, the time:

| Option for trusted time | What it costs |
|---|---|
| an RFC 3161 timestamp over the payload, from a timestamping authority | a network call at the moment of the flip, and the authority's certificate in the bundle |
| a transparency log (a Sigstore-style inclusion proof) | a network call, a log to trust, and an inclusion proof in the bundle |
| a local clock that signs (a TPM, roughtime) | weaker: it says the gate's own machine, not an outside party |

For who signs the bundle as a whole:

| Option for the receipt | |
|---|---|
| the approvers sign the digest again | no new key to hold; a second ceremony |
| a key of the gate's own, in a token | no second ceremony; a gate key to hold (see the PKCS#11 brief) |
| the cluster signs a snapshot of its state | the only way to make the "converged" line more than the gate's word; nothing produces one today |

## Recommendation

1. **A bundle per flip, built from what already exists**, carrying the record, the keys, the manifests, the scripts, the artifacts and the gate's line, with a hash of every file.
2. **The approvers sign the digest** as a receipt, so the bundle is tamper-evident as a whole and the gate's line cannot be rewritten. Start here; a gate key in a token can come later with the PKCS#11 work.
3. **Chain the bundles**: each names the digest of the one before, so an auditor who holds the chain sees the order and that none was dropped.
4. **Add a trusted timestamp** (RFC 3161 first, it is the smallest change) so that expiry can be checked against a time nobody at the site chose. Until then, say plainly in every bundle that `now` is the operator's word.
5. **Do not pretend the bundle shows the live state.** The gate's "converged" line is its own word about a past cluster. Leave it in the bundle as a claim, labelled as one.

## What has to be proven

The decision is already proven, by `check_decision.py` and the kernels, and the bundle carries that proof. The new parts are the builder and the verifier, which are ordinary code, not model:

| Statement | State |
|---|---|
| the verifier accepts a true bundle, offline, with every kernel | shown |
| it rejects a changed manifest, script or artifact | shown (hash, and the kernels prove `refused`) |
| it rejects a rewritten time or sequence number | shown (the receipt covers the gate's line) |
| it rejects a broken or short receipt | shown |
| the chain link is checked | shown (the prototype checks the previous digest) |

For the bundle these become `scripts/build_bundle.py`, `scripts/verify_bundle.py` and tests in `tests/`. The verifier calls the existing `check_decision.py`; it adds no second copy of the rules.

## What it does not stop

- **A lie about the time.** Without a trusted timestamp, the verifier takes `now` from the gate's line. The approvers signed that line, so it is bound to them, but a party that was fooled or complicit about the clock signs all the same. The receipt proves who signed, not that the time was true.
- **A dropped bundle.** The chain shows order only against the chain you hold. A party given a shortened chain sees a consistent prefix and cannot tell a later bundle was left out, unless it knows the head some other way.
- **A false "converged".** The gate's lines about the live cluster are its own word. Offline, nothing in the bundle confirms the cluster reached the state; only a fresh look, or a signed snapshot from the cluster, would, and no such snapshot is produced today.
- **A whole false history.** Someone who holds a quorum of keys can build and sign a bundle for a flip that the rules accept but that never ran on a real cluster. The bundle proves the paperwork, not the event. This is the same trust as the gate itself: the keys are the root.

## The file

A small builder makes the bundle; a small verifier checks it offline. The verifier's shape (it was run exactly as written):

```
1. every file is as the manifest's hash says, and the manifest lists every file
2. the link to the bundle before matches the digest you were given
3. the decision: run check_decision.py with --now and --last-seq from the gate's line; every kernel must accept
4. the receipt: a quorum of the trusted keys signed this bundle's digest
then print plainly what a bundle cannot show offline: a true time, a dropped bundle, the live state
```

The manifest is plain JSON: `schema`, `prev` (the previous digest or `GENESIS`), `gate_line`, `gate_exit`, a map of every file to its SHA-384, a place for a trusted timestamp (empty in the prototype), and the `receipt`. The digest is one SHA-384 over all of that but the receipt, so the receipt can be added without changing what it signs.

The two scripts are sent with this brief as a download, so the coding can be read.

## Before it can become part of the bundle

1. `scripts/build_bundle.py` and `scripts/verify_bundle.py`, and tests in `tests/` for the true bundle and for each kind of tampering.
2. A decision on the receipt signer: the approvers again, or a gate key in a token.
3. A trusted timestamp (RFC 3161 first), with its certificate carried in the bundle and checked by the verifier.
4. The README: how to build a bundle after a flip, how to check one, and the limits above (the time, the chain, the live state).

## Not tried yet

- A trusted timestamp or a transparency-log proof in the bundle: both need a network call at the flip, which this trial did not have.
- The standard envelopes (an in-toto Statement, a DSSE envelope, a Sigstore bundle). They exist, but ML-DSA-87 in them is still experimental: Sigstore's own registry lists ML-DSA as not operational, its post-quantum bundle (v2) and a production instance are planned for about mid-2027, and no upstream in-toto or DSSE profile names ML-DSA yet. The prototype therefore uses a plain signed manifest; mapping it onto these formats is for later.
- A signed state snapshot from the cluster, which is the only thing that would make the "converged" line more than the gate's word.
- A long chain across many flips, and two sites checking each other's chains.

Sources, read on 27 December 2026 (not opened from here; found by search): the Sigstore ML-DSA tracking work, [cosign #5269](https://github.com/sigstore/cosign/issues/5269) and [sigstore-go #696](https://github.com/sigstore/sigstore-go/issues/696); [Trail of Bits, "Building cryptographic agility into Sigstore"](https://blog.trailofbits.com/2026/01/29/building-cryptographic-agility-into-sigstore/); RFC 3161 (Time-Stamp Protocol) and the in-toto/DSSE attestation specifications.
