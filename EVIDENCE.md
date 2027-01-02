# Evidence

How to check what this bundle claims, and what somebody has done with it, without trusting either.

## Verification (`[run]` in CI)

- **Offline PQC & Mutation Suite:** `pytest -v -p no:cacheprovider tests/test_cutover_gate.py`, including `epoch-flip.sh` against a fake `kubectl`, through every way in which it can end.
- **Cryptography (`pq-verify`):** ACVP reference checks (1566/1566), then an audit of all three ML-DSA-87 implementations in `liboqs` against NIST and Wycheproof vectors. A finding fails the job, and so does an audit that cannot run.
- **Approvers (`tests/test_approve.py`):** The gate accepts signatures that OpenSSL has made, but none with a context, with `HashML-DSA` or over a hash. `scripts/approve.py` refuses other manifests, scripts, artifacts and keys. Two approvers follow the commands under [Sign as an Approver](OPERATIONS.md#sign-as-an-approver) on Ubuntu 26.04, with their keys in the software token Kryoptic, until the gate accepts the record.
- **Evidence bundles (`tests/test_bundle.py`):** Three flips through the gate, one of which fails, are packed, signed and checked with the commands under [Keep the Evidence of a Flip](OPERATIONS.md#keep-the-evidence-of-a-flip) and [Verify an Evidence Chain](#verify-an-evidence-chain). After that, `formal/verify_bundle.py` notices each of about 40 changes to files, list, messages of the gate, order, receipts and record.
- **Live Cluster Canary (`scripts/live-kind-test.sh`):** Verified in GitHub Actions on `kind` with Kubernetes `1.34`, `1.36` and `1.37` + Cilium `1.20.6` + SPIRE:
  - live `--require-cluster` dry-run, probes of the Pod Security levels in all 5 rings, type check of the guard's policies and probes of each by itself in all 5 rings, among them the pod of ARTEX-Harvester (see [Threats of 2026](docs/threats-2026.md)), pods in ring namespaces without their labels, claims of the cluster's default storage class and `PersistentVolumes` made by hand
  - live datapath/DNS/internet/air-gap checks, the proof that R4 and R2 authenticated each other, the capabilities that the runtime leaves to the canary pods
  - the commands in [Encrypt Between the Nodes](OPERATIONS.md#encrypt-between-the-nodes): before them, what R4 sends to R2 can be read on the network between the nodes, and after them it cannot
  - flips refused because the Pod Security labels are missing, because a ring has a volume from before the guard, because the nodes do not encrypt or would encrypt for a node that has no agent, or because a ring pod is in audit mode, rollback after a lost API reply
  - ephemeral 2-of-2 `ML-DSA-87` signing through `cutover_gate.py --init-state --execute`, which first refuses a changed flip script and then finishes the flip in spite of Ctrl-C, post-flip datapath inversion
  - a cut-off pod that cannot be moved to the live epoch, split epochs that the commands in [If R0 and R2 May Differ](OPERATIONS.md#if-r0-and-r2-may-differ) find and repair, live replay rejection
  - a restart of the Cilium agents while policies change, a flip that reports a policy added meanwhile
  - storage for R1 from the test driver of Kubernetes: once its class is listed, a pod finds the file that another one has left, every other way to this storage is refused, and so is a flip as long as another class has the same name
  - names, with the commands and the proxies under [Give the Rings Names](OPERATIONS.md#give-the-rings-names): each ring pod gets the name of its ring, in R4 only on the live epoch, R4 and R2 prove their names to each other, a wrong name on either side and no name are refused, and a flip refuses to run with a rule for names that nobody has signed, rolls back if the reply to the change of the names is lost, and moves the names with the policies

## Check the Proofs Yourself

```bash
export PATH="$(bash formal/install_lean.sh)/bin:$(bash tests/install_apiservers.sh):$(bash tests/install_cel_verifier.sh):$PATH"
bash formal/verify_lean.sh          # --full also re-checks all of Lean's Init
pip install pyyaml pytest cel-python==0.5.0 'cryptography>=48' grpcio-tools
pytest tests/test_formal.py tests/test_apiserver.py
pytest tests/test_cel_proofs.py     # needs Java; about 15 minutes
```

`notebooks/ring_cutover_formal.ipynb` runs all of this in Colab.

`formal/verify_lean.sh` scans the source, audits the axioms of everything in the compiled environment, and has the six kernels that come with Lean re-check the theorems (`lake check --paranoid`): Lean's own, a hardened build of it, `lean4lean`, `nanoda`, `con-leche` and its port `con-ron`. It needs `bubblewrap`. Its exit code separates a rejected proof (`1`) from a check that could not run (`2`) or whose kernel was killed (`3`).

`tests/test_formal.py` ties the model to the real system by running both on the same inputs: edge tables against `manifests/*.yaml`, admission against the shipped CEL expressions, acceptance against `verify_attestation` and `check_decision.py` ([below](#check-a-decision-of-the-gate)), and transitions against `cutover_gate.py` driving `epoch-flip.sh` into every failure that the model tells apart. It also compares the texts of the CEL expressions in Lean with those in the manifest.

In these tests, `cel-python` stands in for the API server. `tests/test_apiserver.py` asks real ones, Kubernetes 1.34.11 and 1.38.0: every run sends each of them 4400 random writes to pods and `Secrets` and 2400 to claims and `PersistentVolumes`, half of these with storage listed, in every way that they offer. The guard has to let through exactly those that the model admits. `Rules.lean` has to read every object from them as the tests do. Each of them also evaluates 1200 random CEL expressions, each for 20 random objects, and `Cel.lean` has to get the same results.

`tests/test_cel_proofs.py` proves the meaning of the expressions a second time, independently of Lean and of our definitions. For each CEL expression of the guard, it states in one line what the expression means, and Google's CEL verifier shows with the solver Z3 that the two agree, whatever labels, images, ports and capabilities an object has. [Honest Limits](LIMITS.md) says what these proofs leave open.

## Check a Decision of the Gate

`formal/check_decision.py` finds out afterwards whether the rules accept a record, without trusting the gate. It reads the same files and works out the facts by itself: it computes every hash anew and checks the signatures with OpenSSL instead of `liboqs`. It writes the facts into a Lean file, together with the theorem `accepted` or `refused`, and all six kernels have to accept the proof.

```bash
pip install pyyaml 'cryptography>=48'
bash formal/verify_lean.sh          # once per version: the theorems about the rules themselves
python3 formal/check_decision.py --record attestation.yaml --artifacts-dir artifacts --pubkeys-dir pubkeys \
  --trusted-keys trusted_keys.json --manifests-dir manifests \
  --now 2026-12-25T03:50:20.123456+00:00 --last-seq 4 > decision.lean
```

- Exit code `0` means that the rules accept the record, `1` that they refuse it, and `2` that there is no proof, for example because a field is malformed or a tool is missing.
- Use another computer than the one with the gate, and your own copies of this bundle and of the trusted keys.
- `--now` and `--last-seq` are the time of the decision and the last sequence number before it. No file shows them, but the gate prints them after `ATTESTATION VERIFIED`, along with its limits. Compare them with your own log: with a false time, a record that had expired looks valid, and with a false number, one that had been used before.
- It covers the rules for the record. The gate also runs `validate-cnp.sh` on the manifests. You can do that yourself, too.

## Verify an Evidence Chain

An evidence bundle holds all files of one flip. [Keep the Evidence of a Flip](OPERATIONS.md#keep-the-evidence-of-a-flip) says how it is made, and [`docs/evidence-bundles.md`](docs/evidence-bundles.md) what it cannot show.

Name all evidence bundles in their order, the oldest first:

```bash
python3 formal/verify_bundle.py --trusted-keys my_keys.json bundle-1 bundle-2
```

For each, this takes about 15 seconds and prints something like this:

```text
bundle-2: complete, and the rules accept its record (number 2, epoch t).
  before it: 24156e29cbd1293b6dfbd783a2bdad5894c1c14f30268ba7c5feb24406801896dc0a3c37146ffb2ad025a63bc6c8a062
  only the gate says: exit code 0, decided at 2026-12-27 10:41:54.201553+00:00, 3 days, 1:04:32 ago by this clock
  receipt: alice, bob
```

- **Never use a list of keys that came with an evidence bundle.** Whoever makes both can make them fit. Get the list from the approvers themselves.
- Exit code `0` means that everything is right, `1` that something is not or could not be checked, and `2` that there is no proof. It needs the tools of `check_decision.py` (see above) and `yq`.
- Send each evidence bundle to a second place right away. That shows if a later one is held back, and by when the flip must have been.
- After an update of this bundle, or when an approver has a new key, the older ones still need the older version and list. Check the newer ones from there on with `--after`.
- Others get to see the manifests, the messages of the gate and the artifacts that the record names. Read them before you hand them over.
