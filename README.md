# Isolated Rotation of Rings of Confinement -- Core Release Bundle (v14.0.0)

Deterministic, fail-closed 5-ring (`R0`..`R4`) confinement control plane for Kubernetes, aligned with the **ASD Information Security Manual (post-2030)**, **SOCI Act CIRMP**, and **NSA CNSA 2.0**.

It closes off five namespaces of a cluster, the rings, except for a few fixed connections. Pods in the outermost ring reach the inner ones only on the live *epoch*. Moving that access from the old pods to new ones is a *flip* (or *cutover*). It needs a record that at least two approvers have signed with **ML-DSA-87** (FIPS 204), manifests that pass a strict allowlist, and a cluster that matches them. If a step fails, the old epoch is put back.

The admission guard, the ring graph, the gate and the flip are modelled in **Lean 4.36.0**. The 194 theorems about them use only Lean's `Init` library, and the six kernels that come with Lean accept them all. For the guard, the proofs reach down to the text of its CEL expressions. For the rest, tests compare the model with the real manifests and scripts.

AI-assisted. None of its claims rest on that: in CI, the six kernels check every theorem again, Google's CEL verifier proves a second time what each CEL expression of the guard means (with Z3), real Kubernetes API servers have to decide as the model does, and flips run on live `kind` clusters with Cilium and SPIRE.

## Which Document to Read

| To | Read |
|---|---|
| sign records, run flips and keep their evidence, repair a flip that was cut short, turn on encryption between the nodes, or give a ring storage or names | [`OPERATIONS.md`](OPERATIONS.md) |
| see how the gate, the guard, the validator and the flip work, and what the theorems say | [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| check the proofs, a decision of the gate or an evidence bundle yourself, or see what CI runs | [`EVIDENCE.md`](EVIDENCE.md) |
| know what this bundle does **not** protect against or prove | [`LIMITS.md`](LIMITS.md) |
| upgrade from an earlier version | [`UPGRADES.md`](UPGRADES.md) |
| see how this bundle fares against attacks and CVEs of 2026 | [`docs/threats-2026.md`](docs/threats-2026.md) |
| know why storage, approvers' keys, names and evidence are built this way, and what Cilium 1.21 changes | [`docs/`](docs/) |
| report a security issue | [`SECURITY.md`](SECURITY.md) |

## The Five Rings

Each ring is a namespace. What its pods send to another node is encrypted. The network policies let through only what is listed here, and between rings, both sides have to authenticate each other:

| Ring | Namespace | May open connections to |
|---|---|---|
| R0, identity | `ring0-identity` | no other ring |
| R1, stores and OT | `ring1-store-ot` | R0 |
| R2, inventory | `ring2-inventory` | R0, R1, R3 |
| R3, personal data | `ring3-pii` | R0, R2 |
| R4, edge | `ring4-edge` | R0, R2, but only for pods on the live epoch |

Apart from that, every ring may look up names inside the cluster, R0 may reach the API server and gets Cilium's health checks, and R4 takes connections from outside the cluster on port 443.

The epoch is a label on the pods of R4, `t` or `t-plus-1`. To replace them, start new ones with the other label, and flip once they are ready.

All this needs Cilium 1.20 (1.20.5 or later) with mutual authentication and [WireGuard encryption](OPERATIONS.md#encrypt-between-the-nodes). The preview of Cilium 1.21 refuses these policies ([Honest Limits](LIMITS.md#network)). CI runs the live test on Kubernetes 1.34, 1.36 and 1.37 with Cilium 1.20.6.

## What Is in `v14.0.0`

- **Quorum gate (`scripts/cutover_gate.py`):** starts a flip only with a record that at least two approvers have signed. The record holds the SHA-384 of the manifests, the scripts and the artifacts. It counts only once, and only in the 15 minutes before it expires.
- **Validator and flip (`scripts/validate-cnp.sh`, `scripts/epoch-flip.sh`):** the validator accepts nothing in the manifests that is not on its list. The flip compares the rings in the cluster with them, before and after. It changes the rules of R2 and R0, waits until every Cilium agent has them, and puts the old ones back if that fails.
- **Encryption between the nodes, new:** the flip refuses to run unless every Cilium agent encrypts with WireGuard in strict mode, for all ring pods and only for the keys of the other agents.
- **Admission guard (`manifests/admission-ring-guard.yaml`):** eight `ValidatingAdmissionPolicies` for the five namespaces. A pod keeps its labels `ring` and `epoch` for life, and its images are given by digest. The guard refuses access to the node (its namespaces, files and ports, privileged containers) and, outside R0, service account tokens.
- **Storage (same file):** a ring gets new volumes only from the storage classes that the signed manifests list for it. As shipped, none is listed.
- **Approvers' keys (`scripts/approve.py`):** each approver compares the record with their own copy of this bundle and signs it in their own PKCS#11 token. Nothing here loads a PKCS#11 library or sees a PIN.
- **Names for the rings, optional (`spiffe/`):** a SPIRE of their own gives the ring pods certificates that say which ring they are in and last 5 minutes. In R4, only pods on the live epoch get one, and a flip moves that along.
- **Evidence bundles (`scripts/build_bundle.py`, `formal/verify_bundle.py`):** all files of a flip, the receipts of two approvers and the hash of the bundle before it, to be checked later without the cluster or a network.

## Flip Exit Codes

The exit code says which epoch is live, even if no message can be written because the log disk is full or its reader has gone:

| `epoch-flip.sh` | `cutover_gate.py` | Epochs of R0 and R2 (and of the names in R4, if the rings have names) |
|---|---|---|
| `0` | `0` | both on the new epoch |
| not started | `1`, `2` | unchanged: the gate or the validator has refused |
| `1`-`5` | `21`-`25` | unchanged (never patched, or rolled back and read back) |
| `6` | `26` | **indeterminate**: rollback not confirmed, they may differ |
| `7` | `27` | both on the new epoch, but the drift check after the flip failed: stderr says what no longer matches or could not be read |
| killed by signal `N` | `148 + N`, so `157` after `kill -9` | **indeterminate** |

After `26` or `148 + N`, or if `kill -9` or a crash has ended the gate itself (`137`), see [If R0 and R2 May Differ](OPERATIONS.md#if-r0-and-r2-may-differ). Without `--execute`, the gate only checks, and `0` means that it has found nothing wrong.

## Quick Verification

### 1. Verify Bundle Integrity

```bash
# Is this the SHA384SUMS that was published with the release?
# Use gh 2.93.0 or later: older versions leak your GitHub token (CVE-2026-48501).
gh release verify-asset v14.0.0 SHA384SUMS --repo bigDSanalyst/ring-cutover-core
# Is every file as listed in it?
sha384sum -c SHA384SUMS
```

### 2. Check the Theorems with All Six Kernels

This needs `bubblewrap`.

```bash
export PATH="$(bash formal/install_lean.sh)/bin:$PATH"
bash formal/verify_lean.sh          # --full also re-checks all of Lean's Init
```

### 3. Verify an Evidence Chain

Without a cluster and without a network. `my_keys.json` is your own list of the approvers' keys, never one that came with the bundles.

```bash
python3 formal/verify_bundle.py --trusted-keys my_keys.json bundle-1 bundle-2
```

[`EVIDENCE.md`](EVIDENCE.md) says what this needs, and has the commands for all other tests: the proofs about the CEL expressions, real API servers, and a notebook that runs them in Colab.

## Key Limits

- **Scope:** this protects the five namespaces of the rings, not the rest of the cluster. Whoever may change or delete the guard or the policies can switch them off. Whoever controls a node can move a pod to the live epoch without touching it; only services that check the names of their callers do not depend on that.
- **Cryptography:** `liboqs` is not FIPS 140-3 validated. Only the approvals and the receipts have post-quantum signatures; the certificates of the API server and of the rings are classical, and so is WireGuard, whose algorithms are not among those of the ISM and CNSA 2.0 either. The gate cannot tell where an approver keeps their key, or whether they have read what they signed.
- **Time and order:** an evidence bundle proves which flip came before, but only the gate and two approvers say when it was. The operator and one of three approvers can make two chains that both look right.

[`LIMITS.md`](LIMITS.md) has the complete list.

## Cite

The DOI of this project is [10.5281/zenodo.25618809](https://doi.org/10.5281/zenodo.25618809). It always leads to the newest version on Zenodo, where each version from v12.4.0 on also has a DOI of its own. To say exactly which version you used, cite that one. Versions before v12.4.0 have only their git tag. [`CITATION.cff`](CITATION.cff) has the details for citation tools.

## License

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
