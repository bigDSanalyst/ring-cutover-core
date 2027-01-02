# Architecture

How the parts of this bundle work. The [`README.md`](README.md) is the way in, and [`OPERATIONS.md`](OPERATIONS.md) has the commands. Why some parts are built this way is in [`docs/`](docs/).

## Core Components

### Post-Quantum Quorum Gate (`scripts/cutover_gate.py`)

- Pure **`ML-DSA-87`** (FIPS 204 algorithm via `liboqs 0.16.0` + `liboqs-python==0.16.*`; `liboqs` is not a FIPS 140-3 validated cryptographic module) with **`SHA-384`** manifest, script, artifact, and public-key pinning (rejects duplicate public-key hashes across approvers).
- Strictly monotonic `cutover_seq`, 15-minute `expires_at` TTL, unconditional `degraded_or_look: []` enforcement, `target_epoch` binding to signed manifests, duplicate-key-rejecting YAML loader, and `allow_nan=False`.
- The signed field `scripts_sha384` lists the gate, the validator and the flip script with their hashes from `SHA384SUMS`. If one of them differs, the gate stops. Otherwise it runs its own copies of them, and Python imports nothing from their directory or the current one.
- Holds exclusive `fcntl.flock` over a private `0700` TOCTOU-free snapshot of manifests and scripts across `snapshot -> verify -> validate (--require-cluster under --execute) -> seq-consume -> epoch-flip`.
- Disjoint post-consumption exit codes (`20 + flip exit`, capped at 255; see [the table](README.md#flip-exit-codes)) so flip failures after sequence consumption never collide with `0`, `1` (`GATE BLOCKED`) or `2` (`validate-cnp.sh` failed).
- The gate prints the time and the last sequence number of its decision to stdout. If that fails because the log disk is full or its reader has gone, it stops before anything has changed.
- Every input file is opened with `O_NOFOLLOW` and must be a regular file. Directory arguments may be symlinks, and so may an artifact that stays inside `--artifacts-dir`: its signed SHA-384 is what counts. The lock and state files are never written through a symlink.

### For the Approvers (`scripts/approve.py`)

`show` compares a record with the approver's own copy of the bundle, prints what else it says and writes the bytes to sign. `add` checks a signature and puts it into the record. In between, only the approver's token holds the key (see [Sign as an Approver](OPERATIONS.md#sign-as-an-approver)).

### Evidence of a Flip (`scripts/build_bundle.py`, `formal/verify_bundle.py`)

The first packs what the gate has read and printed, with the hash of the evidence bundle before it. The second checks a chain of them without the cluster, the gate or a network (see [Keep the Evidence of a Flip](OPERATIONS.md#keep-the-evidence-of-a-flip)).

### Admission Guard (`manifests/admission-ring-guard.yaml`)

- Its policies find the ring namespaces by their name, which nobody can change, not by a label that someone could take off.
- `ring-label-integrity-guard` admits a pod only with the labels of its ring. It rejects host namespaces, `hostPath`, `hostPort`, `privileged` and the added capabilities `ALL`, `SYS_ADMIN`, `NET_ADMIN` and `SYS_PTRACE` in every ring. Outside `ring0-identity`, it also rejects automounted service account tokens and allows projected volumes only for `Secrets`, `ConfigMaps`, the downward API and trust bundles, so not for tokens or certificates.
- `ring-secret-guard` rejects new service account token `Secrets` outside `ring0-identity`. One that is already there can still be managed, but not moved to another service account.
- `ring-capability-guard` rejects new pods and debug containers outside `ring0-identity` unless every container drops `ALL` capabilities and adds at most `NET_BIND_SERVICE`.
- `ring-image-guard` admits an image only by its digest (`name:tag@sha256:...`), so that a registry cannot serve a changed one later. A pod from before the guard may keep the images it has.
- `ring-relabel-guard` keeps the labels `ring` and `epoch` of a pod as they were when it was created, whichever way someone writes to it. The network policies go by these labels, so a pod that a flip has cut off could otherwise be moved to the live epoch.
- `ring-pod-volume-guard`, `ring-claim-guard` and `ring-volume-guard` keep storage from leading around the network policies. A pod in a ring names no storage itself, only claims (and, read-only, the socket of SPIRE). A claim there gets a new, empty volume of a storage class that is listed for this ring. And a `PersistentVolume` for a ring is made only by the account that is listed for its class, stays in this ring and keeps its mount options. As shipped, nothing is listed, so no ring has storage (see [Give a Ring Storage](OPERATIONS.md#give-a-ring-storage)).

### Names for the Rings (`spiffe/`, optional)

A SPIRE of its own gives each ring pod a short-lived certificate with the name of its ring, in R4 only on the live epoch. A service that checks it does not have to trust the network path alone (see [Give the Rings Names](OPERATIONS.md#give-the-rings-names)).

### Strict Allowlist Validator (`scripts/validate-cnp.sh`)

- Flat directory + exact filename allowlist (rejects dotfiles, symlinks, subdirectories, and non-regular files).
- Strict YAML loader (rejects duplicate mapping keys and content on `---` separator lines), top-level key allowlist (blocks `specs:` plural), pinned `apiVersion` and `metadata` keys per kind, and unique `(kind, namespace, name)` identity.
- Exact `Namespace` labels (`ring` and `pod-security.kubernetes.io/enforce`: `baseline` for R0, `restricted` for R1-R4), every `ValidatingAdmissionPolicy` of the guard (`matchConstraints`, `failurePolicy: Fail`, CEL expressions, no `matchConditions`), and its `ValidatingAdmissionPolicyBinding` (`Deny`, exactly the 5 ring namespaces, by name).
- Reads from `ring-volume-guard` which storage classes are listed for which ring, derives both rules about storage from that and compares them with those in the file. Each listed class needs its signed `StorageClass` in the file of its ring, belongs to this one ring, and has no `${...}` in its parameters.
- Accepts rules for names (`ring-names.yaml`) only as the bundle has them, and only on the epoch of the policies for R4.
- Strict per-direction CNP rule-key allowlists (blocks `fromNodes`/`toNodes`/CIDRs/etc.), exact `(port, protocol)` allowlists (blocks `endPort` and empty `toPorts`), single-`toPorts` L7 DNS lock (`**.svc.cluster.local`), exact ring-to-ring topology matrix, and single-policy/single-peer `r4-edge` epoch lock.
- `--require-cluster` fails closed if `kubectl apply --dry-run=server` cannot reach a cluster.

### Live Drift Check & Atomic Epoch Flip (`scripts/epoch-flip.sh`)

- Full-cluster live-vs-disk drift check across all 5 ring namespaces, before the flip and again after it: every field of each `CiliumNetworkPolicy` but its metadata and status, `CiliumClusterwideNetworkPolicy` absence, default-deny `NetworkPolicy` inventory, `ring` and Pod Security labels of each `Namespace`, every `ValidatingAdmissionPolicy` and `Binding` of the guard, and every signed `StorageClass`.
- It also refuses each `PersistentVolume` of a ring that no listed storage class can have made, such as one from before the guard, or that has other mount options than its class.
- The same check asks every Cilium agent whether the policies are in force: each running ring pod must be restricted in both directions, each agent must be connected to SPIRE, and none may apply rules from elsewhere, such as those of a `ClusterNetworkPolicy`. Each agent must also encrypt with WireGuard in strict mode, for a range that covers all ring pods, and for exactly the keys that the other agents have. `bash scripts/epoch-flip.sh check` runs only the drift check and changes nothing.
- Atomic whole-`/spec` JSON-patch (`test` + `replace`) on `r2-allow-r4-edge` and `r0-allow-r4-edge`, per-node `cilium-dbg policy wait` + policy store verification (new epoch present, old epoch absent), and automatic rollback on patch or barrier failure, confirmed by reading the live specs back (a failed `kubectl patch` may still have been applied).
- Where the manifests give the rings names, the drift check also compares these rules, and the flip moves the one for R4 once every agent has the new policies. A rollback puts it back first.
- The exit code says which epoch is live, even if no message can be written because the log disk is full or its reader has gone (see [the table](README.md#flip-exit-codes)).

## Formal Model (`formal/`)

A Lean 4.36.0 model of the admission guard, the ring graph, the gate and `epoch-flip.sh`, using only Lean's `Init` library. For the guard, the proofs reach down to the text of its CEL expressions. [EVIDENCE.md](EVIDENCE.md#check-the-proofs-yourself) says how to check the proofs, and [Honest Limits](LIMITS.md) what they leave open. These are the main results; the audit in `formal/verify_lean.sh` lists all 194 theorems, with the axioms that each one uses:

| Theorem | Statement |
|---|---|
| `admits_iff` | exactly which pods `ring-label-integrity-guard` admits |
| `r0_token_exempt` | whether an R0 pod is admitted never depends on how it gets its service account token or on what its projected volumes show |
| `no_token_outside_r0` | outside R0, Kubernetes gives an admitted pod no certificate and no service account token: none mounted, none projected and, if there was none to begin with, none in a `Secret` of its namespace |
| `blocked_caps_unreachable` | no admitted pod gets `ALL`, `SYS_ADMIN`, `NET_ADMIN` or `SYS_PTRACE`, however the name is spelled |
| `only_net_bind_outside_r0` | outside R0, no container of an admitted pod gets any capability but `NET_BIND_SERVICE`, whatever the runtime grants by default |
| `pulled_image_has_named_digest` | whatever a registry serves: an image that a node pulls for an admitted pod, also after any updates of the pod, has the digest in the pod's spec |
| `new_claim_is_listed` | a claim that a ring gets is of a storage class listed for this ring, and its volume starts empty |
| `rings_get_only_listed_volumes` | whatever anyone writes to `PersistentVolumes`, in any order: the account listed for its class has made each new volume of a ring for this ring, and it still has the driver and the mount options that it was made with |
| `no_entry_no_new_volume` | as long as nothing is listed, no ring gets a new volume |
| `label_integrity_guard`, `secret_guard`, `capability_guard`, `image_guard`, `relabel_guard_update`, `relabel_guard_bind`, `pod_volume_guard`, `claim_guard`, `volume_guard` | each policy of the guard, with its CEL expressions as they stand in the manifest, lets a write through exactly if the model admits it, whatever names, images and labels there are, however many, and whichever optional fields are missing |
| `claim_guard_of_site`, `volume_guard_of_site` | the same for the expressions that the validator asks for, whatever a site lists |
| `edge_iff` | the eight permitted ring-to-ring edges; every other pair is blocked |
| `r4_r1_airgap` | R4 never reaches R1 directly, whatever epochs are live, so also mid-flip and after a failed rollback |
| `r2_cuts_r1` | every multi-hop path into R1 goes through R2 |
| `flip_revokes_old_epoch` | a completed flip cuts off every R4 pod that had access before, whatever anyone writes to its labels |
| `accepts_quorum` | acceptance needs two valid, pinned signatures by distinct approvers with distinct keys |
| `change_needs_signed_files` | nothing changes without an accepted record that fits both the manifests and the scripts in use |
| `replay_impossible` | once a flip is attempted, that `cutover_seq` and all lower ones are rejected for good |
| `exit_code_determines_epochs` | [the exit codes](README.md#flip-exit-codes), except the row about signals, which is not modelled |
| `run_coherent` | R0 and R2 stay on the same epoch unless some run exited `26` |
| `run_keeps_names_on_the_live_epoch` | so do the names in R4, and no run gives names to a site that has none |

For the guard, these proofs rest on two sets of definitions that no proof can check: what the parts of CEL and RE2 mean that its expressions use (`formal/RingCutover/Cel.lean`), and what the model gets to know about an object (`Rules.lean`). About an object that `Rules.lean` cannot read, they say nothing. [The tests](EVIDENCE.md#check-the-proofs-yourself) compare both with real API servers.
