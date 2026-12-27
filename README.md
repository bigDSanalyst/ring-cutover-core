# Isolated Rotation of Rings of Confinement -- Core Release Bundle (v13.0.0)

Deterministic, fail-closed 5-ring (`R0`..`R4`) confinement control plane aligned with the **ASD Information Security Manual (post-2030)**, **SOCI Act CIRMP**, and **NSA CNSA 2.0**.

## Core Components

- **Post-Quantum Quorum Gate (`scripts/cutover_gate.py`):**
  - Pure hedged **`ML-DSA-87`** (FIPS 204 algorithm via `liboqs 0.16.0` + `liboqs-python==0.16.*`; `liboqs` is not a FIPS 140-3 validated cryptographic module) with **`SHA-384`** manifest, script, artifact, and public-key pinning (rejects duplicate public-key hashes across approvers).
  - Strictly monotonic `cutover_seq`, 15-minute `expires_at` TTL, unconditional `degraded_or_look: []` enforcement, `target_epoch` binding to signed manifests, duplicate-key-rejecting YAML loader, and `allow_nan=False`.
  - The signed field `scripts_sha384` lists the gate, the validator and the flip script with their hashes from `SHA384SUMS`. If one of them differs, the gate stops. Otherwise it runs its own copies of them, and Python imports nothing from their directory or the current one.
  - Holds exclusive `fcntl.flock` over a private `0700` TOCTOU-free snapshot of manifests and scripts across `snapshot -> verify -> validate (--require-cluster under --execute) -> seq-consume -> epoch-flip`.
  - Disjoint post-consumption exit codes (`20 + flip exit`, capped at 255; see the table below) so flip failures after sequence consumption never collide with `0`, `1` (`GATE BLOCKED`) or `2` (`validate-cnp.sh` failed).
  - The gate prints the time and the last sequence number of its decision to stdout. If that fails because the log disk is full or its reader has gone, it stops before anything has changed.
  - Every input file is opened with `O_NOFOLLOW` and must be a regular file. Directory arguments may be symlinks, and so may an artifact that stays inside `--artifacts-dir`: its signed SHA-384 is what counts. The lock and state files are never written through a symlink.
- **For the Approvers (`scripts/approve.py`):**
  - `show` compares a record with the approver's own copy of the bundle, prints what else it says and writes the bytes to sign. `add` checks a signature and puts it into the record. In between, only the approver's token holds the key (see [Sign as an Approver](#sign-as-an-approver)).
- **Evidence of a Flip (`scripts/build_bundle.py`, `formal/verify_bundle.py`):**
  - The first packs what the gate has read and printed, with the hash of the evidence bundle before it. The second checks a chain of them without the cluster, the gate or a network (see [Keep the Evidence of a Flip](#keep-the-evidence-of-a-flip)).
- **Admission Guard (`manifests/admission-ring-guard.yaml`):**
  - Its policies find the ring namespaces by their name, which nobody can change, not by a label that someone could take off.
  - `ring-label-integrity-guard` admits a pod only with the labels of its ring. It rejects host namespaces, `hostPath`, `hostPort`, `privileged` and the added capabilities `ALL`, `SYS_ADMIN`, `NET_ADMIN` and `SYS_PTRACE` in every ring. Outside `ring0-identity`, it also rejects automounted service account tokens and allows projected volumes only for `Secrets`, `ConfigMaps`, the downward API and trust bundles, so not for tokens or certificates.
  - `ring-secret-guard` rejects new service account token `Secrets` outside `ring0-identity`. One that is already there can still be managed, but not moved to another service account.
  - `ring-capability-guard` rejects new pods and debug containers outside `ring0-identity` unless every container drops `ALL` capabilities and adds at most `NET_BIND_SERVICE`.
  - `ring-image-guard` admits an image only by its digest (`name:tag@sha256:...`), so that a registry cannot serve a changed one later. A pod from before the guard may keep the images it has.
  - `ring-relabel-guard` keeps the labels `ring` and `epoch` of a pod as they were when it was created, whichever way someone writes to it. The network policies go by these labels, so a pod that a flip has cut off could otherwise be moved to the live epoch.
  - `ring-pod-volume-guard`, `ring-claim-guard` and `ring-volume-guard` keep storage from leading around the network policies. A pod in a ring names no storage itself, only claims (and, read-only, the socket of SPIRE). A claim there gets a new, empty volume of a storage class that is listed for this ring. And a `PersistentVolume` for a ring is made only by the account that is listed for its class, stays in this ring and keeps its mount options. As shipped, nothing is listed, so no ring has storage (see "Give a Ring Storage").
- **Names for the Rings (`spiffe/`, optional):**
  - A SPIRE of its own gives each ring pod a short-lived certificate with the name of its ring, in R4 only on the live epoch. A service that checks it does not have to trust the network path alone (see [Give the Rings Names](#give-the-rings-names)).
- **Strict Allowlist Validator (`scripts/validate-cnp.sh`):**
  - Flat directory + exact filename allowlist (rejects dotfiles, symlinks, subdirectories, and non-regular files).
  - Strict YAML loader (rejects duplicate mapping keys and content on `---` separator lines), top-level key allowlist (blocks `specs:` plural), pinned `apiVersion` and `metadata` keys per kind, and unique `(kind, namespace, name)` identity.
  - Exact `Namespace` labels (`ring` and `pod-security.kubernetes.io/enforce`: `baseline` for R0, `restricted` for R1-R4), every `ValidatingAdmissionPolicy` of the guard (`matchConstraints`, `failurePolicy: Fail`, CEL expressions, no `matchConditions`), and its `ValidatingAdmissionPolicyBinding` (`Deny`, exactly the 5 ring namespaces, by name).
  - Reads from `ring-volume-guard` which storage classes are listed for which ring, derives both rules about storage from that and compares them with those in the file. Each listed class needs its signed `StorageClass` in the file of its ring, belongs to this one ring, and has no `${...}` in its parameters.
  - Accepts rules for names (`ring-names.yaml`) only as the bundle has them, and only on the epoch of the policies for R4.
  - Strict per-direction CNP rule-key allowlists (blocks `fromNodes`/`toNodes`/CIDRs/etc.), exact `(port, protocol)` allowlists (blocks `endPort` and empty `toPorts`), single-`toPorts` L7 DNS lock (`**.svc.cluster.local`), exact ring-to-ring topology matrix, and single-policy/single-peer `r4-edge` epoch lock.
  - `--require-cluster` fails closed if `kubectl apply --dry-run=server` cannot reach a cluster.
- **Live Drift Check & Atomic Epoch Flip (`scripts/epoch-flip.sh`):**
  - Full-cluster live-vs-disk drift check across all 5 ring namespaces, before the flip and again after it: every field of each `CiliumNetworkPolicy` but its metadata and status, `CiliumClusterwideNetworkPolicy` absence, default-deny `NetworkPolicy` inventory, `ring` and Pod Security labels of each `Namespace`, every `ValidatingAdmissionPolicy` and `Binding` of the guard, and every signed `StorageClass`.
  - It also refuses each `PersistentVolume` of a ring that no listed storage class can have made, such as one from before the guard, or that has other mount options than its class.
  - The same check asks every Cilium agent whether the policies are in force: each running ring pod must be restricted in both directions, each agent must be connected to SPIRE, and none may apply rules from elsewhere, such as those of a `ClusterNetworkPolicy`. `bash scripts/epoch-flip.sh check` runs only the drift check and changes nothing.
  - Atomic whole-`/spec` JSON-patch (`test` + `replace`) on `r2-allow-r4-edge` and `r0-allow-r4-edge`, per-node `cilium-dbg policy wait` + policy store verification (new epoch present, old epoch absent), and automatic rollback on patch or barrier failure, confirmed by reading the live specs back (a failed `kubectl patch` may still have been applied).
  - Where the manifests give the rings names, the drift check also compares these rules, and the flip moves the one for R4 once every agent has the new policies. A rollback puts it back first.
  - The exit code says which epoch is live, even if no message can be written because the log disk is full or its reader has gone:

    | flip | gate | R0/R2 epochs (and that of the names in R4, if the rings have names) |
    |---|---|---|
    | `0` | `0` | both on the new epoch |
    | `1`-`5` | `21`-`25` | unchanged (never patched, or rolled back and read back) |
    | `6` | `26` | **indeterminate**: rollback not confirmed, they may differ |
    | `7` | `27` | both on the new epoch, but the drift check after the flip failed: stderr says what no longer matches or could not be read |
    | killed by signal `N` | `148 + N`, so `157` after `kill -9` | **indeterminate** |

    Closing the terminal or Ctrl-C stops a flip only as long as nothing has been patched, with exit code `1`. If the gate itself ends that way, for example with `130`, the flip had not even begun. After the first patch, a flip runs to its end, and the gate waits for it. If a call of `kubectl` hangs then, Ctrl-\\ ends this call alone, and the flip treats that like any other failure.

    After `26` or `148 + N`, or if `kill -9` or a crash has ended the gate itself (`137`), see [If R0 and R2 May Differ](#if-r0-and-r2-may-differ).

## The Signed Record

The gate reads a YAML file like this one:

```yaml
schemaVersion: 1                    # the format shown here; the gate refuses every other one
ring: R2-inventory                  # one of the five rings; a flip always concerns R0 and R2
target_epoch: t-plus-1              # the epoch in the manifests
cutover_seq: 5                      # higher than any before
expires_at: "2026-12-25T10:15:00Z"  # in quotes, at most 15 minutes from now
manifests_sha384: <96 hex digits>   # see below
scripts_sha384:                     # as in SHA384SUMS
  cutover_gate.py: <96 hex digits>
  epoch-flip.sh: <96 hex digits>
  validate-cnp.sh: <96 hex digits>
degraded_or_look: []                # known problems; with any, the gate refuses
checks:                             # at least one with the tag "[run]"
- id: dry-run
  tag: "[run]"                      # or "[manual]", without the two artifact fields
  status: PASS
  artifact_file: dry-run.txt        # in --artifacts-dir
  artifact_sha384: <96 hex digits>
quorum_signatures:                  # at least two approvers
- approver: alice                   # public key: alice.mldsa87.pub in --pubkeys-dir
  alg: ML-DSA-87
  sig_b64: <base64>
```

The approvers sign everything except `quorum_signatures`, as compact JSON with sorted keys, in ASCII ("Sign as an Approver" says how). This prints `manifests_sha384`:

```bash
for f in manifests/*.yaml; do printf '%s\0' "${f##*/}"; cat "$f"; printf '\0'; done | sha384sum
```

If a later version changes a field or its meaning, it also changes `schemaVersion`. So no gate reads a record in another way than its approvers meant it.

## Sign as an Approver

Each approver keeps their key in a token of their own: a smart card, a USB device or a hardware security module (HSM). The bundle never touches the key or sees a PIN: it writes the bytes to sign into a file and checks the signature that comes back. [`docs/pkcs11-boundary.md`](docs/pkcs11-boundary.md) says why, which tokens can do this and what it does not stop.

This takes `pkcs11-tool` from OpenSC 0.27 or later with OpenSSL 3.5 or later, as in Ubuntu 26.04 (`apt install opensc python3-yaml`). The maker of the token says how to set it up and where its library is.

**Once**, make the key inside the token, while a second person watches. The tool asks for the PIN.

```bash
MODULE=/path/to/library.so
pkcs11-tool --module $MODULE --login --keypairgen --key-type ML-DSA-87 --label cutover --id 01 --always-auth
pkcs11-tool --module $MODULE --login --list-objects --type privkey --id 01
pkcs11-tool --module $MODULE --read-object --type pubkey --id 01 --output-file alice.der
tail -c 2592 alice.der > alice.mldsa87.pub  # the key without the 22 bytes that say what kind of key it is
sha384sum alice.mldsa87.pub
```

The second command has to print `Access: always authenticate, sensitive, always sensitive, never extractable, local`. Then the key was made in this token, has never been outside of it, and needs the PIN for each signature. The hash goes into `trusted_keys.json`, as in `{"alice": "<96 hex digits>", "bob": ...}`, and the second person compares it there. The file goes into the directory for `--pubkeys-dir`.

**For each record**, use your own computer and your own copy of this bundle. Check it (see "Verify Bundle Integrity"), and then make the changes of your site in its `manifests/`, such as the new epoch. This compares `attestation.yaml` and the artifacts with it:

```bash
python3 scripts/approve.py --record attestation.yaml show --artifacts-dir artifacts > payload.bin
```

It stops if the manifests, the scripts or an artifact are not the same as yours. Otherwise it shows all else that the record says. Read that, and the artifacts. If you agree, sign it, and send back only `alice.sig`. The tool asks for the PIN twice, for the token and for this one signature:

```bash
pkcs11-tool --module $MODULE --login --sign --mechanism ML-DSA --id 01 --input-file payload.bin --output-file alice.sig
```

Whoever runs the gate puts the signature into the record. A signature with another key or for another record is refused:

```bash
python3 scripts/approve.py --record attestation.yaml add --approver alice --signature alice.sig --pubkeys-dir pubkeys
```

- **Nobody has to hurry.** If `expires_at` is the end of the planned window, the approvers can sign hours before. The gate accepts the record only in the last 15 minutes before that time.
- **Have three approvers or more.** Two signatures are enough, and there is no backup of a key in a token. With only two, a lost token stops every flip until its owner has a new key.
- **Both PINs of a token belong to its owner.** Whoever knows the one of its security officer can set a new user PIN and then sign.

## Give a Ring Storage

As shipped, the guard refuses every claim in the rings. This lists a storage class for one of them, here for R1 and with the driver for NFS. [`docs/storage-policy.md`](docs/storage-policy.md) says which drivers can be listed, and what the rules do not see.

1. Append the class to the file of the ring, here `manifests/r1-store-ot.yaml`. The share must be for this ring alone: no rule can see whether two classes lead to the same place.

   ```yaml
   ---
   apiVersion: storage.k8s.io/v1
   kind: StorageClass
   metadata: { name: ring1 }
   provisioner: nfs.csi.k8s.io
   parameters: { server: 192.0.2.1, share: /ring1 }
   ```

2. In `manifests/admission-ring-guard.yaml`, append an entry to the first expression of `ring-volume-guard`: the ring, the class, the driver, and the account with which the driver's provisioner runs.

   ```
   || (r == 'ring1-store-ot' && object.spec.storageClassName == 'ring1' && object.spec.csi.driver == 'nfs.csi.k8s.io' && request.userInfo.username == 'system:serviceaccount:storage:csi-nfs-controller-sa')
   ```

3. `bash scripts/validate-cnp.sh`. It fails, and prints what the expressions of `ring-claim-guard` and `ring-volume-guard` have to be with this entry. Replace those in the file with them, and run it again.
4. `kubectl apply -f manifests/r1-store-ot.yaml -f manifests/admission-ring-guard.yaml`. The next record needs the new `manifests_sha384`.

If a claim keeps waiting for its volume, look at the log of the provisioner. If the entry names the wrong account, the refusal there says which account has asked.

The driver runs outside the rings. Whoever can create pods in its namespace can act as the listed account and give the ring any storage, so protect this namespace as well as the rings. And never change a class. For other parameters or mount options, add one with a new name.

## Give the Rings Names

The network policies go by a copy of a pod's labels that Cilium keeps, and whoever controls a node can change this copy (see "Honest Limits"). Names are a second lock on top of them: each ring pod gets a short-lived certificate that says which ring it is in, and a service checks it before it answers. This is optional, and it helps only the services that check. [`docs/spiffe-identity.md`](docs/spiffe-identity.md) says how it works and what it does not stop.

| Pod | Its name |
|---|---|
| in R0 to R3 | its namespace: `spiffe://rings.example/ring2-inventory` |
| in R4, on the live epoch | with the epoch: `spiffe://rings.example/ring4-edge/t` |
| in R4, on any other epoch | none |

1. Install a SPIRE for the rings: a server on a node of the control plane, and an agent on every node. Put a name of your own in place of `rings.example` first (three settings in `spiffe/spire.yaml`). The comments there say what else depends on your cluster.

   ```bash
   kubectl apply -f spiffe/crd.yaml -f spiffe/spire.yaml
   kubectl -n ring-spire rollout status statefulset/spire-server
   kubectl -n ring-spire rollout status daemonset/spire-agent
   ```

2. Put the rules for the names into the manifests. The epoch in this file always has to be that of the policies for R4 there. In the cluster, the rules start with the epoch that is live now, here `t`:

   ```bash
   cp spiffe/ring-names.yaml manifests/
   sed 's/epoch: .*/epoch: t/' manifests/ring-names.yaml | kubectl apply -f -
   bash scripts/epoch-flip.sh check
   ```

   From now on, the rules are signed, checked and flipped together with these policies. The next record needs the new `manifests_sha384`.

3. Let the services check. One that uses a SPIFFE library can do it by itself. For any other, a proxy in its pod can, here [Ghostunnel](https://github.com/ghostunnel/ghostunnel). This is for a service in R2 that listens on `127.0.0.1:8080`. Only pods with a name of R4 get through to it:

   ```yaml
   volumes: [{ name: names, csi: { driver: csi.spiffe.io, readOnly: true } }]
   containers:
     - name: names
       image: ghostunnel/ghostunnel:v1.12.0-alpine@sha256:c9d3a309429765bf6259ea292049065987ed25d65de7b2fcad31580ce5b5e6dd
       args:
         - server
         - --listen=:8443
         - --target=127.0.0.1:8080
         - --allow-uri=spiffe://rings.example/ring4-edge/*
         - --use-workload-api-addr=unix:///spiffe/agent.sock
         - --use-workload-api-timeout=0  # wait for a name, however long it takes
         - --max-conn-lifetime=5m        # nobody looks at a certificate again once a connection is open
       securityContext:
         { runAsUser: 65534, runAsNonRoot: true, seccompProfile: { type: RuntimeDefault }, allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
       volumeMounts: [{ name: names, mountPath: /spiffe, readOnly: true }]
   ```

   And this is for the pods in R4. The program there finds the service on its own `127.0.0.1:8080`, and gets through only if a pod with the name of R2 answers:

   ```yaml
   volumes: [{ name: names, csi: { driver: csi.spiffe.io, readOnly: true } }]
   containers:
     - name: names
       image: ghostunnel/ghostunnel:v1.12.0-alpine@sha256:c9d3a309429765bf6259ea292049065987ed25d65de7b2fcad31580ce5b5e6dd
       args:
         - client
         - --listen=127.0.0.1:8080
         - --target=inventory.ring2-inventory.svc.cluster.local:8443
         - --verify-uri=spiffe://rings.example/ring2-inventory
         - --use-workload-api-addr=unix:///spiffe/agent.sock
         - --use-workload-api-timeout=0
         - --max-conn-lifetime=5m
       securityContext:
         { runAsUser: 65534, runAsNonRoot: true, seccompProfile: { type: RuntimeDefault }, allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
       volumeMounts: [{ name: names, mountPath: /spiffe, readOnly: true }]
   ```

- **Expect a short gap at each flip.** Pods on the new epoch have no name before it, so they must become `Ready` without one. SPIRE follows about 10 seconds after the flip. The longer a proxy has been waiting for its name, the less often it asks, but at least every 30 seconds.
- **An old name ends by itself.** A pod that a flip has cut off gets no new certificate and keeps the last one for up to 5 minutes. With `ring4-edge/*`, a service still accepts it, and only the network policies keep the pod away. With `ring4-edge/t`, it does not, but somebody has to change that at each flip.
- **Watch the server of SPIRE.** There is one, and it keeps its key only in memory. If it is away for more than about 2 minutes, the first certificates run out, and when it is back, it takes another 2 to 3 minutes until every pod has a name again. Each restart brings a new authority. The agents accept it after about a minute, and then, for a few seconds, the pods of two nodes do not trust each other.

## If R0 and R2 May Differ

After `26` or `148 + N`, nobody has confirmed which epoch R0 and R2 are on. The same goes for a gate that `kill -9` or a crash has ended.

1. Where the gate ran, wait until `pgrep -af 'epoch-flip|r4-edge'` prints nothing. After `kill -9`, what the gate or the flip had started runs on, and may still patch a policy.
2. `bash scripts/epoch-flip.sh check`. If it ends with `0`, R0 and R2 are on the same epoch, which it names. The old one means that nothing has been flipped. The new one means that the flip is done, but maybe nobody has waited for the Cilium agents. This prints the epochs that they admit. Repeat it until the old one is gone:

   ```bash
   kubectl -n kube-system get pods -l k8s-app=cilium -o name |
     xargs -I{} kubectl -n kube-system exec {} -c cilium-agent -- cilium-dbg policy get | grep epoch | sort | uniq -c
   ```

3. If it says that `r0-allow-r4-edge` drifted, R0 and R2 are on different epochs, so no R4 pod reaches both. Put both back on the old one, here `t`, and repeat step 2:

   ```bash
   for p in ring0-identity/r0 ring2-inventory/r2; do
     kubectl -n "${p%/*}" patch ciliumnetworkpolicies.cilium.io "${p#*/}-allow-r4-edge" --type=json \
       -p '[{"op": "replace", "path": "/spec/ingress/0/fromEndpoints/0/matchLabels/epoch", "value": "t"}]'
   done
   ```

   If you give the rings names, put those back in the same way. If the check says that who gets a name is not as signed and names only `ring4-edge`, they are on another epoch than R0 and R2, and both commands are needed:

   ```bash
   kubectl patch clusterspiffeids.spire.spiffe.io ring4-edge --type=json \
     -p '[{"op": "replace", "path": "/spec/podSelector/matchLabels/epoch", "value": "t"}]'
   ```

4. A flip uses up its record. For another one, sign a new record with a higher `cutover_seq`.

## Formal Model (`formal/`)

A Lean 4.36.0 model of the admission guard, the ring graph, the gate and `epoch-flip.sh`, using only Lean's `Init` library. For the guard, the proofs reach down to the text of its CEL expressions. Main results:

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
| `exit_code_determines_epochs` | the table above, except the signal row, which is not modelled |
| `run_coherent` | R0 and R2 stay on the same epoch unless some run exited `26` |
| `run_keeps_names_on_the_live_epoch` | so do the names in R4, and no run gives names to a site that has none |

`formal/verify_lean.sh` scans the source, audits the axioms of everything in the compiled environment, and has the six kernels that come with Lean re-check the theorems (`lake check --paranoid`): Lean's own, a hardened build of it, `lean4lean`, `nanoda`, `con-leche` and its port `con-ron`. It needs `bubblewrap`. Its exit code separates a rejected proof (`1`) from a check that could not run (`2`) or whose kernel was killed (`3`).

For the guard, these proofs rest on two sets of definitions that no proof can check: what the parts of CEL and RE2 mean that its expressions use (`formal/RingCutover/Cel.lean`), and what the model gets to know about an object (`Rules.lean`). About an object that `Rules.lean` cannot read, they say nothing. The tests below compare both with real API servers.

`tests/test_formal.py` ties the model to the real system by running both on the same inputs: edge tables against `manifests/*.yaml`, admission against the shipped CEL expressions, acceptance against `verify_attestation` and `check_decision.py` (see below), and transitions against `cutover_gate.py` driving `epoch-flip.sh` into every failure that the model tells apart. It also compares the texts of the CEL expressions in Lean with those in the manifest.

In these tests, `cel-python` stands in for the API server. `tests/test_apiserver.py` asks real ones, Kubernetes 1.34.11 and 1.38.0: every run sends each of them 4400 random writes to pods and `Secrets` and 2400 to claims and `PersistentVolumes`, half of these with storage listed, in every way that they offer. The guard has to let through exactly those that the model admits. `Rules.lean` has to read every object from them as the tests do. Each of them also evaluates 1200 random CEL expressions, each for 20 random objects, and `Cel.lean` has to get the same results.

`tests/test_cel_proofs.py` proves the meaning of the expressions a second time, independently of Lean and of our definitions. For each CEL expression of the guard, it states in one line what the expression means, and Google's CEL verifier shows with the solver Z3 that the two agree, whatever labels, images, ports and capabilities an object has. "Honest Limits" says what these proofs leave open.

```bash
export PATH="$(bash formal/install_lean.sh)/bin:$(bash tests/install_apiservers.sh):$(bash tests/install_cel_verifier.sh):$PATH"
bash formal/verify_lean.sh          # --full also re-checks all of Lean's Init
pip install pyyaml pytest cel-python==0.5.0 'cryptography>=48' grpcio-tools
pytest tests/test_formal.py tests/test_apiserver.py
pytest tests/test_cel_proofs.py     # needs Java; about 15 minutes
```

`notebooks/ring_cutover_formal.ipynb` runs all of this in Colab.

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

## Keep the Evidence of a Flip

An evidence bundle holds all files of one flip. With it, an auditor or another site can check later, without the cluster, that the approvers have signed this flip, that the rules accept it, and that none is missing before it. [`docs/evidence-bundles.md`](docs/evidence-bundles.md) says how it works and what it cannot show.

**The operator** packs one right after each flip, also after one that has failed (gate exit code `21` or higher), because that has used up its number, too. `bundle-1` is the one from the flip before; only the very first has no `--previous`:

```bash
python3 scripts/cutover_gate.py --record attestation.yaml --artifacts-dir artifacts --pubkeys-dir pubkeys \
  --trusted-keys trusted_keys.json --state-file state.json --manifests-dir manifests --execute > gate.txt 2>&1
code=$?
python3 scripts/build_bundle.py --record attestation.yaml --artifacts-dir artifacts --pubkeys-dir pubkeys \
  --manifests-dir manifests --gate-output gate.txt --gate-exit $code --previous bundle-1 --out bundle-2
```

**Two approvers** get a copy right away. Each checks it on their own computer, with their own copy of this bundle, their own list of keys and their own copy of `bundle-1`:

```bash
python3 formal/verify_bundle.py --trusted-keys my_keys.json --to-sign receipt.bin --after bundle-1 bundle-2
```

It shows the number and the time that the gate has printed. If both fit your own notes and clock, and you have not signed for this number before, sign the receipt. Only `alice.sig` goes back, into `bundle-2/receipt`:

```bash
pkcs11-tool --module $MODULE --login --sign --mechanism ML-DSA --id 01 --input-file receipt.bin --output-file alice.sig
```

**Whoever checks** names all evidence bundles in their order, the oldest first:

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

## Verification (`[run]` in CI)

- **Offline PQC & Mutation Suite:** `pytest -v -p no:cacheprovider tests/test_cutover_gate.py`, including `epoch-flip.sh` against a fake `kubectl`, through every way in which it can end.
- **Cryptography (`pq-verify`):** ACVP reference checks (1566/1566), then an audit of all three ML-DSA-87 implementations in `liboqs` against NIST and Wycheproof vectors. A finding fails the job, and so does an audit that cannot run.
- **Approvers (`tests/test_approve.py`):** The gate accepts signatures that OpenSSL has made, but none with a context, with `HashML-DSA` or over a hash. `scripts/approve.py` refuses other manifests, scripts, artifacts and keys. Two approvers follow the commands under "Sign as an Approver" on Ubuntu 26.04, with their keys in the software token Kryoptic, until the gate accepts the record.
- **Evidence bundles (`tests/test_bundle.py`):** Three flips through the gate, one of which fails, are packed, signed and checked with the commands under "Keep the Evidence of a Flip". After that, `formal/verify_bundle.py` notices each of about 40 changes to files, list, messages of the gate, order, receipts and record.
- **Live Cluster Canary (`scripts/live-kind-test.sh`):** Verified in GitHub Actions on `kind` with Kubernetes `1.34`, `1.36` and `1.37` + Cilium `1.20.6` + SPIRE: live `--require-cluster` dry-run, probes of the Pod Security levels in all 5 rings, type check of the guard's policies and probes of each by itself in all 5 rings, among them the pod of ARTEX-Harvester (see "Threats of 2026"), pods in ring namespaces without their labels, claims of the cluster's default storage class and `PersistentVolumes` made by hand, live datapath/DNS/internet/air-gap checks, the proof that R4 and R2 authenticated each other, the capabilities that the runtime leaves to the canary pods, flips refused because the Pod Security labels are missing, because a ring has a volume from before the guard or because a ring pod is in audit mode, rollback after a lost API reply, ephemeral 2-of-2 `ML-DSA-87` signing through `cutover_gate.py --init-state --execute`, which first refuses a changed flip script and then finishes the flip in spite of Ctrl-C, post-flip datapath inversion, a cut-off pod that cannot be moved to the live epoch, split epochs that the commands in "If R0 and R2 May Differ" find and repair, live replay rejection, a restart of the Cilium agents while policies change, a flip that reports a policy added meanwhile, and storage for R1 from the test driver of Kubernetes: once its class is listed, a pod finds the file that another one has left, every other way to this storage is refused, and so is a flip as long as another class has the same name. Last come the names, with the commands and the proxies under "Give the Rings Names": each ring pod gets the name of its ring, in R4 only on the live epoch, R4 and R2 prove their names to each other, a wrong name on either side and no name are refused, and a flip refuses to run with a rule for names that nobody has signed, rolls back if the reply to the change of the names is lost, and moves the names with the policies.

## Upgrade from v12.7.0

v13.0.0 covers storage. The guard refuses new claims in the rings unless their storage class is listed, and pods there that name storage themselves. The flip refuses to run while a ring has a volume that no listed class can have made.

1. Move the data of the rings first, while v12.7.0 is still in place, so that an urgent flip does not have to wait for it. This lists all volumes of the rings. [`docs/storage-policy.md`](docs/storage-policy.md#moving-an-old-volume) says which of them have to go and how to move one.

   ```bash
   kubectl get pv -o custom-columns='VOLUME:.metadata.name,RING:.spec.claimRef.namespace,CLAIM:.spec.claimRef.name,CLASS:.spec.storageClassName,DRIVER:.spec.csi.driver,OPTIONS:.spec.mountOptions' | grep -E '^VOLUME|ring[0-4]-'
   ```

2. Put the storage classes that the rings need into the new manifests (see "Give a Ring Storage").
3. Change the workloads whose pods name storage themselves, for example with a `csi` or, in R0, an `nfs` volume. "Check Existing Pods and Secrets" shows how to find them.
4. `kubectl apply -f manifests/admission-ring-guard.yaml`, and the files of the rings that have a storage class now.
5. Delete the claims in the rings that still wait for a volume (`kubectl get pvc -A`, status `Pending`), and create them again if they are needed. The guard has not checked them, so the volume might be filled from a snapshot.
6. The account that runs the flip now also needs the right to list `PersistentVolumes` and to read storage classes, and in a cluster with the API group `spire.spiffe.io` the rights `get` and `list` for `clusterspiffeids`. To give the rings names, which is optional, it needs `patch` for them, too. `bash scripts/epoch-flip.sh check` with this account shows whether everything is in place.
7. Sign new records, with the `scripts_sha384` of this version.

## Upgrade from v12.6.0

The same steps. v12.7.0 has the scripts and manifests of v12.6.0, and more proofs and tests.

## Upgrade from v12.5.0 or v12.5.1

The same steps as from v12.7.0.

v12.6.0 corrected exit codes. If a message could not be written, the gate ended with `120` instead of `1` or `2`, and with `140` or `161` for a flip that had stopped before it changed anything. If it could not delete its own copy of the manifests after a flip, it ended with `1`, as if there had been none. And if the reader of the messages had gone, a flip was rolled back, because `kubectl patch` then reports a failure for a change that it has made.

Since then, every flip that has begun is also finished. Before, R0 and R2 stayed on different epochs if someone closed the terminal, pressed Ctrl-C or used `kill` between the two patches: nothing was rolled back. `bash scripts/epoch-flip.sh check` tells you whether that has happened to you. They can still end up on different epochs if `kill -9` or a crash ends a flip part-way, or if a rollback fails as well. After a failed rollback, the gate says so with `26`.

## Upgrade from v12.4.0

Move the data of the rings first (step 1 from v12.7.0), because step 3 here also brings the rules about storage. After these steps, do the others from v12.7.0.

1. Use Cilium 1.20.5 or a later 1.20. In 1.20.2 to 1.20.4, a running pod can lose all its rules for good if a Cilium agent restarts while any policy in the cluster changes ([cilium#49091](https://github.com/cilium/cilium/pull/49091)). Neither Cilium nor the scripts of v12.4.0 report that. Cilium 1.21 refuses the rules of this bundle (see "Honest Limits"). After the update, check which version the agents run, because `helm upgrade --reuse-values` keeps the old one: `kubectl -n kube-system get ds cilium -o jsonpath='{.spec.template.spec.containers[0].image}'`
2. Give every image of the workloads in the rings by its digest, as in `name:tag@sha256:...`, also for init containers and for images that are mounted as volumes. The new guard refuses new pods with any other image. This prints the images that the containers in the rings run now, with their digests. Check that they are the ones you want before you copy them.

   ```bash
   kubectl get pods -A -l ring -o yaml \
     | yq '.items[].status | (.containerStatuses[], .initContainerStatuses[]) | .image + " " + .imageID' | sort -u
   ```

3. `kubectl apply -f manifests/admission-ring-guard.yaml`. Until this is done, `epoch-flip.sh` refuses to run, because the cluster differs from the manifests. From then on, `kubectl debug` in the rings needs an image with a digest, too, and nobody can change the labels `ring` and `epoch` of a pod: another epoch needs a new pod. v12.4.0 did not stop whoever may write to a pod, or only to its `pods/status`, from moving one that a flip had cut off to the live epoch.
4. `bash scripts/epoch-flip.sh check`. If it names pods without rules, `kubectl -n kube-system rollout restart ds/cilium` gives them back; with Cilium 1.20.2 to 1.20.4, only while no policy changes. It also refuses rules from a Kubernetes `ClusterNetworkPolicy`, which Cilium applies if `k8sClusterNetworkPolicy.enabled` is set: they can overrule those of the rings, and v12.4.0 did not look for them.
5. Add `schemaVersion: 1` to every new record (see "The Signed Record"). The gate refuses records without it.

## Upgrade from v12.3.0

Do these steps first, then those from v12.4.0.

1. In R1-R4, every pod now needs the settings below, or Kubernetes refuses it the next time it is created. It also refuses some types of volumes there, such as `nfs`. Change the workloads first. The next section shows how to find running pods that lack something; a `CronJob` or a workload scaled to zero has no pod to find.

   ```yaml
   spec:
     automountServiceAccountToken: false
     securityContext: { runAsNonRoot: true, seccompProfile: { type: RuntimeDefault } }
     containers:            # the same for initContainers
       - securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
   ```

2. `kubectl apply -f manifests/namespaces.yaml -f manifests/admission-ring-guard.yaml`. Until this is done, `epoch-flip.sh` refuses to run, because the cluster differs from the manifests.
3. Delete the old service account token `Secrets` in R1-R4 once nothing uses them any more.
4. The gate refuses records without the new signed field `scripts_sha384`. This prints it for the scripts in a copy of this repository; each approver should use a copy that they have checked themselves (see "Verify Bundle Integrity").

   ```bash
   (cd scripts && echo "scripts_sha384:" && sha384sum cutover_gate.py epoch-flip.sh validate-cnp.sh | awk '{ print "  " $2 ": " $1 }')
   ```

5. On pods in R1-R4, `kubectl debug` now needs `--profile=restricted`. Its other profiles are refused there.

## Check Existing Pods and Secrets

The guard and the Pod Security levels do not touch what is already there. The first three commands are dry runs that find the running pods that break the current rules, also those admitted under older ones. If several pods in a namespace break the same rules of a level, Kubernetes names only one of them and counts the others; once that one is gone, it names the next. The third command names every pod that breaks `ring-label-integrity-guard`. `ring-capability-guard` needs none of its own: a Linux pod that breaks it breaks `restricted`, too. The fourth command lists the images without a digest, which `ring-image-guard` lets such pods keep. The fifth lists the volumes that `ring-pod-volume-guard` refuses in new pods. The last command lists the service account token `Secrets` outside R0 and the day each token was last used. Such a token works until its `Secret` is deleted.

```bash
# the levels, whether or not their labels are on yet (for a version newer than the cluster, its latest rules apply)
kubectl label --dry-run=server --overwrite ns ring0-identity \
  pod-security.kubernetes.io/enforce=baseline pod-security.kubernetes.io/enforce-version=v1.99 >/dev/null
kubectl label --dry-run=server --overwrite ns ring1-store-ot ring2-inventory ring3-pii ring4-edge \
  pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=v1.99 >/dev/null
# ring-label-integrity-guard, once it is installed
for ns in ring0-identity ring1-store-ot ring2-inventory ring3-pii ring4-edge; do
  kubectl -n "$ns" label --dry-run=server pods --all recheck=1 >/dev/null
done
# images from before ring-image-guard
for ns in ring0-identity ring1-store-ot ring2-inventory ring3-pii ring4-edge; do
  kubectl -n "$ns" get pods -o yaml | yq '.items[] | .metadata.name + " " +
    (.spec | (.containers[].image, .initContainers[].image, .volumes[].image.reference) | select(.))'
done | grep -v @sha256:
# volumes from before ring-pod-volume-guard
for ns in ring0-identity ring1-store-ot ring2-inventory ring3-pii ring4-edge; do
  kubectl -n "$ns" get pods -o yaml | yq '.items[] | .metadata.name + " " + (.spec.volumes[] | keys | .[] | select(. != "name"))'
done | grep -vE ' (configMap|downwardAPI|emptyDir|ephemeral|image|persistentVolumeClaim|projected|secret)$'
# token Secrets from before ring-secret-guard
for ns in ring1-store-ot ring2-inventory ring3-pii ring4-edge; do
  kubectl -n "$ns" get secrets --field-selector type=kubernetes.io/service-account-token \
    -L kubernetes.io/legacy-token-last-used
done
```

None of them changes anything. The same goes for `bash scripts/epoch-flip.sh check`, which finds running pods for which Cilium does not enforce the network policies. Run it after every restart or update of Cilium.

Whether to delete pods that break the rules, to drain their nodes or to accept the risk is up to the operator. A deleted pod of a `Job` stops, but stays listed as `Terminating` if it breaks `ring-label-integrity-guard`: Kubernetes has to update the pod to release it, and the guard refuses that.

## Threats of 2026

What this bundle does against five attacks and CVEs of this year. As of 24 December 2026.

| Threat | Covered | Why |
|---|---|---|
| **ARTEX-Harvester** (October and November). With a stolen service account token, the attackers started a privileged pod that had all files of its node. It collected the tokens of the other pods there, and one of them led to cluster admin rights ([Wiz](https://www.wiz.io/blog/agentic-attacks-artex-offensive-ai-frameworks)). | partly | Kubernetes gives pods in R1-R4 no token that could be stolen, and no ring admits such a pod, whoever creates it. The live test tries it. Outside the five ring namespaces, nothing here refuses it. Nor does anything here check where an image comes from. A `PersistentVolume` is no way around it: the guard refuses one that leads to the files of a node. |
| **Woolworths** (December). Customer data was stolen ([ABC News](https://www.abc.net.au/news/2026-12-07/woolworths-hack-customer-data-on-dark-web/107468870)). | unknown | It is not public how the attackers got in. Pods in the rings cannot open connections to the internet or look up outside names; the live test tries both. Nor can they use a volume to reach a server, unless a storage class for it is listed for their ring. But R4 answers requests from the internet, and whoever controls a pod there can put into the answers what that pod can reach. |
| **CVE-2026-134857** (OpenShift AI). A logged-in user can have the `trustyai-service-operator` start a pod in any namespace, with volumes and containers of their choice, and become cluster admin that way ([CVE record](https://www.cve.org/CVERecord?id=CVE-2026-134857)). | no | This operator is not part of the bundle, and nothing here limits the rights of an operator. The guard also checks the pods that operators start in a ring, but not which `Secrets` they mount. |
| **CVE-2026-154656** (OpenTelemetry Operator). An annotation on a pod is enough to have the settings of a collector in another namespace copied into it, including any passwords in them ([CVE record](https://www.cve.org/CVERecord?id=CVE-2026-154656)). | no | This operator is not part of the bundle, and the guard does not look at annotations. |
| **CVE-2026-33726** (Cilium before 1.17.14, 1.18.8 and 1.19.2). Ingress policies do not apply to traffic to L7 services on the same node if per-endpoint routing is on and BPF host routing is off ([advisory](https://github.com/cilium/cilium/security/advisories/GHSA-hxv8-4j4r-cqgv)). | not affected | The live test uses Cilium 1.20.6, which has the fix, and the manifests define no L7 services. But nothing here checks which version of Cilium a cluster runs. The live test could not notice the flaw either: per-endpoint routing is off in its `kind` cluster, as usual in tunnel mode. |

## Honest Limits

- The guard, the Pod Security levels and the network policies cover the five ring namespaces, not the rest of the cluster. A privileged pod in another namespace can read the files of all pods on its node, also those of the rings.
- Whoever may change or delete the guard, the network policies or the Pod Security labels of the ring namespaces can switch that protection off. Nothing here limits these rights. The next flip refuses to run then, and `epoch-flip.sh check` shows it at any time, but nothing here reports it by itself. There is a [design for a lock](docs/static-admission.md) against such changes, but it is not part of the bundle yet.
- The network policies do not cover volumes: the node connects to the storage, not the pod. The rules about storage go by the account that makes a volume, by its class and by its driver. They do not see where the data ends up. Two listed classes can lead to the same place, and then two rings share files. A driver can hand on the space of a deleted volume without wiping it. And whoever can act as a listed account can give its ring any storage.
- Outside the rings, nothing here limits volumes. Whoever may create `PersistentVolumes` can make one there that leads to the storage of a ring. Only the storage system can refuse that, with credentials for each ring. And a claim there that names the class of a ring gets no volume, but takes up space on the storage of the ring. A `ResourceQuota` for the class refuses such claims.
- The guard takes no volume away from a ring that has it. The drift check finds those that no listed class can have made, but it cannot see who made a volume: one from before the guard that has a listed class and driver looks right to it.
- A flip cuts off the pods that are there. Whoever may create pods in `ring4-edge` can start new ones with the live epoch.
- Cilium enforces the network policies. The drift check asks its agents which pods are restricted, but only when it runs, and it cannot tell whether an agent applies each rule correctly.
- Cilium does not go by the labels of the pod itself, but by a copy of them in its `CiliumIdentity`. Whoever may change that copy can move a pod to the live epoch without touching the pod, and neither the guard nor the drift check notices. Every Cilium agent has this right, so control of any node is enough. Only a service that checks the names of its callers (see "Give the Rings Names") does not depend on this copy.
- Names help only the services that check them. Nobody can take a certificate back: a pod that a flip has cut off keeps its last one for up to 5 minutes. Whoever controls a node gets the names of all pods on it. Whoever controls the node of the SPIRE server, or may run commands, create pods or tokens, or change ConfigMaps in `ring-spire`, can get every name. The flip compares the rules for the names with the signed ones, but not SPIRE itself, and does not wait until SPIRE follows.
- The rules between the rings need Cilium 1.20 for now. Cilium calls the mutual authentication that they demand beta and incomplete, has deprecated it in 1.20 ([documentation](https://github.com/cilium/cilium/blob/v1.20.6/Documentation/network/servicemesh/mutual-authentication/mutual-authentication.rst)) and removes it in 1.21 ([cilium#50299](https://github.com/cilium/cilium/pull/50299)). The preview 1.21.0-pre.5 refuses to create or change such rules. Those already in the cluster still decide who may talk to whom, but nobody has to prove their identity any more. The flip refuses to run there. How long 1.20 will do and what can follow is in [`docs/cilium-1.21.md`](docs/cilium-1.21.md).
- Only the approvals are signed with a post-quantum algorithm. The certificates of an ordinary API server and those with the names of the rings are classical, and whether connections use a post-quantum key exchange depends on the versions on both sides. Mutual authentication does not encrypt the traffic between the rings; the bundle neither turns encryption on nor checks it. Only connections between services that check names are encrypted.
- The Lean proofs are about the model. For the guard, they also cover the text of its expressions, but then rest on our own definitions of what CEL means and of what Kubernetes objects look like. The tests show that model, definitions and code agree on the inputs tried, not on all inputs. They run the compiled model and so trust Lean's compiler, too; the six kernels check only the proofs. ML-DSA-87, SHA-384, Cilium's datapath, a flip killed part-way and a patch that the API server applies only after the rollback's read-back are outside the model. The read-back covers the live policy specs, not each agent's datapath.
- The proofs in `tests/test_cel_proofs.py` trust Google's verifier and Z3 instead. They compare each expression with one line of CEL, not with the Lean model. They cover lists of up to two entries and, for the rules about storage, the shipped expressions and an example with three storage classes, but not what the regular expressions match, nor the errors that the API server reports for missing fields. For these, there are only the Lean proofs and the tests.
- The API server gives up on an expression that takes too much work, and refuses the write. It does that for a capability name of a million letters, for example. The proofs do not count the work.
- The proof of a decision covers the step from the facts to the decision, not the facts. `check_decision.py` reads YAML and JSON with the same libraries as the gate, so a fault in one of them can mislead both.
- R0 is on the Pod Security level `baseline`. It refuses other powerful capabilities (e.g. `SYS_MODULE`, `BPF`), unsafe sysctls and weakened seccomp, AppArmor or SELinux settings, but still allows containers that run as root and 13 added capabilities, among them `DAC_OVERRIDE`, `MKNOD` and `SETUID`.
- R1-R4 are on `restricted`. It still allows the capability `NET_BIND_SERVICE` and, from Kubernetes 1.35 on, containers that run as root if their pod has a user namespace of its own (`hostUsers: false`).
- `ring-image-guard` makes sure that an image stays the same, not that it is a good one. Whoever may create pods in a ring also chooses their images, and nothing here checks where an image comes from or whether anyone has signed it. The node compares the digest when it pulls the image, so whoever controls the node can still run something else. An image without a digest, in a pod from before the guard, can change whenever one of its containers starts again.
- `ring-secret-guard` does not remove token `Secrets` that were there before it, and nothing here recognises a token that someone has copied into another `Secret` or a `ConfigMap`.
- Both levels are Kubernetes' own code: the Lean model does not cover them, and their rules change with the version of the API server. The flip checks the labels, not whether the API server acts on them (its `PodSecurity` plugin can be switched off or given exemptions).
- The guard and the levels see a pod when it is created or updated. Pods that were running before keep running, even if they break a rule. If they break `ring-label-integrity-guard`, any update to them is refused; if they break their level, a new image or a debug container; if they break `ring-capability-guard`, only a debug container.
- Attestation signatures bind the manifests, the `[run]` artifacts and the three scripts of a cutover, but the gate cannot vouch for itself: whoever can change `cutover_gate.py` can also remove its checks. Only a check from outside finds that (see "Check a Decision of the Gate" and "Verify Bundle Integrity"). `bash`, Python, PyYAML, `liboqs`, `yq` and `kubectl` are not covered at all.
- An evidence bundle shows that a flip was approved, that the rules accept it and which one came before. How the flip ended and when it was is only what the gate has printed and two approvers have confirmed. It does not show what the cluster really did, nor that no later flip exists. The operator and one of three approvers can make two chains that both look right.
- The gate checks an approval against a trusted public key. It cannot tell where the matching private key is kept, a file or a hardware token, nor whether an approver has read what they signed, nor whether two approver names are two people or two keys in one place; in a trial, one token holding two keys under two names was accepted as two approvers. "Sign as an Approver" says how to keep the key in a hardware token, and what a second person has to look at. Its commands have been tried with software tokens, but not with hardware.
- `SHA384SUMS` is an unsigned integrity manifest tracked in the same repository. What proves its origin is the attestation that GitHub issues for the release.
- The drift check reads one object after the other, before the flip and again after it. A change that is undone before the second check, or made after it, goes unnoticed. Each JSON-patch is atomic for its own policy only.

## Verify Bundle Integrity

```bash
# Is this the SHA384SUMS that was published with the release? (Use gh 2.93.0 or later: older versions leak your GitHub
# token, CVE-2026-48501.)
gh release verify-asset v13.0.0 SHA384SUMS --repo bigDSanalyst/ring-cutover-core
# Is every file as listed in it?
sha384sum -c SHA384SUMS
```

## Cite

The DOI of this project is [10.5281/zenodo.25618809](https://doi.org/10.5281/zenodo.25618809). It always leads to the newest version on Zenodo, where each version from v12.4.0 on also has a DOI of its own. To say exactly which version you used, cite that one. Versions before v12.4.0 have only their git tag.

## License

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
