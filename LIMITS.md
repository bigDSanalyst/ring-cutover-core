# Honest Limits

What this bundle does not protect against, and what its proofs and tests do not show.

## Scope

- The guard, the Pod Security levels and the network policies cover the five ring namespaces, not the rest of the cluster. A privileged pod in another namespace can read the files of all pods on its node, also those of the rings.
- Whoever may change or delete the guard, the network policies or the Pod Security labels of the ring namespaces can switch that protection off. Nothing here limits these rights. The next flip refuses to run then, and `epoch-flip.sh check` shows it at any time, but nothing here reports it by itself. There is a [design for a lock](docs/static-admission.md) against such changes, but it is not part of the bundle yet.

## Pods and Images

- R0 is on the Pod Security level `baseline`. It refuses other powerful capabilities (e.g. `SYS_MODULE`, `BPF`), unsafe sysctls and weakened seccomp, AppArmor or SELinux settings, but still allows containers that run as root and 13 added capabilities, among them `DAC_OVERRIDE`, `MKNOD` and `SETUID`.
- R1-R4 are on `restricted`. It still allows the capability `NET_BIND_SERVICE` and, from Kubernetes 1.35 on, containers that run as root if their pod has a user namespace of its own (`hostUsers: false`).
- Both levels are Kubernetes' own code: the Lean model does not cover them, and their rules change with the version of the API server. The flip checks the labels, not whether the API server acts on them (its `PodSecurity` plugin can be switched off or given exemptions).
- The guard and the levels see a pod when it is created or updated. Pods that were running before keep running, even if they break a rule. If they break `ring-label-integrity-guard`, any update to them is refused; if they break their level, a new image or a debug container; if they break `ring-capability-guard`, only a debug container.
- `ring-image-guard` makes sure that an image stays the same, not that it is a good one. Whoever may create pods in a ring also chooses their images, and nothing here checks where an image comes from or whether anyone has signed it. The node compares the digest when it pulls the image, so whoever controls the node can still run something else. An image without a digest, in a pod from before the guard, can change whenever one of its containers starts again.
- `ring-secret-guard` does not remove token `Secrets` that were there before it, and nothing here recognises a token that someone has copied into another `Secret` or a `ConfigMap`.

## Network

- A flip cuts off the pods that are there. Whoever may create pods in `ring4-edge` can start new ones with the live epoch.
- Cilium enforces the network policies. The drift check asks its agents which pods are restricted, but only when it runs, and it cannot tell whether an agent applies each rule correctly.
- Cilium does not go by the labels of the pod itself, but by a copy of them in its `CiliumIdentity`. Whoever may change that copy can move a pod to the live epoch without touching the pod, and neither the guard nor the drift check notices. Every Cilium agent has this right, so control of any node is enough. Only a service that checks the names of its callers (see [Give the Rings Names](OPERATIONS.md#give-the-rings-names)) does not depend on this copy.
- WireGuard encrypts what pods on two nodes send each other. What stays on one node is not encrypted, and whoever controls a node can read the traffic of its pods. Traffic from or to the nodes themselves, such as the API server, is not covered, nor are network interfaces that Cilium does not manage. The nodes get each other's keys from `CiliumNode` objects, which every Cilium agent may change. The drift check compares them with the keys that the agents really have, but only when it runs. Where clusters are joined with ClusterMesh, it should refuse, because it does not know the keys of the other cluster (not tried).
- WireGuard has one fixed set of algorithms: Curve25519, ChaCha20-Poly1305 and BLAKE2s. They are not among those of the ISM and CNSA 2.0, and the key exchange is not post-quantum: whoever records the traffic now can read it once they have a large enough quantum computer. A service that checks names encrypts once more, with TLS.
- The rules between the rings need Cilium 1.20 for now. Cilium calls the mutual authentication that they demand beta and incomplete, has deprecated it in 1.20 ([documentation](https://github.com/cilium/cilium/blob/v1.20.6/Documentation/network/servicemesh/mutual-authentication/mutual-authentication.rst)) and removes it in 1.21 ([cilium#50299](https://github.com/cilium/cilium/pull/50299)). The preview 1.21.0-pre.5 refuses to create or change such rules. Those already in the cluster still decide who may talk to whom, but nobody has to prove their identity any more. The flip refuses to run there. How long 1.20 will do and what can follow is in [`docs/cilium-1.21.md`](docs/cilium-1.21.md).

## Names

More in [`docs/spiffe-identity.md`](docs/spiffe-identity.md).

Names help only the services that check them. Nobody can take a certificate back: a pod that a flip has cut off keeps its last one for up to 5 minutes. Whoever controls a node gets the names of all pods on it. Whoever controls the node of the SPIRE server, or may run commands, create pods or tokens, or change ConfigMaps in `ring-spire`, can get every name. The flip compares the rules for the names with the signed ones, but not SPIRE itself, and does not wait until SPIRE follows.

## Storage

More in [`docs/storage-policy.md`](docs/storage-policy.md).

- The network policies do not cover volumes: the node connects to the storage, not the pod. The rules about storage go by the account that makes a volume, by its class and by its driver. They do not see where the data ends up. Two listed classes can lead to the same place, and then two rings share files. A driver can hand on the space of a deleted volume without wiping it. And whoever can act as a listed account can give its ring any storage.
- Outside the rings, nothing here limits volumes. Whoever may create `PersistentVolumes` can make one there that leads to the storage of a ring. Only the storage system can refuse that, with credentials for each ring. And a claim there that names the class of a ring gets no volume, but takes up space on the storage of the ring. A `ResourceQuota` for the class refuses such claims.
- The guard takes no volume away from a ring that has it. The drift check finds those that no listed class can have made, but it cannot see who made a volume: one from before the guard that has a listed class and driver looks right to it.

## Approvals, Flips and Evidence

More in [`docs/pkcs11-boundary.md`](docs/pkcs11-boundary.md) and [`docs/evidence-bundles.md`](docs/evidence-bundles.md).

- Attestation signatures bind the manifests, the `[run]` artifacts and the three scripts of a cutover, but the gate cannot vouch for itself: whoever can change `cutover_gate.py` can also remove its checks. Only a check from outside finds that (see [Check a Decision of the Gate](EVIDENCE.md#check-a-decision-of-the-gate) and [Verify Bundle Integrity](README.md#1-verify-bundle-integrity)). `bash`, Python, PyYAML, `liboqs`, `yq` and `kubectl` are not covered at all.
- The gate checks an approval against a trusted public key. It cannot tell where the matching private key is kept, a file or a hardware token, nor whether an approver has read what they signed, nor whether two approver names are two people or two keys in one place; in a trial, one token holding two keys under two names was accepted as two approvers. [Sign as an Approver](OPERATIONS.md#sign-as-an-approver) says how to keep the key in a hardware token, and what a second person has to look at. Its commands have been tried with software tokens, but not with hardware.
- Only the approvals are signed with a post-quantum algorithm. The certificates of an ordinary API server and those with the names of the rings are classical, and whether their connections use a post-quantum key exchange depends on the versions on both sides. WireGuard has none (see [Network](#network)).
- The drift check reads one object after the other, before the flip and again after it. A change that is undone before the second check, or made after it, goes unnoticed. Each JSON-patch is atomic for its own policy only.
- An evidence bundle shows that a flip was approved, that the rules accept it and which one came before. How the flip ended and when it was is only what the gate has printed and two approvers have confirmed. It does not show what the cluster really did, nor that no later flip exists. The operator and one of three approvers can make two chains that both look right.
- `SHA384SUMS` is an unsigned integrity manifest tracked in the same repository. What proves its origin is the attestation that GitHub issues for the release.

## Proofs

- The Lean proofs are about the model. For the guard, they also cover the text of its expressions, but then rest on our own definitions of what CEL means and of what Kubernetes objects look like. The tests show that model, definitions and code agree on the inputs tried, not on all inputs. They run the compiled model and so trust Lean's compiler, too; the six kernels check only the proofs. ML-DSA-87, SHA-384, Cilium's datapath, a flip killed part-way and a patch that the API server applies only after the rollback's read-back are outside the model. The read-back covers the live policy specs, not each agent's datapath.
- The proofs in `tests/test_cel_proofs.py` trust Google's verifier and Z3 instead. They compare each expression with one line of CEL, not with the Lean model. They cover lists of up to two entries and, for the rules about storage, the shipped expressions and an example with three storage classes, but not what the regular expressions match, nor the errors that the API server reports for missing fields. For these, there are only the Lean proofs and the tests.
- The API server gives up on an expression that takes too much work, and refuses the write. It does that for a capability name of a million letters, for example. The proofs do not count the work.
- The proof of a decision covers the step from the facts to the decision, not the facts. `check_decision.py` reads YAML and JSON with the same libraries as the gate, so a fault in one of them can mislead both.
