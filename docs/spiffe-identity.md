# Design: a name for each ring (SPIFFE/SPIRE)

As of 27 December 2026. This is a proposal for v13.0.0 and not part of the bundle: nothing here installs or checks it.

The README says under Honest Limits that Cilium does not go by the labels of a pod, but by a copy of them in its `CiliumIdentity`, and that whoever may change that copy can move a pod to the live epoch without touching the pod. Control of any node is enough, and neither the guard nor the drift check notices. This page says how a ring pod can prove which ring it is with a short-lived certificate, so that a service can check the pod itself and not only the network path. It is a second lock, not a replacement for the network policies.

A SPIFFE identity is a name like `spiffe://rings.example/ring2-inventory` in a short-lived X.509 certificate (an SVID). SPIRE issues it: a server signs, an agent on each node hands the certificate to the pods there through a socket. The agent learns which pod asks from the kubelet, and the server decides the name from a rule.

**In short:** a ring pod gets a certificate that names its ring, from the pod's namespace and labels as the API server reports them, read through a read-only socket. Three rules:

1. **Name:** the certificate names only the ring, and for R4 only the live epoch. Nothing in it comes from the pod itself.
2. **Socket:** the pod reads the certificate through a read-only `csi.spiffe.io` volume, not a token and not a host path.
3. **Reach:** an agent issues only for pods on its own node, and each service decides for itself which names it trusts.

Tried on a `kind` cluster with Kubernetes 1.37.0, Cilium 1.20.6 and SPIRE 1.15.3, with the bundle's guard and network policies, and a small Go workload (`go-spiffe` 2.9.0) in each ring.

## What is open today

The network policies cut R4 off from R2 after a flip. But they decide by the `CiliumIdentity`, a copy of the pod's labels that Cilium keeps. Tried on the cluster above:

| What happens | Who can cause it |
|---|---|
| A pod that a flip cut off reaches the live epoch again. Patching the `epoch` label in its `CiliumIdentity` from `t` to `t-plus-1` opened the path to R2 within a second. The pod's own label stayed `t`. | whoever may change `CiliumIdentity`: every Cilium agent, so control of any node |
| The guard does not see it: the pod is never written to. The drift check does not see it either: it reads the policies, not every identity. | the same |

So a service that trusts the network alone trusts Cilium's copy of the labels. A certificate that SPIRE issues from the API server's own view of the pod does not have this gap (see below).

## What a certificate gives, and what it does not

Tried: one pod per ring, each with the SPIFFE socket, each asked for its certificate.

| Observed | |
|---|---|
| Each ring pod got a certificate naming only its ring (`.../ring0-identity` ... `.../ring4-edge`). | the name is from the pod's namespace, which the pod cannot change |
| An R4 pod labelled `epoch: t-plus-1` got one; one labelled `epoch: t` got none at all. | the rule for R4 selects the live epoch; the relabel guard keeps the label for life |
| Changing the pod's `CiliumIdentity` to the other epoch did **not** give it a certificate for that epoch. | SPIRE reads the pod from the API server, not from Cilium's copy |
| R4 proved its name to R2 and R2 to R4 (mutual TLS); a wrong name and no certificate were refused. | each side checks the other's SPIFFE ID |
| An agent on one node issued only for the pods on that node. | the server ties each registration to one node's agent |
| A pod could ask for a token (JWT-SVID) for any audience; its value is the SPIFFE ID, nothing of Kubernetes. | the audience is not checked by SPIRE |

What it does not give:

| | |
|---|---|
| No cut-off on a flip. When the rule for R4 moves to the other epoch, the old pods stop getting **new** certificates within about five seconds, but a pod keeps the one it already holds until it expires. There is no revocation. | the TTL bounds it: 1 hour by default, set here to 5 minutes |
| The certificates are signed classically (ECDSA P-384). SPIRE 1.15.3 offers only RSA and EC for its CA (`ca_key_type`), no ML-DSA. | so the names are not post-quantum, unlike the approvals |
| The key exchange of the mutual TLS was post-quantum (`X25519MLKEM768`), but because both workloads used Go's current default, not because SPIRE asked for it. SPIRE's `require_pq_kem` covers SPIRE's own connections. | a workload with an older TLS library would not have it |

## What breaks

- **The socket is a volume in the pod.** The guard today allows it: a `csi.spiffe.io` volume is a `csi` volume, which the Pod Security level `restricted` permits, and it carries no token. But the storage rules of [docs/storage-policy.md](storage-policy.md) would refuse a pod that names storage itself. That rule therefore names `csi.spiffe.io` as its one exception (already in that brief, tried). Without the storage rules, nothing changes.
- **Every ring pod needs the socket and a workload that uses it.** A pod that ignores its certificate gains nothing. This is work in each service, not a setting.
- **The flip gets one more thing to change.** A flip already patches the network policies for R0 and R2. To cut R4's certificate off as well, it would also move the rule for R4's epoch. That is a change to the flip and would have to be signed and proven like the rest.

## Options

| Option | What stays open |
|---|---|
| keep the SPIRE that Cilium installs for its own mutual authentication, add rules for the rings | it is gone in Cilium 1.21 (see [docs/cilium-1.21.md](cilium-1.21.md)); its agent has the broad right `nodes/proxy` |
| **a SPIRE of its own for the rings**, separate trust domain, as few rights as possible | more to run; the agent still reads the kubelet |
| Pod Certificates (`PodCertificateRequest`, in Kubernetes since 1.37), no SPIRE | the cluster must be 1.37 on the API server and every node; Kubernetes ships no signer, so one has to be written or found; the guard refuses `podCertificate` volumes outside R0 (not tried end to end) |
| the Delegated Identity or Broker API, one component gets many names | the delegate can act as every workload it may fetch; the Broker API is experimental in SPIRE 1.15 |

## Recommendation

1. **A certificate per ring, as a second lock on top of the network policies, not a replacement.** A service that must not be reached across a cut-off epoch checks the SPIFFE ID as well as the network path.
2. **A SPIRE of its own for the rings**, with a trust domain of its own and only the rights it needs. The trial gave the agent `nodes/pods` on the kubelet instead of the `nodes/proxy` that Cilium's chart grants, and it worked. Keep it apart from the SPIRE that Cilium runs for its datapath.
3. **A short certificate lifetime**, so that the window after a flip in which an old pod still holds a valid certificate is short. Five minutes worked without trouble on the trial.
4. **Do not count on this to close the `CiliumIdentity` gap for the network itself.** It only gives services a check that does not depend on Cilium's copy of the labels. The gap in the network path needs the [lock](static-admission.md) or the datapath, not identity.

## What has to be proven

This is further from the bundle than the storage rules. The Lean model does not reach SPIRE or Cilium's datapath, and the README already says so. So there is nothing to prove in the model, only to test on a live cluster:

| Statement | State |
|---|---|
| Each ring pod gets a certificate naming only its ring; R4 only for the live epoch; no pod gets another ring's. | shown on the trial cluster |
| Changing a pod's `CiliumIdentity` to the other epoch gives it no certificate for that epoch. | shown |
| Mutual TLS between two rings authorises by the SPIFFE ID and refuses a wrong name or none. | shown |
| A flip stops new certificates for the old epoch; the TTL bounds how long an old one still works. | shown (no revocation; bounded by the 5-minute TTL) |
| An agent issues only for the pods on its node. | shown |

For the bundle, these would become steps in `scripts/live-kind-test.sh`, which already runs Cilium with SPIRE. Nothing here is in `tests/` or `formal/`.

## What it does not stop

- **A held certificate until it expires.** There is no revocation. The lifetime is the only bound, so a cut-off R4 pod can still prove its old name for up to the TTL.
- **Classical signatures.** SPIRE 1.15.3 signs the certificates with ECDSA or RSA. The names are not post-quantum, even though the bundle's approvals are.
- **Whoever controls a node.** They run its SPIRE agent and can get the certificates of every pod on that node. The names are tied to the node, so not those of other nodes, but for the node itself the reach is full.
- **A service that does not check.** Identity is only as good as the check that the service makes. One that accepts any certificate, or none, is no safer.
- **The network gap itself.** A service that still trusts the network path alone is as open as before. This adds a check; it removes nothing.
- **Cilium's own mutual authentication.** The trial's mutual TLS was the workloads checking each other directly, not Cilium's datapath authentication. That one needs Cilium 1.20 and is gone in 1.21.

## The file

The rules that name the rings. The SPIRE server, agent and the `csi.spiffe.io` driver are a deployment of their own; the trial used SPIRE 1.15.3 with the `k8s_psat` node attestor, the `k8s` workload attestor, a memory key manager and a 5-minute certificate lifetime, one server and an agent on each node.

```yaml
# R0-R3: the certificate names the ring. The name comes from the namespace, which the pod cannot change.
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata: {name: rings}
spec:
  spiffeIDTemplate: 'spiffe://{{ .TrustDomain }}/{{ .PodMeta.Namespace }}'
  namespaceSelector:
    matchExpressions:
    - {key: kubernetes.io/metadata.name, operator: In, values: [ring0-identity, ring1-store-ot, ring2-inventory, ring3-pii]}
  ttl: 5m
---
# R4: only the live epoch. A flip changes this one line, so it has to be signed and flipped like the policies.
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata: {name: ring4-edge}
spec:
  spiffeIDTemplate: 'spiffe://{{ .TrustDomain }}/{{ .PodMeta.Namespace }}'
  namespaceSelector:
    matchLabels: {kubernetes.io/metadata.name: ring4-edge}
  podSelector:
    matchLabels: {epoch: t-plus-1}
  ttl: 5m
```

## Before it can become part of the bundle

1. The rules above, a documented SPIRE deployment for the rings (or a decision to reuse Cilium's), and the `csi.spiffe.io` exception in the storage rules.
2. Live tests as in the table, in `scripts/live-kind-test.sh`.
3. A decision on the certificate lifetime, and on whether the flip also moves R4's rule.
4. The README: how a ring service uses its certificate, and the limits above (no revocation, classical signatures, a second lock only).

## Not tried yet

- Pod Certificates (`PodCertificateRequest`) as the in-tree way, without SPIRE.
- Cilium 1.21, where the datapath mutual authentication is gone.
- A real cluster of more than two nodes, and federation across clusters.
- A certificate signed with a post-quantum algorithm: SPIRE 1.15.3 does not offer one.
