# Design: a name for each ring (SPIFFE/SPIRE)

As of 27 December 2026. This is a proposal for v13.0.0 and not part of the bundle: nothing here installs or checks it.

The README says under Honest Limits that Cilium does not go by the labels of a pod, but by a copy of them in its `CiliumIdentity`, and that whoever may change that copy can move a pod to the live epoch without touching the pod. Control of any node is enough, and neither the guard nor the drift check notices. This page says how a ring pod can prove which ring it is with a short-lived certificate, so that a service can check the pod itself and not only the network path. It is a second lock, not a replacement for the network policies.

A SPIFFE identity is a name like `spiffe://rings.example/ring2-inventory` in a short-lived X.509 certificate (an SVID). SPIRE issues it: a server signs, an agent on each node hands the certificate to the pods there through a socket. The agent learns which pod asks from the kubelet, and the server decides the name from a rule.

**In short:** a ring pod gets a certificate that names its ring, and in R4 also its epoch. SPIRE takes both from the pod's namespace and labels as the API server reports them. Three rules:

1. **Name:** the certificate names the ring and, for R4, the epoch. In R4, only pods of the live epoch get one. The pod cannot change any of it.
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
| Each ring pod got a certificate that names its ring (`…/ring0-identity`), and in R4 also the epoch (`…/ring4-edge/t-plus-1`). | the name is from the pod's namespace and its label `epoch`, which the relabel guard keeps for the pod's whole life |
| An R4 pod labelled `epoch: t-plus-1` got one; one labelled `epoch: t` got none at all. | the rule for R4 selects the live epoch |
| Changing the pod's `CiliumIdentity` to the other epoch did **not** give it a certificate for that epoch. | SPIRE reads the pod from the API server, not from Cilium's copy |
| R4 proved its name to R2 and R2 to R4 (mutual TLS). A wrong name, the name of the other epoch and no certificate were refused. | each side checks the other's SPIFFE ID |
| An agent on one node issued only for the pods on that node. | the server ties each registration to one node's agent |
| A pod could ask for a token (JWT-SVID) for any audience; its value is the SPIFFE ID, nothing of Kubernetes. | the audience is not checked by SPIRE |

What it does not give:

| | |
|---|---|
| No cut-off at the flip by itself. When the rule for R4 moves to the other epoch, the old pods get no **new** certificates after about five seconds, but each keeps the one that it holds until it ends. There is no revocation. | the lifetime bounds it: 5 minutes here, 1 hour by SPIRE's default |
| No end for an open connection. TLS looks at a certificate only when a connection starts. One that was open went on after the certificate had ended. | the network policies do end it: at a flip, an open connection of an old pod stopped |
| The certificates are signed classically (ECDSA P-384). SPIRE 1.15.3 offers only RSA and EC for its CA (`ca_key_type`), no ML-DSA. | so the names are not post-quantum, unlike the approvals |
| The key exchange of the mutual TLS was post-quantum (`X25519MLKEM768`), but because both workloads used Go's current default, not because SPIRE asked for it. SPIRE's `require_pq_kem` covers SPIRE's own connections. | a workload with an older TLS library would not have it |

## Where the live epoch comes from

SPIRE does not know which epoch is live. One line tells it: `epoch: t-plus-1` in the rule for R4 (see [the file](#the-file)). That rule is an object in the cluster, as the network policies are. Its signed version belongs in the manifests, and the flip changes the live one. Nothing else passes between the flip and SPIRE, neither a file nor the output of a script.

So two kinds of objects say which epoch is live, and they cannot change in the same moment. The flip changes the policies first and then this rule. Tried, from `t-plus-1` to `t`:

| | A pod of the old epoch | A pod of the new epoch |
|---|---|---|
| before | has a path and a name: gets in | has neither |
| after the policies | has a name, but no path | has a path, but no name |
| after the rule | gets no new certificate | gets in, about 6 seconds after the change |

In between, nobody gets in, so the order is safe, but the new pods wait a few seconds.

What a service sees of a flip depends on the name:

| The name of an R4 pod says | After a flip |
|---|---|
| only the ring | A service cannot tell an old pod from a new one. It accepts the old certificate until that ends. |
| the epoch, whichever it is | Nothing in SPIRE has to change, but only a service that knows the live epoch is protected. |
| **the epoch, and only live ones get a name** | A service that knows the live epoch refuses a new connection with the old name at once. Any other accepts it for up to 5 minutes and a few seconds. |

A service learns the live epoch only from its own configuration, so someone has to change that with the flip. Where that is too much, it accepts both names and leaves the cut-off to the network policies and the lifetime.

## On Cilium 1.21

None of this needs Cilium's mutual authentication, which 1.21 no longer has. Tried with the preview 1.21.0-pre.5 on Kubernetes 1.37.0 and with the bundle's rules, less their field `authentication`: Cilium took all of them. R4 and R2 proved their names to each other as above, on one node and across two. A wrong name and no certificate were refused, and a pod of the old epoch got no connection.

So the certificates can stand alone. But they do not simply take the place of what is gone:

| | Cilium's authentication, until 1.20 | Certificates in the services |
|---|---|---|
| Who asks for proof | Cilium, wherever a rule demands it | only a service that does it itself |
| Who gives it | the agents of the two nodes, for each pair of identities | the pod, for each connection |
| Encrypts | no | yes |

The update to 1.21 does not have to wait for this design, and this design not for the update. The plan in [docs/cilium-1.21.md](cilium-1.21.md) stays: first WireGuard between the nodes, then certificates on top, for services that need proof from each pod.

## What breaks

- **The socket is a volume in the pod.** The guard today allows it: a `csi.spiffe.io` volume is a `csi` volume, which the Pod Security level `restricted` permits, and it carries no token. But the storage rules of [docs/storage-policy.md](storage-policy.md) would refuse a pod that names storage itself. That rule therefore names `csi.spiffe.io` as its one exception (already in that brief, tried). Without the storage rules, nothing changes.
- **Every ring pod needs the socket and a workload that uses it.** A pod that ignores its certificate gains nothing. This is work in each service, not a setting.
- **The flip gets one more thing to change:** the rule for R4, after the policies, and back again if it has to roll back. The drift check has to compare both rules with the signed ones. That is a change to a signed script, so it belongs in v13.0.0 and not in a smaller release.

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
3. **A lifetime of 5 minutes and the epoch in the name.** Then an old certificate is good for 5 minutes at most, and for nothing in a service that knows the live epoch. Five minutes worked without trouble. A service should also close a connection once the certificate of the other side has ended.
4. **Do not count on this to close the `CiliumIdentity` gap for the network itself.** It only gives services a check that does not depend on Cilium's copy of the labels. The gap in the network path needs the [lock](static-admission.md) or the datapath, not identity.

## What has to be proven

This is further from the bundle than the storage rules. The Lean model does not reach SPIRE or Cilium's datapath, and the README already says so. So there is nothing to prove in the model, only to test on a live cluster:

| Statement | State |
|---|---|
| Each ring pod gets a certificate that names its ring; in R4 only those of the live epoch, with the epoch; no pod gets another ring's. | shown on the trial cluster |
| Changing a pod's `CiliumIdentity` to the other epoch gives it no certificate for that epoch. | shown |
| Mutual TLS between two rings authorises by the SPIFFE ID and refuses a wrong name or none. | shown |
| After the rule has changed, the old epoch gets no new certificate, and between the two changes neither epoch gets in. | shown |
| An agent issues only for the pods on its node. | shown |

For the bundle, these would become steps in `scripts/live-kind-test.sh`, which already runs Cilium with SPIRE. Nothing here is in `tests/` or `formal/`.

## What it does not stop

- **A held certificate until it ends.** There is no revocation, so a cut-off R4 pod can still prove its old name for up to 5 minutes. The network policies cut off its path, and with it any open connection.
- **Whoever may change `ClusterSPIFFEID` objects.** They decide who gets which name. As with the network policies, nothing here limits that right. The drift check would notice a change only when it runs.
- **Whoever may create pods in a ring.** Their pods get its name, as they get its path today.
- **Classical signatures.** SPIRE 1.15.3 signs the certificates with ECDSA or RSA. The names are not post-quantum, even though the bundle's approvals are.
- **Whoever controls a node.** They run its SPIRE agent and can get the certificates of every pod on that node. The names are tied to the node, so not those of other nodes, but for the node itself the reach is full.
- **A service that does not check.** Identity is only as good as the check that the service makes. One that accepts any certificate, or none, is no safer.
- **The network gap itself.** A service that still trusts the network path alone is as open as before. This adds a check; it removes nothing.
- **Cilium's own mutual authentication.** The trial's mutual TLS was the workloads checking each other directly, not Cilium's datapath authentication. That one needs Cilium 1.20 and is gone in 1.21.

## The file

The rules that name the rings. The SPIRE server, agent and the `csi.spiffe.io` driver are a deployment of their own; the trial used SPIRE 1.15.3 with the `k8s_psat` node attestor, the `k8s` workload attestor, a memory key manager and a 5-minute certificate lifetime, one server and an agent on each node.

```yaml
# R0-R3: the name is the ring. It comes from the namespace, which the pod cannot change.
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
# R4: the name is the ring and the epoch. Only pods of the live epoch get one, and the podSelector is the only place
# that tells SPIRE which epoch that is. A flip changes this line, so it has to be signed and flipped like the policies.
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata: {name: ring4-edge}
spec:
  spiffeIDTemplate: 'spiffe://{{ .TrustDomain }}/{{ .PodMeta.Namespace }}/{{ index .PodMeta.Labels "epoch" }}'
  namespaceSelector:
    matchLabels: {kubernetes.io/metadata.name: ring4-edge}
  podSelector:
    matchLabels: {epoch: t-plus-1}
  ttl: 5m
```

## Before it can become part of the bundle

1. The rules above, a documented SPIRE deployment for the rings (or a decision to reuse Cilium's), and the `csi.spiffe.io` exception in the storage rules.
2. Live tests as in the table, in `scripts/live-kind-test.sh`.
3. `epoch-flip.sh`: the flip, its rollback and the drift check also cover the two rules, and `validate-cnp.sh` knows their exact form.
4. The README: how a ring service uses its certificate, and the limits above (no revocation, classical signatures, a second lock only).

## Not tried yet

- Pod Certificates (`PodCertificateRequest`) as the in-tree way, without SPIRE.
- The release of Cilium 1.21. Only its preview was there to try.
- A flip that changes both kinds of objects by itself. In the trial, the rule was changed by hand after the flip.
- A real cluster of more than two nodes, and federation across clusters.
- A certificate signed with a post-quantum algorithm: SPIRE 1.15.3 does not offer one.
