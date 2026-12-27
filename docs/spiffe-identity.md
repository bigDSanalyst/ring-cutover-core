# Design: a name for each ring (SPIFFE/SPIRE)

As of 27 December 2026. Part of the bundle since v13.0.0. How to use it is under [Give the Rings Names](../OPERATIONS.md#give-the-rings-names).

[Honest Limits](../LIMITS.md#network) says that Cilium does not go by the labels of a pod, but by a copy of them in its `CiliumIdentity`, and that whoever may change that copy can move a pod to the live epoch without touching the pod. Control of any node is enough, and neither the guard nor the drift check notices. This page says how a ring pod proves which ring it is in with a short-lived certificate, so that a service can check the pod itself and not only the network path. It is a second lock, not a replacement for the network policies, and a site can do without it.

A SPIFFE identity is a name like `spiffe://rings.example/ring2-inventory` in a short-lived X.509 certificate (an SVID). SPIRE issues it: a server signs, an agent on each node hands the certificate to the pods there through a socket. The agent learns which pod asks from the kubelet, and the server decides the name from a rule.

**In short:** a ring pod gets a certificate that names its ring, and in R4 also its epoch. SPIRE takes both from the pod's namespace and labels as the API server reports them. There are three rules:

1. **Name:** the certificate names the ring and, for R4, the epoch. In R4, only pods of the live epoch get one. The pod cannot change any of it.
2. **Socket:** the pod reads the certificate through a read-only `csi.spiffe.io` volume, not a token and not a host path.
3. **Reach:** an agent issues only for pods on its own node, and each service decides for itself which names it trusts.

"Tried" means here: by hand, on `kind` clusters with Kubernetes 1.37.0, Cilium 1.20.6 and SPIRE 1.15.3, with the bundle's guard and network policies.

## What the network policies leave open

They cut R4 off from R2 after a flip. But they decide by the `CiliumIdentity`, a copy of the pod's labels that Cilium keeps. Tried:

| What happens | Who can cause it |
|---|---|
| A pod that a flip cut off reaches the live epoch again. Patching the `epoch` label in its `CiliumIdentity` from `t` to `t-plus-1` opened the path to R2 within a second. The pod's own label stayed `t`. | whoever may change `CiliumIdentity`: every Cilium agent, so control of any node |
| The guard does not see it: the pod is never written to. The drift check does not see it either: it reads the policies, not every identity. | the same |

So a service that trusts the network alone trusts Cilium's copy of the labels. A certificate that SPIRE issues from the API server's own view of the pod does not have this gap: the same change did **not** give the pod a certificate for the other epoch.

## What a certificate gives, and what it does not

It gives a service the ring and, for R4, the epoch of whoever calls, and the caller those of the service. Each side checks the other's name when a connection starts (mutual TLS).

| What it does not give | |
|---|---|
| No cut-off at the flip by itself. When the rule for R4 moves to the other epoch, the old pods get no **new** certificates after a few seconds, but each keeps the one that it holds until it ends. There is no revocation. | the lifetime bounds it: 5 minutes here, 1 hour by SPIRE's default |
| No end for an open connection. TLS looks at a certificate only when a connection starts. One that was open went on after the certificate had ended (tried). | the network policies do end it: at a flip, an open connection of an old pod stopped (tried). The proxy under [Give the Rings Names](../OPERATIONS.md#give-the-rings-names) ends every connection after 5 minutes. |
| The certificates are signed classically (ECDSA P-384). SPIRE 1.15.3 offers only RSA and EC for its CA (`ca_key_type`), no ML-DSA. | so the names are not post-quantum, unlike the approvals |
| The key exchange of the mutual TLS was post-quantum (`X25519MLKEM768`), but because both sides used Go's current default, not because SPIRE asked for it. SPIRE's `require_pq_kem`, which is on here, covers SPIRE's own connections. | a workload with an older TLS library would not have it |

## Where the live epoch comes from

SPIRE does not know which epoch is live. One line tells it: `epoch: t-plus-1` in the rule for R4 ([`spiffe/ring-names.yaml`](../spiffe/ring-names.yaml)). That rule is an object in the cluster, as the network policies are. Its signed version belongs in the manifests, and the flip changes the live one. Nothing else passes between the flip and SPIRE.

So two kinds of objects say which epoch is live, and they cannot change in the same moment. The flip changes the policies first, waits until every Cilium agent has them, and then changes this rule. If something fails, it puts the rule back before the policies.

| | A pod of the old epoch | A pod of the new epoch |
|---|---|---|
| before | has a path and a name: gets in | has neither |
| after the policies | has a name, but no path | has a path, but no name |
| after the rule | gets no new certificate | gets a name, and gets in |

In between, nobody gets in. So the order is safe, but the new pods have to wait. SPIRE followed about 8 seconds after the rule had changed (tried). A pod that has long been waiting for its name asks less and less often, but at least every 30 seconds. So it can take about 40 seconds. The flip does not wait for that.

What a service sees of a flip depends on the name:

| The name of an R4 pod says | After a flip |
|---|---|
| only the ring | A service cannot tell an old pod from a new one. It accepts the old certificate until that ends. |
| the epoch, whichever it is | Nothing in SPIRE has to change, but only a service that knows the live epoch is protected. |
| **the epoch, and only live ones get a name** | A service that knows the live epoch refuses a new connection with the old name at once. Any other accepts it for up to 5 minutes and a few seconds. |

A service learns the live epoch only from its own configuration, so someone has to change that with the flip. Where that is too much, it accepts both names and leaves the cut-off to the network policies and the lifetime.

## The SPIRE of the rings

[`spiffe/spire.yaml`](../spiffe/spire.yaml) installs it in the namespace `ring-spire`.

| Choice | Why |
|---|---|
| It is a SPIRE of its own, with its own trust domain, and its rules have the class `rings`. | The one that comes with Cilium serves only Cilium's own authentication, and is gone in Cilium 1.21. Any other SPIRE in the cluster ignores this class, and this one ignores all others. |
| It follows only rules of the kind `ClusterSPIFFEID`. | The signed files have no others. So nobody can give a pod a fixed name (`ClusterStaticEntry`) or let in the names of another SPIRE (`ClusterFederatedTrustDomain`). An entry made by hand on the server was gone after 7 seconds (tried). |
| It issues certificates only, no tokens. | A token works for whoever gets hold of it. |
| The server sees no pods but those of the rings. | So no rule can name any other. |
| An agent may only ask the kubelet for its list of pods (`nodes/pods`). | Cilium's chart gives its agents `nodes/proxy`, which also lets them run commands in every pod. |
| The server runs on a node of the control plane. | Whoever takes over the node of a ring pod must not get the key of the authority with it. |
| The key of the authority is only in memory, and there is one server. | Nobody finds it on a disk or in a backup. The price is under "What it does not stop". |
| The volume with the socket has to be read-only. | All pods of a node share the folder with the socket. The driver demands this, too. |

The storage rules let a pod in a ring name no storage itself, so `ring-pod-volume-guard` has one exception: a read-only volume of `csi.spiffe.io`. A cluster can have only one driver of that name. Where another SPIRE already brings it, the rings cannot have this one beside it.

## On Cilium 1.21

None of this needs Cilium's mutual authentication, which 1.21 no longer has. Tried with the preview 1.21.0-pre.5 on Kubernetes 1.37.0 and with the bundle's rules, less their field `authentication`: Cilium took all of them. R4 and R2 proved their names to each other, on one node and across two. A wrong name and no certificate were refused, and a pod of the old epoch got no connection.

So the certificates can stand alone. But they do not simply take the place of what is gone:

| | Cilium's authentication, until 1.20 | Certificates in the services |
|---|---|---|
| Who asks for proof | Cilium, wherever a rule demands it | only a service that does it itself |
| Who gives it | the agents of the two nodes, for each pair of identities | the pod, for each connection |
| Encrypts | no | yes |

The update to 1.21 does not have to wait for names, and names do not have to wait for the update. The plan in [docs/cilium-1.21.md](cilium-1.21.md) stays: first WireGuard between the nodes, then certificates on top, for services that need proof from each pod.

## What was considered

| Option | What stays open |
|---|---|
| the SPIRE that Cilium installs for its own mutual authentication, with rules for the rings | it is gone in Cilium 1.21; its agent has the broad right `nodes/proxy` |
| **a SPIRE of its own for the rings**, separate trust domain, as few rights as possible | more to run; the agent still reads the kubelet |
| Pod Certificates (`PodCertificateRequest`, in Kubernetes since 1.37), no SPIRE | the cluster must be 1.37 on the API server and every node; Kubernetes ships no signer, so one has to be written or found; the guard refuses `podCertificate` volumes outside R0 (not tried end to end) |
| the Delegated Identity or Broker API, one component gets many names | the delegate can act as every workload it may fetch; the Broker API is experimental in SPIRE 1.15 |

## What is proven and what is tested

| Statement | Where |
|---|---|
| The guard lets a pod in a ring name no storage itself, except for a read-only volume of `csi.spiffe.io`. | proven in Lean and with Z3 for the text in the manifest (`pod_volume_guard`), and compared with real API servers |
| Whatever goes wrong in a flip, the names stay on the epoch of R0 and R2, unless it says with exit code `26` that it could not confirm this. A site without names gets none. | proven in Lean for the model of the flip (`run_keeps_names_on_the_live_epoch`), and compared with the real script in every failure that the model tells apart |
| The manifests have either no rules for names or exactly the two of the bundle, on the epoch of the policies for R4. The live ones are as signed, and there are no others of the class `rings`. | `validate-cnp.sh` and the drift check, both with tests |
| Each ring pod gets a certificate that names its ring; in R4 only those of the live epoch, with the epoch. The server has an entry for each of these pods, bound to the agent on its node, and no others. | live test |
| Two rings prove their names to each other. A wrong name on either side and no name are refused. | live test |
| After a flip, the new epoch gets names and gets in, and the old one gets no new certificate and no connection. A flip whose names cannot be changed puts everything back. | live test |
| Changing a pod's `CiliumIdentity` to the other epoch gives it no certificate for that epoch. | tried by hand |

The Lean model knows on which epoch the names are, but nothing of SPIRE itself.

## What it does not stop

- **A held certificate until it ends.** There is no revocation, so a cut-off R4 pod can still prove its old name for up to 5 minutes. The network policies cut off its path, and with it any open connection.
- **Whoever controls the SPIRE of the rings.** That is whoever controls the node of the server, or may run commands, create pods or tokens, or change ConfigMaps in `ring-spire`. They can get every name. The flip compares the two rules with the signed ones, but not this deployment.
- **Whoever may change `ClusterSPIFFEID` objects.** They decide who gets which name. As with the network policies, nothing here limits that right. The drift check notices a change, but only when it runs.
- **Whoever may create pods in a ring.** Their pods get its name, as they get its path today.
- **Classical signatures.** The names are not post-quantum, even though the bundle's approvals are.
- **Whoever controls a node.** They run its SPIRE agent and can get the certificates of every pod on that node. The names are tied to the node, so not those of other nodes, but for the node itself the reach is full.
- **A service that does not check.** Identity is only as good as the check that the service makes. One that accepts any certificate, or none, is no safer.
- **The network gap itself.** A service that still trusts the network path alone is as open as before. This adds a check; it removes nothing.
- **An outage of the server.** SPIRE renews a certificate about halfway through its 5 minutes. With the server away, the first ones ran out after 3 minutes, and names were back everywhere two and a half minutes after it had returned (tried). After a short restart, they never ran out. But the server then has a new authority, which the agents accept only after a minute, one after the other. For 6 seconds, the pods of two nodes did not trust each other.

## Not tried yet

- Pod Certificates (`PodCertificateRequest`) as the in-tree way, without SPIRE.
- The release of Cilium 1.21. Only its preview was there to try.
- A real cluster of more than two nodes, and federation across clusters.
- More than one server, or a key of the authority that outlives a restart, for example in a hardware security module.
- A certificate signed with a post-quantum algorithm: SPIRE 1.15.3 does not offer one.
