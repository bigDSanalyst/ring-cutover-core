# Before the update to Cilium 1.21

As of 2 January 2027. The rules between the rings demand Cilium's mutual authentication (`authentication: {mode: required}`), and Cilium 1.21 no longer has it. This page says how long Cilium 1.20 will do, what breaks after that and what can take its place. The first step, encryption between the nodes, is part of the bundle since v14.0.0. The second is not decided yet.

**In short:** stay on Cilium 1.20 (1.20.5 or later) for now, with [WireGuard encryption](../OPERATIONS.md#encrypt-between-the-nodes) next to the authentication. Before the end of June 2027, a later version of this bundle has to drop the authentication. Only then can Cilium be updated.

## Until when

| When | What |
|---|---|
| 29 July 2026 | Cilium 1.20.0 comes out. The authentication is [deprecated](https://github.com/cilium/cilium/blob/v1.20.6/Documentation/network/servicemesh/mutual-authentication/mutual-authentication.rst). |
| 2 December 2026 | Preview 1.21.0-pre.5. The authentication is [gone](https://github.com/cilium/cilium/pull/50299). |
| about February 2027 | Cilium 1.21, going by its [cadence of about six months](https://github.com/cilium/cilium/blob/v1.20.6/Documentation/contributing/release/organization.rst). |
| **28 June 2027** | Support for [Kubernetes 1.36](https://kubernetes.io/releases/1.36/) ends. It is the newest version that Cilium [tests 1.20 with](https://github.com/cilium/cilium/blob/v1.20.6/Documentation/network/kubernetes/compatibility.rst), and Cilium usually adds none to a version that is out. |
| 28 October 2027 | Support for [Kubernetes 1.37](https://kubernetes.io/releases/1.37/) ends, the newest version that the live test here runs Cilium 1.20 on. |
| about February 2028 | Cilium 1.23 ends the support for 1.20, because only the last three minor versions get fixes. |

So it is Kubernetes that sets the date, not Cilium.

## What breaks

Tried with 1.21.0-pre.5 in a `kind` cluster:

- It refuses to create or change the rules between the rings.
- Rules from before the update still decide who may talk to whom, but nobody has to prove an identity any more, and nothing reports that.
- The flip notices and refuses to run.

What has to change here: the 14 rules in `manifests/`, `validate-cnp.sh` (it demands the field), `auth` in `formal/RingCutover/PolicyGraph.lean`, the question about SPIRE in `epoch-flip.sh`, and the live test.

## What the authentication does today

The Cilium agents of two nodes show each other a certificate from SPIRE for each pair of identities, that is, for each pair of label sets including `ring` and `epoch`. It is less than it sounds:

- Nothing is encrypted. Cilium's documentation lists a handshake for each connection and a penetration test of the model as still to do.
- Every agent can get the certificates of [all identities](https://github.com/cilium/cilium/blob/v1.20.6/operator/auth/spire/client.go), so it does not help against whoever controls a node.

## What can take its place

| Option | Rules on ports and epoch | Who proves an identity | Encrypts | State |
|---|---|---|---|---|
| **WireGuard, strict mode** ([documentation](https://github.com/cilium/cilium/blob/v1.20.6/Documentation/security/network/encryption.rst)) | keep working | each node, not each pod | between nodes | part of 1.20 and of the preview of 1.21; every flip checks it since v14.0.0 |
| **IPsec** ([documentation](https://github.com/cilium/cilium/blob/v1.20.6/Documentation/security/network/encryption-ipsec.rst)) | should keep working (not tried) | nobody: all nodes derive their keys from one `Secret` | between nodes, with AES: unlike WireGuard's algorithms, one of the ISM and, with keys of 256 bits, of CNSA 2.0 | part of 1.20 and of the preview of 1.21, but without strict mode for what arrives |
| **ztunnel**, which Cilium suggests ([documentation](https://github.com/cilium/cilium/blob/v1.21.0-pre.5/Documentation/security/network/encryption-ztunnel.rst)) | rules on ports do not work: Cilium sees only port 15008 and [sends ztunnel no rules](https://github.com/cilium/cilium/blob/v1.21.0-pre.5/pkg/ztunnel/xds/stream_processor.go) | each pod, by its service account; `ring` and `epoch` are not part of it | only TCP | beta; its built-in CA is only for tests |
| **Istio** ([documentation](https://github.com/cilium/cilium/blob/v1.21.0-pre.5/Documentation/network/servicemesh/istio.rst)) | without sidecars as with ztunnel, so Istio would have to enforce them; with sidecars, every pod needs a service account token, which the guard refuses in R1-R4 | each pod, by its service account | yes | a second system to run and to check |
| **Certificates in the applications**, issued by SPIRE ([design](spiffe-identity.md)) | keep working | each pod, for every connection | yes | tried with the preview of 1.21; every application has to do it, and nothing here could check it |

In strict mode, a node drops what other nodes' pods send to its own outside of the tunnel. What its own pods send to them does not even leave it that way, but this goes only for IPv4. [Honest Limits](../LIMITS.md#network) says what this does not cover.

## What was tried with WireGuard

With Cilium 1.20.6 and the bundle's rules, in `kind` clusters with two nodes. The machine for these trials has no WireGuard in its kernel, so a program outside of it did the work ([wireguard-go](https://git.zx2c4.com/wireguard-go/about/)). The live test in CI uses the kernel's.

- **The rules between the rings work as before.** 48 connections, allowed ones and others, on one node and between two: each went through or not as the rules say.
- **Nobody between the nodes can read along.** With WireGuard, neither the text that the pods sent nor the names that they looked up could be found there. Without it, both could.
- **Nodes with and without WireGuard do not reach each other.** As long as only one had it, no pod reached the other node. So all agents have to restart at the same time. On a node that has no WireGuard, the agent does not start at all.
- **The agents take any key that a `CiliumNode` object names.** An object for a node that has no agent became a peer of every node within two seconds. The flip notices that, and refuses to run.

## Recommendation

1. **On 1.20, part of v14.0.0:** WireGuard with strict mode next to the authentication. So nothing is given up while it proves itself. Every flip asks every agent whether it is on, as it does with SPIRE.
2. **After that:** a release that drops `authentication` and supports 1.21. What gets lost is SPIRE's certificate for each identity. What is gained is encryption, and node keys that count for every packet.
3. Whoever needs proof for each pod adds [certificates in the applications](spiffe-identity.md). That does not depend on the version of Cilium: the same set-up worked with 1.20.6 and with 1.21.0-pre.5.

**Look again** when 1.21.0 is out, and by the end of April 2027 at the latest: is ztunnel still beta, and do rules on ports work with it by then?
