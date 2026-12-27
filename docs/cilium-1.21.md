# Before the update to Cilium 1.21

As of 25 December 2026. The rules between the rings demand Cilium's mutual authentication (`authentication: {mode: required}`), and Cilium 1.21 no longer has it. This page says how long Cilium 1.20 will do, what breaks after that and what can take its place. Nothing is decided yet.

**In short:** stay on Cilium 1.20 (1.20.5 or later) for now. Before the end of June 2027, turn on WireGuard encryption in strict mode while the authentication still works, let the flip check it, and only then drop the authentication and update.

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
| **WireGuard, strict mode** ([documentation](https://github.com/cilium/cilium/blob/v1.20.6/Documentation/security/network/encryption.rst)) | keep working | each node, not each pod | between nodes | part of 1.20 and of the preview of 1.21 |
| **ztunnel**, which Cilium suggests ([documentation](https://github.com/cilium/cilium/blob/v1.21.0-pre.5/Documentation/security/network/encryption-ztunnel.rst)) | rules on ports do not work: Cilium sees only port 15008 and [sends ztunnel no rules](https://github.com/cilium/cilium/blob/v1.21.0-pre.5/pkg/ztunnel/xds/stream_processor.go) | each pod, by its service account; `ring` and `epoch` are not part of it | only TCP | beta; its built-in CA is only for tests |
| **Istio** ([documentation](https://github.com/cilium/cilium/blob/v1.21.0-pre.5/Documentation/network/servicemesh/istio.rst)) | without sidecars as with ztunnel, so Istio would have to enforce them; with sidecars, every pod needs a service account token, which the guard refuses in R1-R4 | each pod, by its service account | yes | a second system to run and to check |
| **Certificates in the applications**, issued by SPIRE ([design](spiffe-identity.md)) | keep working | each pod, for every connection | yes | tried with the preview of 1.21; every application has to do it, and nothing here could check it |

In strict mode, a node drops traffic from other nodes' pods that did not come through the tunnel. Its limits: each node publishes its key in its `CiliumNode` object, so whoever may change these objects can add a key; strict mode covers only network interfaces that Cilium manages and, for outgoing traffic, only IPv4. WireGuard's key exchange is not post-quantum.

## Recommendation

1. **On 1.20:** turn on WireGuard with strict mode next to the authentication. Then nothing is given up while it is being tested. The flip asks every agent whether it is on, as it does with SPIRE today.
2. **After that:** a release that drops `authentication` and supports 1.21. What gets lost is SPIRE's certificate for each identity. What is gained is encryption, and node keys that count for every packet.
3. Whoever needs proof for each pod adds [certificates in the applications](spiffe-identity.md). That does not depend on the version of Cilium: the same set-up worked with 1.20.6 and with 1.21.0-pre.5.

Not tried yet: step 1. The machine that the rest was tried on has no WireGuard in its kernel. A live test has to show that all rules between the rings still work with strict mode, and that the flip notices when it is off.

**Look again** when 1.21.0 is out, and by the end of April 2027 at the latest: is ztunnel still beta, and do rules on ports work with it by then?
