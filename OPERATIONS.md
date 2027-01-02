# Operations

For everyone who signs, runs or prepares a cutover. All commands run in a checkout of this repository.

- For a cutover: [The Signed Record](#the-signed-record), [Sign as an Approver](#sign-as-an-approver), [Run a Flip](#run-a-flip), [Keep the Evidence of a Flip](#keep-the-evidence-of-a-flip)
- If something went wrong: [If R0 and R2 May Differ](#if-r0-and-r2-may-differ)
- For the cluster, before the first flip: [Encrypt Between the Nodes](#encrypt-between-the-nodes)
- For the rings: [Give a Ring Storage](#give-a-ring-storage), [Give the Rings Names](#give-the-rings-names), [Check Existing Pods and Secrets](#check-existing-pods-and-secrets)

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

The approvers sign everything except `quorum_signatures`, as compact JSON with sorted keys, in ASCII ([Sign as an Approver](#sign-as-an-approver) says how). This prints `manifests_sha384`:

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

**For each record**, use your own computer and your own copy of this bundle. Check it (see [Verify Bundle Integrity](README.md#1-verify-bundle-integrity)), and then make the changes of your site in its `manifests/`, such as the new epoch. This compares `attestation.yaml` and the artifacts with it:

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

## Run a Flip

The gate runs where `kubectl` reaches the cluster, and also needs `liboqs` with its Python package, PyYAML and `yq`. This checks a record and the manifests, and changes nothing in the cluster:

```bash
python3 scripts/cutover_gate.py --record attestation.yaml --artifacts-dir artifacts --pubkeys-dir pubkeys \
  --trusted-keys trusted_keys.json --state-file state.json --manifests-dir manifests
```

- **Before a flip,** start the R4 pods of the new epoch, and run `bash scripts/epoch-flip.sh check`. If no such pod is `Ready` or the cluster is not as in the manifests, the flip refuses to run, but its record is used up all the same.
- **For a flip, add `--execute`.** The gate then insists that the cluster accepts the manifests (`kubectl apply --dry-run=server`), uses up the `cutover_seq` of the record and starts `epoch-flip.sh`. The commands under [Keep the Evidence of a Flip](#keep-the-evidence-of-a-flip) also save what an evidence bundle needs.
- **The very first run needs `--init-state`.** It creates `state.json`, where the gate keeps the last `cutover_seq` that it has used up. Keep this file: only with it, the gate can refuse a record that has been used before.
- **The exit code** says which epoch is live now ([table](README.md#flip-exit-codes)).

Closing the terminal or Ctrl-C stops a flip only as long as nothing has been patched, with exit code `1`. If the gate itself ends that way, for example with `130`, the flip had not even begun. After the first patch, a flip runs to its end, and the gate waits for it. If a call of `kubectl` hangs then, Ctrl-\\ ends this call alone, and the flip treats that like any other failure.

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

**Whoever checks** does not need the cluster or the gate: see [Verify an Evidence Chain](EVIDENCE.md#verify-an-evidence-chain).

## Encrypt Between the Nodes

The network policies say who may talk to whom, not who can read along on the way. WireGuard encrypts what pods on two nodes send each other, and in Cilium's strict mode, nothing between them travels without it. Every flip asks each Cilium agent whether this is on, and refuses to run if it is not. [Honest Limits](LIMITS.md#network) says what it does not cover.

1. The kernel of every node needs WireGuard (Linux has it since version 5.6), and the nodes have to reach each other on UDP port 51871. This has to print `yes` for each node. After step 3, a node without WireGuard is cut off from all others, because its agent cannot start any more.

   ```bash
   for agent in $(kubectl -n kube-system get pods -l k8s-app=cilium -o name); do
     kubectl -n kube-system exec "$agent" -c cilium-agent -- \
       sh -c 'echo "$(hostname): $(unshare -n ip link add test type wireguard && echo yes)"'
   done
   ```

2. Step 3 needs one range that covers the IPv4 addresses of all pods. This prints the range of each node. If there is none, the pods get addresses from the network of the nodes, so take the range of that.

   ```bash
   kubectl get ciliumnodes -o jsonpath='{range .items[*]}{.spec.ipam.podCIDRs}{"\n"}{end}'
   ```

3. Turn it on, with your version of Cilium and your range, here `10.244.0.0/16`, and restart all agents at once. All other settings of Cilium stay as they are. If you install it with Helm, set the same values there.

   ```bash
   cilium upgrade --version 1.20.6 --set encryption.enabled=true --set encryption.type=wireguard \
     --set encryption.strictMode.ingress.enabled=true --set encryption.strictMode.egress.enabled=true \
     --set encryption.strictMode.egress.cidr=10.244.0.0/16 --set encryption.strictMode.egress.allowRemoteNodeIdentities=true &&
     kubectl -n kube-system delete pods -l k8s-app=cilium &&
     kubectl -n kube-system rollout status daemonset/cilium
   ```

   Choose a quiet hour. A node that encrypts already and one that does not yet cannot reach each other, and that concerns all pods of the cluster. This is why the agents should not restart one after the other. In trials with two nodes, ordinary pods were cut off for 2 to 6 seconds, and the rings for about 15, because nobody can prove an identity until the agents are back.

4. `bash scripts/epoch-flip.sh check`. If it names something, this is the way on:

   | It says | What to do |
   |---|---|
   | agents without WireGuard in strict mode | restart them; if it still says so, their settings or their logs show why |
   | pods outside the range that has to be encrypted | repeat step 3 with a range that covers them |
   | agents that encrypt for other keys than those of the other agents | a `CiliumNode` object has a key that no agent has; if its node no longer exists, delete this object |

The same commands with `enabled=false` in all three places turn it off again, for example if a node is cut off. Until it is back on, no flip runs.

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

The network policies go by a copy of a pod's labels that Cilium keeps, and whoever controls a node can change this copy (see [Honest Limits](LIMITS.md)). Names are a second lock on top of them: each ring pod gets a short-lived certificate that says which ring it is in, and a service checks it before it answers. This is optional, and it helps only the services that check. [`docs/spiffe-identity.md`](docs/spiffe-identity.md) says how it works and what it does not stop.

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
