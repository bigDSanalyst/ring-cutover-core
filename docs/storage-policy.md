# Design: storage for the rings

As of 27 December 2026. Part of the bundle since v13.0.0. How to list a storage class is under [Give a Ring Storage](../OPERATIONS.md#give-a-ring-storage).

The network policies do not cover volumes, and until v12.7.0 a `PersistentVolume` could give a ring pod the files of its node. This page says which storage a ring may have, how the rules enforce that, what they break and what is proven about them.

**In short:** a ring gets only volumes that were made for it, by the account of its CSI driver. There are three rules, one for each kind of object:

1. **Pods:** a pod in a ring names no storage itself, only claims.
2. **Claims:** a claim in a ring gets a new, empty volume of a storage class that the signed files list for this ring, or nothing.
3. **Volumes:** a volume for a ring is made only by the account that is listed for its class, stays in this ring and keeps its mount options. What this account makes with the class of a ring is for this ring only.

The bundle itself needs no persistent storage. As long as nothing is listed, no ring gets any.

## What was open before

Tried with the guard of v12.7.0 in `kind` clusters with Kubernetes 1.34.11 and 1.37.0:

| What happens | Who can cause it |
|---|---|
| A ring pod has files of its node, through a volume of the type `hostPath` or `local`. | whoever may create `PersistentVolumes` |
| The node connects to a server that the network policies keep the pod from, through a volume of the type `nfs` or of the driver `nfs.csi.k8s.io`. | the same. In R0 also whoever may create pods, and in every ring if the driver accepts a server from the pod. `nfs.csi.k8s.io` does once that is switched on. For `smb.csi.k8s.io` it is [on by default](https://github.com/kubernetes-csi/csi-driver-smb/blob/v1.20.4/deploy/csi-smb-driver.yaml) (not tried). |
| R1 reads a file of R4, through a second volume that points at the storage of the first. | whoever may create `PersistentVolumes` |
| The same, through a snapshot. | whoever may create `VolumeSnapshotContents`, and a snapshot and a claim in R1 |

The access mode does not matter. A volume belongs to one claim in one namespace, so two rings always need two volumes to share something, and in the third row both had `ReadWriteOnce`. To forbid `ReadWriteMany` would not close this.

The right to create `PersistentVolumes` is not rare: the provisioner that CSI drivers usually come with [has it](https://github.com/kubernetes-csi/external-provisioner/blob/v6.4.1/deploy/kubernetes/rbac.yaml).

## What is in, what is out

| | In | Out |
|---|---|---|
| **Pods** | `emptyDir`, `configMap`, `secret`, `downwardAPI`, `projected` and `image`, which name no storage; `persistentVolumeClaim` and `ephemeral`, which lead to a claim | everything else, because the pod would name the storage: `csi`, `nfs`, `iscsi`, `hostPath` and so on, and any type that a later Kubernetes adds. The level `restricted` refuses most of them in R1-R4 already, but not `csi`. |
| **Claims** | new and empty, of a class that is listed for this ring | another class or none; a snapshot, another claim or anything else as the source; a `VolumeAttributesClass` |
| **`PersistentVolumes`** | of the type `csi`, with the class and driver of an entry for this ring, and made by the account of that entry | all others, whoever makes them: `hostPath`, `local`, `nfs`, `iscsi` and so on, and `csi` volumes made by hand |

An entry has four parts: ring, storage class, driver, and the account of the driver's provisioner. The entries stand in the rules themselves, so they are signed with them.

| Driver | |
|---|---|
| any driver that makes each volume itself, if the class names a share or pool and credentials that only this ring has | can be listed |
| `nfs.csi.k8s.io`, `smb.csi.k8s.io` | can be listed in that way, but never in a pod, which would name the server |
| `iscsi.csi.k8s.io` | out: it makes no volumes itself (from its source code), so all of them would be made by hand |
| `hostpath.csi.k8s.io` | a [demo driver for tests](https://github.com/kubernetes-csi/csi-driver-host-path/blob/v1.19.0/README.md). It gave no other files of the node (tried with the handle `../etc`), so it is not the gap that its name suggests. The trials here list it, a real cluster should not. |
| `csi.spiffe.io` | exists only in pods and takes nothing from them. The rule for pods lets it in, read-only, for the [names of the rings](spiffe-identity.md). |
| `secrets-store.csi.k8s.io` | out for now: the pod names a `SecretProviderClass` of its namespace, and that can name a server (`vaultAddress`, for example) |
| `rancher.io/local-path`, the default of `kind` and [K3s](https://docs.k3s.io/add-ons/storage) | out, even if its class were listed: it makes `hostPath` volumes |

## How `volumeAttributes` is bounded

The driver, the handle and these attributes say which storage a `csi` volume is, for example `server` and `share` for NFS. Every driver has its own attributes, so a rule that compares them would have to know them all. The rule goes by who wrote them instead: only the listed account, which takes them from the storage class, and the class is one of the signed files. After that, Kubernetes itself lets nobody change them (tried on 1.34.11 and 1.38.0).

Two things can still change, so each has a rule of its own:

- **The mount options of a volume.** With `ip=192.0.2.1` among them, `mount.cifs` goes to that server instead of the one in the attributes (tried without a real mount), and a driver does get options that someone has changed (tried). A volume of a ring keeps the options that it was made with.
- **The `volumeAttributesClassName` of a claim.** With it, a driver [changes a volume that is there](https://kubernetes.io/docs/concepts/storage/volume-attributes-classes/), and what it can change is up to the driver. A claim in a ring cannot choose one.

## How sharing between rings is closed

- Only the listed account can make a volume for a ring. Nobody can hand an existing volume to a ring, or a volume of a ring to another namespace.
- Each class belongs to one ring. The validator checks that. If a claim outside the rings names the class, its volume is refused, too.
- A claim starts empty. A rule about snapshots alone would not do: whoever could write the status of a `VolumeSnapshotContent` still got a file of R4 into R1 (tried).
- **No rule can see** whether two classes lead to the same place. With `subDir: shared`, the NFS driver gave two rings volumes with different handles and the same directory (tried with the driver's own code). So whoever signs the classes has to make sure that each ring has its own share or pool.

## Volumes that are there already

- The rules cut nothing off. Pods keep their volumes, and new pods on the same claims still start (tried).
- So the drift check looks: it lists each volume of a ring that fits no entry or has other mount options than its class, and the flip refuses to run until there is none.
- It cannot see who made a volume, because the object does not say so. One that was made by hand with a listed class and driver looks right. So whoever brings in the rules has to go through the volumes of the rings once.
- The rule for pods could refuse old volumes, too. It cannot follow a name from the pod to the claim and on to the volume. But its binding can hand it every `PersistentVolume` as a parameter (`paramKind`, and a `paramRef` with an empty `selector`), and Kubernetes then [evaluates the rule once for each](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/#parameter-selector). The rule compares the volume's `claimRef` with the claims of the pod (tried). With 1005 volumes that took 257 ms per pod on 1.34.11 and 35 ms on 1.38.0. As the flip refuses, it is not needed.

## Moving an old volume

Tried on both clusters with a Deployment on a `hostPath` volume made by hand and a StatefulSet on the default class of `kind`. Both kept their data. The first one moved before the rules came, the second one after.

**Move everything before v13.0.0 is installed.** From then on, the flip refuses until the last old volume is gone, so an urgent flip would have to wait.

1. **Find the old volumes.** This lists all volumes of the rings:

   ```bash
   kubectl get pv --show-managed-fields -o custom-columns='VOLUME:.metadata.name,RING:.spec.claimRef.namespace,CLAIM:.spec.claimRef.name,CLASS:.spec.storageClassName,DRIVER:.spec.csi.driver,OPTIONS:.spec.mountOptions,WRITTEN WITH:.metadata.managedFields[*].manager' | grep -E '^VOLUME|ring[0-4]-'
   ```

   An old one has a class that will not be listed, or no driver. If neither is the case, it can still be made by hand. A hint is `kubectl-create` or the like instead of `csi-provisioner` in the last column. It is only a hint, because whoever makes a volume can write any name there (tried). Only the audit log of the API server names the account.
2. **Create the storage class, as it will stand in the signed files, and the new claim**, at least as large as the old one. The new volume has to be there before the old one goes. Otherwise the data needs a stop outside the ring.
3. **Stop the pods that use the old volume** (`kubectl scale --replicas=0`), so that nothing changes during the copy.
4. **Copy inside the ring** with the pod below. It has to run as the user of the workload, and if the old volume is a directory of a node, on that node.
5. **Point the workload at the new claim** and start it. A StatefulSet cannot change its `volumeClaimTemplates`. Delete it and create it again with another name in the template: with `data2`, the StatefulSet `db` takes the claim `data2-db-0`.
6. **Check the data. Then delete the old claim and the old volume.** With the policy `Delete`, the data goes with the claim. With `Retain`, it stays on the storage and has to be wiped there (tried: the files were still on the node).
7. **Flip.** `epoch-flip.sh check` will show whether an old volume is left.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: move-web-data
  namespace: ring1-store-ot
  labels: {ring: r1-store-ot}
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext:  # the user and group of the workload
    runAsNonRoot: true
    runAsUser: 65534
    fsGroup: 2000
    seccompProfile: {type: RuntimeDefault}
  containers:
  - name: copy
    image: docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
    command: [sh, -c, 'find /old -mindepth 1 -maxdepth 1 -exec cp -a {} /new/ \; && diff -r /old /new && echo same']
    volumeMounts:
    - {name: old, mountPath: /old, readOnly: true}
    - {name: new, mountPath: /new}
    securityContext:
      allowPrivilegeEscalation: false
      capabilities: {drop: [ALL]}
  volumes:
  - {name: old, persistentVolumeClaim: {claimName: web-data}}
  - {name: new, persistentVolumeClaim: {claimName: web-data-2}}
```

## What breaks

- **A claim without a class, or of the cluster's default class**, is refused, unless that class is listed.
- **Volumes made by hand** ("static provisioning"), for example for a share that has been there for years, are refused for administrators, too.
- **Restoring a snapshot and copying a claim** do not work in a ring. A backup has to go into an empty volume. Taking snapshots works.
- **Classes with an old name** such as `kubernetes.io/aws-ebs` do not work, because the provisioner then writes a volume of the old type (from its source code). The class has to name the CSI driver.
- **A wrong account in an entry** is hard to notice: the driver makes the storage, but nobody can save the volume, and the claim waits without giving a reason. The refusal is only in the log of the provisioner. So it names the account that asked. In a trial, that showed at once that a provisioner ran as the administrator. With the right account in the entry, the volume came within seconds.
- **A claim outside the rings with the class of a ring** waits in the same way, for good.
- **A volume that was kept** (`Retain`) goes back only to its own ring, and only if `uid` and `resourceVersion` alone are taken out of its `claimRef`.
- **A volume that belongs to nobody but has the class of a ring** holds up new claims of this ring until someone deletes it. Anyone who may create `PersistentVolumes` can do that.

Tried and still working: volumes made at once or when the pod comes, `ephemeral` volumes, more space, deleting, and everything outside the rings.

## Options

| Option | What stays open |
|---|---|
| only volumes of the type `csi` | a server in `volumeAttributes`, and a second volume on the storage of another ring |
| only listed drivers | the same, with these drivers |
| compare handles and attributes with those of all other volumes | different handles can be the same directory, and each driver names its server differently |
| **go by who made the volume** | what the driver and its class do (see below) |

## What v13.0.0 does

1. **It goes by who made the volume.** It lists nothing. A site that needs storage adds its classes and entries and signs them. The validator reads the entries from the rule about volumes, derives both rules that depend on them and compares.
2. **The storage classes** are signed files, and the drift check compares them like the network policies. Kubernetes keeps the parameters of a class, but not its mount options, and whoever may delete a class can make another one under the same name. So a class never changes: a site that needs other parameters or options adds a class with a new name. The validator refuses a class without an entry or for two rings, and any `${...}` in its parameters, with which a claim can choose the name of a secret, for example (`${pvc.annotations['x']}`).
3. **No exceptions for single old volumes.** A volume on a list of exceptions would be trusted because someone wrote its name down, not because of who made it. The list would also need its own place in the signed files, the drift check and the proofs. A site has to move its data before the first flip with v13 instead.

## What is proven

The three policies have five expressions, so the guard has grown from nine to fourteen.

| Statement | Lean theorem |
|---|---|
| **Each text decides as the model does.** For claims and volumes, this holds for every list of entries, not only for the one in the file. | `pod_volume_guard`, `claim_guard`, `claim_guard_of_site`, `volume_guard`, `volume_guard_of_site` |
| **Whatever anyone writes, in any order: each volume of a ring was made for this ring by the listed account, with the listed class and driver, and still has the mount options that it was made with.** The only others are those from before. | `rings_get_only_listed_volumes` |
| As long as nothing is listed, no ring gets a new volume. | `no_entry_no_new_volume` |
| What a listed account makes with the listed class and driver is for the ring of this entry. | `listed_volume_is_for_its_ring` |

Google's CEL verifier proves the meaning of the five expressions as well, as shipped and for an example with three entries. Three things need tests instead:

- Kubernetes keeps the driver, the handle and the attributes of a volume.
- The volumes from before fit an entry. That is what the drift check is for.
- No class is listed for two rings. That is up to the validator.

One trap: Kubernetes never keeps an empty list of mount options, and on such a list the text and its meaning differ. Z3 found that.

## What it does not stop

- **Whoever can act as the listed account**, for example by creating pods in its namespace. That namespace has to be as well protected as the rings. The driver's other accounts count as well: the node takes from the status of a `VolumeAttachment` how to reach a volume.
- **What a driver does.** The rules see which driver, class and account it was. They do not see where the data ends up, or whether the driver wipes the space of a deleted volume before another ring gets it.
- **Whoever may delete volumes**, also those of a ring.
- **Claims outside the rings that name the class of a ring.** They get no volume, but the driver makes its storage first, in the share or pool of the ring, and it stays there when the claim is gone (tried). In the other namespaces, a `ResourceQuota` with `ring1.storageclass.storage.k8s.io/persistentvolumeclaims: "0"` refuses such claims, here for the class `ring1` (tried).
- **Volumes outside the rings.** Whoever may create `PersistentVolumes` can make one for another namespace that points at the storage of a ring. Only the storage system can refuse that, with credentials for each ring.
- **Whoever may change the rules or the storage classes**, as with the guard today. The [lock](static-admission.md) could cover both.
- **Credentials for enlarging a volume.** Whoever may change volumes can add them if there are none (`controllerExpandSecretRef`).
- **Drivers for devices.** They can also mount files of a node into a container. This page does not cover them.
- **Images.** The node also connects to the registry that a pod names.

## What has been tried

- Real API servers of Kubernetes 1.34.11 and 1.38.0 decide about random claims and volumes as the model does (`tests/test_apiserver.py`).
- The live test runs with the CSI test driver `hostpath.csi.k8s.io` and its provisioner on Kubernetes 1.34.11, 1.36.4 and 1.37.0. The default class of `kind` is refused, and a listed class works.
- Not tried: a real storage system with credentials for each ring, and managed clusters, where the provisioner may run outside the cluster and under another kind of name.
