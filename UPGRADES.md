# Upgrades

Start with the version that you run now. Its section says which others follow.

## Upgrade from v13.0.0

The manifests stay as they are. The flip of v14.0.0 refuses to run unless Cilium encrypts between the nodes with WireGuard in strict mode.

1. Turn that on while the earlier version is still in place, so that an urgent flip does not have to wait for it: [Encrypt Between the Nodes](OPERATIONS.md#encrypt-between-the-nodes). The flips of v12.7.0 and v13.0.0 run with it, too.
2. `bash scripts/epoch-flip.sh check`, with the script of v14.0.0.
3. Sign new records, with the `scripts_sha384` of this version.

## Upgrade from v12.7.0

Do step 1 from v13.0.0 first, then these steps.

v13.0.0 covers storage. The guard refuses new claims in the rings unless their storage class is listed, and pods there that name storage themselves. The flip refuses to run while a ring has a volume that no listed class can have made.

1. Move the data of the rings first, while v12.7.0 is still in place, so that an urgent flip does not have to wait for it. This lists all volumes of the rings. [`docs/storage-policy.md`](docs/storage-policy.md#moving-an-old-volume) says which of them have to go and how to move one.

   ```bash
   kubectl get pv -o custom-columns='VOLUME:.metadata.name,RING:.spec.claimRef.namespace,CLAIM:.spec.claimRef.name,CLASS:.spec.storageClassName,DRIVER:.spec.csi.driver,OPTIONS:.spec.mountOptions' | grep -E '^VOLUME|ring[0-4]-'
   ```

2. Put the storage classes that the rings need into the new manifests (see [Give a Ring Storage](OPERATIONS.md#give-a-ring-storage)).
3. Change the workloads whose pods name storage themselves, for example with a `csi` or, in R0, an `nfs` volume. [Check Existing Pods and Secrets](OPERATIONS.md#check-existing-pods-and-secrets) shows how to find them.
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

1. Use Cilium 1.20.5 or a later 1.20. In 1.20.2 to 1.20.4, a running pod can lose all its rules for good if a Cilium agent restarts while any policy in the cluster changes ([cilium#49091](https://github.com/cilium/cilium/pull/49091)). Neither Cilium nor the scripts of v12.4.0 report that. Cilium 1.21 refuses the rules of this bundle (see [Honest Limits](LIMITS.md)). After the update, check which version the agents run, because `helm upgrade --reuse-values` keeps the old one: `kubectl -n kube-system get ds cilium -o jsonpath='{.spec.template.spec.containers[0].image}'`
2. Give every image of the workloads in the rings by its digest, as in `name:tag@sha256:...`, also for init containers and for images that are mounted as volumes. The new guard refuses new pods with any other image. This prints the images that the containers in the rings run now, with their digests. Check that they are the ones you want before you copy them.

   ```bash
   kubectl get pods -A -l ring -o yaml \
     | yq '.items[].status | (.containerStatuses[], .initContainerStatuses[]) | .image + " " + .imageID' | sort -u
   ```

3. `kubectl apply -f manifests/admission-ring-guard.yaml`. Until this is done, `epoch-flip.sh` refuses to run, because the cluster differs from the manifests. From then on, `kubectl debug` in the rings needs an image with a digest, too, and nobody can change the labels `ring` and `epoch` of a pod: another epoch needs a new pod. v12.4.0 did not stop whoever may write to a pod, or only to its `pods/status`, from moving one that a flip had cut off to the live epoch.
4. `bash scripts/epoch-flip.sh check`. If it names pods without rules, `kubectl -n kube-system rollout restart ds/cilium` gives them back; with Cilium 1.20.2 to 1.20.4, only while no policy changes. It also refuses rules from a Kubernetes `ClusterNetworkPolicy`, which Cilium applies if `k8sClusterNetworkPolicy.enabled` is set: they can overrule those of the rings, and v12.4.0 did not look for them.
5. Add `schemaVersion: 1` to every new record (see [The Signed Record](OPERATIONS.md#the-signed-record)). The gate refuses records without it.

## Upgrade from v12.3.0

Do these steps first, then those from v12.4.0.

1. In R1-R4, every pod now needs the settings below, or Kubernetes refuses it the next time it is created. It also refuses some types of volumes there, such as `nfs`. Change the workloads first. [Check Existing Pods and Secrets](OPERATIONS.md#check-existing-pods-and-secrets) shows how to find running pods that lack something; a `CronJob` or a workload scaled to zero has no pod to find.

   ```yaml
   spec:
     automountServiceAccountToken: false
     securityContext: { runAsNonRoot: true, seccompProfile: { type: RuntimeDefault } }
     containers:            # the same for initContainers
       - securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
   ```

2. `kubectl apply -f manifests/namespaces.yaml -f manifests/admission-ring-guard.yaml`. Until this is done, `epoch-flip.sh` refuses to run, because the cluster differs from the manifests.
3. Delete the old service account token `Secrets` in R1-R4 once nothing uses them any more.
4. The gate refuses records without the new signed field `scripts_sha384`. This prints it for the scripts in a copy of this repository; each approver should use a copy that they have checked themselves (see [Verify Bundle Integrity](README.md#1-verify-bundle-integrity)).

   ```bash
   (cd scripts && echo "scripts_sha384:" && sha384sum cutover_gate.py epoch-flip.sh validate-cnp.sh | awk '{ print "  " $2 ": " $1 }')
   ```

5. On pods in R1-R4, `kubectl debug` now needs `--profile=restricted`. Its other profiles are refused there.
