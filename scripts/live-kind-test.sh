#!/usr/bin/env bash
# live-kind-test.sh -- Live cluster integration harness for v12.
# Requires: docker, kind, kubectl, yq, cilium CLI. NODE_IMAGE picks the version of Kubernetes (kindest/node:...).
# Flips the remaining [LOOK] items to [run]:
#   1. kubectl apply --dry-run=server against real Cilium CRDs
#   2. Pod Security levels baseline (R0) and restricted (R1-R4) and, each on its own, the policies of the admission
#      guard (spoofing, relabelling, tokens, certificates, node access, hostPort, capabilities, images, token Secrets,
#      volumes) in all 5 rings
#   3. Live datapath & L7 DNS canary (NEW_EPOCH allowed and authenticated, OLD_EPOCH / R4->R1 / unlabeled / external DNS /
#      internet dropped, nothing readable on the network between the nodes once WireGuard is on)
#   4. epoch-flip.sh live cilium-dbg revision barrier + post-flip traffic inversion + refusal while Cilium does not encrypt or
#      does not enforce the rules of a ring pod, also after a restart of the agents during policy changes, or while a ring has
#      an old volume
#   5. Storage for one ring from a real CSI driver, once its storage class is listed, and a flip with it
#   6. Names for the ring pods from a SPIRE of their own, services that check them, and a flip with them
set -euo pipefail

wait_tcp_allow() {
  local ns="$1" pod="$2" host="$3" port="$4"
  for i in $(seq 1 15); do
    if kubectl -n "$ns" exec "$pod" -- nc -zv -w 2 "$host" "$port" >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  echo "FAIL: $ns/$pod could not reach $host:$port after 15 attempts (SPIRE auth?)" >&2
  kubectl -n "$ns" exec "$pod" -- nc -zv -w 3 "$host" "$port" >&2 || true
  return 1
}
CLUSTER="${CLUSTER:-ring-confinement-test}"
# With its digest, because the guard refuses any image without one.
BUSYBOX=busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
trap 'kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true' EXIT

echo "[1/9] Creating kind cluster ($CLUSTER) without default CNI..."
kind create cluster --name "$CLUSTER" ${NODE_IMAGE:+--image "$NODE_IMAGE"} --config - <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
nodes:
  - role: control-plane
  - role: worker
EOF
kubectl version

echo "[2/9] Installing Cilium with SPIRE mutual authentication..."
if ! cilium install --version 1.20.6 \
  --set authentication.enabled=true \
  --set authentication.mutual.spire.enabled=true \
  --set authentication.mutual.spire.install.enabled=true \
  --set authentication.mutual.spire.install.server.dataStorage.enabled=false \
  --set authentication.mutual.spire.install.server.securityContext.runAsUser=0 \
  --set authentication.mutual.spire.install.server.securityContext.runAsNonRoot=false \
  --wait --wait-duration 4m; then
  echo "--- DIAGNOSTICS: spire-server-0 logs ---" >&2
  kubectl -n cilium-spire logs spire-server-0 -c spire-server >&2 || true
  kubectl -n kube-system get pods >&2 || true
  exit 1
fi

echo "[3/9] Creating ring namespaces & running validate-cnp.sh with live server dry-run..."
kubectl apply -f manifests/namespaces.yaml
bash scripts/validate-cnp.sh --require-cluster manifests

echo "[4/9] Applying namespaces, ValidatingAdmissionPolicies, and ring policies..."
kubectl apply -f manifests/namespaces.yaml
# A token Secret, a pod and a volume from before the guard: step 5 checks what can still be done with them. The volume is a
# folder of a node.
kubectl -n ring3-pii wait --for=create serviceaccount/default --timeout=60s
kubectl create -f - <<'EOF'
apiVersion: v1
kind: Secret
metadata: { name: old-token, namespace: ring3-pii, annotations: { kubernetes.io/service-account.name: default } }
type: kubernetes.io/service-account-token
---
apiVersion: v1
kind: Pod
metadata: { name: old-pod, namespace: ring3-pii, labels: { ring: r3-pii } }
spec:
  automountServiceAccountToken: false
  securityContext: { runAsNonRoot: true, runAsUser: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: c
      image: busybox:1.36
      command: ["sleep", "3600"]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
---
apiVersion: v1
kind: PersistentVolume
metadata: { name: old-volume }
spec:
  capacity: { storage: 1Mi }
  accessModes: [ReadWriteOnce]
  storageClassName: ""
  hostPath: { path: /etc }
  claimRef: { namespace: ring3-pii, name: old-claim }
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: { name: old-claim, namespace: ring3-pii }
spec: { accessModes: [ReadWriteOnce], storageClassName: "", volumeName: old-volume, resources: { requests: { storage: 1Mi } } }
EOF
kubectl apply -f manifests/admission-ring-guard.yaml
kubectl apply -f manifests/r0-identity.yaml -f manifests/r1-store-ot.yaml \
              -f manifests/r2-inventory.yaml -f manifests/r3-pii.yaml -f manifests/r4-edge.yaml

echo "[5/9] Verifying the Pod Security levels and the ValidatingAdmissionPolicy guard..."
# Server-side dry run of a pod that passes every check, after the caller's changes to it: <ring> [yq expression]
pod() {
  local ring="$1" epoch="" safe="securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }"
  [ "$ring" != r4-edge ] || epoch=", epoch: t-plus-1"
  yq "${2:-.}" <<EOF | kubectl apply --dry-run=server -f - 2>&1
apiVersion: v1
kind: Pod
metadata: { name: probe, namespace: ring${ring#r}, labels: { ring: $ring$epoch } }
spec:
  automountServiceAccountToken: false
  securityContext: { runAsNonRoot: true, seccompProfile: { type: RuntimeDefault } }
  volumes: [{ name: tmp, emptyDir: {} }, { name: empty, projected: {} }]
  initContainers: [{ name: init, image: $BUSYBOX, $safe }]
  containers:
    - { name: other, image: $BUSYBOX, ports: [{ containerPort: 81, hostPort: 0 }], $safe }
    - { name: probe, image: $BUSYBOX, $safe }
EOF
}
# Server-side dry run of a new Secret: <ring> <type>
secret() {
  kubectl create --dry-run=server -f - 2>&1 <<EOF
apiVersion: v1
kind: Secret
metadata: { name: probe, namespace: ring${1#r}, annotations: { kubernetes.io/service-account.name: default } }
type: $2
EOF
}
# Server-side dry run of a new claim: <namespace> [yq expression]
claim() {
  yq "${2:-.}" <<EOF | kubectl create --dry-run=server -f - 2>&1
apiVersion: v1
kind: PersistentVolumeClaim
metadata: { name: probe, namespace: $1 }
spec: { accessModes: [ReadWriteOnce], resources: { requests: { storage: 1Mi } } }
EOF
}
# Server-side dry run of a volume that someone makes by hand for a claim: <namespace> [yq expression]
volume() {
  yq "${2:-.}" <<EOF | kubectl create --dry-run=server -f - 2>&1
apiVersion: v1
kind: PersistentVolume
metadata: { name: probe }
spec:
  capacity: { storage: 1Mi }
  accessModes: [ReadWriteOnce]
  storageClassName: ring1
  csi: { driver: hostpath.csi.k8s.io, volumeHandle: any }
  claimRef: { namespace: $1, name: probe }
EOF
}
# A new Binding for a pod that does not exist: <ring> <label>
binding() {
  kubectl create --raw "/api/v1/namespaces/ring${1#r}/pods/probe/binding" -f - <<< '{ "apiVersion": "v1", "kind": "Binding",
    "metadata": { "name": "probe", "labels": { "'"$2"'": "t" } }, "target": { "kind": "Node", "name": "any" } }'
}
expect_admitted() { # <command>
  local out
  out=$("$@" 2>&1) || { echo "FAIL: refused what must be admitted ($*): $out" >&2; exit 1; }
}
expect_refused() { # <text that shows who refused> <command>
  local out by="$1"; shift
  if out=$("$@" 2>&1); then echo "FAIL: admitted, expected '$by': $*" >&2; exit 1; fi
  [[ "$out" == *"$by"* ]] || { echo "FAIL: refused, but not with '$by' ($*): $out" >&2; exit 1; }
}
# The API server needs a moment to pick up a policy. Any other refusal does not count: a new namespace refuses every pod
# until Kubernetes has created its service account.
wait_refused() { # <text that shows who refused> <command>
  local by="$1"; shift
  for _ in $(seq 1 15); do
    if [[ "$("$@" 2>&1)" == *"$by"* ]]; then return; fi
    sleep 1
  done
}
adds() { echo ".spec.containers[1].securityContext.capabilities.add = [\"$1\"]"; }

RINGS="r0-identity r1-store-ot r2-inventory r3-pii r4-edge"
AUTOMOUNT='.spec.automountServiceAccountToken = true'
PROJECT='.spec.volumes += [{"name": "token", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}]'
CERTIFICATE='.spec.volumes += [{"name": "cert", "projected": {"sources": [{"podCertificate":
  {"signerName": "example.com/any", "keyType": "ED25519", "credentialBundlePath": "cert"}}]}}]'
TOKEN_SECRET=kubernetes.io/service-account-token
PRIVILEGED='.spec.containers[1].securityContext = {"privileged": true}'
NODE_FILES='.spec.volumes += [{"name": "node", "hostPath": {"path": "/"}}]'
# Like the pod with which ARTEX-Harvester took over a node (see docs/threats-2026.md), and with a token of its own.
ARTEX="$PRIVILEGED | $NODE_FILES | $AUTOMOUNT"
# A pod as many are written: fields left out or empty, and a harmless capability.
PLAIN='del(.spec.securityContext) | .spec.containers[0].securityContext.capabilities.add = ["CHOWN"]
  | .spec.initContainers += [{"name": "a"}, {"name": "b", "securityContext": {}}]
  | .spec.containers += [{"name": "c"}, {"name": "d", "securityContext": {}}]
  | (.spec.initContainers[], .spec.containers[]).image = "'"$BUSYBOX"'"'
TAG='.spec.containers[1].image = "busybox:1.36"'
wait_refused ring-label-integrity-guard pod r4-edge "$AUTOMOUNT"
wait_refused ring-secret-guard secret r4-edge "$TOKEN_SECRET"
wait_refused ring-image-guard pod r4-edge "$TAG"
wait_refused ring-relabel-guard binding r4-edge epoch
wait_refused ring-claim-guard claim ring4-edge
wait_refused ring-volume-guard volume ring4-edge

# Everything is on, as the manifests set it. Kubernetes asks the Pod Security level before the guard.
for ring in $RINGS; do
  level=restricted
  [ "$ring" != r0-identity ] || level=baseline
  expect_admitted pod "$ring"
  expect_admitted pod "$ring" "$(adds NET_BIND_SERVICE)"
  for cap in SYS_MODULE BPF; do
    expect_refused "violates PodSecurity \"$level:latest\"" pod "$ring" "$(adds "$cap")"
  done
  expect_refused "violates PodSecurity \"$level:latest\"" pod "$ring" "$ARTEX"
  for field in '.spec.securityContext.runAsNonRoot' '.spec.securityContext.seccompProfile' \
      '.spec.containers[1].securityContext.allowPrivilegeEscalation' '.spec.containers[1].securityContext.capabilities'; do
    if [ "$level" = baseline ]; then
      expect_admitted pod "$ring" "del($field)"
    else
      expect_refused 'violates PodSecurity "restricted:latest"' pod "$ring" "del($field)"
    fi
  done
done
expect_admitted pod r0-identity "$AUTOMOUNT"
expect_admitted pod r0-identity "$PROJECT"
echo "  OK: Pod Security levels denied SYS_MODULE and BPF in all 5 rings and loose settings in R1-R4; R0 keeps its token."

# If several checks refuse a pod, Kubernetes names only one of them. So that every policy has to refuse by itself, the
# levels are off from here to the flip, and the guards for capabilities and for a pod's volumes until their own turn. Without
# the levels and the first of the two, SYS_MODULE passes.
# The namespaces also lose their label `ring`, but not their name: Kubernetes puts that label back at once. So the guard
# has to find them by it.
kubectl label ns -l ring ring- kubernetes.io/metadata.name- pod-security.kubernetes.io/enforce-
[ -z "$(kubectl get ns -l ring -o name)" ] || { echo "FAIL: namespaces kept their label ring!" >&2; exit 1; }
kubectl delete validatingadmissionpolicybinding ring-capability-guard-binding ring-pod-volume-guard-binding
for ring in $RINGS; do
  for _ in $(seq 1 15); do
    if pod "$ring" "$(adds SYS_MODULE)" >/dev/null; then break; fi
    sleep 1
  done
  expect_admitted pod "$ring" "$(adds SYS_MODULE)"
done

if kubectl -n ring4-edge apply -f - >/tmp/adm-spoof.out 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata: { name: spoof-ring, labels: { ring: r0-identity } }
spec:
  automountServiceAccountToken: false
  containers: [{ name: c, image: $BUSYBOX, command: ["sleep", "30"] }]
EOF
then
  echo "FAIL: ValidatingAdmissionPolicy allowed ring=r0-identity inside ring4-edge!" >&2
  exit 1
fi
if ! grep -q "ring-label-integrity-guard" /tmp/adm-spoof.out; then
  echo "FAIL: pod was rejected, but not by ring-label-integrity-guard:" >&2
  cat /tmp/adm-spoof.out >&2
  exit 1
fi

if kubectl -n ring4-edge apply -f - >/tmp/adm-token.out 2>&1 <<EOF
apiVersion: v1
kind: Pod
metadata: { name: token-leak, labels: { ring: r4-edge, epoch: t-plus-1 } }
spec:
  automountServiceAccountToken: true
  containers: [{ name: c, image: $BUSYBOX, command: ["sleep", "30"] }]
EOF
then
  echo "FAIL: ValidatingAdmissionPolicy allowed automountServiceAccountToken: true in ring4-edge!" >&2
  exit 1
fi
if ! grep -q "ring-label-integrity-guard" /tmp/adm-token.out; then
  echo "FAIL: pod was rejected, but not by ring-label-integrity-guard:" >&2
  cat /tmp/adm-token.out >&2
  exit 1
fi
echo "  OK: admission guard blocked both label spoofing and token automount."

# Live VAP probe: hostNetwork: true pod must be denied by ring-label-integrity-guard
if kubectl apply -f - >/tmp/hostnet.out 2>&1 <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: hostnet-escape
  namespace: ring2-inventory
  labels:
    ring: r2-inventory
spec:
  automountServiceAccountToken: false
  hostNetwork: true
  containers:
  - name: c
    image: $BUSYBOX
    command: ["sleep", "60"]
YAML
then
  echo "FAIL: hostNetwork: true pod bypassed ValidatingAdmissionPolicy!" >&2
  exit 1
fi
grep -q "ring-label-integrity-guard" /tmp/hostnet.out || { echo "FAIL: hostNetwork pod rejected without VAP deny message:" >&2; cat /tmp/hostnet.out >&2; exit 1; }
echo "  OK: ValidatingAdmissionPolicy denied hostNetwork: true pod."

# Live VAP probe: omitting automountServiceAccountToken in R2 must be denied (K8s defaults it to true)
if kubectl apply -f - >/tmp/satoken-omit.out 2>&1 <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: satoken-omit
  namespace: ring2-inventory
  labels:
    ring: r2-inventory
spec:
  containers:
  - name: c
    image: $BUSYBOX
    command: ["sleep", "60"]
YAML
then
  echo "FAIL: pod omitting automountServiceAccountToken bypassed ValidatingAdmissionPolicy!" >&2
  exit 1
fi
grep -q "ring-label-integrity-guard" /tmp/satoken-omit.out || { echo "FAIL: omitted automountServiceAccountToken rejected without VAP deny message:" >&2; cat /tmp/satoken-omit.out >&2; exit 1; }
echo "  OK: ValidatingAdmissionPolicy denied omitted automountServiceAccountToken."

# Live VAP probe: pod missing ring label must be denied at admission
if kubectl apply -f - >/tmp/unlabeled-omit.out 2>&1 <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: unlabeled-omit
  namespace: ring2-inventory
spec:
  automountServiceAccountToken: false
  containers:
  - name: c
    image: $BUSYBOX
    command: ["sleep", "60"]
YAML
then
  echo "FAIL: pod missing ring label bypassed ValidatingAdmissionPolicy!" >&2
  exit 1
fi
grep -q "ring-label-integrity-guard" /tmp/unlabeled-omit.out || { echo "FAIL: missing ring label rejected without VAP deny message:" >&2; cat /tmp/unlabeled-omit.out >&2; exit 1; }
echo "  OK: ValidatingAdmissionPolicy denied pod missing ring label."

# The API server accepts a rule that reads a misspelt field, and that rule then never refuses anything. Kubernetes
# type-checks the policy in the background and reports it here.
for policy in ring-label-integrity-guard ring-secret-guard ring-capability-guard ring-image-guard ring-relabel-guard \
    ring-pod-volume-guard ring-claim-guard ring-volume-guard; do
  kubectl wait --for=jsonpath='{.status.typeChecking}' "validatingadmissionpolicy/$policy" --timeout=60s >/dev/null
  WARNINGS=$(kubectl get validatingadmissionpolicy "$policy" -o jsonpath='{.status.typeChecking.expressionWarnings}')
  [ -z "$WARNINGS" ] || { echo "FAIL: type errors in $policy: $WARNINGS" >&2; exit 1; }
done

for ring in $RINGS; do
  expect_admitted pod "$ring" "$PLAIN"
  expect_refused ring-label-integrity-guard pod "$ring" '.spec.containers[1].ports = [{"containerPort": 80, "hostPort": 80}]'
  for cap in ALL SYS_ADMIN sys_admin CAP_NET_ADMIN SYS_PTRACE; do
    expect_refused ring-label-integrity-guard pod "$ring" "$(adds "$cap")"
  done
done
echo "  OK: ValidatingAdmissionPolicy denied hostPort and dangerous capabilities in all 5 rings."

# The guard has to refuse the whole pod, and every way to the node by itself.
for ring in $RINGS; do
  for change in "$ARTEX" "$PRIVILEGED" "$NODE_FILES" '.spec.hostPID = true' '.spec.hostIPC = true' \
      '.spec.initContainers[0].securityContext = {"privileged": true}'; do
    expect_refused ring-label-integrity-guard pod "$ring" "$change"
  done
done
echo "  OK: ValidatingAdmissionPolicy denied the pod of ARTEX-Harvester, and each of its settings alone, in all 5 rings."

# R0 needs a token to reach the API server, whether Kubernetes mounts it (as a projected volume) or the pod does. Before
# version 1.37, certificates are switched off, and all that arrives of such a volume is a source without a kind.
expect_admitted pod r0-identity "$AUTOMOUNT"
for volume in "$PROJECT" "$CERTIFICATE"; do
  expect_admitted pod r0-identity "$volume"
  for ring in r1-store-ot r2-inventory r3-pii r4-edge; do
    expect_refused ring-label-integrity-guard pod "$ring" "$volume"
  done
done
echo "  OK: ValidatingAdmissionPolicy denied projected service account tokens and certificates outside ring0-identity."

# Only new images need a digest. A pod from before the guard may keep those it has.
for ring in $RINGS; do
  for change in "$TAG" '.spec.initContainers[0].image = "busybox:1.36"'; do
    expect_refused ring-image-guard pod "$ring" "$change"
  done
done
expect_admitted kubectl -n ring3-pii label pod old-pod checked=yes
expect_refused ring-image-guard kubectl -n ring3-pii set image --dry-run=server pod/old-pod c=busybox:1.38.0
expect_refused ring-image-guard \
  kubectl -n ring3-pii debug pod/old-pod --image=busybox:1.36 --profile=restricted --attach=false -- true
expect_admitted kubectl -n ring3-pii set image --dry-run=server pod/old-pod "c=$BUSYBOX"
echo "  OK: ValidatingAdmissionPolicy denied images without a digest in all 5 rings, except those that a pod already had."

# The labels of a pod can also change through pods/status, and newer versions of Kubernetes give it those of its Binding.
for ring in $RINGS; do
  expect_refused ring-relabel-guard binding "$ring" ring
  expect_refused ring-relabel-guard binding "$ring" epoch
  expect_refused 'pods "probe" not found' binding "$ring" other
done
expect_refused ring-relabel-guard \
  kubectl -n ring3-pii patch pod old-pod --subresource=status -p '{"metadata": {"labels": {"ring": null}}}'
expect_admitted kubectl -n ring3-pii delete --now pod old-pod
echo "  OK: ValidatingAdmissionPolicy denied changes to the labels ring and epoch in all 5 rings."

for ring in $RINGS; do
  expect_admitted secret "$ring" Opaque
  if [ "$ring" = r0-identity ]; then
    expect_admitted secret "$ring" "$TOKEN_SECRET"
  else
    expect_refused ring-secret-guard secret "$ring" "$TOKEN_SECRET"
  fi
done
# The one from before the guard can be managed and deleted, but not handed to another account or turned into another type.
expect_admitted kubectl -n ring3-pii label secret old-token checked=yes
expect_refused ring-secret-guard \
  kubectl -n ring3-pii annotate secret old-token --overwrite kubernetes.io/service-account.name=other
expect_refused "field is immutable" kubectl -n ring3-pii patch secret old-token -p '{"type": "Opaque"}'
expect_admitted kubectl -n ring3-pii delete secret old-token
echo "  OK: ValidatingAdmissionPolicy denied new service account token Secrets outside ring0-identity."

# As long as no storage class is listed, no ring gets any storage: not from the default class of `kind` and not by hand.
# Other namespaces do.
[ "$(kubectl get storageclass standard -o jsonpath='{.metadata.annotations.storageclass\.kubernetes\.io/is-default-class}')" = true ] || {
  echo "FAIL: the cluster has no default storage class, so the test of a claim without a class would say nothing!" >&2; exit 1
}
for ring in $RINGS; do
  for change in . '.spec.storageClassName = "standard"' '.spec.storageClassName = ""' '.spec.volumeName = "any"'; do
    expect_refused ring-claim-guard claim "ring${ring#r}" "$change"
  done
  for change in . 'del(.spec.csi) | .spec.hostPath.path = "/"' 'del(.spec.csi) | .spec.nfs = {"server": "192.0.2.1", "path": "/"}'; do
    expect_refused ring-volume-guard volume "ring${ring#r}" "$change"
  done
done
expect_admitted claim default
expect_admitted volume default 'del(.spec.csi) | .spec.hostPath.path = "/"'
# The volume from before the guard can be managed, but it stays where it is.
expect_admitted kubectl -n ring3-pii label pvc old-claim checked=yes
expect_admitted kubectl label pv old-volume checked=yes
for namespace in default ring4-edge; do
  expect_refused ring-volume-guard kubectl patch pv old-volume -p '{"spec": {"claimRef": {"namespace": "'$namespace'"}}}'
done
echo "  OK: ValidatingAdmissionPolicy denied claims and PersistentVolumes for all 5 rings while no storage class is listed."
echo "  OK: the guard found the ring namespaces by name, without their label ring."

echo "[6/9] Deploying canary pods & verifying pre-flip datapath + L7 DNS lock..."
kubectl apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata: { name: r2-svc, namespace: ring2-inventory, labels: { ring: r2-inventory } }
spec:
  nodeName: $CLUSTER-control-plane  # all other pods are on the worker, so what they send here crosses the network
  automountServiceAccountToken: false
  securityContext: { runAsNonRoot: true, runAsUser: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: srv
      image: $BUSYBOX
      command: ["sh", "-c", "while true; do echo ok | nc -l -p 8443; done"]
      ports: [{ containerPort: 8443 }]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL], add: [NET_BIND_SERVICE] } }
---
apiVersion: v1
kind: Service
metadata: { name: r2-svc, namespace: ring2-inventory }
spec:
  selector: { ring: r2-inventory }
  ports: [{ port: 8443, targetPort: 8443 }]
---
apiVersion: v1
kind: Pod
metadata: { name: r1-ot, namespace: ring1-store-ot, labels: { ring: r1-store-ot } }
spec:
  automountServiceAccountToken: false
  securityContext: { runAsNonRoot: true, runAsUser: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: srv
      image: $BUSYBOX
      command: ["sh", "-c", "while true; do echo ok | nc -l -p 8444; done"]
      ports: [{ containerPort: 8444 }]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
---
apiVersion: v1
kind: Service
metadata: { name: r1-ot, namespace: ring1-store-ot }
spec:
  selector: { ring: r1-store-ot }
  ports: [{ port: 8444, targetPort: 8444 }]
---
apiVersion: v1
kind: Pod
metadata: { name: r4-old, namespace: ring4-edge, labels: { ring: r4-edge, epoch: t } }
spec:
  automountServiceAccountToken: false
  securityContext: { runAsNonRoot: true, runAsUser: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: c
      image: $BUSYBOX
      command: ["sleep", "3600"]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
---
apiVersion: v1
kind: Pod
metadata: { name: r4-new, namespace: ring4-edge, labels: { ring: r4-edge, epoch: t-plus-1 } }
spec:
  automountServiceAccountToken: false
  securityContext: { runAsNonRoot: true, runAsUser: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: c
      image: $BUSYBOX
      command: ["sleep", "3600"]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
EOF

kubectl -n ring2-inventory wait --for=condition=Ready pod/r2-svc --timeout=90s
kubectl -n ring1-store-ot  wait --for=condition=Ready pod/r1-ot --timeout=90s
kubectl -n ring4-edge      wait --for=condition=Ready pod/r4-old pod/r4-new --timeout=90s

# Pre-flip: epoch=t-plus-1 is active
wait_tcp_allow ring4-edge r4-new r2-svc.ring2-inventory.svc.cluster.local 8443
if kubectl -n ring4-edge exec r4-old -- nc -zv -w 3 r2-svc.ring2-inventory.svc.cluster.local 8443 >/dev/null 2>&1; then
  echo "FAIL: pre-flip OLD_EPOCH (t) reached R2:8443!" >&2; exit 1
fi
if kubectl -n ring4-edge exec r4-new -- nc -zv -w 3 r1-ot.ring1-store-ot.svc.cluster.local 8444 >/dev/null 2>&1; then
  echo "FAIL: R4 reached R1 OT:8444 (air-gap broken)!" >&2; exit 1
fi
if kubectl -n ring4-edge exec r4-new -- nslookup example.com >/dev/null 2>&1; then
  echo "FAIL: external DNS lookup succeeded (L7 DNS exfiltration lock failed)!" >&2; exit 1
fi
echo "  OK: pre-flip canary + OT air-gap + default-deny + L7 DNS lock verified."

# Everything above also passes if Cilium ignores `authentication: required`, as 1.21 does with rules from before its update.
# An agent notes who has proved their identity to whom: <local identity> <remote identity> <node> spire <until>.
identity() { kubectl -n "$1" get cep "$2" -o jsonpath='{.status.identity.id}'; }
R4_ID=$(identity ring4-edge r4-new) R2_ID=$(identity ring2-inventory r2-svc)
PROVED=$(for agent in $(kubectl -n kube-system get pods -l k8s-app=cilium -o name); do
  kubectl -n kube-system exec "$agent" -c cilium-agent -- cilium-dbg bpf auth list 2>&1 || true
done)
for pair in "$R4_ID +$R2_ID" "$R2_ID +$R4_ID"; do
  grep -qE "^$pair +[0-9]+ +spire " <<<"$PROVED" || {
    echo "FAIL: R4 reached R2, but they did not authenticate ($R4_ID, $R2_ID): $PROVED" >&2; exit 1; }
done
echo "  OK: R4 and R2 proved their identities to each other."

# Nor do the rings reach an address on the internet. A pod outside them does, so the address answers.
kubectl run outside --image=busybox:1.36 --restart=Never -- sleep 3600
kubectl wait --for=condition=Ready pod/outside --timeout=90s
wait_tcp_allow default outside 1.1.1.1 443
for source in "ring1-store-ot r1-ot" "ring2-inventory r2-svc" "ring4-edge r4-new"; do
  read -r ns name <<<"$source"
  got=$(kubectl -n "$ns" exec "$name" -- sh -c 'nc -zv -w 3 1.1.1.1 443 2>/dev/null && echo open || echo closed')
  [ "$got" = closed ] || { echo "FAIL: $ns/$name reached the internet!" >&2; exit 1; }
done
echo "  OK: pods in R1, R2 and R4 cannot reach the internet, a pod outside the rings can."

# What the runtime left them: nothing, or for r2-svc the NET_BIND_SERVICE it asks for (bit 10).
for expected in "ring1-store-ot r1-ot 0000000000000000" "ring2-inventory r2-svc 0000000000000400" \
    "ring4-edge r4-old 0000000000000000" "ring4-edge r4-new 0000000000000000"; do
  read -r ns name want <<<"$expected"
  got=$(kubectl -n "$ns" exec "$name" -- awk '/^CapBnd:/ { print $2 }' /proc/1/status)
  [ "$got" = "$want" ] || { echo "FAIL: $ns/$name has the capabilities $got, expected $want!" >&2; exit 1; }
done
echo "  OK: canary pods run without capabilities, except for the one that r2-svc asks for."

# The dry run from OPERATIONS.md. It must not name the canary pods, only later the one that gets a loose debug container.
violations() {
  { kubectl label --dry-run=server --overwrite ns ring1-store-ot ring2-inventory ring3-pii ring4-edge \
    pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=v1.99 >/dev/null; } 2>&1
}
FOUND=$(violations)
[ -z "$FOUND" ] || { echo "FAIL: canary pods break restricted: $FOUND" >&2; exit 1; }

# Live VAP probe: privileged or NET_ADMIN ephemeralContainer injection on running ring2-inventory pod must be denied
R2_POD=$(kubectl -n ring2-inventory get pods -o jsonpath='{.items[0].metadata.name}')
if [ -n "$R2_POD" ]; then
  for profile in sysadmin netadmin; do
    if kubectl -n ring2-inventory debug "pod/$R2_POD" --image="$BUSYBOX" \
      --profile="$profile" --attach=false -- sleep 60 \
      >/tmp/ephem.out 2>&1; then
      echo "FAIL: $profile ephemeralContainer bypassed ValidatingAdmissionPolicy!" >&2
      exit 1
    fi
    grep -q "ring-label-integrity-guard" /tmp/ephem.out || { echo "FAIL: ephemeralContainer rejected without VAP deny message:" >&2; cat /tmp/ephem.out >&2; exit 1; }
  done
  kubectl -n ring2-inventory debug "pod/$R2_POD" --image="$BUSYBOX" --profile=baseline --attach=false -- sleep 60 \
    >/tmp/ephem.out 2>&1 || { echo "FAIL: refused a harmless ephemeralContainer:" >&2; cat /tmp/ephem.out >&2; exit 1; }
  FOUND=$(violations)
  [[ "$FOUND" == *"$R2_POD"* ]] || { echo "FAIL: the dry run did not find $R2_POD: $FOUND" >&2; exit 1; }
  echo "  OK: ValidatingAdmissionPolicy denied privileged and NET_ADMIN pods/ephemeralcontainers, admitted a harmless one."
fi

# The capability guard's turn.
kubectl apply -f manifests/admission-ring-guard.yaml
wait_refused ring-capability-guard pod r4-edge "$PLAIN"
for ring in $RINGS; do
  expect_admitted pod "$ring"
  expect_admitted pod "$ring" "$(adds NET_BIND_SERVICE)"
  for change in "$PLAIN" "$(adds SYS_MODULE)" 'del(.spec.containers[1].securityContext.capabilities.drop)' \
      '.spec.containers[1].securityContext.capabilities.drop = ["SYS_MODULE"]' \
      'del(.spec.initContainers[0].securityContext)'; do
    if [ "$ring" = r0-identity ]; then
      expect_admitted pod "$ring" "$change"
    else
      expect_refused ring-capability-guard pod "$ring" "$change"
    fi
  done
done
debug_r1() { kubectl -n ring1-store-ot debug pod/r1-ot --image="$BUSYBOX" --profile="$1" --attach=false -- sleep 60; }
expect_refused ring-capability-guard debug_r1 baseline
expect_admitted debug_r1 restricted
echo "  OK: ValidatingAdmissionPolicy denied containers outside ring0-identity that keep or add capabilities."

# The turn of the guard for a pod's volumes. The pod names a claim, never the storage itself.
with_volume() { echo ".spec.volumes += [{\"name\": \"more\", $1}]"; }
wait_refused ring-pod-volume-guard pod r4-edge "$(with_volume '"csi": {"driver": "hostpath.csi.k8s.io"}')"
for ring in $RINGS; do
  for volume in '"csi": {"driver": "hostpath.csi.k8s.io"}' '"csi": {"driver": "csi.spiffe.io"}' \
      '"csi": {"driver": "hostpath.csi.k8s.io", "readOnly": true}' '"nfs": {"server": "192.0.2.1", "path": "/"}' \
      '"iscsi": {"targetPortal": "192.0.2.1", "iqn": "iqn.2001-04.com.example:any", "lun": 0}'; do
    expect_refused ring-pod-volume-guard pod "$ring" "$(with_volume "$volume")"
  done
  for volume in '"persistentVolumeClaim": {"claimName": "any"}' '"configMap": {"name": "any"}' '"secret": {"secretName": "any"}' \
      '"downwardAPI": {}' '"csi": {"driver": "csi.spiffe.io", "readOnly": true}' \
      '"ephemeral": {"volumeClaimTemplate": {"spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Mi"}}}}}'; do
    expect_admitted pod "$ring" "$(with_volume "$volume")"
  done
done
echo "  OK: ValidatingAdmissionPolicy denied pods that name their storage themselves in all 5 rings."

echo "[7/9] Executing live epoch-flip.sh (t-plus-1 -> t) and verifying traffic inversion..."
# The commands in OPERATIONS.md, so that they are tried, too: <heading> <number of the code block under it>
documented() {
  awk -v title="## $1" -v n="$2" '/^## / { on = $0 == title } on && /```/ { k++; next } on && k == 2 * n - 1' OPERATIONS.md
}
GATE_TMP=$(mktemp -d)
trap 'rm -rf "$GATE_TMP"; kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true' EXIT

# The ring namespaces still lack their Pod Security labels, so the flip must not start.
if bash scripts/epoch-flip.sh t manifests >/tmp/flip-labels.out 2>&1; then
  echo "FAIL: epoch-flip.sh ran although the ring namespaces lack their Pod Security labels!" >&2; exit 1
fi
grep -q "labels drifted" /tmp/flip-labels.out || { echo "FAIL: flip stopped, but not at the missing label:" >&2; cat /tmp/flip-labels.out >&2; exit 1; }
kubectl apply -f manifests/namespaces.yaml
echo "  OK: epoch-flip.sh refused to run without the Pod Security labels."

# Nor may it start while a ring has a volume that nobody has listed.
expect_refused "no storage class listed in ring-volume-guard can have made: ['old-volume for ring3-pii/old-claim']" \
  bash scripts/epoch-flip.sh t manifests
kubectl -n ring3-pii delete pvc old-claim
kubectl delete pv old-volume
echo "  OK: epoch-flip.sh refused to run while a ring had a volume from before the guard."

# Nor may it start while the nodes do not encrypt. This reads what goes over the network between them while R4 sends something
# to R2. It sets `shown` to the number of packets that show it, and `wireguard` to that of WireGuard's own.
on_the_network() {
  docker exec "$CLUSTER-worker" perl -e '
    socket(S, 17, 3, 768) && open(I, "/sys/class/net/eth0/ifindex") && bind(S, pack("S n i x12", 17, 3, <I>)) or die $!;
    for (vec($wait, fileno(S), 1) = 1, $end = time + 10; time < $end;) {
      next unless select($r = $wait, undef, undef, 1);
      recv(S, $_, 65535, 0);
      $shown++ if /from R4 to R2/;
      $wireguard++ if unpack("n", substr($_, 36, 2)) == 51871;
    }
    printf "%d %d\n", $shown, $wireguard' > /tmp/network.out &
  sleep 2
  for _ in 1 2 3; do
    kubectl -n ring4-edge exec r4-new -- sh -c "echo from R4 to R2 | nc -w 2 r2-svc.ring2-inventory.svc.cluster.local 8443" || true
  done > /tmp/answers.out
  wait $!
  grep -q ok /tmp/answers.out || { echo "FAIL: R4 got no answer from R2!" >&2; exit 1; }
  read -r shown wireguard < /tmp/network.out
}
on_the_network
[ "$shown" -gt 0 ] && [ "$wireguard" -eq 0 ] || {
  echo "FAIL: without encryption, $shown packets showed what R4 sent, and $wireguard were from WireGuard!" >&2; exit 1; }
expect_refused "agents without WireGuard in strict mode: ['cilium-" bash scripts/epoch-flip.sh t manifests
HAVE=$(bash -ec "$(documented "Encrypt Between the Nodes" 1)")
[ "$(grep -c ": yes$" <<<"$HAVE")" -eq 2 ] || { echo "FAIL: not every node has WireGuard in its kernel: $HAVE" >&2; exit 1; }
bash -ec "$(documented "Encrypt Between the Nodes" 2)"
bash -ec "$(documented "Encrypt Between the Nodes" 3)"
wait_tcp_allow ring4-edge r4-new r2-svc.ring2-inventory.svc.cluster.local 8443
on_the_network
[ "$shown" -eq 0 ] && [ "$wireguard" -gt 0 ] || {
  echo "FAIL: with WireGuard, $shown packets showed what R4 sent, and $wireguard were from WireGuard!" >&2; exit 1; }
# An entry for a node that has no agent, with a key that nobody here knows. The agents take it for one more node.
kubectl create -f - <<EOF
apiVersion: cilium.io/v2
kind: CiliumNode
metadata: { name: gone, annotations: { network.cilium.io/wg-pub-key: "$(head -c 32 /dev/urandom | base64)" } }
spec: { addresses: [{ type: InternalIP, ip: 192.0.2.1 }] }
EOF
expect_refused "agents that encrypt for other keys than those of the other agents: ['cilium-" bash scripts/epoch-flip.sh t manifests
kubectl delete --ignore-not-found ciliumnodes.cilium.io gone
echo "  OK: nothing that R4 sends to R2 can be read between the nodes once WireGuard is on."
echo "  OK: epoch-flip.sh refused to run without WireGuard, and with the key of a node that has no agent."

# Nor may it start while Cilium only logs what breaks the rules of a ring pod.
R2_NODE=$(kubectl -n ring2-inventory get pod r2-svc -o jsonpath='{.spec.nodeName}')
R2_AGENT=$(kubectl -n kube-system get pods -l k8s-app=cilium --field-selector "spec.nodeName=$R2_NODE" -o name)
audit_mode() {
  kubectl -n kube-system exec "$R2_AGENT" -c cilium-agent -- cilium-dbg endpoint config \
    "$(kubectl -n ring2-inventory get cep r2-svc -o jsonpath='{.status.id}')" "PolicyAuditMode=$1"
}
audit_mode Enabled
expect_refused "pods without rules in both directions: ['ring2-inventory/r2-svc']" \
  bash scripts/epoch-flip.sh t manifests
audit_mode Disabled
echo "  OK: epoch-flip.sh refused to run while a ring pod was in audit mode."

# Nor while a policy has rules that nobody has signed in a field that the manifests do not use.
extra_rules() {
  kubectl -n ring3-pii patch ciliumnetworkpolicies.cilium.io r3-allow-inventory-enrichment --type=json -p "$1"
}
extra_rules '[{"op": "add", "path": "/specs", "value": [{"endpointSelector": {}, "ingress": [{"fromEntities": ["all"]}]}]}]'
expect_refused "live CNP ring3-pii/r3-allow-inventory-enrichment drifted" bash scripts/epoch-flip.sh t manifests
extra_rules '[{"op": "remove", "path": "/specs"}]'
echo "  OK: epoch-flip.sh refused to run with more rules in the field specs."

# Rollback first: the r0 patch reaches the API server, but kubectl reports failure (as when the reply is lost).
mkdir "$GATE_TMP/lossy"
cat > "$GATE_TMP/lossy/kubectl" <<EOF
#!/bin/bash
"$(command -v kubectl)" "\$@" || exit
if [[ "\$*" == *"/\$LOST.fwd.json" ]]; then exit 1; fi
EOF
chmod +x "$GATE_TMP/lossy/kubectl"
RC=0
LOST=r0-allow-r4-edge PATH="$GATE_TMP/lossy:$PATH" bash scripts/epoch-flip.sh t manifests || RC=$?
[ "$RC" -eq 4 ] || { echo "FAIL: flip with a lost reply exited $RC, expected 4 (rolled back)!" >&2; exit 1; }
for policy in "ring0-identity r0-allow-r4-edge" "ring2-inventory r2-allow-r4-edge"; do
  read -r ns name <<<"$policy"
  epoch=$(kubectl -n "$ns" get cnp "$name" -o jsonpath='{.spec.ingress[0].fromEndpoints[0].matchLabels.epoch}')
  [ "$epoch" = t-plus-1 ] || { echo "FAIL: $name is on epoch=$epoch after the rollback!" >&2; exit 1; }
done
wait_tcp_allow ring4-edge r4-new r2-svc.ring2-inventory.svc.cluster.local 8443
echo "  OK: a patch whose reply was lost is rolled back on both policies."

python3 - "$GATE_TMP" <<'PY'
import base64, hashlib, importlib.util, json, shutil, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
import oqs, yaml

tmp = Path(sys.argv[1])
man = tmp / "manifests"
shutil.copytree("manifests", man)
for fname in ("r0-identity.yaml", "r2-inventory.yaml"):
    p = man / fname
    p.write_text(p.read_text(encoding="ascii").replace('epoch: "t-plus-1"', 'epoch: "t"'), encoding="ascii")

art = tmp / "artifacts"; art.mkdir()
art_file = art / "live_dry_run.txt"
art_file.write_text("PASS: live server dry-run verified.\n", encoding="ascii")

spec = importlib.util.spec_from_file_location("cutover_gate", "scripts/cutover_gate.py")
gate = importlib.util.module_from_spec(spec); spec.loader.exec_module(gate)

rec = {
    "schemaVersion": 1,
    "ring": "R2-inventory",
    "target_epoch": "t",
    "cutover_seq": 1,
    "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "manifests_sha384": gate.manifests_sha384(man),
    "scripts_sha384": gate.scripts_sha384(Path("scripts")),
    "degraded_or_look": [],
    "checks": [{
        "id": "live-dry-run", "tag": "[run]", "status": "PASS",
        "artifact_file": "live_dry_run.txt",
        "artifact_sha384": hashlib.sha384(art_file.read_bytes()).hexdigest(),
    }],
    "quorum_signatures": [],
}
payload = gate.canonical_payload_bytes(rec)
pk_dir = tmp / "pubkeys"; pk_dir.mkdir()
trusted = {}
for approver in ("alice", "bob"):
    with oqs.Signature("ML-DSA-87") as s:
        pk = s.generate_keypair(); sig = s.sign(payload)
    (pk_dir / f"{approver}.mldsa87.pub").write_bytes(pk)
    trusted[approver] = hashlib.sha384(pk).hexdigest()
    rec["quorum_signatures"].append({
        "approver": approver, "alg": "ML-DSA-87",
        "sig_b64": base64.b64encode(sig).decode("ascii"),
    })
(tmp / "trusted_keys.json").write_text(json.dumps(trusted), encoding="ascii")
(tmp / "attestation.yaml").write_text(yaml.safe_dump(rec, sort_keys=False), encoding="ascii")
PY

GATE_ARGS=(--record "$GATE_TMP/attestation.yaml" --artifacts-dir "$GATE_TMP/artifacts"
  --pubkeys-dir "$GATE_TMP/pubkeys" --trusted-keys "$GATE_TMP/trusted_keys.json"
  --state-file "$GATE_TMP/state.json" --manifests-dir "$GATE_TMP/manifests" --execute)
cp -r scripts "$GATE_TMP/scripts"
echo "# changed" >> "$GATE_TMP/scripts/epoch-flip.sh"
expect_refused "scripts_sha384 mismatch" python3 "$GATE_TMP/scripts/cutover_gate.py" "${GATE_ARGS[@]}" --init-state
# Someone keeps pressing Ctrl-C while kubectl patches R0, the second of the two policies. The flip has to finish.
mkdir "$GATE_TMP/ctrl-c"
cat > "$GATE_TMP/ctrl-c/kubectl" <<EOF
#!/bin/bash
if [[ "\$*" == *"/r0-allow-r4-edge.fwd.json" ]]; then
  for i in {1..20}; do kill -INT 0; sleep 0.02; done &
fi
exec "$(command -v kubectl)" "\$@"
EOF
chmod +x "$GATE_TMP/ctrl-c/kubectl"
PATH="$GATE_TMP/ctrl-c:$PATH" setsid --wait python3 scripts/cutover_gate.py "${GATE_ARGS[@]}" --init-state
expect_refused "Replay detected" python3 scripts/cutover_gate.py "${GATE_ARGS[@]}"
echo "  OK: live ML-DSA-87 gate refused a changed flip script, flipped the epoch in spite of Ctrl-C and blocked the replay."

wait_tcp_allow ring4-edge r4-old r2-svc.ring2-inventory.svc.cluster.local 8443
if kubectl -n ring4-edge exec r4-new -- nc -zv -w 3 r2-svc.ring2-inventory.svc.cluster.local 8443 >/dev/null 2>&1; then
  echo "FAIL: post-flip OLD_EPOCH (t-plus-1) still reached R2:8443!" >&2; exit 1
fi
for subresource in "" status; do
  expect_refused ring-relabel-guard \
    kubectl -n ring4-edge patch pod r4-new --subresource="$subresource" -p '{"metadata": {"labels": {"epoch": "t"}}}'
done
echo "  OK: the pod that the flip cut off cannot be moved to the live epoch."

# As if someone had killed a flip to t-plus-1 between its two patches. The commands in OPERATIONS.md show that and repair it.
wait_admitted() { # <the epochs that all agents together admit>
  for _ in $(seq 1 30); do
    if [ "$(bash -c "$(documented "If R0 and R2 May Differ" 1)" | grep -o '"t[^"]*"' | xargs)" = "$1" ]; then return; fi
    sleep 1
  done
  echo "FAIL: the agents do not admit just '$1' within 30s!" >&2; exit 1
}
kubectl -n ring2-inventory patch ciliumnetworkpolicies.cilium.io r2-allow-r4-edge --type=json \
  -p '[{"op": "replace", "path": "/spec/ingress/0/fromEndpoints/0/matchLabels/epoch", "value": "t-plus-1"}]'
wait_admitted "t t-plus-1"
expect_refused "r0-allow-r4-edge drifted" bash scripts/epoch-flip.sh check
bash -c "$(documented "If R0 and R2 May Differ" 2)"
wait_admitted t
bash scripts/epoch-flip.sh check | grep "on epoch=t,"
echo "  OK: the commands in OPERATIONS.md find split epochs and repair them."

# The agents restart while a policy that has nothing to do with the rings keeps changing. If a ring pod does not get its
# rules back, the next flip refuses. This happens with Cilium 1.20.2 to 1.20.4 (cilium/cilium#49091).
kubectl create -f - <<< '{ "apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
  "metadata": { "name": "other", "namespace": "default" },
  "spec": { "endpointSelector": { "matchLabels": { "app": "other" } }, "ingress": [{}] } }'
kubectl -n kube-system rollout restart ds/cilium
port=0
while kubectl -n default patch cnp other --type=merge \
  -p '{ "spec": { "ingress": [{ "toPorts": [{ "ports": [{ "port": "'$((++port))'" }] }] }] } }' >/dev/null 2>&1; do :; done &
kubectl -n kube-system rollout status ds/cilium --timeout=3m
sleep 5
kill -0 $! || { echo "FAIL: the policy changes stopped before the agents were back!" >&2; exit 1; }
kubectl -n default delete cnp other  # also ends the loop
wait

# Flip back, while a policy that nobody signed appears in R1 as soon as the script waits for an agent.
mkdir "$GATE_TMP/late"
cat > "$GATE_TMP/late/kubectl" <<EOF
#!/bin/bash
if [[ "\$*" == *" policy wait "* ]]; then
  "$(command -v kubectl)" apply -f - >/dev/null <<< '{ "apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
    "metadata": { "name": "late", "namespace": "ring1-store-ot" }, "spec": { "endpointSelector": {}, "ingress": [{}] } }'
fi
exec "$(command -v kubectl)" "\$@"
EOF
chmod +x "$GATE_TMP/late/kubectl"
RC=0
PATH="$GATE_TMP/late:$PATH" bash scripts/epoch-flip.sh t-plus-1 manifests >/tmp/flip-late.out 2>&1 || RC=$?
if [ "$RC" -ne 7 ] || ! grep -q "extra=\[('ring1-store-ot', 'late')\]" /tmp/flip-late.out; then
  echo "FAIL: flip exited $RC, expected 7 for a policy that appeared meanwhile:" >&2; cat /tmp/flip-late.out >&2; exit 1
fi
echo "  OK: the ring pods kept their rules when the agents restarted during policy changes."
echo "  OK: epoch-flip.sh reported a policy that appeared during the flip."
kubectl -n ring1-store-ot delete ciliumnetworkpolicies.cilium.io late

echo "[8/9] Listing a storage class for ring1-store-ot, using its storage and flipping to t with it..."
kubectl apply -f tests/csi-hostpath.yaml
kubectl -n storage rollout status statefulset/csi-hostpath --timeout=180s
# In the way that OPERATIONS.md describes: the class goes into the file of the ring and the entry into the guard. The validator
# then says what the expressions have to be.
SITE="$GATE_TMP/site"
cp -r manifests "$SITE"
python3 - "$SITE" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, "tests")
from test_cutover_gate import _list_storage
_list_storage(Path(sys.argv[1]), [("ring1-store-ot", "ring1", "hostpath.csi.k8s.io", "system:serviceaccount:storage:csi-provisioner")])
PY
kubectl apply -f "$SITE/r1-store-ot.yaml" -f "$SITE/admission-ring-guard.yaml"
bash scripts/validate-cnp.sh --require-cluster "$SITE"
RING1='.spec.storageClassName = "ring1"'
for _ in $(seq 1 15); do
  if claim ring1-store-ot "$RING1" >/dev/null; then break; fi
  sleep 1
done
for namespace in default ring1-store-ot; do
  kubectl apply -f - <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: { name: data, namespace: $namespace }
spec: { accessModes: [ReadWriteOnce], storageClassName: ring1, resources: { requests: { storage: 1Mi } } }
EOF
done
kubectl -n ring1-store-ot wait --for=jsonpath='{.status.phase}'=Bound pvc/data --timeout=90s
with_data() { # <name of a new pod> <what it does with /data>
  kubectl apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata: { name: $1, namespace: ring1-store-ot, labels: { ring: r1-store-ot } }
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext: { runAsNonRoot: true, runAsUser: 65534, fsGroup: 65534, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: c
      image: $BUSYBOX
      command: ["sh", "-c", "$2"]
      volumeMounts: [{ name: data, mountPath: /data }]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
  volumes: [{ name: data, persistentVolumeClaim: { claimName: data } }]
EOF
  kubectl -n ring1-store-ot wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$1" --timeout=90s
}
with_data writer 'echo kept > /data/file'
with_data reader 'cat /data/file'
[ "$(kubectl -n ring1-store-ot logs reader)" = kept ] || { echo "FAIL: the second pod did not find what the first one wrote!" >&2; exit 1; }
echo "  OK: ring1-store-ot has storage from the listed class, which a second pod finds as the first one left it."

# This class is for no other ring and only for empty volumes. Nobody but the listed account makes them, not even an
# administrator, and nobody changes where they belong or how they are mounted.
for ring in r0-identity r2-inventory r3-pii r4-edge; do
  expect_refused ring-claim-guard claim "ring${ring#r}" "$RING1"
done
expect_refused ring-claim-guard claim ring1-store-ot "$RING1 | .spec.dataSource = {\"kind\": \"PersistentVolumeClaim\", \"name\": \"data\"}"
expect_refused ring-claim-guard claim ring1-store-ot "$RING1 | .spec.volumeAttributesClassName = \"any\""
expect_refused "(this request came from kubernetes-admin)" volume ring1-store-ot
VOLUME=$(kubectl -n ring1-store-ot get pvc data -o jsonpath='{.spec.volumeName}')
expect_refused ring-volume-guard kubectl patch pv "$VOLUME" -p '{"spec": {"mountOptions": ["ip=192.0.2.1"]}}'
expect_refused ring-volume-guard kubectl patch pv "$VOLUME" -p '{"spec": {"claimRef": {"namespace": "ring4-edge"}}}'
# The claim outside the rings gets no volume, and the log of the provisioner says why and which account has asked.
[ "$(kubectl -n default get pvc data -o jsonpath='{.status.phase}')" = Pending ] || {
  echo "FAIL: a claim outside the rings got a volume of the class for ring1-store-ot!" >&2; exit 1
}
kubectl -n storage logs csi-hostpath-0 -c provisioner > /tmp/provisioner.out
grep -q "ring-volume-guard: .* (this request came from system:serviceaccount:storage:csi-provisioner)" /tmp/provisioner.out || {
  echo "FAIL: the provisioner does not report that the guard has refused its volume for the namespace default:" >&2
  tail -20 /tmp/provisioner.out >&2; exit 1
}
kubectl -n default delete pvc data
echo "  OK: ValidatingAdmissionPolicy denied every other way to storage of the listed class."

# Kubernetes does not let anyone change a class, but one can replace it. Then the flip must not start.
kubectl delete storageclass ring1
yq 'select(.kind == "StorageClass") | .mountOptions = ["ip=192.0.2.1"]' "$SITE/r1-store-ot.yaml" | kubectl create -f -
expect_refused "live StorageClass ring1 drifted" bash scripts/epoch-flip.sh t "$SITE"
kubectl delete storageclass ring1
kubectl apply -f "$SITE/r1-store-ot.yaml"
bash scripts/epoch-flip.sh t "$SITE"
wait_tcp_allow ring4-edge r4-old r2-svc.ring2-inventory.svc.cluster.local 8443
echo "  OK: epoch-flip.sh refused to run with another class of the same name, and flipped with the storage in place."

echo "[9/9] Giving the ring pods names from a SPIRE of their own and flipping to t-plus-1 with them..."
# With the commands and the proxies of OPERATIONS.md, in a copy of this repository that has the manifests of step 8.
mkdir "$GATE_TMP/copy"
ln -s "$PWD/OPERATIONS.md" "$PWD/scripts" "$PWD/spiffe" "$GATE_TMP/copy"
ln -s "$SITE" "$GATE_TMP/copy/manifests"
(
  cd "$GATE_TMP/copy"
  timeout 300 bash -ec "$(documented "Give the Rings Names" 1)"
  bash -ec "$(documented "Give the Rings Names" 2)" | grep "on epoch=t,"
)
bash scripts/validate-cnp.sh --require-cluster "$SITE"
AGENT=$(yq 'select(.kind == "DaemonSet") | .spec.template.spec.containers[0].image' spiffe/spire.yaml)
PROXY=$(documented "Give the Rings Names" 4 | yq -o json -I 0 '.containers[0]')
# A pod with a proxy from OPERATIONS.md, a program next to it, and SPIRE's own program, which asks for the names of the pod:
# <ring> <name> <number of the code block there> <what the program does> [yq expression]
with_names() {
  yq "${5:-.}" <<EOF | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata: { name: $2, namespace: ring${1#r}, labels: { ring: $1, app: $2 } }
spec:
  automountServiceAccountToken: false
  securityContext: { runAsNonRoot: true, runAsUser: 65534, seccompProfile: { type: RuntimeDefault } }
$(documented "Give the Rings Names" "$3" | sed 's/^ //')
    - name: program
      image: $BUSYBOX
      command: [sh, -c, "$4"]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
    - name: ask
      image: $AGENT
      command: [/opt/spire/bin/spire-agent, api, watch, -socketPath, /spiffe/agent.sock]
      volumeMounts: [{ name: names, mountPath: /spiffe, readOnly: true }]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
EOF
}
wait_name() { # <namespace> <pod> <what it has to get>
  local got=""
  for _ in $(seq 1 60); do
    got=$(kubectl -n "$1" exec "$2" -c ask -- /opt/spire/bin/spire-agent api fetch x509 -socketPath /spiffe/agent.sock 2>&1 |
      grep -oE "spiffe://.*|no identity issued" || true)
    if [ "$got" = "$3" ]; then return; fi
    sleep 1
  done
  echo "FAIL: $1/$2 got '$got' instead of '$3'!" >&2; exit 1
}
# The service in R2 is on another node than the pods in R4. In its own pod, there is also a proxy that asks it with the name of
# R2. The pods in R4 have one that expects the name of R0 from it, and one that does not say its own.
SLEEP="sleep 3600"
with_names r2-inventory inventory 3 "while true; do echo ok | nc -l -s 127.0.0.1 -p 8080; done" \
  ".spec.nodeName = \"$CLUSTER-control-plane\" | .spec.containers += ($PROXY | .name = \"from-r2\" |
    .args[] |= sub(\"inventory.ring2-inventory.svc.cluster.local\", \"127.0.0.1\") | .args[] |= sub(\"8080\", \"8081\"))"
kubectl -n ring2-inventory create service clusterip inventory --tcp=8443
for epoch in t t-plus-1; do
  with_names r4-edge "edge-$epoch" 4 "$SLEEP" ".metadata.labels.epoch = \"$epoch\" | .spec.containers += [
    ($PROXY | .name = \"to-r0\" | .args[] |= sub(\"ring2-inventory$\", \"ring0-identity\") | .args[] |= sub(\"8080\", \"8081\")),
    ($PROXY | .name = \"nameless\" | .args += [\"--disable-authentication\"] | .args[] |= sub(\"8080\", \"8082\"))]"
done
for ring in r0-identity r1-store-ot r3-pii; do with_names "$ring" named 4 "$SLEEP"; done
for ring in r0-identity r1-store-ot r3-pii; do
  kubectl -n "ring${ring#r}" wait --for=condition=Ready pod/named --timeout=120s
  wait_name "ring${ring#r}" named "spiffe://rings.example/ring${ring#r}"
done
kubectl -n ring2-inventory wait --for=condition=Ready pod/inventory --timeout=120s
kubectl -n ring4-edge wait --for=condition=Ready pod/edge-t pod/edge-t-plus-1 --timeout=120s
wait_name ring2-inventory inventory spiffe://rings.example/ring2-inventory
wait_name ring4-edge edge-t spiffe://rings.example/ring4-edge/t
wait_name ring4-edge edge-t-plus-1 "no identity issued"
# The server has an entry for each pod of the rings that may have a name, bound to the agent on the node of the pod, and no more.
kubectl -n ring-spire exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server entry show -output json > /tmp/entries.json
kubectl get pods -A -o json > /tmp/pods.json
kubectl get nodes -o json > /tmp/nodes.json
python3 - <<'PY'
import json
entries, pods, nodes = (json.load(open(f"/tmp/{name}.json")) for name in ("entries", "pods", "nodes"))
node = {n["metadata"]["name"]: n["metadata"]["uid"] for n in nodes["items"]}
have = sorted((e["spiffe_id"]["path"], e["parent_id"]["path"], [s["value"] for s in e["selectors"]]) for e in entries["entries"])
want = sorted(("/" + m["namespace"] + ("/t" if m["namespace"] == "ring4-edge" else ""),
               "/spire/agent/k8s_psat/rings/" + node[p["spec"]["nodeName"]], ["pod-uid:" + m["uid"]])
              for p in pods["items"] for m in [p["metadata"]] if m["namespace"][:4] == "ring" and m["namespace"] != "ring-spire"
              and m["labels"].get("epoch", "t") == "t")
assert have == want and len({parent for _, parent, _ in have}) == 2, f"\nFAIL: the server has {have}\nexpected {want}"
PY
echo "  OK: each ring pod got the name of its ring, on its own node only, and in R4 only the live epoch got one."

# What the service in R2 answers through a proxy: <namespace> <pod> <port of the proxy>
answer() { kubectl -n "$1" exec "$2" -c program -- sh -c "nc -w 5 127.0.0.1 $3 </dev/null" 2>/dev/null || true; }
wait_answer() { # <pod in R4>
  for _ in $(seq 1 30); do
    if [ "$(answer ring4-edge "$1" 8080)" = ok ]; then return; fi
    sleep 2
  done
  echo "FAIL: ring4-edge/$1 got no answer from the service in R2:" >&2
  kubectl -n ring4-edge logs "$1" -c names --tail=20 >&2
  kubectl -n ring2-inventory logs inventory -c names --tail=20 >&2; exit 1
}
no_answer() { # <namespace> <pod> <port of the proxy> [namespace/pod of the proxy that refused, its container, and what its log says]
  [ -z "$(answer "$1" "$2" "$3")" ] || { echo "FAIL: the service in R2 answered $1/$2 on port $3!" >&2; exit 1; }
  [ -z "${4:-}" ] || kubectl -n "${4%/*}" logs "${4#*/}" -c "$5" > /tmp/proxy.out
  [ -z "${4:-}" ] || grep -qE "$6" /tmp/proxy.out || {
    echo "FAIL: $4 refused, but not because of the name:" >&2; tail -20 /tmp/proxy.out >&2; exit 1; }
}
wait_answer edge-t
no_answer ring4-edge edge-t 8081 ring4-edge/edge-t to-r0 "error on dial: unauthorized"
no_answer ring4-edge edge-t 8082 ring2-inventory/inventory names "handshake .*: tls: client didn't provide a certificate"
no_answer ring2-inventory inventory 8081 ring2-inventory/inventory names "handshake from 127\.0\.0\.1:.*: unauthorized"
no_answer ring4-edge edge-t-plus-1 8080
echo "  OK: R4 and R2 proved their names to each other. A wrong name on either side and no name were refused."

# A rule that nobody has signed gives a pod of R4 the name of R3. Then the flip must not start.
yq 'select(.metadata.name == "ring4-edge") | .metadata.name = "more" | .spec.spiffeIDTemplate = "spiffe://rings.example/ring3-pii"' \
  spiffe/ring-names.yaml | kubectl apply -f -
expect_refused "who gets a name from SPIRE is not as signed: ['more']" bash scripts/epoch-flip.sh t-plus-1 "$SITE"
kubectl delete clusterspiffeids.spire.spiffe.io more
wait_name ring4-edge edge-t-plus-1 "no identity issued"
RC=0
LOST=ring4-edge PATH="$GATE_TMP/lossy:$PATH" bash scripts/epoch-flip.sh t-plus-1 "$SITE" || RC=$?
[ "$RC" -eq 4 ] || { echo "FAIL: flip with a lost reply for the names exited $RC, expected 4 (rolled back)!" >&2; exit 1; }
bash scripts/epoch-flip.sh check "$SITE" | grep "on epoch=t,"
echo "  OK: epoch-flip.sh refused to run with a rule for names that nobody signed, and rolled back when the reply was lost."

bash scripts/epoch-flip.sh t-plus-1 "$SITE"
wait_name ring4-edge edge-t-plus-1 spiffe://rings.example/ring4-edge/t-plus-1
wait_name ring4-edge edge-t "no identity issued"
wait_answer edge-t-plus-1
no_answer ring4-edge edge-t 8080
# As if a flip had put back the policies, but not the names. OPERATIONS.md has the command for that, too.
bash -c "$(documented "If R0 and R2 May Differ" 2)"
expect_refused "who gets a name from SPIRE is not as signed: ['ring4-edge']" bash scripts/epoch-flip.sh check "$SITE"
bash -c "$(documented "If R0 and R2 May Differ" 3)"
bash scripts/epoch-flip.sh check "$SITE" | grep "on epoch=t,"
echo "  OK: a flip moves the names in R4 with the policies, and the commands in OPERATIONS.md repair names that differ from them."
echo "PASS: live cluster CRD dry-run, admission guard, datapath/DNS canary, epoch-flip barrier, storage, and names verified."
