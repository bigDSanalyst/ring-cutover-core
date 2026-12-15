#!/usr/bin/env bash
# live-kind-test.sh -- Live cluster integration harness for v12.
# Requires: docker, kind, kubectl, yq, cilium CLI.
# Flips the remaining [LOOK] items to [run]:
#   1. kubectl apply --dry-run=server against real Cilium CRDs
#   2. ValidatingAdmissionPolicy anti-spoofing + automountServiceAccountToken guard
#   3. Live datapath & L7 DNS canary (NEW_EPOCH allowed, OLD_EPOCH / R4->R1 / unlabeled / external DNS dropped)
#   4. epoch-flip.sh live cilium-dbg revision barrier + post-flip traffic inversion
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
trap 'kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true' EXIT

echo "[1/7] Creating kind cluster ($CLUSTER) without default CNI..."
kind create cluster --name "$CLUSTER" --config - <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
nodes:
  - role: control-plane
  - role: worker
EOF

echo "[2/7] Installing Cilium with SPIRE mutual authentication..."
if ! cilium install --version 1.20.3 \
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

echo "[3/7] Creating ring namespaces & running validate-cnp.sh with live server dry-run..."
kubectl apply -f manifests/namespaces.yaml
bash scripts/validate-cnp.sh --require-cluster manifests

echo "[4/7] Applying namespaces, ValidatingAdmissionPolicy, and ring policies..."
kubectl apply -f manifests/namespaces.yaml
kubectl apply -f manifests/admission-ring-guard.yaml
kubectl apply -f manifests/r0-identity.yaml -f manifests/r1-store-ot.yaml \
              -f manifests/r2-inventory.yaml -f manifests/r3-pii.yaml -f manifests/r4-edge.yaml

echo "[5/7] Verifying ValidatingAdmissionPolicy anti-spoofing & token guard..."
# Wait for API server ValidatingAdmissionPolicy informer/CEL compiler to sync
for _ in $(seq 1 15); do
  if ! kubectl -n ring4-edge run vap-sync-probe --dry-run=server --image=busybox --labels="ring=r0-identity" --restart=Never -- sleep 1 >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
if kubectl -n ring4-edge apply -f - >/tmp/adm-spoof.out 2>&1 <<'EOF'
apiVersion: v1
kind: Pod
metadata: { name: spoof-ring, labels: { ring: r0-identity } }
spec:
  automountServiceAccountToken: false
  containers: [{ name: c, image: busybox:1.36, command: ["sleep", "30"] }]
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

if kubectl -n ring4-edge apply -f - >/tmp/adm-token.out 2>&1 <<'EOF'
apiVersion: v1
kind: Pod
metadata: { name: token-leak, labels: { ring: r4-edge, epoch: t-plus-1 } }
spec:
  automountServiceAccountToken: true
  containers: [{ name: c, image: busybox:1.36, command: ["sleep", "30"] }]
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

echo "[6/7] Deploying canary pods & verifying pre-flip datapath + L7 DNS lock..."
kubectl apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata: { name: r2-svc, namespace: ring2-inventory, labels: { ring: r2-inventory } }
spec:
  automountServiceAccountToken: false
  containers:
    - name: srv
      image: busybox:1.36
      command: ["sh", "-c", "while true; do printf 'HTTP/1.1 200 OK\\r\\n\\r\\nok\\n' | nc -l -p 8443; done"]
      ports: [{ containerPort: 8443 }]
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
  containers:
    - name: srv
      image: busybox:1.36
      command: ["sh", "-c", "while true; do printf 'ok\\n' | nc -l -p 8444; done"]
      ports: [{ containerPort: 8444 }]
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
  containers: [{ name: c, image: busybox:1.36, command: ["sleep", "600"] }]
---
apiVersion: v1
kind: Pod
metadata: { name: r4-new, namespace: ring4-edge, labels: { ring: r4-edge, epoch: t-plus-1 } }
spec:
  automountServiceAccountToken: false
  containers: [{ name: c, image: busybox:1.36, command: ["sleep", "600"] }]
---
apiVersion: v1
kind: Pod
metadata: { name: unlabeled, namespace: ring2-inventory }
spec:
  automountServiceAccountToken: false
  containers: [{ name: c, image: busybox:1.36, command: ["sleep", "600"] }]
EOF

kubectl -n ring2-inventory wait --for=condition=Ready pod/r2-svc pod/unlabeled --timeout=90s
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
if kubectl -n ring2-inventory exec unlabeled -- nc -zv -w 3 r2-svc.ring2-inventory.svc.cluster.local 8443 >/dev/null 2>&1; then
  echo "FAIL: unlabeled pod escaped standard NetworkPolicy default-deny!" >&2; exit 1
fi
if kubectl -n ring4-edge exec r4-new -- nslookup example.com >/dev/null 2>&1; then
  echo "FAIL: external DNS lookup succeeded (L7 DNS exfiltration lock failed)!" >&2; exit 1
fi
echo "  OK: pre-flip canary + OT air-gap + default-deny + L7 DNS lock verified."

echo "[7/7] Executing live epoch-flip.sh (t-plus-1 -> t) and verifying traffic inversion..."
bash scripts/epoch-flip.sh t

wait_tcp_allow ring4-edge r4-old r2-svc.ring2-inventory.svc.cluster.local 8443
if kubectl -n ring4-edge exec r4-new -- nc -zv -w 3 r2-svc.ring2-inventory.svc.cluster.local 8443 >/dev/null 2>&1; then
  echo "FAIL: post-flip OLD_EPOCH (t-plus-1) still reached R2:8443!" >&2; exit 1
fi
echo "PASS: live cluster CRD dry-run, admission guard, datapath/DNS canary, and epoch-flip barrier verified."
