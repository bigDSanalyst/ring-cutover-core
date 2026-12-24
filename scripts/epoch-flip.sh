#!/usr/bin/env bash
# Full-cluster live-vs-disk CNP/CCNP drift check + atomic full-/spec JSON-patch epoch flip
# + confirmed rollback on patch or barrier failure + per-node cilium-dbg barrier.
# Exit codes (cutover_gate.py adds 20):
#   0    flipped, all agents converged
#   1-5  epochs unchanged: preflight failed, or the flip was rolled back and the old specs read back
#   6    rollback not confirmed: r0 and r2 may be on different epochs
#   7    flipped, but the post-barrier CCNP re-check failed: a cluster-wide policy may be overriding it
set -euo pipefail
NEW_EPOCH="${1:?usage: epoch-flip.sh <t|t-plus-1> [manifests_dir]}"
MANIFESTS_DIR="${2:-manifests}"
case "$NEW_EPOCH" in
  t)        OLD_EPOCH="t-plus-1" ;;
  t-plus-1) OLD_EPOCH="t" ;;
  *) echo "ERROR: illegal epoch: $NEW_EPOCH" >&2; exit 2 ;;
esac

READY=$(kubectl -n ring4-edge get pods -l "ring=r4-edge,epoch=$NEW_EPOCH" \
        -o jsonpath='{range .items[*]}{range .status.conditions[?(@.type=="Ready")]}{.status}{"\n"}{end}{end}' \
        | grep -cx "True" || true)
[ "$READY" -ge 1 ] || { echo "ERROR: no Ready R4 pods with epoch=$NEW_EPOCH" >&2; exit 3; }

# 1. Full live-vs-disk CNP + CCNP drift check AND export exact expected specs for atomic patch
PATCH_TMP=$(mktemp -d)
trap 'rm -rf "$PATCH_TMP"' EXIT
python3 - "$MANIFESTS_DIR" "$OLD_EPOCH" "$NEW_EPOCH" "$PATCH_TMP" <<'PY'
import copy, json, pathlib, subprocess, sys, yaml

class _StrictLoader(yaml.SafeLoader):
    pass

def _strict_mapping(loader, node, deep=False):
    mapping = {}
    for k_node, v_node in node.value:
        k = loader.construct_object(k_node, deep=deep)
        if k in mapping:
            raise ValueError(f"Duplicate YAML key: {k!r}")
        mapping[k] = loader.construct_object(v_node, deep=deep)
    return mapping

_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _strict_mapping)

def _strict_load_all(stream):
    return yaml.load_all(stream, Loader=_StrictLoader)


mdir = pathlib.Path(sys.argv[1])
old_ep, new_ep = sys.argv[2], sys.argv[3]
out_dir = pathlib.Path(sys.argv[4])

RING_NS = ["ring0-identity", "ring1-store-ot", "ring2-inventory", "ring3-pii", "ring4-edge"]
R4_POLS = {("ring0-identity", "r0-allow-r4-edge"), ("ring2-inventory", "r2-allow-r4-edge")}

# Reject any CiliumClusterwideNetworkPolicy
ccnp_raw = subprocess.check_output(["kubectl", "get", "ccnp", "-o", "json"], text=True)
ccnps = json.loads(ccnp_raw).get("items") or []
if ccnps:
    names = [c.get("metadata", {}).get("name") for c in ccnps]
    print(f"ERROR: unexpected CiliumClusterwideNetworkPolicy present: {names}", file=sys.stderr)
    sys.exit(4)

disk_cnps = {}
for p in sorted(mdir.glob("*.yaml")):
    for doc in _strict_load_all(p.read_text(encoding="utf-8")):
        if isinstance(doc, dict) and doc.get("kind") == "CiliumNetworkPolicy":
            ns = doc["metadata"]["namespace"]
            name = doc["metadata"]["name"]
            spec = copy.deepcopy(doc["spec"])
            if (ns, name) in R4_POLS:
                spec["ingress"][0]["fromEndpoints"][0]["matchLabels"]["epoch"] = old_ep
            disk_cnps[(ns, name)] = spec

live_cnps = {}
for ns in RING_NS:
    raw = subprocess.check_output(["kubectl", "-n", ns, "get", "cnp", "-o", "json"], text=True)
    for item in (json.loads(raw).get("items") or []):
        live_cnps[(ns, item["metadata"]["name"])] = item["spec"]

if set(live_cnps.keys()) != set(disk_cnps.keys()):
    extra = sorted(set(live_cnps.keys()) - set(disk_cnps.keys()))
    missing = sorted(set(disk_cnps.keys()) - set(live_cnps.keys()))
    print(f"ERROR: live CNP inventory drifted! extra={extra}, missing={missing}", file=sys.stderr)
    sys.exit(4)

for key, disk_spec in disk_cnps.items():
    if live_cnps[key] != disk_spec:
        print(f"ERROR: live CNP {key[0]}/{key[1]} spec drifted from signed manifests!", file=sys.stderr)
        sys.exit(4)

# Live default-deny NetworkPolicy, Namespace label and admission guard checks
def drift(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(4)

def kget(*args):
    try:
        return json.loads(subprocess.check_output(["kubectl", *args, "-o", "json"], text=True))
    except subprocess.CalledProcessError:
        drift(f"kubectl {' '.join(args)} failed")

def norm(s):
    return " ".join((s or "").split())

RING_FOR_NS = {
    "ring0-identity": "r0-identity", "ring1-store-ot": "r1-store-ot", "ring2-inventory": "r2-inventory",
    "ring3-pii": "r3-pii", "ring4-edge": "r4-edge",
}
disk_np, disk_vap, disk_vapb = set(), None, None
for p in sorted(mdir.glob("*.yaml")):
    for doc in _strict_load_all(p.read_text(encoding="utf-8")):
        if not isinstance(doc, dict):
            continue
        if doc.get("kind") == "NetworkPolicy":
            disk_np.add((doc["metadata"]["namespace"], doc["metadata"]["name"]))
        elif doc.get("kind") == "ValidatingAdmissionPolicy":
            disk_vap = doc["spec"]
        elif doc.get("kind") == "ValidatingAdmissionPolicyBinding":
            disk_vapb = doc["spec"]
if disk_vap is None or disk_vapb is None:
    drift("signed manifests carry no ValidatingAdmissionPolicy/Binding")

live_np = set()
for ns in RING_NS:
    for item in (kget("-n", ns, "get", "networkpolicy").get("items") or []):
        np_name = item["metadata"]["name"]
        s = item.get("spec") or {}
        if s.get("podSelector") != {} or set(s.get("policyTypes") or []) != {"Ingress", "Egress"} or s.get("ingress") or s.get("egress"):
            drift(f"live NetworkPolicy {ns}/{np_name} is not a pure default-deny")
        live_np.add((ns, np_name))
if live_np != disk_np:
    drift(f"live NetworkPolicy inventory drifted! extra={sorted(live_np - disk_np)}, missing={sorted(disk_np - live_np)}")

for ns, ring in RING_FOR_NS.items():
    labels = (kget("get", "ns", ns).get("metadata") or {}).get("labels") or {}
    # Kubernetes and other tools add labels of their own. Only these decide what is enforced: `ring` binds the guard,
    # and an old enforce-version would weaken baseline.
    got = {k: v for k, v in labels.items() if k == "ring" or k.startswith("pod-security.kubernetes.io/")}
    want = {"ring": ring, "pod-security.kubernetes.io/enforce": "baseline"}
    if got != want:
        drift(f"live Namespace {ns} labels drifted: got {got}, expected {want}")

vap = kget("get", "validatingadmissionpolicy", "ring-label-integrity-guard").get("spec") or {}
mc = vap.get("matchConstraints") or {}
rr = mc.get("resourceRules") or []
want_exprs = [norm(v.get("expression")) for v in (disk_vap.get("validations") or [])]
got_exprs = [norm(v.get("expression")) for v in (vap.get("validations") or [])]
if (vap.get("failurePolicy") != "Fail" or vap.get("matchConditions") or vap.get("paramKind")
        or got_exprs != want_exprs or len(rr) != 1 or sorted(rr[0].get("resources") or []) != ["pods", "pods/ephemeralcontainers"]
        or sorted(rr[0].get("operations") or []) != ["CREATE", "UPDATE"]
        or mc.get("excludeResourceRules") or mc.get("namespaceSelector") or mc.get("objectSelector")):
    drift("live ValidatingAdmissionPolicy ring-label-integrity-guard drifted from signed manifests")

vapb = kget("get", "validatingadmissionpolicybinding", "ring-label-integrity-guard-binding").get("spec") or {}
mr = vapb.get("matchResources") or {}
if (vapb.get("policyName") != "ring-label-integrity-guard" or vapb.get("validationActions") != ["Deny"]
        or vapb.get("paramRef") or mr.get("resourceRules") or mr.get("excludeResourceRules") or mr.get("objectSelector")
        or mr.get("namespaceSelector") != disk_vapb["matchResources"]["namespaceSelector"]):
    drift("live ValidatingAdmissionPolicyBinding ring-label-integrity-guard-binding drifted from signed manifests")

# Write atomic whole-/spec test+replace JSON patches (forward and rollback)
for ns, name in sorted(R4_POLS):
    pre_spec = disk_cnps[(ns, name)]
    post_spec = copy.deepcopy(pre_spec)
    post_spec["ingress"][0]["fromEndpoints"][0]["matchLabels"]["epoch"] = new_ep
    fwd = [
        {"op": "test", "path": "/spec", "value": pre_spec},
        {"op": "replace", "path": "/spec/ingress/0/fromEndpoints/0/matchLabels/epoch", "value": new_ep},
    ]
    rev = [
        {"op": "test", "path": "/spec", "value": post_spec},
        {"op": "replace", "path": "/spec/ingress/0/fromEndpoints/0/matchLabels/epoch", "value": old_ep},
    ]
    (out_dir / f"{name}.fwd.json").write_text(json.dumps(fwd), encoding="ascii")
    (out_dir / f"{name}.rev.json").write_text(json.dumps(rev), encoding="ascii")
PY

mapfile -t CILIUM_PODS < <(kubectl -n kube-system get pods -l k8s-app=cilium \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
[ "${#CILIUM_PODS[@]}" -ge 1 ] || { echo "ERROR: no Cilium agent pods" >&2; exit 5; }

declare -A PRE_REV
for pod in "${CILIUM_PODS[@]}"; do
  pol_out=$(kubectl -n kube-system exec "$pod" -c cilium-agent -- cilium-dbg policy get 2>/dev/null) || true
  rev=$(printf '%s\n' "$pol_out" | awk '/[Rr]evision:/ {print $NF; exit}')
  [[ "$rev" =~ ^[0-9]+$ ]] || { echo "ERROR: could not read numeric policy revision from $pod (got '$rev')" >&2; exit 5; }
  PRE_REV["$pod"]="$rev"
done

apply_patch_file() {
  local ns="$1" name="$2" pfile="$3"
  kubectl -n "$ns" patch cnp "$name" --type=json --patch-file "$pfile"
}

# Restore one policy. A failed kubectl patch may still have been applied (the reply was lost), so its
# exit status is ignored, forward and back: only the live spec, read back, says where the policy is.
undo() {
  local ns="$1" name="$2"
  apply_patch_file "$ns" "$name" "$PATCH_TMP/$name.rev.json" || true
  kubectl -n "$ns" get cnp "$name" -o json | python3 -c '
import json, sys
old_spec = json.load(open(sys.argv[1]))[0]["value"]
sys.exit(json.load(sys.stdin)["spec"] != old_spec)' "$PATCH_TMP/$name.fwd.json"
}

rollback_and_exit() {
  local code="$1" confirmed=1
  echo "ROLLBACK: reverting r0-allow-r4-edge and r2-allow-r4-edge to $OLD_EPOCH..." >&2
  undo ring0-identity  r0-allow-r4-edge || confirmed=0
  undo ring2-inventory r2-allow-r4-edge || confirmed=0
  if [ "$confirmed" = 0 ]; then
    echo "CRITICAL: rollback not confirmed -- R4-edge epoch state is indeterminate" >&2
    exit 6
  fi
  exit "$code"
}

# From the first patch on, every failure is handled below. A message that cannot be written (log disk full,
# reader gone) must not end the script with the epochs flipped or split.
set +e
trap '' PIPE

if ! { apply_patch_file ring2-inventory r2-allow-r4-edge "$PATCH_TMP/r2-allow-r4-edge.fwd.json" &&
       apply_patch_file ring0-identity  r0-allow-r4-edge "$PATCH_TMP/r0-allow-r4-edge.fwd.json"; }; then
  echo "ERROR: atomic /spec patch failed" >&2
  rollback_and_exit 4
fi
echo "PATCHED: epoch $OLD_EPOCH -> $NEW_EPOCH on both R4-edge policies (verifying datapath barrier...)"

for pod in "${CILIUM_PODS[@]}"; do
  target_rev=$(( PRE_REV["$pod"] + 2 ))
  if ! kubectl -n kube-system exec "$pod" -c cilium-agent -- \
       cilium-dbg policy wait "$target_rev" --max-wait-time 30; then
    echo "ERROR: $pod did not reach revision >= $target_rev within 30s" >&2
    rollback_and_exit 5
  fi
  pol_out=$(kubectl -n kube-system exec "$pod" -c cilium-agent -- cilium-dbg policy get 2>/dev/null) || pol_out=""
  if [[ "$pol_out" != *"\"$NEW_EPOCH\""* ]]; then
    echo "ERROR: $pod policy store does not reflect epoch=$NEW_EPOCH" >&2
    rollback_and_exit 5
  fi
  if [[ "$pol_out" == *"\"$OLD_EPOCH\""* ]]; then
    echo "ERROR: $pod policy store still admits epoch=$OLD_EPOCH" >&2
    rollback_and_exit 5
  fi
done
# Post-barrier CCNP re-check (fail-closed: narrows race window for late cluster-wide policies)
if ! LATE_CCNP=$(kubectl get ccnp -o json | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('items', [])))"); then
  echo "ERROR: Post-barrier CCNP re-check failed (kubectl/JSON error); epoch=$NEW_EPOCH is live, manual inspection required!" >&2
  exit 7
fi
if [ "$LATE_CCNP" != "0" ]; then
  echo "ERROR: Post-barrier CCNP drift detected ($LATE_CCNP CCNP(s) present); epoch=$NEW_EPOCH is live, manual inspection required!" >&2
  exit 7
fi

echo "OK: all ${#CILIUM_PODS[@]} Cilium agent(s) converged to >= PRE_REV+2 with epoch=$NEW_EPOCH."
exit 0
