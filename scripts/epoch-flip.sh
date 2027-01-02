#!/usr/bin/env bash
# Full-cluster live-vs-disk drift check, also of what the Cilium agents enforce and encrypt + atomic full-/spec JSON-patch
# epoch flip + confirmed rollback on patch or barrier failure + per-node cilium-dbg barrier + the same drift check once more.
# If the manifests give the rings names (SPIRE), the rule for those of R4 follows the policies, right after the barrier.
# With `check` instead of an epoch, it only runs the drift check, for the epoch that is live. That changes nothing.
# Exit codes (cutover_gate.py adds 20):
#   0    flipped, all agents converged, everything else still as signed
#   1-5  epochs unchanged: preflight failed or was stopped, or the flip was rolled back and the old specs read back
#   6    rollback not confirmed: r0, r2 and the names may be on different epochs
#   7    flipped, but the drift check afterwards failed: stderr says what no longer matches or could not be read
set -euo pipefail

# A message that cannot be written (log disk full, reader gone) must change neither what happens nor the exit code.
trap '' PIPE XFSZ
say() { printf '%s\n' "$1" >&2 || true; }

# Runs a command and passes its messages on. Left alone, Python exits with 120 if it cannot write one, and kubectl dies if the
# reader has gone, whatever this script does about SIGPIPE: before it patches (a warning of the API server) or afterwards.
relay() {
  local log code=0
  log=$("$@" 2>&1) || code=$?
  [ -z "$log" ] || say "$log"
  return "$code"
}

NEW_EPOCH="${1:?usage: epoch-flip.sh <t|t-plus-1|check> [manifests_dir]}"
MANIFESTS_DIR="${2:-manifests}"
case "$NEW_EPOCH" in
  t)        OLD_EPOCH="t-plus-1" ;;
  t-plus-1) OLD_EPOCH="t" ;;
  check)    ;;
  *) say "ERROR: illegal epoch: $NEW_EPOCH"; exit 2 ;;
esac
# Always the full name: with cnp or ccnp, kubectl may pick another resource that someone has given the same name.
CNP=ciliumnetworkpolicies.cilium.io

# Compare everything live with the signed manifests, both R4-edge policies and the names of R4 being on epoch $1.
# With $2 and $3, also write the patches to epoch $2 and back into directory $3.
drift_check() {
  python3 - "$MANIFESTS_DIR" "$@" <<'PY'
import sys
sys.path = [p for p in sys.path if p]  # no imports from the current directory: nobody has signed a yaml.py there
import copy, ipaddress, json, pathlib, re, subprocess, yaml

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
live_ep = sys.argv[2]

RING_NS = ["ring0-identity", "ring1-store-ot", "ring2-inventory", "ring3-pii", "ring4-edge"]
R4_POLS = {("ring0-identity", "r0-allow-r4-edge"), ("ring2-inventory", "r2-allow-r4-edge")}

# Reject any CiliumClusterwideNetworkPolicy
ccnp_raw = subprocess.check_output(["kubectl", "get", "ciliumclusterwidenetworkpolicies.cilium.io", "-o", "json"], text=True)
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
                spec["ingress"][0]["fromEndpoints"][0]["matchLabels"]["epoch"] = live_ep
            disk_cnps[(ns, name)] = spec

live_cnps = {}
for ns in RING_NS:
    raw = subprocess.check_output(["kubectl", "-n", ns, "get", "ciliumnetworkpolicies.cilium.io", "-o", "json"], text=True)
    for item in (json.loads(raw).get("items") or []):
        # All there is but these four: Cilium also enforces the rules in a second field, `specs`.
        live_cnps[(ns, item["metadata"]["name"])] = {
            k: v for k, v in item.items() if k not in ("apiVersion", "kind", "metadata", "status")}

if set(live_cnps.keys()) != set(disk_cnps.keys()):
    extra = sorted(set(live_cnps.keys()) - set(disk_cnps.keys()))
    missing = sorted(set(disk_cnps.keys()) - set(live_cnps.keys()))
    print(f"ERROR: live CNP inventory drifted! extra={extra}, missing={missing}", file=sys.stderr)
    sys.exit(4)

for key, disk_spec in disk_cnps.items():
    if live_cnps[key] != {"spec": disk_spec}:
        print(f"ERROR: live CNP {key[0]}/{key[1]} drifted from signed manifests!", file=sys.stderr)
        sys.exit(4)

# Live default-deny NetworkPolicy, Namespace label, admission guard and storage checks
def drift(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(4)

def kget(*args, output=("-o", "json")):
    try:
        return json.loads(subprocess.check_output(["kubectl", *args, *output], text=True))
    except subprocess.CalledProcessError:
        drift(f"kubectl {' '.join(args)} failed")

disk_np, disk_ns, disk_vaps, disk_vapbs, disk_classes, disk_names = set(), {}, {}, {}, {}, {}
for p in sorted(mdir.glob("*.yaml")):
    for doc in _strict_load_all(p.read_text(encoding="utf-8")):
        if not isinstance(doc, dict):
            continue
        if doc.get("kind") == "NetworkPolicy":
            disk_np.add((doc["metadata"]["namespace"], doc["metadata"]["name"]))
        elif doc.get("kind") == "Namespace":
            disk_ns[doc["metadata"]["name"]] = doc["metadata"]["labels"]
        elif doc.get("kind") == "ValidatingAdmissionPolicy":
            disk_vaps[doc["metadata"]["name"]] = doc["spec"]
        elif doc.get("kind") == "ValidatingAdmissionPolicyBinding":
            disk_vapbs[doc["metadata"]["name"]] = doc["spec"]
        elif doc.get("kind") == "StorageClass":
            disk_classes[doc["metadata"]["name"]] = doc
        elif doc.get("kind") == "ClusterSPIFFEID":
            disk_names[doc["metadata"]["name"]] = doc["spec"]
if "ring-volume-guard" not in disk_vaps or not disk_vapbs:
    drift("signed manifests carry no ValidatingAdmissionPolicy/Binding, or none for volumes")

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

for ns in RING_NS:
    labels = (kget("get", "ns", ns).get("metadata") or {}).get("labels") or {}
    # Kubernetes and other tools add labels of their own, so compare only `ring` and those of Pod Security: also
    # enforce-version, because an old one would weaken the level.
    got = {k: v for k, v in labels.items() if k == "ring" or k.startswith("pod-security.kubernetes.io/")}
    if got != disk_ns.get(ns):
        drift(f"live Namespace {ns} labels drifted: got {got}, expected {disk_ns.get(ns)}")

# What Kubernetes itself adds. Everything else must be as signed, also a field that nobody here knows yet.
DEFAULTS = {"matchPolicy": "Equivalent", "namespaceSelector": {}, "objectSelector": {}}

for name, disk in disk_vaps.items():
    match = disk["matchConstraints"]
    rules = [{**rule, "scope": "*"} for rule in match["resourceRules"]]
    if kget("get", "validatingadmissionpolicy", name).get("spec") != {
            **disk, "matchConstraints": {**DEFAULTS, **match, "resourceRules": rules}}:
        drift(f"live ValidatingAdmissionPolicy {name} drifted from signed manifests")

for name, disk in disk_vapbs.items():
    want = {k: {**DEFAULTS, **v} if k == "matchResources" else v for k, v in disk.items()}
    if kget("get", "validatingadmissionpolicybinding", name).get("spec") != want:
        drift(f"live ValidatingAdmissionPolicyBinding {name} drifted from signed manifests")

# The rules let nobody make another volume for a ring. But one from before could show anything: a folder of the node, or the
# files of another ring. So each has to be of a storage class and a driver that the signed rule lists for this ring, with the
# mount options of the class, as if it had been made under the rules. There are no exceptions.
def settings(storage_class):
    return {k: v for k, v in storage_class.items() if k not in ("apiVersion", "kind", "metadata") and v not in (None, [], {})}

for name, disk in disk_classes.items():
    if settings(kget("get", "storageclasses.storage.k8s.io", name)) != {
            "reclaimPolicy": "Delete", "volumeBindingMode": "Immediate", **settings(disk)}:
        drift(f"live StorageClass {name} drifted from signed manifests")

entries = re.findall(r"r == '(\S+)' && object\.spec\.storageClassName == '(\S+)' && object\.spec\.csi\.driver == '(\S+)' &&",
                     " ".join(disk_vaps["ring-volume-guard"]["validations"][0]["expression"].split()))
strange = []
for volume in kget("get", "persistentvolumes")["items"]:
    spec = volume["spec"]
    claim, name = spec.get("claimRef") or {}, spec.get("storageClassName")
    if claim.get("namespace") in RING_NS and (
            (claim["namespace"], name, (spec.get("csi") or {}).get("driver")) not in entries
            or (spec.get("mountOptions") or []) != (disk_classes[name].get("mountOptions") or [])):
        strange.append(f"{volume['metadata']['name']} for {claim['namespace']}/{claim.get('name')}")
if strange:
    drift(f"the rings have volumes that no storage class listed in ring-volume-guard can have made: {strange}")

# SPIRE gives a name to whoever a live object of the class `rings` selects, whether someone has signed it or not.
if disk_names:
    disk_names["ring4-edge"]["podSelector"]["matchLabels"]["epoch"] = live_ep
live_names = {}
if any(group["name"] == "spire.spiffe.io" for group in kget("get", "--raw", "/apis", output=())["groups"]):
    live_names = {item["metadata"]["name"]: item["spec"] for item in kget("get", "clusterspiffeids.spire.spiffe.io")["items"]
                  if item["spec"].get("className") == "rings"}
if live_names != disk_names:
    drift("who gets a name from SPIRE is not as signed: "
          f"{sorted(k for k in {**live_names, **disk_names} if live_names.get(k) != disk_names.get(k))}")

# All of this can be right and the rules still not be in force: in audit mode, Cilium only logs; pods that are older than
# Cilium have no rules; 1.20.2 to 1.20.4 can lose those of a pod for good if an agent restarts while any policy changes
# (cilium/cilium#49091); and 1.21 no longer authenticates anyone. Rules from elsewhere can overrule them, too: from a
# ClusterNetworkPolicy of Kubernetes, or from a file on the node. Only the agents know, so ask them.
# The rules encrypt nothing. WireGuard does, between the nodes, and in strict mode no traffic between pods leaves a node or
# gets into one without it. An agent takes the keys of the other nodes from objects that others may change, too (CiliumNode).
# So they have to be the ones that the other agents have.
def ask(agent, *cmd):
    return subprocess.run(["kubectl", "-n", "kube-system", "exec", agent, "-c", "cilium-agent", "--", "cilium-dbg", *cmd],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout

# First line: the key of the agent and those of its peers. Then its settings. The answer starts with "jsonpath=", too.
WIREGUARD = ("jsonpath={.encryption.wireguard.interfaces[*].public-key} {.encryption.wireguard.interfaces[*].peers[*].public-key}"
             "{range .environment-variables[*]}{'\\n'}{@}{end}")
STRICT = {"enable-encryption-strict-mode-egress": "true", "enable-encryption-strict-mode-ingress": "true"}

for _ in range(7):  # an agent that has just started needs a few seconds
    pods, no_spire, others, ipv4, no_wireguard, in_clear, keys = {}, [], set(), {}, [], set(), {}
    for ns in RING_NS:
        for pod in kget("-n", ns, "get", "pods")["items"]:
            if pod["status"]["phase"] not in ("Succeeded", "Failed") and pod["status"].get("podIP"):
                pods[pod["status"]["podIP"]] = name = f"{ns}/{pod['metadata']['name']}"
                ipv4.update({a["ip"]: name for a in pod["status"]["podIPs"] if ":" not in a["ip"]})
    for agent in (a["metadata"]["name"] for a in kget("-n", "kube-system", "get", "pods", "-l", "k8s-app=cilium")["items"]):
        if ask(agent, "status", "-o", "jsonpath={.auth-certificate-provider.state}").strip() != "Ok":
            no_spire.append(agent)
        line, *settings = ask(agent, "debuginfo", "--output", WIREGUARD).removeprefix("jsonpath=").split("\n")
        settings = dict(setting.split(":", 1) for setting in settings if ":" in setting)
        if line.strip() and STRICT.items() <= settings.items():
            keys[agent] = line.split()
            strict = ipaddress.ip_network(settings["encryption-strict-egress-cidr"], strict=False)
            in_clear |= {name for address, name in ipv4.items() if ipaddress.ip_address(address) not in strict}
        else:
            no_wireguard.append(agent)
        for line in ask(agent, "endpoint", "list", "-o", "jsonpath={range [*]}{.status.policy.realized.policy-enabled}"
                        " {.status.networking.addressing[*]['ipv4', 'ipv6']}{'\\n'}{end}").splitlines():
            enforced, *addresses = line.split() or [None]
            if enforced == "both":
                for address in addresses:
                    pods.pop(address, None)
        try:
            rules = json.loads(json.loads(ask(agent, "policy", "get", "-o", "json"))["policy"])
        except ValueError:
            others.add(f"unknown, no answer from {agent}")
            continue
        for rule in rules:
            labels = {label["key"]: label["value"] for label in rule.get("Labels") or []}
            if labels.get("io.cilium.k8s.policy.derived-from") not in ("CiliumNetworkPolicy", "NetworkPolicy"):
                others.add(str(labels))
    own = {key for key, *_ in keys.values()}
    wrong = {
        "pods without rules in both directions": sorted(pods.values()),
        "agents without a connection to SPIRE": no_spire,
        "rules from elsewhere": sorted(others),
        "agents without WireGuard in strict mode": no_wireguard,
        "pods outside the range that has to be encrypted": sorted(in_clear),
        "agents that encrypt for other keys than those of the other agents": [] if no_wireguard else [
            agent for agent, (key, *peers) in keys.items() if sorted(peers) != sorted(own - {key})],
    }
    if not any(wrong.values()):
        break
    subprocess.run(["sleep", "5"])
else:
    drift("Cilium does not protect the rings: " + ", ".join(f"{what}: {which}" for what, which in wrong.items() if which))

if len(sys.argv) == 3:
    sys.exit()

# Write atomic whole-/spec test+replace JSON patches (forward and rollback)
new_ep, out_dir = sys.argv[3], pathlib.Path(sys.argv[4])

def write_patches(name, pre_spec, *path):
    post_spec = copy.deepcopy(pre_spec)
    labels = post_spec
    for key in path:
        labels = labels[key]
    labels["epoch"] = new_ep
    where = "/".join(["/spec", *map(str, path), "epoch"])
    for direction, spec, epoch in (("fwd", pre_spec, new_ep), ("rev", post_spec, live_ep)):
        patch = [{"op": "test", "path": "/spec", "value": spec}, {"op": "replace", "path": where, "value": epoch}]
        (out_dir / f"{name}.{direction}.json").write_text(json.dumps(patch), encoding="ascii")

for ns, name in sorted(R4_POLS):
    write_patches(name, disk_cnps[(ns, name)], "ingress", 0, "fromEndpoints", 0, "matchLabels")
if disk_names:
    write_patches("ring4-edge", disk_names["ring4-edge"], "podSelector", "matchLabels")
PY
}

find_agents() {
  mapfile -t CILIUM_PODS < <(kubectl -n kube-system get pods -l k8s-app=cilium \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
  [ "${#CILIUM_PODS[@]}" -ge 1 ] || { say "ERROR: no Cilium agent pods"; exit 5; }
}

if [ "$NEW_EPOCH" = check ]; then
  live=$(kubectl -n ring2-inventory get $CNP r2-allow-r4-edge -o jsonpath='{.spec.ingress[0].fromEndpoints[0].matchLabels.epoch}' 2>&1) ||
    { say "$live"; exit 1; }
  live="${live##*$'\n'}"  # The API server may send warnings, which stand before the epoch.
  case "$live" in t|t-plus-1) ;; *) say "ERROR: R2 admits R4 pods with epoch='$live'"; exit 4 ;; esac
  relay drift_check "$live"
  find_agents
  echo "OK: the cluster is as in $MANIFESTS_DIR, on epoch=$live, and Cilium enforces the rules of every ring pod and encrypts between the nodes." || true
  exit 0
fi

# Until the first patch, a closed terminal, Ctrl-C or kill stops the flip.
trap 'say "STOPPED: nothing has been patched."; exit 1' HUP INT QUIT TERM

READY=$(kubectl -n ring4-edge get pods -l "ring=r4-edge,epoch=$NEW_EPOCH" \
        -o jsonpath='{range .items[*]}{range .status.conditions[?(@.type=="Ready")]}{.status}{"\n"}{end}{end}' \
        | grep -cx "True" || true)
[ "$READY" -ge 1 ] || { say "ERROR: no Ready R4 pods with epoch=$NEW_EPOCH"; exit 3; }

PATCH_TMP=$(mktemp -d)
trap 'rm -rf "$PATCH_TMP"' EXIT
relay drift_check "$OLD_EPOCH" "$NEW_EPOCH" "$PATCH_TMP"

find_agents

declare -A PRE_REV
for pod in "${CILIUM_PODS[@]}"; do
  pol_out=$(kubectl -n kube-system exec "$pod" -c cilium-agent -- cilium-dbg policy get 2>/dev/null) || true
  rev=$(printf '%s\n' "$pol_out" | awk '/[Rr]evision:/ {print $NF; exit}')
  [[ "$rev" =~ ^[0-9]+$ ]] || { say "ERROR: could not read numeric policy revision from $pod (got '$rev')"; exit 5; }
  PRE_REV["$pod"]="$rev"
done

# What says which epoch is live: kind, namespace and name. The last one has no namespace, and kubectl ignores the one here.
R2=("$CNP" ring2-inventory r2-allow-r4-edge)
R0=("$CNP" ring0-identity r0-allow-r4-edge)
NAMES=(clusterspiffeids.spire.spiffe.io ring4-edge ring4-edge)
with_names() { [ -e "$PATCH_TMP/ring4-edge.fwd.json" ]; }

move() {
  local kind="$1" ns="$2" name="$3" direction="$4"
  kubectl -n "$ns" patch "$kind" "$name" --type=json --patch-file "$PATCH_TMP/$name.$direction.json"
}

# Restore one of them. A failed kubectl patch may still have been applied (the reply was lost), so its
# exit status is ignored, forward and back: only the live spec, read back, says where it is.
undo() {
  local kind="$1" ns="$2" name="$3"
  move "$@" rev || true
  kubectl -n "$ns" get "$kind" "$name" -o json | python3 -I -c '
import json, sys
old_spec = json.load(open(sys.argv[1]))[0]["value"]
sys.exit(json.load(sys.stdin)["spec"] != old_spec)' "$PATCH_TMP/$name.fwd.json"
}

rollback_and_exit() {
  local code="$1" confirmed=1
  echo "ROLLBACK: reverting r0-allow-r4-edge, r2-allow-r4-edge and the names, if there are any, to $OLD_EPOCH..." >&2
  ! with_names || relay undo "${NAMES[@]}" || confirmed=0
  relay undo "${R0[@]}" || confirmed=0
  relay undo "${R2[@]}" || confirmed=0
  if [ "$confirmed" = 0 ]; then
    echo "CRITICAL: rollback not confirmed -- R4-edge epoch state is indeterminate" >&2
    exit 6
  fi
  exit "$code"
}

# From the first patch on, every failure is handled below: none may end the script with the epochs flipped or split.
# Nor may a closed terminal, Ctrl-C, Ctrl-Z or kill. What still dies from kill and Ctrl-\ is kubectl: a failure like any other.
set +e
trap '' HUP INT QUIT TERM TSTP

if ! { relay move "${R2[@]}" fwd && relay move "${R0[@]}" fwd; }; then
  echo "ERROR: atomic /spec patch failed" >&2
  rollback_and_exit 4
fi
echo "PATCHED: epoch $OLD_EPOCH -> $NEW_EPOCH on both R4-edge policies (verifying datapath barrier...)"

for pod in "${CILIUM_PODS[@]}"; do
  target_rev=$(( PRE_REV["$pod"] + 2 ))
  if ! relay kubectl -n kube-system exec "$pod" -c cilium-agent -- \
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
# The names follow only now that the old epoch has no path any more. Until then, it kept its name, and the new one had none. So
# at no time does a pod get in without both.
if with_names; then
  if ! relay move "${NAMES[@]}" fwd; then
    echo "ERROR: atomic /spec patch of the names failed" >&2
    rollback_and_exit 4
  fi
  echo "PATCHED: epoch $OLD_EPOCH -> $NEW_EPOCH in the names for R4 (SPIRE follows within seconds)"
fi
# Anything may have changed while the agents converged, so compare everything again.
if ! relay drift_check "$NEW_EPOCH"; then
  echo "ERROR: flipped, but the drift check afterwards failed (see above); epoch=$NEW_EPOCH is live, manual inspection required!" >&2
  exit 7
fi

echo "OK: all ${#CILIUM_PODS[@]} Cilium agent(s) converged to >= PRE_REV+2 with epoch=$NEW_EPOCH."
exit 0
