#!/usr/bin/env bash
# v12 fail-closed manifest validator:
#   - Flat directory + exact filename allowlist
#   - Global Kubernetes kind allowlist (blocks CCNP and unknown CRDs)
#   - Namespace-keyed (never filename-keyed) SPIFFE, R4<->R1 air-gap, r4-edge epoch/8443
#   - Strict NetworkPolicy allowlist (only the 5 rN-default-deny policies)
#   - Strict per-(namespace, direction) entity allowlist (blocks world-ipv4, cluster, all, etc.)
#   - Mandatory L3 peer selector per CNP rule (blocks L4-only allow-all & empty {} peers & matchExpressions)
#   - L7 DNS lock: **.svc.cluster.local
#   - Exact Namespace labels + ValidatingAdmissionPolicy CEL expression verification
set -euo pipefail
DIR="${1:-manifests}"
fail=0
bad() { printf '  FAIL: %s\n' "$*" >&2; fail=1; }

echo "== 0. Flat layout & exact filename allowlist =="
if find "$DIR" -mindepth 1 -maxdepth 1 -type d | grep -q .; then
  bad "subdirectories are forbidden inside $DIR"
fi
EXPECTED_FILES="admission-ring-guard.yaml namespaces.yaml r0-identity.yaml r1-store-ot.yaml r2-inventory.yaml r3-pii.yaml r4-edge.yaml"
for req in $EXPECTED_FILES; do
  [ -f "$DIR/$req" ] || bad "missing required manifest: $DIR/$req"
done
for f in "$DIR"/*; do
  [ -e "$f" ] || continue
  base=$(basename "$f")
  case " $EXPECTED_FILES " in
    *" $base "*) ;;
    *) bad "unexpected file in $DIR: $base" ;;
  esac
done
[ "$fail" -eq 0 ] || { echo "FAIL: manifest file set check failed" >&2; exit 1; }

echo "== 1. YAML syntax =="
for f in "$DIR"/*.yaml; do yq -e '.' "$f" >/dev/null || bad "parse error: $f"; done

echo "== 2. Structural & security invariants (strict allowlist, namespace-keyed) =="
python3 - "$DIR" <<'PY' || fail=1
import pathlib
import sys
import yaml

DIR = pathlib.Path(sys.argv[1])
bad = False

def fail_msg(msg: str) -> None:
    global bad
    print(f"  FAIL: {msg}", file=sys.stderr)
    bad = True

ALLOWED_KINDS = {
    "Namespace",
    "NetworkPolicy",
    "CiliumNetworkPolicy",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
}
NS_FOR_RING = {
    "r0-identity": "ring0-identity",
    "r1-store-ot": "ring1-store-ot",
    "r2-inventory": "ring2-inventory",
    "r3-pii": "ring3-pii",
    "r4-edge": "ring4-edge",
}
RING_FOR_NS = {v: k for k, v in NS_FOR_RING.items()}
DEFAULT_DENY_FOR_NS = {
    "ring0-identity": "r0-default-deny",
    "ring1-store-ot": "r1-default-deny",
    "ring2-inventory": "r2-default-deny",
    "ring3-pii": "r3-default-deny",
    "ring4-edge": "r4-default-deny",
}
# Strict entity allowlist: (namespace, direction) -> {entity: required_exact_port_set}
ENTITY_ALLOWLIST = {
    ("ring4-edge", "ingress"): {"world": {"443"}},
    ("ring0-identity", "ingress"): {"health": {"8081"}},
    ("ring0-identity", "egress"): {"kube-apiserver": {"6443"}},
}
FORBIDDEN_RULE_KEYS = {
    "fromCIDR", "toCIDR", "fromCIDRSet", "toCIDRSet",
    "toFQDNs", "fromGroups", "toGroups", "toServices",
}
KUBE_DNS_LABELS = {
    "k8s:io.kubernetes.pod.namespace": "kube-system",
    "k8s:k8s-app": "kube-dns",
}
EXPECTED_VAP_EXPRS = [
    "!has(object.metadata.labels) || !('ring' in object.metadata.labels) || "
    "(object.metadata.namespace == 'ring0-identity' && object.metadata.labels['ring'] == 'r0-identity') || "
    "(object.metadata.namespace == 'ring1-store-ot' && object.metadata.labels['ring'] == 'r1-store-ot') || "
    "(object.metadata.namespace == 'ring2-inventory' && object.metadata.labels['ring'] == 'r2-inventory') || "
    "(object.metadata.namespace == 'ring3-pii' && object.metadata.labels['ring'] == 'r3-pii') || "
    "(object.metadata.namespace == 'ring4-edge' && object.metadata.labels['ring'] == 'r4-edge')",
    "!has(object.metadata.labels) || !('epoch' in object.metadata.labels) || "
    "(object.metadata.namespace == 'ring4-edge' && object.metadata.labels['epoch'] in ['t', 't-plus-1'])",
    "object.metadata.namespace == 'ring0-identity' || "
    "(has(object.spec.automountServiceAccountToken) && object.spec.automountServiceAccountToken == false)",
]

def norm(s: str) -> str:
    return " ".join((s or "").split())

found_ns = {}
found_dd = set()
vap_ok = False
vapb_ok = False

for p in sorted(DIR.glob("*.yaml")):
    for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
        if not doc:
            continue
        if not isinstance(doc, dict):
            fail_msg(f"{p.name}: non-mapping YAML document")
            continue
        kind = doc.get("kind")
        if kind not in ALLOWED_KINDS:
            fail_msg(f"{p.name}: forbidden Kubernetes kind {kind!r} (allowed: {sorted(ALLOWED_KINDS)})")
            continue
        meta = doc.get("metadata") or {}
        ns = meta.get("namespace")
        name = meta.get("name")
        spec = doc.get("spec") or {}

        if kind == "Namespace":
            if name not in RING_FOR_NS:
                fail_msg(f"{p.name}: unexpected Namespace {name!r}")
                continue
            labels = meta.get("labels") or {}
            if labels.get("ring") != RING_FOR_NS[name]:
                fail_msg(f"{p.name}: Namespace {name!r} has ring={labels.get('ring')!r}, expected {RING_FOR_NS[name]!r}")
            if "epoch" in labels:
                fail_msg(f"{p.name}: Namespace {name!r} must not carry static epoch label")
            found_ns[name] = labels

        elif kind == "NetworkPolicy":
            if doc.get("apiVersion") != "networking.k8s.io/v1":
                fail_msg(f"{p.name}/{name}: NetworkPolicy must use apiVersion networking.k8s.io/v1")
                continue
            if ns not in DEFAULT_DENY_FOR_NS or DEFAULT_DENY_FOR_NS[ns] != name:
                fail_msg(f"{p.name}: unauthorized NetworkPolicy {ns}/{name} (only r0..r4-default-deny allowed)")
                continue
            if ns in found_dd:
                fail_msg(f"{p.name}: duplicate default-deny NetworkPolicy for {ns}")
                continue
            found_dd.add(ns)
            if spec.get("podSelector") != {}:
                fail_msg(f"{ns}: default-deny podSelector must be {{}} (got {spec.get('podSelector')!r})")
            pt = set(spec.get("policyTypes") or [])
            if pt != {"Ingress", "Egress"}:
                fail_msg(f"{ns}: default-deny policyTypes must be {{Ingress, Egress}} (got {pt!r})")
            if spec.get("ingress") is not None or spec.get("egress") is not None:
                fail_msg(f"{ns}: default-deny NetworkPolicy must not carry ingress/egress allow rules")

        elif kind == "ValidatingAdmissionPolicy":
            if name != "ring-label-integrity-guard":
                fail_msg(f"{p.name}: unexpected ValidatingAdmissionPolicy {name!r}")
                continue
            if spec.get("failurePolicy") != "Fail":
                fail_msg(f"{p.name}: ValidatingAdmissionPolicy failurePolicy must be 'Fail'")
            got_exprs = [norm(v.get("expression", "")) for v in (spec.get("validations") or []) if isinstance(v, dict)]
            if got_exprs != EXPECTED_VAP_EXPRS:
                fail_msg(f"{p.name}: ValidatingAdmissionPolicy CEL expressions do not match required anti-spoofing rules")
            vap_ok = True

        elif kind == "ValidatingAdmissionPolicyBinding":
            if name != "ring-label-integrity-guard-binding":
                fail_msg(f"{p.name}: unexpected ValidatingAdmissionPolicyBinding {name!r}")
                continue
            if spec.get("policyName") != "ring-label-integrity-guard":
                fail_msg(f"{p.name}: Binding must reference ring-label-integrity-guard")
            if spec.get("validationActions") != ["Deny"]:
                fail_msg(f"{p.name}: Binding must use validationActions: [Deny]")
            me = ((spec.get("matchResources") or {}).get("namespaceSelector") or {}).get("matchExpressions") or []
            matched_vals = set()
            for expr in me:
                if isinstance(expr, dict) and expr.get("key") == "ring" and expr.get("operator") == "In":
                    matched_vals.update(expr.get("values") or [])
            if matched_vals != set(NS_FOR_RING.keys()):
                fail_msg(f"{p.name}: Binding namespaceSelector must select all 5 rings (got {sorted(matched_vals)})")
            vapb_ok = True

        elif kind == "CiliumNetworkPolicy":
            if ns not in RING_FOR_NS:
                fail_msg(f"{p.name}/{name}: CNP in unknown namespace {ns!r}")
                continue
            if spec.get("ingressDeny") is not None or spec.get("egressDeny") is not None:
                fail_msg(f"{p.name}/{name}: uses forbidden ingressDeny/egressDeny")
            if spec.get("enableDefaultDeny") is not None and not spec.get("ingress") and not spec.get("egress"):
                fail_msg(f"{p.name}/{name}: uses empty enableDefaultDeny CNP (use standard NetworkPolicy)")

            for direction, ep_field, ent_field in (
                ("ingress", "fromEndpoints", "fromEntities"),
                ("egress", "toEndpoints", "toEntities"),
            ):
                rules = spec.get(direction)
                if rules is None:
                    continue
                if not isinstance(rules, list):
                    fail_msg(f"{p.name}/{name}: {direction} must be a list")
                    continue
                for idx, rule in enumerate(rules):
                    if not isinstance(rule, dict) or rule == {}:
                        fail_msg(f"{p.name}/{name}: contains allow-all empty rule {{}} in {direction}")
                        continue
                    for fk in FORBIDDEN_RULE_KEYS:
                        if fk in rule:
                            fail_msg(f"{p.name}/{name}: uses forbidden key {fk!r} in {direction}")
                    eps = rule.get(ep_field) or []
                    ents = rule.get(ent_field) or []
                    if not eps and not ents:
                        fail_msg(f"{p.name}/{name}: {direction}[{idx}] missing L3 peer selector ({ep_field}/{ent_field}); L4-only allow-all forbidden")
                        continue

                    ports = [
                        str(x.get("port"))
                        for tp in (rule.get("toPorts") or [])
                        for x in (tp.get("ports") or [])
                    ]

                    # Strict entity allowlist
                    if ents:
                        allowed_for_dir = ENTITY_ALLOWLIST.get((ns, direction), {})
                        for ent in ents:
                            if ent not in allowed_for_dir:
                                fail_msg(f"{p.name}/{name}: entity {ent!r} not in allowlist for {ns} {direction}")
                            elif set(ports) != allowed_for_dir[ent]:
                                fail_msg(f"{p.name}/{name}: entity {ent!r} in {ns} {direction} ports must be {allowed_for_dir[ent]} (got {ports})")

                    # Strict endpoint peer checks (namespace-keyed)
                    if eps:
                        for peer in eps:
                            if not isinstance(peer, dict) or set(peer.keys()) != {"matchLabels"}:
                                fail_msg(f"{p.name}/{name}: {direction}[{idx}] peer must contain ONLY 'matchLabels' (no {{}} or matchExpressions): {peer!r}")
                                continue
                            labels = peer.get("matchLabels")
                            if not isinstance(labels, dict) or not labels:
                                fail_msg(f"{p.name}/{name}: {direction}[{idx}] peer matchLabels must be non-empty")
                                continue

                            # kube-dns exception (egress only, L7 DNS lock mandatory)
                            if direction == "egress" and labels == KUBE_DNS_LABELS:
                                if set(ports) != {"53"}:
                                    fail_msg(f"{p.name}/{name}: kube-dns egress must only allow port 53 (got {ports})")
                                dns_patterns = [
                                    d.get("matchPattern")
                                    for tp in (rule.get("toPorts") or [])
                                    for d in ((tp.get("rules") or {}).get("dns") or [])
                                ]
                                if dns_patterns != ["**.svc.cluster.local"]:
                                    fail_msg(f"{p.name}/{name}: kube-dns egress missing strict L7 DNS lock (**.svc.cluster.local), got {dns_patterns!r}")
                                continue

                            # All non-DNS endpoint rules MUST enforce SPIFFE auth
                            if (rule.get("authentication") or {}).get("mode") != "required":
                                fail_msg(f"{p.name}/{name}: {direction}[{idx}] endpoint rule missing authentication.mode=required")

                            ring = labels.get("ring")
                            if ring not in NS_FOR_RING:
                                fail_msg(f"{p.name}/{name}: {direction}[{idx}] peer missing valid 'ring' label (got {ring!r})")
                                continue
                            pinned = labels.get("k8s:io.kubernetes.pod.namespace")
                            if pinned != NS_FOR_RING[ring]:
                                fail_msg(f"{p.name}/{name}: peer ring={ring!r} pins namespace={pinned!r}, expected {NS_FOR_RING[ring]!r}")

                            # Bidirectional R4 <-> R1 air-gap (keyed by metadata.namespace!)
                            if ns == "ring1-store-ot" and ring == "r4-edge":
                                fail_msg(f"{p.name}/{name}: ring1-store-ot {direction} must never select r4-edge")
                            if ns == "ring4-edge" and ring == "r1-store-ot":
                                fail_msg(f"{p.name}/{name}: ring4-edge {direction} must never select r1-store-ot")

                            # Global r4-edge ingress guard (keyed by metadata.namespace!)
                            if direction == "ingress" and ring == "r4-edge":
                                if ns not in ("ring0-identity", "ring2-inventory"):
                                    fail_msg(f"{p.name}/{name}: r4-edge ingress forbidden in namespace {ns!r}")
                                ep = labels.get("epoch")
                                if ep not in ("t", "t-plus-1"):
                                    fail_msg(f"{p.name}/{name}: r4-edge ingress missing legal epoch ({ep!r})")
                                if set(ports) != {"8443"}:
                                    fail_msg(f"{p.name}/{name}: r4-edge ingress ports must be exactly {{'8443'}} (got {ports})")

if set(found_ns.keys()) != set(RING_FOR_NS.keys()):
    fail_msg(f"missing ring Namespace definitions: {sorted(set(RING_FOR_NS.keys()) - set(found_ns.keys()))}")
if found_dd != set(DEFAULT_DENY_FOR_NS.keys()):
    fail_msg(f"missing standard NetworkPolicy default-deny for: {sorted(set(DEFAULT_DENY_FOR_NS.keys()) - found_dd)}")
if not (vap_ok and vapb_ok):
    fail_msg("missing ring-label-integrity-guard ValidatingAdmissionPolicy or Binding")

sys.exit(1 if bad else 0)
PY

echo "== 3. kubectl server dry-run (when cluster reachable) =="
if command -v kubectl >/dev/null 2>&1 && kubectl cluster-info >/dev/null 2>&1; then
  kubectl apply --dry-run=server -f "$DIR/" >/dev/null || bad "kubectl server dry-run failed"
else
  echo "  SKIP: no cluster; structural invariants verified in 0-2"
fi

[ "$fail" -eq 0 ] && { echo "PASS: all CNP & admission invariants verified."; exit 0; } \
               || { echo "FAIL: validation failed -- DO NOT flip epoch." >&2; exit 1; }
