#!/usr/bin/env bash
# v12.1 fail-closed manifest validator:
#   - Flat directory + exact filename allowlist (rejects dotfiles, symlinks, subdirs), one more file for a site with names
#   - Strict YAML loader rejecting duplicate mapping keys
#   - Top-level key allowlist (blocks specs: plural on CNPs)
#   - Exact Namespace labels: ring and pod-security.kubernetes.io/enforce (blocks weaker levels, enforce-version, etc.)
#   - Strict ValidatingAdmissionPolicy & Binding checks (blocks matchConditions, matchLabels)
#   - Storage: reads the entries from the rule about volumes, writes both rules that depend on them anew and compares; exactly
#     one entry for each signed StorageClass, and none without
#   - Names for SPIRE: none, or exactly the two rules, that for R4 on the epoch of the policies
#   - Strict per-direction CNP rule-key allowlists (blocks fromNodes/toNodes/icmps/etc.)
#   - Exact (port, protocol) allowlists (blocks endPort & protocol wildcards)
#   - Strict single-toPorts L7 DNS lock (blocks extra toPorts, matchName, http rules)
#   - Exact ring-to-ring topology matrix + single-epoch / single-peer r4-edge ingress lock
#   - --require-cluster fails closed if Section 3 server dry-run cannot reach a cluster
set -euo pipefail

REQUIRE_CLUSTER=0
DIR=""
for arg in "$@"; do
  case "$arg" in
    --require-cluster) REQUIRE_CLUSTER=1 ;;
    *) DIR="$arg" ;;
  esac
done
DIR="${DIR:-manifests}"

fail=0
bad() { printf '  FAIL: %s\n' "$*" >&2; fail=1; }

echo "== 0. Flat layout & exact filename allowlist =="
EXPECTED_FILES="admission-ring-guard.yaml namespaces.yaml r0-identity.yaml r1-store-ot.yaml r2-inventory.yaml r3-pii.yaml r4-edge.yaml"
OPTIONAL_FILES="ring-names.yaml"
for req in $EXPECTED_FILES; do
  [ -f "$DIR/$req" ] && [ ! -L "$DIR/$req" ] || bad "missing or non-regular required manifest: $DIR/$req"
done
while IFS= read -r -d '' entry; do
  base=$(basename "$entry")
  if [ -L "$entry" ] || [ -d "$entry" ] || [ ! -f "$entry" ]; then
    bad "non-regular entry forbidden in $DIR: $base"
    continue
  fi
  case " $EXPECTED_FILES $OPTIONAL_FILES " in
    *" $base "*) ;;
    *) bad "unexpected file in $DIR: $base" ;;
  esac
done < <(find "$DIR" -mindepth 1 -maxdepth 1 -print0)
[ "$fail" -eq 0 ] || { echo "FAIL: manifest file set check failed" >&2; exit 1; }

echo "== 1. YAML syntax =="
for f in "$DIR"/*.yaml; do yq -e '.' "$f" >/dev/null || bad "parse error: $f"; done

echo "== 2. Structural & security invariants (strict allowlist, namespace-keyed) =="
python3 - "$DIR" <<'PY' || fail=1
import sys
sys.path = [p for p in sys.path if p]  # no imports from the current directory: nobody has signed a yaml.py there
import pathlib
import re
import stat
import os
import yaml

def _read_text_nofollow(path):
    fd = os.open(str(path), os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f'Non-regular manifest rejected: {path}')
        chunks = []
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            chunks.append(b)
        return b''.join(chunks).decode('ascii')
    finally:
        os.close(fd)


DIR = pathlib.Path(sys.argv[1])
bad = False

def fail_msg(msg: str) -> None:
    global bad
    print(f"  FAIL: {msg}", file=sys.stderr)
    bad = True

class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys."""

def _no_dup_mapping(loader, node, deep=False):
    mapping = {}
    for k_node, v_node in node.value:
        k = loader.construct_object(k_node, deep=deep)
        if k in mapping:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {k!r}", k_node.start_mark
            )
        mapping[k] = loader.construct_object(v_node, deep=deep)
    return mapping

_StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_dup_mapping
)

ALLOWED_KINDS = {
    "Namespace",
    "NetworkPolicy",
    "CiliumNetworkPolicy",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
    "StorageClass",
    "ClusterSPIFFEID",
}
ALLOWED_TOP_KEYS = {"apiVersion", "kind", "metadata", "spec"}
STORAGE_CLASS_TOP_KEYS = {"apiVersion", "kind", "metadata", "provisioner", "parameters", "reclaimPolicy", "mountOptions",
                          "allowVolumeExpansion", "volumeBindingMode", "allowedTopologies"}
API_VERSION_FOR_KIND = {
    "Namespace": "v1",
    "NetworkPolicy": "networking.k8s.io/v1",
    "CiliumNetworkPolicy": "cilium.io/v2",
    "ValidatingAdmissionPolicy": "admissionregistration.k8s.io/v1",
    "ValidatingAdmissionPolicyBinding": "admissionregistration.k8s.io/v1",
    "StorageClass": "storage.k8s.io/v1",
    "ClusterSPIFFEID": "spire.spiffe.io/v1alpha1",
}
META_KEYS_FOR_KIND = {
    "Namespace": {"name", "labels"},
    "NetworkPolicy": {"name", "namespace"},
    "CiliumNetworkPolicy": {"name", "namespace"},
    "ValidatingAdmissionPolicy": {"name"},
    "ValidatingAdmissionPolicyBinding": {"name"},
    "StorageClass": {"name"},
    "ClusterSPIFFEID": {"name"},
}
seen_objects = set()
ALLOWED_CNP_SPEC_KEYS = {"endpointSelector", "ingress", "egress"}
ALLOWED_RULE_KEYS = {
    "ingress": {"fromEndpoints", "fromEntities", "authentication", "toPorts"},
    "egress": {"toEndpoints", "toEntities", "authentication", "toPorts"},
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
ENTITY_ALLOWLIST = {
    ("ring4-edge", "ingress"): {"world": {("443", "TCP")}},
    ("ring0-identity", "ingress"): {"health": {("8081", "TCP")}},
    ("ring0-identity", "egress"): {"kube-apiserver": {("6443", "TCP")}},
}
TOPOLOGY_ALLOWLIST = {
    ("ring0-identity", "ingress", "r1-store-ot"): {("8443", "TCP")},
    ("ring0-identity", "ingress", "r2-inventory"): {("8443", "TCP")},
    ("ring0-identity", "ingress", "r3-pii"): {("8443", "TCP")},
    ("ring0-identity", "ingress", "r4-edge"): {("8443", "TCP")},
    ("ring1-store-ot", "ingress", "r2-inventory"): {("8444", "TCP")},
    ("ring1-store-ot", "egress", "r0-identity"): {("8443", "TCP")},
    ("ring2-inventory", "ingress", "r3-pii"): {("9443", "TCP")},
    ("ring2-inventory", "ingress", "r4-edge"): {("8443", "TCP")},
    ("ring2-inventory", "egress", "r0-identity"): {("8443", "TCP")},
    ("ring2-inventory", "egress", "r1-store-ot"): {("8444", "TCP")},
    ("ring2-inventory", "egress", "r3-pii"): {("9443", "TCP")},
    ("ring3-pii", "ingress", "r2-inventory"): {("9443", "TCP")},
    ("ring3-pii", "egress", "r0-identity"): {("8443", "TCP")},
    ("ring3-pii", "egress", "r2-inventory"): {("9443", "TCP")},
    ("ring4-edge", "egress", "r0-identity"): {("8443", "TCP")},
    ("ring4-edge", "egress", "r2-inventory"): {("8443", "TCP")},
}
KUBE_DNS_LABELS = {
    "k8s:io.kubernetes.pod.namespace": "kube-system",
    "k8s:k8s-app": "kube-dns",
}
POD_GUARD_EXPRS = [
    "has(object.metadata.labels) && 'ring' in object.metadata.labels && ((object.metadata.namespace == 'ring0-identity' && object.metadata.labels['ring'] == 'r0-identity') || (object.metadata.namespace == 'ring1-store-ot' && object.metadata.labels['ring'] == 'r1-store-ot') || (object.metadata.namespace == 'ring2-inventory' && object.metadata.labels['ring'] == 'r2-inventory') || (object.metadata.namespace == 'ring3-pii' && object.metadata.labels['ring'] == 'r3-pii') || (object.metadata.namespace == 'ring4-edge' && object.metadata.labels['ring'] == 'r4-edge'))",
    "object.metadata.namespace == 'ring4-edge' ? (has(object.metadata.labels) && 'epoch' in object.metadata.labels && object.metadata.labels['epoch'] in ['t', 't-plus-1']) : (!has(object.metadata.labels) || !('epoch' in object.metadata.labels))",
    "object.metadata.namespace == 'ring0-identity' || (has(object.spec.automountServiceAccountToken) && object.spec.automountServiceAccountToken == false && (!has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.projected) || !has(v.projected.sources) || type(v.projected.sources) != list || v.projected.sources.all(s, has(s.secret) || has(s.configMap) || has(s.downwardAPI) || has(s.clusterTrustBundle)))))",
    '!(has(object.spec.hostNetwork) && object.spec.hostNetwork) && !(has(object.spec.hostPID) && object.spec.hostPID) && !(has(object.spec.hostIPC) && object.spec.hostIPC) && (!has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.hostPath))) && object.spec.containers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged) && (!has(object.spec.initContainers) || object.spec.initContainers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged)) && (!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged))',
    "object.spec.containers.all(c, (!has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0)) && (!has(c.securityContext) || !has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(n, !n.matches('[^A-Za-z_]') && !n.matches('(?i)^(CAP_)?(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)$')))) && (!has(object.spec.initContainers) || object.spec.initContainers.all(c, (!has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0)) && (!has(c.securityContext) || !has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(n, !n.matches('[^A-Za-z_]') && !n.matches('(?i)^(CAP_)?(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)$'))))) && (!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.all(c, (!has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0)) && (!has(c.securityContext) || !has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(n, !n.matches('[^A-Za-z_]') && !n.matches('(?i)^(CAP_)?(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)$')))))",
]
SECRET_GUARD_EXPRS = [
    "object.metadata.namespace == 'ring0-identity' || object.type != 'kubernetes.io/service-account-token' || (request.operation == 'UPDATE' && object.metadata.annotations['kubernetes.io/service-account.name'] == oldObject.metadata.annotations['kubernetes.io/service-account.name'])",
]
CAPABILITY_GUARD_EXPRS = [
    "object.metadata.namespace == 'ring0-identity' || (object.spec.containers.all(c, has(c.securityContext) && has(c.securityContext.capabilities) && has(c.securityContext.capabilities.drop) && 'ALL' in c.securityContext.capabilities.drop && (!has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(n, n == 'NET_BIND_SERVICE'))) && (!has(object.spec.initContainers) || object.spec.initContainers.all(c, has(c.securityContext) && has(c.securityContext.capabilities) && has(c.securityContext.capabilities.drop) && 'ALL' in c.securityContext.capabilities.drop && (!has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(n, n == 'NET_BIND_SERVICE')))) && (!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.all(c, has(c.securityContext) && has(c.securityContext.capabilities) && has(c.securityContext.capabilities.drop) && 'ALL' in c.securityContext.capabilities.drop && (!has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(n, n == 'NET_BIND_SERVICE')))))",
]
IMAGE_GUARD_EXPRS = [
    "object.spec.containers.all(c, c.image.matches('@sha256:[0-9a-f]{64}$') || (request.operation == 'UPDATE' && oldObject.spec.containers.exists(o, o.image == c.image))) && (!has(object.spec.initContainers) || object.spec.initContainers.all(c, c.image.matches('@sha256:[0-9a-f]{64}$') || (request.operation == 'UPDATE' && has(oldObject.spec.initContainers) && oldObject.spec.initContainers.exists(o, o.image == c.image)))) && (!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.all(c, c.image.matches('@sha256:[0-9a-f]{64}$') || (request.operation == 'UPDATE' && has(oldObject.spec.ephemeralContainers) && oldObject.spec.ephemeralContainers.exists(o, o.image == c.image)))) && (request.operation == 'UPDATE' || !has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.image) || v.image.reference.matches('@sha256:[0-9a-f]{64}$')))",
]
RELABEL_GUARD_EXPRS = [
    "['ring', 'epoch'].all(l, request.operation == 'CREATE' ? !has(object.metadata.labels) || !(l in object.metadata.labels) : (has(object.metadata.labels) && l in object.metadata.labels ? object.metadata.labels[l] : '/') == (has(oldObject.metadata.labels) && l in oldObject.metadata.labels ? oldObject.metadata.labels[l] : '/'))",
]

POD_VOLUME_GUARD_EXPRS = [
    "!has(object.spec.volumes) || object.spec.volumes.all(v, has(v.configMap) || has(v.downwardAPI) || has(v.emptyDir) || has(v.ephemeral) || has(v.image) || has(v.persistentVolumeClaim) || has(v.projected) || has(v.secret) || (has(v.csi) && v.csi.driver == 'csi.spiffe.io' && has(v.csi.readOnly) && v.csi.readOnly))",
]

# An entry says which account makes the volumes of which storage class for which ring, and with which driver. All entries stand
# in the first rule of ring-volume-guard. No value contains a quote, a backslash or a space, which could change what the rule
# means without changing what is read here.
ENTRY = re.compile(r"\(r == '([^'\\\s]+)' && object\.spec\.storageClassName == '([^'\\\s]+)' && "
                   r"object\.spec\.csi\.driver == '([^'\\\s]+)' && request\.userInfo\.username == '([^'\\\s]+)'\)")

def storage_exprs(entries):
    """The expressions of the two policies that depend on the entries."""
    rings = "[" + ", ".join(f"'{ns}'" for ns in RING_FOR_NS) + "]"
    claim = "request.operation == 'UPDATE'"
    volume = "request.operation == 'UPDATE' && has(oldObject.spec.claimRef) && has(oldObject.spec.claimRef.namespace) && oldObject.spec.claimRef.namespace == r"
    if entries:
        asked = " || ".join(f"(object.metadata.namespace == '{ns}' && object.spec.storageClassName == '{sc}')" for ns, sc, _, _ in entries)
        made = " || ".join(f"(r == '{ns}' && object.spec.storageClassName == '{sc}' && object.spec.csi.driver == '{driver}' && request.userInfo.username == '{account}')" for ns, sc, driver, account in entries)
        claim += f" || (has(object.spec.storageClassName) && ({asked}) && !has(object.spec.dataSource) && !has(object.spec.dataSourceRef))"
        volume = f"({volume}) || (request.operation == 'CREATE' && has(object.spec.csi) && has(object.spec.storageClassName) && ({made}))"
    return {
        "ring-claim-guard": [
            claim,
            "!has(object.spec.volumeAttributesClassName) || (request.operation == 'UPDATE' && has(oldObject.spec.volumeAttributesClassName) && object.spec.volumeAttributesClassName == oldObject.spec.volumeAttributesClassName)",
        ],
        "ring-volume-guard": [
            f"{rings}.all(r, (has(object.spec.claimRef) && has(object.spec.claimRef.namespace) && object.spec.claimRef.namespace == r) == ({volume}))",
            f"request.operation == 'CREATE' || !has(object.spec.claimRef) || !has(object.spec.claimRef.namespace) || !(object.spec.claimRef.namespace in {rings}) || (has(object.spec.mountOptions) == has(oldObject.spec.mountOptions) && (!has(object.spec.mountOptions) || object.spec.mountOptions == oldObject.spec.mountOptions))",
        ],
    }

def name_rules(epoch):
    """Who gets which name from SPIRE: R0 to R3 that of their namespace, and R4 one with the epoch, but only this epoch."""
    *others, r4 = RING_FOR_NS
    name = "spiffe://{{ .TrustDomain }}/{{ .PodMeta.Namespace }}"
    return {
        "rings": {
            "className": "rings", "spiffeIDTemplate": name, "ttl": "5m",
            "namespaceSelector": {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "In", "values": others}]}},
        r4: {
            "className": "rings", "spiffeIDTemplate": name + '/{{ index .PodMeta.Labels "epoch" }}', "ttl": "5m",
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": r4}},
            "podSelector": {"matchLabels": {"epoch": epoch}}},
    }

def vap_rule(operations, resources):
    return {"apiGroups": [""], "apiVersions": ["v1"], "operations": operations, "resources": resources}

# ValidatingAdmissionPolicy -> its resourceRules and CEL expressions (None: see storage_exprs). The binding of each is called
# <policy>-binding.
EXPECTED_VAPS = {
    "ring-label-integrity-guard": ([vap_rule(["CREATE", "UPDATE"], ["pods", "pods/ephemeralcontainers"])], POD_GUARD_EXPRS),
    "ring-secret-guard": ([vap_rule(["CREATE", "UPDATE"], ["secrets"])], SECRET_GUARD_EXPRS),
    "ring-capability-guard": ([vap_rule(["CREATE"], ["pods"]), vap_rule(["UPDATE"], ["pods/ephemeralcontainers"])],
                              CAPABILITY_GUARD_EXPRS),
    "ring-image-guard": ([vap_rule(["CREATE", "UPDATE"], ["pods", "pods/ephemeralcontainers"])], IMAGE_GUARD_EXPRS),
    "ring-relabel-guard": ([vap_rule(["UPDATE"], ["pods", "pods/*"]), vap_rule(["CREATE"], ["pods/binding", "bindings"])],
                           RELABEL_GUARD_EXPRS),
    "ring-pod-volume-guard": ([vap_rule(["CREATE"], ["pods"])], POD_VOLUME_GUARD_EXPRS),
    "ring-claim-guard": ([vap_rule(["CREATE", "UPDATE"], ["persistentvolumeclaims"])], None),
    "ring-volume-guard": ([vap_rule(["CREATE", "UPDATE"], ["persistentvolumes"])], None),
}
# What a binding covers: the ring namespaces, by the label that the API server sets itself. A PersistentVolume has no
# namespace, so the binding of ring-volume-guard covers them all.
GUARDED_NAMESPACES = {"matchResources": {"namespaceSelector": {"matchExpressions": [
    {"key": "kubernetes.io/metadata.name", "operator": "In", "values": list(RING_FOR_NS)}]}}}
R4_INGRESS_POLICY_FOR_NS = {
    "ring0-identity": "r0-allow-r4-edge",
    "ring2-inventory": "r2-allow-r4-edge",
}

def norm(s: str) -> str:
    return " ".join((s or "").split())

def extract_ports(rule: dict, ctx: str, allow_rules: bool = False) -> set:
    out = set()
    allowed_tp_keys = {"ports", "rules"} if allow_rules else {"ports"}
    for tp in (rule.get("toPorts") or []):
        if not isinstance(tp, dict) or not set(tp.keys()) <= allowed_tp_keys:
            fail_msg(f"{ctx}: unexpected keys in toPorts entry: {sorted(tp.keys()) if isinstance(tp, dict) else tp!r}")
            continue
        if not isinstance(tp.get("ports"), list) or not tp["ports"]:
            fail_msg(f"{ctx}: every toPorts entry must carry a non-empty ports list")
            continue
        for x in (tp.get("ports") or []):
            if not isinstance(x, dict) or set(x.keys()) != {"port", "protocol"}:
                fail_msg(f"{ctx}: port entry must contain ONLY 'port' and 'protocol' (no endPort): {x!r}")
                continue
            out.add((str(x["port"]), str(x["protocol"])))
    return out

found_ns = {}
found_dd = set()
r4_ingress_epochs = {}
found_vaps, found_vapbs = set(), set()
found_storage_exprs, storage_classes, found_names = {}, {}, {}

for p in sorted(DIR.glob("*.yaml")):
    raw_text = _read_text_nofollow(p)
    for ln_no, line in enumerate(raw_text.splitlines(), 1):
        if line.startswith("---") and line.rstrip() != "---":
            fail_msg(f"{p.name}:{ln_no}: content on a document separator line is forbidden")
    try:
        docs = list(yaml.load_all(raw_text, Loader=_StrictLoader))
    except yaml.YAMLError as exc:
        fail_msg(f"{p.name}: strict YAML error: {exc}")
        continue
    for doc in docs:
        if not doc:
            continue
        if not isinstance(doc, dict):
            fail_msg(f"{p.name}: non-mapping YAML document")
            continue
        kind = doc.get("kind")
        extra_top = set(doc.keys()) - (STORAGE_CLASS_TOP_KEYS if kind == "StorageClass" else ALLOWED_TOP_KEYS)
        if extra_top:
            fail_msg(f"{p.name}: forbidden top-level keys {sorted(extra_top)} (e.g. specs: plural)")
            continue
        if kind not in ALLOWED_KINDS:
            fail_msg(f"{p.name}: forbidden Kubernetes kind {kind!r}")
            continue
        meta = doc.get("metadata") or {}
        ns = meta.get("namespace")
        name = meta.get("name")
        spec = doc.get("spec") or {}
        if doc.get("apiVersion") != API_VERSION_FOR_KIND[kind]:
            fail_msg(f"{p.name}/{name}: {kind} must use apiVersion {API_VERSION_FOR_KIND[kind]!r} (got {doc.get('apiVersion')!r})")
            continue
        if set(meta.keys()) != META_KEYS_FOR_KIND[kind]:
            fail_msg(f"{p.name}/{name}: {kind} metadata keys must be exactly {sorted(META_KEYS_FOR_KIND[kind])} (got {sorted(meta.keys())})")
            continue
        ident = (kind, ns, name)
        if ident in seen_objects:
            fail_msg(f"{p.name}: duplicate object {kind} {ns}/{name}")
            continue
        seen_objects.add(ident)

        if kind == "Namespace":
            if name not in RING_FOR_NS:
                fail_msg(f"{p.name}: unexpected Namespace {name!r}")
                continue
            labels = meta.get("labels") or {}
            level = "baseline" if name == "ring0-identity" else "restricted"
            expected_labels = {"ring": RING_FOR_NS[name], "pod-security.kubernetes.io/enforce": level}
            if labels != expected_labels:
                fail_msg(f"{p.name}: Namespace {name!r} labels must be exact {expected_labels!r} (got {labels!r})")
            found_ns[name] = labels

        elif kind == "NetworkPolicy":
            if doc.get("apiVersion") != "networking.k8s.io/v1":
                fail_msg(f"{p.name}/{name}: NetworkPolicy must use apiVersion networking.k8s.io/v1")
                continue
            if ns not in DEFAULT_DENY_FOR_NS or DEFAULT_DENY_FOR_NS[ns] != name:
                fail_msg(f"{p.name}: unauthorized NetworkPolicy {ns}/{name}")
                continue
            if ns in found_dd:
                fail_msg(f"{p.name}: duplicate default-deny NetworkPolicy for {ns}")
                continue
            found_dd.add(ns)
            if spec.get("podSelector") != {}:
                fail_msg(f"{ns}: default-deny podSelector must be {{}}")
            if set(spec.get("policyTypes") or []) != {"Ingress", "Egress"}:
                fail_msg(f"{ns}: default-deny policyTypes must be {{Ingress, Egress}}")
            if spec.get("ingress") is not None or spec.get("egress") is not None:
                fail_msg(f"{ns}: default-deny NetworkPolicy must not carry allow rules")

        elif kind == "ValidatingAdmissionPolicy":
            if name not in EXPECTED_VAPS:
                fail_msg(f"{p.name}: unexpected ValidatingAdmissionPolicy {name!r}")
                continue
            want_rules, want_exprs = EXPECTED_VAPS[name]
            extra_spec = set(spec.keys()) - {"failurePolicy", "matchConstraints", "validations"}
            if extra_spec:
                fail_msg(f"{p.name}: ValidatingAdmissionPolicy has forbidden spec keys {sorted(extra_spec)}")
            if spec.get("failurePolicy") != "Fail":
                fail_msg(f"{p.name}: ValidatingAdmissionPolicy failurePolicy must be 'Fail'")
            mc = spec.get("matchConstraints") or {}
            if not isinstance(mc, dict) or set(mc.keys()) != {"resourceRules"} or mc.get("resourceRules") != want_rules:
                fail_msg(f"{p.name}: {name} matchConstraints must be exactly {want_rules}")
            got_exprs = [norm(v.get("expression", "")) for v in (spec.get("validations") or []) if isinstance(v, dict)]
            if want_exprs is None:
                found_storage_exprs[name] = got_exprs
            elif got_exprs != want_exprs:
                fail_msg(f"{p.name}: {name} CEL expressions do not match required rules")
            found_vaps.add(name)

        elif kind == "ValidatingAdmissionPolicyBinding":
            policy = str(name).removesuffix("-binding")
            if policy not in EXPECTED_VAPS or name == policy:
                fail_msg(f"{p.name}: unexpected ValidatingAdmissionPolicyBinding {name!r}")
                continue
            covered = {} if policy == "ring-volume-guard" else GUARDED_NAMESPACES
            if set(spec.keys()) != {"policyName", "validationActions", *covered}:
                fail_msg(f"{p.name}: Binding spec keys must be exact (got {sorted(spec.keys())})")
            if spec.get("policyName") != policy:
                fail_msg(f"{p.name}: Binding must reference {policy}")
            if spec.get("validationActions") != ["Deny"]:
                fail_msg(f"{p.name}: Binding must use validationActions: [Deny]")
            if spec.get("matchResources") != covered.get("matchResources"):
                fail_msg(f"{p.name}: Binding must cover exactly {covered or 'everything, without matchResources'}")
            found_vapbs.add(policy)

        elif kind == "StorageClass":
            # `${pvc.name}` and the like: whoever writes a claim would choose what the driver takes, such as a Secret.
            if "${" in str(doc.get("parameters")):
                fail_msg(f"{p.name}: StorageClass {name!r} must not have ${{...}} in its parameters")
            storage_classes[name] = doc.get("provisioner")

        elif kind == "ClusterSPIFFEID":
            found_names[name] = spec

        elif kind == "CiliumNetworkPolicy":
            if ns not in RING_FOR_NS:
                fail_msg(f"{p.name}/{name}: CNP in unknown namespace {ns!r}")
                continue
            extra_spec = set(spec.keys()) - ALLOWED_CNP_SPEC_KEYS
            if extra_spec:
                fail_msg(f"{p.name}/{name}: forbidden CNP spec keys {sorted(extra_spec)}")
            if spec.get("endpointSelector") != {"matchLabels": {"ring": RING_FOR_NS[ns]}}:
                fail_msg(f"{p.name}/{name}: endpointSelector must pin ring={RING_FOR_NS[ns]!r}")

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
                    ctx = f"{p.name}/{name} {direction}[{idx}]"
                    if not isinstance(rule, dict) or rule == {}:
                        fail_msg(f"{ctx}: allow-all empty rule {{}} forbidden")
                        continue
                    extra_rk = set(rule.keys()) - ALLOWED_RULE_KEYS[direction]
                    if extra_rk:
                        fail_msg(f"{ctx}: forbidden rule keys {sorted(extra_rk)}")
                    eps = rule.get(ep_field) or []
                    ents = rule.get(ent_field) or []
                    if not eps and not ents:
                        fail_msg(f"{ctx}: missing L3 peer selector ({ep_field}/{ent_field}); L4-only allow-all forbidden")
                        continue

                    is_dns_rule = (
                        direction == "egress"
                        and not ents
                        and len(eps) == 1
                        and isinstance(eps[0], dict)
                        and set(eps[0].keys()) == {"matchLabels"}
                        and eps[0].get("matchLabels") == KUBE_DNS_LABELS
                    )
                    ports = extract_ports(rule, ctx, allow_rules=is_dns_rule)

                    if ents:
                        allowed_for_dir = ENTITY_ALLOWLIST.get((ns, direction), {})
                        for ent in ents:
                            if ent not in allowed_for_dir:
                                fail_msg(f"{ctx}: entity {ent!r} not in allowlist for {ns} {direction}")
                            elif ports != allowed_for_dir[ent]:
                                fail_msg(f"{ctx}: entity {ent!r} ports must be {allowed_for_dir[ent]} (got {ports})")

                    if is_dns_rule:
                        to_ports = rule.get("toPorts") or []
                        if len(to_ports) != 1:
                            fail_msg(f"{ctx}: kube-dns egress must have exactly 1 toPorts entry (got {len(to_ports)})")
                        elif ports != {("53", "UDP"), ("53", "TCP")}:
                            fail_msg(f"{ctx}: kube-dns egress must allow exactly 53/UDP and 53/TCP (got {ports})")
                        else:
                            l7 = to_ports[0].get("rules")
                            if not isinstance(l7, dict) or set(l7.keys()) != {"dns"} or l7.get("dns") != [{"matchPattern": "**.svc.cluster.local"}]:
                                fail_msg(f"{ctx}: kube-dns egress L7 rules must be exact dns=[{{matchPattern: '**.svc.cluster.local'}}] (got {l7!r})")
                        continue

                    if eps:
                        for peer in eps:
                            if not isinstance(peer, dict) or set(peer.keys()) != {"matchLabels"}:
                                fail_msg(f"{ctx}: peer must contain ONLY 'matchLabels': {peer!r}")
                                continue
                            labels = peer.get("matchLabels")
                            if not isinstance(labels, dict) or not labels:
                                fail_msg(f"{ctx}: peer matchLabels must be non-empty")
                                continue

                            if rule.get("authentication") != {"mode": "required"}:
                                fail_msg(f"{ctx}: endpoint rule missing authentication.mode=required")

                            ring = labels.get("ring")
                            if ring not in NS_FOR_RING:
                                fail_msg(f"{ctx}: peer missing valid 'ring' label (got {ring!r})")
                                continue
                            pinned = labels.get("k8s:io.kubernetes.pod.namespace")
                            if pinned != NS_FOR_RING[ring]:
                                fail_msg(f"{ctx}: peer ring={ring!r} pins namespace={pinned!r}, expected {NS_FOR_RING[ring]!r}")

                            if ns == "ring1-store-ot" and ring == "r4-edge":
                                fail_msg(f"{ctx}: ring1-store-ot {direction} must never select r4-edge")
                                continue
                            if ns == "ring4-edge" and ring == "r1-store-ot":
                                fail_msg(f"{ctx}: ring4-edge {direction} must never select r1-store-ot")
                                continue

                            edge = (ns, direction, ring)
                            if edge not in TOPOLOGY_ALLOWLIST:
                                fail_msg(f"{ctx}: forbidden ring topology edge {ns} {direction} <-> {ring}")
                                continue
                            if ports != TOPOLOGY_ALLOWLIST[edge]:
                                fail_msg(f"{ctx}: edge {edge} ports must be {TOPOLOGY_ALLOWLIST[edge]} (got {ports})")

                            if direction == "ingress" and ring == "r4-edge":
                                if R4_INGRESS_POLICY_FOR_NS.get(ns) != name:
                                    fail_msg(f"{ctx}: r4-edge ingress only allowed in {R4_INGRESS_POLICY_FOR_NS.get(ns)!r}, not {name!r}")
                                if len(rules) != 1 or len(eps) != 1:
                                    fail_msg(f"{ctx}: {name} must have exactly 1 ingress rule and 1 r4-edge peer (single-epoch lock)")
                                ep = labels.get("epoch")
                                if ep not in ("t", "t-plus-1"):
                                    fail_msg(f"{ctx}: r4-edge ingress missing legal epoch ({ep!r})")
                                elif ns in r4_ingress_epochs:
                                    fail_msg(f"{ctx}: duplicate r4-edge ingress policy in {ns}")
                                else:
                                    r4_ingress_epochs[ns] = ep

if set(found_ns.keys()) != set(RING_FOR_NS.keys()):
    fail_msg(f"missing ring Namespace definitions: {sorted(set(RING_FOR_NS.keys()) - set(found_ns.keys()))}")
if found_dd != set(DEFAULT_DENY_FOR_NS.keys()):
    fail_msg(f"missing standard NetworkPolicy default-deny for: {sorted(set(DEFAULT_DENY_FOR_NS.keys()) - found_dd)}")
if missing := sorted(set(EXPECTED_VAPS) - (found_vaps & found_vapbs)):
    fail_msg(f"missing ValidatingAdmissionPolicy or Binding: {missing}")

entries = ENTRY.findall(" ".join(found_storage_exprs.get("ring-volume-guard", [])))
for policy, exprs in storage_exprs(entries).items():
    if policy in found_storage_exprs and found_storage_exprs[policy] != exprs:
        fail_msg(f"{policy} CEL expressions do not match required rules. With the {len(entries)} entries found in ring-volume-guard, they are:")
        for expr in exprs:
            print(f"    {expr}", file=sys.stderr)
for ns, storage_class, driver, account in entries:
    if ns not in RING_FOR_NS:
        fail_msg(f"storage class {storage_class!r} is listed for {ns!r}, which is no ring namespace")
    if storage_classes.get(storage_class) != driver:
        fail_msg(f"storage class {storage_class!r} is listed with the driver {driver!r}, but there is no signed StorageClass with this name and provisioner")
for storage_class in storage_classes:
    if (count := sum(entry[1] == storage_class for entry in entries)) != 1:
        fail_msg(f"StorageClass {storage_class!r} must be listed exactly once in ring-volume-guard, for one ring (found {count})")

if set(r4_ingress_epochs.keys()) != set(R4_INGRESS_POLICY_FOR_NS.keys()):
    fail_msg(f"missing r4-edge ingress policy in: {sorted(set(R4_INGRESS_POLICY_FOR_NS.keys()) - set(r4_ingress_epochs.keys()))}")
elif len(set(r4_ingress_epochs.values())) != 1:
    fail_msg(f"r0 and r2 r4-edge ingress policies disagree on epoch: {r4_ingress_epochs}")
elif found_names and found_names != (rules := name_rules(r4_ingress_epochs["ring0-identity"])):
    fail_msg(f"with names for SPIRE, the ClusterSPIFFEIDs and their specs must be exactly {rules} (got {found_names})")

sys.exit(1 if bad else 0)
PY

echo "== 3. kubectl server dry-run =="
CLUSTER_OK=0
if command -v kubectl >/dev/null 2>&1 && kubectl cluster-info >/dev/null 2>&1; then
  CLUSTER_OK=1
  kubectl apply --dry-run=server -f "$DIR/" >/dev/null || bad "kubectl server dry-run failed"
elif [ "$REQUIRE_CLUSTER" -eq 1 ]; then
  bad "cluster unreachable (--require-cluster set)"
else
  echo "  SKIP: no cluster; structural invariants verified in 0-2 (offline only)"
fi

if [ "$fail" -eq 0 ]; then
  if [ "$CLUSTER_OK" -eq 1 ]; then
    echo "PASS: all CNP & admission invariants verified (including live server dry-run)."
  else
    echo "PASS (offline only): all CNP & admission invariants verified (server dry-run skipped)."
  fi
  exit 0
else
  echo "FAIL: validation failed -- DO NOT flip epoch." >&2
  exit 1
fi
