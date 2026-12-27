"""Differential tests: the compiled Lean model against the real manifests, CEL and scripts.

Each test feeds the same raw input to both sides. Expected answers are never written by hand,
because a hand-written oracle only checks the model against its author.

Needs the evaluator (`cd formal && lake build`), cel-python, cryptography, liboqs and yq. Most tests only
pretend to check signatures, and real ML-DSA-87 is covered by test_cutover_gate.py. cel-python stands in
for the API server. test_apiserver.py and scripts/live-kind-test.sh cover real ones.
"""
import base64
import contextlib
import copy
import hashlib
import importlib.util
import itertools
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import celpy
import pytest
import yaml
from celpy.adapter import json_to_cel

from test_cutover_gate import (  # noqa: F401 (signed and world are fixtures)
    CAPABILITY_GUARD, CLAIM_GUARD, IMAGE_GUARD, MANIFESTS, NAMES_KEY, POD_GUARD, POD_VOLUME_GUARD, R4_KEYS, RELABEL_GUARD, REPO, SCRIPTS,
    SECRET_GUARD, VOLUME_GUARD, _cli_args, _fake_cluster, _install_fake_kubectl, _list_storage, _live_epochs, gate, needs_oqs,
    needs_yq, signed, world)

_spec = importlib.util.spec_from_file_location("check_decision", REPO / "formal/check_decision.py")
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

EVALUATOR = REPO / "formal/.lake/build/bin/ring_cutover_check"
RING_OF_NS = {
    "ring0-identity": "r0-identity",
    "ring1-store-ot": "r1-store-ot",
    "ring2-inventory": "r2-inventory",
    "ring3-pii": "r3-pii",
    "ring4-edge": "r4-edge",
}
EPOCHS = ("t", "t-plus-1")
EPOCH_PAIRS = tuple(itertools.product(EPOCHS, repeat=2))  # epochs pinned by the r0 and r2 manifests
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
SECOND = 10**6  # in microseconds, like the model
ARTIFACT = b"evidence\n"


BWRAP = shutil.which("bwrap")
needs_sandbox = pytest.mark.skipif(
    not BWRAP or subprocess.run([BWRAP, "--ro-bind", "/", "/", "--unshare-all", "true"]).returncode != 0,
    reason="bubblewrap cannot create namespaces here")


def lean(queries):
    """Run tab-separated queries through the compiled model; one answer per query."""
    assert EVALUATOR.is_file(), "build the evaluator first: cd formal && lake build"
    text = "".join("\t".join(map(str, q)) + "\n" for q in queries)
    out = subprocess.run([EVALUATOR], input=text, capture_output=True, encoding="utf-8")
    assert out.returncode == 0, out.stderr
    answers = out.stdout.splitlines()
    assert len(answers) == len(queries)
    return answers


def line(value):
    """A Kubernetes object on one line, with a field per token, as `readValue` in formal/Main.lean reads it."""
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return "'" + value.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t")
    if isinstance(value, list):
        return "\t".join([f"[{len(value)}", *map(line, value)])
    if isinstance(value, dict):
        return "\t".join([f"{{{len(value)}", *(line(part) for field in value.items() for part in field)])
    raise TypeError(f"no way to write {value!r}")


def read_by_lean(kind, objects):
    """What Lean reads from each `pod`, `secret`, `claim` or `volume`, or as the `labels` of an object, in the form that the
    model gets."""
    return [answer.split("\t") for answer in lean([["READ", kind, line(obj)] for obj in objects])]


def evaluate(tmp_path, terms, facts=None):
    """The values of Lean terms, which may use the model and the facts of the same number. None if Lean refuses them."""
    file, lines = tmp_path / "Terms.lean", ["import RingCutover", "open RingCutover"]
    for i, term in enumerate(terms):
        lines += [f"namespace N{i}", facts[i] if facts else "", f"#eval ({i}, {term})", f"end N{i}"]
    file.write_text("\n".join(lines), encoding="utf-8")
    out = subprocess.run(["lake", "env", "lean", "-DmaxErrors=0", file], cwd=REPO / "formal", stdout=subprocess.PIPE,
                         encoding="utf-8").stdout
    values = dict(re.findall(r"^\((\d+), (.*)\)$", out, re.M))
    return [values.get(str(i)) for i in range(len(terms))]


def bits(*flags):
    return "".join("1" if f else "0" for f in flags)


def manifest_docs(kind, man=MANIFESTS):
    for path in sorted(man.glob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="ascii")):
            if doc["kind"] == kind:
                yield doc


# ---------- Policy graph ----------

@pytest.mark.parametrize("direction, peers", [("ingress", "fromEndpoints"), ("egress", "toEndpoints")])
def test_edge_tables_match_manifests(direction, peers):
    """Both directions, separately: a rule missing on one side only would otherwise go unnoticed."""
    rows = []
    for doc in manifest_docs("CiliumNetworkPolicy"):
        own_ns = doc["metadata"]["namespace"]
        for rule in doc["spec"].get(direction, []):
            for peer in rule.get(peers, []):
                labels = peer["matchLabels"]
                peer_ns = labels["k8s:io.kubernetes.pod.namespace"]
                if peer_ns not in RING_OF_NS:
                    assert peer_ns == "kube-system"
                    continue
                assert labels["ring"] == RING_OF_NS[peer_ns]
                src, dst = (peer_ns, own_ns) if direction == "ingress" else (own_ns, peer_ns)
                auth = rule.get("authentication") == {"mode": "required"}
                for port in (p["port"] for tp in rule["toPorts"] for p in tp["ports"]):
                    rows.append(f"{src}:{dst}:{port}:{auth}:{'epoch' in labels}".lower())
    assert sorted(lean([[direction.upper()]])[0].split(",")) == sorted(rows)


# ---------- Admission ----------

POD_GUARDS = POD_GUARD, CAPABILITY_GUARD, IMAGE_GUARD, POD_VOLUME_GUARD
GROUPS = ("containers", "initContainers", "ephemeralContainers")
# Everything the guard looks for in the spec of a pod. The last two projected sources: a kind that no Kubernetes has yet,
# and none, which Kubernetes also makes of a kind that is switched off.
FAULTS = ("hostNetwork", "hostPID", "hostIPC", "hostPath",
          *itertools.product(("projected",), ("serviceAccountToken", "podCertificate", "futureKind", "")),
          *itertools.product(GROUPS, ("privileged", "hostPort", "capability")))
HARMLESS_SOURCES = tuple({kind: {}} for kind in ("secret", "configMap", "downwardAPI", "clusterTrustBundle"))
HEX = "0123456789abcdef" * 4
PINNED = tuple(f"{name}@sha256:{HEX}" for name in ("busybox", "busybox:1.36", "registry.example:5000/a/b:latest"))
# The usual ways to write an image, then near-misses of a digest. The last digits: a fullwidth and an Arabic one.
NOT_PINNED = ("busybox", "busybox:1.36", f"busybox@sha256:{HEX}:1.36", f"busybox:sha256:{HEX}", f"sha256:{HEX}",
              f"busybox@SHA256:{HEX}", f"busybox@sha512:{HEX}", f"busybox@sha256:{HEX[1:]}", f"busybox@sha256:{HEX}0",
              *(f"busybox@sha256:{HEX[1:]}{c}" for c in "/:`gAF\uff10\u0661"))
# Harmless to the pod guard. The image guard refuses the last image, and the pod volume guard the last three volumes.
HARMLESS_VOLUMES = ({"emptyDir": {}}, {"projected": {}}, *({"projected": {"sources": [s]}} for s in HARMLESS_SOURCES),
                    {"image": {"reference": PINNED[0]}}, {"image": {"reference": NOT_PINNED[0]}},
                    {"persistentVolumeClaim": {"claimName": "c"}}, {"csi": {"driver": "csi.spiffe.io", "readOnly": True}},
                    {"csi": {"driver": "x"}}, {"futureType": {}}, {})
# The types that the pod volume guard allows, then all that it looks for in a `csi` volume.
ALLOWED_VOLUMES = ("configMap", "downwardAPI", "emptyDir", "ephemeral", "image", "persistentVolumeClaim", "projected", "secret")
NAME_SOCKET = "v.csi.driver == 'csi.spiffe.io' && v.csi.readOnly"
HARMLESS_PORTS = ({"containerPort": 80}, {"containerPort": 80, "hostPort": 0})
# Every other Linux capability, then near-misses of the blocked ones.
ADMITTED_CAPS = (*"""CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP LINUX_IMMUTABLE
    NET_BIND_SERVICE NET_BROADCAST NET_RAW IPC_LOCK IPC_OWNER SYS_MODULE SYS_RAWIO SYS_CHROOT SYS_PACCT SYS_BOOT SYS_NICE
    SYS_RESOURCE SYS_TIME SYS_TTY_CONFIG MKNOD LEASE AUDIT_WRITE AUDIT_CONTROL SETFCAP MAC_OVERRIDE MAC_ADMIN SYSLOG
    WAKE_ALARM BLOCK_SUSPEND AUDIT_READ PERFMON BPF CHECKPOINT_RESTORE""".split(),
                 "net_raw", "CAP_KILL", "SYS_ADMI", "SYS_ADMINS", "X_SYS_ADMIN", "CAP_CAP_SYS_ADMIN", "CAP_", "ALLOW")
# Runtimes ignore case, and CRI-O and Docker accept a CAP_ prefix. containerd upper-cases with Go's strings.ToUpper,
# which also turns a long s (U+017F) and a dotless i (U+0131) into S and I.
BLOCKED_CAPS = sorted({prefix + name for cap in ("ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE")
                       for name in (cap, cap.lower(), cap.title(), cap.replace("S", "\u017f"), cap.replace("I", "\u0131"))
                       for prefix in ("", "CAP_", "cap_")} | {"SYS_ADMIN ", "SYS-ADMIN", "CHOWN1"})
# The capability guard looks for "ALL" here, in capitals.
DROPS = ([], ["ALL"], ["KILL", "ALL"], ["all"], ["CAP_ALL"], ["KILL"])


def mix(rng, harmless, *faults):
    """The faults at random positions among up to two harmless items."""
    items = [*rng.choices(harmless, k=rng.randint(0, 2)), *faults]
    rng.shuffle(items)
    return items


def container_object(rng, fault=None, cap=None):
    """A container with at most one fault. All other fields are randomly absent, empty or harmless."""
    container, context, capabilities = {"name": "c", "image": rng.choice((*PINNED, *NOT_PINNED[:2]))}, {}, {}
    privileged, ports = fault == "privileged", [{"containerPort": 80, "hostPort": 8080}] * (fault == "hostPort")
    caps = [cap or rng.choice(BLOCKED_CAPS)] * (fault == "capability")
    for parent, key, value, needed in (
            (container, "ports", mix(rng, HARMLESS_PORTS, *ports), ports),
            (container, "securityContext", context, privileged or caps),
            (context, "privileged", privileged, privileged),
            (context, "capabilities", capabilities, caps),
            (capabilities, "add", mix(rng, ADMITTED_CAPS, *caps), caps),
            (capabilities, "drop", rng.choice(DROPS), False)):
        if needed or rng.random() < 0.5:
            parent[key] = value
    return container


def pod_object(rng, ns, ring, epoch, token=False, faults=(), cap=None):
    """A pod with the given labels, token setting (None: absent) and faults, each fault hidden among harmless items."""
    labels = {k: v for k, v in (("ring", ring), ("epoch", epoch)) if v is not None}
    spec = {} if token is None else {"automountServiceAccountToken": token}
    for name in ("hostNetwork", "hostPID", "hostIPC"):
        if name in faults or rng.random() < 0.5:
            spec[name] = name in faults
    groups = {"volumes": [{"name": f"v{i}"} | volume for i, volume in enumerate(mix(
        rng, HARMLESS_VOLUMES, *[{"hostPath": {"path": "/"}}] * ("hostPath" in faults),
        *[{"projected": {"sources": mix(rng, HARMLESS_SOURCES, {f[1]: {}} if f[1] else {})}}
          for f in faults if f[0] == "projected"]))]}
    for group in GROUPS:
        kinds = [None] * rng.randint(group == "containers", 2) + [f[1] for f in faults if f[0] == group]
        rng.shuffle(kinds)
        groups[group] = [container_object(rng, kind, cap) for kind in kinds]
    spec |= {k: v for k, v in groups.items() if v or rng.random() < 0.5}
    meta = {"name": "x", "namespace": ns}
    if labels or rng.random() < 0.5:
        meta["labels"] = labels
    return {"metadata": meta, "spec": spec}


def pod_fields(pod):
    """What the model gets to know about a pod. Absent is written as "-"; no label or name in a list here has that value."""
    spec, labels = pod["spec"], pod["metadata"].get("labels", {})
    volumes = spec.get("volumes", [])
    types = [name for v in volumes for name in v.keys() - {"name"} or [""]]
    projected = [kind for v in volumes for source in v.get("projected", {}).get("sources") or [] for kind in source or [""]]
    csi = [f"{bits(v['csi'].get('readOnly', False))}:{v['csi']['driver']}" for v in volumes if "csi" in v]

    def row(container):
        context = container.get("securityContext", {})
        host_port = any(p.get("hostPort", 0) for p in container.get("ports", []))
        caps = context.get("capabilities", {})
        added, dropped = ("+".join(caps.get(key, [])) or "-" for key in ("add", "drop"))
        return f"{bits(context.get('privileged', False))}:{bits(host_port)}:{added}:{dropped}:{container.get('image', '')}"

    return [pod["metadata"]["namespace"], labels.get("ring", "-"), labels.get("epoch", "-"),
            {None: "-", True: "1", False: "0"}[spec.get("automountServiceAccountToken")],
            "+".join(projected) if projected else "-",
            "+".join(v["image"]["reference"] for v in volumes if "image" in v) or "-", "+".join(types) if types else "-",
            "+".join(csi) or "-",
            bits(*(spec.get(name, False) for name in ("hostNetwork", "hostPID", "hostIPC")),
                 any("hostPath" in v for v in volumes)),
            *(",".join(map(row, spec.get(group, []))) or "-" for group in GROUPS)]


def admit_query(pod, old=None):
    """`old` is the pod before an update. The answer has one word for each of POD_GUARDS."""
    return ["ADMIT", *pod_fields(pod), *(pod_fields(old) if old else ())]


def _has(self, exprlist):
    """has(a.b.c) as in Kubernetes: an error if a.b is missing. cel-python says false, which hides a forgotten check."""
    select = exprlist
    while select.data != "member_dot":
        [select] = select.children
    parent, field = self.visit(select.children[0]), select.children[1]
    return parent if isinstance(parent, celpy.CELEvalError) else celpy.celtypes.BoolType(field in parent)


celpy.evaluation.Evaluator.macro_has_eval = _has


def test_has_needs_the_parent():
    """The answers of Kubernetes 1.31.4 and 1.38.0."""
    env = celpy.Environment()
    program = env.program(env.compile("has(object.a.b)"))
    assert program.evaluate({"object": json_to_cel({"a": {"b": 1}})})
    assert not program.evaluate({"object": json_to_cel({"a": {}})})
    with pytest.raises(celpy.CELEvalError):
        program.evaluate({"object": json_to_cel({})})


def cel_of(man):
    """Evaluates the CEL in these manifests, per policy. An evaluation error denies (failurePolicy: Fail)."""
    env, programs = celpy.Environment(), {}
    for vap in manifest_docs("ValidatingAdmissionPolicy", man):
        assert vap["spec"]["failurePolicy"] == "Fail"
        programs[vap["metadata"]["name"]] = [
            env.program(env.compile(v["expression"])) for v in vap["spec"]["validations"]]

    def admits(policy, new, old=None, account="someone"):
        activation = {"object": json_to_cel(new), "oldObject": json_to_cel(old), "request": json_to_cel(
            {"operation": "UPDATE" if old else "CREATE", "userInfo": {"username": account}})}
        try:
            return all(bool(p.evaluate(activation)) for p in programs[policy])
        except celpy.CELEvalError:
            return False
    return admits


@pytest.fixture(scope="module")
def cel_admits():
    return cel_of(MANIFESTS)


def valid_epoch(ring):
    return "t" if ring == "r4-edge" else None


def random_pods(rng):
    """Every label/token combination, then no, one or two faults on an otherwise valid pod of every ring."""
    rings = (None, *RING_OF_NS.values(), "rogue", "")
    epochs = (None, *EPOCHS, "t-plus-2", "")
    return [pod_object(rng, *case) for case in itertools.product(RING_OF_NS, rings, epochs, (None, True, False))] + [
        pod_object(rng, ns, ring, valid_epoch(ring), faults=faults) for ns, ring in RING_OF_NS.items()
        for n in range(3) for faults in itertools.combinations(FAULTS, n)]


def test_lean_has_the_expressions_of_the_guard():
    """The theorems in Guard.lean are about these texts. Nothing else in a policy may decide about a write."""
    policies = {vap["metadata"]["name"]: vap["spec"] for vap in manifest_docs("ValidatingAdmissionPolicy")}
    assert lean([["GUARD"]]) == ["\t".join(policies)]
    for spec, texts in zip(policies.values(), lean([["GUARD", name] for name in policies]), strict=True):
        assert [rule["expression"] for rule in spec["validations"]] == texts.split("\t")
        assert set(spec) == {"failurePolicy", "matchConstraints", "validations"} and spec["failurePolicy"] == "Fail"


def test_lean_reads_pods_like_these_tests():
    """test_apiserver.py does the same with whatever real API servers make of pods."""
    pods = random_pods(random.Random(20261226))
    assert read_by_lean("pod", pods) == [pod_fields(pod) for pod in pods]


def test_admission_model_matches_real_cel(cel_admits):
    rng = random.Random(20261224)
    pods = random_pods(rng)
    before = [rng.choice((None, rng.choice(pods))) for _ in pods]
    model = lean([admit_query(*update) for update in zip(pods, before, strict=True)])
    for pod, old, verdicts in zip(pods, before, model, strict=True):
        for policy, verdict in zip(POD_GUARDS, verdicts.split(), strict=True):
            assert (verdict == "true") == cel_admits(policy, pod, old), (policy, pod, old)
    # What the pod guard admits. First sweep: R0 with any token setting, three inner rings, R4 with either epoch.
    # Second sweep: each ring without a fault, and R0 with one or two of the four faults in its projected volumes.
    assert sum(verdicts.startswith("true ") for verdicts in model) == (3 + 3 + 2) + (5 + 4 + 6)


@pytest.mark.parametrize("group", GROUPS)
def test_capabilities_are_blocked_in_any_spelling(cel_admits, group):
    rng = random.Random(20261224)
    for names, admitted in ((BLOCKED_CAPS, False), (ADMITTED_CAPS, True)):
        pods = [pod_object(rng, ns, ring, valid_epoch(ring), faults=[(group, "capability")], cap=name)
                for name in names for ns, ring in [rng.choice(list(RING_OF_NS.items()))]]
        for name, pod, verdicts in zip(names, pods, lean([admit_query(pod) for pod in pods]), strict=True):
            assert (verdicts.startswith("true "), cel_admits(POD_GUARD, pod)) == (admitted, admitted), name


def test_capability_guard_model_matches_real_cel(cel_admits):
    """Every mix of dropped and added capabilities, on one container of a pod whose other containers, if any, are fine."""
    adds = ([], ["NET_BIND_SERVICE"], ["net_bind_service"], ["CAP_NET_BIND_SERVICE"], ["NET_BIND_SERVICE", "CHOWN"], ["ALL"])
    capabilities = [{k: v for k, v in (("drop", drop), ("add", add)) if v is not None}
                    for drop in (None, *DROPS) for add in (None, *adds)]
    containers = [{}, {"securityContext": {}}, *({"securityContext": {"capabilities": c}} for c in capabilities)]
    fine = {"securityContext": {"capabilities": {"drop": ["ALL"]}}}
    pods = [{"metadata": {"name": "x", "namespace": ns}, "spec": {g: [fine, *[container] * (g == group)] for g in present}}
            for ns in RING_OF_NS for group in GROUPS for present in (GROUPS, {"containers", group}) for container in containers]
    model = [verdicts.split()[1] for verdicts in lean([admit_query(pod) for pod in pods])]
    for pod, verdict in zip(pods, model, strict=True):
        assert (verdict == "true") == cel_admits(CAPABILITY_GUARD, pod), pod
    # Outside R0: two ways to drop ALL, and three to add nothing else than NET_BIND_SERVICE.
    assert model.count("true") == len(GROUPS) * 2 * (len(containers) + 4 * 2 * 3)


def test_image_guard_model_matches_real_cel(cel_admits):
    """Every image in every place, in a new pod and after an update of a pod that had it there, had it elsewhere, had
    another image there, or had nothing there."""
    def pod(ns, place=None, image=PINNED[0]):
        spec = {group: [{"image": PINNED[0]}, *[{"image": image}] * (group == place)] for group in GROUPS
                if group in ("containers", place)}
        return {"metadata": {"name": "x", "namespace": ns},
                "spec": spec | {"volumes": [{"image": {"reference": image}}] * (place == "volumes")}}

    updates = []
    for ns, place, image in itertools.product(RING_OF_NS, (*GROUPS, "volumes"), (*PINNED, *NOT_PINNED)):
        elsewhere = GROUPS[place == "containers"]
        updates += [(pod(ns, place, image), old) for old in (
            None, pod(ns, place, image), pod(ns, elsewhere, image), pod(ns, place), pod(ns))]
    model = [verdicts.split()[2] for verdicts in lean([admit_query(*update) for update in updates])]
    for update, verdict in zip(updates, model, strict=True):
        assert (verdict == "true") == cel_admits(IMAGE_GUARD, *update), update
    # An image without a digest gets in only if it was in this place before. Kubernetes lets no update change a volume, so
    # the guard does not look at them then.
    assert model.count("false") == len(RING_OF_NS) * len(NOT_PINNED) * (len(GROUPS) * 4 + 1)


def test_relabel_model_matches_real_cel(cel_admits):
    """Every change of the two labels, by an update of a pod and by a Binding for it."""
    values = itertools.product((None, "", "r4-edge"), (None, "", *EPOCHS), (None, "x"))
    # None: there is no field `labels`.
    label_sets = [None, *({k: v for k, v in zip(("ring", "epoch", "other"), row) if v is not None} for row in values)]
    pods = [{"metadata": {"name": "x", "namespace": "ring4-edge"} | ({} if labels is None else {"labels": labels})}
            for labels in label_sets]
    shown = [[(labels or {}).get(name, "-") for name in ("ring", "epoch")] for labels in label_sets]
    cases = list(itertools.product(range(len(pods)), ("UPDATE", "BIND"), range(len(pods))))
    model = lean([["RELABEL", "ring4-edge", *shown[old], write, *shown[new]] for old, write, new in cases])
    for (old, write, new), verdict in zip(cases, model, strict=True):
        before = pods[old] if write == "UPDATE" else None
        assert (verdict == "true") == cel_admits(RELABEL_GUARD, pods[new], before), (pods[old], write, pods[new])
    # Three pods here have neither label, and two each share any other pair. Admitted: updates that keep the pair, and
    # Bindings with neither label.
    assert model.count("true") == (3 * 3 + 11 * 2 * 2) + len(pods) * 3


def secret_object(ns, secret_type, account):
    annotations = {} if account is None else {"kubernetes.io/service-account.name": account}
    return {"metadata": {"name": "s", "namespace": ns, "annotations": annotations}, "type": secret_type}


def test_secret_model_matches_real_cel(cel_admits):
    """Every new Secret and every update. Kubernetes itself refuses a token Secret without an account."""
    token = "kubernetes.io/service-account-token"
    others = ("Opaque", "kubernetes.io/dockercfg", "", token + " ", token.upper())
    cases = [*itertools.product(RING_OF_NS, (token,), "ab", (False, *"ab")),
             *itertools.product(RING_OF_NS, others, (None, *"ab"), (False, None, *"ab"))]
    model = lean([["SECRET", ns, kind, account or "", "-" if old is False else old or ""] for ns, kind, account, old in cases])
    for (ns, kind, account, old), verdict in zip(cases, model, strict=True):
        before = None if old is False else secret_object(ns, kind, old)
        assert (verdict == "true") == cel_admits(SECRET_GUARD, secret_object(ns, kind, account), before), (ns, kind, account, old)
    # Refused: in each of the four rings, two new token Secrets and two that change their account.
    assert model.count("false") == 4 * (2 + 2)


def test_pod_volume_guard_model_matches_real_cel(cel_admits):
    """Every type of volume, alone and beside each type. The guard refuses a type that no Kubernetes has yet, and none."""
    allowed = [*({name: {"reference": PINNED[0]} if name == "image" else {}} for name in ALLOWED_VOLUMES),
               {"csi": {"driver": "csi.spiffe.io", "readOnly": True}}]
    others = [{"csi": {"driver": "csi.spiffe.io"}}, {"csi": {"driver": "csi.spiffe.io", "readOnly": False}},
              {"csi": {"driver": "x.example", "readOnly": True}}, {"hostPath": {}}, {"nfs": {}}, {"futureType": {}}, {}]
    pods = [{"metadata": {"name": "x", "namespace": ns}, "spec": {"containers": [], "volumes": [
        {"name": f"v{i}"} | volume for i, volume in enumerate(volumes)]}}
        for ns in RING_OF_NS for n in range(3) for volumes in itertools.product(allowed + others, repeat=n)]
    model = [verdicts.split()[3] for verdicts in lean([admit_query(pod) for pod in pods])]
    for pod, verdict in zip(pods, model, strict=True):
        assert (verdict == "true") == cel_admits(POD_VOLUME_GUARD, pod), pod
    assert model.count("true") == len(RING_OF_NS) * sum(len(allowed) ** n for n in range(3))


# ---------- Storage ----------

# They look alike, so that a mix-up would show. One account is as odd as the validator lets it be.
CLASSES, DRIVERS = ("a", "a.b", "b"), ("a", "a.b")
ACCOUNTS = ("system:serviceaccount:a:b", "system:serviceaccount:a:a", "CN=\"a\",O=(b)||r==&&#")
OPTIONS = (None, ["hard"], ["hard", "ip=192.0.2.1"])


def random_entries(rng, count):
    """What a site may list. The validator demands that each class stands there only once."""
    return [[rng.choice(list(RING_OF_NS)), storage_class, rng.choice(DRIVERS), rng.choice(ACCOUNTS)]
            for storage_class in rng.sample(CLASSES, count)]


SITES = [random_entries(random.Random(i), count) for i, count in enumerate((0, 1, 1, 2, 2, 3, 3, 3))]
sites = pytest.mark.parametrize("entries", SITES, ids=[f"{i}-{len(entries)}-listed" for i, entries in enumerate(SITES)])


def site_manifests(tmp_path, entries):
    man = shutil.copytree(MANIFESTS, tmp_path / "manifests")
    if entries:
        _list_storage(man, entries)
    return man


def present(**fields):
    return {name: value for name, value in fields.items() if value is not None}


def claim_object(ns, storage_class, sources, attributes):
    return {"metadata": {"name": "x", "namespace": ns}, "spec": present(
        storageClassName=storage_class, volumeAttributesClassName=attributes, **{source: {"name": "y"} for source in sources})}


def claim_fields(claim):
    spec = claim["spec"]
    return [claim["metadata"]["namespace"], spec.get("storageClassName", "-"),
            bits("dataSource" in spec or "dataSourceRef" in spec), spec.get("volumeAttributesClassName", "-")]


def volume_object(ns, storage_class, driver, options):
    """`ns`: False if there is no claimRef, None if that has no namespace. `driver`: None if it is a folder of a node."""
    return {"metadata": {"name": "x"}, "spec": present(
        claimRef=None if ns is False else {"name": "y"} | present(namespace=ns), storageClassName=storage_class,
        mountOptions=options, **({"csi": {"driver": driver}} if driver else {"hostPath": {"path": "/"}}))}


def volume_fields(volume):
    spec = volume["spec"]
    return [spec.get("claimRef", {}).get("namespace", "-"), spec.get("storageClassName", "-"),
            spec.get("csi", {}).get("driver", "-"), "+".join(spec.get("mountOptions", [])) or "-"]


@needs_yq
@sites
def test_lean_has_the_expressions_of_a_site(tmp_path, entries):
    """The theorems are about any list of entries. This is what the validator makes a site write for its own."""
    policies = {vap["metadata"]["name"]: [rule["expression"] for rule in vap["spec"]["validations"]]
                for vap in manifest_docs("ValidatingAdmissionPolicy", site_manifests(tmp_path, entries))}
    texts = [policies[CLAIM_GUARD], policies[VOLUME_GUARD]]
    others = [other for other in SITES if other != entries]
    assert lean([["SITE", line([listed, *texts])] for listed in (entries, *others)]) == ["true"] + ["false"] * len(others)


@needs_yq
@sites
def test_claim_model_matches_real_cel(tmp_path, entries):
    """Every new claim and every update."""
    admits = cel_of(site_manifests(tmp_path, entries))
    claims = [claim_object(*case) for case in itertools.product(
        RING_OF_NS, (None, "", *CLASSES), ((), ("dataSource",), ("dataSourceRef",), ("dataSource", "dataSourceRef")), (None, "", "x"))]
    assert read_by_lean("claim", claims) == [claim_fields(claim) for claim in claims]
    writes = [(old, new) for new in claims for old in (
        None, *(claim_object(new["metadata"]["namespace"], None, (), attributes) for attributes in (None, "", "x")))]
    model = lean([["CLAIM", line([entries, old, new])] for old, new in writes])
    for (old, new), verdict in zip(writes, model, strict=True):
        assert (verdict == "true") == admits(CLAIM_GUARD, new, old), (old, new)
    # Admitted: for each entry one new claim, and an update if it takes the attributes class away, keeps it or had none.
    assert model.count("true") == len(entries) + len(claims) // 3 * (3 + 1 + 1)


@needs_yq
@sites
def test_volume_model_matches_real_cel(tmp_path, entries):
    """Every new volume by everyone, and every update that changes for whom it is or its mount options."""
    admits, rng = cel_of(site_manifests(tmp_path, entries)), random.Random(20261227)
    outside = (False, None, "default")
    namespaces, classes, drivers, accounts = (*outside, *RING_OF_NS), (None, *CLASSES), (None, *DRIVERS), (*ACCOUNTS, "someone")
    new_ones = [(account, None, volume_object(ns, storage_class, driver, rng.choice(OPTIONS)))
                for ns, storage_class, driver, account in itertools.product(namespaces, classes, drivers, accounts)]
    updates = [(rng.choice(accounts), *(volume_object(ns, storage_class, driver, options) for ns, options in (old, new)))
               for old, new in itertools.product(itertools.product(namespaces, OPTIONS), repeat=2)
               for storage_class, driver in [(rng.choice(classes), rng.choice(drivers))]]
    volumes = [volume for _, *both in (*new_ones, *updates) for volume in both if volume]
    assert read_by_lean("volume", volumes) == [volume_fields(volume) for volume in volumes]
    for writes, admitted in (
            # For each entry one volume for its ring. Outside, everything else than such volumes.
            (new_ones, len(entries) + len(outside) * (len(classes) * len(drivers) * len(accounts) - len(entries))),
            # Those that stay in their ring and keep their mount options, and everything that stays outside.
            (updates, len(RING_OF_NS) * len(OPTIONS) + (len(outside) * len(OPTIONS)) ** 2)):
        model = lean([["VOLUME", line([entries, *write])] for write in writes])
        for (account, old, new), verdict in zip(writes, model, strict=True):
            assert (verdict == "true") == admits(VOLUME_GUARD, new, old, account), (account, old, new)
        assert model.count("true") == admitted


# ---------- Gate acceptance ----------

class StubVerifier:
    """Stands in for oqs.Signature: a signature is valid iff its bytes are b"valid"."""

    def verify(self, _payload, sig, _key):
        return sig == b"valid"


@pytest.fixture
def stub_oqs(monkeypatch):
    oqs = SimpleNamespace(Signature=lambda _alg: contextlib.nullcontext(StubVerifier()))
    monkeypatch.setattr(gate, "load_oqs", lambda: oqs)
    monkeypatch.setattr(checker, "signed", lambda key, sig, payload: StubVerifier().verify(payload, sig, key))


def key_hash(key):
    return hashlib.sha384(key.encode()).hexdigest()


@pytest.fixture
def site(tmp_path):
    """Gate inputs on disk. `pubkeys` maps each approver to the key bytes in their .pub file."""
    (tmp_path / "artifacts").mkdir()
    (tmp_path / "artifacts/a.txt").write_bytes(ARTIFACT)
    (tmp_path / "pubkeys").mkdir()
    shutil.copytree(SCRIPTS, tmp_path / "scripts")
    for epochs in EPOCH_PAIRS:
        shutil.copytree(MANIFESTS, tmp_path / "+".join(epochs))
        for name, epoch in zip(("r0-identity.yaml", "r2-inventory.yaml"), epochs, strict=True):
            p = tmp_path / "+".join(epochs) / name
            p.write_text(p.read_text().replace('epoch: "t-plus-1"', f'epoch: "{epoch}"'))
    return tmp_path


def clean_case():
    return {
        "last_seq": 4, "min_quorum": 2, "max_ttl": 15, "manifests": ("t-plus-1", "t-plus-1"),
        "trusted": {"alice": "ka", "bob": "kb", "carol": "kc"},
        "pubkeys": {"alice": "ka", "bob": "kb", "carol": "kc"},
        "record": {
            "schemaVersion": 1, "ring": "R2-inventory", "target_epoch": "t-plus-1", "cutover_seq": 5, "ttl": 600 * SECOND,
            "manifests_ok": True, "scripts_ok": True, "degraded_or_look": [],
            "checks": [{"id": "c0", "tag": "[run]", "status": "PASS", "artifact_ok": True}],
            "sigs": [("alice", True), ("bob", True)],
        },
    }


def single_changes():
    """Every single change to a clean case, as functions; mostly values on or next to a boundary."""
    def setter(path, value):
        def change(case):
            *parents, last = path
            for key in parents:
                case = case[key]
            case[last] = copy.deepcopy(value)
        return change

    values = {
        ("last_seq",): (0, 3, 4, 5, 6),
        ("min_quorum",): (-1, 0, 1, 2, 3),
        ("max_ttl",): (-1, 0, 1, 9, 10, 59, 60, 61),
        ("manifests",): EPOCH_PAIRS,
        ("record", "schemaVersion"): (-1, 0, 2, 2**70),
        ("record", "ring"): ("r4-edge", "ring3-pii", "R9-rogue"),
        ("record", "target_epoch"): (*EPOCHS, "t-plus-2"),
        ("record", "cutover_seq"): (-1, 0, 1, 3, 4, 5, 6, 2**70),
        ("record", "ttl"): (-1, 0, 1, 900 * SECOND - 1, 900 * SECOND, 900 * SECOND + 1, 3600 * SECOND, 3600 * SECOND + 1),
        ("record", "manifests_ok"): (False,),
        ("record", "scripts_ok"): (False,),
        ("record", "degraded_or_look"): (["lag"],),
        ("record", "checks"): ([],),
        ("record", "sigs"): ([], [("alice", True)]),
    }
    yield from (setter(path, v) for path, vs in values.items() for v in vs)
    # Exactly at the TTL cap and one microsecond past it, for caps in and just outside the allowed range.
    for minutes, past in itertools.product((0, 1, 60, 61), (0, 1)):
        yield lambda case, m=minutes, t=60 * minutes * SECOND + past: (case.update(max_ttl=m), case["record"].update(ttl=t))
    for who in ("alice", "bob", "carol"):
        for table in ("trusted", "pubkeys"):
            yield from (setter((table, who), key) for key in ("ka", "kb", "kx"))
            yield lambda case, t=table, w=who: case[t].pop(w, None)
    for who, valid in itertools.product(("alice", "carol", "mallory"), (True, False)):
        yield lambda case, sig=(who, valid): case["record"]["sigs"].append(sig)
    for cid, tag, status, ok in itertools.product(("c0", "c1"), ("[run]", "[manual]"), ("PASS", "FAIL"), (True, False)):
        check = {"id": cid, "tag": tag, "status": status, "artifact_ok": ok}
        yield setter(("record", "checks"), [check])
        yield lambda case, c=check: case["record"]["checks"].append(c)


def gate_accepts(site, case):
    """Write the case to disk and run the real verify_attestation on it."""
    rec, man, scripts = case["record"], site / "+".join(case["manifests"]), site / "scripts"
    for f in (site / "pubkeys").iterdir():
        f.unlink()
    for who, key in case["pubkeys"].items():
        (site / f"pubkeys/{who}.mldsa87.pub").write_text(key)
    (site / "trusted.json").write_text(json.dumps({w: key_hash(k) for w, k in case["trusted"].items()}))
    (site / "state.json").write_text(json.dumps({"last_seq": case["last_seq"]}))
    good = hashlib.sha384(ARTIFACT).hexdigest()
    (site / "record.yaml").write_text(yaml.safe_dump({
        "schemaVersion": rec["schemaVersion"], "ring": rec["ring"], "target_epoch": rec["target_epoch"],
        "cutover_seq": rec["cutover_seq"],
        "expires_at": (NOW + timedelta(microseconds=rec["ttl"])).isoformat(),
        "manifests_sha384": gate.manifests_sha384(man) if rec["manifests_ok"] else "0" * 96,
        "scripts_sha384": gate.scripts_sha384(scripts) | ({} if rec["scripts_ok"] else {"epoch-flip.sh": "0" * 96}),
        "degraded_or_look": rec["degraded_or_look"],
        "checks": [{"id": c["id"], "tag": c["tag"], "status": c["status"], "artifact_file": "a.txt",
                    "artifact_sha384": good if c["artifact_ok"] else "0" * 96} for c in rec["checks"]],
        "quorum_signatures": [{"approver": who, "alg": "ML-DSA-87",
                               "sig_b64": base64.b64encode(b"valid" if ok else b"forged").decode()}
                              for who, ok in rec["sigs"]],
    }))
    try:
        verify(site, case)
    except ValueError:  # Anything else is a crash, not a verdict, and should fail the test.
        return False
    return True


def verify(site, case):
    return gate.verify_attestation(
        site / "record.yaml", site / "artifacts", site / "pubkeys", site / "trusted.json", site / "state.json",
        site / "+".join(case["manifests"]), site / "scripts", case["min_quorum"], case["max_ttl"], now_utc=NOW)


def model_fields(case):
    """The same case in the evaluator's line format (first 17 fields of STEP)."""
    rec = case["record"]

    def rows(items):
        return ",".join(items) or "-"

    return [
        case["last_seq"], case["min_quorum"], case["max_ttl"], 0, rec["schemaVersion"], rec["ttl"],
        bits(rec["ring"] != "R9-rogue"), rec["target_epoch"], rec["cutover_seq"], bits(rec["manifests_ok"]),
        bits(rec["scripts_ok"]), *case["manifests"], len(rec["degraded_or_look"]),
        rows(f"{w}:{k}" for w, k in case["trusted"].items()),
        rows(f"{c['id']}:{bits(c['status'] == 'PASS', c['tag'] == '[run]', c['artifact_ok'])}" for c in rec["checks"]),
        # An approver without a public key file is presented as holding a key nobody pinned.
        rows(f"{w}:{case['pubkeys'].get(w, 'missing')}:{bits(ok)}" for w, ok in rec["sigs"]),
    ]


def checker_facts(site, case):
    """What check_decision.py finds in the files that gate_accepts has written."""
    return checker.facts(SimpleNamespace(
        record=site / "record.yaml", artifacts_dir=site / "artifacts", pubkeys_dir=site / "pubkeys",
        trusted_keys=site / "trusted.json", manifests_dir=site / "+".join(case["manifests"]), scripts_dir=site / "scripts",
        now=NOW.isoformat(), min_quorum=case["min_quorum"], max_ttl_minutes=case["max_ttl"]))


def test_gate_acceptance_matches_model(site, stub_oqs):
    """And check_decision.py, which works out the facts from the files by itself, comes to the same decisions."""
    rng = random.Random(20261224)
    singles = list(single_changes())
    plans = [[], *([c] for c in singles), *(rng.sample(singles, rng.randint(2, 3)) for _ in range(500))]
    cases = []
    for plan in plans:
        case = clean_case()
        for change in plan:
            change(case)
        cases.append(case)
    model, facts = lean([["ACCEPTS", *model_fields(c)] for c in cases]), []
    for case, verdict in zip(cases, model, strict=True):
        assert (verdict == "true") == gate_accepts(site, case), case
        facts.append(checker_facts(site, case))
    assert evaluate(site, [f"accepts env {case['last_seq']} record" for case in cases], facts) == model
    accepted = model.count("true")
    assert model[0] == "true" and 60 <= accepted <= len(cases) - 60, f"degenerate sample: {accepted} accepted"


# ---------- check_decision.py ----------

def checker_args(argv):
    """The gate's arguments that check_decision.py has, too, from the output of _cli_args."""
    return [a for pair in zip(argv[2::2], argv[3::2], strict=True) if pair[0] != "--state-file" for a in pair]


@needs_sandbox
@needs_oqs
@needs_yq
def test_decision_of_the_real_gate_is_proved(signed):
    """As in EVIDENCE.md: only from the files and from what the gate has printed."""
    (tmp, man), record = signed
    argv = _cli_args(tmp, record, man)
    known = dict(re.findall(r"(\w+)=(\S+)", subprocess.check_output(argv, text=True)))
    for last_seq, code, name in ((known["last_seq"], 0, "accepted"), (known["seq"], 1, "refused")):
        res = subprocess.run([sys.executable, REPO / "formal/check_decision.py", *checker_args(argv),
                              "--now", known["now"], "--last-seq", last_seq], capture_output=True, text=True)
        assert (res.returncode, res.stderr.count("kernel accepts the solution")) == (code, 6), res.stderr
        assert f"theorem {name} : accepts env {last_seq} record = " in res.stdout


@needs_sandbox
def test_kernels_check_the_theorem_of_the_decision():
    """Lean itself lets this wrong proof through, because its check is switched off."""
    source = """import Lean
set_option debug.skipKernelTC true
run_meta Lean.addDecl (.thmDecl
  { name := `accepted, levelParams := [], type := .const `False [], value := .const `True.intro [] })
"""
    with pytest.raises(subprocess.CalledProcessError) as failure:
        checker.prove(source, "accepted")
    assert (failure.value.cmd[1], failure.value.returncode) == ("check_kernels.sh", 1)  # 1: rejected


@needs_oqs
def test_openssl_and_liboqs_agree(signed):
    (tmp, _), record = signed
    genuine = [(tmp / "pubkeys/alice.mldsa87.pub").read_bytes(),
               base64.b64decode(record["quorum_signatures"][0]["sig_b64"]), gate.canonical_payload_bytes(record)]
    for changed in (None, 0, 1, 2):
        key, sig, payload = (bytes([part[0] ^ 1]) + part[1:] if i == changed else part for i, part in enumerate(genuine))
        with gate.load_oqs().Signature("ML-DSA-87") as liboqs:
            assert checker.signed(key, sig, payload) == liboqs.verify(payload, sig, key) == (changed is None)


# Lean code that gives a record two good signatures, if it gets into the file as code.
FORGED = {f'"alice" with }}, key := "{key_hash("ka")}", valid := true }}, /- -/ '
          f'{{ approver := "bob", key := "{key_hash("kb")}", valid := true }}] --': 1}
# Values of every type that YAML has, a time without a time zone, a file outside the directory, a signature with a space.
ODD_VALUES = (None, True, 5.0, "5", "", " ", [], [5], {}, {"5": 5}, b"5", NOW.date(), NOW.replace(tzinfo=None).isoformat(),
              "../a.txt", "dmFs aWQ=", FORGED)


def places(value, path=()):
    """The path to every value inside a record."""
    for key, inner in value.items() if isinstance(value, dict) else enumerate(value):
        yield (*path, key)
        if isinstance(inner, (dict, list)):
            yield from places(inner, (*path, key))


def test_checker_agrees_with_gate_on_odd_records(site, stub_oqs):
    """Each part of a good record is left out, then replaced by each of the odd values."""
    case, records, gate_verdicts, facts = clean_case(), [], [], []
    assert gate_accepts(site, case)
    (site / "a.txt").write_bytes(ARTIFACT)
    good = (site / "record.yaml").read_text()
    for *parents, last in places(yaml.safe_load(good)):
        for value in (..., *ODD_VALUES):
            record = part = yaml.safe_load(good)
            for key in parents:
                part = part[key]
            part[last] = value
            if value is ...:
                del part[last]
            records.append(yaml.safe_dump(record))
    for old, new in (("cutover_seq: 5", "cutover_seq: 4\ncutover_seq: 5"),
                     ("target_epoch: t-plus-1", "<<: {target_epoch: t-plus-1}")):
        assert old in good
        records.append(good.replace(old, new))
    for record in records:
        (site / "record.yaml").write_text(record)
        try:
            gate_verdicts.append(bool(verify(site, case)))
        except Exception:  # run_cli blocks on every exception
            gate_verdicts.append(False)
        try:
            facts.append(checker_facts(site, case))
        except Exception:  # main says that there is no proof
            facts.append("")
    checker_verdicts = evaluate(site, ["accepts env 4 record"] * len(records), facts)
    for record, by_gate, by_checker in zip(records, gate_verdicts, checker_verdicts, strict=True):
        assert by_gate == (by_checker == "true"), record
    assert any(gate_verdicts)


def test_no_proof_for_a_forged_record(site, stub_oqs, capsys):
    assert gate_accepts(site, clean_case())
    record = yaml.safe_load((site / "record.yaml").read_text())
    record["quorum_signatures"] = [{"approver": FORGED, "alg": "ML-DSA-87", "sig_b64": ""}]
    (site / "record.yaml").write_text(yaml.safe_dump(record))
    argv = {"record": "record.yaml", "artifacts-dir": "artifacts", "pubkeys-dir": "pubkeys", "trusted-keys": "trusted.json",
            "manifests-dir": "t-plus-1+t-plus-1", "scripts-dir": "scripts"}
    argv = [a for name, path in argv.items() for a in (f"--{name}", str(site / path))]
    assert checker.main([*argv, "--now", NOW.isoformat(), "--last-seq", "4"]) == 2
    assert "NO PROOF" in capsys.readouterr().err


def test_missing_package_is_no_refusal():
    res = subprocess.run([sys.executable, "-S", REPO / "formal/check_decision.py"], capture_output=True, text=True)
    assert (res.returncode, res.stderr) == (2, "NO PROOF: No module named 'yaml'\n")


def test_lean_reads_every_string_as_it_was(tmp_path):
    strings = ["", '" ++ "', "\\", "\\u0041", "a\n\t\0", "\u202e\u00e9\uffff", "\U0001f512", '" }] --']
    codes = evaluate(tmp_path, [f"({checker.lean(s)} : String).toList.map Char.toNat" for s in strings])
    assert codes == [str([ord(c) for c in s]) for s in strings]


# ---------- Gate transitions through the real epoch-flip.sh ----------

def fault_cases(names):
    """Every distinguishable path through epoch-flip.sh, as the model's `Faults`. A patch is applied (1),
    refused (0), or applied but reported as failed because the reply was lost (?). At a site with names, only what
    is different there."""
    ok = {"preflight": "1", "barrier": "1", "read_back": "1", "no_post_drift": "1",
          "patch_r2": "1", "patch_r0": "1", "patch_names": "1", "undo_names": "1", "undo_r0": "1", "undo_r2": "1"}

    def rollback(cause, *undone):
        yield {**ok, **cause, "read_back": "0"}
        for how in itertools.product("10?", repeat=len(undone)):
            yield {**ok, **cause, **dict(zip(undone, how, strict=True))}

    yield from (ok, {**ok, "preflight": "0"}, {**ok, "no_post_drift": "0"})
    if names:
        yield from ({**ok, "patch_r2": "0"}, {**ok, "patch_r0": "0"}, {**ok, "barrier": "0"})
        yield from rollback({"patch_names": "0"}, "undo_r0", "undo_r2")
        yield from rollback({"patch_names": "?"}, "undo_names", "undo_r0", "undo_r2")
        return
    yield from rollback({"patch_r2": "0"})
    yield from rollback({"patch_r2": "?"}, "undo_r2")
    yield from rollback({"patch_r0": "0"}, "undo_r2")
    yield from rollback({"patch_r0": "?"}, "undo_r0", "undo_r2")
    yield from rollback({"barrier": "0"}, "undo_r0", "undo_r2")


def fault_id(faults):
    return "+".join(k + {"0": "", "?": "_lost"}[v] for k, v in faults.items() if v != "1") or "clean"


@pytest.mark.skipif(shutil.which("yq") is None, reason="yq v4 not installed")
@pytest.mark.parametrize("target", EPOCHS)
@pytest.mark.parametrize("names, faults", [
    pytest.param(names, faults, id=("names-" if names else "") + fault_id(faults)) for names in (False, True) for faults in fault_cases(names)])
def test_gate_step_matches_model(site, stub_oqs, monkeypatch, names, faults, target):
    """Real run_cli -> validate-cnp.sh -> epoch-flip.sh against a fault-injecting kubectl."""
    old = EPOCHS[target == "t"]
    case = clean_case()
    case["record"]["target_epoch"], case["manifests"] = target, (target, target)
    man = site / f"{target}+{target}"
    if names:
        rules = (REPO / "spiffe/ring-names.yaml").read_text()
        (man / "ring-names.yaml").write_text(rules.replace("epoch: t-plus-1", f"epoch: {target}"))
    assert gate_accepts(site, case)  # also writes the files that run_cli reads

    cluster = _fake_cluster(old, man)
    if faults["preflight"] == "0":
        cluster["ccnp"] = [{"metadata": {"name": "rogue"}}]
    cluster["stale"] = faults["barrier"] == "0"
    if faults["no_post_drift"] == "0":
        cluster["late"] = {"ccnp": [{"metadata": {"name": "late"}}]}
    cluster["fail_read_back"] = faults["read_back"] == "0"
    # A patch is identified by the object and the epoch it sets.
    patches = {"patch_r2": [R4_KEYS[1], target], "patch_r0": [R4_KEYS[0], target], "patch_names": [NAMES_KEY, target],
               "undo_names": [NAMES_KEY, old], "undo_r0": [R4_KEYS[0], old], "undo_r2": [R4_KEYS[1], old]}
    cluster["fail_patches"] = [patch for name, patch in patches.items() if faults[name] == "0"]
    cluster["lost_replies"] = [patch for name, patch in patches.items() if faults[name] == "?"]
    bindir, state_file = _install_fake_kubectl(site, cluster)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_KUBE_STATE", str(state_file))
    monkeypatch.setattr(gate, "verify_attestation", lambda *a, _real=gate.verify_attestation: _real(*a[:-1], NOW))

    argv = ["--record", site / "record.yaml", "--artifacts-dir", site / "artifacts", "--pubkeys-dir", site / "pubkeys",
            "--trusted-keys", site / "trusted.json", "--state-file", site / "state.json",
            "--manifests-dir", man, "--execute"]
    live = (old, old, old if names else "-")
    for attempt in ("first", "replay"):
        case["last_seq"] = json.loads((site / "state.json").read_text())["last_seq"]
        outcome = "".join(faults.values())
        [answer] = lean([["STEP", *model_fields(case), *live, 1, 1, outcome[:4], outcome[4:], 4]])
        code = gate.run_cli([str(a) for a in argv], _require_cluster=False)
        live = (*_live_epochs(json.loads(state_file.read_text())), *([] if names else ["-"]))
        seq = json.loads((site / "state.json").read_text())["last_seq"]
        assert answer.split("\t") == [str(seq), *live, str(code)], attempt
    assert code == 1, "the replay must be blocked"


# ---------- Exit codes and file handling that the model relies on ----------

def test_flip_failure_exit_codes_stay_disjoint():
    failures = [gate._post_consume_exit(rc) for rc in (*range(1, 256), *range(-64, 0))]
    assert gate._post_consume_exit(0) == 0
    assert all(21 <= code <= 255 for code in failures)
    # 20 + 236 would be 256, which the OS reports as success.
    assert gate._post_consume_exit(236) == 255
    assert gate._post_consume_exit(-signal.SIGKILL) == 20 + 128 + 9


@pytest.mark.parametrize("name", ["record.yaml", "trusted.json", "state.json", "t-plus-1+t-plus-1/r4-edge.yaml",
                                  "scripts/epoch-flip.sh"])
def test_gate_inputs_must_be_regular_files(site, stub_oqs, name):
    case = clean_case()
    assert gate_accepts(site, case)
    args = (site / "record.yaml", site / "artifacts", site / "pubkeys", site / "trusted.json",
            site / "state.json", site / "t-plus-1+t-plus-1", site / "scripts", 2)
    real = site / "real"
    (site / name).rename(real)
    (site / name).symlink_to(real)
    with pytest.raises(ValueError, match="without following symlinks|Non-regular entry"):
        gate.verify_attestation(*args, now_utc=NOW)


def test_fifo_is_rejected_without_blocking(tmp_path):
    os.mkfifo(tmp_path / "record")
    code = f"import sys; sys.path.insert(0, {str(REPO / 'scripts')!r}); import cutover_gate as g, pathlib; " \
           f"g._read_regular_nofollow(pathlib.Path({str(tmp_path / 'record')!r}))"
    res = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=10)
    assert "Non-regular file rejected" in res.stderr


# ---------- What verify_lean.sh makes of the kernels' answers ----------

@pytest.fixture(scope="module")
def small_export(tmp_path_factory):
    """One theorem and what it depends on, so that all six kernels are done in under a second."""
    prefix = subprocess.check_output(["lean", "--print-prefix"], cwd=REPO / "formal", text=True).strip()
    path = tmp_path_factory.mktemp("export") / "export.ndjson"
    with path.open("w") as out:
        subprocess.run(["lake", "env", f"{prefix}/bin/leanexport", "RingCutover", "--", "RingCutover.r2_cuts_r1"],
                       cwd=REPO / "formal", stdout=out, check=True)
    return path


def check_kernels(export, bindir=None):
    env = {k: v for k, v in os.environ.items() if k != "LEAN_CHECK_NO_SANDBOX"}
    if bindir:
        env["PATH"] = f"{bindir}{os.pathsep}{env['PATH']}"
    return subprocess.run(["bash", REPO / "formal/check_kernels.sh", export], capture_output=True, text=True, env=env)


@needs_sandbox
@pytest.mark.parametrize("fault, code", [
    ("", 0),
    ("[[ $* == */nanoda_bin* ]] && kill -KILL $$", 3),
    ("[[ $* == */lean4lean* ]] && exit 134", 1),  # an abort is how lean4lean rejects a proof
    ("[[ $* == */nanoda_bin* ]] && kill -KILL $$; [[ $* == */con-ron* ]] && exit 1", 1),
    ("exit 1", 2),  # no user namespaces, as in Colab
], ids=["accepted", "killed", "aborted", "killed-and-rejected", "no-sandbox"])
def test_kernel_outcomes_are_told_apart(small_export, tmp_path, fault, code):
    """The real `lake check --paranoid`, with a fault injected where it starts a kernel in the sandbox."""
    (tmp_path / "bwrap").write_text(f'#!/bin/bash\n{fault}\nexec {BWRAP} "$@"\n')
    (tmp_path / "bwrap").chmod(0o755)
    res = check_kernels(small_export, tmp_path)
    assert res.returncode == code, res.stdout + res.stderr


@needs_sandbox
def test_every_kernel_rejects_a_forged_proof(small_export, tmp_path):
    records = [json.loads(line) for line in small_export.read_text().splitlines()]
    *_, other, last = (r["thm"] for r in records if "thm" in r)
    last["type"] = other["type"]  # the old proof now claims a different statement
    forged = tmp_path / "forged.ndjson"
    forged.write_text("".join(json.dumps(r) + "\n" for r in records))
    res = check_kernels(forged)
    assert (res.returncode, res.stdout.count("kernel rejected the solution")) == (1, 6), res.stdout + res.stderr


# ---------- Release bundle ----------

def test_sha384sums_covers_every_tracked_file():
    """`sha384sum -c` alone passes when a file is missing from the list."""
    tracked = set(subprocess.check_output(["git", "ls-files"], cwd=REPO, text=True).splitlines())
    listed = {line.split("  ", 1)[1] for line in (REPO / "SHA384SUMS").read_text().splitlines()}
    assert listed == tracked - {"SHA384SUMS"}


def test_records_for_citations_name_this_version():
    """Zenodo reads .zenodo.json at the tag of a release, where it can no longer be changed. GitHub reads CITATION.cff."""
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    version = re.search(r"\((v[\d.]+)\)$", readme.splitlines()[0])[1]
    assert f"gh release verify-asset {version} SHA384SUMS" in readme
    record = json.loads((REPO / ".zenodo.json").read_text(encoding="utf-8"))
    links = {rel["relation"]: rel["identifier"] for rel in record["related_identifiers"]}
    assert links["isSupplementTo"] == f"https://github.com/bigDSanalyst/ring-cutover-core/tree/{version}"

    citation = yaml.safe_load((REPO / "CITATION.cff").read_text(encoding="utf-8"))
    assert [citation["title"], f"v{citation['version']}", citation["license"]] == [record["title"], version, record["license"]]
    assert [{"name": f"{author['family-names']}, {author['given-names']}", "orcid": author["orcid"].removeprefix("https://orcid.org/")}
            for author in citation["authors"]] == record["creators"]
    assert f"[{citation['doi']}](https://doi.org/{citation['doi']})" in readme


def test_links_between_documents():
    def anchors(text):
        headings = re.findall(r"^#+ (.*)", re.sub(r"^ *```.*?^ *```", "", text, flags=re.M | re.S), re.M)
        return {re.sub(r"[^\w -]", "", heading.lower()).replace(" ", "-") for heading in headings}

    documents = [REPO / name for name in subprocess.check_output(["git", "ls-files", "*.md"], cwd=REPO, text=True).splitlines()]
    links = [(document, *link) for document in documents
             for link in re.findall(r"\]\((?!https?:)([^)#]*)#?([^)]*)\)", document.read_text(encoding="utf-8"))]
    assert links and not [
        (document.name, path, anchor) for document, path, anchor in links
        if not (target := document.parent / path if path else document).exists()
        or anchor and anchor not in anchors(target.read_text(encoding="utf-8"))]


def test_readme_says_which_ring_may_connect_to_which():
    allowed = {ns: set() for ns in RING_OF_NS}
    for doc in manifest_docs("CiliumNetworkPolicy"):
        for peer in (peer for rule in doc["spec"].get("egress", []) for peer in rule.get("toEndpoints", [])):
            if (ns := peer["matchLabels"]["k8s:io.kubernetes.pod.namespace"]) in RING_OF_NS:
                allowed[doc["metadata"]["namespace"]].add(f"R{ns[4]}")
    rows = re.findall(r"^\| (R\d), .* \| `(ring(\d)-.*)` \| (.*) \|$", (REPO / "README.md").read_text(encoding="utf-8"), re.M)
    assert all(ring == f"R{number}" for ring, _, number, _ in rows)
    assert {ns: set(re.findall(r"R\d", text)) for _, ns, _, text in rows} == allowed


def test_documents_give_the_right_number_of_theorems():
    audit = subprocess.check_output(["lake", "env", "lean", "Audit.lean"], cwd=REPO / "formal", encoding="utf-8")
    count = re.search(r"^AUDIT PASS: (\d+) theorems", audit, re.M)[1]
    for name in ("README.md", "ARCHITECTURE.md"):
        assert set(re.findall(r"(\d+) theorems", (REPO / name).read_text(encoding="utf-8"))) == {count}
