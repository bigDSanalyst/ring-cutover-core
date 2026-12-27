"""Random writes to real API servers: the guard must let through exactly what the model admits, and random expressions must
mean what the definitions in formal/RingCutover/Cel.lean say.

In test_formal.py, cel-python stands in for the API server. Here, Kubernetes itself completes and checks every object,
picks the policies to ask for each kind of write, and evaluates them.

Needs what test_formal.py needs, etcd and the API servers: export PATH="$(bash tests/install_apiservers.sh):$PATH"
Each run uses other random numbers. A failed one shows its seed, and SEED=<number> repeats it.
"""
import copy
import functools
import http.client
import json
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import time

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from random_cel import Expressions, random_object
from test_cutover_gate import CLAIM_GUARD, MANIFESTS, RELABEL_GUARD, SECRET_GUARD, VOLUME_GUARD, needs_yq
from test_formal import (
    ACCOUNTS, ADMITTED_CAPS, BLOCKED_CAPS, CLASSES, DRIVERS, DROPS, EPOCHS, NOT_PINNED, PINNED, POD_GUARDS, RING_OF_NS,
    admit_query, claim_fields, lean, line, manifest_docs, pod_fields, random_entries, read_by_lean, site_manifests, volume_fields)

# The oldest version in the live test, with a feature that newer ones have switched on, and the newest there is.
SERVERS = {"v1.34.11": ["--feature-gates=ImageVolume=true"], "v1.38.0": []}
PODS, SECRETS, CLAIMS, VOLUMES = 2000, 200, 200, 400
# Ways to write to a pod. Most policies look at the first two, so they come more often.
WAYS = (*("pods", "pods/ephemeralcontainers") * 2, "pods/status", "pods/resize", "pods/binding", "bindings")
ACCOUNT, TOKEN_TYPE = "kubernetes.io/service-account.name", "kubernetes.io/service-account-token"
# None: absent.
LABELS = {"ring": (None, None, "", "rogue", *RING_OF_NS.values()), "epoch": (None, None, "", "t-plus-2", *EPOCHS * 3),
          "other": (None, "x")}
# With the fields that Kubernetes requires. It drops a source that it does not know, or whose feature is off.
SOURCES = {"secret": {"name": "s"}, "configMap": {"name": "c"}, "downwardAPI": {}, "futureKind": {},
           "clusterTrustBundle": {"name": "b", "path": "bundle"}, "serviceAccountToken": {"path": "token"},
           "podCertificate": {"signerName": "x.example/y", "keyType": "ED25519", "credentialBundlePath": "certificate"}}
CLAIM_TEMPLATE = {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}
NFS = {"server": "192.0.2.1", "path": "/"}
# What a claim's volume may be filled from.
DATA = ({"dataSource": {"kind": "PersistentVolumeClaim", "name": "x"}},
        {"dataSource": {"apiGroup": "snapshot.storage.k8s.io", "kind": "VolumeSnapshot", "name": "x"}},
        {"dataSourceRef": {"apiGroup": "x.example", "kind": "Any", "name": "x"}})
# For the random expressions: how many policies, expressions in each, and writes to each. Objects of kind `Thing` may have any
# fields.
POLICIES, EXPRESSIONS, WRITES = 40, 30, 20
THING = {"metadata": {"name": "things.x.example"}, "spec": {
    "group": "x.example", "scope": "Cluster", "names": {"plural": "things", "kind": "Thing"},
    "versions": [{"name": "v1", "served": True, "storage": True, "schema": {"openAPIV3Schema": {
        "type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]}}


# ---------- The API server ----------

def wait_until(done, seconds=60):
    deadline = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < deadline, "timeout"
        time.sleep(0.1)


@pytest.fixture(params=SERVERS)
def api(request, tmp_path):
    """Sends a request to a new API server, as this user if one is given, and returns the status, the object in the answer and
    the warnings.

    It has the default settings, but does not ask the Pod Security levels: they would refuse most of these pods first.
    """
    etcd, server = (shutil.which(name) for name in ("etcd", f"kube-apiserver-{request.param}"))
    assert etcd and server, 'install them first: export PATH="$(bash tests/install_apiservers.sh):$PATH"'
    sockets = [socket.create_server(("127.0.0.1", 0)) for _ in range(2)]
    etcd_url, port = f"http://127.0.0.1:{sockets[0].getsockname()[1]}", sockets[1].getsockname()[1]
    for s in sockets:
        s.close()
    key, users, certs = tmp_path / "key.pem", tmp_path / "users.csv", tmp_path / "certs"
    key.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    users.write_text("token,admin,1", encoding="ascii")
    commands = {"etcd": [
        etcd, f"--data-dir={tmp_path / 'etcd'}", "--unsafe-no-fsync", "--listen-peer-urls=http://127.0.0.1:0",
        f"--listen-client-urls={etcd_url}", f"--advertise-client-urls={etcd_url}"], "server": [
        server, f"--etcd-servers={etcd_url}", f"--cert-dir={certs}", "--bind-address=127.0.0.1", f"--secure-port={port}",
        "--service-account-issuer=https://ring.example", f"--service-account-key-file={key}",
        f"--service-account-signing-key-file={key}", f"--token-auth-file={users}", "--authorization-mode=AlwaysAllow",
        "--service-cluster-ip-range=10.0.0.0/24", "--allow-privileged", "--disable-admission-plugins=PodSecurity",
        *SERVERS[request.param]]}
    connection = None

    def call(method, path, body=None, user=None):
        connection.request(method, path, body and json.dumps(body), {
            "Authorization": "Bearer token", "Content-Type": "application/json"} | ({"Impersonate-User": user} if user else {}))
        with connection.getresponse() as response:
            return response.status, json.load(response), response.headers.get_all("Warning", [])

    def ready():
        nonlocal connection
        for name, process in processes.items():
            assert process.poll() is None, (tmp_path / f"{name}.log").read_text(encoding="utf-8")[-3000:]
        try:
            connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=60, context=ssl.create_default_context(
                cafile=certs / "apiserver.crt"))
            return call("GET", "/api/v1/namespaces/default")[0] == 200
        except OSError:
            return False

    processes = {}
    try:
        for name, command in commands.items():
            with open(tmp_path / f"{name}.log", "wb") as log:
                processes[name] = subprocess.Popen(
                    command, stdout=log, stderr=log, env=os.environ | {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})
        wait_until(ready)
        yield call
    finally:
        for process in processes.values():
            process.kill()
            process.wait()


# ---------- Random objects and writes ----------
# The weights: in every run, each rule of the guard has about ten writes or more that break this rule and no other, except for
# `hostPath`, which two rules refuse. If they were few, a fault in the rule could go unnoticed.

def random_namespace(rng):
    """R4 more often than the others: only its pods have an epoch."""
    return rng.choice((*RING_OF_NS, "ring4-edge", "ring4-edge"))


def relabel(rng, obj):
    """One label that may be another one, new or gone afterwards."""
    name = rng.choice(("ring", *["epoch"] * 3, "other"))
    labels, value = obj["metadata"].setdefault("labels", {}), rng.choice(LABELS[name])
    if value is None:
        labels.pop(name, None)
    else:
        labels[name] = value


def fine_container(name):
    return {"name": name, "image": PINNED[0], "securityContext": {"capabilities": {"drop": ["ALL"]}}}


def change_container(rng, container):
    """One random setting, harmless or not."""
    context, caps = container["securityContext"], rng.choice((["NET_BIND_SERVICE"], ADMITTED_CAPS, BLOCKED_CAPS))
    rng.choice((
        lambda: container.update(image=rng.choice((*PINNED, *NOT_PINNED))),
        lambda: [port.update(hostPort=rng.choice((0, port["containerPort"]))) for port in container.get("ports", [])],
        lambda: context.update(privileged=rng.choice((True, False))),
        lambda: context["capabilities"].update(add=rng.choices(caps, k=rng.randint(1, 2))),
        lambda: context["capabilities"].update(drop=rng.choice(DROPS))))()


def random_volume(rng):
    sources = [{source: SOURCES[source]} for source in rng.sample(list(SOURCES), rng.choice((0, 1, 1, 2)))]
    kind, value = rng.choice((
        ("emptyDir", {}), ("hostPath", {"path": "/"}), ("image", {"reference": rng.choice((*PINNED, *NOT_PINNED))}),
        ("persistentVolumeClaim", {"claimName": "c"}), ("ephemeral", {"volumeClaimTemplate": {"spec": CLAIM_TEMPLATE}}),
        ("nfs", NFS), *[("projected", {"sources": sources})] * 6, *[("csi", {
            "driver": rng.choice(("csi.spiffe.io", "csi.spiffe.io", "x.example")),
            **rng.choice(({"readOnly": True}, {"readOnly": True}, {"readOnly": False}, {}))})] * 2))
    return {"name": f"v{rng.randrange(10**9)}", kind: value}


def random_pod(rng, ns):
    """One that the guard admits, with up to three random settings. Few have more than one, so that no fault hides another."""
    main, init = rng.randint(1, 2), rng.randint(0, 2)
    containers = [fine_container(f"c{i}") | {"ports": [{"containerPort": 8000 + i}], "resources": {"requests": {"cpu": "10m"}}}
                  for i in range(main + init)]
    spec = {"automountServiceAccountToken": False, "containers": containers[:main], "initContainers": containers[main:],
            "volumes": []}
    labels = {"ring": RING_OF_NS[ns]} | ({"epoch": rng.choice(EPOCHS)} if ns == "ring4-edge" else {})
    pod = {"metadata": {"namespace": ns, "labels": labels}, "spec": spec}
    for _ in range(rng.choice((0, 0, 1, 1, 1, 1, 2, 3))):
        rng.choice((
            *[lambda: relabel(rng, pod)] * 2,
            lambda: spec.update(automountServiceAccountToken=rng.choice((None, True, False))),
            lambda: spec.update({rng.choice(("hostNetwork", "hostPID", "hostIPC")): rng.choice((True, False))}),
            *[lambda: spec["volumes"].append(random_volume(rng))] * 3,
            *[lambda: change_container(rng, rng.choice(containers))] * 4))()
    return pod


def random_secret(rng, ns):
    kind, account = rng.choice(((TOKEN_TYPE, True), (TOKEN_TYPE, True), ("Opaque", True), ("Opaque", False)))
    return {"metadata": {"namespace": ns, "annotations": {ACCOUNT: rng.choice("ab")} if account else {}}, "type": kind}


def random_write(rng, old, ways=WAYS):
    """A random write to a stored object: the operation, the resource and what to send. Most change one thing."""
    new = copy.deepcopy(old)
    meta, spec = new["metadata"], new.get("spec")
    if not spec:
        meta["annotations"] = {ACCOUNT: rng.choice("ab")}
        return "UPDATE", "secrets", new
    resource, changes = rng.choice(ways), [lambda: relabel(rng, new)]
    if resource in ("pods/binding", "bindings"):
        new = {"metadata": {"namespace": meta["namespace"], "name": meta["name"]}, "target": {"kind": "Node", "name": "any"}}
    elif resource == "pods":
        containers = spec["containers"] + spec.get("initContainers", [])
        images = (*PINNED, *NOT_PINNED, *(c["image"] for c in containers))
        changes += [lambda: rng.choice(containers).update(image=rng.choice(images))]
    elif resource == "pods/status":
        new["status"]["message"] = "changed"
    elif resource == "pods/resize":
        spec["containers"][0]["resources"]["requests"]["cpu"] = "20m"
    elif resource == "pods/ephemeralcontainers":
        present = spec.setdefault("ephemeralContainers", [])
        added = [fine_container(f"e{len(present) + i}") for i in range(rng.randint(1, 2))]
        present += added
        changes += [lambda: change_container(rng, rng.choice(added))] * 3
    for _ in range(rng.choice((0, 1, 1, 1, 2))):
        rng.choice(changes)()
    return "CREATE" if "target" in new else "UPDATE", resource, new


def random_claim(rng, entries):
    """One that the guard admits at a site with these entries, with up to two random changes."""
    ns, storage_class, _, _ = rng.choice(entries)
    meta, spec = {"namespace": ns}, CLAIM_TEMPLATE | {"storageClassName": storage_class, "volumeName": "v"}
    for _ in range(rng.choice((0, 1, 1, 1, 2))):
        rng.choice((
            lambda: meta.update(namespace=random_namespace(rng)),
            lambda: meta.update(annotations={"volume.beta.kubernetes.io/storage-class": rng.choice(CLASSES)}),
            *[lambda: spec.update(storageClassName=rng.choice((None, "", *CLASSES)))] * 2,
            lambda: spec.update(volumeAttributesClassName=rng.choice(("", "x"))),
            lambda: spec.update({"dataSource": None, "dataSourceRef": None} | rng.choice(DATA))))()
    return {"kind": "PersistentVolumeClaim", "metadata": meta, "spec": spec}


def change_persistent_volume(rng, spec):
    namespace = rng.choice((*RING_OF_NS, "default", None))
    rng.choice((
        *[lambda: spec.update(claimRef={"name": "c", "namespace": namespace} if rng.random() < 0.9 else None)] * 2,
        lambda: spec.update(mountOptions=rng.choice((None, [], ["hard"], ["hard", "ip=192.0.2.1"]))),
        lambda: spec.update(storageClassName=rng.choice((None, *CLASSES)))))()


def random_persistent_volume(rng, entries):
    """As `random_claim`, and who makes it. One in four is for another namespace than those of the rings."""
    ns, storage_class, driver, account = rng.choice(entries)
    source = rng.choice((*[{"csi": {"driver": driver}}] * 4, {"csi": {"driver": rng.choice(DRIVERS)}}, {"nfs": NFS}))
    spec = CLAIM_TEMPLATE | {"capacity": {"storage": "1Gi"}, "storageClassName": storage_class} | source
    spec.pop("resources")
    spec.update(claimRef={"name": "c", "namespace": rng.choice((ns, ns, ns, "default"))}, mountOptions=rng.choice((None, ["hard"])))
    if "csi" in spec:
        spec["csi"]["volumeHandle"] = "x"
    for _ in range(rng.choice((0, 0, 1, 1, 2))):
        change_persistent_volume(rng, spec)
    return {"kind": "PersistentVolume", "metadata": {}, "spec": spec}, account if rng.random() < 0.8 else rng.choice(ACCOUNTS)


def random_storage_write(rng, old):
    """A random write to a stored claim or PersistentVolume: the resource and what to send."""
    new, resource = copy.deepcopy(old), stored_as(old)
    meta, spec, changes = new["metadata"], new["spec"], [lambda: relabel(rng, new)]
    if resource == "persistentvolumes":
        changes += [lambda: change_persistent_volume(rng, spec)] * 4
    elif new["status"]["phase"] == "Bound":
        changes += [lambda: spec.update(volumeAttributesClassName=rng.choice("xy"))] * 2
    elif "storageClassName" not in spec and "annotations" not in meta:  # Kubernetes sets the default class later, too.
        changes += [lambda: spec.update(storageClassName=rng.choice(CLASSES))]
    rng.choice(changes)()
    return f"{resource}/status" if rng.random() < 0.2 else resource, new


# ---------- Both sides ----------

def secret_fields(secret):
    meta = secret["metadata"]
    return [meta["namespace"], secret["type"], meta.get("annotations", {}).get(ACCOUNT, "")]


def label_fields(obj):
    labels = obj["metadata"].get("labels", {})
    return [labels.get(name, "-") for name in ("ring", "epoch")]


def objections(writes):
    """The policies that object to each write, by the model. A write is the object before it, None for a new one, and the
    new object or the Binding."""
    queries = []
    for i, (old, new) in enumerate(writes):
        if "type" in new:
            queries.append((i, [SECRET_GUARD], ["SECRET", *secret_fields(new), secret_fields(old)[-1] if old else "-"]))
            continue
        if "target" not in new:
            queries.append((i, POD_GUARDS, admit_query(new, old)))
        if old:
            way = "BIND" if "target" in new else "UPDATE"
            queries.append((i, [RELABEL_GUARD], [
                "RELABEL", new["metadata"]["namespace"], *label_fields(old), way, *label_fields(new)]))
    found = [set() for _ in writes]
    for (i, policies, _), answer in zip(queries, lean([query for _, _, query in queries]), strict=True):
        verdicts = [{"true": True, "false": False}[word] for word in answer.split()]
        found[i] |= {policy for policy, admits in zip(policies, verdicts, strict=True) if not admits}
    return found


@functools.cache
def asked(operation, resource):
    """The policies that the API server asks about such a write, by the manifest."""
    names = {resource, resource.split("/")[0] + "/*"} if "/" in resource else {resource}
    return {vap["metadata"]["name"] for vap in manifest_docs("ValidatingAdmissionPolicy")
            for rule in vap["spec"]["matchConstraints"]["resourceRules"]
            if operation in rule["operations"] and names.intersection(rule["resources"])}


def stored_as(obj):
    kinds = {"PersistentVolumeClaim": "persistentvolumeclaims", "PersistentVolume": "persistentvolumes"}
    return kinds.get(obj.get("kind"), "secrets" if "type" in obj else "pods")


def path_of(resource, obj, name=""):
    kind, _, part = resource.partition("/")
    namespace = f"namespaces/{obj['metadata']['namespace']}/" if "namespace" in obj["metadata"] else ""
    return f"/api/v1/{namespace}{kind}/{name}/{part}".rstrip("/")


def send(api, operation, resource, obj, options="", user=None):
    name = obj["metadata"]["name"] if operation == "UPDATE" or resource == "pods/binding" else ""
    return api("PUT" if operation == "UPDATE" else "POST", path_of(resource, obj, name) + options, obj, user)


def accepted(answer):
    assert answer[0] in (200, 201), answer[1].get("message", answer)
    return answer[1]


def refused_by(answer):
    """The policy that refused a write, None if it got through."""
    if answer[0] in (200, 201):
        return None
    found = re.search("ValidatingAdmissionPolicy '(.+?)' with binding '(.+?)' denied request", answer[1]["message"])
    assert found, answer
    return found[1]


def create_namespaces(api):
    for namespace in manifest_docs("Namespace"):
        accepted(api("POST", "/api/v1/namespaces", namespace))


def stored(api, obj):
    return api("GET", path_of(stored_as(obj), obj, obj["metadata"]["name"]))


def ways_to_write(api, *kinds):
    """Each operation and resource with which this API server lets someone write an object of these kinds."""
    return {(operation, r["name"]) for r in accepted(api("GET", "/api/v1"))["resources"] if r["kind"] in kinds
            for verb, operation in (("create", "CREATE"), ("update", "UPDATE"), ("patch", "UPDATE")) if verb in r["verbs"]}


def check_guard(api, man, policies, cases, expected):
    """Puts the guard of these manifests in place and sends every write. It has to refuse those that the model refuses, and no
    others. For each of `policies`, there is a write that this one alone refuses."""
    for doc in yaml.safe_load_all((man / "admission-ring-guard.yaml").read_text(encoding="ascii")):
        kind = {"ValidatingAdmissionPolicy": "policies", "ValidatingAdmissionPolicyBinding": "policybindings"}[doc["kind"]]
        accepted(api("POST", f"/apis/admissionregistration.k8s.io/v1/validatingadmission{kind}", doc))
    for policy in policies:
        operation, resource, _, obj, _, user = cases[expected.index({policy})]
        wait_until(lambda: refused_by(send(api, operation, resource, obj, "?dryRun=All", user)) == policy)
    for case, found in zip(cases, expected, strict=True):
        operation, resource, _, obj, _, user = case
        answer = send(api, operation, resource, obj, "", user)
        assert refused_by(answer) in (found or {None}), (case, found)
        if found == {VOLUME_GUARD} and operation == "CREATE":
            assert answer[1]["message"].endswith(f" (this request came from {user})"), (case, answer)


def random_numbers():
    seed = int(os.environ.get("SEED") or random.SystemRandom().randrange(10**9))
    print(f"SEED={seed}")
    return random.Random(seed)


def test_random_writes_match_model(api):
    """Every object has a twin. Before the guard is there, the twin gets the same write, which shows what Kubernetes itself
    makes of it. That is what the model judges, and what the guard has to judge in the same way afterwards."""
    rng = random_numbers()
    create_namespaces(api)
    for ns in RING_OF_NS:  # In a cluster, a controller creates this account.
        accepted(send(api, "CREATE", "serviceaccounts", {"metadata": {"namespace": ns, "name": "default"}}))

    cases = []  # (operation, resource, the object before, what to send, what Kubernetes makes of it, the user)
    for i in range(PODS + SECRETS):
        obj = (random_pod if i < PODS else random_secret)(rng, random_namespace(rng))
        named = [obj | {"metadata": obj["metadata"] | {"name": f"{name}-{i}"}} for name in ("twin", "old", "new")]
        twin, old = (accepted(send(api, "CREATE", stored_as(obj), o)) for o in named[:2])
        cases.append(("CREATE", stored_as(obj), None, named[2], twin, None))
        if i < PODS / 4:  # Some pods already have a debug container.
            choices = rng.random()
            twin, old = (accepted(send(api, *random_write(random.Random(choices), o, ["pods/ephemeralcontainers"])))
                         for o in (twin, old))
        choices = rng.random()
        (operation, resource, for_twin), (_, _, for_old) = (random_write(random.Random(choices), o) for o in (twin, old))
        accepted(send(api, operation, resource, for_twin))
        cases.append((operation, resource, old, for_old, for_twin if "target" in for_twin else accepted(stored(api, twin)), None))
    # No way to write a pod or a Secret has been left out.
    assert {(operation, resource) for operation, resource, *_ in cases} == ways_to_write(api, "Pod", "Binding", "Secret")
    expected = [asked(operation, resource) & found for (operation, resource, *_), found
                in zip(cases, objections([(old, seen) for _, _, old, _, seen, _ in cases]), strict=True)]

    # In formal/RingCutover/Guard.lean, the theorems about the guard are about what Lean reads from such an object.
    objects = [obj for _, _, old, _, seen, _ in cases for obj in (old, seen) if obj]
    for kind, fields, chosen in (("secret", secret_fields, [obj for obj in objects if "type" in obj]),
                                 ("labels", label_fields, [obj for obj in objects if "type" not in obj]),
                                 ("pod", pod_fields, [obj for obj in objects if "spec" in obj])):
        for obj, read in zip(chosen, read_by_lean(kind, chosen), strict=True):
            assert read == fields(obj), obj
    check_guard(api, MANIFESTS, (*POD_GUARDS, SECRET_GUARD, RELABEL_GUARD), cases, expected)

    # Whatever got through, by whichever way: the model finds nothing wrong with it that was not there before.
    results = [(old, now) for _, _, old, obj, _, _ in cases for status, now, _ in [stored(api, obj)] if status == 200]
    known = iter(objections([(old, old) for old, _ in results if old]))
    for (old, now), found in zip(results, objections(results), strict=True):
        assert found <= (next(known) if old else set()), (old, now, found)


def storage_objections(entries, writes):
    """As `objections`, for claims and PersistentVolumes at a site with these entries. A write also has its user."""
    policies = [CLAIM_GUARD if new["kind"] == "PersistentVolumeClaim" else VOLUME_GUARD for _, new, _ in writes]
    answers = lean([["CLAIM", line([entries, old, new])] if policy == CLAIM_GUARD else ["VOLUME", line([entries, user, old, new])]
                    for policy, (old, new, user) in zip(policies, writes, strict=True)])
    return [{"true": set(), "false": {policy}}[answer] for policy, answer in zip(policies, answers, strict=True)]


@needs_yq
@pytest.mark.parametrize("listed", [False, True], ids=["as-shipped", "with-entries"])
def test_random_storage_writes_match_model(api, tmp_path, listed):
    """In the same way for claims and PersistentVolumes, which several users write."""
    rng = random_numbers()
    known = random_entries(rng, 3)
    entries = known if listed else []
    create_namespaces(api)
    cases = []
    for i in range(CLAIMS + VOLUMES):
        obj, user = (random_claim(rng, known), "someone") if i < CLAIMS else random_persistent_volume(rng, known)
        named = [obj | {"metadata": obj["metadata"] | {"name": f"{name}-{i}"}} for name in ("twin", "old", "new")]
        twin, old = (accepted(send(api, "CREATE", stored_as(obj), o)) for o in named[:2])
        cases.append(("CREATE", stored_as(obj), None, named[2], twin, user))
        if i < CLAIMS / 2:
            twin, old = (accepted(send(api, "UPDATE", "persistentvolumeclaims/status", o | {"status": {"phase": "Bound"}}))
                         for o in (twin, old))
        choices, user = rng.random(), rng.choice(ACCOUNTS)
        (resource, for_twin), (_, for_old) = (random_storage_write(random.Random(choices), o) for o in (twin, old))
        accepted(send(api, "UPDATE", resource, for_twin))
        cases.append(("UPDATE", resource, old, for_old, accepted(stored(api, twin)), user))
    assert {(operation, resource) for operation, resource, *_ in cases} == ways_to_write(
        api, "PersistentVolumeClaim", "PersistentVolume")
    expected = [asked(operation, resource) & found for (operation, resource, *_), found in zip(
        cases, storage_objections(entries, [(old, seen, user) for _, _, old, _, seen, user in cases]), strict=True)]

    # As above, for the theorems in formal/RingCutover/StorageGuard.lean.
    objects = [obj for _, _, old, _, seen, _ in cases for obj in (old, seen) if obj]
    for resource, kind, fields in (("persistentvolumeclaims", "claim", claim_fields), ("persistentvolumes", "volume", volume_fields)):
        chosen = [obj for obj in objects if stored_as(obj) == resource]
        for obj, read in zip(chosen, read_by_lean(kind, chosen), strict=True):
            assert read == fields(obj), obj
    check_guard(api, site_manifests(tmp_path, entries), (CLAIM_GUARD, VOLUME_GUARD), cases, expected)

    # Nothing got through that the model refuses. A write to the status changes nothing that the guard looks at.
    results = [(old, now, user) for _, _, old, obj, _, user in cases for status, now, _ in [stored(api, obj)] if status == 200]
    assert not set().union(*storage_objections(entries, results))


def warnings_of(answer):
    """What each policy that only warns says about an accepted write."""
    accepted(answer)
    return [re.fullmatch("299 - \"Validation failed for ValidatingAdmissionPolicy '.+' with binding '.+': (.+)\"", text)[1]
            for text in answer[2]]


def test_random_expressions_match_definitions(api):
    """Each expression is true, false or an error, by the API server and by Lean.

    A policy only tells which of its expressions are false. So each one stands there twice, the second time with a `!`: neither
    of the two is false if there is an error. One more is always false, which shows that the policy is there.
    """
    rng, group = random_numbers(), "/apis/admissionregistration.k8s.io/v1/validatingadmission"
    accepted(api("POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", THING))
    expressions, policies = Expressions(rng), {}
    for name in (f"policy-{i}" for i in range(POLICIES)):
        policies[name] = [expressions.text() for _ in range(EXPRESSIONS)]
        validations = [{"expression": "false", "message": "asked"}]
        for i, text in enumerate(policies[name]):
            validations += [{"expression": f"({text}) && true", "message": f"F{i}"}, {"expression": f"!({text})", "message": f"T{i}"}]
        rule = {"apiGroups": ["x.example"], "apiVersions": ["*"], "operations": ["*"], "resources": ["things"]}
        accepted(api("POST", f"{group}policies", {"metadata": {"name": name}, "spec": {
            "failurePolicy": "Ignore", "matchConstraints": {"resourceRules": [rule]}, "validations": validations}}))
        accepted(api("POST", f"{group}policybindings", {"metadata": {"name": name}, "spec": {
            "policyName": name, "validationActions": ["Warn"],
            "matchResources": {"objectSelector": {"matchLabels": {"policy": name}}}}}))

    path = "/apis/x.example/v1/things"
    wait_until(lambda: api("GET", path)[0] == 200)
    queries, found = [], []
    for name, texts in policies.items():
        def thing(**metadata):
            return {"apiVersion": "x.example/v1", "kind": "Thing", "spec": random_object(rng),
                    "metadata": {"name": "new", "labels": {"policy": name}} | metadata}

        wait_until(lambda: "asked" in warnings_of(api("POST", f"{path}?dryRun=All", thing())))
        before, variables, answers = thing(name=name), [], []
        version = accepted(api("POST", path, before))["metadata"]["resourceVersion"]
        for i in range(WRITES):
            if i % 4:
                after = thing(name=name, resourceVersion=version)
                answer = api("PUT", f"{path}/{name}?dryRun=All", after)
            else:
                after = thing()
                answer = api("POST", f"{path}?dryRun=All", after)
            asked_first, *said = warnings_of(answer)
            assert asked_first == "asked"
            values = {int(message[1:]): message[0] for message in said}
            assert len(values) == len(said), said
            answers.append([values.get(j, "E") for j in range(len(texts))])
            variables.append({"object": after, "oldObject": before if i % 4 else None,
                              "request": {"operation": "UPDATE" if i % 4 else "CREATE"}})
        queries.append(["RUN", line([texts, variables])])
        found.append((texts, variables, answers))
    for (texts, variables, answers), by_lean in zip(found, lean(queries), strict=True):
        for text, word, values in zip(texts, by_lean.split(" "), zip(*answers, strict=True), strict=True):
            assert word == "".join(values), (text, variables)
