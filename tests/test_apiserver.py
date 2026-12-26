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
from test_cutover_gate import GUARDS, MANIFESTS, RELABEL_GUARD, SECRET_GUARD
from test_formal import (
    ADMITTED_CAPS, BLOCKED_CAPS, DROPS, EPOCHS, NOT_PINNED, PINNED, POD_GUARDS, RING_OF_NS, admit_query, lean, line,
    manifest_docs, pod_fields, read_by_lean)

# The oldest version in the live test, with a feature that newer ones have switched on, and the newest there is.
SERVERS = {"v1.34.11": ["--feature-gates=ImageVolume=true"], "v1.38.0": []}
PODS, SECRETS = 2000, 200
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
    """Sends a request to a new API server and returns the status, the object in the answer and the warnings.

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

    def call(method, path, body=None):
        connection.request(method, path, body and json.dumps(body), {
            "Authorization": "Bearer token", "Content-Type": "application/json"})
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
# The weights: in every run, each rule of the guard has about ten writes or more that break this rule and no other. If they
# were few, a fault in the rule could go unnoticed.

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
        *[("projected", {"sources": sources})] * 3))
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
    return "secrets" if "type" in obj else "pods"


def path_of(resource, obj, name=""):
    kind, _, part = resource.partition("/")
    return f"/api/v1/namespaces/{obj['metadata']['namespace']}/{kind}/{name}/{part}".rstrip("/")


def send(api, operation, resource, obj, options=""):
    name = obj["metadata"]["name"] if operation == "UPDATE" or resource == "pods/binding" else ""
    return api("PUT" if operation == "UPDATE" else "POST", path_of(resource, obj, name) + options, obj)


def accepted(answer):
    assert answer[0] in (200, 201), answer
    return answer[1]


def refused_by(answer):
    """The policy that refused a write, None if it got through."""
    if answer[0] in (200, 201):
        return None
    found = re.search("ValidatingAdmissionPolicy '(.+?)' with binding '(.+?)' denied request", answer[1]["message"])
    assert found, answer
    return found[1]


def random_numbers():
    seed = int(os.environ.get("SEED") or random.SystemRandom().randrange(10**9))
    print(f"SEED={seed}")
    return random.Random(seed)


def test_random_writes_match_model(api):
    """Every object has a twin. Before the guard is there, the twin gets the same write, which shows what Kubernetes itself
    makes of it. That is what the model judges, and what the guard has to judge in the same way afterwards."""
    rng = random_numbers()
    for namespace in manifest_docs("Namespace"):
        accepted(api("POST", "/api/v1/namespaces", namespace))
        # In a cluster, a controller creates this account.
        account = {"metadata": {"namespace": namespace["metadata"]["name"], "name": "default"}}
        accepted(send(api, "CREATE", "serviceaccounts", account))

    def get(obj):
        return api("GET", path_of(stored_as(obj), obj, obj["metadata"]["name"]))

    cases = []  # (operation, resource, the object before, what to send, what Kubernetes makes of it)
    for i in range(PODS + SECRETS):
        obj = (random_pod if i < PODS else random_secret)(rng, random_namespace(rng))
        named = [obj | {"metadata": obj["metadata"] | {"name": f"{name}-{i}"}} for name in ("twin", "old", "new")]
        twin, old = (accepted(send(api, "CREATE", stored_as(obj), o)) for o in named[:2])
        cases.append(("CREATE", stored_as(obj), None, named[2], twin))
        if i < PODS / 4:  # Some pods already have a debug container.
            choices = rng.random()
            twin, old = (accepted(send(api, *random_write(random.Random(choices), o, ["pods/ephemeralcontainers"])))
                         for o in (twin, old))
        choices = rng.random()
        (operation, resource, for_twin), (_, _, for_old) = (random_write(random.Random(choices), o) for o in (twin, old))
        accepted(send(api, operation, resource, for_twin))
        cases.append((operation, resource, old, for_old, for_twin if "target" in for_twin else accepted(get(twin))))
    # No way to write a pod or a Secret has been left out.
    resources = accepted(api("GET", "/api/v1"))["resources"]
    assert {(operation, resource) for operation, resource, *_ in cases} == {
        (operation, r["name"]) for r in resources if r["kind"] in ("Pod", "Binding", "Secret")
        for verb, operation in (("create", "CREATE"), ("update", "UPDATE"), ("patch", "UPDATE")) if verb in r["verbs"]}
    expected = [asked(operation, resource) & found for (operation, resource, *_), found
                in zip(cases, objections([(old, seen) for _, _, old, _, seen in cases]), strict=True)]

    for doc in yaml.safe_load_all((MANIFESTS / "admission-ring-guard.yaml").read_text(encoding="ascii")):
        kind = {"ValidatingAdmissionPolicy": "policies", "ValidatingAdmissionPolicyBinding": "policybindings"}[doc["kind"]]
        accepted(api("POST", f"/apis/admissionregistration.k8s.io/v1/validatingadmission{kind}", doc))
    # In formal/RingCutover/Guard.lean, the theorems about the guard are about what Lean reads from such an object.
    objects = [obj for _, _, old, _, seen in cases for obj in (old, seen) if obj]
    for kind, fields, chosen in (("secret", secret_fields, [obj for obj in objects if "type" in obj]),
                                 ("labels", label_fields, [obj for obj in objects if "type" not in obj]),
                                 ("pod", pod_fields, [obj for obj in objects if "spec" in obj])):
        for obj, read in zip(chosen, read_by_lean(kind, chosen), strict=True):
            assert read == fields(obj), obj

    for policy in GUARDS:
        operation, resource, _, obj, _ = cases[expected.index({policy})]
        wait_until(lambda: refused_by(send(api, operation, resource, obj, "?dryRun=All")) == policy)

    for case, policies in zip(cases, expected, strict=True):
        operation, resource, _, obj, _ = case
        assert refused_by(send(api, operation, resource, obj)) in (policies or {None}), (case, policies)

    # Whatever got through, by whichever way: the model finds nothing wrong with it that was not there before.
    results = [(old, now) for _, _, old, obj, _ in cases for status, now, _ in [get(obj)] if status == 200]
    known = iter(objections([(old, old) for old, _ in results if old]))
    for (old, now), found in zip(results, objections(results), strict=True):
        assert found <= (next(known) if old else set()), (old, now, found)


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
