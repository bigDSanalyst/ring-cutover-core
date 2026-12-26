"""Proofs about the CEL expressions of the guard, where the other tests try examples.

Google's CEL verifier and the solver Z3 look for an object on which an expression of the manifest and its meaning below
give different answers. If they prove that there is none, the two agree whatever labels, images, ports and capabilities
an object has. The proofs leave open:
- Lists with more than two entries. Two are enough to notice that a good entry hides a bad one, and no expression compares
  the entries of a list with each other.
- What the regular expressions match. For the proofs, `matches` could be any function.
- Missing fields. The verifier takes their default value. The API server reports an error unless the expression has asked
  with `has` first, and then refuses the write. So it admits the same objects or fewer.
The theorems in formal/RingCutover/Guard.lean cover these, but rest on our own definitions of CEL. test_formal.py and
test_apiserver.py try many inputs.

Needs Java and the verifier: export PATH="$(bash tests/install_cel_verifier.sh):$PATH"
"""
import re
import subprocess
import sys
from itertools import product

import pytest

from test_cutover_gate import CAPABILITY_GUARD, IMAGE_GUARD, POD_GUARD, RELABEL_GUARD, SECRET_GUARD
from test_formal import GROUPS, RING_OF_NS, manifest_docs

# The fields that the expressions read. If one were missing here, its expression would not compile.
SHAPE = """
syntax = "proto2";
message Pod { optional Metadata metadata = 1; optional Spec spec = 2; }
message Secret { optional Metadata metadata = 1; optional string type = 2; }
message Request { optional string operation = 1; }
message Metadata {
  optional string namespace = 1; map<string, string> labels = 2; map<string, string> annotations = 3;
}
message Spec {
  optional bool automountServiceAccountToken = 1;
  optional bool hostNetwork = 2; optional bool hostPID = 3; optional bool hostIPC = 4;
  repeated Volume volumes = 5;
  repeated Container containers = 6; repeated Container initContainers = 7; repeated Container ephemeralContainers = 8;
}
message Volume { optional Empty hostPath = 1; optional Projected projected = 2; optional Image image = 3; }
message Projected { repeated Source sources = 1; }
message Source {
  optional Empty secret = 1; optional Empty configMap = 2; optional Empty downwardAPI = 3;
  optional Empty clusterTrustBundle = 4;
}
message Image { optional string reference = 1; }
message Empty {}
message Container { optional string image = 1; repeated Port ports = 2; optional SecurityContext securityContext = 3; }
message Port { optional int64 hostPort = 1; }
message SecurityContext { optional bool privileged = 1; optional Capabilities capabilities = 2; }
message Capabilities { repeated string add = 1; repeated string drop = 2; }
"""
# The lists in a pod, and the lists in their entries.
LISTS = {"volumes": ["projected.sources"],
         **{group: ["ports", "securityContext.capabilities.add", "securityContext.capabilities.drop"] for group in GROUPS}}


def every_container(rule):
    """The rule for each entry `c` of the three lists of containers."""
    return " && ".join(f"object.spec.{group}.all(c, {rule.replace('GROUP', group)})" for group in GROUPS)


R0 = "object.metadata.namespace == 'ring0-identity'"
ACCOUNT = "metadata.annotations['kubernetes.io/service-account.name']"
HAS_DIGEST = "matches('@sha256:[0-9a-f]{64}$')"
# What each expression of the manifest means, in the same order.
MEANING = {
    POD_GUARD: [
        f"[object.metadata.namespace, object.metadata.labels[?'ring'].orValue('')] in {[[*pair] for pair in RING_OF_NS.items()]}",
        "object.metadata.namespace == 'ring4-edge' ? object.metadata.labels[?'epoch'].orValue('') in ['t', 't-plus-1'] "
        ": !('epoch' in object.metadata.labels)",
        f"{R0} || object.spec.?automountServiceAccountToken == optional.of(false) && object.spec.volumes.all(v, "
        "v.projected.sources.all(s, has(s.secret) || has(s.configMap) || has(s.downwardAPI) || has(s.clusterTrustBundle)))",
        "!object.spec.hostNetwork && !object.spec.hostPID && !object.spec.hostIPC && "
        f"object.spec.volumes.all(v, !has(v.hostPath)) && {every_container('!c.securityContext.privileged')}",
        every_container("c.ports.all(p, p.hostPort == 0) && c.securityContext.capabilities.add.all(n, "
                        "!n.matches('[^A-Za-z_]') && !n.matches('(?i)^(CAP_)?(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)$'))")],
    SECRET_GUARD: [
        f"{R0} || object.type != 'kubernetes.io/service-account-token' "
        f"|| request.operation == 'UPDATE' && object.{ACCOUNT} == oldObject.{ACCOUNT}"],
    CAPABILITY_GUARD: [
        R0 + " || " + every_container("'ALL' in c.securityContext.capabilities.drop && "
                                      "c.securityContext.capabilities.add.all(n, n == 'NET_BIND_SERVICE')")],
    IMAGE_GUARD: [
        every_container(f"c.image.{HAS_DIGEST} || "
                        "request.operation == 'UPDATE' && oldObject.spec.GROUP.exists(o, o.image == c.image)")
        + f" && (request.operation == 'UPDATE' || object.spec.volumes.all(v, !has(v.image) || v.image.reference.{HAS_DIGEST}))"],
    RELABEL_GUARD: [
        "['ring', 'epoch'].all(l, object.metadata.labels[?l] "
        "== (request.operation == 'CREATE' ? optional.none() : oldObject.metadata.labels[?l]))"],
}
RULES = [(vap["metadata"]["name"], validation["expression"], meaning)
         for vap in manifest_docs("ValidatingAdmissionPolicy")
         for validation, meaning in zip(vap["spec"]["validations"], MEANING[vap["metadata"]["name"]], strict=True)]


def assumptions(expression):
    """At most two entries in every list that the expression reads. If one were forgotten, there would be no proof."""
    for obj, name in product(("object", "oldObject"), LISTS):
        if (path := f"{obj}.spec.{name}") in expression:
            yield f"size({path}) <= 2"
            yield from (f"{path}.all(x, size(x.{inner}) <= 2)" for inner in LISTS[name] if f".{inner}" in expression)
    if "'/'" in expression:  # It stands for "no label", because Kubernetes does not allow this value.
        for obj, name in product(("object", "oldObject"), ("ring", "epoch")):
            yield f"{obj}.metadata.labels[?'{name}'] != optional.of('/')"


@pytest.fixture(scope="module")
def shape(tmp_path_factory):
    folder = tmp_path_factory.mktemp("shape")
    (folder / "shape.proto").write_text(SHAPE, encoding="ascii")
    subprocess.run([sys.executable, "-m", "grpc_tools.protoc", f"-I{folder}", f"--descriptor_set_out={folder}/shape.pb",
                    "shape.proto"], check=True)
    return folder / "shape.pb"


def compare(shape, policy, expression, meaning):
    """0: they agree on every object. 1: not on the one that is printed. 2: perhaps not, for some `matches`. 3: no answer."""
    given = " && ".join(assumptions(expression)) or "true"
    kind = "Secret" if policy == SECRET_GUARD else "Pod"
    return subprocess.run([
        "cel-verifier", "verify-equiv", f"--expr1=!({given}) || ({expression})", f"--expr2=!({given}) || ({meaning})",
        f"--file_descriptor_set={shape}", f"--var=object:{kind}", f"--var=oldObject:{kind}", "--var=request:Request",
        "--unroll-limit=2", "--timeout=900"]).returncode


@pytest.mark.parametrize("policy, expression, meaning", RULES, ids=[f"{i}-{rule[0]}" for i, rule in enumerate(RULES, 1)])
def test_expression_has_its_meaning(shape, policy, expression, meaning):
    assert compare(shape, policy, expression, meaning) == 0


def only(name, text):
    """The text for a pod that has only this list and that had none before an update. For all lists at once, the solver finds
    the proofs, but for an expression with a hole it runs out of time."""
    for obj, other in product(("object", "oldObject"), LISTS):
        if (obj, other) != ("object", name):
            text = text.replace(f"has({obj}.spec.{other})", "false").replace(f"{obj}.spec.{other}", "[]")
    return text


def holes():
    """Expressions with a hole: for one made-up value, or for every entry of one list as soon as there are two."""
    for policy, old, new in [
        (POD_GUARD, "== 'r4-edge'", "in ['r4-edge', 'made-up']"),
        (POD_GUARD, "['t', 't-plus-1']", "['t', 't-plus-1', 'made-up']"),
        (POD_GUARD, "p.hostPort == 0", "p.hostPort in [0, 47111]"),
        (SECRET_GUARD, "request.operation == 'UPDATE' &&", "request.operation == 'UPDATE' ||"),
        (CAPABILITY_GUARD, "n == 'NET_BIND_SERVICE'", "n in ['NET_BIND_SERVICE', 'MADE_UP']"),
        (RELABEL_GUARD, "['ring', 'epoch']", "['ring']"),
    ]:
        [(expression, meaning)] = [rule[1:] for rule in RULES if rule[0] == policy and old in rule[1]]
        yield pytest.param(policy, "containers", expression, expression.replace(old, new), meaning, id=f"{policy}-{new}")
    for i, (policy, expression, meaning) in enumerate(RULES, 1):
        for check in re.finditer(r"([\w.]+)\.all\(\w+,", expression):
            before, after = expression[:check.end()], expression[check.end():]
            name = re.findall(r"object\.spec\.(\w+)\.all\(", before)[-1]  # For c.ports, the list that c is from.
            hole = f"{before} size({check[1]}) > 1 ||{after}"
            yield pytest.param(policy, name, expression, hole, meaning, id=f"{i}-{policy}-{name}-{check[1]}")


@pytest.mark.parametrize("policy, name, expression, hole, meaning", [*holes()])
def test_verifier_finds_a_hole(shape, policy, name, expression, hole, meaning):
    """Otherwise, the proofs could be empty. Random tests hardly find a hole that opens only for a made-up value."""
    expression, hole, meaning = (only(name, text) for text in (expression, hole, meaning))
    assert compare(shape, policy, expression, meaning) == 0
    assert compare(shape, policy, hole, meaning) in (1, 2)
