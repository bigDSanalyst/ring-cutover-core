# Design: a lock for the guard, on the control plane's disk

As of 25 December 2026. This is not part of the bundle: nothing here installs or checks it.

[Honest Limits](../LIMITS.md#scope) says that whoever may change or delete the guard, the network policies or the Pod Security labels of the ring namespaces can switch that protection off. Kubernetes can also load admission policies from the disk of the control plane ([KEP-5793](https://kep.k8s.io/5793)), and nobody can change or delete those through the API.

**In short:** only one small file goes to the disk, a lock. The guard itself stays in the API, where it is signed and the drift check sees it. The lock refuses every change to what the drift check compares, except for the epoch that a flip sets. If the file gets lost, the guard is still there.

## Why the guard itself stays in the API

- When its file is deleted, the API server drops a static policy within a second. A guard that is only on the disk would be gone, and `kubectl get` never shows static policies, so nobody would notice.
- Managed clusters usually give no access to the control plane's disk. The bundle has to work without it.

## Four questions

**Can it take parameters?** No, and it needs none. The API server refuses the file: `spec.paramKind is not supported for static manifests`. The names and the two epochs are written into the lock.

**How does anyone see that it is there?** Not with `kubectl get`. There are two ways:

- Try something forbidden as a dry run: `kubectl delete --dry-run=server validatingadmissionpolicy ring-image-guard` has to be refused by `ring-guard-lock.static.k8s.io`. Nobody can fake that name through the API, because names that end in `.static.k8s.io` are reserved there.
- Each API server shows the SHA-256 of its file in the metric `apiserver_manifest_admission_config_controller_last_config_info` (alpha). It is the same as `{ cat ring-lock.yaml; printf '\0'; } | sha256sum`.

**What does it let through?** Everything that the drift check does not compare, the same manifests once more, and the epochs `t` and `t-plus-1` in the two policies of a flip. There is no exception for a user or a group, because an attacker could be that user. To upgrade the bundle, take the file off the disk and put it back afterwards.

**Is there a proof that the API server does not start without it?** No, and it can start without it. A theorem would not help, since the loader is Kubernetes' code. This is what it does, tried on 1.36.4, 1.37.0 and 1.38.0:

| File | API server |
|---|---|
| broken at the start | does not start |
| **missing at the start** | starts without the lock; only if the whole directory is missing does it not start |
| broken while it runs | keeps the last good version and counts a failed reload in its metrics, but would not start again |
| deleted while it runs | drops the lock within a second |
| new or changed | loads it within about two seconds, without a restart |

So someone has to check that the lock is there. The theorem worth having is about the lock itself: whatever is written through the API, as long as the lock lets it pass, the guard, the labels and the network policies stay as signed, except for the epoch.

## What it needs

- Kubernetes 1.36 with the feature gate `ManifestBasedAdmissionControlConfig` (alpha), or 1.37 and later, where it is on (beta).
- Access to the disk of every control plane node and to the flag `--admission-control-config-file`. Each API server reads its own copy.
- The right order: first the manifests, then the lock. It refuses new network policies in the ring namespaces.

## What it does not stop

- Whoever controls a control plane node, its disk or the flags of its API server.
- An unsigned flip. The lock cannot check signatures, so whoever may change the two policies can still move the epoch from `t` to `t-plus-1` or back.
- What the drift check does not see either, such as a changed `CiliumIdentity`.
- Other administrative rights over the API server and Cilium. Nobody has gone through all of them yet. That comes first, before anyone relies on the lock.

## The file

Tried on API servers of the same three versions with the manifests of v12.5.0. The lock refused each of 23 forbidden changes. The 11 that have to work all passed, among them the writes of a flip and of its rollback.

```yaml
# Loaded from the control plane's disk (staticManifestsDir), so nobody can change it through the API.
# What the drift check compares stays as it is. The only change it lets through is the epoch in the two rules of a flip.
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: ring-guard-lock.static.k8s.io
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: [admissionregistration.k8s.io]
      apiVersions: ['*']
      operations: [UPDATE, DELETE]
      resources: [validatingadmissionpolicies, validatingadmissionpolicybindings]
    # Without its definition, all rules of a kind are gone, and a field that is missing there is missing in every rule.
    - apiGroups: [apiextensions.k8s.io]
      apiVersions: ['*']
      operations: [UPDATE, DELETE]
      resources: [customresourcedefinitions]
  validations:
  - expression: >-
      !oldObject.metadata.name.matches('^(ring-(label-integrity|secret|capability|image|relabel)-guard(-binding)?|ciliumnetworkpolicies[.]cilium[.]io)$') ||
      (request.operation == 'UPDATE' && object.spec == oldObject.spec)
    message: 'ring-guard-lock: the guard can only be changed after this file has been taken off the control plane'
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: ring-guard-lock.static.k8s.io
spec:
  policyName: ring-guard-lock.static.k8s.io
  validationActions: [Deny]
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: ring-namespace-lock.static.k8s.io
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: ['']
      apiVersions: ['*']
      operations: [UPDATE, DELETE]
      resources: [namespaces, namespaces/*]
  matchConditions:
  - name: ring-namespaces
    expression: "oldObject.metadata.name in ['ring0-identity', 'ring1-store-ot', 'ring2-inventory', 'ring3-pii', 'ring4-edge']"
  validations:
  - expression: >-
      request.operation == 'UPDATE' && has(object.metadata.labels) &&
      object.metadata.labels.all(k, (k != 'ring' && !k.startsWith('pod-security.kubernetes.io/')) ||
      (k in oldObject.metadata.labels && object.metadata.labels[k] == oldObject.metadata.labels[k])) &&
      oldObject.metadata.labels.all(k, (k != 'ring' && !k.startsWith('pod-security.kubernetes.io/')) || k in object.metadata.labels)
    message: 'ring-namespace-lock: a ring namespace keeps its labels ring and pod-security.kubernetes.io/*'
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: ring-namespace-lock.static.k8s.io
spec:
  policyName: ring-namespace-lock.static.k8s.io
  validationActions: [Deny]
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: ring-network-lock.static.k8s.io
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: [cilium.io, networking.k8s.io, policy.networking.k8s.io]
      apiVersions: ['*']
      operations: [CREATE, UPDATE, DELETE]
      resources: [ciliumnetworkpolicies, networkpolicies, ciliumclusterwidenetworkpolicies, clusternetworkpolicies]
  variables:
  - name: flips
    expression: >-
      request.kind.kind == 'CiliumNetworkPolicy' &&
      (request.namespace + '/' + request.name) in ['ring0-identity/r0-allow-r4-edge', 'ring2-inventory/r2-allow-r4-edge']
  - name: old
    expression: oldObject.spec.ingress[0].fromEndpoints[0].matchLabels
  - name: new
    expression: object.spec.ingress[0].fromEndpoints[0].matchLabels
  validations:
  - expression: >-
      request.operation == 'UPDATE' && has(object.spec) && !has(object.specs) && (object.spec == oldObject.spec ||
      (variables.flips && object.spec.endpointSelector == oldObject.spec.endpointSelector &&
      object.spec.all(k, k in ['endpointSelector', 'ingress']) && size(object.spec.ingress) == 1 &&
      object.spec.ingress[0].all(k, k == 'fromEndpoints' || object.spec.ingress[0][k] == oldObject.spec.ingress[0][k]) &&
      size(object.spec.ingress[0]) == size(oldObject.spec.ingress[0]) && size(object.spec.ingress[0].fromEndpoints) == 1 &&
      object.spec.ingress[0].fromEndpoints[0].all(k, k == 'matchLabels') && size(variables.new) == size(variables.old) &&
      variables.new.all(k, k == 'epoch' ? variables.new[k] in ['t', 't-plus-1'] : variables.new[k] == variables.old[k])))
    message: 'ring-network-lock: the network rules of a ring stay as they are, except for the epoch in the two rules of a flip'
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: ring-network-lock.static.k8s.io
spec:
  policyName: ring-network-lock.static.k8s.io
  validationActions: [Deny]
  matchResources:
    namespaceSelector:
      matchExpressions:
      - {key: kubernetes.io/metadata.name, operator: In, values: [ring0-identity, ring1-store-ot, ring2-inventory, ring3-pii, ring4-edge]}
```

An API server finds it through the file behind `--admission-control-config-file`:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
- name: ValidatingAdmissionPolicy
  configuration:
    apiVersion: apiserver.config.k8s.io/v1
    kind: ValidatingAdmissionPolicyConfiguration
    staticManifestsDir: /etc/kubernetes/ring-lock  # the directory with ring-lock.yaml
```

## Before it can become part of the bundle

1. Go through the other administrative rights (see above).
2. A live test on a real control plane, including a restart.
3. `epoch-flip.sh check` asks for the lock with the dry run, on clusters that are meant to have it.
4. The SHA-256 of the file goes into the signed record. That needs a new `schemaVersion`.
5. A Lean model of the lock with the theorem above, tied to the file by the same kind of tests as the guard.
