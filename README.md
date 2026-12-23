# Isolated Rotation of Rings of Confinement -- Core Release Bundle (v12.1.0)

Deterministic, fail-closed 5-ring (`R0`..`R4`) confinement control plane aligned with the **ASD Information Security Manual (post-2030)**, **SOCI Act CIRMP**, and **NSA CNSA 2.0**.

## Core Components

- **Post-Quantum Quorum Gate (`scripts/cutover_gate.py`):**
  - Pure hedged **`ML-DSA-87`** (FIPS 204 algorithm via `liboqs 0.16.0` + `liboqs-python==0.16.*`; `liboqs` is not a FIPS 140-3 validated cryptographic module) with **`SHA-384`** manifest, artifact, and public-key pinning (rejects duplicate public-key hashes across approvers).
  - Strictly monotonic `cutover_seq`, 15-minute `expires_at` TTL, unconditional `degraded_or_look: []` enforcement, `target_epoch` binding to signed manifests, duplicate-key-rejecting YAML loader, and `allow_nan=False`.
  - Holds exclusive `fcntl.flock` over a private `0700` TOCTOU-free manifest snapshot across `snapshot -> verify -> validate (--require-cluster under --execute) -> seq-consume -> epoch-flip`.
  - Disjoint post-consumption exit codes (`20 + flip.returncode`) so flip failures after sequence consumption never collide with `1` (`GATE BLOCKED`) or `2` (`validate-cnp.sh` failed).
- **Strict Allowlist Validator (`scripts/validate-cnp.sh`):**
  - Flat directory + exact filename allowlist (rejects dotfiles, symlinks, subdirectories, and non-regular files).
  - Strict YAML loader (rejects duplicate mapping keys and content on `---` separator lines), top-level key allowlist (blocks `specs:` plural), pinned `apiVersion` and `metadata` keys per kind, and unique `(kind, namespace, name)` identity.
  - Exact `Namespace` labels, `ValidatingAdmissionPolicy` (`matchConstraints`, `failurePolicy: Fail`, CEL expressions, no `matchConditions`), and `ValidatingAdmissionPolicyBinding` (`Deny`, all 5 rings, no `matchLabels`).
  - Strict per-direction CNP rule-key allowlists (blocks `fromNodes`/`toNodes`/CIDRs/etc.), exact `(port, protocol)` allowlists (blocks `endPort` and empty `toPorts`), single-`toPorts` L7 DNS lock (`**.svc.cluster.local`), exact ring-to-ring topology matrix, and single-policy/single-peer `r4-edge` epoch lock.
  - `--require-cluster` fails closed if `kubectl apply --dry-run=server` cannot reach a cluster.
- **Live Drift Check & Atomic Epoch Flip (`scripts/epoch-flip.sh`):**
  - Full-cluster live-vs-disk drift check across all 5 ring namespaces: `CiliumNetworkPolicy` specs, `CiliumClusterwideNetworkPolicy` absence, default-deny `NetworkPolicy` inventory, `Namespace` `ring` labels, and `ValidatingAdmissionPolicy` / `Binding`.
  - Atomic whole-`/spec` JSON-patch (`test` + `replace`) on `r2-allow-r4-edge` and `r0-allow-r4-edge`, per-node `cilium-dbg policy wait` + policy store verification (new epoch present, old epoch absent), and automatic rollback on patch or barrier failure (exits `6` if rollback fails).

## Verification (`[run]` in CI)

- **Offline PQC & Mutation Suite:** `pytest -v -p no:cacheprovider tests/test_cutover_gate.py` (**124 passed, 0 skipped**), including 10 offline `epoch-flip.sh` tests against a fake `kubectl` and `pq-verify` ACVP reference checks (1566/1566).
- **Live Cluster Canary (`scripts/live-kind-test.sh`):** Verified in GitHub Actions on `kind` + Cilium `1.20.3` + SPIRE: live `--require-cluster` dry-run, `ValidatingAdmissionPolicy` deny-message probes, live datapath/DNS/air-gap checks, ephemeral 2-of-2 `ML-DSA-87` signing through `cutover_gate.py --init-state --execute`, post-flip datapath inversion, and live replay rejection.

## Honest Limits

- Attestation signatures bind the `manifests/` directory and `[run]` artifacts, not the repository scripts (`validate-cnp.sh`, `epoch-flip.sh`) themselves.
- `SHA384SUMS` is an unsigned integrity manifest tracked in the same repository; for out-of-band verification, pin a release commit or tag (`v12.1.0`).
- Live drift check and JSON-patch are atomic per policy object, not across the full cluster inventory.

## Verify Bundle Integrity

```bash
sha384sum -c SHA384SUMS
```

## License

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
