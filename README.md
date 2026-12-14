# Isolated Rotation of Rings of Confinement -- Core Release Bundle (v12)

Deterministic, fail-closed 5-ring (`R0`..`R4`) confinement core aligned with the **ASD Information Security Manual (post-2030)**, **SOCI Act CIRMP**, and **NSA CNSA 2.0**:

- **Post-Quantum Quorum (`scripts/cutover_gate.py`):** Pure hedged FIPS 204 **`ML-DSA-87`** (`liboqs 0.16.0` + `liboqs-python==0.16.*`), **`SHA-384`** manifest/artifact/pubkey pinning, strictly monotonic `cutover_seq`, exclusive `fcntl.flock` held across `verify -> validate -> seq-consume -> epoch-flip`, 15-minute `expires_at` TTL, duplicate-key-rejecting YAML loader, and `allow_nan=False`.
- **Strict Allowlist Validator (`scripts/validate-cnp.sh`):** Flat directory + exact filename allowlist, global Kubernetes `kind` allowlist (blocks `CiliumClusterwideNetworkPolicy`), namespace-keyed (never filename-keyed) SPIFFE and `R4 <-> R1` air-gap checks, strict `(namespace, direction)` entity allowlist (blocks `world-ipv4`, `cluster`, `all`, etc.), mandatory L3 peer selectors (blocks L4-only allow-all, `{}`, and `matchExpressions`), Cilium L7 DNS lock (`**.svc.cluster.local`), and exact `Namespace` + `ValidatingAdmissionPolicy` CEL expression verification.
- **Verification:** `pytest -v tests/test_cutover_gate.py` (**80 offline tests**: 32 Tier A + 12 Tier B + 36 Tier C).
- **Honest Limits (`[LOOK]`):** `scripts/epoch-flip.sh` (live-vs-disk drift check + `cilium-dbg` revision barrier), `kubectl apply --dry-run=server`, and the live datapath/DNS/admission canary remain `[LOOK]` until run on a Docker host via `scripts/live-kind-test.sh`.

## Verify Bundle Integrity
```bash
sha384sum -c SHA384SUMS
```
