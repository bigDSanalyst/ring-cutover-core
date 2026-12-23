#!/usr/bin/env bash
# Build and independently re-check the Lean model of the ring policy and cutover gate.
#
#   verify_lean.sh          re-check the transitive closure of our theorems with all six kernels (~1 min)
#   verify_lean.sh --full   re-check the whole project, which includes all of Lean's Init (~10 min)
#
# Exit codes: 0 verified; 1 rejected; 2 could not run; 3 inconclusive (a checker was killed or ran
# out of resources, so nothing was rejected but nothing was established either).
#
# LEAN_CHECK_NO_SANDBOX=1 drops the bubblewrap sandbox, for containers without user namespaces.
# Only use it on sources you trust.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

MODE="${1:-}"
case "$MODE" in ""|--full) ;; *) echo "usage: verify_lean.sh [--full]" >&2; exit 2 ;; esac

echo "== 0. Toolchain =="
WANT="$(sed 's/.*:v//' lean-toolchain)"
GOT="$(lean --version)" || { echo "ERROR: lean not found on PATH" >&2; exit 2; }
echo "  $GOT"
[[ "$GOT" == *"version ${WANT},"* ]] || { echo "ERROR: need Lean $WANT (formal/lean-toolchain)" >&2; exit 2; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "== 1. Source scan =="
python3 lean_audit.py

echo "== 2. Build library and evaluator =="
lake build

echo "== 3. Environment audit (axioms, vacuity, compiled overrides) =="
lake env lean Audit.lean | tee "$TMP/audit"

echo "== 4. Independent kernels (lake check --paranoid) =="
CHECK=(lake check --paranoid)
if [ "${LEAN_CHECK_NO_SANDBOX:-0}" = 1 ]; then CHECK+=(--inadvisably-no-sandbox); fi
mapfile -t THEOREMS < <(sed -n 's/^  \(RingCutover\..*\): \[.*/\1/p' "$TMP/audit")
if [ "$MODE" != --full ]; then
  echo "  exporting ${#THEOREMS[@]} theorems with everything they depend on"
  lake env "$(lean --print-prefix)/bin/leanexport" RingCutover -- "${THEOREMS[@]}" > "$TMP/export.ndjson"
  CHECK+=(--from-export "$TMP/export.ndjson")
fi
RC=0
"${CHECK[@]}" 2>&1 | tee "$TMP/check" || RC="${PIPESTATUS[0]}"

if [ "$RC" -eq 0 ]; then
  echo "PASS: ${#THEOREMS[@]} theorems accepted by every kernel."
elif [ "$RC" -eq 2 ]; then
  echo "COULD NOT RUN: see the message above (bubblewrap missing?)." >&2
  exit 2
elif ! grep -q "rejected the solution" "$TMP/check" && { [ "$RC" -gt 128 ] || grep -qE "exited with 1[2-9][0-9]" "$TMP/check"; }; then
  echo "INCONCLUSIVE (lake check exit $RC): a checker was killed; none of them rejected anything." >&2
  exit 3
else
  echo "REJECTED (lake check exit $RC): a build, a kernel or the axiom policy failed." >&2
  exit 1
fi
