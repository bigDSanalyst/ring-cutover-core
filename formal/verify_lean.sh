#!/usr/bin/env bash
# Build and independently re-check the Lean model of the ring policy and cutover gate.
#
#   verify_lean.sh          re-check the transitive closure of our theorems with all six kernels (~1 min)
#   verify_lean.sh --full   re-check the whole project, which includes all of Lean's Init (5-15 min)
#
# Exit codes: 0 verified; 1 rejected; 2 could not run; 3 inconclusive. See check_kernels.sh, also for
# containers without user namespaces.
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
mapfile -t THEOREMS < <(sed -n 's/^  \(RingCutover\..*\): \[.*/\1/p' "$TMP/audit")
COUNT="$(sed -n 's/^AUDIT PASS: \([0-9]*\) theorems.*/\1/p' "$TMP/audit")"
# The kernels accept an empty export, so every audited theorem has to be accounted for.
if [ "${#THEOREMS[@]}" != "$COUNT" ]; then
  echo "ERROR: read ${#THEOREMS[@]} theorem names but the audit counted ${COUNT:-none}" >&2
  exit 2
fi
if [ "$MODE" = --full ]; then
  bash check_kernels.sh
else
  echo "  exporting $COUNT theorems with everything they depend on"
  # On an unknown name leanexport panics, but exits 0 unless told to abort.
  LEAN_ABORT_ON_PANIC=1 lake env "$(lean --print-prefix)/bin/leanexport" \
    RingCutover -- "${THEOREMS[@]}" > "$TMP/export.ndjson" || { echo "ERROR: export failed" >&2; exit 2; }
  bash check_kernels.sh "$TMP/export.ndjson"
fi
echo "PASS: $COUNT theorems accepted by every kernel."
