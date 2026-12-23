#!/usr/bin/env bash
# Run every kernel bundled with Lean (`lake check --paranoid`) and say how that ended.
#
#   check_kernels.sh [export.ndjson]   default: build and export the whole project, Init included
#
# Exit codes: 0 accepted; 1 rejected; 2 could not run; 3 inconclusive (one kernel was killed, for lack
# of memory or time, and the others accepted). `lake check` itself exits 1 and prints "rejected the
# solution" for a killed kernel and for a sandbox that cannot start, so they are told apart here.
# Anything unclear counts as rejected.
#
# LEAN_CHECK_NO_SANDBOX=1 drops the bubblewrap sandbox, for containers without user namespaces.
# Only use it on sources you trust.
set -euo pipefail
CHECK=(lake check --paranoid)
[ $# -eq 0 ] || CHECK+=(--from-export "$(realpath "$1")")
cd "$(dirname "${BASH_SOURCE[0]}")"

if [ "${LEAN_CHECK_NO_SANDBOX:-0}" = 1 ]; then
  CHECK+=(--inadvisably-no-sandbox)
elif ! bwrap --ro-bind / / --unshare-all true; then
  echo "COULD NOT RUN: bubblewrap is missing, or may not create namespaces here." >&2
  exit 2
fi

LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT
RC=0
"${CHECK[@]}" 2>&1 | tee "$LOG" || RC="${PIPESTATUS[0]}"

# 128+N is death by signal N: SIGKILL (out of memory), SIGTERM, SIGXCPU. Not SIGABRT (134), which is how
# lean4lean ends when it rejects a proof. lake gives the status of the first failing kernel only.
KILLED='^error: .* exited with (137|143|152)$'
if [ "$RC" -eq 0 ]; then
  exit 0
elif [ "$RC" -eq 2 ]; then
  echo "COULD NOT RUN: see the message above." >&2
  exit 2
elif [ "$(grep -c 'kernel rejected the solution$' "$LOG")" = 1 ] && grep -qE "$KILLED" "$LOG"; then
  echo "INCONCLUSIVE: one kernel was killed; the others accepted." >&2
  exit 3
else
  echo "REJECTED (lake check exit $RC)." >&2
  exit 1
fi
