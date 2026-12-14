#!/usr/bin/env bash
# v12: optimistic-concurrency epoch flip with rollback and per-node cilium-dbg barrier.
# NOTE: Live cluster path (including live-vs-disk drift check) is [LOOK] until exercised
#       via scripts/live-kind-test.sh on a Docker host with kind + Cilium.
set -euo pipefail
NEW_EPOCH="${1:?usage: epoch-flip.sh <t|t-plus-1>}"
case "$NEW_EPOCH" in
  t)        OLD_EPOCH="t-plus-1" ;;
  t-plus-1) OLD_EPOCH="t" ;;
  *) echo "ERROR: illegal epoch: $NEW_EPOCH" >&2; exit 2 ;;
esac

READY=$(kubectl -n ring4-edge get pods -l "ring=r4-edge,epoch=$NEW_EPOCH" \
        -o jsonpath='{range .items[*]}{range .status.conditions[?(@.type=="Ready")]}{.status}{"\n"}{end}{end}' \
        | grep -cx "True" || true)
[ "$READY" -ge 1 ] || { echo "ERROR: no Ready R4 pods with epoch=$NEW_EPOCH" >&2; exit 3; }

mapfile -t CILIUM_PODS < <(kubectl -n kube-system get pods -l k8s-app=cilium \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
[ "${#CILIUM_PODS[@]}" -ge 1 ] || { echo "ERROR: no Cilium agent pods" >&2; exit 5; }

declare -A PRE_REV
for pod in "${CILIUM_PODS[@]}"; do
  rev=$(kubectl -n kube-system exec "$pod" -c cilium-agent -- \
        cilium-dbg policy get 2>/dev/null | awk '/[Rr]evision:/ {print $NF; exit}') || true
  [[ "$rev" =~ ^[0-9]+$ ]] || { echo "ERROR: could not read numeric policy revision from $pod (got '$rev')" >&2; exit 5; }
  PRE_REV["$pod"]="$rev"
done

patch_epoch() {
  local ns="$1" name="$2" from_ep="$3" to_ep="$4"
  kubectl -n "$ns" patch cnp "$name" --type=json -p \
    "[{\"op\":\"test\",\"path\":\"/spec/ingress/0/fromEndpoints/0/matchLabels/epoch\",\"value\":\"$from_ep\"},
      {\"op\":\"replace\",\"path\":\"/spec/ingress/0/fromEndpoints/0/matchLabels/epoch\",\"value\":\"$to_ep\"}]"
}
patch_epoch ring2-inventory r2-allow-r4-edge "$OLD_EPOCH" "$NEW_EPOCH"
if ! patch_epoch ring0-identity r0-allow-r4-edge "$OLD_EPOCH" "$NEW_EPOCH"; then
  echo "ERROR: r0 patch failed -- rolling back r2 to $OLD_EPOCH" >&2
  patch_epoch ring2-inventory r2-allow-r4-edge "$NEW_EPOCH" "$OLD_EPOCH" || true
  exit 4
fi
echo "PATCHED: epoch $OLD_EPOCH -> $NEW_EPOCH on both R4-edge policies (verifying datapath barrier...)"

for pod in "${CILIUM_PODS[@]}"; do
  target_rev=$(( PRE_REV["$pod"] + 2 ))
  if ! kubectl -n kube-system exec "$pod" -c cilium-agent -- \
       cilium-dbg policy wait "$target_rev" --max-wait-time 30; then
    echo "ERROR: $pod did not reach revision >= $target_rev within 30s" >&2
    exit 5
  fi
done
echo "OK: all ${#CILIUM_PODS[@]} Cilium agent(s) converged to >= PRE_REV+2."
