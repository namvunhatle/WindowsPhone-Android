#!/usr/bin/env bash
# Verify contract for the OCGO worker. ocgo-verify runs this with cwd = the code directory
# (the worker's own worktree, or this checkout when run by hand), so every check must run here.
set -uo pipefail

out="${VERIFY_OUT:-$(mktemp -d)}"
mkdir -p "$out"

CHECKS=(
    "make -C spikes/m1-boot test"
    "./scripts/ci.sh"
)

fail=0; i=0
for c in "${CHECKS[@]}"; do
    i=$((i + 1))
    if bash -c "$c" > "$out/check-$i.log" 2>&1; then
        echo "PASS $c"
    else
        echo "FAIL $c (log: $out/check-$i.log)"
        tail -5 "$out/check-$i.log" | sed 's/^/     /'
        fail=1
    fi
done
exit "$fail"
