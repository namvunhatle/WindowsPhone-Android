#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs the benchmark workload natively and in the interpreter, checks the output matches and
# prints the slowdown. Usage: bench.sh [build-dir]   (use `make bench`, which builds the inputs)
set -euo pipefail

cd "$(dirname "$0")"
build="${1:-build}"

native_out=$("$build/bench-native" 2> "$build/native.err")
guest_out=$("$build/m0-run" -s "$build/bench-guest" 2> "$build/guest.err")
if [ "$native_out" != "$guest_out" ]; then
  echo "error: interpreter output differs from native" >&2
  exit 1
fi

native=$(sed -n 's/^native seconds=//p' "$build/native.err")
secs=$(sed -n 's/.*seconds=\([0-9.]*\).*/\1/p' "$build/guest.err")
insns=$(sed -n 's/^insns=\([0-9]*\).*/\1/p' "$build/guest.err")
mips=$(sed -n 's/.*mips=\([0-9.]*\)/\1/p' "$build/guest.err")

echo "host:        $(uname -m)"
echo "native:      ${native} s"
echo "interpreter: ${secs} s (${insns} guest instructions, ${mips} MIPS)"
awk -v n="$native" -v i="$secs" 'BEGIN { printf "slowdown:    %.1fx\n", i / n }'
