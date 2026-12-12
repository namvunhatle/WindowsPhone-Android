#!/usr/bin/env bash
# Build nt-boot, run it against the real firmware files and write a short text report plus a one-line signature of
# where the run stopped. For the maintainer's Mac only (the files never leave it); used by scripts/auto-loop.sh.
#
# Usage:  scripts/boot-report.sh <dlls folder> <out folder> [image (default smss.exe)]
# Output: <out>/report.txt     last 150 lines of nt-boot's stderr, byte-dump lines removed (clean-room)
#         <out>/signature      "<exit code> <where it stopped>", stable between runs that stop at the same place
# Env:    NTBOOT_ARGS (default "-k -t -n 20000000"), RUN_TIMEOUT seconds (default 300)
# Exit:   0 always when the report was written; 2 on build or usage errors.
set -uo pipefail

dlls=${1:?usage: boot-report.sh <dlls folder> <out folder> [image]}
out=${2:?usage: boot-report.sh <dlls folder> <out folder> [image]}
image=${3:-smss.exe}
args=${NTBOOT_ARGS:--k -t -n 20000000}
limit=${RUN_TIMEOUT:-300}

cd "$(dirname "$0")/.."
mkdir -p "$out"
make -s -C spikes/m1-boot build/nt-boot >"$out/build.log" 2>&1 || { echo "boot-report: build failed, see $out/build.log" >&2; exit 2; }

run() { # run with a wall-clock limit, with or without GNU timeout (macOS has none by default)
  if command -v timeout >/dev/null 2>&1; then timeout "$limit" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then gtimeout "$limit" "$@"
  else "$@"; fi
}

# shellcheck disable=SC2086
run spikes/m1-boot/build/nt-boot $args "$dlls" "$image" >"$out/raw.txt" 2>&1
code=$?

# Keep only text; drop anything that looks like a byte dump (24+ hex bytes in a row) or an instruction trace line.
grep -vE '(\b[0-9a-fA-F]{2}\b[ ,]+(0x)?){24,}|^i[0-9]{4,} ' "$out/raw.txt" | tail -150 >"$out/report.txt"

# Signature: the exit code plus the last line that says what was missing, with numbers/addresses removed so that a
# changed instruction count or heap address does not look like progress.
why=$(grep -E 'not handled|hard error|unimplemented|unsupported|FAST_FAIL|fault|limit reached|deadlock|all threads' "$out/raw.txt" \
  | tail -1 | sed -E 's/0x[0-9a-fA-F]+/N/g; s/[0-9]+/N/g' | cut -c1-160)
printf '%s %s\n' "$code" "${why:-no message}" >"$out/signature"
rm -f "$out/raw.txt"
echo "boot-report: exit $code, signature: $(cat "$out/signature")"
