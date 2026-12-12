#!/usr/bin/env bash
# Checks run by .github/workflows/ci.yml on every push to main and every pull request.
# Extend this file with your own build and test steps. Exit non-zero on failure.
set -euo pipefail

cd "$(dirname "$0")/.."

fail=0

scan() {
  local label="$1" pattern="$2" hits
  hits=$(grep -rInE "$pattern" . \
    --exclude-dir=.git \
    --exclude=.git \
    --exclude-dir=node_modules \
    --exclude-dir=dist \
    --exclude=ci.sh 2>/dev/null || true)
  if [ -n "$hits" ]; then
    echo "::error::$label found:"
    echo "$hits"
    fail=1
  else
    echo "ok: no $label"
  fi
}

# Common secret shapes. Add your own provider patterns here.
scan "private key material" "BEGIN [A-Z ]*PRIVATE KEY"
scan "GitHub token" "gh[pousr]_[A-Za-z0-9]{20,}"
scan "API key (oc_sk_)" "oc_sk_[A-Za-z0-9]+"
scan "AWS access key id" "AKIA[0-9A-Z]{16}"

# Absolute home directories leak a person's name on a public repository.
scan "personal absolute path" "/Users/[A-Za-z0-9._-]+/"

# Microsoft firmware and binaries must never be committed (clean-room policy, see CONTRIBUTING.md).
blocked=$(git ls-files | grep -iE '\.(ffu|sys|cab|wim|esd|hiv)$|(^|/)(ntdll|kernelbase|kernel32|win32k[a-z]*)\.dll$' || true)
if [ -n "$blocked" ]; then
  echo "::error::Microsoft firmware/binaries are tracked:"
  echo "$blocked"
  fail=1
else
  echo "ok: no Microsoft binaries tracked"
fi

# Clean-room guard for text files: no pasted byte dumps (24 or more hex bytes in a row) and no instruction-trace lines
# (`nt-boot -i` output) from the firmware's code. Small snippets belong in a chat, not in the repository.
dumps=$(git ls-files docs spikes scripts '*.md' | grep -E '\.(md|c|h|txt|py|sh)$' | grep -v '^scripts/ci.sh$' \
  | xargs grep -nE '(\b[0-9a-fA-F]{2}\b[ ,]+(0x)?){24,}|^i[0-9]{4,} [A-Za-z0-9_.]+![A-Za-z0-9_]+\+0x' 2>/dev/null | cut -c1-120 || true)
if [ -n "$dumps" ]; then
  echo "::error::byte dump or instruction trace of firmware code found:"
  echo "$dumps"
  fail=1
else
  echo "ok: no byte dumps or instruction traces"
fi

# Spikes: build and run on the host (needs clang, lld and qemu-user; CI installs them).
if command -v clang >/dev/null 2>&1 && { command -v qemu-aarch64-static || command -v qemu-aarch64; } >/dev/null 2>&1; then
  make -s -C spikes/m0-probe test >/dev/null && echo "ok: spikes/m0-probe"
  make -s -C spikes/m0-pe test >/dev/null && echo "ok: spikes/m0-pe"
  make -s -C spikes/m0-nt test >/dev/null && echo "ok: spikes/m0-nt"
  make -s -C spikes/m1-boot test >/dev/null && echo "ok: spikes/m1-boot"
else
  echo "warn: clang or qemu-user missing, skipping spikes (install them to run the full check)"
fi

if command -v clang >/dev/null 2>&1 && command -v ld.lld >/dev/null 2>&1; then
  if out=$(make -s -C spikes/m0-translator test 2>&1); then
    echo "ok: spikes/m0-translator"
  else
    echo "::error::spikes/m0-translator failed:"
    echo "$out" | tail -40
    fail=1
  fi
else
  echo "warn: clang or lld missing, skipping spikes/m0-translator"
fi

if command -v python3 >/dev/null 2>&1; then
  python3 scripts/test_ffu_extract.py
fi

if [ "$fail" -ne 0 ]; then
  exit 1
fi

echo "ci: all checks passed"
