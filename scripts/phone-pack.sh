#!/usr/bin/env bash
# Packs nt-boot sources for a Termux build on the phone. Firmware is never included.
# Usage: scripts/phone-pack.sh [out.tar.gz]
set -euo pipefail
cd "$(dirname "$0")/.."
out="${1:-spikes/m1-boot/build/nt-boot-phone.tar.gz}"
mkdir -p "$(dirname "$out")"
git archive --format=tar.gz -o "$out" HEAD spikes/m1-boot spikes/m0-translator spikes/m0-pe scripts/phone-run.sh
echo "wrote $out"
