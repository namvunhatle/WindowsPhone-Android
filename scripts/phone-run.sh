#!/data/data/com.termux/files/usr/bin/bash
# Run inside Termux, from the folder where the tarball was extracted.
# Usage: scripts/phone-run.sh <folder with ntdll.dll, smss.exe, config/SYSTEM ...> [nt-boot options]
# Prints the text report; paste it back, never the binaries.
set -eu
dlls="${1:?folder with the extracted firmware files}"; shift || true
command -v clang >/dev/null || pkg install -y clang make
make -C spikes/m1-boot build/nt-boot CC=clang
echo "--- uname: $(uname -m), $(nproc) cpus"
ulimit -a | grep -E 'virtual|max memory' || true
time spikes/m1-boot/build/nt-boot -k "$@" "$dlls" smss.exe 2>&1 | tail -80
