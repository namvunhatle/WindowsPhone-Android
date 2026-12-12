#!/usr/bin/env bash
# Copy ARM32 W10M DLLs from a mounted Windows root into firmware/dlls (git-ignored).
set -euo pipefail
root="${1:?usage: $0 <mounted-windows-root> [outdir]}"
out="${2:-firmware/dlls}"
sys32="$root/Windows/System32"
[ -d "$sys32" ] || { echo "not found: $sys32" >&2; exit 1; }
mkdir -p "$out"
# TODO: extend this list once the M0.3 DLL set is final.
for f in ntdll.dll kernel32.dll kernelbase.dll csrsrv.dll basesrv.dll winsrv.dll conkbd.dll; do
  src=$(find "$sys32" -maxdepth 1 -iname "$f" | head -1)
  if [ -n "$src" ]; then cp "$src" "$out/$f"; else echo "missing: $f" >&2; fi
done
(cd "$out" && sha256sum *.dll 2>/dev/null || shasum -a 256 *.dll)
