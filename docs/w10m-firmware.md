# Obtaining Windows 10 Mobile binaries (local only)

Microsoft binaries are proprietary. This repo is public: **never commit them**.
`.gitignore` already excludes `/firmware/`, `*.ffu`, `*.wim`, `*.esd`.

## Target build
Final W10M build: **15254.603** (KB4535289, 2020-01-14, v1709).
Devices: Lumia 950 (RM-1104/RM-1105/RM-1118) and 950 XL (RM-1085/RM-1116).

## Steps (run on your own machine)
1. Install Microsoft's *Windows Device Recovery Tool* (WDRT) on Windows.
2. Select the phone (or "Look for a phone" -> choose the model) and let it
   download the package. The `.ffu` lands in
   `%LOCALAPPDATA%\Microsoft\WDRT\...` (or `C:\ProgramData\Microsoft\Packages`).
   Check the version shown is 15254.603 and copy the `.ffu` to `firmware/`.
3. Mount the FFU's Windows partition (Windows: `Mount-DiskImage` after
   converting, or a tool such as ImageMount / WPInternals), then run:

       scripts/extract-w10m-dlls.sh <mounted-windows-root> [outdir]

   It copies `ntdll.dll` and the other M0.3 DLLs (ARM32, `Windows\System32`)
   into `firmware/dlls/` and prints SHA-256 hashes.
4. Record only the hashes and build number in docs, not the files.
