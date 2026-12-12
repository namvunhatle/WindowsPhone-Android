# Obtaining Windows 10 Mobile binaries (local only)

Microsoft binaries are proprietary. This repo is public: **never commit them**.
`.gitignore` already excludes `/firmware/`, `*.ffu`, `*.wim`, `*.esd`.

## Target build
Final W10M build: **15254.603** (KB4535289, 2020-01-14, v1709).
Devices: Lumia 950 (RM-1104/RM-1105/RM-1118) and 950 XL (RM-1085/RM-1116).

## Quick start (macOS/Linux)
Nam accepted build 10586 (not the final 15254.603) for now:

    scripts/fetch-w10m-ffu.sh   # downloads Lumia 950 RM-1104 10586 FFU (~2.8 GB) to firmware/

The URL comes from the Internet Archive listing (file seen by the maintainer);
it could not be fetched from CI/cloud. FFU -> DLL extraction on macOS is still TODO.

## Extracting on macOS/Linux (no Windows needed)

`scripts/ffu_extract.py` reads the FFU itself (Python 3 only), finds the `MainOS` partition in the GPT and writes it as a raw image; 7-Zip then reads the NTFS inside. Tested against a synthetic FFU only, so a real image may expose differences: report the error text.

    brew install sevenzip                                   # macOS; provides 7zz
    scripts/ffu_extract.py firmware/<image>.ffu --list      # partitions
    scripts/ffu_extract.py firmware/<image>.ffu --dlls firmware/dlls   # MainOS image + ntdll.dll etc., prints SHA-256

The MainOS image (several GB) is written next to `firmware/dlls`; delete it afterwards. Everything under `firmware/` is git-ignored.

## Direct download sources (UNVERIFIED from CI/cloud: hosts were unreachable)
WDRT is Windows-only. On macOS, fetch the `.ffu` directly with `curl -L -C - -o firmware/<name>.ffu <url>`:
- Internet Archive collection `W10M_FFUs`, e.g.
  `https://archive.org/download/W10M_FFUs/Microsoft/Lumia%20950%20(RM-1104%20059X4S9%20000-88)/`
  (third-party mirror; check the file name contains 15254.603).
- XDA thread "Generic EU FFU image ... Direct Microsoft links" lists
  `softwareupdate.vo.msecnd.net` URLs (Microsoft CDN, preferred when it has 15254.x).
Verify the build number before use. FFU extraction on macOS needs a tool
that can read FFU (e.g. WPInternals via a Windows VM); no native Mac tool is confirmed.

## Steps (run on your own machine)
1. Install Microsoft's *Windows Device Recovery Tool* (WDRT) on Windows.
2. Select the phone (or "Look for a phone" -> choose the model) and let it
   download the package. The `.ffu` lands in
   `%LOCALAPPDATA%\Microsoft\WDRT\...` (or `C:\ProgramData\Microsoft\Packages`).
   Check the version shown is 15254.603 and copy the `.ffu` to `firmware/`.
3. Mount the FFU's Windows partition (Windows: `Mount-DiskImage` after
   converting, or a tool such as ImageMount / WPInternals), then run:

       scripts/extract-w10m-dlls.sh <mounted-windows-root> [outdir]

   It copies `ntdll.dll`, the subsystem DLLs `basesrv.dll`, `winsrv.dll` and
   `conkbd.dll`, and the other M0.3 DLLs (ARM32, `Windows\System32`) into
   `firmware/dlls/` and prints SHA-256 hashes.
4. Record only the hashes and build number in docs, not the files.
