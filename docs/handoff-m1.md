# Handoff: M1 in progress (2026-12-12)

Where the project is, how the current work loop runs, and what to do next. Written so a new session can continue without the old conversation.

## State

- **M0 is done and merged** (probe, Thumb-2 interpreter, PE loader, first NT syscall). On the Nothing Phone 3 (Termux): `nt-run hello-nt.exe` works; interpreter is ~71x slower than native, 102 MIPS. See `docs/m0-results.md`.
- **Firmware**: the maintainer has the Lumia 950 XL FFU, build 10586.13169 (RM-1116). `scripts/ffu_extract.py` (merged) reads it on macOS and pulls `ntdll.dll`, `kernelbase.dll`, `smss.exe`, `csrss.exe` into a local folder. `kernel32.dll` and `cmd.exe` are not in this build. The files stay on the maintainer's Mac; never commit or upload them. `ntdll.dll` sha256 `a3911ab1093e9173e22e0d0a0e422bf870dc4391149b43e3cbd913fa0bb3f142`.
- **M1 prototype** is PR [#16](https://github.com/namvunhatle/WindowsPhone-Android/pull/16), still a draft, branch `claude/m1-ntkernel-17970896825519`: `spikes/m1-boot/nt-boot.c`. It maps the real ntdll and `smss.exe`, builds PEB/TEB/process parameters/`KUSER_SHARED_DATA`, starts `LdrInitializeThunk`, and learns the service number table from ntdll's own `Nt*` stubs. Unimplemented system calls, faults and unsupported instructions stop the run with a report; `-k` logs unimplemented calls and continues; `-t` traces every call. The same PR adds interpreter support for `mrc`/`mcr p15`, `ldrexd`/`strexd` and the DSP extension.
- Facts learned from the real ntdll (base `0x6a200000`, 2204 named exports, imports nothing): 444 `Nt*` stubs decode; `smss.exe` imports 186 functions from ntdll, 68 of them `Nt*` syscalls (about 7 ALPC, 7 registry); the rest is user-mode code that runs in the interpreter.

## Where the last run stopped

**ntdll's loader init now finishes and control reaches `smss.exe`'s entry point** (`0x40fda9`, after 77598 instructions), even without `-k`: nothing unimplemented is called before the entry. `nt-boot` prints a line when it gets there. Fixes since the last handoff:

- **NLS tables**: the kernel maps `c_1252.nls`, `c_437.nls` and `l_intl.nls` and points `PEB+0x58/0x5c/0x60` at them. Without them every ANSI to UTF-16 conversion produced zeros (a `\KnownDlls\<name>.DLL` lookup got a name of 9 NUL characters). `nt-boot` now loads them from the same folder as `ntdll.dll`; `scripts/ffu_extract.py --dlls` extracts them too (keep them out of git like the DLLs).
- `NtOpenDirectoryObject` (`\KnownDlls`, `\KnownDlls32`, `\BaseNamedObjects`) returns a placeholder handle; `NtOpenSymbolicLinkObject` / `NtQuerySymbolicLinkObject` answer `KnownDllPath` with `C:\Windows\System32`.
- Placeholder handles for events, mutants, semaphores, timers, IO completions, wait completion packets and worker factories (no behaviour behind them yet); `NtQuerySystemInformationEx` class `0x6b` (NUMA node and group relationships, one processor); job object, thread token and apphelp queries answer "no job / no token / not found".
- Interpreter: `vmrs`/`vmsr` for FPSCR, FPEXC, FPSID, MVFR0/1 (no VFP arithmetic yet).
- Debug aids in `nt-boot`: `-w addr` (report every change of a word, with the pc) and `-i from,to` (instruction trace with encodings; with `-w` it also dumps memory). They found the NLS problem.

Still open at the entry: `NtOpenFile` for `\??\C:\` (current directory) answers not found and the loader tolerates it; `NtOpenSection` under `\KnownDlls` also answers not found.

After the entry, `smss` runs ~36k more instructions and stops: first `NtTraceControl` (class `0x1b`, from `RtlCreateHeap`) and `NtShutdownWorkerFactory`, then `NtQuerySystemInformation` class `0x9d` (buffer 0 bytes: a size probe), after which `smss` raises a hard error "Session Manager Initialization" (status `0xc0000003`).

Next: run `build/nt-boot -k <dlls> smss.exe 2>&1 | tail -60` and work through what `smss` asks for: `NtTraceControl`, `NtQuerySystemInformation 0x9d`, then the object manager, registry and ALPC calls listed below.

## Work loop (the real files are only on the maintainer's Mac)

Preferred: run the session locally on the Mac (Claude Code in the repo folder), so the real ntdll can be run and the loop is edit, `make`, run, no tarballs. The steps below are the fallback for a cloud session, which cannot reach the Mac.

1. Edit and test in the cloud: `make -C spikes/m1-boot test` (fake ntdll, no firmware), `scripts/ci.sh`.
2. Commit, push to the PR branch, build a tarball: `git archive --format=tar.gz -o spikes/m1-boot/build/nt-boot-srcN.tar.gz HEAD spikes/m1-boot spikes/m0-translator spikes/m0-pe`, send it with SendUserFile.
3. The maintainer (macOS Terminal) extracts it to a new folder, then `make build/nt-boot` and `build/nt-boot -k <folder with ntdll.dll and smss.exe> smss.exe 2>&1 | tail -80`, and pastes the text output (never the binaries).
4. Read the report, implement what is missing, repeat. Services live in `impls[]` in `nt-boot.c`; interpreter gaps are reported with the instruction bytes at `pc`.

Send whole tarballs, not single files: copying single files between the chat and the Mac failed before. Always give a fresh folder name (`rm -rf srcN && mkdir srcN`).

## Next steps (plan.md M1)

1. Get ntdll's loader init to finish and reach `smss.exe`'s entry; then the first `smss` syscalls (object directories, symbolic links, events, section mapping, file open, ALPC port creation).
2. Real handles and an object manager; a virtual address space tracker instead of the bump allocator; file system mapped to a directory (needs MainOS contents on the device, extracted locally).
3. Registry hives from the FFU (needed by `smss`), then ALPC.
4. Syscall tracer and conformance tests; move the duplicated loader code from `m0-nt/nt-run.c` and `m1-boot/nt-boot.c` into one shared file.
5. Still open from M0: run `nt-boot` on the phone (build in Termux with its clang; static glibc binaries do not start there), phantom-process limit, `aarch32.exec` and RWX from a real app build.

## Working rules and gotchas

- Language: the maintainer writes Vietnamese and wants short, task-focused replies. Commands go in separate fenced `bash` blocks.
- Branch and PR rules: develop on a `claude/...` branch, draft PRs, squash merge via `gh api` once `ci` and `pr-title` are green (`POST .../pulls/N/ccr/ready_for_review`, then `PUT .../pulls/N/merge -f merge_method=squash`; `PUT .../update-branch` if the branch is behind). Force-push is denied in this environment: start a new `claude/<topic>-<timestamp>` branch after a squash merge instead of reusing the old one.
- PR titles follow Conventional Commits; the repo has a PR template. Commits end with the attribution lines from the session reminder.
- Clean-room: no Microsoft binaries or text in git (CI rejects `.dll`/`.exe`/`.ffu`...). Hashes and build numbers are fine. Struct layouts come from public documentation and observed behaviour.
- `scripts/ci.sh` also rejects absolute home paths such as `/Users/<name>/`; keep personal paths out of the repo and out of docs.
- On the Mac, sources need only `cc`; the cloud container has clang, lld-link, python3 and (after `apt-get update`) aarch64 cross tools and qemu-user-static.
