# Handoff: M1 in progress (2026-12-12, smss stage)

Where the project is, how the current work loop runs, and what to do next. Written so a new session can continue without the old conversation.

## State

- **M0 is done and merged** (probe, Thumb-2 interpreter, PE loader, first NT syscall). On the Nothing Phone 3 (Termux): `nt-run hello-nt.exe` works; interpreter is ~71x slower than native, 102 MIPS. See `docs/m0-results.md`.
- **Firmware**: the maintainer has the Lumia 950 XL FFU, build 10586.13169 (RM-1116). `scripts/ffu_extract.py` (merged) reads it on macOS and pulls `ntdll.dll`, `kernelbase.dll`, `smss.exe`, `csrss.exe`, the NLS tables and the SYSTEM registry hive (`config/SYSTEM`) into a local folder. `kernel32.dll` and `cmd.exe` are not in this build. The files stay on the maintainer's Mac; never commit or upload them. `ntdll.dll` sha256 `a3911ab1093e9173e22e0d0a0e422bf870dc4391149b43e3cbd913fa0bb3f142`.
- **M1 prototype** (PR [#16](https://github.com/namvunhatle/WindowsPhone-Android/pull/16), merged): `spikes/m1-boot/nt-boot.c` maps the real ntdll and `smss.exe`, builds PEB/TEB/process parameters/`KUSER_SHARED_DATA`, starts `LdrInitializeThunk`, and learns the service number table from ntdll's own `Nt*` stubs. Unimplemented system calls, faults and unsupported instructions stop the run with a report; `-k` logs unimplemented calls and continues; `-t` traces every call; `-w`/`-i` are memory watch and instruction trace for debugging.
- Facts learned from the real ntdll (base `0x6a200000`, 2204 named exports, imports nothing): 444 `Nt*` stubs decode; `smss.exe` imports 186 functions from ntdll, 68 of them `Nt*` syscalls (about 7 ALPC, 7 registry); the rest is user-mode code that runs in the interpreter.

## Where the last run stopped

**ntdll's loader init finishes, `smss.exe` starts and runs ~563k instructions** (strict mode, no `-k` needed) up to `NtCreateUserProcess`. What `smss` does, in order, all served by `nt-boot`:

- ALPC port `\SmApiPort` (placeholder handle, no clients), `\Device\VolumesSafeForWriteAccess` event, `\PendingRenameMutex`.
- Registry: the SYSTEM hive from `<dir>/config/SYSTEM` is read at `\Registry\Machine\System` (`CurrentControlSet` follows `Select\Current`); `hive.c` is a read-only regf parser. Writes (`NtSetValueKey`) and keys created by the program live in memory on top of the hive; `\Registry\Machine\Hardware\Description\System\CentralProcessor\0` is seeded by `reg_seed()`. `Software` and the other hives are not loaded yet (extract them the same way when something asks for them).
- Object directories and links: `smss` creates `\Windows`, `\RPC Control`, `\Sessions` and the `\??\AUX`, `CON`, `NUL`, `PIPE`... links itself; `\KnownDlls` is pre-seeded because this ntdll refuses to start without it.
- Files: `hostfs.c` maps `\??\C:\...`, `\SystemRoot\...`, `\Device\HarddiskVolumeN\...` to `<dir>/C/<path>` (a full tree, when present) or, for `C:\Windows\System32\x`, to `<dir>/x`. Read-only: creating or overwriting a file answers access denied. `\Device\NamedPipe\*` and `\Device\Mailslot\*` are virtual (they only exist in the object table). Open, query attributes/information/volume information, read are implemented.
- Sections: anonymous and file-backed data sections are copied into guest memory when mapped (two views do not alias); image sections map the PE at a fresh address without resolving imports. This is enough for `smss` to create and verify the `\KnownDlls\kernelbase.dll` section (the other known DLLs are not in the extracted folder and are skipped).
- Handles ignore their low two tag bits, as the kernel does (ntdll sets them on file handles).
- Interpreter: the 16-bit `udf` returns `STEP_UDF`; `udf #0xfa` is ntdll's `ReadTimeStampCounter` (assumed to be a kernel trap returning a 64-bit counter in `r0:r1`; only the `udf` was observed).

**Threads work now** (cooperative scheduler in `nt-boot.c`, section "threads, waits and completion ports"). Every guest thread has its own `thumb_cpu`, TEB and stack; the running thread goes on until it blocks (wait, sleep, empty completion port), dies or yields, then the next ready thread is loaded into `K.cpu`. A blocked thread is woken by whoever satisfies its wait, which writes the result into the thread's saved `r0` (the syscall returns the marker `SVC_BLOCKED` so `do_syscall` leaves `r0` alone). When every thread sleeps, the virtual clock jumps to the first deadline; when every thread waits forever, the run stops with a report of each thread (exit code 127). What exists:

- `NtCreateThreadEx` (CREATE_SUSPENDED, ClientId and TEB attributes), `NtResumeThread`, `NtTerminateThread` (the last thread ends the process), `NtQueryInformationThread` class 0. A new thread starts in `LdrInitializeThunk` with a CONTEXT whose pc is `RtlUserThreadStart(start, param)`, as the kernel does. Thread ids: 0x104 (main), then 0x108, 0x10c...
- `NtWaitForSingleObject`, `NtWaitForMultipleObjects`, `NtDelayExecution`, `NtYieldExecution` on events (auto-reset too), mutants, semaphores and thread objects; timeouts become deadlines through `ntime.c`.
- `NtWaitForAlertByThreadId` / `NtAlertThreadByThreadId` (the base of ntdll's condition variables and SRW locks); an alert that arrives first is remembered.
- I/O completion ports are FIFOs (`ioq.c`): `NtSetIoCompletion`, `NtRemoveIoCompletion`. Worker factories are bound to a port: `NtCreateWorkerFactory`, `NtWaitForWorkViaWorkerFactory(handle, packets, capacity, returned *, deferred work *)`, `NtReleaseWorkerFactoryWorker`, `NtSetInformationWorkerFactory` (class 5 = maximum threads). A worker is started at `StartRoutine(StartParameter)` when packets wait or a release is pending and no worker is idle or still starting (at most 8 per factory).

Assumptions that are not documented, only observed to work with this ntdll: `NtWaitForAlertByThreadId` returns `STATUS_ALERTED` (0x101) when alerted; a release (`NtReleaseWorkerFactoryWorker`) with no packet makes the next `NtWaitForWorkViaWorkerFactory` return one all-zero packet (count 1, no deferred work), and the worker then runs the pool's own user-mode queue. There is no preemption: a thread that spins on a flag another thread must set never gives way (the instruction limit catches it).

`smss.exe` now runs ~563k instructions: its thread pool worker threads start and run smss code, it reads the registry, creates and maps a section and two events, and stops at **`NtCreateUserProcess`** (called from `RtlCreateUserProcess`, to start the next session-manager child). Other calls it makes that are answered "not implemented" or an error in `-k` mode and may matter next: `NtQuerySystemInformation` class `0x8a`, `NtQueryInformationProcess` class `0x17`, `NtOpenThreadToken`/`NtOpenProcessToken` (no token). `NtSerializeBoot` and `NtSetSystemInformation` are accepted and ignored.

## Work loop (the real files are only on the maintainer's Mac)

Preferred: run the session locally on the Mac (Claude Code in the repo folder), so the real ntdll can be run and the loop is edit, `make`, run, no tarballs. The steps below are the fallback for a cloud session, which cannot reach the Mac.

1. Edit and test in the cloud: `make -C spikes/m1-boot test` (fake ntdll, no firmware), `scripts/ci.sh`.
2. Commit, push to the PR branch, build a tarball: `git archive --format=tar.gz -o spikes/m1-boot/build/nt-boot-srcN.tar.gz HEAD spikes/m1-boot spikes/m0-translator spikes/m0-pe`, send it with SendUserFile.
3. The maintainer (macOS Terminal) extracts it to a new folder, then `make build/nt-boot` and `build/nt-boot -k <folder with ntdll.dll and smss.exe> smss.exe 2>&1 | tail -80`, and pastes the text output (never the binaries).
4. Read the report, implement what is missing, repeat. Services live in `impls[]` in `nt-boot.c`; interpreter gaps are reported with the instruction bytes at `pc`.

Send whole tarballs, not single files: copying single files between the chat and the Mac failed before. Always give a fresh folder name (`rm -rf srcN && mkdir srcN`).

## Next steps (plan.md M1)

1. `NtCreateUserProcess`: a second process needs its own address space, but `nt-boot` has one flat 2 GiB guest. Options: a second `nt-boot` instance (fork) per process with the object table shared through a small host-side server, or one guest per process inside the same host process with the thread table keyed by process. Decide before writing code. Then `NtQuerySystemInformation 0x8a`, tokens (`NtOpenProcessToken`, `NtQueryInformationToken`), page file, `SbApiPort`, and real ALPC so `smss` can talk to its children.
2. A virtual address space tracker instead of the bump allocator (`guest_alloc`/`NtAllocateVirtualMemory` share `heap_next`, nothing is ever freed); a writable file layer (an overlay directory) instead of denying creation.
3. More registry hives when asked for (`SOFTWARE`, `DRIVERS`...), then real ALPC (connect, send, receive) so a second process can talk to `smss`.
4. Syscall tracer and conformance tests; move the duplicated loader code from `m0-nt/nt-run.c` and `m1-boot/nt-boot.c` into one shared file; split `nt-boot.c` (object manager, registry, files and sections are about 1000 lines of it now).
5. Still open from M0: run `nt-boot` on the phone (build in Termux with its clang; static glibc binaries do not start there), phantom-process limit, `aarch32.exec` and RWX from a real app build.

## Working rules and gotchas

- Language: the maintainer writes Vietnamese and wants short, task-focused replies. Commands go in separate fenced `bash` blocks.
- Branch and PR rules: develop on a `claude/...` branch, draft PRs, squash merge via `gh api` once `ci` and `pr-title` are green (`POST .../pulls/N/ccr/ready_for_review`, then `PUT .../pulls/N/merge -f merge_method=squash`; `PUT .../update-branch` if the branch is behind). Force-push is denied in this environment: start a new `claude/<topic>-<timestamp>` branch after a squash merge instead of reusing the old one.
- PR titles follow Conventional Commits; the repo has a PR template. Commits end with the attribution lines from the session reminder.
- Clean-room: no Microsoft binaries or text in git (CI rejects `.dll`/`.exe`/`.ffu`...). Hashes and build numbers are fine. Struct layouts come from public documentation and observed behaviour.
- `scripts/ci.sh` also rejects absolute home paths such as `/Users/<name>/`; keep personal paths out of the repo and out of docs.
- On the Mac, sources need only `cc`; the cloud container has clang, lld-link, python3 and (after `apt-get update`) aarch64 cross tools and qemu-user-static.
