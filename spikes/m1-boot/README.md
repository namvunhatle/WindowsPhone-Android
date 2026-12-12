# m1-boot

M1 ntkernel prototype: runs a real Windows 10 Mobile executable (for example `smss.exe`) on the real `ntdll.dll`, both from your own firmware (see [docs/w10m-firmware.md](../../docs/w10m-firmware.md)).

```bash
make build/nt-boot
build/nt-boot [-t] [-k] [-w addr] [-i from,to] [-n max_insns] <dir> smss.exe
make test                                            # fake ntdll, needs clang + lld-link; no firmware
```

`<dir>` is the folder `scripts/ffu_extract.py --dlls <dir>` fills from your own firmware: `ntdll.dll`, `smss.exe`, `kernelbase.dll`, the NLS tables (`c_1252.nls`, `c_437.nls`, `l_intl.nls`) and `config/SYSTEM` (the registry hive). Optionally a full `C/` tree extracted from the image; paths on C: resolve there first, then in `<dir>` as `C:\Windows\System32`. Nothing in it is ever written to.

What it does: each process gets its own 2 GiB guest address space. The program is mapped at its preferred base with ntdll, a minimal PEB, TEB, process parameters and `KUSER_SHARED_DATA` are built, and a thread starts in `LdrInitializeThunk` whose context continues in `RtlUserThreadStart(entry, peb)`. `NtCreateUserProcess` builds a second address space the same way: ntdll and the image are mapped afresh, the caller's process parameters are rebuilt inside it, and the first thread starts suspended or ready in `LdrInitializeThunk`. System call numbers are learned by running each `Nt*` stub in ntdll, so the table is never hard coded. `-t` traces every system call; `-k` logs an unimplemented one, returns STATUS_NOT_IMPLEMENTED and keeps going. For debugging: `-w addr` reports every change of the 32-bit word at `addr` with the pc, `-i from,to` traces the instructions in that count range (and with `-w` dumps memory at the start).

Services so far: memory, system and process information, process creation, an object manager (directories, symbolic links, events, mutants, semaphores, ports, processes, handles), the registry (read-only SYSTEM hive plus in-memory writes), files (read-only host mapping, virtual named pipes), sections (data and image views), and threads: a cooperative scheduler with one `thumb_cpu` per guest thread, waits on objects, sleeps and alerts by thread id (virtual time when every thread sleeps), I/O completion ports and worker factories that start their worker threads. There is no preemption, and when every thread waits forever the run stops with a report (exit code 127). The initial `smss.exe` now creates its session child (a second `smss.exe`), resumes it, and the child runs its own loader initialization in the new address space up to connecting to `\SmApiPort`; ALPC is only a stub (connect and send succeed, nothing is delivered), so the child ends in its 100 ms retry loop (see `docs/handoff-m1.md`).

`ioq.c` (completion packet queue) and `ntime.c` (NT timeout to deadline) are plain C with their own tests; `test/app_threads.c` drives the scheduler through the fake ntdll.

When something is missing the run stops with a report: an unimplemented system call (name, number, arguments, caller), a memory fault, or an unsupported instruction (the bytes at `pc`). That report is the to-do list; implemented services live in `impls[]` in `nt-boot.c`.

Exit codes: NtTerminateProcess status & 0xff; 124 instruction limit; 125 unimplemented system call; 126 loader error, fault or unsupported instruction.
