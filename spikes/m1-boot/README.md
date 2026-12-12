# m1-boot

M1 ntkernel prototype: runs a real Windows 10 Mobile executable (for example `smss.exe`) on the real `ntdll.dll`, both from your own firmware (see [docs/w10m-firmware.md](../../docs/w10m-firmware.md)).

```bash
make build/nt-boot
build/nt-boot [-t] [-k] [-n max_insns] <dir> smss.exe     # <dir> holds ntdll.dll and smss.exe
make test                                            # fake ntdll, needs clang + lld-link; no firmware
```

What it does: maps ntdll and the program at their preferred bases in a flat 2 GiB guest, builds a minimal PEB, TEB, process parameters and `KUSER_SHARED_DATA`, and starts a thread in `LdrInitializeThunk` whose context continues in `RtlUserThreadStart(entry, peb)`. System call numbers are learned by running each `Nt*` stub in ntdll, so the table is never hard coded. `-t` traces every system call; `-k` logs an unimplemented one, returns STATUS_NOT_IMPLEMENTED and keeps going.

When something is missing the run stops with a report: an unimplemented system call (name, number, arguments, caller), a memory fault, or an unsupported instruction (the bytes at `pc`). That report is the to-do list; implemented services live in `impls[]` in `nt-boot.c`.

Exit codes: NtTerminateProcess status & 0xff; 124 instruction limit; 125 unimplemented system call; 126 loader error, fault or unsupported instruction.
