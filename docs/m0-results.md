# M0 results

Measured on the target device. Source: [spikes/m0-probe](../spikes/m0-probe). Fill in from `results/<model>.txt`.

Device: Nothing Phone 3 (model A024, SoC SM8735), Android 17 (SDK 37), build `C5.0-261127-1550`, kernel `6.6.127-android15-8-g48ecd0dc7be8-ab16146939-4k` (aarch64, 4 KiB pages, 11.4 GB RAM). Measured 2026-12-12.

## M0.1 Probe

How it was run:

- `adb shell`: `spikes/m0-probe/run.sh` (static `probe`, ET_EXEC linked at `0x7f00000000`), pushed to `/data/local/tmp/m0-probe`.
- App context: Termux (`untrusted_app`), `~/probe-pie ~/hello-armv7`. Termux's exec wrapper rejects ET_EXEC (`unexpected e_type: 2`), so the same source was built as static-pie (`make build/probe-pie`).

| Probe | Expected | `adb shell` | App context (Termux) |
| --- | --- | --- | --- |
| `selinux.context` | `shell` / `untrusted_app` | `u:r:shell:s0` | `u:r:untrusted_app:s0:c108,c257,c512,c768` |
| `cpu.parts` | Cortex-X4 / A720 / A520 | `0xd81,0xd82` | `0xd81,0xd82` |
| `aarch32.exec` | `no(errno 8)` (no AArch32) | `no(errno 8)` | `no(errno 13)` |
| `cpu.lse`, `cpu.pauth`, `cpu.bti` | yes | yes, yes, yes | yes, yes, yes |
| `cpu.mte` | yes | no | no |
| `seccomp.inherited_mode` | 2 in apps (zygote filter) | 0 | 2 (1 filter) |
| `seccomp.trap_by_ip` | yes | yes | yes |
| `seccomp.user_notif` | yes | yes | yes |
| `ptrace.traceme`, `ptrace.sysemu` | yes | yes, yes | yes, yes |
| `jit.rw_then_rx` | yes | yes | yes |
| `jit.mmap_rwx` | no in apps | yes | yes (see note) |
| `jit.memfd_dual_map` | yes | yes | yes |
| `lowmem.*` (64k map, reserve 0-2G, 2G-4G) | yes | yes | yes |
| `android.phantom_limit` | lift needed | `null` (unset) | not measurable from app |

Raw output: `spikes/m0-probe/results/A024.txt` and `A024-app.txt` (git-ignored; attached to the PR description).

### Notes

- `aarch32.exec` in the app domain returns `EACCES` (13), not `ENOEXEC` (8). Both mean the binary did not run, but 13 means a policy or file-permission check fired first, so "no AArch32" is shown only by the shell result. Re-check from a real app with a target SDK of 29 or higher.
- `jit.mmap_rwx=yes` in Termux is not representative: Termux targets an old SDK with a permissive SELinux domain. The shipped app should be assumed not to get RWX and use RW then RX or the memfd dual map, which both work.
- `android.phantom_limit` and `settings_enable_monitor_phantom_procs` read `null`, so no override is set and the platform default applies. The limit still needs to be tested with real child processes.
- `cpu.mte=no`: MTE is not exposed on this device.

### Conclusions

- Translator is mandatory: the CPU has no AArch32 at EL0 (`aarch32.exec` fails, no `aarch32` in hwcap).
- Interception: `SECCOMP_RET_TRAP` by instruction pointer and seccomp user notification both work in an app, as does `ptrace` with `PTRACE_SYSEMU`. An app already inherits one zygote seccomp filter, and ours stacks on top of it.
- JIT: RW then RX and memfd dual mapping both work; plan on one of these, not RWX.
- 32-bit address space: mapping below 4 GiB works (`lowmem.*` all yes), including a 64 KiB-aligned map, so a 32-bit guest fits.
- Open: phantom-process limit behaviour, and `aarch32.exec` and RWX rechecked from a proper app build.

## M0.2 Interpreter

Source: [spikes/m0-translator](../spikes/m0-translator). `make bench` runs the same integer workload natively and in the interpreter (`-O2` armv7 Thumb-2 guest, 500 repetitions) and prints the slowdown.

| Where | Native | Interpreter | Slowdown | Guest speed |
| --- | --- | --- | --- | --- |
| x86_64 Xeon host, 4 cores (reference only, 3 runs, 2026-12-12) | 0.0101 s | 1.12 s | 107-112x | 93 MIPS |
| Nothing Phone 3, Termux (`untrusted_app`), clang -O2, 2026-12-12 | 0.0144 s | 1.017 s | 71x | 102 MIPS |

The host row only shows the interpreter is working; the number that matters is the device row. One run on the device; output matches native. The interpreter is ~71x slower than native there, against the 3-5x target for the JIT. The interpreter decodes every instruction each time and has no translation cache, so it is a lower bound on what the M2 JIT must beat.

## M0.4 First NT system call

Source: [spikes/m0-nt](../spikes/m0-nt). `nt-run hello-nt.exe` loads an ARM32 PE and a stand-in `ntdll.dll`, runs them in the interpreter and serves `NtWriteFile` and `NtTerminateProcess`.

| Where | Result |
| --- | --- |
| x86_64 host (`make test`, CI) | prints `hello from NT`, exit 42 |
| Nothing Phone 3, Termux (`untrusted_app`) | prints `hello from NT`, exit 42 |

On the device the binaries were built in Termux with its own clang: a static glibc `static-pie` build fails there (`Could not find a PHDR`) because Termux starts executables through the Android linker. Service numbers are the spike's own, and the real `ntdll.dll` is not run yet.

## M1 `nt-boot` on the device

Source: [spikes/m1-boot](../spikes/m1-boot), built in Termux with its own clang (`scripts/phone-pack.sh`, `scripts/phone-run.sh`), real firmware files supplied by the maintainer (2026-12-13).

| Where | Result |
| --- | --- |
| Nothing Phone 3, Termux (aarch64, 8 CPUs, no memory limits) | builds with no warnings; boots `smss` → `csrss` → `wininit` and stops at the same point as on the Mac: every thread blocked, `services.exe` created but never resumed. Wall time 0.126 s (user 0.087 s). |

The 2 GiB `MAP_NORESERVE` guest space per process maps fine, and the run needs no device-specific changes. The time covers start-up only (no graphics, no XAML), so it says little about speed of the shell; it is a baseline to compare later runs against.
