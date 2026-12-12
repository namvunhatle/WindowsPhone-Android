# Plan

## Approach

Replace only the kernel, as iDroid does. A native `ntkernel` loads the real user-mode components from the firmware (`ntdll.dll`, `smss.exe`, `csrss.exe`, ...) and answers their system calls. Because the guest is ARM32 and the target CPU has no AArch32, guest code runs under a binary translator.

Fallback if M0 fails: full-system emulation (QEMU TCG), slower but needs no NT reimplementation.

## Workstreams

| # | Workstream | Scope |
| --- | --- | --- |
| 1 | **Translator** (`translator/`) | ARM/Thumb-2 interpreter, then JIT: integer, VFP/NEON, atomics, exceptions, TLS, self-modifying code |
| 2 | **PE loader** | PE/COFF ARMNT, relocations, imports, delay-load, `KnownDlls`, `PEB`/`TEB` setup |
| 3 | **ntkernel core** (`ntkernel/`) | Object manager and handles, processes and threads, virtual memory and sections, synchronization, APC and exceptions, timers, files, registry, ALPC, security tokens |
| 4 | **System boot** | `smss` → `csrss` → `wininit` → `services` → `lsass`; session and desktop setup |
| 5 | **Firmware tool** (`tools/fwprep/`) | FFU parsing, NTFS read, registry hive read/patch, rootfs and Data layout, boot-time patches |
| 6 | **Graphics and input** | `win32k` replacement (`NtUser*`, `NtGdi*`), Composition/DWM, display link, touch, keys, sensors, audio |
| 7 | **Android app** (`app/`) | Setup flow, firmware import, process hosting, screen, input, logs |
| 8 | **Shell and apps** | Start, Action Center, XAML, UWP (`.appx`) packages, networking |
| 9 | **Tooling and tests** | Syscall tracer, conformance tests, translator test corpus, CI, release |

Out of scope: telephony and cellular, Windows Phone 8.x, x86/x64 guests.

## Milestones

### M0 — Feasibility spike

Target: Nothing Phone 3 (Cortex-X4/A720/A520, Armv9.2, Adreno 825, Android 15, kernel 6.6). Its cores are expected to lack AArch32 at EL0, so a translator is mandatory; to be confirmed on the device.

- [ ] **M0.1 Probe** (`spikes/m0-probe`): CPU features, running a static armv7 binary (expect `Exec format error`), `seccomp` modes, executable `mmap` inside the app sandbox, phantom-process limits. Results in `docs/m0-results.md`.
- [ ] **M0.2 Translator** (`spikes/m0-translator`): Thumb-2 interpreter running a static armv7 "hello"; measure speed.
- [ ] **M0.3 PE loader**: map a PE/ARMNT image and `ntdll.dll` from user-supplied firmware.
- [x] **M0.4 First syscall** (`spikes/m0-nt`, host-verified; Nothing Phone 3 run pending): an ARM32 test `.exe` prints a string through `NtWriteFile` and exits through `NtTerminateProcess`, served by `ntkernel`.

**Gate:** M0.4 runs on the Nothing Phone 3 and the interpreter's slowdown is acceptable (target: JIT within 3–5× of native). Otherwise switch to the fallback or stop.

### M1 — Console user space

`smss.exe` and `cmd.exe` run. Object manager, handles, sections, threads, file system mapped to the app directory. Syscall tracer and test suite exist.

### M2 — Services

Registry hives, ALPC, `csrss`, `wininit`, `services.exe` start and stay up. JIT replaces the interpreter on hot paths.

### M3 — Graphics and input

Framebuffer and a minimal `win32k`: windows, GDI, touch and key input, audio. First pixels on screen.

### M4 — Shell

Start screen and Action Center boot to an interactive state. Composition on the GPU (Vulkan) if the CPU path is too slow.

### M5 — Apps

`.appx` installation, networking, sensors, stability and performance work.

## Risks

- **Translator speed**: XAML and Composition are heavy; may need a full JIT and GPU offload.
- **JIT permissions**: W^X and SELinux in an app sandbox; verified in M0.1.
- **`win32k` size**: the largest single piece; may need to start from a headless subset.
- **Armv9 features**: MTE and pointer authentication may be on by default for app processes.
- **Firmware**: Windows 10 Mobile is out of support; availability and licensing of FFU images is the user's responsibility.

## Open questions

1. Interpreter first or JIT first? (Plan: interpreter in M0, JIT from M2.)
2. ~~Translator written from scratch or built on an existing GPL-compatible one?~~ Decided: from scratch (M0.2).
3. Which FFU image(s) to validate against?
