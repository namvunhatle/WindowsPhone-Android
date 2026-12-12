# WindowsPhone-Android

Run Windows 10 Mobile on Android, inside an ordinary app. No flashing. No root. No hardware emulation.

> **Status: research (M0).** Nothing runs yet. Expect a long road: see the [plan](docs/plan.md).
> This project contains no Microsoft software: you supply the firmware yourself.

## Idea

Inspired by [iDroid](https://github.com/tiann/iDroid), which runs iOS on Android by replacing only the kernel:

| iDroid (iOS) | This project (Windows 10 Mobile) |
| --- | --- |
| `ikernel` plays XNU | `ntkernel` plays the NT kernel (`ntoskrnl` + `win32k`) |
| Traps `svc #0x80` with `seccomp` | Traps NT system calls |
| Runs Apple's own dyld shared cache | Runs Microsoft's own `ntdll.dll`, `kernelbase.dll`, ... from the firmware |
| Firmware downloaded from Apple | Firmware (FFU) supplied by the user |

## What is different from iOS

- **The guest is ARM32.** Windows 10 Mobile user space is Thumb-2. Current Android SoCs (Armv9 cores) cannot run AArch32, so an ARM32-to-arm64 translator is required.
- **NT is large.** Roughly 500 `Nt*` and 1000+ `win32k` system calls, plus ALPC, the registry and the session manager, all of which `ntkernel` must provide.
- **No kernel-mode drivers.** Hardware is described to the guest, not emulated.

## Target

| | |
| --- | --- |
| Device | Nothing Phone 3 (Snapdragon 8s Gen 4), Android 15 |
| Guest | Windows 10 Mobile build 15254 (ARM32) |
| First goal | [M0](docs/plan.md#m0--feasibility-spike): an ARM32 PE executable making an NT system call |

## Documentation

| Document | Contents |
| --- | --- |
| [docs/plan.md](docs/plan.md) | Approach, workstreams, milestones and open questions |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Commit convention, clean-room policy, releases |
| [SECURITY.md](SECURITY.md) | Reporting vulnerabilities |

## Legal

No Microsoft code or binaries are distributed; firmware is supplied by the user and processed on the device. Contributions follow a clean-room policy ([CONTRIBUTING.md](CONTRIBUTING.md)).

## License

[GPL-3.0-or-later](LICENSE).

## Credits

- Architecture inspired by [iDroid](https://github.com/tiann/iDroid) (GPL-3.0). No code reused so far; any reuse will be listed here.
