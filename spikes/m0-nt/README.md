# m0-nt

First NT system call, [M0.4](../../docs/plan.md#m0--feasibility-spike): an ARM32 PE console program prints a line through `NtWriteFile` and exits through `NtTerminateProcess`, served by a minimal `ntkernel`.

```bash
make test               # builds the test images with clang + lld-link, then runs them
build/nt-run [-s] build/hello-nt.exe
```

`nt-run` joins the two earlier spikes: the PE loader ([m0-pe](../m0-pe)) maps the executable and the DLLs it imports (searched next to it), and the Thumb-2 interpreter ([m0-translator](../m0-translator)) runs it. `svc #1` is the NT system call trap: `r12` = service number, arguments in `r0`-`r3` then on the stack, result in `r0`.

| File | Contents |
| --- | --- |
| `nt-run.c` | Loader glue, import resolution, the two services, run loop |
| `ntdll_stub.c` | Stand-in `ntdll.dll`: `Nt*` stubs (`movw r12, #n; svc #1; bx lr`) |
| `hello-nt.c` | The test program; imports only from `ntdll.dll` |

## Scope

- Services use the spike's own numbers (1 `NtWriteFile`, 2 `NtTerminateProcess`), not Windows'. Real numbers are build-specific and will come from the user-supplied `ntdll.dll`.
- Handles 4 and 8 are pseudo stdout and stderr. `NtTerminateProcess` only accepts the current process; the exit code is its status `& 0xff`.
- The real `ntdll.dll` is not run yet. It needs a PEB/TEB, loader data and many more services.
- Interception is by the interpreter returning `STEP_SVC`. `seccomp`/`ptrace` on a native process is not needed while the guest is interpreted.
- Run on the host only. Nothing Phone 3 results are still to be recorded in [docs/m0-results.md](../../docs/m0-results.md).

## On a phone

Two ways. Both need the guest images from `make test` (`build/hello-nt.exe`, `build/ntdll.dll`) and `bench-guest` from `make -C ../m0-translator build/bench-guest`.

**Termux** (the app context, the one that matters): Termux starts executables through the Android linker, so a static glibc build fails there (`Could not find a PHDR`). Build with Termux's own clang. Copy `spikes/m0-nt`, `spikes/m0-translator` and `spikes/m0-pe` to the phone, plus the three guest images into one folder, then:

```bash
pkg install -y clang
cd spikes/m0-nt
clang -O2 -D_GNU_SOURCE -I../m0-translator -I../m0-pe nt-run.c ../m0-translator/decode.c ../m0-translator/exec.c ../m0-pe/pe.c -o ~/aarch64/nt-run
clang -O2 -I../m0-translator ../m0-translator/m0-run.c ../m0-translator/decode.c ../m0-translator/exec.c -o ~/aarch64/m0-run
cd ~/aarch64 && ./nt-run hello-nt.exe; echo exit=$?    # hello from NT, exit=42
./m0-run -s bench-guest                                 # prints insns, seconds, MIPS
```

**adb shell** (shell context): `make phone` builds static-pie aarch64 runners and collects the guest images in `build/aarch64` (needs `aarch64-linux-gnu-gcc`).

```bash
adb push build/aarch64 /data/local/tmp/m0-nt
adb shell 'cd /data/local/tmp/m0-nt && chmod 755 nt-run m0-run && ./nt-run hello-nt.exe; echo exit=$?'
adb shell 'cd /data/local/tmp/m0-nt && ./m0-run -s bench-guest'
```

Results on the Nothing Phone 3 are in [docs/m0-results.md](../../docs/m0-results.md).
