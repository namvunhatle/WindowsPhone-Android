# m0-translator

Thumb-2 interpreter for user-mode ARM32 code. Written from scratch from the public ARM Architecture Reference Manual; no existing translator code is used. Part of [M0.2](../../docs/plan.md#m0--feasibility-spike).

```bash
make test        # unit tests, guest programs checked against native, hello-armv7
make bench       # same workload interpreted and native, prints the slowdown
build/m0-run [-s] [-t] program    # run a static armv7 ELF; -s prints speed, -t traces every instruction
```

Needs a C compiler for the host, and `clang` with `lld` for the armv7 guests (`CC=` and `CLANG=` override the defaults).

## Files

| File | Contents |
| --- | --- |
| `thumb.h` | Public types: `thumb_insn`, `thumb_cpu`, `thumb_decode`, `thumb_run_one` |
| `decode.c` | Stateless decoder, 16- and 32-bit Thumb-2 encodings to `thumb_insn` |
| `exec.c` | Executes one decoded instruction: flags, IT blocks, branches, loads and stores |
| `m0-run.c` | ELF loader, initial stack, ARM EABI system calls (`exit`, `exit_group`, `read`, `write`) |
| `test-thumb.c` | Decoder table, executor table and a random-state robustness run |
| `workload.h`, `guest.c`, `native.c` | One integer workload, built for armv7 (`-O0`, `-O1`, `-O2`, `-Os`) and for the host; the outputs must be identical |

## Scope

Supported: Thumb-2 integer instructions (data processing, shifts, multiply, divide, bit fields, byte reversal, extends, `ldrex`/`strex`, load/store single, dual and multiple, `tbb`/`tbh`, `cbz`, `it`, `svc`), as emitted by clang.

Also supported (needed by the real ntdll): `ldrexd`/`strexd`, `mrc`/`mcr` on the CP15 thread ID registers, the DSP extension (parallel add/subtract, `sel`, `qadd` family, `ssat`/`usat`, 16-bit multiplies, `smmul`, `usad8`).

Not supported yet, reported as `STEP_UNSUPPORTED`: VFP, NEON, `pkhbt`/`pkhtb`, dual long multiplies (`smlald`), other coprocessor and system instructions. ARM state is not supported either (Windows 10 Mobile user mode is Thumb-2 only); a branch to an even address returns `STEP_ARM_STATE`.

Guest memory is one flat host mapping that starts at guest address 0, accessed with a bounds check. There is no translation cache and no JIT. System calls are not interpreted here: `thumb_run_one` returns `STEP_SVC` and the host decides. M0.4 will do that with `seccomp` or `ptrace` on the real process.

## Results

Speed on the Nothing Phone 3 is recorded in [docs/m0-results.md](../../docs/m0-results.md).
