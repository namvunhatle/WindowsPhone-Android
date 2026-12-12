# m0-probe

Reports what a device offers to a Windows-on-Android runtime: CPU features, AArch32 support, `seccomp` and `ptrace` capabilities, JIT memory rules, and low-address-space availability. Part of [M0.1](../../docs/plan.md#m0--feasibility-spike).

```bash
make test        # host build + sanity run under qemu-user-static
./run.sh         # build, run on the connected device over adb, save results/<model>.txt
```

The probe is a static arm64 binary with no libc. It runs in the context it is started from: `adb shell` gives the `shell` SELinux domain. App results (the domain that matters) need the binary started from an app, for example from a Termux session. Record the context printed as `selinux.context`.

Results are collected in [docs/m0-results.md](../../docs/m0-results.md).
