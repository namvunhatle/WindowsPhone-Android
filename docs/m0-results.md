# M0 results

Measured on the target device. Source: [spikes/m0-probe](../spikes/m0-probe). Fill in from `results/<model>.txt`.

Device: Nothing Phone 3 (Snapdragon 8s Gen 4), Android build: _TBD_, kernel: _TBD_

## M0.1 Probe

| Probe | Expected | `adb shell` | App context |
| --- | --- | --- | --- |
| `selinux.context` | `shell` / `untrusted_app` | _TBD_ | _TBD_ |
| `cpu.parts` | Cortex-X4 / A720 / A520 | _TBD_ | _TBD_ |
| `aarch32.exec` | `no(errno 8)` (no AArch32) | _TBD_ | _TBD_ |
| `cpu.lse`, `cpu.pauth`, `cpu.mte`, `cpu.bti` | yes | _TBD_ | _TBD_ |
| `seccomp.inherited_mode` | 2 in apps (zygote filter) | _TBD_ | _TBD_ |
| `seccomp.trap_by_ip` | yes | _TBD_ | _TBD_ |
| `seccomp.user_notif` | yes | _TBD_ | _TBD_ |
| `ptrace.traceme`, `ptrace.sysemu` | yes | _TBD_ | _TBD_ |
| `jit.rw_then_rx` | yes | _TBD_ | _TBD_ |
| `jit.mmap_rwx` | no in apps | _TBD_ | _TBD_ |
| `jit.memfd_dual_map` | yes | _TBD_ | _TBD_ |
| `lowmem.*` | yes | _TBD_ | _TBD_ |
| `android.phantom_limit` | lift needed | _TBD_ | _TBD_ |

### Conclusions

_TBD: translator mandatory? interception mechanism (`SECCOMP_RET_TRAP`, user notification or `ptrace`)? JIT strategy (RW/RX or dual map)? 32-bit address space available?_
