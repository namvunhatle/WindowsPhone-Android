// SPDX-License-Identifier: GPL-3.0-or-later
// NT wait timeouts: a LARGE_INTEGER timeout is relative when negative (100 ns units) or absolute NT time
// when positive (100 ns since 1601), and a NULL pointer means wait forever. Deadlines are host nanoseconds.
#ifndef NTIME_H
#define NTIME_H

#include <stdint.h>

#define NT_FOREVER UINT64_MAX
#define NT_UNIX_EPOCH_100NS 116444736000000000ll   // 1601-01-01 to 1970-01-01 in 100 ns units

int64_t nt_from_unix_ns(uint64_t unix_ns);   // NT time (100 ns since 1601) of a Unix time in ns
uint64_t nt_deadline_ns(int has_timeout, int64_t timeout, uint64_t now_ns, int64_t now_nt);

#endif
