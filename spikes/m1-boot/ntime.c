// SPDX-License-Identifier: GPL-3.0-or-later
#include "ntime.h"

// now_ns + delta, saturated below NT_FOREVER so a huge finite timeout never looks like "forever".
static uint64_t add_sat(uint64_t now_ns, uint64_t delta)
{
    if (now_ns >= NT_FOREVER - 1) return NT_FOREVER - 1;
    if (delta > (NT_FOREVER - 1) - now_ns) return NT_FOREVER - 1;
    return now_ns + delta;
}

int64_t nt_from_unix_ns(uint64_t unix_ns)
{
    return NT_UNIX_EPOCH_100NS + (int64_t)(unix_ns / 100);
}

uint64_t nt_deadline_ns(int has_timeout, int64_t timeout, uint64_t now_ns, int64_t now_nt)
{
    uint64_t diff;

    if (!has_timeout) return NT_FOREVER;
    if (timeout == 0) return add_sat(now_ns, 0);        // poll: the deadline is now
    if (timeout < 0) {                                  // relative, 100 ns units
        uint64_t mag = (uint64_t)0 - (uint64_t)timeout; // also INT64_MIN, which has no positive int64

        if (mag > NT_FOREVER / 100) return NT_FOREVER - 1;
        return add_sat(now_ns, mag * 100);
    }
    if (timeout <= now_nt) return add_sat(now_ns, 0);   // absolute time already passed: poll
    diff = (uint64_t)timeout - (uint64_t)now_nt;        // positive, unsigned keeps the full range
    if (diff > NT_FOREVER / 100) return NT_FOREVER - 1;
    return add_sat(now_ns, diff * 100);
}
