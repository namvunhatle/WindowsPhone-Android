// SPDX-License-Identifier: GPL-3.0-or-later
// NT wait timeouts: forever, poll, relative, absolute in the future and in the past, and saturation.
#include <stdio.h>

#include "../ntime.h"

static int failures;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "ntime_test: FAILED %s (line %d)\n", #c, __LINE__); failures++; } } while (0)

int main(void)
{
    const uint64_t now_ns = 1700000000000000000ull; // a host clock reading
    const int64_t now_nt = 133444736000000000ll;    // the matching NT time, 100 ns since 1601
    uint64_t d;

    // Unix epoch to NT time, and a plain conversion.
    CHECK(nt_from_unix_ns(0) == NT_UNIX_EPOCH_100NS);
    CHECK(nt_from_unix_ns(1000000000ull) == NT_UNIX_EPOCH_100NS + 10000000);
    CHECK(nt_from_unix_ns(now_ns) == NT_UNIX_EPOCH_100NS + (int64_t)(now_ns / 100));

    // No timeout pointer: wait forever, whatever the value.
    CHECK(nt_deadline_ns(0, 5000000, now_ns, now_nt) == NT_FOREVER);
    CHECK(nt_deadline_ns(0, -5000000, now_ns, now_nt) == NT_FOREVER);
    CHECK(nt_deadline_ns(0, 0, now_ns, now_nt) == NT_FOREVER);

    // Relative timeouts.
    CHECK(nt_deadline_ns(1, 0, now_ns, now_nt) == now_ns); // poll
    CHECK(nt_deadline_ns(1, -10000000, now_ns, now_nt) == now_ns + 1000000000ull); // 1 s
    CHECK(nt_deadline_ns(1, -1, now_ns, now_nt) == now_ns + 100);

    // Absolute NT time in the future: 5000 * 100 ns after now.
    CHECK(nt_deadline_ns(1, now_nt + 5000, now_ns, now_nt) == now_ns + 500000);

    // Absolute NT time in the past (still positive) is a poll at now.
    CHECK(nt_deadline_ns(1, now_nt - 5000, now_ns, now_nt) == now_ns);
    CHECK(nt_deadline_ns(1, 1, now_ns, now_nt) == now_ns); // 1601 is far in the past

    // A now_nt before 1601 still yields the right positive difference.
    CHECK(nt_deadline_ns(1, 100, now_ns, -1000) == now_ns + 110000);

    // Huge finite timeouts saturate to NT_FOREVER - 1, never to NT_FOREVER.
    CHECK(nt_deadline_ns(1, INT64_MIN, now_ns, now_nt) == NT_FOREVER - 1); // relative, no positive int64
    CHECK(nt_deadline_ns(1, -10000000, NT_FOREVER - 500000000ull, now_nt) == NT_FOREVER - 1);
    CHECK(nt_deadline_ns(1, INT64_MAX, now_ns, 0) == NT_FOREVER - 1);      // absolute, delta overflows
    CHECK(nt_deadline_ns(1, INT64_MAX, now_ns, INT64_MIN) == NT_FOREVER - 1);
    CHECK(nt_deadline_ns(1, -1, NT_FOREVER, now_nt) == NT_FOREVER - 1);    // now_ns is already "forever"
    d = nt_deadline_ns(1, -1, NT_FOREVER - 1, now_nt);
    CHECK(d == NT_FOREVER - 1 && d != NT_FOREVER);

    if (failures) return 1;
    puts("ok: nt timeouts become host nanosecond deadlines");
    return 0;
}
