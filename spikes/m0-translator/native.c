// SPDX-License-Identifier: GPL-3.0-or-later
// Host reference for the guest workload: prints the same lines and the time it took on stderr.
#include <stdio.h>
#include <time.h>

#include "workload.h"

static void emit(uint32_t v) { printf("%08x\n", (unsigned)v); }

int main(void)
{
    struct timespec t0, t1;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    run_workload(emit);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    fprintf(stderr, "native seconds=%.6f\n", (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9);
    return 0;
}
