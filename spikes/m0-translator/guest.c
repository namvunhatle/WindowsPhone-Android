// SPDX-License-Identifier: GPL-3.0-or-later
// Static armv7 Thumb-2 program: runs the workload and prints the results as hex lines.
#include "workload.h"

static void sys_write(const char *p, uint32_t n)
{
    register uint32_t r0 __asm__("r0") = 1;
    register const char *r1 __asm__("r1") = p;
    register uint32_t r2 __asm__("r2") = n;
    register uint32_t r7 __asm__("r7") = 4;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
}

static void emit(uint32_t v)
{
    char line[9];

    for (int i = 0; i < 8; i++) line[i] = "0123456789abcdef"[(v >> (28 - 4 * i)) & 15];
    line[8] = '\n';
    sys_write(line, 9);
}

void _start(void)
{
    register uint32_t r0 __asm__("r0") = 0;
    register uint32_t r7 __asm__("r7") = 1;

    run_workload(emit);
    __asm__ volatile("svc #0" : : "r"(r0), "r"(r7) : "memory");
    for (;;) {}
}
