// SPDX-License-Identifier: GPL-3.0-or-later
// Static ARM32 (armv7) test program: writes a line and exits with status 42.
// m0-probe execs it to find out whether the device can run AArch32 user code.

static const char msg[] = "hello from armv7\n";

void _start(void)
{
    register long r0 __asm__("r0") = 1;
    register long r1 __asm__("r1") = (long)msg;
    register long r2 __asm__("r2") = sizeof(msg) - 1;
    register long r7 __asm__("r7") = 4; /* write */
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");

    r0 = 42;
    r7 = 1; /* exit */
    __asm__ volatile("svc #0" : : "r"(r0), "r"(r7) : "memory");
    for (;;) {}
}
