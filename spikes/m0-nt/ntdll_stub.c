// SPDX-License-Identifier: GPL-3.0-or-later
// Stand-in for ntdll.dll: exports the Nt* system call stubs the M0.4 test program imports.
// ARM32 NT convention: r12 = service number, arguments in r0-r3 then on the stack, `svc #1`, result in r0.
// The service numbers are this spike's own (see nt-run.c); real ones are build-specific and come from the
// user-supplied ntdll.dll in a later milestone.
#define STUB(name, num)                                                          \
    __declspec(dllexport) __attribute__((naked)) long name(void)                 \
    {                                                                            \
        __asm__ volatile("movw r12, #" #num "\n\tsvc #1\n\tbx lr");              \
    }

STUB(NtWriteFile, 1)
STUB(NtTerminateProcess, 2)

int _DllMainCRTStartup(void *h, unsigned r, void *x) { (void)h; (void)r; (void)x; return 1; }
