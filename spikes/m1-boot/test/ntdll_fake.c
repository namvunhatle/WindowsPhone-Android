// SPDX-License-Identifier: GPL-3.0-or-later
// Fake ntdll.dll for testing nt-boot without firmware: the entry points the kernel needs plus three stubs.
#define STUB(name, num) \
    __declspec(dllexport) __attribute__((naked)) long name(void) { __asm__ volatile("movw r12, #" #num "\n\tsvc #1\n\tbx lr"); }

STUB(NtTerminateProcess, 1)
STUB(NtContinue, 2)
STUB(NtAllocateVirtualMemory, 3)
STUB(NtDisplayString, 4) // deliberately not implemented by the kernel

// LdrInitializeThunk(context): the real one finishes with NtContinue(context).
STUB(LdrInitializeThunk, 2)
// RtlUserThreadStart(entry, peb): jump to the program entry point.
__declspec(dllexport) __attribute__((naked)) void RtlUserThreadStart(void) { __asm__ volatile("bx r0"); }

int _DllMainCRTStartup(void *h, unsigned r, void *x) { (void)h; (void)r; (void)x; return 1; }
