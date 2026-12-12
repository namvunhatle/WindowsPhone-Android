// SPDX-License-Identifier: GPL-3.0-or-later
// Fake ntdll.dll for testing nt-boot without firmware: the entry points the kernel needs plus a few stubs.
#define STUB(name, num) \
    __declspec(dllexport) __attribute__((naked)) long name(void) { __asm__ volatile("movw r12, #" #num "\n\tsvc #1\n\tbx lr"); }

STUB(NtTerminateProcess, 1)
STUB(NtContinue, 2)
STUB(NtAllocateVirtualMemory, 3)
STUB(NtDisplayString, 4) // deliberately not implemented by the kernel
STUB(NtCreateEvent, 5)
STUB(NtSetEvent, 6)
STUB(NtWaitForSingleObject, 7)
STUB(NtCreateThreadEx, 8)
STUB(NtTerminateThread, 9)
STUB(NtDelayExecution, 10)
STUB(NtAlertThreadByThreadId, 11)
STUB(NtWaitForAlertByThreadId, 12)
STUB(NtAlpcCreatePort, 13)
STUB(NtAlpcConnectPort, 14)
STUB(NtAlpcSendWaitReceivePort, 15)
STUB(NtAlpcAcceptConnectPort, 16)
STUB(NtAlpcSetInformation, 17)
STUB(NtCreateIoCompletion, 18)
STUB(NtRemoveIoCompletion, 19)
STUB(NtCreateMutant, 20)
STUB(NtReleaseMutant, 21)
STUB(NtCreateSemaphore, 22)
STUB(NtReleaseSemaphore, 23)
STUB(NtWaitForMultipleObjects, 24)
STUB(NtOpenProcessToken, 25)
STUB(NtOpenProcessTokenEx, 26)
STUB(NtAdjustPrivilegesToken, 27)
STUB(NtQueryInformationToken, 28)
STUB(NtQueryEvent, 29)
STUB(NtCreateDirectoryObject, 30)
STUB(NtQueryVirtualMemory, 31)
STUB(NtQuerySystemInformation, 32)
STUB(NtOpenKey, 33)
STUB(NtQueryValueKey, 34)
STUB(NtSetInformationObject, 35)
STUB(NtInitializeNlsFiles, 36)

// LdrInitializeThunk(context): the real one finishes with NtContinue(context).
STUB(LdrInitializeThunk, 2)
// RtlUserThreadStart(entry, peb): jump to the program entry point.
__declspec(dllexport) __attribute__((naked)) void RtlUserThreadStart(void) { __asm__ volatile("bx r0"); }

int _DllMainCRTStartup(void *h, unsigned r, void *x) { (void)h; (void)r; (void)x; return 1; }
