// SPDX-License-Identifier: GPL-3.0-or-later
// Test program for nt-boot: finds the PEB through the TEB register, allocates memory, checks the OS version.
typedef long NTSTATUS;
typedef void *HANDLE;
__declspec(dllimport) NTSTATUS NtTerminateProcess(HANDLE process, NTSTATUS status);
__declspec(dllimport) NTSTATUS NtAllocateVirtualMemory(HANDLE process, void **base, unsigned long zero, unsigned long *size,
                                                       unsigned long type, unsigned long protect);
__declspec(dllimport) NTSTATUS NtDisplayString(void *s);

static inline unsigned char *teb(void)
{
    unsigned char *t;
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 2" : "=r"(t));
    return t;
}

void app_main(void)
{
    unsigned char *peb = *(unsigned char **)(teb() + 0x30);
    void *base = 0;
    unsigned long size = 0x2000;
    int ok = *(unsigned *)(peb + 0xa4) == 10 && *(void **)(peb + 8) == (void *)0x400000;

    ok = ok && NtAllocateVirtualMemory((HANDLE)-1, &base, 0, &size, 0x3000, 4) == 0 && base != 0 && size == 0x2000;
    if (ok) { *(volatile unsigned *)base = 0x1234; ok = *(volatile unsigned *)base == 0x1234; }
#ifdef UNIMPL
    NtDisplayString(0);
#else
    if (ok && teb()[0] == 0xff) NtDisplayString(0); // never taken; keeps the import
#endif
    NtTerminateProcess((HANDLE)-1, ok ? 42 : 1);
}
