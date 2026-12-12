// SPDX-License-Identifier: GPL-3.0-or-later
// Test program for nt-boot's process tokens: the current process (pseudo handle -1) has a token that can be opened both
// ways and adjusted, which is what RtlAcquirePrivilege/RtlAdjustPrivilege need; a bad process handle is rejected.
typedef long NTSTATUS;
typedef void *HANDLE;
__declspec(dllimport) NTSTATUS NtTerminateProcess(HANDLE process, NTSTATUS status);
__declspec(dllimport) NTSTATUS NtOpenProcessToken(HANDLE process, unsigned access, HANDLE *token);
__declspec(dllimport) NTSTATUS NtOpenProcessTokenEx(HANDLE process, unsigned access, unsigned attributes, HANDLE *token);
__declspec(dllimport) NTSTATUS NtQueryInformationToken(HANDLE token, unsigned cls, void *buf, unsigned length, unsigned *return_length);
__declspec(dllimport) NTSTATUS NtCreateEvent(HANDLE *h, unsigned access, void *oa, unsigned type, unsigned char initial);
__declspec(dllimport) NTSTATUS NtQueryEvent(HANDLE h, unsigned cls, void *buf, unsigned length, unsigned *return_length);
__declspec(dllimport) NTSTATUS NtCreateDirectoryObject(HANDLE *h, unsigned access, void *oa);
__declspec(dllimport) NTSTATUS NtQueryVirtualMemory(HANDLE process, void *addr, unsigned cls, void *buf, unsigned length, unsigned *return_length);
__declspec(dllimport) NTSTATUS NtQuerySystemInformation(unsigned cls, void *buf, unsigned length, unsigned *return_length);
__declspec(dllimport) NTSTATUS NtAdjustPrivilegesToken(HANDLE token, unsigned char disable_all, void *new_state, unsigned length,
                                                       void *previous, unsigned *return_length);

void app_main(void)
{
    HANDLE t1 = 0, t2 = 0, bad = 0, ev = 0;
    unsigned tu[8], ei[2];
    unsigned char prev[16];
    unsigned retlen = 0;
    int ok = 1;

    ok = ok && NtOpenProcessToken((HANDLE)-1, 0x28, &t1) == 0 && t1 != 0;
    ok = ok && NtOpenProcessTokenEx((HANDLE)-1, 0x28, 0x200, &t2) == 0 && t2 != 0;
    ok = ok && NtAdjustPrivilegesToken(t2, 0, 0, 16, prev, &retlen) == 0;
    ok = ok && NtOpenProcessToken((HANDLE)0x7777, 0x28, &bad) == (NTSTATUS)0xC0000008;   // STATUS_INVALID_HANDLE

    // the pseudo handles -4 / -6 name the process token; TokenUser is S-1-5-18
    ok = ok && NtQueryInformationToken((HANDLE)-4, 1, tu, sizeof tu, &retlen) == 0 && retlen == 20;
    ok = ok && tu[0] == (unsigned)(unsigned long)&tu[2] && *(unsigned char *)&tu[2] == 1 && ((unsigned char *)&tu[2])[8] == 18;
    ok = ok && NtQueryInformationToken((HANDLE)-6, 1, tu, sizeof tu, &retlen) == 0;
    ok = ok && NtQueryInformationToken((HANDLE)0x7777, 1, tu, sizeof tu, &retlen) == (NTSTATUS)0xC0000008;

    // NtQueryEvent: type and state
    ok = ok && NtCreateEvent(&ev, 0x1f0003, 0, 1, 1) == 0;
    ok = ok && NtQueryEvent(ev, 0, ei, 8, &retlen) == 0 && ei[0] == 1 && ei[1] == 1 && retlen == 8;

    // a second create of the same directory collides, unless OBJ_OPENIF is set (then: opened, STATUS_OBJECT_NAME_EXISTS)
    {
        static const unsigned short name[] = { '\\', 'T', 'e', 's', 't', 'D', 'i', 'r' };
        struct { unsigned short len, max; const unsigned short *buf; } us = { sizeof name, sizeof name, name };
        struct { unsigned len; HANDLE root; void *name; unsigned attr; void *sd, *qos; } oa = { 24, 0, &us, 0x40, 0, 0 };
        HANDLE d1 = 0, d2 = 0, d3 = 0;

        ok = ok && NtCreateDirectoryObject(&d1, 0xf000f, &oa) == 0;
        ok = ok && NtCreateDirectoryObject(&d2, 0xf000f, &oa) == (NTSTATUS)0xC0000035;
        oa.attr = 0xc0;
        ok = ok && NtCreateDirectoryObject(&d3, 0xf000f, &oa) == 0x40000000 && d3 != 0;
    }

    // NtQueryVirtualMemory class 3 (MemoryRegionInformation) on an address inside the image: base, protect, type (mapped image), sizes
    {
        static unsigned char page[0x1000] __attribute__((aligned(0x1000)));
        unsigned ri[5];

        ok = ok && NtQueryVirtualMemory((HANDLE)-1, page + 0x10, 3, ri, sizeof ri, &retlen) == 0 && retlen == 20;
        ok = ok && ri[0] == 0x400000 && ri[2] == 4 && ri[3] != 0 && ri[3] == ri[4];
    }

    // SystemTimeOfDayInformation (class 3, 48 bytes): the current time is set
    {
        unsigned tod[12];

        ok = ok && NtQuerySystemInformation(3, tod, sizeof tod, &retlen) == 0 && retlen == 48 && (tod[2] || tod[3]);
    }

    NtTerminateProcess((HANDLE)-1, ok ? 42 : 1);
}
