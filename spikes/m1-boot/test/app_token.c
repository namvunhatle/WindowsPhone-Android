// SPDX-License-Identifier: GPL-3.0-or-later
// Test program for nt-boot's process tokens: the current process (pseudo handle -1) has a token that can be opened both
// ways and adjusted, which is what RtlAcquirePrivilege/RtlAdjustPrivilege need; a bad process handle is rejected.
typedef long NTSTATUS;
typedef void *HANDLE;
__declspec(dllimport) NTSTATUS NtTerminateProcess(HANDLE process, NTSTATUS status);
__declspec(dllimport) NTSTATUS NtOpenProcessToken(HANDLE process, unsigned access, HANDLE *token);
__declspec(dllimport) NTSTATUS NtOpenProcessTokenEx(HANDLE process, unsigned access, unsigned attributes, HANDLE *token);
__declspec(dllimport) NTSTATUS NtAdjustPrivilegesToken(HANDLE token, unsigned char disable_all, void *new_state, unsigned length,
                                                       void *previous, unsigned *return_length);

void app_main(void)
{
    HANDLE t1 = 0, t2 = 0, bad = 0;
    unsigned char prev[16];
    unsigned retlen = 0;
    int ok = 1;

    ok = ok && NtOpenProcessToken((HANDLE)-1, 0x28, &t1) == 0 && t1 != 0;
    ok = ok && NtOpenProcessTokenEx((HANDLE)-1, 0x28, 0x200, &t2) == 0 && t2 != 0;
    ok = ok && NtAdjustPrivilegesToken(t2, 0, 0, 16, prev, &retlen) == 0;
    ok = ok && NtOpenProcessToken((HANDLE)0x7777, 0x28, &bad) == (NTSTATUS)0xC0000008;   // STATUS_INVALID_HANDLE

    NtTerminateProcess((HANDLE)-1, ok ? 42 : 1);
}
