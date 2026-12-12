// SPDX-License-Identifier: GPL-3.0-or-later
// M0.4 test program: ARM32 PE console executable that writes a line with NtWriteFile and exits with
// NtTerminateProcess. No CRT; it imports only from ntdll.dll.
typedef long NTSTATUS;
typedef void *HANDLE;
typedef struct { NTSTATUS Status; unsigned long Information; } IO_STATUS_BLOCK;

__declspec(dllimport) NTSTATUS NtWriteFile(HANDLE file, HANDLE event, void *apc, void *apc_ctx, IO_STATUS_BLOCK *iosb,
                                           const void *buf, unsigned long len, long long *offset, unsigned long *key);
__declspec(dllimport) NTSTATUS NtTerminateProcess(HANDLE process, NTSTATUS status);

#define STDOUT_HANDLE ((HANDLE)4) // spike-only pseudo handle, see nt-run.c
#define CURRENT_PROCESS ((HANDLE)-1)

void app_main(void)
{
    static const char msg[] = "hello from NT\n";
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = NtWriteFile(STDOUT_HANDLE, 0, 0, 0, &iosb, msg, sizeof msg - 1, 0, 0);
    NtTerminateProcess(CURRENT_PROCESS, st == 0 && iosb.Information == sizeof msg - 1 ? 42 : 1);
}
