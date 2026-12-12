// SPDX-License-Identifier: GPL-3.0-or-later
// Test program for nt-boot's thread scheduler: a worker thread that sleeps and then signals an event, an auto-reset
// event that times out the second time, an alert sent by another thread, and a wait on a thread handle.
typedef long NTSTATUS;
typedef void *HANDLE;
__declspec(dllimport) NTSTATUS NtTerminateProcess(HANDLE process, NTSTATUS status);
__declspec(dllimport) NTSTATUS NtCreateEvent(HANDLE *h, unsigned access, void *oa, unsigned type, unsigned char initial);
__declspec(dllimport) NTSTATUS NtSetEvent(HANDLE h, long *previous);
__declspec(dllimport) NTSTATUS NtWaitForSingleObject(HANDLE h, unsigned char alertable, long long *timeout);
__declspec(dllimport) NTSTATUS NtCreateThreadEx(HANDLE *h, unsigned access, void *oa, HANDLE process, void *start, void *arg,
                                                unsigned flags, unsigned zero, unsigned stack, unsigned max_stack, void *attrs);
__declspec(dllimport) NTSTATUS NtTerminateThread(HANDLE h, NTSTATUS status);
__declspec(dllimport) NTSTATUS NtDelayExecution(unsigned char alertable, long long *timeout);
__declspec(dllimport) NTSTATUS NtAlertThreadByThreadId(unsigned tid);
__declspec(dllimport) NTSTATUS NtWaitForAlertByThreadId(void *address, long long *timeout);

static inline unsigned char *teb(void)
{
    unsigned char *t;
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 2" : "=r"(t));
    return t;
}

static volatile unsigned shared;
static HANDLE ev;

// A new thread runs RtlUserThreadStart(start, param): start sees the parameter in its second argument.
static void worker(unsigned entry, void *param)
{
    long long one_second = -10000000;

    (void)entry; (void)param;
    NtDelayExecution(0, &one_second);
    shared = 7;
    NtSetEvent(ev, 0);
    NtTerminateThread(0, 0);
}

static void alerter(unsigned entry, void *main_tid)
{
    (void)entry;
    NtAlertThreadByThreadId((unsigned)main_tid);
    NtTerminateThread(0, 0);
}

void app_main(void)
{
    HANDLE th = 0;
    long long ms = -10000;
    unsigned tid = *(unsigned *)(teb() + 0x24);
    int ok = 1;

    ok = ok && NtCreateEvent(&ev, 0x1f0003, 0, 1, 0) == 0;                                         // synchronization event, clear
    ok = ok && NtCreateThreadEx(&th, 0x1fffff, 0, (HANDLE)-1, (void *)worker, 0, 0, 0, 0, 0, 0) == 0;
    ok = ok && NtWaitForSingleObject(ev, 0, 0) == 0 && shared == 7;                                // blocks until the worker is done sleeping
    ok = ok && NtWaitForSingleObject(ev, 0, &ms) == 0x102;                                         // auto-reset: taken once, so this times out
    ok = ok && NtCreateThreadEx(&th, 0x1fffff, 0, (HANDLE)-1, (void *)alerter, (void *)tid, 0, 0, 0, 0, 0) == 0;
    ok = ok && NtWaitForAlertByThreadId(0, 0) == 0x101;                                            // STATUS_ALERTED
    ok = ok && NtWaitForSingleObject(th, 0, 0) == 0;                                               // the alerter has ended
    NtTerminateProcess((HANDLE)-1, ok ? 42 : 1);
}
