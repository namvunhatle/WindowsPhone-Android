// SPDX-License-Identifier: GPL-3.0-or-later
// Test program for nt-boot's mutants, semaphores and multiple-object waits: wait-all and wait-any on events (including
// a timeout), a mutant acquired and released by the same thread, and a semaphore whose count runs out and is replenished.
typedef long NTSTATUS;
typedef void *HANDLE;
__declspec(dllimport) NTSTATUS NtTerminateProcess(HANDLE process, NTSTATUS status);
__declspec(dllimport) NTSTATUS NtCreateEvent(HANDLE *h, unsigned access, void *oa, unsigned type, unsigned char initial);
__declspec(dllimport) NTSTATUS NtSetEvent(HANDLE h, long *previous);
__declspec(dllimport) NTSTATUS NtCreateMutant(HANDLE *h, unsigned access, void *oa, unsigned char initial_owner);
__declspec(dllimport) NTSTATUS NtReleaseMutant(HANDLE h, long *previous);
__declspec(dllimport) NTSTATUS NtCreateSemaphore(HANDLE *h, unsigned access, void *oa, long initial, long maximum);
__declspec(dllimport) NTSTATUS NtReleaseSemaphore(HANDLE h, unsigned count, long *previous);
__declspec(dllimport) NTSTATUS NtWaitForMultipleObjects(unsigned count, HANDLE *handles, unsigned type, unsigned char alertable,
                                                        long long *timeout);

void app_main(void)
{
    HANDLE ev_set = 0, ev_clear = 0, m = 0, s = 0, pair[2];
    long long ms = -10000;                 // 1 ms, in 100 ns units
    long previous;
    int ok = 1;

    // A clear synchronization event, once set, satisfies a wait-all (count 1 takes it and auto-resets it).
    ok = ok && NtCreateEvent(&ev_set, 0x1f0003, 0, 1, 0) == 0;
    ok = ok && NtSetEvent(ev_set, 0) == 0;
    ok = ok && NtWaitForMultipleObjects(1, &ev_set, 0, 0, 0) == 0;

    // Wait-any over a clear and a set event returns the index of the set one.
    ok = ok && NtCreateEvent(&ev_clear, 0x1f0003, 0, 1, 0) == 0;
    ok = ok && NtSetEvent(ev_set, 0) == 0;
    pair[0] = ev_clear; pair[1] = ev_set;
    ok = ok && NtWaitForMultipleObjects(2, pair, 1, 0, 0) == 1;

    // Wait-all with one set and one clear event cannot be satisfied, so it times out after 1 ms.
    ok = ok && NtSetEvent(ev_set, 0) == 0;
    pair[0] = ev_set; pair[1] = ev_clear;
    ok = ok && NtWaitForMultipleObjects(2, pair, 0, 0, &ms) == 0x102;                              // STATUS_TIMEOUT

    // A mutant created unowned can be acquired and then released by this thread.
    ok = ok && NtCreateMutant(&m, 0x1f0001, 0, 0) == 0;
    ok = ok && NtWaitForMultipleObjects(1, &m, 0, 0, 0) == 0;
    ok = ok && NtReleaseMutant(m, &previous) == 0 && previous == 1;

    // A semaphore with initial 2 and maximum 2: two waits take both counts, the third times out...
    ok = ok && NtCreateSemaphore(&s, 0x1f0003, 0, 2, 2) == 0;
    ok = ok && NtWaitForMultipleObjects(1, &s, 0, 0, 0) == 0;
    ok = ok && NtWaitForMultipleObjects(1, &s, 0, 0, 0) == 0;
    ok = ok && NtWaitForMultipleObjects(1, &s, 0, 0, &ms) == 0x102;
    // ...one release makes the next wait succeed.
    ok = ok && NtReleaseSemaphore(s, 1, &previous) == 0 && previous == 0;
    ok = ok && NtWaitForMultipleObjects(1, &s, 0, 0, 0) == 0;

    NtTerminateProcess((HANDLE)-1, ok ? 42 : 1);
}
