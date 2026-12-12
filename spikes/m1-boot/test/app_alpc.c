// SPDX-License-Identifier: GPL-3.0-or-later
// Test program for nt-boot's ALPC: a server (main thread) and a client thread. The server's port is bound to an IO
// completion port; the client connects, the server sees the completion packet, receives and accepts the connection;
// then the client sends a synchronous request and the server replies.
typedef long NTSTATUS;
typedef void *HANDLE;
typedef struct { unsigned short len, max; unsigned short *buf; } ustr;
typedef struct { unsigned len; void *root; ustr *name; unsigned attrs; void *sd, *sqos; } oattr;
typedef struct { unsigned short dlen, tlen, type, info; unsigned pid, tid, id, view; unsigned data[8]; } pmsg;
__declspec(dllimport) NTSTATUS NtTerminateProcess(HANDLE process, NTSTATUS status);
__declspec(dllimport) NTSTATUS NtTerminateThread(HANDLE h, NTSTATUS status);
__declspec(dllimport) NTSTATUS NtWaitForSingleObject(HANDLE h, unsigned char alertable, long long *timeout);
__declspec(dllimport) NTSTATUS NtCreateThreadEx(HANDLE *h, unsigned access, void *oa, HANDLE process, void *start, void *arg,
                                                unsigned flags, unsigned zero, unsigned stack, unsigned max_stack, void *attrs);
__declspec(dllimport) NTSTATUS NtCreateIoCompletion(HANDLE *h, unsigned access, void *oa, unsigned threads);
__declspec(dllimport) NTSTATUS NtRemoveIoCompletion(HANDLE h, unsigned *key, unsigned *apc, unsigned *iosb, long long *timeout);
__declspec(dllimport) NTSTATUS NtAlpcCreatePort(HANDLE *h, oattr *oa, void *attrs);
__declspec(dllimport) NTSTATUS NtAlpcSetInformation(HANDLE h, unsigned cls, void *info, unsigned len);
__declspec(dllimport) NTSTATUS NtAlpcConnectPort(HANDLE *h, ustr *name, oattr *oa, void *attrs, unsigned flags, void *sid, pmsg *msg,
                                                 unsigned *len, void *out_attrs, void *in_attrs, long long *timeout);
__declspec(dllimport) NTSTATUS NtAlpcAcceptConnectPort(HANDLE *h, HANDLE conn, unsigned flags, oattr *oa, void *attrs, void *ctx,
                                                       pmsg *msg, void *msg_attrs, unsigned char accept);
__declspec(dllimport) NTSTATUS NtAlpcSendWaitReceivePort(HANDLE h, unsigned flags, pmsg *send, void *sattrs, pmsg *recv, unsigned *len,
                                                         void *rattrs, long long *timeout);

// The compiler zero-fills the message structs with memset; there is no C library here.
void *memset(void *d, int c, unsigned n)
{
    volatile unsigned char *p = d;

    while (n--) *p++ = (unsigned char)c;
    return d;
}

static unsigned short name[] = { '\\', 'T', 'e', 's', 't', 'P', 'o', 'r', 't', 0 };
static ustr us = { 18, 20, name };
static oattr oa = { sizeof(oattr), 0, &us, 0, 0, 0 };
static volatile int client_ok;

static void client(unsigned entry, void *param)
{
    HANDLE port = 0;
    pmsg cm = { 4, 0x1c, 0, 0, 0, 0, 0, 0, { 0x11111111 } }, req = { 4, 0x1c, 0, 0, 0, 0, 0, 0, { 0xaaaa } }, rep;
    unsigned cmlen = sizeof cm, replen = sizeof rep;

    (void)entry; (void)param;
    if (NtAlpcConnectPort(&port, &us, 0, 0, 0x20000, 0, &cm, &cmlen, 0, 0, 0) == 0 && cm.data[0] == 0x22222222 &&
        NtAlpcSendWaitReceivePort(port, 0x20000, &req, 0, &rep, &replen, 0, 0) == 0 && rep.dlen == 4 && rep.data[0] == 0xbbbb)
        client_ok = 1;
    NtTerminateThread(0, 0);
}

void app_main(void)
{
    HANDLE io = 0, sp = 0, cp = 0, th = 0;
    unsigned assoc[2], key = 0, apc = 0, iosb[2], len;
    unsigned rattrs[7] = { 0x20000000, 0 };                          // ALPC_MESSAGE_ATTRIBUTES with room for the Context attribute
    pmsg rx, tx = { 4, 0x1c, 0, 0, 0, 0, 0, 0, { 0xbbbb } };
    long long zero = 0;
    int ok = 1;

    ok = ok && NtCreateIoCompletion(&io, 0x1f0003, 0, 1) == 0;
    ok = ok && NtAlpcCreatePort(&sp, &oa, 0) == 0;
    assoc[0] = 0x77; assoc[1] = (unsigned)io;
    ok = ok && NtAlpcSetInformation(sp, 2, assoc, 8) == 0;
    ok = ok && NtCreateThreadEx(&th, 0x1fffff, 0, (HANDLE)-1, (void *)client, 0, 0, 0, 0, 0, 0) == 0;
    ok = ok && NtRemoveIoCompletion(io, &key, &apc, iosb, 0) == 0 && key == 0x77;                   // the connection request arrived
    len = sizeof rx;
    ok = ok && NtAlpcSendWaitReceivePort(sp, 0, 0, 0, &rx, &len, 0, &zero) == 0 && rx.type == 10 && rx.data[0] == 0x11111111;
    rx.data[0] = 0x22222222;
    ok = ok && NtAlpcAcceptConnectPort(&cp, sp, 0, 0, 0, (void *)0x5a5a, &rx, 0, 1) == 0;                // PortContext 0x5a5a
    len = sizeof rx;
    ok = ok && NtAlpcSendWaitReceivePort(cp, 0, 0, 0, &rx, &len, rattrs, 0) == 0 && rx.type == 1 && rx.data[0] == 0xaaaa; // blocks for the request
    ok = ok && (rattrs[1] & 0x20000000) && rattrs[2] == 0x5a5a && rattrs[5] == rx.id;                  // Context: the accept's PortContext, the MessageId
    tx.id = rx.id;
    ok = ok && NtAlpcSendWaitReceivePort(cp, 0, &tx, 0, 0, 0, 0, 0) == 0;                           // the reply wakes the client
    ok = ok && NtWaitForSingleObject(th, 0, 0) == 0 && client_ok;
    NtTerminateProcess((HANDLE)-1, ok ? 42 : 1);
}
