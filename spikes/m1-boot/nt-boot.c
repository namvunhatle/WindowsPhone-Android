// SPDX-License-Identifier: GPL-3.0-or-later
// nt-boot: M1 ntkernel prototype. Maps the real ntdll.dll and an executable from your own firmware,
// builds a minimal PEB, TEB and KUSER_SHARED_DATA, then starts the initial thread in ntdll's
// LdrInitializeThunk and serves system calls. The service number to name table is learned from
// ntdll's own Nt* stubs, so nothing build specific is hard coded. A system call that is not
// implemented stops the run with a report (name, number, arguments, caller), which is the to-do list.
//
//   nt-boot [-t] [-k] [-n max_insns] dir program.exe   dir holds ntdll.dll and the program
//   -t traces every system call and its result; -k logs unimplemented ones and keeps going
//   debugging: -w addr reports every change of the 32-bit word at addr (with the pc); -i from,to traces the
//   instructions in that instruction-count range (pc, encoding, r0-r5), and with -w also dumps 48 bytes at addr
//
// Exit codes: the NtTerminateProcess status & 0xff; 124 instruction limit; 125 unimplemented system
// call; 126 loader error, fault or unsupported instruction.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "pe.h"
#include "thumb.h"

#define GUEST_SIZE 0x80000000u
#define KUSER 0x7ffe0000u
#define TEB 0x7ffde000u
#define PEB 0x7ffdf000u
#define CONTEXT_ADDR 0x7ffdc000u
#define PARAMS 0x7ffd0000u        // process parameters, strings and environment (64 KiB)
#define STACK_BASE 0x7ff00000u    // top, grows down
#define STACK_LIMIT 0x7fe00000u
#define HEAP_START 0x10000000u    // NtAllocateVirtualMemory arena
#define HEAP_END 0x60000000u
#define RETURN_TRAP 0xdead0000u   // lr of the initial thread: ntdll must not return from LdrInitializeThunk
#define MAX_MODULES 8
#define MAX_SVC 0x2000

#define STATUS_SUCCESS 0u
#define STATUS_INVALID_INFO_CLASS 0xC0000003u
#define STATUS_ACCESS_VIOLATION 0xC0000005u
#define STATUS_INVALID_HANDLE 0xC0000008u
#define STATUS_NOT_IMPLEMENTED 0xC0000002u
#define STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034u

typedef struct {
    char name[64];
    uint32_t base, size, entry;
} module;

typedef struct { char *name; uint32_t addr; } symbol;

typedef struct kernel kernel;
typedef uint32_t (*svc_fn)(kernel *);
typedef struct { const char *name; svc_fn fn; } svc_impl;

struct kernel {
    thumb_cpu cpu;
    const char *dir;
    module mods[MAX_MODULES];
    int nmods;
    symbol *syms;       // named exports of ntdll, for symbolizing addresses
    size_t nsyms, capsyms;
    const char *svc_name[MAX_SVC];
    uint32_t heap_next;
    int trace, keep_going, exited, status;
    uint64_t itrace_from, itrace_to;  // -i from,to: trace instructions in that count range
    uint32_t watch;     // -w addr: report every change of the 32-bit word there
    uint32_t full_status;
    struct { uint32_t num, a[4], result, lr; } ring[48];
    unsigned ring_n;
};

static kernel K;

static int die(const char *what, const char *detail)
{
    fprintf(stderr, "nt-boot: %s%s%s\n", what, detail ? ": " : "", detail ? detail : "");
    return 126;
}

static int in_guest(uint64_t a, uint64_t n) { return a + n <= GUEST_SIZE; }
static uint32_t rd32(uint32_t a) { uint32_t v = 0; if (in_guest(a, 4)) memcpy(&v, K.cpu.mem + a, 4); return v; }
static void wr32(uint32_t a, uint32_t v) { if (in_guest(a, 4)) memcpy(K.cpu.mem + a, &v, 4); }
static void wr16(uint32_t a, uint16_t v) { if (in_guest(a, 2)) memcpy(K.cpu.mem + a, &v, 2); }

// ---- guest structures ------------------------------------------------------------------------

static uint32_t params_next = PARAMS + 0x1000;

// Copy a UTF-16 string (from ASCII) into the parameter area; returns its address.
static uint32_t put_wstr(const char *s)
{
    uint32_t a = params_next;

    for (size_t i = 0;; i++) {
        wr16(a + 2 * (uint32_t)i, (uint16_t)(unsigned char)s[i]);
        if (!s[i]) { params_next = a + 2 * (uint32_t)i + 2; break; }
    }
    params_next = (params_next + 3) & ~3u;
    return a;
}

// UNICODE_STRING (Length, MaximumLength, Buffer) at `at`.
static void put_ustr(uint32_t at, const char *s)
{
    uint32_t len = (uint32_t)strlen(s) * 2;

    wr16(at, (uint16_t)len);
    wr16(at + 2, (uint16_t)(len + 2));
    wr32(at + 4, put_wstr(s));
}

static void build_kuser(void)
{
    uint8_t *k = K.cpu.mem + KUSER;
    struct timespec ts;
    uint64_t t;
    const char *root = "C:\\Windows";

    clock_gettime(CLOCK_REALTIME, &ts);
    t = ((uint64_t)ts.tv_sec + 11644473600ull) * 10000000ull;
    wr32(KUSER + 0x04, 0x0fa00000);                       // TickCountMultiplier
    wr32(KUSER + 0x14, (uint32_t)t);                       // SystemTime
    wr32(KUSER + 0x18, (uint32_t)(t >> 32));
    wr32(KUSER + 0x1c, (uint32_t)(t >> 32));
    wr16(KUSER + 0x2c, 0x01c4);                            // ImageNumberLow, High: ARMNT
    wr16(KUSER + 0x2e, 0x01c4);
    for (size_t i = 0; root[i]; i++) wr16(KUSER + 0x30 + 2 * (uint32_t)i, (uint16_t)root[i]);
    wr32(KUSER + 0x260, 10586);                            // NtBuildNumber
    wr32(KUSER + 0x264, 1);                                // NtProductType
    k[0x268] = 1;                                          // ProductTypeIsValid
    wr16(KUSER + 0x26a, 5);                                // NativeProcessorArchitecture: ARM
    wr32(KUSER + 0x26c, 10);                               // NtMajorVersion
    wr32(KUSER + 0x270, 0);                                // NtMinorVersion
}

static uint8_t *slurp(const char *path, size_t *len);

// The kernel maps the NLS tables into every process and points the PEB at them. They come from the same
// folder as ntdll.dll (extracted from the firmware); without them ntdll converts every string to zeros.
static void load_nls(uint32_t peb_off, uint32_t at, const char *file)
{
    char path[512];
    size_t len;
    uint8_t *b;

    snprintf(path, sizeof path, "%s/%s", K.dir, file);
    b = slurp(path, &len);
    if (!b) { fprintf(stderr, "nt-boot: warning: %s not found next to ntdll.dll, strings will not convert\n", file); return; }
    if (in_guest(at, len)) { memcpy(K.cpu.mem + at, b, len); wr32(PEB + peb_off, at); }
    free(b);
}

static void build_process(const char *image_path, uint32_t exe_base, uint32_t ntdll_base)
{
    uint32_t p = PARAMS, env;
    static const char env_block[] = "Path=C:\\Windows\\System32";

    (void)ntdll_base;
    // Environment block: NAME=value\0 ... \0\0 in UTF-16.
    env = params_next;
    for (size_t i = 0; i < sizeof env_block; i++) wr16(env + 2 * (uint32_t)i, (uint16_t)(unsigned char)env_block[i]);
    wr16(env + 2 * (uint32_t)sizeof env_block, 0);
    params_next = env + 2 * (uint32_t)sizeof env_block + 4;

    wr32(p + 0x04, 0x2c0);                                 // Length (not exact; see Flags)
    wr32(p + 0x08, 1);                                     // Flags: RTL_USER_PROC_PARAMS_NORMALIZED
    put_ustr(p + 0x24, "C:\\Windows\\System32\\");         // CurrentDirectory.DosPath
    put_ustr(p + 0x30, "C:\\Windows\\System32");           // DllPath
    put_ustr(p + 0x38, image_path);                        // ImagePathName
    put_ustr(p + 0x40, image_path);                        // CommandLine
    wr32(p + 0x48, env);                                   // Environment

    wr32(PEB + 0x02, 0);                                   // BeingDebugged
    wr32(PEB + 0x08, exe_base);                            // ImageBaseAddress
    wr32(PEB + 0x10, PARAMS);                              // ProcessParameters
    wr32(PEB + 0xa4, 10);                                  // OSMajorVersion
    wr32(PEB + 0xa8, 0);                                   // OSMinorVersion
    wr16(PEB + 0xac, 10586);                               // OSBuildNumber
    wr32(PEB + 0xb0, 2);                                   // OSPlatformId: NT
    wr32(PEB + 0x64, 1);                                   // NumberOfProcessors
    load_nls(0x58, 0x7ff80000u, "c_1252.nls");             // AnsiCodePageData
    load_nls(0x5c, 0x7ff90000u, "c_437.nls");              // OemCodePageData
    load_nls(0x60, 0x7ffa0000u, "l_intl.nls");             // UnicodeCaseTableData

    wr32(TEB + 0x04, STACK_BASE);                          // NtTib.StackBase
    wr32(TEB + 0x08, STACK_LIMIT);                         // NtTib.StackLimit
    wr32(TEB + 0x18, TEB);                                 // NtTib.Self
    wr32(TEB + 0x20, 0x100);                               // ClientId.UniqueProcess
    wr32(TEB + 0x24, 0x104);                               // ClientId.UniqueThread
    wr32(TEB + 0x30, PEB);                                 // ProcessEnvironmentBlock
    K.cpu.tpidrurw = TEB;
    K.cpu.tpidruro = TEB;
}

// ---- loader ----------------------------------------------------------------------------------

static uint8_t *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    uint8_t *b;
    long n;

    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    rewind(f);
    b = n > 0 ? malloc((size_t)n) : NULL;
    if (b && fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); b = NULL; }
    fclose(f);
    *len = (size_t)n;
    return b;
}

static module *find_module(const char *name)
{
    for (int i = 0; i < K.nmods; i++)
        if (strcasecmp(K.mods[i].name, name) == 0) return &K.mods[i];
    return NULL;
}

static int resolve_import(void *ctx, const char *dll, const char *name, uint16_t ordinal, uint32_t *addr)
{
    module *m = find_module(dll);

    (void)ctx;
    if (!m || !name) {
        fprintf(stderr, "nt-boot: unresolved import %s!%s (ordinal %u)\n", dll, name ? name : "?", ordinal);
        return 1;
    }
    *addr = pe_export(K.cpu.mem + m->base, m->size, m->base, name);
    if (!*addr) fprintf(stderr, "nt-boot: unresolved import %s!%s\n", dll, name);
    return *addr == 0;
}

static int load_image(const char *name, const char *path)
{
    struct pe_info info;
    size_t len;
    uint8_t *file = slurp(path, &len);
    module *m = &K.mods[K.nmods];
    int rc;

    if (!file) return die(path, strerror(errno));
    if (K.nmods == MAX_MODULES) return die(path, "too many modules");
    if (pe_probe(file, len, &info) != PE_OK) return die(path, "not a valid ARMNT PE");
    if (!in_guest(info.image_base, info.size_of_image)) return die(path, "image base outside guest memory");
    snprintf(m->name, sizeof m->name, "%s", name);
    m->base = info.image_base;
    m->size = info.size_of_image;
    m->entry = info.entry_rva ? m->base + info.entry_rva : 0;
    K.nmods++;
    rc = pe_map(file, len, K.cpu.mem + m->base, m->size, m->base, resolve_import, NULL);
    free(file);
    if (rc != PE_OK) { char b[40]; snprintf(b, sizeof b, "pe_map status %d", rc); return die(path, b); }
    return 0;
}

static void add_symbol(void *ctx, const char *name, uint32_t addr)
{
    (void)ctx;
    if (K.nsyms == K.capsyms) { K.capsyms = K.capsyms ? K.capsyms * 2 : 4096; K.syms = realloc(K.syms, K.capsyms * sizeof *K.syms); }
    K.syms[K.nsyms].name = strdup(name);
    K.syms[K.nsyms++].addr = addr & ~1u;
}

// Learn service numbers by running each Nt* export in a scratch cpu until it executes svc.
static int learn_services(const module *ntdll)
{
    thumb_cpu s;
    int learned = 0;

    pe_each_export(K.cpu.mem + ntdll->base, ntdll->size, ntdll->base, add_symbol, NULL);
    for (size_t i = 0; i < K.nsyms; i++) {
        thumb_step st = STEP_OK;

        if (strncmp(K.syms[i].name, "Nt", 2) != 0 || strncmp(K.syms[i].name, "Ntdll", 5) == 0) continue;
        s = K.cpu;
        memset(s.r, 0, sizeof s.r);
        s.itstate = 0;
        s.r[12] = 0xffffffffu;
        s.r[13] = STACK_BASE - 0x100;
        s.r[15] = K.syms[i].addr;
        for (int k = 0; k < 16 && st == STEP_OK; k++) st = thumb_run_one(&s);
        if (st == STEP_SVC && s.r[12] < MAX_SVC && !K.svc_name[s.r[12]]) { K.svc_name[s.r[12]] = K.syms[i].name; learned++; }
    }
    return learned;
}

static const char *symbolize(uint32_t a, char *buf, size_t n)
{
    const symbol *best = NULL;

    for (int i = 0; i < K.nmods; i++) {
        const module *m = &K.mods[i];

        if (a < m->base || a >= m->base + m->size) continue;
        if (i == 0 || strcasecmp(m->name, "ntdll.dll") == 0)
            for (size_t j = 0; j < K.nsyms; j++)
                if (K.syms[j].addr <= a && (!best || K.syms[j].addr > best->addr) && strcasecmp(m->name, "ntdll.dll") == 0) best = &K.syms[j];
        if (best && strcasecmp(m->name, "ntdll.dll") == 0)
            snprintf(buf, n, "%s!%s+0x%x", m->name, best->name, a - best->addr);
        else
            snprintf(buf, n, "%s+0x%x", m->name, a - m->base);
        return buf;
    }
    snprintf(buf, n, "0x%08x", a);
    return buf;
}

// ---- system calls ----------------------------------------------------------------------------

static uint32_t arg(unsigned i) { return i < 4 ? K.cpu.r[i] : rd32(K.cpu.r[13] + 4 * (i - 4)); }

static const char *symbolize(uint32_t a, char *buf, size_t n);

// The last system calls with their results, oldest first: the context of whatever went wrong.
static void dump_ring(void)
{
    unsigned count = K.ring_n < 48 ? K.ring_n : 48;
    char buf[160];

    fprintf(stderr, "  last %u system calls (name args... -> result, caller):\n", count);
    for (unsigned i = 0; i < count; i++) {
        const typeof(K.ring[0]) *e = &K.ring[(K.ring_n - count + i) % 48];

        fprintf(stderr, "    %-30s %#x %#x %#x %#x -> %#x  %s\n", e->num < MAX_SVC && K.svc_name[e->num] ? K.svc_name[e->num] : "?", e->a[0], e->a[1], e->a[2],
                e->a[3], e->result, symbolize(e->lr, buf, sizeof buf));
    }
}

// ---- object manager --------------------------------------------------------------------------
// A small object namespace: directories, events, symbolic links and ports, found by full path
// (case-insensitive), and a handle table pointing into it. Files, sections and registry keys come later.

enum { OB_NONE, OB_DIR, OB_EVENT, OB_LINK, OB_PORT, OB_OTHER };
#define MAX_OBJECTS 512
#define MAX_HANDLES 1024
#define HANDLE_BASE 0x100u

typedef struct { int type; char name[192]; char target[192]; int signaled; } object;

static object objs[MAX_OBJECTS];
static int nobjs;
static int handle_obj[MAX_HANDLES]; // object index + 1, 0 = free; handle value = HANDLE_BASE + 4 * slot

static int ob_find(const char *path)
{
    for (int i = 0; i < nobjs; i++)
        if (objs[i].name[0] && !strcasecmp(objs[i].name, path)) return i;
    return -1;
}

static int ob_add(int type, const char *path, const char *target)
{
    if (nobjs == MAX_OBJECTS) return -1;
    objs[nobjs].type = type;
    snprintf(objs[nobjs].name, sizeof objs[nobjs].name, "%s", path);
    snprintf(objs[nobjs].target, sizeof objs[nobjs].target, "%s", target ? target : "");
    return nobjs++;
}

static uint32_t ob_handle(int obj)
{
    for (int i = 0; i < MAX_HANDLES; i++)
        if (!handle_obj[i]) { handle_obj[i] = obj + 1; return HANDLE_BASE + 4u * (uint32_t)i; }
    return 0;
}

static object *ob_from_handle(uint32_t h)
{
    uint32_t slot = (h - HANDLE_BASE) / 4;

    if (h < HANDLE_BASE || h % 4 || slot >= MAX_HANDLES || !handle_obj[slot]) return NULL;
    return &objs[handle_obj[slot] - 1];
}

static void ob_seed(void)
{
    static const char *dirs[] = { "\\", "\\KnownDlls", "\\KnownDlls32", "\\BaseNamedObjects", "\\Device", "\\KernelObjects", "\\ObjectTypes",
                                  "\\Sessions", "\\Windows", "\\RPC Control", "\\Driver", "\\GLOBAL??", "\\??" };

    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) ob_add(OB_DIR, dirs[i], NULL);
    ob_add(OB_LINK, "\\KnownDlls\\KnownDllPath", "C:\\Windows\\System32");
    ob_add(OB_LINK, "\\KnownDlls32\\KnownDllPath", "C:\\Windows\\System32");
    ob_add(OB_LINK, "\\SystemRoot", "\\Device\\BootDevice\\Windows");
    objs[ob_add(OB_EVENT, "\\Device\\VolumesSafeForWriteAccess", NULL)].signaled = 1;
}

// Read the ObjectName of an OBJECT_ATTRIBUTES (ARM32: Length, RootDirectory, ObjectName *, Attributes, ...) as ASCII.
static void oa_name(uint32_t oa, char *out, size_t n)
{
    uint32_t us = in_guest(oa, 12) ? rd32(oa + 8) : 0;

    out[0] = 0;
    if (!us || !in_guest(us, 8)) return;
    {
        uint32_t len = K.cpu.mem[us] | K.cpu.mem[us + 1] << 8, buf = rd32(us + 4), j = 0;

        for (; j * 2 + 1 < len && j + 1 < n && in_guest(buf + j * 2, 2); j++) out[j] = (char)K.cpu.mem[buf + j * 2];
        out[j] = 0;
    }
}

// Full path of an OBJECT_ATTRIBUTES: ObjectName, made absolute with its RootDirectory handle. 0 on success, else a status.
static uint32_t oa_path(uint32_t oa, char *out, size_t n)
{
    char name[192];
    uint32_t root = in_guest(oa, 12) ? rd32(oa + 4) : 0;

    oa_name(oa, name, sizeof name);
    if (!root) { snprintf(out, n, "%s", name); return 0; }
    {
        object *r = ob_from_handle(root);

        if (!r) return STATUS_INVALID_HANDLE;
        snprintf(out, n, "%s%s%s", r->name, !strcmp(r->name, "\\") || name[0] == '\\' ? "" : "\\", name);
    }
    return 0;
}

static uint32_t put_handle(uint32_t ph, int obj)
{
    uint32_t h;

    if (!in_guest(ph, 4)) return STATUS_ACCESS_VIOLATION;
    if (obj < 0 || !(h = ob_handle(obj))) return 0xC000009Au; // STATUS_INSUFFICIENT_RESOURCES
    wr32(ph, h);
    return STATUS_SUCCESS;
}

// Open an existing object of `type` by its OBJECT_ATTRIBUTES (oa argument index `oa_arg`).
static uint32_t ob_open(unsigned oa_arg, int type, const char *what)
{
    char path[384];
    uint32_t st = oa_path(arg(oa_arg), path, sizeof path);
    int o;

    if (st) return st;
    o = ob_find(path);
    fprintf(stderr, "nt-boot: %s \"%s\"%s\n", what, path, o < 0 ? " (not found)" : "");
    if (o < 0) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (objs[o].type != type) return 0xC0000024u; // STATUS_OBJECT_TYPE_MISMATCH
    return put_handle(arg(0), o);
}

// Create an object of `type` (oa argument index `oa_arg`): anonymous when there is no name. An existing name gives
// a handle to the existing object and STATUS_OBJECT_NAME_EXISTS.
static uint32_t ob_create(unsigned oa_arg, int type, const char *what)
{
    char path[384] = "";
    uint32_t oa = arg(oa_arg), st;
    int o;

    if (oa && in_guest(oa, 12) && rd32(oa + 8)) {
        if ((st = oa_path(oa, path, sizeof path))) return st;
        if ((o = ob_find(path)) >= 0) {
            fprintf(stderr, "nt-boot: %s \"%s\" (exists)\n", what, path);
            if (objs[o].type != type) return 0xC0000024u;
            st = put_handle(arg(0), o);
            return st ? st : 0x40000000u; // STATUS_OBJECT_NAME_EXISTS
        }
        fprintf(stderr, "nt-boot: %s \"%s\"\n", what, path);
    }
    return put_handle(arg(0), ob_add(type, path, NULL));
}

static uint32_t sys_open_directory_object(kernel *k) { (void)k; return ob_open(2, OB_DIR, "NtOpenDirectoryObject"); }
static uint32_t sys_open_symbolic_link_object(kernel *k) { (void)k; return ob_open(2, OB_LINK, "NtOpenSymbolicLinkObject"); }
static uint32_t sys_open_event(kernel *k) { (void)k; return ob_open(2, OB_EVENT, "NtOpenEvent"); }
static uint32_t sys_create_event(kernel *k)
{
    uint32_t st = ob_create(2, OB_EVENT, "NtCreateEvent"), h = in_guest(arg(0), 4) ? rd32(arg(0)) : 0;
    object *o = h ? ob_from_handle(h) : NULL;

    (void)k;
    if (o && st == STATUS_SUCCESS) o->signaled = arg(4) != 0; // InitialState; the type (notification or synchronization) is not modelled yet
    return st;
}
static uint32_t sys_create_object(kernel *k) { (void)k; return ob_create(2, OB_OTHER, "NtCreate*"); }
static uint32_t sys_alpc_create_port(kernel *k) { (void)k; return ob_create(1, OB_PORT, "NtAlpcCreatePort"); }

// NtSetEvent / NtResetEvent / NtClearEvent (handle, previous state *)
static uint32_t event_state(unsigned set)
{
    object *o = ob_from_handle(arg(0));

    if (!o) return STATUS_INVALID_HANDLE;
    if (o->type != OB_EVENT) return 0xC0000024u;
    if (arg(1) && in_guest(arg(1), 4)) wr32(arg(1), (uint32_t)o->signaled);
    o->signaled = (int)set;
    return STATUS_SUCCESS;
}
static uint32_t sys_set_event(kernel *k) { (void)k; return event_state(1); }
static uint32_t sys_reset_event(kernel *k) { (void)k; return event_state(0); }

// NtQuerySymbolicLinkObject(handle, UNICODE_STRING *target, ULONG *length)
static uint32_t sys_query_symbolic_link_object(kernel *k)
{
    object *o = ob_from_handle(arg(0));
    uint32_t us = arg(1), plen = arg(2), cap, buf;
    size_t n;

    (void)k;
    if (!o || o->type != OB_LINK) return STATUS_INVALID_HANDLE;
    if (!in_guest(us, 8)) return STATUS_ACCESS_VIOLATION;
    n = strlen(o->target) * 2;
    cap = K.cpu.mem[us + 2] | K.cpu.mem[us + 3] << 8;
    buf = rd32(us + 4);
    if (plen && in_guest(plen, 4)) wr32(plen, (uint32_t)n + 2);
    if (cap < n || !in_guest(buf, n)) return 0xC0000023u; // STATUS_BUFFER_TOO_SMALL
    for (size_t i = 0; i < strlen(o->target); i++) wr16(buf + 2 * (uint32_t)i, (uint16_t)(unsigned char)o->target[i]);
    wr16(us, (uint16_t)n);
    return STATUS_SUCCESS;
}

static uint32_t sys_close(kernel *k)
{
    uint32_t h = arg(0), slot = (h - HANDLE_BASE) / 4;

    (void)k;
    if (h < HANDLE_BASE || h % 4 || slot >= MAX_HANDLES || !handle_obj[slot]) return STATUS_INVALID_HANDLE;
    handle_obj[slot] = 0;
    return STATUS_SUCCESS;
}

// NtOpenKey(handle *, access, OBJECT_ATTRIBUTES *): no registry yet; log what is asked for.
static uint32_t sys_open_key_logged(kernel *k)
{
    char name[384];

    (void)k;
    if (oa_path(arg(2), name, sizeof name)) name[0] = 0;
    fprintf(stderr, "nt-boot: NtOpenKey \"%s\" access=%#x (not found)\n", name, arg(1));
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

// NtOpenFile / NtOpenSection: log the name for now and report not found, to see what the loader asks for.
static uint32_t sys_open_logged(kernel *k)
{
    char name[384];

    (void)k;
    if (oa_path(arg(2), name, sizeof name)) name[0] = 0;
    fprintf(stderr, "nt-boot: open \"%s\" access=%#x\n", name, arg(1));
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

// NtQuerySystemInformationEx(class, input *, input length, buffer, length, return length *)
static uint32_t sys_query_system_information_ex(kernel *k)
{
    uint32_t cls = arg(0), in = arg(1), buf = arg(3), len = arg(4), ret = arg(5);

    (void)k;
    if (cls == 0x6b && in_guest(in, 4) && rd32(in) == 4) { // SystemLogicalProcessorAndGroupInformation, RelationGroup: one group, one processor
        if (ret && in_guest(ret, 4)) wr32(ret, 0x4c);
        if (len < 0x4c || !in_guest(buf, 0x4c)) return 0xC0000004u;
        memset(K.cpu.mem + buf, 0, 0x4c);
        wr32(buf, 4);                // Relationship: RelationGroup
        wr32(buf + 4, 0x4c);         // Size
        K.cpu.mem[buf + 8] = 1;      // MaximumGroupCount
        K.cpu.mem[buf + 9] = 1;      // ActiveGroupCount
        K.cpu.mem[buf + 32] = 1;     // GroupInfo[0].MaximumProcessorCount
        K.cpu.mem[buf + 33] = 1;     // ActiveProcessorCount
        wr32(buf + 72, 1);           // ActiveProcessorMask
        return STATUS_SUCCESS;
    }
    if (cls == 0x6b && in_guest(in, 4) && rd32(in) == 1) { // RelationNumaNode: node 0 owns processor 0 of group 0
        if (ret && in_guest(ret, 4)) wr32(ret, 0x2c);
        if (len < 0x2c || !in_guest(buf, 0x2c)) return 0xC0000004u;
        memset(K.cpu.mem + buf, 0, 0x2c);
        wr32(buf, 1);                // Relationship: RelationNumaNode
        wr32(buf + 4, 0x2c);         // Size
        wr32(buf + 32, 1);           // GroupMask.Mask
        return STATUS_SUCCESS;
    }
    fprintf(stderr, "nt-boot: NtQuerySystemInformationEx class %#x input %#x not handled\n", cls, in_guest(in, 4) ? rd32(in) : 0xffffffffu);
    return STATUS_INVALID_INFO_CLASS;
}

static uint32_t sys_status_not_supported(kernel *k) { (void)k; return 0xC00000BBu; }
static uint32_t sys_status_not_found(kernel *k) { (void)k; return 0xC0000225u; }  // STATUS_NOT_FOUND
static uint32_t sys_status_no_token(kernel *k) { (void)k; return 0xC000007Cu; }
static uint32_t sys_status_access_denied(kernel *k) { (void)k; return 0xC0000022u; }

static uint32_t sys_ok(kernel *k) { (void)k; return STATUS_SUCCESS; }
static uint32_t sys_not_found(kernel *k) { (void)k; return STATUS_OBJECT_NAME_NOT_FOUND; }

static uint32_t sys_terminate_process(kernel *k)
{
    uint32_t h = arg(0);

    if (h != 0 && h != 0xffffffffu) return STATUS_INVALID_HANDLE;
    k->full_status = arg(1);
    k->status = (int)(arg(1) & 0xff);
    k->exited = 1;
    return STATUS_SUCCESS;
}

// NtContinue(CONTEXT *, test_alert): restore r0-r12, sp, lr, pc and the flags from an ARM CONTEXT.
static uint32_t sys_continue(kernel *k)
{
    uint32_t c = arg(0), psr;

    if (!in_guest(c, 0x48)) return STATUS_ACCESS_VIOLATION;
    for (int i = 0; i < 13; i++) k->cpu.r[i] = rd32(c + 4 + 4 * (uint32_t)i);
    k->cpu.r[13] = rd32(c + 0x38);
    k->cpu.r[14] = rd32(c + 0x3c);
    k->cpu.r[15] = rd32(c + 0x40) & ~1u;
    psr = rd32(c + 0x44);
    k->cpu.n = (psr >> 31) & 1; k->cpu.z = (psr >> 30) & 1; k->cpu.c = (psr >> 29) & 1; k->cpu.v = (psr >> 28) & 1;
    k->cpu.itstate = 0;
    return 0xfffffffeu; // marker: registers replaced, do not store a result in r0
}

static uint32_t sys_allocate_virtual_memory(kernel *k)
{
    uint32_t pbase = arg(1), psize = arg(3), base, size;

    if (!in_guest(pbase, 4) || !in_guest(psize, 4)) return STATUS_ACCESS_VIOLATION;
    base = rd32(pbase);
    size = (rd32(psize) + 0xfff) & ~0xfffu;
    if (!base) {
        base = (k->heap_next + 0xffff) & ~0xffffu;
        if (base + size > HEAP_END || base + size < base) return 0xC0000017u; // STATUS_NO_MEMORY
        k->heap_next = base + size;
    } else if (!in_guest(base, size)) {
        return 0xC00000F2u; // STATUS_INVALID_PARAMETER_4 range
    }
    wr32(pbase, base);
    wr32(psize, size);
    return STATUS_SUCCESS;
}

static uint32_t sys_protect_virtual_memory(kernel *k)
{
    (void)k;
    if (arg(4)) wr32(arg(4), 4); // old protection: PAGE_READWRITE
    return STATUS_SUCCESS;
}

static uint32_t sys_query_information_process(kernel *k)
{
    uint32_t cls = arg(1), buf = arg(2), len = arg(3), ret = arg(4);

    (void)k;
    if (cls == 0) { // ProcessBasicInformation
        if (len < 24 || !in_guest(buf, 24)) return 0xC0000004u; // STATUS_INFO_LENGTH_MISMATCH
        wr32(buf + 0, 0); wr32(buf + 4, PEB); wr32(buf + 8, 1); wr32(buf + 12, 8); wr32(buf + 16, 0x100); wr32(buf + 20, 4);
        if (ret) wr32(ret, 24);
        return STATUS_SUCCESS;
    }
    if (cls == 26 || cls == 34 || cls == 36) { // Wow64Information, ExecuteFlags, Cookie: one 32-bit value
        if (len < 4 || !in_guest(buf, 4)) return 0xC0000004u;
        wr32(buf, cls == 26 ? 0 : cls == 34 ? 0x22 : 0x5a17c0de);
        if (ret) wr32(ret, 4);
        return STATUS_SUCCESS;
    }
    fprintf(stderr, "nt-boot: NtQueryInformationProcess class %u not handled\n", cls);
    return STATUS_INVALID_INFO_CLASS;
}

static void wr64(uint32_t a, uint64_t v) { wr32(a, (uint32_t)v); wr32(a + 4, (uint32_t)(v >> 32)); }

// NtQueryPerformanceCounter(counter *, frequency *): 10 MHz counter from the host's monotonic clock.
static uint32_t sys_query_performance_counter(kernel *k)
{
    struct timespec ts;

    (void)k;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    if (!in_guest(arg(0), 8)) return STATUS_ACCESS_VIOLATION;
    wr64(arg(0), (uint64_t)ts.tv_sec * 10000000ull + (uint64_t)ts.tv_nsec / 100);
    if (arg(1) && in_guest(arg(1), 8)) wr64(arg(1), 10000000ull);
    return STATUS_SUCCESS;
}

// NtQuerySystemInformation(class, buffer, length, return length *)
static uint32_t sys_query_system_information(kernel *k)
{
    uint32_t cls = arg(0), buf = arg(1), len = arg(2), ret = arg(3), need = 0;

    (void)k;
    switch (cls) {
    case 0: // SystemBasicInformation
        need = 44;
        if (len >= need && in_guest(buf, need)) {
            memset(K.cpu.mem + buf, 0, need);
            wr32(buf + 4, 156250);       // TimerResolution
            wr32(buf + 8, 4096);         // PageSize
            wr32(buf + 12, 0x80000);     // NumberOfPhysicalPages
            wr32(buf + 16, 1);           // LowestPhysicalPageNumber
            wr32(buf + 20, 0x80000);     // HighestPhysicalPageNumber
            wr32(buf + 24, 0x10000);     // AllocationGranularity
            wr32(buf + 28, 0x10000);     // MinimumUserModeAddress
            wr32(buf + 32, 0x7ffeffff);  // MaximumUserModeAddress
            wr32(buf + 36, 1);           // ActiveProcessorsAffinityMask
            K.cpu.mem[buf + 40] = 1;     // NumberOfProcessors
        }
        break;
    case 1: // SystemProcessorInformation
        need = 12;
        if (len >= need && in_guest(buf, need)) {
            memset(K.cpu.mem + buf, 0, need);
            wr16(buf, 5);                // ARM
            wr16(buf + 2, 0x0f);         // level
        }
        break;
    case 0x37: // SystemNumaProcessorMap: highest node 0, one node owning processor 0
        need = 264;
        if (len >= need && in_guest(buf, need)) {
            memset(K.cpu.mem + buf, 0, need);
            wr32(buf + 8, 1);            // ActiveProcessorsAffinityMask of node 0
        }
        break;
    case 0x9d: // SystemManufacturingInformation: Options, ProfileName (UNICODE_STRING): not in manufacturing mode
        need = 12;
        if (len >= need && in_guest(buf, need)) memset(K.cpu.mem + buf, 0, need);
        break;
    case 0x32: // SystemRangeStart
        need = 4;
        if (len >= need && in_guest(buf, need)) wr32(buf, 0x80000000u);
        break;
    default:
        fprintf(stderr, "nt-boot: NtQuerySystemInformation class %#x (buffer %u bytes) not handled\n", cls, len);
        return STATUS_INVALID_INFO_CLASS;
    }
    if (ret && in_guest(ret, 4)) wr32(ret, need);
    return len < need ? 0xC0000004u : STATUS_SUCCESS;
}

// NtQueryVirtualMemory(process, address, class, buffer, length, return length *)
static uint32_t sys_query_virtual_memory(kernel *k)
{
    uint32_t addr = arg(1), cls = arg(2), buf = arg(3), len = arg(4), ret = arg(5);
    const module *m = NULL;

    (void)k;
    if (!in_guest(addr, 1)) return 0xC000000Du; // STATUS_INVALID_PARAMETER
    for (int i = 0; i < K.nmods; i++)
        if (addr >= K.mods[i].base && addr < K.mods[i].base + K.mods[i].size) m = &K.mods[i];
    if (cls == 6) { // MemoryImageInformation: ImageBase, SizeOfImage, ImageFlags
        if (len < 12 || !in_guest(buf, 12)) return 0xC0000004u;
        if (!m) return 0xC0000141u; // STATUS_INVALID_ADDRESS
        wr32(buf, m->base);
        wr32(buf + 4, m->size);
        wr32(buf + 8, 0);
        if (ret) wr32(ret, 12);
        return STATUS_SUCCESS;
    }
    if (cls == 0) { // MemoryBasicInformation
        uint32_t page = addr & ~0xfffu, end = m ? m->base + m->size : page + 0x1000;

        if (len < 28 || !in_guest(buf, 28)) return 0xC0000004u;
        wr32(buf, page);                         // BaseAddress
        wr32(buf + 4, m ? m->base : page);       // AllocationBase
        wr32(buf + 8, 4);                        // AllocationProtect: PAGE_READWRITE
        wr32(buf + 12, end - page);              // RegionSize
        wr32(buf + 16, 0x1000);                  // State: MEM_COMMIT
        wr32(buf + 20, 4);                       // Protect
        wr32(buf + 24, m ? 0x1000000 : 0x20000); // Type: MEM_IMAGE or MEM_PRIVATE
        if (ret) wr32(ret, 28);
        return STATUS_SUCCESS;
    }
    fprintf(stderr, "nt-boot: NtQueryVirtualMemory class %u not handled\n", cls);
    return STATUS_INVALID_INFO_CLASS;
}

static uint32_t sys_hard_error(kernel *k)
{
    uint32_t status = arg(0), count = arg(1), mask = arg(2), params = arg(3);

    (void)k;
    fprintf(stderr, "nt-boot: NtRaiseHardError status=%#x, %u parameter(s)\n", status, count);
    for (uint32_t i = 0; i < count && i < 5 && in_guest(params + 4 * i, 4); i++) {
        uint32_t p = rd32(params + 4 * i);

        fprintf(stderr, "  param[%u] = %#x", i, p);
        if (((mask >> i) & 1) && in_guest(p, 8)) {
            uint32_t len = K.cpu.mem[p] | K.cpu.mem[p + 1] << 8, buf = rd32(p + 4);

            fprintf(stderr, "  \"");
            for (uint32_t j = 0; j + 1 < len && in_guest(buf + j, 2); j += 2) fputc(K.cpu.mem[buf + j], stderr);
            fprintf(stderr, "\"");
        }
        fputc('\n', stderr);
    }
    dump_ring();
    return STATUS_SUCCESS;
}

static const svc_impl impls[] = {
    { "NtRaiseHardError", sys_hard_error },
    { "NtTestAlert", sys_ok },
    { "NtTraceEvent", sys_ok },
    { "NtQueryVirtualMemory", sys_query_virtual_memory },
    { "NtQueryPerformanceCounter", sys_query_performance_counter },
    { "NtQuerySystemInformation", sys_query_system_information },
    { "NtClose", sys_close },
    { "NtTerminateProcess", sys_terminate_process },
    { "NtContinue", sys_continue },
    { "NtAllocateVirtualMemory", sys_allocate_virtual_memory },
    { "NtFreeVirtualMemory", sys_ok },
    { "NtProtectVirtualMemory", sys_protect_virtual_memory },
    { "NtSetInformationThread", sys_ok },
    { "NtSetInformationProcess", sys_ok },
    { "NtQueryInformationProcess", sys_query_information_process },
    { "NtOpenKey", sys_open_key_logged },
    { "NtOpenKeyEx", sys_open_key_logged },
    { "NtOpenDirectoryObject", sys_open_directory_object },
    { "NtCreateEvent", sys_create_event },
    { "NtCreateMutant", sys_create_object },
    { "NtOpenEvent", sys_open_event },
    { "NtAlpcCreatePort", sys_alpc_create_port },
    { "NtCreateWaitCompletionPacket", sys_create_object },
    { "NtCreateIoCompletion", sys_create_object },
    { "NtCreateTimer", sys_create_object },
    { "NtCreateTimer2", sys_create_object },
    { "NtSetInformationWorkerFactory", sys_ok },
    { "NtShutdownWorkerFactory", sys_ok },
    { "NtTraceControl", sys_status_not_supported },
    { "NtAssociateWaitCompletionPacket", sys_ok },
    { "NtCancelWaitCompletionPacket", sys_ok },
    { "NtCreateWorkerFactory", sys_create_object },
    { "NtQuerySystemInformationEx", sys_query_system_information_ex },
    { "NtApphelpCacheControl", sys_status_not_found },
    { "NtQueryInformationJobObject", sys_status_access_denied },
    { "NtOpenThreadToken", sys_status_no_token },
    { "NtOpenThreadTokenEx", sys_status_no_token },
    { "NtOpenProcessToken", sys_status_no_token },
    { "NtOpenProcessTokenEx", sys_status_no_token },
    { "NtCreateSemaphore", sys_create_object },
    { "NtSetEvent", sys_set_event },
    { "NtResetEvent", sys_reset_event },
    { "NtClearEvent", sys_reset_event },
    { "NtOpenFile", sys_open_logged },
    { "NtOpenSection", sys_open_logged },
    { "NtOpenSymbolicLinkObject", sys_open_symbolic_link_object },
    { "NtQuerySymbolicLinkObject", sys_query_symbolic_link_object },
};

static void report(const char *what)
{
    char a[160], b[160];
    const thumb_cpu *c = &K.cpu;
    uint8_t bytes[8] = {0};

    if (in_guest(c->r[15], 8)) memcpy(bytes, c->mem + c->r[15], 8);
    fprintf(stderr, "nt-boot: %s\n  pc=%s lr=%s sp=%08x\n  r0=%08x r1=%08x r2=%08x r3=%08x r4=%08x r5=%08x\n"
                    "  r6=%08x r7=%08x r8=%08x r9=%08x r10=%08x r11=%08x r12=%08x\n  code at pc: %02x%02x %02x%02x %02x%02x %02x%02x  insns=%llu\n",
            what, symbolize(c->r[15], a, sizeof a), symbolize(c->r[14], b, sizeof b), c->r[13], c->r[0], c->r[1], c->r[2], c->r[3],
            c->r[4], c->r[5], c->r[6], c->r[7], c->r[8], c->r[9], c->r[10], c->r[11], c->r[12],
            bytes[1], bytes[0], bytes[3], bytes[2], bytes[5], bytes[4], bytes[7], bytes[6], (unsigned long long)c->icount);
}

// Returns 0 to continue, 125 when the system call is not implemented.
static int do_syscall(void)
{
    uint32_t num = K.cpu.r[12];
    const char *name = num < MAX_SVC ? K.svc_name[num] : NULL;
    uint32_t a[8], result;
    char caller[160];

    for (unsigned i = 0; i < 8; i++) a[i] = arg(i);
    for (size_t i = 0; name && i < sizeof impls / sizeof *impls; i++) {
        if (strcmp(impls[i].name, name) != 0) continue;
        result = impls[i].fn(&K);
        {
            unsigned slot = K.ring_n++ % 48;

            K.ring[slot].num = num;
            memcpy(K.ring[slot].a, a, sizeof K.ring[slot].a);
            K.ring[slot].result = result == 0xfffffffeu ? 0 : result;
            K.ring[slot].lr = K.cpu.r[14];
        }
        if (result != 0xfffffffeu) K.cpu.r[0] = result;
        if (K.trace)
            fprintf(stderr, "svc %-34s (%#x %#x %#x %#x %#x %#x) -> %#x\n", name, a[0], a[1], a[2], a[3], a[4], a[5],
                    result == 0xfffffffeu ? K.cpu.r[0] : result);
        return 0;
    }
    if (K.keep_going) {
        fprintf(stderr, "unimplemented %-30s (%#x %#x %#x %#x | %#x %#x) caller %s\n", name ? name : "?", a[0], a[1], a[2], a[3], a[4], a[5],
                symbolize(K.cpu.r[14], caller, sizeof caller));
        K.cpu.r[0] = STATUS_NOT_IMPLEMENTED;
        {
            unsigned slot = K.ring_n++ % 48;

            K.ring[slot].num = num;
            memcpy(K.ring[slot].a, a, sizeof K.ring[slot].a);
            K.ring[slot].result = STATUS_NOT_IMPLEMENTED;
            K.ring[slot].lr = K.cpu.r[14];
        }
        return 0;
    }
    report("UNIMPLEMENTED SYSTEM CALL");
    fprintf(stderr, "  service %#x %s\n  args: %#x %#x %#x %#x | stack: %#x %#x %#x %#x\n  caller: %s\n", num, name ? name : "(unknown)",
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], symbolize(K.cpu.r[14], caller, sizeof caller));
    return 125;
}

// ---- main ------------------------------------------------------------------------------------

int main(int argc, char **argv)
{
    uint64_t limit = 500000000ull;
    int ai = 1, rc;
    char path[512], image[300];
    module *ntdll, *prog;
    uint32_t init;
    int entry_seen = 0;

    while (ai < argc && argv[ai][0] == '-') {
        if (!strcmp(argv[ai], "-t")) K.trace = 1;
        else if (!strcmp(argv[ai], "-k")) K.keep_going = 1;
        else if (!strcmp(argv[ai], "-w") && ai + 1 < argc) K.watch = (uint32_t)strtoul(argv[++ai], NULL, 0);
        else if (!strcmp(argv[ai], "-i") && ai + 1 < argc) { K.itrace_from = strtoull(argv[++ai], NULL, 0); K.itrace_to = strtoull(strchr(argv[ai], ',') + 1, NULL, 0); }
        else if (!strcmp(argv[ai], "-n") && ai + 1 < argc) limit = strtoull(argv[++ai], NULL, 0);
        else return die("usage: nt-boot [-t] [-k] [-w addr] [-n max_insns] dir program.exe", NULL);
        ai++;
    }
    if (argc - ai != 2) return die("usage: nt-boot [-t] [-k] [-w addr] [-n max_insns] dir program.exe", NULL);
    K.dir = argv[ai];

    K.cpu.mem_size = GUEST_SIZE;
    K.cpu.mem = mmap(NULL, GUEST_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    if (K.cpu.mem == MAP_FAILED) return die("cannot map guest memory", strerror(errno));
    K.heap_next = HEAP_START;
    ob_seed();

    snprintf(path, sizeof path, "%s/ntdll.dll", K.dir);
    if ((rc = load_image("ntdll.dll", path))) return rc;
    snprintf(path, sizeof path, "%s/%s", K.dir, argv[ai + 1]);
    if ((rc = load_image(argv[ai + 1], path))) return rc;
    ntdll = find_module("ntdll.dll");
    prog = find_module(argv[ai + 1]);
    fprintf(stderr, "nt-boot: %s at 0x%08x, ntdll.dll at 0x%08x; learned %d system call names\n", prog->name, prog->base,
            ntdll->base, learn_services(ntdll));

    build_kuser();
    snprintf(image, sizeof image, "C:\\Windows\\System32\\%s", argv[ai + 1]);
    build_process(image, prog->base, ntdll->base);

    // Initial CONTEXT: the thread will run RtlUserThreadStart(entry, peb) once the loader calls NtContinue.
    init = pe_export(K.cpu.mem + ntdll->base, ntdll->size, ntdll->base, "RtlUserThreadStart");
    if (!init) return die("ntdll.dll", "no RtlUserThreadStart export");
    wr32(CONTEXT_ADDR + 0x04, prog->entry | 1);                 // r0
    wr32(CONTEXT_ADDR + 0x08, PEB);                                 // r1
    wr32(CONTEXT_ADDR + 0x38, STACK_BASE - 0x20);                   // sp
    wr32(CONTEXT_ADDR + 0x3c, 0);                                   // lr
    wr32(CONTEXT_ADDR + 0x40, init);                                // pc
    wr32(CONTEXT_ADDR + 0x44, 0x01000000);                          // cpsr: Thumb
    init = pe_export(K.cpu.mem + ntdll->base, ntdll->size, ntdll->base, "LdrInitializeThunk");
    if (!init) return die("ntdll.dll", "no LdrInitializeThunk export");

    K.cpu.r[0] = CONTEXT_ADDR;
    K.cpu.r[1] = ntdll->base;
    K.cpu.r[13] = STACK_BASE - 0x40;
    K.cpu.r[14] = RETURN_TRAP | 1;
    K.cpu.r[15] = init & ~1u;

    while (!K.exited) {
        thumb_step st;

        if (!entry_seen && (K.cpu.r[15] & ~1u) == (prog->entry & ~1u)) {
            entry_seen = 1;
            fprintf(stderr, "nt-boot: reached the entry point of %s (%#x) after %llu instructions: ntdll loader init finished\n", prog->name, prog->entry,
                    (unsigned long long)K.cpu.icount);
        }
        if (K.cpu.icount >= limit) { report("instruction limit reached"); return 124; }
        if ((K.cpu.r[15] & ~0xffffu) == RETURN_TRAP) { report("LdrInitializeThunk returned"); return 126; }
        {
            uint32_t before = K.watch ? rd32(K.watch) : 0, pc0 = K.cpu.r[15];

            if (K.itrace_from && K.cpu.icount == K.itrace_from && K.watch) {
                fprintf(stderr, "dump %#x at insn %llu:", K.watch, (unsigned long long)K.cpu.icount);
                for (int q = 0; q < 48; q++) fprintf(stderr, " %02x", K.cpu.mem[K.watch + (uint32_t)q]);
                fputc('\n', stderr);
            }
            if (K.itrace_from && K.cpu.icount >= K.itrace_from && K.cpu.icount < K.itrace_to) {
                char a[160];

                fprintf(stderr, "i%llu %s %02x%02x %02x%02x r0=%x r1=%x r2=%x r3=%x r4=%x r5=%x\n", (unsigned long long)K.cpu.icount, symbolize(pc0, a, sizeof a),
                        K.cpu.mem[pc0 + 1], K.cpu.mem[pc0], K.cpu.mem[pc0 + 3], K.cpu.mem[pc0 + 2], K.cpu.r[0], K.cpu.r[1], K.cpu.r[2], K.cpu.r[3], K.cpu.r[4], K.cpu.r[5]);
            }
            st = thumb_run_one(&K.cpu);
            if (K.watch && rd32(K.watch) != before) {
                char a[160];

                fprintf(stderr, "watch %#x: %#x -> %#x at pc=%s (insn %llu)\n", K.watch, before, rd32(K.watch), symbolize(pc0, a, sizeof a),
                        (unsigned long long)K.cpu.icount);
            }
        }
        if (st == STEP_OK) continue;
        if (st == STEP_SVC) {
            if ((rc = do_syscall())) return rc;
            continue;
        }
        {
            char what[96];

            snprintf(what, sizeof what, "%s (fault address %#x)", st == STEP_MEM_FAULT ? "MEMORY FAULT" : st == STEP_UNSUPPORTED ? "UNSUPPORTED INSTRUCTION" :
                     st == STEP_ARM_STATE ? "BRANCH TO ARM STATE" : "BREAKPOINT", K.cpu.fault_addr);
            report(what);
        }
        return 126;
    }
    fprintf(stderr, "nt-boot: process exited, status %#x, insns=%llu\n", K.full_status, (unsigned long long)K.cpu.icount);
    if (K.full_status) dump_ring();
    return K.status;
}
