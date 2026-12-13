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
// call; 126 loader error, fault or unsupported instruction; 127 every thread is blocked for good.
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "hive.h"
#include "hostfs.h"
#include "ioq.h"
#include "ntime.h"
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
#define SVC_BLOCKED 0xfffffffdu     // result marker: the calling thread blocked, its r0 is written by whoever wakes it
#define STATUS_ALERTED 0x101u
#define STATUS_TIMEOUT 0x102u

typedef struct {
    char name[64];
    uint32_t base, size, entry;
} module;

typedef struct { char *name; uint32_t addr; } symbol;

typedef struct kernel kernel;
typedef uint32_t (*svc_fn)(kernel *);
typedef struct { const char *name; svc_fn fn; } svc_impl;

// A process is one address space: its own 2 GiB guest memory, heap cursor and loaded images. Threads
// share a process; the kernel switches K.cpu.mem when it switches threads.
#define MAX_PROC 8
#define MAX_THREADS 64

typedef struct {
    uint8_t *mem;
    uint32_t pid, heap_next, image_base;
    module mods[MAX_MODULES];
    int nmods;
    int obj;                 // process object index
    int exited;
    uint32_t exit_status;
    uint32_t creator;        // pid of the process whose NtCreateUserProcess made this one
} process;

static process procs[MAX_PROC];
static int nprocs, curproc;
static uint32_t next_tid = 0x108;   // process and thread ids share one counter, as on Windows (process 0x100 / thread 0x104 exist)

typedef struct kernel {
    thumb_cpu cpu;
    const char *dir;
    symbol *syms;       // named exports of ntdll, for symbolizing addresses
    size_t nsyms, capsyms;
    const char *svc_name[MAX_SVC];
    int trace, keep_going, exited, status;
    uint64_t itrace_from, itrace_to;  // -i from,to: trace instructions in that count range
    uint32_t watch;     // -w addr: report every change of the 32-bit word there
    uint32_t full_status;
    uint32_t ntdll_base, rtl_start, ldr_init;   // for starting new threads
    struct { uint32_t num, a[4], result, lr; } ring[48];
    unsigned ring_n;
} kernel;

static kernel K;

static process *curp(void) { return &procs[curproc]; }

static int die(const char *what, const char *detail)
{
    fprintf(stderr, "nt-boot: %s%s%s\n", what, detail ? ": " : "", detail ? detail : "");
    return 126;
}

static int in_guest(uint64_t a, uint64_t n) { return a + n <= GUEST_SIZE; }
static uint32_t rd32(uint32_t a) { uint32_t v = 0; if (in_guest(a, 4)) memcpy(&v, K.cpu.mem + a, 4); return v; }
static uint16_t rd16(uint32_t a) { uint16_t v = 0; if (in_guest(a, 2)) memcpy(&v, K.cpu.mem + a, 2); return v; }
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

// The same as wr32/wr16 but for a named address space (used to build a child process while the caller runs).
static void mem_wr32(uint8_t *mem, uint32_t a, uint32_t v) { if (in_guest(a, 4)) memcpy(mem + a, &v, 4); }
static void mem_wr16(uint8_t *mem, uint32_t a, uint16_t v) { if (in_guest(a, 2)) memcpy(mem + a, &v, 2); }

static void build_kuser_mem(uint8_t *mem)
{
    struct timespec ts;
    uint64_t t;
    const char *root = "C:\\Windows";

    clock_gettime(CLOCK_REALTIME, &ts);
    t = ((uint64_t)ts.tv_sec + 11644473600ull) * 10000000ull;
    mem_wr32(mem, KUSER + 0x04, 0x0fa00000);              // TickCountMultiplier
    mem_wr32(mem, KUSER + 0x14, (uint32_t)t);              // SystemTime
    mem_wr32(mem, KUSER + 0x18, (uint32_t)(t >> 32));
    mem_wr32(mem, KUSER + 0x1c, (uint32_t)(t >> 32));
    mem_wr16(mem, KUSER + 0x2c, 0x01c4);                   // ImageNumberLow, High: ARMNT
    mem_wr16(mem, KUSER + 0x2e, 0x01c4);
    for (size_t i = 0; root[i]; i++) mem_wr16(mem, KUSER + 0x30 + 2 * (uint32_t)i, (uint16_t)root[i]);
    mem_wr32(mem, KUSER + 0x260, 10586);                   // NtBuildNumber
    mem_wr32(mem, KUSER + 0x2e8, 0x80000);                 // NumberOfPhysicalPages (as SystemBasicInformation says)
    mem_wr32(mem, KUSER + 0x264, 1);                       // NtProductType
    mem[KUSER + 0x268] = 1;                                // ProductTypeIsValid
    mem_wr16(mem, KUSER + 0x26a, 5);                       // NativeProcessorArchitecture: ARM
    mem_wr32(mem, KUSER + 0x26c, 10);                      // NtMajorVersion
    mem_wr32(mem, KUSER + 0x270, 0);                       // NtMinorVersion
}

static void build_kuser(void) { build_kuser_mem(K.cpu.mem); }

static uint8_t *slurp(const char *path, size_t *len);

// The kernel maps the NLS tables into every process and points the PEB at them. They come from the same
// folder as ntdll.dll (extracted from the firmware); without them ntdll converts every string to zeros.
static void load_nls_mem(uint8_t *mem, uint32_t peb_off, uint32_t at, const char *file)
{
    char path[512];
    size_t len;
    uint8_t *b;

    snprintf(path, sizeof path, "%s/%s", K.dir, file);
    b = slurp(path, &len);
    if (!b) { fprintf(stderr, "nt-boot: warning: %s not found next to ntdll.dll, strings will not convert\n", file); return; }
    if (in_guest(at, len)) { memcpy(mem + at, b, len); mem_wr32(mem, PEB + peb_off, at); }
    free(b);
}

// The kernel maps the API set schema (the ".apiset" section of apisetschema.dll) into every process and points
// PEB.ApiSetMap at it; ntdll's loader resolves api-ms-win-* imports through it. Without it those names are looked up
// as files and the load fails (STATUS_DLL_NOT_FOUND).
#define APISET_BASE 0x7ff40000u
#define APISET_MAX 0x40000u
static void load_apiset_mem(uint8_t *mem)
{
    char path[512];
    size_t len;
    uint8_t *b;
    uint32_t off, raw, virt;

    snprintf(path, sizeof path, "%s/apisetschema.dll", K.dir);
    if (!(b = slurp(path, &len))) return;                  // optional: only processes with api-ms-win imports need it
    if (pe_section(b, len, ".apiset", &off, &raw, &virt) == PE_OK && raw && raw <= APISET_MAX) {
        memcpy(mem + APISET_BASE, b + off, raw);
        mem_wr32(mem, PEB + 0x38, APISET_BASE);            // ApiSetMap
    } else {
        fprintf(stderr, "nt-boot: warning: apisetschema.dll has no usable .apiset section, api-ms-win-* imports will not resolve\n");
    }
    free(b);
}

// The parts of the PEB every process gets: versions, processors, NLS. The loader fills in the rest.
static void build_peb_mem(uint8_t *mem, uint32_t image_base)
{
    memset(mem + PEB, 0, 0x1000);
    mem_wr32(mem, PEB + 0x02, 0);                          // BeingDebugged
    mem_wr32(mem, PEB + 0x08, image_base);                 // ImageBaseAddress
    mem_wr32(mem, PEB + 0x10, PARAMS);                     // ProcessParameters
    mem_wr32(mem, PEB + 0xa4, 10);                         // OSMajorVersion
    mem_wr32(mem, PEB + 0xa8, 0);                          // OSMinorVersion
    mem_wr16(mem, PEB + 0xac, 10586);                      // OSBuildNumber
    mem_wr32(mem, PEB + 0xb0, 2);                          // OSPlatformId: NT
    mem_wr32(mem, PEB + 0x64, 1);                          // NumberOfProcessors
    load_nls_mem(mem, 0x58, 0x7ff80000u, "c_1252.nls");    // AnsiCodePageData
    load_nls_mem(mem, 0x5c, 0x7ff90000u, "c_437.nls");     // OemCodePageData
    load_nls_mem(mem, 0x60, 0x7ffa0000u, "l_intl.nls");    // UnicodeCaseTableData
    load_apiset_mem(mem);
}

static void build_process(const char *image_path, uint32_t exe_base, uint32_t ntdll_base)
{
    uint32_t p = PARAMS, env;
    static const char env_block[] = "SystemRoot=C:\\Windows\0Path=C:\\Windows\\System32";

    (void)ntdll_base;
    // Environment block: NAME=value\0 ... \0\0 in UTF-16.
    env = params_next;
    for (size_t i = 0; i < sizeof env_block; i++) wr16(env + 2 * (uint32_t)i, (uint16_t)(unsigned char)env_block[i]);
    wr16(env + 2 * (uint32_t)sizeof env_block, 0);
    params_next = env + 2 * (uint32_t)sizeof env_block + 4;

    wr32(p + 0x00, 0);                                     // MaximumLength (RtlNormalizeProcessParams reads this)
    wr32(p + 0x04, 0);                                     // Length
    wr32(p + 0x08, 1);                                     // Flags: RTL_USER_PROC_PARAMS_NORMALIZED
    put_ustr(p + 0x24, "C:\\Windows\\System32\\");         // CurrentDirectory.DosPath
    put_ustr(p + 0x30, "C:\\Windows\\System32");           // DllPath
    put_ustr(p + 0x38, image_path);                        // ImagePathName
    put_ustr(p + 0x40, image_path);                        // CommandLine
    wr32(p + 0x48, env);                                   // Environment

    // The block includes the header, the gap before it and every string: RtlNormalizeProcessParams copies
    // MaximumLength bytes and rebases the pointers that fall inside.
    wr32(p + 0x00, params_next - PARAMS);
    wr32(p + 0x04, params_next - PARAMS);

    build_peb_mem(K.cpu.mem, exe_base);

    wr32(TEB + 0x04, STACK_BASE);                          // NtTib.StackBase
    wr32(TEB + 0x08, STACK_LIMIT);                         // NtTib.StackLimit
    wr32(TEB + 0x18, TEB);                                 // NtTib.Self
    wr32(TEB + 0x20, procs[0].pid);                        // ClientId.UniqueProcess
    wr32(TEB + 0x24, procs[0].pid + 4);                    // ClientId.UniqueThread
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

static module *find_module_in(process *p, const char *name)
{
    for (int i = 0; i < p->nmods; i++)
        if (strcasecmp(p->mods[i].name, name) == 0) return &p->mods[i];
    return NULL;
}

static int resolve_import(void *ctx, const char *dll, const char *name, uint16_t ordinal, uint32_t *addr)
{
    process *p = ctx;
    module *m = find_module_in(p, dll);

    if (!m && name) return PE_RESOLVE_KEEP;   // a DLL the guest loader maps itself (API sets, lsasrv, ...): ntdll snaps the import
    if (!m || !name) {
        fprintf(stderr, "nt-boot: unresolved import %s!%s (ordinal %u)\n", dll, name ? name : "?", ordinal);
        return 1;
    }
    *addr = pe_export(p->mem + m->base, m->size, m->base, name);
    if (!*addr) fprintf(stderr, "nt-boot: unresolved import %s!%s\n", dll, name);
    return *addr == 0;
}

// Map `path` into `p` at its preferred base. A process may map the same file at the same base as another
// process: the images are separate copies, as the kernel's section views are.
static int load_image_into(process *p, const char *name, const char *path)
{
    struct pe_info info;
    size_t len;
    uint8_t *file = slurp(path, &len);
    module *m = &p->mods[p->nmods];
    int rc;

    if (!file) return die(path, strerror(errno));
    if (p->nmods == MAX_MODULES) return die(path, "too many modules");
    if (pe_probe(file, len, &info) != PE_OK) return die(path, "not a valid ARMNT PE");
    if (!in_guest(info.image_base, info.size_of_image)) return die(path, "image base outside guest memory");
    for (int i = 0; i < p->nmods; i++) {
        const module *o = &p->mods[i];

        if (info.image_base < o->base + o->size && o->base < info.image_base + info.size_of_image) {
            fprintf(stderr, "nt-boot: %s at %#x overlaps %s in process %#x\n", name, info.image_base, o->name, p->pid);
            return 0xC0000018u;                            // STATUS_CONFLICTING_ADDRESSES
        }
    }
    snprintf(m->name, sizeof m->name, "%s", name);
    m->base = info.image_base;
    m->size = info.size_of_image;
    m->entry = info.entry_rva ? m->base + info.entry_rva : 0;
    p->nmods++;
    rc = pe_map(file, len, p->mem + m->base, m->size, m->base, resolve_import, p);
    free(file);
    if (rc != PE_OK) { char b[40]; snprintf(b, sizeof b, "pe_map status %d", rc); return die(path, b); }
    return 0;
}

static int load_image(const char *name, const char *path) { return load_image_into(&procs[0], name, path); }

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

static const module *module_of(uint32_t a)
{
    const module *found = NULL;

    for (int pass = 0; pass < 2 && !found; pass++)
        for (int pi = 0; pi < nprocs && !found; pi++) {
            if ((pi == curproc) != (pass == 0)) continue;
            for (int i = 0; i < procs[pi].nmods; i++) {
                const module *m = &procs[pi].mods[i];

                if (a >= m->base && a < m->base + m->size) { found = m; break; }
            }
        }
    return found;
}

static const char *symbolize(uint32_t a, char *buf, size_t n)
{
    const module *m = module_of(a);
    const symbol *best = NULL;

    if (!m) {
        extern const module *view_of(uint32_t a);
        const module *v = view_of(a);

        if (v) { snprintf(buf, n, "%s+0x%x", strrchr(v->name, '/') ? strrchr(v->name, '/') + 1 : v->name, a - v->base); return buf; }
        snprintf(buf, n, "0x%08x", a);
        return buf;
    }
    if (strcasecmp(m->name, "ntdll.dll") == 0)
        for (size_t j = 0; j < K.nsyms; j++)
            if (K.syms[j].addr <= a && (!best || K.syms[j].addr > best->addr)) best = &K.syms[j];
    if (best) snprintf(buf, n, "%s!%s+0x%x", m->name, best->name, a - best->addr);
    else snprintf(buf, n, "%s+0x%x", m->name, a - m->base);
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

enum { OB_NONE, OB_DIR, OB_EVENT, OB_LINK, OB_PORT, OB_KEY, OB_FILE, OB_SECTION, OB_MUTANT, OB_SEMAPHORE, OB_THREAD, OB_IOPORT, OB_FACTORY, OB_PROCESS, OB_TOKEN, OB_OTHER };
#define MAX_OBJECTS 4096   // objects are never freed (a closed handle keeps its object): wininit + services used up 512
#define MAX_HANDLES 1024
#define HANDLE_BASE 0x100u

typedef struct { char name[128]; uint32_t type; uint8_t *data; uint32_t len; } ovval;   // a registry value written by the program

typedef struct {
    int type;
    char name[192];     // full path in the object namespace ("" for anonymous objects and open files)
    char target[192];   // symbolic link target; for a file the NT path it was opened with
    int signaled;
    uint32_t aux;       // key: offset in its hive
    int hv;             // key: which hive (HV_SYSTEM, HV_SOFTWARE)
    int fd, is_dir;     // file: host descriptor (-1 for the virtual devices)
    uint64_t pos;       // file position
    char host[512];     // file: host path
    uint64_t size;      // section: size in bytes
    int image;          // section: created from an executable image (SEC_IMAGE)
    uint8_t *shm;       // section: shared bytes of an anonymous section (backing for every view)
    uint32_t shm_len;
    ovval *ov;          // key: values added or replaced in memory, on top of the hive
    int nov;
    int auto_reset;     // event: synchronization event (releases one waiter and resets)
    ioq *q;             // completion port: queued packets
    int fac;            // worker factory: index in facs[]
} object;

static void wake_check(void);   // threads section: something was signaled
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
    memset(&objs[nobjs], 0, sizeof objs[nobjs]);
    objs[nobjs].fd = -1;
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

// The low two bits of a handle are tag bits the kernel ignores (ntdll sets them, for example, on file handles).
static int handle_slot(uint32_t h)
{
    uint32_t slot = ((h & ~3u) - HANDLE_BASE) / 4;

    return (h & ~3u) < HANDLE_BASE || slot >= MAX_HANDLES || !handle_obj[slot] ? -1 : (int)slot;
}

static object *ob_from_handle(uint32_t h)
{
    int slot = handle_slot(h);

    return slot < 0 ? NULL : &objs[handle_obj[slot] - 1];
}

static int thread_object_of(int i);
static int cur_thread(void);
static int process_of_handle(uint32_t h);   // defined with NtQueryInformationProcess: a process object or this process
static void process_terminate(int pi, uint32_t status);   // threads section: every thread of the process dies

static void ob_seed(void)
{
    // What exists before smss runs. smss creates \Windows, \RPC Control, \Sessions and the rest itself.
    // \KnownDlls is created by smss on a real system, but this ntdll refuses to start without it.
    static const char *dirs[] = { "\\", "\\KnownDlls", "\\Device", "\\KernelObjects", "\\ObjectTypes", "\\Driver", "\\GLOBAL??", "\\??", "\\Security" };

    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) ob_add(OB_DIR, dirs[i], NULL);
    ob_add(OB_LINK, "\\KnownDlls\\KnownDllPath", "C:\\Windows\\System32");
    ob_add(OB_LINK, "\\SystemRoot", "\\Device\\BootDevice\\Windows");
    objs[ob_add(OB_EVENT, "\\Device\\VolumesSafeForWriteAccess", NULL)].signaled = 1;
    // The kernel creates these notification events for lsass.exe and the services that wait on it (not signaled).
    ob_add(OB_EVENT, "\\Security\\LSA_AUTHENTICATION_INITIALIZED", NULL);
    ob_add(OB_EVENT, "\\Security\\LSA_RPC_SERVER_ACTIVE", NULL);
    ob_add(OB_EVENT, "\\Security\\SAM_SERVICE_STARTED", NULL);
}

// Read a UNICODE_STRING at `us` in `mem` as ASCII (the firmware's paths and command lines are ASCII).
static void ustr_read_mem(uint8_t *mem, uint32_t us, char *out, size_t n)
{
    out[0] = 0;
    if (!us || !in_guest(us, 8)) return;
    {
        uint32_t len = mem[us] | mem[us + 1] << 8, buf = in_guest(us + 4, 4) ? (uint32_t)(mem[us + 4] | mem[us + 5] << 8 | mem[us + 6] << 16 | (uint32_t)mem[us + 7] << 24) : 0;
        uint32_t j = 0;

        for (; j * 2 + 1 < len && j + 1 < n && in_guest(buf + j * 2, 2); j++) out[j] = (char)mem[buf + j * 2];
        out[j] = 0;
    }
}

// Read the ObjectName of an OBJECT_ATTRIBUTES (ARM32: Length, RootDirectory, ObjectName *, Attributes, ...) as ASCII.
static void ustr_read(uint32_t us, char *out, size_t n) { ustr_read_mem(K.cpu.mem, us, out, n); }

static void oa_name(uint32_t oa, char *out, size_t n) { ustr_read(in_guest(oa, 12) ? rd32(oa + 8) : 0, out, n); }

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
        const char *base = r->type == OB_FILE && r->target[0] ? r->target : r->name; // an open file or directory is named by its NT path

        snprintf(out, n, "%s%s%s", base, !strcmp(base, "\\") || name[0] == '\\' ? "" : "\\", name);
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
    if (o && st == STATUS_SUCCESS) {
        if (K.trace) fprintf(stderr, "  create event pid %#x tid %#x handle %#x object %d auto %u init %u\n",
                             rd32(K.cpu.tpidrurw + 0x20), rd32(K.cpu.tpidrurw + 0x24), h, (int)(o - objs), arg(3) == 1, arg(4) != 0);
        o->auto_reset = arg(3) == 1; o->signaled = arg(4) != 0;                          // EventType 1 = synchronization, then InitialState
    }
    return st;
}
// NtCreateDirectoryObject(handle *, access, OBJECT_ATTRIBUTES *): an existing name is a collision, as in the kernel.
static uint32_t sys_create_directory_object(kernel *k)
{
    char path[384];
    uint32_t st = oa_path(arg(2), path, sizeof path);

    (void)k;
    if (st) return st;
    if (ob_find(path) >= 0) {
        // OBJ_OPENIF (0x80) opens the existing directory and says so with STATUS_OBJECT_NAME_EXISTS, as the kernel does.
        if (in_guest(arg(2), 16) && (rd32(arg(2) + 12) & 0x80u) && objs[ob_find(path)].type == OB_DIR) {
            uint32_t r = put_handle(arg(0), ob_find(path));

            fprintf(stderr, "nt-boot: NtCreateDirectoryObject \"%s\" (exists, opened)\n", path);
            return r ? r : 0x40000000u;
        }
        fprintf(stderr, "nt-boot: NtCreateDirectoryObject \"%s\" (collision)\n", path);
        return 0xC0000035u; // STATUS_OBJECT_NAME_COLLISION
    }
    fprintf(stderr, "nt-boot: NtCreateDirectoryObject \"%s\"\n", path);
    return put_handle(arg(0), ob_add(OB_DIR, path, NULL));
}

// NtCreateSymbolicLinkObject(handle *, access, OBJECT_ATTRIBUTES *, UNICODE_STRING *target)
static uint32_t sys_create_symbolic_link_object(kernel *k)
{
    char path[384], target[192];
    uint32_t st = oa_path(arg(2), path, sizeof path);

    (void)k;
    if (st) return st;
    if (ob_find(path) >= 0) return 0xC0000035u;
    ustr_read(arg(3), target, sizeof target);
    fprintf(stderr, "nt-boot: NtCreateSymbolicLinkObject \"%s\" -> \"%s\"\n", path, target);
    return put_handle(arg(0), ob_add(OB_LINK, path, target));
}

static uint32_t sys_create_object(kernel *k) { (void)k; return ob_create(2, OB_OTHER, "NtCreate*"); }

// Trace aid (-t): print an ALPC message, collapsing a repeat of the previous line into a count.
static void alpc_dump(const char *what, uint32_t msg, uint32_t flags)
{
    static char last[512];
    static unsigned repeats;
    char line[512], *q = line;
    uint32_t tid = rd32(K.cpu.tpidrurw + 0x24), total = 0;

    if (!K.trace) return;
    if (msg && in_guest(msg, 0x18)) { // 32-bit PORT_MESSAGE: 0x18 bytes, then the data
        total = rd16(msg + 2);
        q += snprintf(q, 140, "%s tid %#x flags %#x: data %u total %u type %#x info %#x client %u.%u msgid %u view %#x data:",
                      what, tid, flags, rd16(msg), total, rd16(msg + 4), rd16(msg + 6),
                      rd32(msg + 8), rd32(msg + 12), rd32(msg + 0x10), rd32(msg + 0x14));
        for (uint32_t i = 0x18; i < total && i < 0x18 + 0x60 && in_guest(msg + i, 1); i++)
            q += snprintf(q, 5, " %02x", K.cpu.mem[msg + i]);
    } else {
        snprintf(line, sizeof line, "%s tid %#x flags %#x: no message", what, tid, flags);
    }
    if (!strcmp(line, last)) { repeats++; return; }
    if (repeats) fprintf(stderr, "nt-boot:   (previous ALPC line repeated %u more times)\n", repeats);
    repeats = 0;
    snprintf(last, sizeof last, "%s", line);
    fprintf(stderr, "nt-boot: ALPC %s\n", line);
}

// NtSetEvent / NtResetEvent / NtClearEvent (handle, previous state *)
static uint32_t event_state(unsigned set)
{
    object *o = ob_from_handle(arg(0));

    if (!o) return STATUS_INVALID_HANDLE;
    if (o->type != OB_EVENT) return 0xC0000024u;
    if (K.trace) fprintf(stderr, "  event state handle %#x object %d set %u\n", arg(0), (int)(o - objs), set);
    if (arg(1) && in_guest(arg(1), 4)) wr32(arg(1), (uint32_t)o->signaled);
    o->signaled = (int)set;
    if (set) wake_check();
    return STATUS_SUCCESS;
}
static uint32_t sys_set_event(kernel *k) { (void)k; return event_state(1); }
static uint32_t sys_reset_event(kernel *k) { (void)k; return event_state(0); }

// NtSetInformationObject(handle, class, buffer, length): class 4 (handle flags: inherit, protect from close) and
// class 5 (session information: the object becomes visible to the whole session) are accepted and need no state here.
static uint32_t sys_set_information_object(kernel *k)
{
    (void)k;
    if (!ob_from_handle(arg(0))) return STATUS_INVALID_HANDLE;
    if (arg(1) != 4 && arg(1) != 5) return STATUS_INVALID_INFO_CLASS;
    return STATUS_SUCCESS;
}

// NtQueryEvent(handle, class, buffer, length, return length *): class 0 EVENT_BASIC_INFORMATION {EventType (0 notification,
// 1 synchronization), EventState}.
static uint32_t sys_query_event(kernel *k)
{
    object *o = ob_from_handle(arg(0));
    uint32_t buf = arg(2), len = arg(3), ret = arg(4);

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    if (o->type != OB_EVENT) return 0xC0000024u;                        // STATUS_OBJECT_TYPE_MISMATCH
    if (arg(1) != 0) return STATUS_INVALID_INFO_CLASS;
    if (len < 8 || !in_guest(buf, 8)) return 0xC0000004u;               // STATUS_INFO_LENGTH_MISMATCH
    wr32(buf, o->auto_reset ? 1 : 0);
    wr32(buf + 4, o->signaled ? 1 : 0);
    if (ret && in_guest(ret, 4)) wr32(ret, 8);
    return STATUS_SUCCESS;
}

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
    int slot = handle_slot(arg(0));

    (void)k;
    if (slot < 0) return STATUS_INVALID_HANDLE;
    handle_obj[slot] = 0;
    return STATUS_SUCCESS;
}

// ---- registry ---------------------------------------------------------------------------------
// Read-only view of the SYSTEM and SOFTWARE hives from <dir>/config/ (extracted from the firmware), mounted at
// \Registry\Machine\System (CurrentControlSet pointing at the control set named by Select\Current) and
// \Registry\Machine\Software. Keys created by the program live in the object table with no hive behind them (empty);
// writes are accepted and dropped.

enum { HV_SYSTEM, HV_SOFTWARE, HV_SAM, HV_SECURITY, HV_COUNT };
static const char *const hive_file[HV_COUNT] = { "SYSTEM", "SOFTWARE", "SAM", "SECURITY" };
static const char *const hive_mount[HV_COUNT] = { "\\Registry\\Machine\\System", "\\Registry\\Machine\\Software", "\\Registry\\Machine\\SAM", "\\Registry\\Machine\\Security" };
static hive hives[HV_COUNT];
static int hive_state[HV_COUNT]; // 0 not tried, 1 loaded, -1 missing

static int reg_hive_ready(int hv)
{
    char path[512];
    size_t len;
    uint8_t *b;

    if (hive_state[hv]) return hive_state[hv] > 0;
    hive_state[hv] = -1;
    snprintf(path, sizeof path, "%s/config/%s", K.dir, hive_file[hv]);
    if (!(b = slurp(path, &len))) { fprintf(stderr, "nt-boot: warning: config/%s not found next to ntdll.dll, that part of the registry is empty\n", hive_file[hv]); return 0; }
    if (hive_open(&hives[hv], b, len)) { fprintf(stderr, "nt-boot: warning: config/%s is not a registry hive\n", hive_file[hv]); free(b); return 0; }
    hive_state[hv] = 1;
    return 1;
}

// Offset of the key at `path` (absolute, under one of the mounts) in its hive, 0 when it does not exist; *hv is the hive.
static uint32_t reg_find(const char *path, int *hv)
{
    char comp[256];
    uint32_t key;
    const char *p;
    int h;

    for (h = 0; h < HV_COUNT; h++) {
        size_t ml = strlen(hive_mount[h]);

        if (!strncasecmp(path, hive_mount[h], ml) && (!path[ml] || path[ml] == '\\')) break;
    }
    if (h == HV_COUNT || !reg_hive_ready(h)) return 0;
    *hv = h;
    key = hive_root(&hives[h]);
    for (p = path + strlen(hive_mount[h]); *p;) {
        size_t n;

        while (*p == '\\') p++;
        if (!*p) break;
        for (n = 0; p[n] && p[n] != '\\' && n + 1 < sizeof comp; n++) comp[n] = p[n];
        comp[n] = 0;
        p += n;
        if (h == HV_SYSTEM && key == hive_root(&hives[h]) && !strcasecmp(comp, "CurrentControlSet")) {
            hive_value v;
            uint32_t sel = hive_find_subkey(&hives[h], key, "Select"), cur = 1;

            if (sel && hive_find_value(&hives[h], sel, "Current", &v) == 0 && v.data && v.len == 4)
                cur = (uint32_t)v.data[0] | (uint32_t)v.data[1] << 8 | (uint32_t)v.data[2] << 16 | (uint32_t)v.data[3] << 24;
            snprintf(comp, sizeof comp, "ControlSet%03u", cur);
        }
        if (!(key = hive_find_subkey(&hives[h], key, comp))) return 0;
    }
    return key;
}

static uint32_t reg_object(const char *path, uint32_t key, int hv, int *created)
{
    int o = ob_find(path);

    *created = 0;
    if (o >= 0) return objs[o].type == OB_KEY ? (uint32_t)o + 1 : 0;
    if ((o = ob_add(OB_KEY, path, NULL)) < 0) return 0;
    objs[o].aux = key;
    objs[o].hv = hv;
    *created = 1;
    return (uint32_t)o + 1;
}

// ---- values and subkeys kept in memory: written by the program, or seeded where the kernel would build them ----

static ovval *ov_find(object *o, const char *name)
{
    for (int i = 0; i < o->nov; i++)
        if (!strcasecmp(o->ov[i].name, name)) return &o->ov[i];
    return NULL;
}

static void ov_set(object *o, const char *name, uint32_t type, const uint8_t *data, uint32_t len)
{
    ovval *v = ov_find(o, name);

    if (!v) {
        o->ov = realloc(o->ov, (size_t)(o->nov + 1) * sizeof *o->ov);
        v = &o->ov[o->nov++];
        memset(v, 0, sizeof *v);
        snprintf(v->name, sizeof v->name, "%s", name);
    }
    free(v->data);
    v->data = malloc(len ? len : 1);
    memcpy(v->data, data, len);
    v->type = type;
    v->len = len;
}

static void ov_set_str(object *o, const char *name, const char *text)
{
    uint8_t buf[512] = {0};
    size_t n = strlen(text);

    for (size_t i = 0; i < n && i < 250; i++) buf[2 * i] = (uint8_t)text[i];
    ov_set(o, name, 1, buf, (uint32_t)(2 * (n < 250 ? n : 250) + 2));
}

static void ov_set_dword(object *o, const char *name, uint32_t v)
{
    uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };

    ov_set(o, name, 4, b, 4);
}

static hive_value ov_as_value(const ovval *v)
{
    hive_value h = {0};

    snprintf(h.name, sizeof h.name, "%s", v->name);
    h.type = v->type;
    h.data = v->data;
    h.len = v->len;
    return h;
}

static int key_hive_values(const object *o)
{
    hive_key_info info = {0};

    if (o->aux && reg_hive_ready(o->hv) && hive_key_info_get(&hives[o->hv], o->aux, &info) == 0) return (int)info.values;
    return 0;
}

// Value `index` of a key: the hive's values first, then the in-memory ones the hive does not have.
static int key_value_at(const object *o, uint32_t index, hive_value *out)
{
    int nh = key_hive_values(o);
    hive_value tmp;

    if ((int)index < nh) {
        if (hive_value_at(&hives[o->hv], o->aux, index, out) != 0) return -1;
        for (int i = 0; i < o->nov; i++)       // a value written by the program shadows the hive's
            if (!strcasecmp(o->ov[i].name, out->name)) { *out = ov_as_value(&o->ov[i]); break; }
        return 0;
    }
    index -= (uint32_t)nh;
    for (int i = 0; i < o->nov; i++) {
        if (nh && o->aux && hive_find_value(&hives[o->hv], o->aux, o->ov[i].name, &tmp) == 0) continue;
        if (index-- == 0) { *out = ov_as_value(&o->ov[i]); return 0; }
    }
    return -1;
}

static int key_find_value(const object *o, const char *name, hive_value *out)
{
    ovval *v = ov_find((object *)o, name);

    if (v) { *out = ov_as_value(v); return 0; }
    return o->aux && reg_hive_ready(o->hv) && hive_find_value(&hives[o->hv], o->aux, name, out) == 0 ? 0 : -1;
}

// Keys created in memory (no hive behind them) directly below `parent`.
static int key_overlay_child(const object *parent, uint32_t index, char *name, size_t n)
{
    size_t pl = strlen(parent->name);

    for (int i = 0; i < nobjs; i++) {
        const object *c = &objs[i];

        if (c->type != OB_KEY || c->aux || c == parent || strncasecmp(c->name, parent->name, pl) != 0 || c->name[pl] != '\\' || strchr(c->name + pl + 1, '\\'))
            continue;
        if (index-- == 0) { snprintf(name, n, "%s", c->name + pl + 1); return 0; }
    }
    return -1;
}

static uint32_t key_overlay_children(const object *parent)
{
    char name[8];
    uint32_t n = 0;

    while (key_overlay_child(parent, n, name, sizeof name) == 0) n++;
    return n;
}

static uint32_t sys_open_key(kernel *k)
{
    char path[384];
    uint32_t st = oa_path(arg(2), path, sizeof path), key, o;
    int created, hv = 0;

    (void)k;
    if (st) return st;
    key = reg_find(path, &hv);
    if (!key && ob_find(path) < 0) {
        if (K.trace || strncasecmp(path, "\\Registry\\Machine\\System", 24) != 0)
            fprintf(stderr, "nt-boot: NtOpenKey \"%s\" (not found)\n", path);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    o = reg_object(path, key, hv, &created);
    return o ? put_handle(arg(0), (int)o - 1) : STATUS_OBJECT_NAME_NOT_FOUND;
}

// NtCreateKey(handle *, access, OBJECT_ATTRIBUTES *, title index, class *, options, disposition *)
static uint32_t sys_create_key(kernel *k)
{
    char path[384];
    uint32_t st = oa_path(arg(2), path, sizeof path), key, o, disp = 1;
    int created, hv = 0;

    (void)k;
    if (st) return st;
    key = reg_find(path, &hv);
    o = reg_object(path, key, hv, &created);
    if (!o) return 0xC000009Au;
    if (key || !created) disp = 2; // REG_OPENED_EXISTING_KEY
    else fprintf(stderr, "nt-boot: NtCreateKey \"%s\" (new, empty)\n", path);
    if (arg(6) && in_guest(arg(6), 4)) wr32(arg(6), disp);
    return put_handle(arg(0), (int)o - 1);
}

static object *key_from_handle(uint32_t h)
{
    object *o = ob_from_handle(h);

    return o && o->type == OB_KEY ? o : NULL;
}

// Copy `need` bytes of `buf` to the guest with the registry's overflow rules; `min` is the fixed header size.
static uint32_t reg_return(const uint8_t *buf, uint32_t need, uint32_t min, uint32_t out, uint32_t len, uint32_t ret)
{
    if (ret && in_guest(ret, 4)) wr32(ret, need);
    if (len < min) return 0xC0000023u;                   // STATUS_BUFFER_TOO_SMALL
    if (!in_guest(out, len < need ? len : need)) return STATUS_ACCESS_VIOLATION;
    memcpy(K.cpu.mem + out, buf, len < need ? len : need);
    return len < need ? 0x80000005u : STATUS_SUCCESS;     // STATUS_BUFFER_OVERFLOW
}

static void put_wide(uint8_t *dst, const char *s)
{
    for (size_t i = 0; s[i]; i++) { dst[2 * i] = (uint8_t)s[i]; dst[2 * i + 1] = 0; }
}

static void p32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

// Compose a KEY_VALUE_*_INFORMATION record for `v`.
static uint32_t reg_value_info(const hive_value *v, uint32_t cls, uint32_t out, uint32_t len, uint32_t ret)
{
    uint8_t buf[17000 + 600] = {0};
    uint32_t nlen = (uint32_t)strlen(v->name) * 2, dlen = v->data ? v->len : 0, need, min;

    if (dlen > 17000) dlen = 17000;
    switch (cls) {
    case 0: // KeyValueBasicInformation: TitleIndex, Type, NameLength, Name
        need = 12 + nlen; min = 12;
        p32(buf + 4, v->type); p32(buf + 8, nlen); put_wide(buf + 12, v->name);
        break;
    case 1: { // KeyValueFullInformation: TitleIndex, Type, DataOffset, DataLength, NameLength, Name, Data
        uint32_t doff = (20 + nlen + 3) & ~3u;

        need = doff + dlen; min = 20;
        p32(buf + 4, v->type); p32(buf + 8, doff); p32(buf + 12, dlen); p32(buf + 16, nlen); put_wide(buf + 20, v->name);
        if (dlen) memcpy(buf + doff, v->data, dlen);
        break;
    }
    case 2: // KeyValuePartialInformation: TitleIndex, Type, DataLength, Data
        need = 12 + dlen; min = 12;
        p32(buf + 4, v->type); p32(buf + 8, dlen);
        if (dlen) memcpy(buf + 12, v->data, dlen);
        break;
    case 4: // KeyValuePartialInformationAlign64: Type, DataLength, Data
        need = 8 + dlen; min = 8;
        p32(buf, v->type); p32(buf + 4, dlen);
        if (dlen) memcpy(buf + 8, v->data, dlen);
        break;
    default:
        fprintf(stderr, "nt-boot: registry value information class %u not handled\n", cls);
        return STATUS_INVALID_INFO_CLASS;
    }
    return reg_return(buf, need, min, out, len, ret);
}

// NtQueryValueKey(key, ValueName *, class, buffer, length, result length *)
static uint32_t sys_query_value_key(kernel *k)
{
    object *o = key_from_handle(arg(0));
    char name[256];
    hive_value v;

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    ustr_read(arg(1), name, sizeof name);
    if (key_find_value(o, name, &v) != 0) {
        if (K.trace) fprintf(stderr, "nt-boot: NtQueryValueKey \"%s\" value \"%s\" (not found)\n", o->name, name);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    return reg_value_info(&v, arg(2), arg(3), arg(4), arg(5));
}

// NtEnumerateValueKey(key, index, class, buffer, length, result length *)
static uint32_t sys_enumerate_value_key(kernel *k)
{
    object *o = key_from_handle(arg(0));
    hive_value v;

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    if (key_value_at(o, arg(1), &v) != 0) return 0x8000001Au; // STATUS_NO_MORE_ENTRIES
    if (K.trace) {
        fprintf(stderr, "nt-boot: NtEnumerateValueKey \"%s\" [%u] = \"%s\" type %u len %u\n", o->name, arg(1), v.name, v.type, v.len);
        if (v.data && v.len && v.len <= 600) {
            fprintf(stderr, "  data:");
            for (uint32_t q = 0; q < v.len; q++) {
                if (v.type == 1 || v.type == 2 || v.type == 7) {        // UTF-16 text
                    uint16_t w;
                    memcpy(&w, v.data + q, 2);
                    if (w >= 0x20 && w < 0x7f) fputc(w, stderr); else if (!w) fputc('|', stderr); else fputc('?', stderr);
                    q++;
                } else fputc(v.data[q] >= 0x20 && v.data[q] < 0x7f ? v.data[q] : '.', stderr);
            }
            fputc('\n', stderr);
        }
    }
    return reg_value_info(&v, arg(2), arg(3), arg(4), arg(5));
}

// KEY_BASIC_INFORMATION / KEY_NODE_INFORMATION for the key at `key`, named `name`.
static uint32_t reg_key_node(int hv, uint32_t key, const char *name, uint32_t cls, uint32_t out, uint32_t len, uint32_t ret)
{
    uint8_t buf[600] = {0};
    hive_key_info info = {0};
    uint32_t nlen = (uint32_t)strlen(name) * 2, need, min, hdr = cls == 0 ? 16 : 24;

    if (nlen > 512) nlen = 512;
    if (cls != 0 && cls != 1) { fprintf(stderr, "nt-boot: registry key information class %u not handled\n", cls); return STATUS_INVALID_INFO_CLASS; }
    if (key) hive_key_info_get(&hives[hv], key, &info);
    p32(buf, (uint32_t)info.last_write); p32(buf + 4, (uint32_t)(info.last_write >> 32));
    if (cls == 0) p32(buf + 12, nlen);
    else p32(buf + 20, nlen);
    put_wide(buf + hdr, name);
    need = hdr + nlen; min = hdr;
    return reg_return(buf, need, min, out, len, ret);
}

// NtEnumerateKey(key, index, class, buffer, length, result length *)
static uint32_t sys_enumerate_key(kernel *k)
{
    object *o = key_from_handle(arg(0));
    char name[256];
    uint32_t sub;
    hive_key_info info = {0};
    uint32_t nh = 0;

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;

    if (o->aux && reg_hive_ready(o->hv) && hive_key_info_get(&hives[o->hv], o->aux, &info) == 0) nh = info.subkeys;
    if (arg(1) < nh && (sub = hive_subkey(&hives[o->hv], o->aux, arg(1)))) {
        hive_key_name(&hives[o->hv], sub, name, sizeof name);
        return reg_key_node(o->hv, sub, name, arg(2), arg(3), arg(4), arg(5));
    }
    if (arg(1) >= nh && key_overlay_child(o, arg(1) - nh, name, sizeof name) == 0) return reg_key_node(0, 0, name, arg(2), arg(3), arg(4), arg(5));
    return 0x8000001Au; // STATUS_NO_MORE_ENTRIES
}

// NtQueryKey(key, class, buffer, length, result length *)
static uint32_t sys_query_key(kernel *k)
{
    object *o = key_from_handle(arg(0));
    uint32_t cls = arg(1);

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    if (cls == 0 || cls == 1) {
        const char *last = strrchr(o->name, '\\');

        return reg_key_node(o->hv, o->aux, last ? last + 1 : o->name, cls, arg(2), arg(3), arg(4));
    }
    if (cls == 2) { // KeyFullInformation
        uint8_t buf[48] = {0};
        hive_key_info info = {0};

        if (o->aux && reg_hive_ready(o->hv)) hive_key_info_get(&hives[o->hv], o->aux, &info);
        info.subkeys += key_overlay_children(o);
        for (int i = 0; i < o->nov; i++) {
            uint32_t nl = (uint32_t)strlen(o->ov[i].name) * 2;

            info.values += !(o->aux && reg_hive_ready(o->hv) && hive_find_value(&hives[o->hv], o->aux, o->ov[i].name, &(hive_value){0}) == 0);
            if (nl > info.max_value_name) info.max_value_name = nl;
            if (o->ov[i].len > info.max_value_data) info.max_value_data = o->ov[i].len;
        }
        p32(buf, (uint32_t)info.last_write); p32(buf + 4, (uint32_t)(info.last_write >> 32));
        p32(buf + 12, 44);
        p32(buf + 20, info.subkeys); p32(buf + 24, info.max_subkey_name); p32(buf + 32, info.values);
        p32(buf + 36, info.max_value_name); p32(buf + 40, info.max_value_data);
        return reg_return(buf, 44, 44, arg(2), arg(3), arg(4));
    }
    if (cls == 4) { // KeyCachedInformation: LastWriteTime, TitleIndex, SubKeys, MaxNameLen, Values, MaxValueNameLen, MaxValueDataLen, NameLength
        uint8_t buf[36] = {0};
        hive_key_info info = {0};

        if (o->aux && reg_hive_ready(o->hv)) hive_key_info_get(&hives[o->hv], o->aux, &info);
        info.subkeys += key_overlay_children(o);
        for (int i = 0; i < o->nov; i++) {
            uint32_t nl = (uint32_t)strlen(o->ov[i].name) * 2;

            info.values += !(o->aux && reg_hive_ready(o->hv) && hive_find_value(&hives[o->hv], o->aux, o->ov[i].name, &(hive_value){0}) == 0);
            if (nl > info.max_value_name) info.max_value_name = nl;
            if (o->ov[i].len > info.max_value_data) info.max_value_data = o->ov[i].len;
        }
        p32(buf, (uint32_t)info.last_write); p32(buf + 4, (uint32_t)(info.last_write >> 32));
        p32(buf + 12, info.subkeys); p32(buf + 16, info.max_subkey_name); p32(buf + 20, info.values);
        p32(buf + 24, info.max_value_name); p32(buf + 28, info.max_value_data);
        p32(buf + 32, (uint32_t)strlen(o->name) * 2);
        return reg_return(buf, 36, 36, arg(2), arg(3), arg(4));
    }
    if (cls == 3) { // KeyNameInformation: NameLength, Name
        uint8_t buf[800] = {0};
        uint32_t nlen = (uint32_t)strlen(o->name) * 2;

        if (nlen > 768) nlen = 768;
        p32(buf, nlen);
        put_wide(buf + 4, o->name);
        return reg_return(buf, 4 + nlen, 4, arg(2), arg(3), arg(4));
    }
    fprintf(stderr, "nt-boot: NtQueryKey class %u not handled\n", cls);
    return STATUS_INVALID_INFO_CLASS;
}


// Keys the kernel builds at boot from the hardware it finds (volatile: they are not in any hive).
static object *seed_key(const char *path)
{
    int o = ob_find(path);

    if (o < 0) o = ob_add(OB_KEY, path, NULL);
    return o < 0 ? NULL : &objs[o];
}

static void reg_seed(void)
{
    static const char *plain[] = { "\\Registry", "\\Registry\\Machine", "\\Registry\\User", "\\Registry\\Machine\\Hardware", "\\Registry\\Machine\\Hardware\\Description", "\\Registry\\Machine\\Hardware\\DeviceMap",
                                   "\\Registry\\Machine\\Hardware\\ResourceMap", "\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor" };
    object *o;

    for (size_t i = 0; i < sizeof plain / sizeof *plain; i++) seed_key(plain[i]);
    if ((o = seed_key("\\Registry\\Machine\\Hardware\\Description\\System"))) {
        ov_set_str(o, "Identifier", "ARM processor family");
        ov_set_dword(o, "Component Information", 0);
    }
    if ((o = seed_key("\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor\\0"))) {
        ov_set_str(o, "Identifier", "ARM Family 8 Model 1 Revision 0");
        ov_set_str(o, "ProcessorNameString", "ARM Cortex-A57");
        ov_set_str(o, "VendorIdentifier", "ARM");
        ov_set_dword(o, "~MHz", 1958);
        ov_set_dword(o, "FeatureSet", 0);
    }
}

// NtSetValueKey(key, ValueName *, title index, type, data, data size): kept in memory only, never written to the hive.
static uint32_t sys_set_value_key(kernel *k)
{
    object *o = key_from_handle(arg(0));
    char name[256];
    uint32_t len = arg(5);

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    if (len > 65536 || (len && !in_guest(arg(4), len))) return STATUS_ACCESS_VIOLATION;
    ustr_read(arg(1), name, sizeof name);
    ov_set(o, name, arg(3), K.cpu.mem + arg(4), len);
    return STATUS_SUCCESS;
}

// NtDeleteValueKey / NtFlushKey: accepted.
static uint32_t sys_registry_write(kernel *k)
{
    object *o = key_from_handle(arg(0));

    (void)k;
    return o ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
}

// Files. Names under \Device\NamedPipe and \Device\Mailslot are virtual (they exist only in the object table). Paths on
// the C: drive map to files under the firmware folder (see hostfs.h); they are read-only, and creating or overwriting
// one is denied. Any other device name is logged and answered with not found.
static int is_virtual_device_path(const char *path)
{
    static const char pipe[] = "\\Device\\NamedPipe", slot[] = "\\Device\\Mailslot";

    static const char condrv[] = "\\Device\\ConDrv";

    if (!strcasecmp(path, "\\Device\\CNG") || !strcasecmp(path, "\\Device\\KsecDD")) return 1; // kernel crypto driver: bcryptprimitives opens it in DllMain
    return !strncasecmp(path, pipe, sizeof pipe - 1) || !strncasecmp(path, slot, sizeof slot - 1) ||
           !strncasecmp(path, condrv, sizeof condrv - 1); // console driver: a handle with no behind it (conkbd opens \Device\ConDrv\Broker)
}

// IO_STATUS_BLOCK: Status, Information
static void put_iosb(uint32_t iosb, uint32_t status, uint32_t info)
{
    if (iosb && in_guest(iosb, 8)) { wr32(iosb, status); wr32(iosb + 4, info); }
}

static void wr64(uint32_t a, uint64_t v);

static uint64_t filetime_of(time_t t) { return ((uint64_t)t + 11644473600ull) * 10000000ull; }

// Open (or, for the virtual devices, create) the file `path`. `disposition` is FILE_OPEN 1, FILE_CREATE 2, FILE_OPEN_IF 3, ...
static uint32_t file_open(const char *path, uint32_t disposition, uint32_t options, uint32_t access, uint32_t ph, uint32_t iosb)
{
    char host[1024];
    int is_dir = 0, r = hostfs_resolve(K.dir, path, host, sizeof host, &is_dir), o;
    uint32_t st;

    if (r == -2) { // not a drive path: only the virtual devices exist
        size_t n = strlen(path);
        char trimmed[384];

        snprintf(trimmed, sizeof trimmed, "%s", path);
        if (n > 1 && trimmed[n - 1] == '\\') trimmed[n - 1] = 0;
        if (!is_virtual_device_path(trimmed)) {
            fprintf(stderr, "nt-boot: file \"%s\" access=%#x disposition=%u options=%#x (not found)\n", path, access, disposition, options);
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        o = ob_find(trimmed);
        if (o >= 0 && disposition == 2) return 0xC0000035u;                       // STATUS_OBJECT_NAME_COLLISION
        if (o < 0 && (disposition == 1 || disposition == 4) && strncasecmp(trimmed, "\\Device\\ConDrv", 14) && strcasecmp(trimmed, "\\Device\\CNG") && strcasecmp(trimmed, "\\Device\\KsecDD")) {
            if (strcasecmp(trimmed, "\\Device\\NamedPipe") && strcasecmp(trimmed, "\\Device\\Mailslot")) return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if (o < 0) { fprintf(stderr, "nt-boot: file \"%s\" (virtual)\n", trimmed); o = ob_add(OB_FILE, trimmed, NULL); }
        if (o < 0 || (st = put_handle(ph, o))) return o < 0 ? 0xC000009Au : st;
        objs[o].fd = -1;
        put_iosb(iosb, STATUS_SUCCESS, 1);
        return STATUS_SUCCESS;
    }
    if (r == -1) {
        fprintf(stderr, "nt-boot: file \"%s\" access=%#x disposition=%u options=%#x (%s)\n", path, access, disposition, options,
                disposition == 1 || disposition == 4 ? "not found" : "creating files is not supported");
        return disposition == 1 || disposition == 4 ? STATUS_OBJECT_NAME_NOT_FOUND : 0xC0000022u; // STATUS_ACCESS_DENIED
    }
    if (disposition == 2) return 0xC0000035u;
    if (disposition == 0 || disposition == 4 || disposition == 5) return 0xC0000022u; // would overwrite a firmware file
    if ((options & 1) && !is_dir) return 0xC0000103u;      // FILE_DIRECTORY_FILE: STATUS_NOT_A_DIRECTORY
    if ((options & 0x40) && is_dir) return 0xC00000BAu;    // FILE_NON_DIRECTORY_FILE: STATUS_FILE_IS_A_DIRECTORY
    o = ob_add(OB_FILE, "", path);
    if (o < 0 || (st = put_handle(ph, o))) return o < 0 ? 0xC000009Au : st;
    objs[o].is_dir = is_dir;
    objs[o].fd = open(host, O_RDONLY);
    snprintf(objs[o].host, sizeof objs[o].host, "%s", host);
    put_iosb(iosb, STATUS_SUCCESS, 1);
    return STATUS_SUCCESS;
}

// NtCreateFile(handle *, access, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, allocation size *, attributes, share, disposition, options, ...)
static uint32_t sys_create_file(kernel *k)
{
    char path[384];
    uint32_t st = oa_path(arg(2), path, sizeof path);

    (void)k;
    return st ? st : file_open(path, arg(7), arg(8), arg(1), arg(0), arg(3));
}

// NtOpenFile(handle *, access, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, share, options)
static uint32_t sys_open_file(kernel *k)
{
    char path[384];
    uint32_t st = oa_path(arg(2), path, sizeof path);

    (void)k;
    if (st) fprintf(stderr, "nt-boot: NtOpenFile: object name not readable (status %#x, ObjectAttributes %#x, root %#x)\n", st, arg(2), in_guest(arg(2), 12) ? rd32(arg(2) + 4) : 0);
    return st ? st : file_open(path, 1, arg(5), arg(1), arg(0), arg(3));
}

// FILE_BASIC_INFORMATION (40 bytes) or FILE_NETWORK_OPEN_INFORMATION (56 bytes) of a host file.
static void put_file_times(uint32_t buf, const struct stat *st, int network_open)
{
    uint64_t ct = filetime_of(st->st_ctime), at = filetime_of(st->st_atime), wt = filetime_of(st->st_mtime);
    uint32_t attr = S_ISDIR(st->st_mode) ? 0x10 : 0x80;

    wr64(buf, ct); wr64(buf + 8, at); wr64(buf + 16, wt); wr64(buf + 24, wt);
    if (network_open) {
        wr64(buf + 32, ((uint64_t)st->st_size + 4095) & ~4095ull);
        wr64(buf + 40, (uint64_t)st->st_size);
        wr32(buf + 48, attr);
        wr32(buf + 52, 0);
    } else {
        wr32(buf + 32, attr);
        wr32(buf + 36, 0);
    }
}

static uint32_t query_attributes(int network_open)
{
    char path[384], host[1024];
    uint32_t st = oa_path(arg(0), path, sizeof path), buf = arg(1), need = network_open ? 56 : 40;
    int is_dir, r;
    struct stat sb;

    if (st) return st;
    if (!in_guest(buf, need)) return STATUS_ACCESS_VIOLATION;
    r = hostfs_resolve(K.dir, path, host, sizeof host, &is_dir);
    if (r == 0 && stat(host, &sb) == 0) { put_file_times(buf, &sb, network_open); return STATUS_SUCCESS; }
    if (K.trace) fprintf(stderr, "nt-boot: query attributes \"%s\" (not found)\n", path);
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

static uint32_t sys_query_attributes_file(kernel *k) { (void)k; return query_attributes(0); }
static uint32_t sys_query_full_attributes_file(kernel *k) { (void)k; return query_attributes(1); }

static object *file_from_handle(uint32_t h)
{
    object *o = ob_from_handle(h);

    return o && o->type == OB_FILE ? o : NULL;
}

// NtQueryInformationFile(handle, IO_STATUS_BLOCK *, buffer, length, class)
static uint32_t sys_query_information_file(kernel *k)
{
    object *o = file_from_handle(arg(0));
    uint32_t buf = arg(2), len = arg(3), cls = arg(4), need;
    struct stat sb;

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    if (o->fd < 0 || fstat(o->fd, &sb) != 0) { memset(&sb, 0, sizeof sb); sb.st_mode = S_IFDIR; }
    switch (cls) {
    case 4: // FileBasicInformation
        need = 40;
        if (len < need || !in_guest(buf, need)) return 0xC0000004u;
        put_file_times(buf, &sb, 0);
        break;
    case 5: // FileStandardInformation: AllocationSize, EndOfFile, NumberOfLinks, DeletePending, Directory
        need = 24;
        if (len < need || !in_guest(buf, need)) return 0xC0000004u;
        wr64(buf, ((uint64_t)sb.st_size + 4095) & ~4095ull);
        wr64(buf + 8, (uint64_t)sb.st_size);
        wr32(buf + 16, 1);
        wr32(buf + 20, S_ISDIR(sb.st_mode) ? 0x100 : 0);
        break;
    case 14: // FilePositionInformation
        need = 8;
        if (len < need || !in_guest(buf, need)) return 0xC0000004u;
        wr64(buf, o->pos);
        break;
    default:
        fprintf(stderr, "nt-boot: NtQueryInformationFile class %u not handled\n", cls);
        return STATUS_INVALID_INFO_CLASS;
    }
    put_iosb(arg(1), STATUS_SUCCESS, need);
    return STATUS_SUCCESS;
}

// NtSetInformationFile(handle, IO_STATUS_BLOCK *, buffer, length, class): only the file position is kept.
static uint32_t sys_set_information_file(kernel *k)
{
    object *o = file_from_handle(arg(0));

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    if (arg(4) == 14 && arg(3) >= 8 && in_guest(arg(2), 8)) o->pos = (uint64_t)rd32(arg(2)) | (uint64_t)rd32(arg(2) + 4) << 32;
    else if (arg(4) != 14) fprintf(stderr, "nt-boot: NtSetInformationFile class %u ignored\n", arg(4));
    put_iosb(arg(1), STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

// NtQueryVolumeInformationFile(handle, IO_STATUS_BLOCK *, buffer, length, class): every drive path is one NTFS disk volume.
static uint32_t sys_query_volume_information_file(kernel *k)
{
    object *o = file_from_handle(arg(0));
    uint32_t buf = arg(2), len = arg(3), cls = arg(4), need;
    int pipe = o && o->fd < 0 && !strncasecmp(o->name, "\\Device\\NamedPipe", 17);

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    switch (cls) {
    case 1: // FileFsVolumeInformation: creation time, serial number, label length, supports objects, label
        need = 18 + 2 * 3;
        if (len < need || !in_guest(buf, need)) return 0xC0000004u;
        memset(K.cpu.mem + buf, 0, need);
        wr32(buf + 8, 0x4e57a9c3); wr32(buf + 12, 6); K.cpu.mem[buf + 16] = 1;
        put_wide(K.cpu.mem + buf + 18, "MainOS");
        break;
    case 3: // FileFsSizeInformation
        need = 24;
        if (len < need || !in_guest(buf, need)) return 0xC0000004u;
        wr64(buf, 0x400000); wr64(buf + 8, 0x200000); wr32(buf + 16, 8); wr32(buf + 20, 512);
        break;
    case 4: // FileFsDeviceInformation: DeviceType (FILE_DEVICE_DISK 7, FILE_DEVICE_NAMED_PIPE 0x11), Characteristics
        need = 8;
        if (len < need || !in_guest(buf, need)) return 0xC0000004u;
        wr32(buf, pipe ? 0x11 : 7); wr32(buf + 4, pipe ? 0 : 0x20);
        break;
    case 5: // FileFsAttributeInformation: attributes, maximum component length, name length, name
        need = 12 + 8;
        if (len < need || !in_guest(buf, need)) return 0xC0000004u;
        wr32(buf, 0x00cf0007); wr32(buf + 4, 255); wr32(buf + 8, 8);
        put_wide(K.cpu.mem + buf + 12, "NTFS");
        break;
    default:
        fprintf(stderr, "nt-boot: NtQueryVolumeInformationFile class %u not handled\n", cls);
        return STATUS_INVALID_INFO_CLASS;
    }
    put_iosb(arg(1), STATUS_SUCCESS, need);
    return STATUS_SUCCESS;
}

// NtReadFile(handle, event, apc routine, apc context, IO_STATUS_BLOCK *, buffer, length, byte offset *, key *)
static uint32_t sys_read_file(kernel *k)
{
    object *o = file_from_handle(arg(0));
    uint32_t buf = arg(5), len = arg(6), off = arg(7);
    uint64_t at;
    ssize_t n;

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    if (o->fd < 0 || o->is_dir) return 0xC00000BAu;
    if (!in_guest(buf, len)) return STATUS_ACCESS_VIOLATION;
    at = off && in_guest(off, 8) ? (uint64_t)rd32(off) | (uint64_t)rd32(off + 4) << 32 : o->pos;
    n = pread(o->fd, K.cpu.mem + buf, len, (off_t)at);
    if (n < 0) return 0xC0000185u; // STATUS_IO_DEVICE_ERROR
    if (n == 0 && len) { put_iosb(arg(4), 0xC0000011u, 0); return 0xC0000011u; } // STATUS_END_OF_FILE
    o->pos = at + (uint64_t)n;
    put_iosb(arg(4), STATUS_SUCCESS, (uint32_t)n);
    return STATUS_SUCCESS;
}

// ---- sections -----------------------------------------------------------------------------------
// A section is anonymous memory or a data view of a file. Image sections (SEC_IMAGE) are not mapped yet.
// Guest memory is per process, so an anonymous section keeps one host backing and each mapping is a view
// of it: at every context switch the outgoing process's writes are rolled into the backing and the
// incoming process's views are refreshed from it. That is what lets the session smss hand parameters to
// the child smss through a shared section, as Windows does.

static uint32_t proc_alloc(process *p, uint32_t size)
{
    uint32_t base = (p->heap_next + 0xffff) & ~0xffffu;

    size = (size + 0xfff) & ~0xfffu;
    if (base + size > HEAP_END || base + size < base) return 0;
    p->heap_next = base + size;
    return base;
}

static uint32_t guest_alloc(uint32_t size) { return proc_alloc(curp(), size); }

// One view of an anonymous section: process, guest base, and how much of the section it covers.
typedef struct { int sec, proc; uint32_t base, size; } sview;
#define MAX_SVIEWS 32
static sview sviews[MAX_SVIEWS];
static int nsviews;

static void shm_view_add(int sec, int proc, uint32_t base, uint32_t size)
{
    for (int i = 0; i < nsviews; i++)
        if (sviews[i].sec == sec && sviews[i].proc == proc && sviews[i].base == base) { sviews[i].size = size; return; }
    if (nsviews < MAX_SVIEWS) sviews[nsviews++] = (sview){ sec, proc, base, size };
}

static void shm_forget(int proc)
{
    for (int i = 0; i < nsviews; )
        if (sviews[i].proc == proc) sviews[i] = sviews[--nsviews]; else i++;
}

static uint32_t view_bytes(const sview *v)
{
    return v->size < objs[v->sec].shm_len ? v->size : objs[v->sec].shm_len;
}

static void shm_sync_out(int proc)   // process memory -> section backing
{
    for (int i = 0; i < nsviews; i++) {
        object *o = &objs[sviews[i].sec];

        if (sviews[i].proc != proc || !o->shm || !procs[proc].mem || !in_guest(sviews[i].base, view_bytes(&sviews[i]))) continue;
        memcpy(o->shm, procs[proc].mem + sviews[i].base, view_bytes(&sviews[i]));
    }
}

static void shm_sync_in(int proc)    // section backing -> process memory
{
    for (int i = 0; i < nsviews; i++) {
        object *o = &objs[sviews[i].sec];

        if (sviews[i].proc != proc || !o->shm || !procs[proc].mem || !in_guest(sviews[i].base, view_bytes(&sviews[i]))) continue;
        memcpy(procs[proc].mem + sviews[i].base, o->shm, view_bytes(&sviews[i]));
    }
}

// Map an anonymous section by value: give this process a view of the shared backing. The bytes of every other
// live view are folded into the backing first, so a parameter block written by the creator arrives intact.
// Map the shared backing of section `o` into process `pi` (not necessarily the running one); returns the base, 0 on failure.
static uint32_t map_shared_into(int pi, object *o, uint32_t size)
{
    uint32_t base;
    process *p = &procs[pi];

    if (!o->shm) {
        o->shm_len = (uint32_t)o->size;
        if (o->shm_len < size) o->shm_len = size;
        if (!(o->shm = calloc(1, o->shm_len))) return 0;
    }
    for (int q = 0; q < nprocs; q++) shm_sync_out(q);
    if (!(base = proc_alloc(p, size))) return 0;
    memcpy(p->mem + base, o->shm, size < o->shm_len ? size : o->shm_len);
    shm_view_add((int)(o - objs), pi, base, size);
    return base;
}

static uint32_t map_shared_section(object *o, uint32_t pbase, uint32_t pview, uint32_t size)
{
    uint32_t base, sec = (uint32_t)(o - objs);

    if (!o->shm) {
        o->shm_len = (uint32_t)o->size;
        if (o->shm_len < size) o->shm_len = size;
        if (!(o->shm = calloc(1, o->shm_len))) return 0xC0000017u;
    }
    for (int p = 0; p < nprocs; p++) shm_sync_out(p);
    if (!(base = guest_alloc(size))) return 0xC0000017u;   // STATUS_NO_MEMORY
    memcpy(K.cpu.mem + base, o->shm, size < o->shm_len ? size : o->shm_len);
    shm_view_add((int)sec, curproc, base, size);
    wr32(pbase, base);
    wr32(pview, (size + 0xfff) & ~0xfffu);
    if (K.trace) fprintf(stderr, "nt-boot: map section object %d pid %#x base %#x size %u shared backing %u\n",
                         (int)sec, curp()->pid, base, size, o->shm_len);
    return STATUS_SUCCESS;
}

// NtCreateSection(handle *, access, OBJECT_ATTRIBUTES *, maximum size *, protection, attributes, file handle)
static uint32_t sys_create_section(kernel *k)
{
    uint32_t st = ob_create(2, OB_SECTION, "NtCreateSection"), h = in_guest(arg(0), 4) ? rd32(arg(0)) : 0, fh = arg(6);
    object *o = h ? ob_from_handle(h) : NULL, *f = fh ? file_from_handle(fh) : NULL;

    (void)k;
    if (!o || (st != STATUS_SUCCESS && st != 0x40000000u)) return st;
    if (st == 0x40000000u) return st;                       // an existing section: keep its size
    o->image = (arg(5) & 0x1000000u) != 0;                 // SEC_IMAGE
    o->size = arg(3) && in_guest(arg(3), 8) ? (uint64_t)rd32(arg(3)) | (uint64_t)rd32(arg(3) + 4) << 32 : 0;
    if (f) {
        struct stat sb;

        if (!o->size && f->fd >= 0 && fstat(f->fd, &sb) == 0) o->size = (uint64_t)sb.st_size;
        snprintf(o->host, sizeof o->host, "%s", f->host);
    }
    if (o->image) fprintf(stderr, "nt-boot: NtCreateSection image of \"%s\" (file handle %#x)\n", f ? f->target : "(no file)", fh);
    else if (K.trace) fprintf(stderr, "nt-boot: create section object %d size %llu pid %#x file \"%s\"\n",
                              (int)(o - objs), (unsigned long long)o->size, curp()->pid, o->host);
    return STATUS_SUCCESS;
}

// NtQueryDirectoryObject(directory, buffer, length, return single entry, restart scan, context *, return length *):
// OBJECT_DIRECTORY_INFORMATION entries (Name, TypeName), a zero entry at the end, then the strings.
static const char *ob_type_name(int type)
{
    switch (type) {
    case OB_DIR: return "Directory";
    case OB_EVENT: return "Event";
    case OB_LINK: return "SymbolicLink";
    case OB_PORT: return "ALPC Port";
    case OB_FILE: return "File";
    case OB_SECTION: return "Section";
    case OB_MUTANT: return "Mutant";
    case OB_SEMAPHORE: return "Semaphore";
    case OB_THREAD: return "Thread";
    case OB_IOPORT: return "IoCompletion";
    case OB_FACTORY: return "TpWorkerFactory";
    case OB_PROCESS: return "Process";
    case OB_TOKEN: return "Token";
    default: return "Object";
    }
}

static int dir_child(const object *dir, uint32_t index, const object **out)
{
    size_t pl = strlen(dir->name);
    int root = !strcmp(dir->name, "\\");

    for (int i = 0; i < nobjs; i++) {
        const object *c = &objs[i];

        if (c->type == OB_KEY || !c->name[0] || c == dir || strncasecmp(c->name, dir->name, pl) != 0) continue;
        if (!root && c->name[pl] != '\\') continue;
        if (strchr(c->name + pl + (root ? 0 : 1), '\\') || !c->name[pl + (root ? 0 : 1)]) continue;
        if (index-- == 0) { *out = c; return 1; }
    }
    return 0;
}

static uint32_t sys_query_directory_object(kernel *k)
{
    object *d = ob_from_handle(arg(0));
    uint32_t buf = arg(1), len = arg(2), single = arg(3), restart = arg(4), pctx = arg(5), pret = arg(6), ctx, count = 0, strings, off;
    const object *c;
    struct { const object *o; } list[64];

    (void)k;
    if (!d || d->type != OB_DIR) return STATUS_INVALID_HANDLE;
    if (!in_guest(pctx, 4) || !in_guest(buf, len)) return STATUS_ACCESS_VIOLATION;
    ctx = restart ? 0 : rd32(pctx);
    while (count < 64 && dir_child(d, ctx + count, &c)) { list[count++].o = c; if (single) break; }
    if (!count) return 0x8000001Au; // STATUS_NO_MORE_ENTRIES
    // As many entries as fit: 16 bytes each, a terminator, then the strings (name and type, NUL terminated).
    for (uint32_t n = count; n > 0; n--) {
        uint32_t need = 16 * (n + 1);

        for (uint32_t i = 0; i < n; i++) {
            const char *nm = strrchr(list[i].o->name, '\\');

            need += (uint32_t)(strlen(nm ? nm + 1 : list[i].o->name) + strlen(ob_type_name(list[i].o->type)) + 2) * 2;
        }
        if (need > len) continue;
        memset(K.cpu.mem + buf, 0, 16 * (n + 1));
        strings = buf + 16 * (n + 1);
        off = buf;
        for (uint32_t i = 0; i < n; i++, off += 16) {
            const char *nm = strrchr(list[i].o->name, '\\'), *ty = ob_type_name(list[i].o->type);
            uint32_t nl, tl;

            nm = nm ? nm + 1 : list[i].o->name;
            nl = (uint32_t)strlen(nm) * 2; tl = (uint32_t)strlen(ty) * 2;
            wr16(off, (uint16_t)nl); wr16(off + 2, (uint16_t)(nl + 2)); wr32(off + 4, strings);
            put_wide(K.cpu.mem + strings, nm); strings += nl + 2;
            wr16(off + 8, (uint16_t)tl); wr16(off + 10, (uint16_t)(tl + 2)); wr32(off + 12, strings);
            put_wide(K.cpu.mem + strings, ty); strings += tl + 2;
        }
        wr32(pctx, ctx + n);
        if (pret && in_guest(pret, 4)) wr32(pret, strings - buf);
        return n < count || (!single && dir_child(d, ctx + n, &c)) ? 0x105u : STATUS_SUCCESS; // STATUS_MORE_ENTRIES
    }
    return 0xC0000023u; // STATUS_BUFFER_TOO_SMALL
}

// NtDuplicateObject(source process, source handle, target process, target handle *, access, attributes, options): this process only.
static uint32_t sys_duplicate_object(kernel *k)
{
    int slot = arg(1) == 0xffffffffu || arg(1) == 0xfffffffeu ? -2 : handle_slot(arg(1)), o;

    (void)k;
    if (slot == -2) {                                   // pseudo handles: -1 is the process, -2 the calling thread (as a real handle)
        int pi = process_of_handle(arg(0));

        o = arg(1) == 0xffffffffu ? (pi >= 0 ? procs[pi].obj : -1) : thread_object_of(cur_thread());
        if (o < 0) return STATUS_INVALID_HANDLE;
        if (arg(3)) {
            uint32_t st = put_handle(arg(3), o);

            if (st) return st;
        }
        return STATUS_SUCCESS;
    }
    if (slot < 0) return STATUS_INVALID_HANDLE;
    o = handle_obj[slot] - 1;
    if (arg(3)) {
        uint32_t st = put_handle(arg(3), o);

        if (st) return st;
    }
    if (arg(6) & 1) handle_obj[slot] = 0; // DUPLICATE_CLOSE_SOURCE
    return STATUS_SUCCESS;
}

static uint32_t sys_open_section(kernel *k) { (void)k; return ob_open(2, OB_SECTION, "NtOpenSection"); }

// A view of an image section: the file mapped like a loaded image at a fresh address. Imports are not resolved (a view is
// read, for example to verify a checksum, not run); the view is remembered so NtQueryVirtualMemory can describe it.
static int resolve_unbound(void *ctx, const char *dll, const char *name, uint16_t ordinal, uint32_t *addr)
{
    (void)ctx; (void)dll; (void)name; (void)ordinal; (void)addr;
    return PE_RESOLVE_KEEP;                                // the loader in the guest snaps the imports
}

#define MAX_VIEWS 128
static module views[MAX_VIEWS];
static int nviews;
const module *view_of(uint32_t a)
{
    for (int i = nviews - 1; i >= 0; i--)
        if (a >= views[i].base && a < views[i].base + views[i].size) return &views[i];
    return NULL;
}
static void fill_image_information(uint32_t at, const char *host);

// Is [base, base+size) free in the running process: inside guest memory and clear of its loaded modules and views?
static int range_free(uint32_t base, uint32_t size)
{
    const process *p = curp();

    if (!base || !in_guest(base, size)) return 0;
    // The NtAllocateVirtualMemory arena is handed out later, so a view inside it would be overwritten (and would
    // overwrite the process heap): only the space outside it is "free" for a fixed base.
    if (base < HEAP_END && base + size > HEAP_START) return 0;
    for (int i = 0; i < p->nmods; i++)
        if (base < p->mods[i].base + p->mods[i].size && p->mods[i].base < base + size) return 0;
    for (int i = 0; i < nviews; i++)
        if (base < views[i].base + views[i].size && views[i].base < base + size) return 0;
    return 1;
}

static uint32_t map_image_view(const object *o, uint32_t pbase, uint32_t pview)
{
    struct pe_info info;
    size_t len;
    uint8_t *file = slurp(o->host, &len);
    uint32_t base;
    int rc;

    if (!file) return 0xC0000128u;                          // STATUS_FILE_INVALID
    if (pe_probe(file, len, &info) != PE_OK) { free(file); return 0xC000007Bu; } // STATUS_INVALID_IMAGE_FORMAT
    // At the caller's base when it names one, else at the image's own base when that is free (the guest loader then
    // needs no relocation), else anywhere (pe_map relocates).
    base = rd32(pbase);
    if (!range_free(base, info.size_of_image)) base = range_free(info.image_base, info.size_of_image) ? info.image_base : 0;
    if (!base && !(base = guest_alloc(info.size_of_image))) { free(file); return 0xC0000017u; }
    rc = pe_map(file, len, K.cpu.mem + base, info.size_of_image, base, resolve_unbound, NULL);
    free(file);
    if (rc != PE_OK) { fprintf(stderr, "nt-boot: image view of \"%s\": pe_map status %d\n", o->host, rc); return 0xC000007Bu; }
    if (nviews < MAX_VIEWS) {
        snprintf(views[nviews].name, sizeof views[nviews].name, "%s", o->host);
        views[nviews].base = base; views[nviews].size = info.size_of_image; views[nviews].entry = 0;
        nviews++;
    }
    wr32(pbase, base);
    wr32(pview, (info.size_of_image + 0xfff) & ~0xfffu);
    return STATUS_SUCCESS;
}

// NtQuerySection(section, class, buffer, length, return length *): class 0 SectionBasicInformation (BaseAddress,
// AllocationAttributes, MaximumSize) and class 1 SectionImageInformation (what the loader reads for an image section).
static uint32_t sys_query_section(kernel *k)
{
    object *o = ob_from_handle(arg(0));
    uint32_t cls = arg(1), buf = arg(2), len = arg(3), ret = arg(4), need = cls == 1 ? 0x30 : 0x10;

    (void)k;
    if (!o || o->type != OB_SECTION) return STATUS_INVALID_HANDLE;
    if (cls != 0 && cls != 1) return STATUS_INVALID_INFO_CLASS;
    if (ret && in_guest(ret, 4)) wr32(ret, need);
    if (len < need || !in_guest(buf, need)) return 0xC0000004u;           // STATUS_INFO_LENGTH_MISMATCH
    if (cls == 1) {
        if (!o->image || !o->host[0]) return 0xC000007Bu;                // not an image section
        fill_image_information(buf, o->host);
        return STATUS_SUCCESS;
    }
    memset(K.cpu.mem + buf, 0, 0x10);
    wr32(buf + 4, o->image ? 0x1000000u : 0x8000000u);                    // SEC_IMAGE or SEC_COMMIT
    wr32(buf + 8, o->size);
    return STATUS_SUCCESS;
}

// NtMapViewOfSection(section, process, base *, zero bits, commit size, section offset *, view size *, inherit, allocation type, protection)
static uint32_t sys_map_view_of_section(kernel *k)
{
    object *o = ob_from_handle(arg(0)) && ob_from_handle(arg(0))->type == OB_SECTION ? ob_from_handle(arg(0)) : NULL;
    uint32_t pbase = arg(2), pview = arg(6), size, base;
    uint64_t off = arg(5) && in_guest(arg(5), 8) ? (uint64_t)rd32(arg(5)) | (uint64_t)rd32(arg(5) + 4) << 32 : 0;

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    if (!in_guest(pbase, 4) || !in_guest(pview, 4)) return STATUS_ACCESS_VIOLATION;
    if (o->image) return map_image_view(o, pbase, pview);
    size = rd32(pview) ? rd32(pview) : (uint32_t)(o->size > off ? o->size - off : 0);
    if (!size) return 0xC000000Du;                          // STATUS_INVALID_PARAMETER
    if (!o->host[0] && off == 0) return map_shared_section(o, pbase, pview, size);
    if (!(base = guest_alloc(size))) return 0xC0000017u;   // STATUS_NO_MEMORY
    if (o->host[0]) {
        int fd = open(o->host, O_RDONLY);

        if (fd >= 0) { ssize_t n = pread(fd, K.cpu.mem + base, size, (off_t)off); (void)n; close(fd); }
    }
    if (K.trace) {
        char bytes[3 * 25] = "", *q = bytes;

        for (uint32_t i = 0; i < 24 && i < size; i++) q += snprintf(q, 4, "%02x", K.cpu.mem[base + i]);
        fprintf(stderr, "nt-boot: map section object %d pid %#x base %#x size %u off %llu data %s\n",
                (int)(o - objs), curp()->pid, base, size, (unsigned long long)off, bytes);
    }
    wr32(pbase, base);
    wr32(pview, (size + 0xfff) & ~0xfffu);
    return STATUS_SUCCESS;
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

// ---- processes ---------------------------------------------------------------------------------
// NtCreateUserProcess gives a new process its own 2 GiB address space: ntdll.dll and the image are mapped
// afresh (the same preferred bases, so ntdll's code addresses stay valid), the caller's process parameters
// are rebuilt inside it, and the first thread starts in LdrInitializeThunk, suspended or ready.

static int thread_create(int pi, uint32_t start, uint32_t param, uint32_t stack_size, int suspended, int fac);  // threads section
static uint32_t thread_id_of(int i);      // threads section: the thread table is private there
static int thread_object_of(int i);
static void process_threads_forget(int pi);   // creation failed: release the threads pointed at that process

// Copy one UNICODE_STRING of the caller's parameters to the child at `dst_us`, characters at *cursor.
// Pointers are rebuilt, not rebased: the child gets its own copy of every string.
static int copy_param_string(process *p, uint32_t src_us, uint32_t dst_us, uint32_t *cursor)
{
    uint32_t len, buf;

    if (!in_guest(src_us, 8)) return -1;
    len = rd16(src_us);
    buf = rd32(src_us + 4);
    if (len && !in_guest(buf, len)) return -1;
    if (len + 2 > PARAMS + 0xf000 - *cursor) return -1;
    if (len) memcpy(p->mem + *cursor, K.cpu.mem + buf, len);
    mem_wr16(p->mem, *cursor + len, 0);
    mem_wr16(p->mem, dst_us, (uint16_t)len);
    mem_wr16(p->mem, dst_us + 2, (uint16_t)(len + 2));
    mem_wr32(p->mem, dst_us + 4, *cursor);
    *cursor += (len + 2 + 3) & ~3u;
    return 0;
}

// Length in bytes of an environment block (sequence of NUL terminated UTF-16 strings, ended by an empty one).
static uint32_t env_length(uint32_t env)
{
    for (uint32_t n = 0; n < 0x8000; n += 2) {
        if (!in_guest(env + n, 4)) return 0;
        if (!rd16(env + n) && !rd16(env + n + 2)) return n + 4;
    }
    return 0;
}

// Rebuild the caller's RTL_USER_PROCESS_PARAMETERS at the child's PARAMS address. Returns the block length,
// 0 when the source is not a plausible normalized block. Only the fields ntdll reads are copied.
static uint32_t copy_process_parameters(process *p, uint32_t src)
{
    static const uint16_t fields[] = { 0x24, 0x30, 0x38, 0x40, 0x70, 0x78, 0x80, 0x88 }; // UNICODE_STRINGs
    uint32_t cursor = PARAMS + 0x1000, flags, env, env_len;

    if (!in_guest(src, 0x90)) return 0;
    flags = rd32(src + 8);
    if (flags & 1) {                                       // normalized: the pointers are absolute, as we need
        uint8_t hdr[0x90];

        memcpy(hdr, K.cpu.mem + src, sizeof hdr);
        memset(p->mem + PARAMS, 0, 0x1000);
        memcpy(p->mem + PARAMS, hdr, sizeof hdr);
        for (size_t i = 0; i < sizeof fields / sizeof *fields; i++)
            if (copy_param_string(p, src + fields[i], PARAMS + fields[i], &cursor) != 0) return 0;
        env = rd32(src + 0x48);
        env_len = env ? env_length(env) : 0;
        if (env_len && env_len <= PARAMS + 0xf000 - cursor) {
            memcpy(p->mem + cursor, K.cpu.mem + env, env_len);
            mem_wr32(p->mem, PARAMS + 0x48, cursor);
            cursor += (env_len + 3) & ~3u;
        } else {
            mem_wr32(p->mem, PARAMS + 0x48, 0);
        }
        mem_wr32(p->mem, PARAMS + 0x08, flags | 1);
        mem_wr32(p->mem, PARAMS + 0x00, cursor - PARAMS);   // MaximumLength
        mem_wr32(p->mem, PARAMS + 0x04, cursor - PARAMS);   // Length
        return cursor - PARAMS;
    }
    return 0;
}

// Imports of an image mapped by NtCreateUserProcess: bind what is already loaded in the new process (ntdll.dll) and keep
// the rest as the file has them (hint/name RVAs; writing 0 hid the descriptor from the loader). The kernel does not resolve imports either; ntdll's loader loads the other DLLs
// (csrss.exe imports CSRSRV.dll, for one) through the file and section calls and snaps the import table itself.
static int resolve_import_lenient(void *ctx, const char *dll, const char *name, uint16_t ordinal, uint32_t *addr)
{
    process *p = ctx;
    module *m = find_module_in(p, dll);

    (void)ordinal;
    if (!m || !name || !(*addr = pe_export(p->mem + m->base, m->size, m->base, name))) return PE_RESOLVE_KEEP;
    return 0;
}

// Map a PE file into a process, at its preferred base, and record it as a module for import resolution.
static uint32_t map_image_into(process *p, const char *host, const char *name)
{
    struct pe_info info;
    size_t len;
    uint8_t *file = slurp(host, &len);
    module *m;
    int rc;

    if (!file) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (pe_probe(file, len, &info) != PE_OK) { free(file); return 0xC000007Bu; } // STATUS_INVALID_IMAGE_FORMAT
    if (!in_guest(info.image_base, info.size_of_image)) { free(file); return 0xC0000017u; }
    for (int i = 0; i < p->nmods; i++) {
        const module *o = &p->mods[i];

        if (info.image_base < o->base + o->size && o->base < info.image_base + info.size_of_image) {
            free(file);
            return 0xC0000018u;                            // STATUS_CONFLICTING_ADDRESSES
        }
    }
    m = &p->mods[p->nmods];
    snprintf(m->name, sizeof m->name, "%s", name);
    m->base = info.image_base;
    m->size = info.size_of_image;
    m->entry = info.entry_rva ? m->base + info.entry_rva : 0;
    p->nmods++;
    rc = pe_map(file, len, p->mem + m->base, m->size, m->base, resolve_import_lenient, p);
    free(file);
    return rc == PE_OK ? info.image_base : 0xC000007Bu;
}

// The image name from the attribute list (PS_ATTRIBUTE_IMAGE_NAME = 5): a UNICODE_STRING in principle,
// raw UTF-16 text in this ntdll's list. Accept both; return 0 when there is none.
static uint32_t attr_image_name(uint32_t al, char *out, size_t n)
{
    uint32_t total = al && in_guest(al, 4) ? rd32(al) : 0;

    out[0] = 0;
    for (uint32_t off = 4; off + 16 <= total && in_guest(al + off, 16); off += 16) {
        uint32_t attr = rd32(al + off), val = rd32(al + off + 8);
        uint32_t len, buf;

        if ((attr & 0xffff) != 5 || !in_guest(val, 8)) continue;
        len = rd16(val);
        buf = rd32(val + 4);
        if (len && len < 0x400 && in_guest(buf, len)) { ustr_read_mem(K.cpu.mem, val, out, n); return 1; }
        {   // the value points straight at the characters: take them up to the NUL
            uint32_t j = 0;

            while (j + 1 < n && in_guest(val + 2 * j, 2) && K.cpu.mem[val + 2 * j]) { out[j] = (char)K.cpu.mem[val + 2 * j]; j++; }
            out[j] = 0;
            if (j) return 1;
        }
    }
    return 0;
}

// SECTION_IMAGE_INFORMATION (32-bit, 0x30 bytes), the "image information" output attribute of NtCreateUserProcess. The
// caller (RtlCreateUserProcess) hands it on to the session manager, which refuses a new process whose SubSystemType is
// not one it knows (0 gave STATUS_NO_SUCH_PACKAGE). Filled from the PE headers.
static void fill_image_information(uint32_t at, const char *host)
{
    struct pe_info info;
    size_t len;
    uint8_t *file = slurp(host, &len);

    memset(K.cpu.mem + at, 0, 0x30);
    if (!file) return;
    if (pe_probe(file, len, &info) == PE_OK) {
        wr32(at + 0x00, info.entry_rva ? info.image_base + info.entry_rva : 0);       // TransferAddress
        wr32(at + 0x08, info.stack_reserve);                                          // MaximumStackSize
        wr32(at + 0x0c, info.stack_commit);                                           // CommittedStackSize
        wr32(at + 0x10, info.subsystem);                                              // SubSystemType
        wr32(at + 0x14, (uint32_t)info.subsys_major << 16 | info.subsys_minor);       // SubSystemVersion: minor, major
        wr32(at + 0x18, (uint32_t)info.os_minor << 16 | info.os_major);               // OperatingSystemVersion: major, minor
        wr16(at + 0x1c, info.characteristics);                                        // ImageCharacteristics
        wr16(at + 0x1e, info.dll_characteristics);                                    // DllCharacteristics
        wr16(at + 0x20, info.machine);                                                // Machine
        K.cpu.mem[at + 0x22] = 1;                                                     // ImageContainsCode
        wr32(at + 0x28, (uint32_t)len);                                               // ImageFileSize
        wr32(at + 0x2c, info.checksum);                                               // CheckSum
    }
    free(file);
}

// NtCreateUserProcess(ProcessHandle *, ThreadHandle *, process access, thread access, process OA, thread OA,
// process flags, thread flags, RTL_USER_PROCESS_PARAMETERS *, PS_CREATE_INFO *, PS_ATTRIBUTE_LIST *).
// -a also.exe: just before the session smss starts wininit.exe, start this program too (lsass.exe: wininit's compositor
// start-up asks LSA, and nothing else starts it yet). It gets the caller's process parameters and is not suspended.
static const char *also_program;
static int also_done;
static const char *force_host;
static uint32_t also_pid, also_tid, also_entry, also_ph, also_th, also_msgid;   // the -a process, as the SB message names it
static int also_ti = -1;

static uint32_t sys_create_user_process(kernel *k)
{
    uint32_t ph = arg(0), th = arg(1), params = arg(8), ci = arg(9), al = arg(10);
    char image[400], host[1024], attr_name[400];
    int is_dir = 0, pi, ti = -1;
    process *p;
    uint32_t st = STATUS_SUCCESS, image_base, plen = 0;

    (void)k;
    if (!in_guest(ph, 4) || !in_guest(th, 4)) return STATUS_ACCESS_VIOLATION;
    if (!in_guest(ci, 8) || rd32(ci) < 8) return 0xC000000Du;              // STATUS_INVALID_PARAMETER
    if (rd32(ci + 4) != 0) return 0xC000000Du;                             // State must be PsCreateInitialState

    image[0] = 0;
    if (params && in_guest(params, 0x90)) ustr_read_mem(K.cpu.mem, params + 0x38, image, sizeof image);
    if (force_host) {
        snprintf(host, sizeof host, "%s", force_host);
        snprintf(image, sizeof image, "%s", force_host);
    } else if (!image[0] || hostfs_resolve(K.dir, image, host, sizeof host, &is_dir) != 0 || is_dir) {
        if (!attr_image_name(al, attr_name, sizeof attr_name)) {
            fprintf(stderr, "nt-boot: NtCreateUserProcess image \"%s\" not found\n", image);
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        snprintf(image, sizeof image, "%s", attr_name);
        if (hostfs_resolve(K.dir, image, host, sizeof host, &is_dir) != 0 || is_dir) {
            fprintf(stderr, "nt-boot: NtCreateUserProcess image \"%s\" not found\n", image);
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    }
    if (also_program && !also_done && !force_host && strcasecmp(strrchr(host, '/') ? strrchr(host, '/') + 1 : host, "wininit.exe") == 0) {
        char ah[1024];
        int dir = 0;

        char nt[512];

        also_done = 1;
        snprintf(nt, sizeof nt, "\\??\\C:\\Windows\\System32\\%s", also_program);
        if (hostfs_resolve(K.dir, nt, ah, sizeof ah, &dir) == 0 && !dir) {
            uint32_t r;

            force_host = ah;
            r = sys_create_user_process(k);
            force_host = NULL;
            fprintf(stderr, "nt-boot: -a \"%s\" started first: status %#x\n", also_program, r);
        } else {
            fprintf(stderr, "nt-boot: -a \"%s\" not found in the folder\n", also_program);
        }
    }
    for (pi = 1; pi < nprocs; pi++) if (!procs[pi].mem) break;             // reuse a dead process slot
    if (pi == nprocs) {
        if (nprocs == MAX_PROC) return 0xC000009Au;                        // STATUS_INSUFFICIENT_RESOURCES
        pi = nprocs++;
    }
    p = &procs[pi];
    memset(p, 0, sizeof *p);
    p->creator = procs[curproc].pid;
    shm_forget(pi);                     // views of a previous occupant of this slot no longer exist
    p->mem = mmap(NULL, GUEST_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    if (p->mem == MAP_FAILED) { p->mem = NULL; return 0xC0000017u; }
    p->heap_next = HEAP_START;
    p->pid = next_tid;
    next_tid += 4;
    p->obj = -1;

    // ntdll first: the image's imports resolve against it, and the loader finds it listed already.
    {
        char ntpath[512];

        snprintf(ntpath, sizeof ntpath, "%s/ntdll.dll", K.dir);
        if ((st = map_image_into(p, ntpath, "ntdll.dll")) >= 0x80000000u) {
            fprintf(stderr, "nt-boot: NtCreateUserProcess: cannot map ntdll in process %#x (%#x)\n", p->pid, st);
            goto fail;
        }
    }
    if ((st = map_image_into(p, host, strrchr(host, '/') ? strrchr(host, '/') + 1 : host)) >= 0x80000000u) {
        fprintf(stderr, "nt-boot: NtCreateUserProcess: cannot map \"%s\" in process %#x (%#x)\n", host, p->pid, st);
        goto fail;
    }
    image_base = procs[pi].mods[procs[pi].nmods - 1].base;

    plen = params && in_guest(params, 0x90) ? copy_process_parameters(p, params) : 0;
    if (!plen) {
        fprintf(stderr, "nt-boot: NtCreateUserProcess: the process parameters at %#x cannot be copied\n", params);
        st = 0xC000000Du;
        goto fail;
    }
    build_kuser_mem(p->mem);
    build_peb_mem(p->mem, image_base);
    // PEB.CsrServerReadOnlySharedMemoryBase (+0x248): where csrss maps the shared section. The kernel hands it to every new process;
    // kernelbase derives BaseStaticServerData from it (the client view base minus this, plus the server's pointer).
    for (int q = 0; q < nprocs; q++) {
        uint32_t v;

        if (q == pi || !procs[q].mem || procs[q].exited) continue;
        memcpy(&v, procs[q].mem + PEB + 0x248, 4);
        if (v) { mem_wr32(p->mem, PEB + 0x248, v); break; }
    }
    p->image_base = image_base;

    // The first thread starts at the image entry, as the kernel's does, with PEB as its argument.
    if ((ti = thread_create(pi, procs[pi].mods[procs[pi].nmods - 1].entry, PEB, 0, (force_host || (arg(7) & 1) != 0), -1)) < 0) {
        st = 0xC000009Au;
        goto fail;
    }
    p->obj = ob_add(OB_PROCESS, "", NULL);
    if (p->obj < 0) { st = 0xC000009Au; goto fail; }
    objs[p->obj].aux = (uint32_t)pi;

    if ((st = put_handle(ph, p->obj))) goto fail;
    if ((st = put_handle(th, thread_object_of(ti)))) goto fail;

    wr32(ci + 4, 6);                                        // PS_CREATE_STATE::PsCreateSuccess
    wr32(ci + 8, rd32(ph));                                 // SuccessState.ProcessHandle
    wr32(ci + 12, rd32(th));                                // SuccessState.ThreadHandle
    wr32(ci + 16, PARAMS);                                  // SuccessState.UserProcessParametersNative
    wr32(ci + 20, 0);                                       // SuccessState.UserProcessParametersWow64
    wr32(ci + 24, plen);                                    // SuccessState.CurrentParameterSize

    {   // outputs the caller asked for: the client id and the image information
        uint32_t total = al && in_guest(al, 4) ? rd32(al) : 0;

        for (uint32_t off = 4; off + 16 <= total && in_guest(al + off, 16); off += 16) {
            uint32_t attr = rd32(al + off) & 0xffff, val = rd32(al + off + 8), ret = rd32(al + off + 12);

            if (attr == 3 && in_guest(val, 8)) {
                wr32(val, p->pid); wr32(val + 4, thread_id_of(ti));
                if (ret && in_guest(ret, 4)) wr32(ret, 8);
            } else if (attr == 6 && in_guest(val, 0x30)) {
                fill_image_information(val, host);
                if (ret && in_guest(ret, 4)) wr32(ret, 0x30);
            }
        }
    }
    if (force_host) {
        also_pid = p->pid; also_tid = thread_id_of(ti); also_ti = ti; also_entry = p->mods[p->nmods - 1].entry;
        also_ph = rd32(ph); also_th = rd32(th);
    }
    fprintf(stderr, "nt-boot: NtCreateUserProcess \"%s\" -> process %#x, thread %#x, image %#x%s\n", image, p->pid, thread_id_of(ti),
            image_base, (arg(7) & 1) ? " (suspended)" : "");
    return STATUS_SUCCESS;

fail:
    process_threads_forget(pi);
    if (p->mem) munmap(p->mem, GUEST_SIZE);
    p->mem = NULL;
    return st;
}

static uint32_t sys_status_object_name_not_found(kernel *k) { (void)k; return STATUS_OBJECT_NAME_NOT_FOUND; }
static uint32_t sys_status_not_supported(kernel *k) { (void)k; return 0xC00000BBu; }
static uint32_t sys_status_not_found(kernel *k) { (void)k; return 0xC0000225u; }  // STATUS_NOT_FOUND

// NtOpenThreadToken(thread, access, open as self, handle *): a token object exists, so code that impersonates an
// ALPC client and then inspects its token can continue. The token's identity and groups are not modelled.
static int token_obj = -1;

static uint32_t sys_open_thread_token(kernel *k)
{
    uint32_t ph = arg(3);

    (void)k;
    if (!in_guest(ph, 4)) return STATUS_ACCESS_VIOLATION;
    if (token_obj < 0) token_obj = ob_add(OB_TOKEN, "", NULL);
    return put_handle(ph, token_obj);
}

// NtAdjustPrivilegesToken(token, disable all, new state, length, previous state *, return length *): privileges are
// not modelled, so every adjustment succeeds and the previous state is empty.
static uint32_t sys_adjust_privileges_token(kernel *k)
{
    uint32_t prev = arg(4), retlen = arg(5);
    object *o = ob_from_handle(arg(0));

    (void)k;
    if (!o || o->type != OB_TOKEN) return STATUS_INVALID_HANDLE;
    if (prev && in_guest(prev, 0x10)) memset(K.cpu.mem + prev, 0, 0x10);
    if (retlen && in_guest(retlen, 4)) wr32(retlen, 0x10);
    return STATUS_SUCCESS;
}

// NtQueryInformationToken(handle, class, buffer, length, return length *): TokenUser (the SYSTEM sid) and
// TokenStatistics (an impersonation token of SYSTEM, which is what the ALPC servers see). The pseudo handles -4
// (process token) and -6 (effective token) name the token of the calling process.
static uint32_t sys_query_information_token(kernel *k)
{
    static const uint8_t system_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };    // S-1-5-18
    uint32_t h = arg(0), cls = arg(1), buf = arg(2), len = arg(3), ret = arg(4);
    object *o = (h == 0xfffffffcu || h == 0xfffffffau) ? NULL : ob_from_handle(h);

    (void)k;
    if (h != 0xfffffffcu && h != 0xfffffffau && (!o || o->type != OB_TOKEN)) return STATUS_INVALID_HANDLE;
    if (cls == 1) {                                                      // TokenUser: {Sid *, Attributes}, then the sid
        if (len < 20 || !in_guest(buf, 20)) { if (ret && in_guest(ret, 4)) wr32(ret, 20); return 0xC0000023u; } // STATUS_BUFFER_TOO_SMALL
        wr32(buf, buf + 8);
        wr32(buf + 4, 0);
        memcpy(K.cpu.mem + buf + 8, system_sid, sizeof system_sid);
        if (ret && in_guest(ret, 4)) wr32(ret, 20);
        return STATUS_SUCCESS;
    }
    if (cls == 4 || cls == 5) {                                          // TokenOwner, TokenPrimaryGroup: {Sid *}, then the sid
        if (len < 16 || !in_guest(buf, 16)) { if (ret && in_guest(ret, 4)) wr32(ret, 16); return 0xC0000023u; }
        wr32(buf, buf + 4);
        memcpy(K.cpu.mem + buf + 4, system_sid, sizeof system_sid);
        if (ret && in_guest(ret, 4)) wr32(ret, 16);
        return STATUS_SUCCESS;
    }
    if (cls == 25) {                                                     // TokenIntegrityLevel: {Sid *, Attributes}, then S-1-16-16384 (system)
        static const uint8_t system_il[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x40, 0, 0 };

        if (len < 20 || !in_guest(buf, 20)) { if (ret && in_guest(ret, 4)) wr32(ret, 20); return 0xC0000023u; }
        wr32(buf, buf + 8);
        wr32(buf + 4, 0x60);                                             // SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED
        memcpy(K.cpu.mem + buf + 8, system_il, sizeof system_il);
        if (ret && in_guest(ret, 4)) wr32(ret, 20);
        return STATUS_SUCCESS;
    }
    if (cls == 6) {                                                      // TokenDefaultDacl: {Acl *}, then an ACL granting SYSTEM everything
        if (len < 32 || !in_guest(buf, 32)) { if (ret && in_guest(ret, 4)) wr32(ret, 32); return 0xC0000023u; }
        memset(K.cpu.mem + buf, 0, 32);
        wr32(buf, buf + 4);
        K.cpu.mem[buf + 4] = 2;                                          // AclRevision
        K.cpu.mem[buf + 6] = 28;                                         // AclSize
        K.cpu.mem[buf + 8] = 1;                                          // AceCount
        K.cpu.mem[buf + 12] = 0;                                         // ACCESS_ALLOWED_ACE_TYPE
        K.cpu.mem[buf + 14] = 20;                                        // AceSize
        wr32(buf + 16, 0x10000000u);                                     // GENERIC_ALL
        memcpy(K.cpu.mem + buf + 20, system_sid, sizeof system_sid);
        if (ret && in_guest(ret, 4)) wr32(ret, 32);
        return STATUS_SUCCESS;
    }
    if (cls == 41) {                                                     // TokenProcessTrustLevel: {Sid *} with no trust level
        if (len < 4 || !in_guest(buf, 4)) { if (ret && in_guest(ret, 4)) wr32(ret, 4); return 0xC0000023u; }
        wr32(buf, 0);
        if (ret && in_guest(ret, 4)) wr32(ret, 4);
        return STATUS_SUCCESS;
    }
    if (cls == 2 || cls == 3) {                                          // TokenGroups, TokenPrivileges: a count of 0
        if (len < 4 || !in_guest(buf, 4)) { if (ret && in_guest(ret, 4)) wr32(ret, 4); return 0xC0000023u; }
        wr32(buf, 0);
        if (ret && in_guest(ret, 4)) wr32(ret, 4);
        return STATUS_SUCCESS;
    }
    if (cls == 12 || cls == 15 || cls == 18 || cls == 20 || cls == 24 || cls == 29 || cls == 0x28 || cls == 0x2a) { // one ULONG: session id, sandbox inert, elevation type,
        if (len < 4 || !in_guest(buf, 4)) {                                              // elevation, virtualization allowed, is AppContainer
            if (ret && in_guest(ret, 4)) wr32(ret, 4);
            return 0xC0000023u;
        }
        wr32(buf, cls == 20 ? 1 : 0);                                    // the SYSTEM token is elevated; the rest are 0
        if (ret && in_guest(ret, 4)) wr32(ret, 4);
        return STATUS_SUCCESS;
    }
    if (cls != 10) return STATUS_INVALID_INFO_CLASS;                     // TokenStatistics
    if (len < 0x38 || !in_guest(buf, 0x38)) return 0xC0000004u;          // STATUS_INFO_LENGTH_MISMATCH
    memset(K.cpu.mem + buf, 0, 0x38);
    wr32(buf + 0x08, 0x3e7);                                             // AuthenticationId.LowPart: SYSTEM
    wr32(buf + 0x18, 2);                                                 // TokenType: TokenImpersonation
    wr32(buf + 0x1c, 2);                                                 // ImpersonationLevel: SecurityImpersonation
    if (ret && in_guest(ret, 4)) wr32(ret, 0x38);
    return STATUS_SUCCESS;
}
static uint32_t sys_status_access_denied(kernel *k) { (void)k; return 0xC0000022u; }

static uint32_t sys_ok(kernel *k) { (void)k; return STATUS_SUCCESS; }

// NtAllocateLocallyUniqueId(LUID *): a counter, starting above the well-known LUIDs (0x3e7 system, 0x3e4 network service, ...).
static uint32_t sys_allocate_luid(kernel *k)
{
    static uint32_t next_luid = 0x1000;

    (void)k;
    if (!in_guest(arg(0), 8)) return STATUS_ACCESS_VIOLATION;
    wr32(arg(0), next_luid++);
    wr32(arg(0) + 4, 0);
    return STATUS_SUCCESS;
}

// NtQueryWnfStateData(state name *, type id *, explicit scope, change stamp *, buffer, buffer size *): nothing publishes a WNF state
// here, so every state reads as never updated: change stamp 0, no data.
// NtDuplicateToken(token, access, OBJECT_ATTRIBUTES *, effective only, type, new token *): there is one token (SYSTEM); a copy is the same object.
static uint32_t sys_duplicate_token(kernel *k)
{
    object *o = ob_from_handle(arg(0));

    (void)k;
    if (!o || o->type != OB_TOKEN) return STATUS_INVALID_HANDLE;
    if (!in_guest(arg(5), 4)) return STATUS_ACCESS_VIOLATION;
    return put_handle(arg(5), (int)(o - objs));
}

// NtQuerySecurityAttributesToken(token, names *, count, buffer, length, return length *): the token has no security attributes
// (TOKEN_SECURITY_ATTRIBUTES_INFORMATION: Version 1, Reserved 0, AttributeCount 0).
static uint32_t sys_query_security_attributes_token(kernel *k)
{
    uint32_t buf = arg(3), len = arg(4), ret = arg(5), n = len < 12 ? len : 12;

    (void)k;
    if (ret && in_guest(ret, 4)) wr32(ret, 12);
    if (len < 12) return 0xC0000023u;                       // STATUS_BUFFER_TOO_SMALL
    if (!in_guest(buf, n)) return STATUS_ACCESS_VIOLATION;
    memset(K.cpu.mem + buf, 0, n);
    wr16(buf, 1);
    return STATUS_SUCCESS;
}

// NtQueryWnfStateNameInformation(state name *, class, scope *, buffer, length): class 1 (does the name exist) answers TRUE.
static uint32_t sys_query_wnf_state_name_information(kernel *k)
{
    (void)k;
    if (arg(1) != 1) { fprintf(stderr, "nt-boot: NtQueryWnfStateNameInformation class %u not handled\n", arg(1)); return STATUS_INVALID_INFO_CLASS; }
    if (arg(4) < 4 || !in_guest(arg(3), 4)) return 0xC0000004u;
    wr32(arg(3), 1);
    return STATUS_SUCCESS;
}

// NtPrivilegeCheck(token, PRIVILEGE_SET *, BOOLEAN *result): the token (SYSTEM) holds every privilege.
static uint32_t sys_privilege_check(kernel *k)
{
    (void)k;
    if (!in_guest(arg(2), 1)) return STATUS_ACCESS_VIOLATION;
    K.cpu.mem[arg(2)] = 1;
    return STATUS_SUCCESS;
}

// NtNotifyChangeKey(key, event, apc, apc context, IO_STATUS_BLOCK *, filter, subtree, buffer, length, asynchronous): the registry
// never changes under the program, so the notification stays pending for ever.
static uint32_t sys_notify_change_key(kernel *k)
{
    (void)k;
    if (!ob_from_handle(arg(0))) return STATUS_INVALID_HANDLE;
    return 0x103u;                                           // STATUS_PENDING
}

// NtMapCMFModule(...): the compatibility "CMF" module map (time zone name lookup): there is none.
static uint32_t sys_map_cmf_module(kernel *k) { (void)k; return 0xC0000225u; }  // STATUS_NOT_FOUND

// NtAccessCheck(SD, token, desired, generic mapping, privilege set *, privilege set length *, granted access *, access status *):
// everything is granted: the caller is SYSTEM and no descriptor here is restrictive.
static uint32_t sys_access_check(kernel *k)
{
    uint32_t want = arg(2), granted = arg(6), status = arg(7);

    (void)k;
    if (!in_guest(granted, 4) || !in_guest(status, 4)) return STATUS_ACCESS_VIOLATION;
    wr32(granted, (want & 0x02000000u) ? 0x001f01ffu : want);       // MAXIMUM_ALLOWED: full access
    wr32(status, 0);
    if (arg(5) && in_guest(arg(5), 4)) wr32(arg(5), 0);
    return STATUS_SUCCESS;
}

// NtAlpcQueryInformationMessage(port, message, class, buffer, length, return length *): class 1 (token modified id, a LUID) and 2
// (direct status) are zero; the sender's SID (class 0) is not provided.
static uint32_t sys_alpc_query_information_message(kernel *k)
{
    uint32_t cls = arg(2), buf = arg(3), len = arg(4), need = cls == 1 ? 8 : 4;

    (void)k;
    if (cls != 1 && cls != 2) { fprintf(stderr, "nt-boot: NtAlpcQueryInformationMessage class %u not handled\n", cls); return STATUS_INVALID_INFO_CLASS; }
    if (arg(5) && in_guest(arg(5), 4)) wr32(arg(5), need);
    if (len < need) return 0xC0000004u;
    if (!in_guest(buf, need)) return STATUS_ACCESS_VIOLATION;
    memset(K.cpu.mem + buf, 0, need);
    return STATUS_SUCCESS;
}

// NtShutdownSystem(action): wininit/services ask for it when start-up fails: the run ends here.
static uint32_t sys_shutdown_system(kernel *k)
{
    (void)k;
    fprintf(stderr, "nt-boot: NtShutdownSystem(action %u): the guest shuts the system down; ending the run\n", arg(0));
    K.full_status = 0; K.status = 0; K.exited = 1;
    return SVC_BLOCKED;
}

static uint32_t sys_query_wnf_state_data(kernel *k)
{
    (void)k;
    if (K.trace) fprintf(stderr, "nt-boot: NtQueryWnfStateData state %#x:%#x (never published)\n", in_guest(arg(0), 8) ? rd32(arg(0)) : 0,
                         in_guest(arg(0), 8) ? rd32(arg(0) + 4) : 0);
    if (arg(3) && in_guest(arg(3), 4)) wr32(arg(3), 0);
    if (arg(5) && in_guest(arg(5), 4)) wr32(arg(5), 0);
    return STATUS_SUCCESS;
}

// NtSetTimer2(timer, due time *, period *, parameters *): timers are plain objects here and never fire; the call is accepted so the
// thread pool (TpSetTimer) goes on. Only long timeouts have been seen (a 30 s relative due time from dwminit).
static uint32_t sys_set_timer2(kernel *k)
{
    object *o = ob_from_handle(arg(0));

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    if (K.trace) fprintf(stderr, "nt-boot: NtSetTimer2 handle %#x due %#x:%#x (never fires)\n", arg(0),
                         in_guest(arg(1), 8) ? rd32(arg(1) + 4) : 0, in_guest(arg(1), 8) ? rd32(arg(1)) : 0);
    return STATUS_SUCCESS;
}

// NtTerminateProcess(handle, status): 0 / -1 / a process handle; the calling process ends when its threads do.
static uint32_t sys_terminate_process(kernel *k)
{
    int pi = process_of_handle(arg(0));

    (void)k;
    if (pi < 0) return STATUS_INVALID_HANDLE;
    if (K.trace && arg(1) != 0 && arg(1) != 0xC0000409u && pi == curproc) {      // an error exit: who called it
        char b[160];
        uint32_t fp = K.cpu.r[11];

        fprintf(stderr, "nt-boot: NtTerminateProcess(%#x) from %s; TEB %#x LastErrorValue %#x LastStatusValue %#x\n", arg(1),
                symbolize(K.cpu.r[14], b, sizeof b), K.cpu.tpidrurw, rd32(K.cpu.tpidrurw + 0x34), rd32(K.cpu.tpidrurw + 0x1250));
        for (int d = 0; d < 16 && in_guest(fp, 8) && (fp & 3) == 0; d++) {
            fprintf(stderr, "      %s\n", symbolize(rd32(fp + 4), b, sizeof b));
            if (rd32(fp) <= fp) break;
            fp = rd32(fp);
        }
    }
    if (arg(1) == 0xC0000409u && pi == curproc) {        // STATUS_STACK_BUFFER_OVERRUN: a fail fast; show where it came from
        uint32_t sp = K.cpu.r[13];
        char buf[160];

        fprintf(stderr, "nt-boot: fail fast in pid %#x, code words at r1 %#x, lr %s; code addresses on the stack:\n", procs[pi].pid, K.cpu.r[1], symbolize(K.cpu.r[14], buf, sizeof buf));
        for (int mi = 0; mi < procs[pi].nmods; mi++)
            fprintf(stderr, "    module %-24s %#x size %#x\n", procs[pi].mods[mi].name, procs[pi].mods[mi].base, procs[pi].mods[mi].size);
        for (uint32_t i = 0; i < 160 && in_guest(sp + 4 * i, 4); i++) {
            const char *sym = symbolize(rd32(sp + 4 * i), buf, sizeof buf);

            if (sym && strncmp(sym, "0x", 2) != 0) fprintf(stderr, "    [sp+%#x] %s\n", 4 * i, sym);
            else if (rd32(sp + 4 * i) >= 0x6a000000u && rd32(sp + 4 * i) < 0x6b000000u) fprintf(stderr, "    [sp+%#x] ntdll %#x\n", 4 * i, rd32(sp + 4 * i));
        }
    }
    process_terminate(pi, arg(1));
    return pi == curproc ? SVC_BLOCKED : STATUS_SUCCESS;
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
    process *p = curp();

    (void)k;
    if (!in_guest(pbase, 4) || !in_guest(psize, 4)) return STATUS_ACCESS_VIOLATION;
    base = rd32(pbase);
    size = (rd32(psize) + 0xfff) & ~0xfffu;
    if (!base) {
        base = (p->heap_next + 0xffff) & ~0xffffu;
        if (base + size > HEAP_END || base + size < base) return 0xC0000017u; // STATUS_NO_MEMORY
        p->heap_next = base + size;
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

// Resolve a process handle to a process index (0, -1 and the current process mean this process).
static int process_of_handle(uint32_t h)
{
    object *o;

    if (h == 0 || h == 0xffffffffu) return curproc;
    o = ob_from_handle(h);
    return o && o->type == OB_PROCESS ? (int)o->aux : -1;
}

// NtOpenProcessToken(process, access, handle *) and NtOpenProcessTokenEx(process, access, attributes, handle *): the
// same token object as for threads, so RtlAcquirePrivilege/RtlAdjustPrivilege work for the current process. Failing
// here (STATUS_NO_TOKEN) made the session's child smss report that status as its exit code, which the parent turns into
// the 0xC000021A "initial session process terminated" hard error. Its identity is not modelled (see TokenStatistics).
static uint32_t open_process_token(uint32_t handle_ptr)
{
    if (process_of_handle(arg(0)) < 0) return STATUS_INVALID_HANDLE;
    if (!in_guest(handle_ptr, 4)) return STATUS_ACCESS_VIOLATION;
    if (token_obj < 0) token_obj = ob_add(OB_TOKEN, "", NULL);
    return put_handle(handle_ptr, token_obj);
}
static uint32_t sys_open_process_token(kernel *k) { (void)k; return open_process_token(arg(2)); }
static uint32_t sys_open_process_token_ex(kernel *k) { (void)k; return open_process_token(arg(3)); }

static uint32_t sys_query_information_process(kernel *k)
{
    uint32_t cls = arg(1), buf = arg(2), len = arg(3), ret = arg(4);
    int pi;

    (void)k;
    if ((pi = process_of_handle(arg(0))) < 0) return STATUS_INVALID_HANDLE;
    if (cls == 0) { // ProcessBasicInformation
        if (len < 24 || !in_guest(buf, 24)) return 0xC0000004u; // STATUS_INFO_LENGTH_MISMATCH
        wr32(buf + 0, procs[pi].exited ? procs[pi].exit_status : 0x103); wr32(buf + 4, PEB); wr32(buf + 8, 1); wr32(buf + 12, 8);
        wr32(buf + 16, procs[pi].pid); wr32(buf + 20, 4);
        if (ret) wr32(ret, 24);
        return STATUS_SUCCESS;
    }
    if (cls == 3) { // ProcessVmCounters: VM_COUNTERS_EX (0x30 bytes on ARM32); a small, plausible working set, nothing paged out
        uint32_t n = len < 0x30 ? len : 0x30;

        if (len < 0x2c || !in_guest(buf, n)) return 0xC0000004u;
        memset(K.cpu.mem + buf, 0, n);
        wr32(buf + 0x00, 0x1000000); wr32(buf + 0x04, 0x1000000);     // PeakVirtualSize, VirtualSize
        wr32(buf + 0x14, 0x400000); wr32(buf + 0x18, 0x400000);       // PeakWorkingSetSize, WorkingSetSize
        wr32(buf + 0x20, 0x400000); wr32(buf + 0x24, 0x400000);       // QuotaPeakPagedPoolUsage... (small)
        if (ret) wr32(ret, n);
        return STATUS_SUCCESS;
    }
    if (cls == 1) { // ProcessQuotaLimits: QUOTA_LIMITS, no quota (GlobalMemoryStatusEx takes the page file limit from it)
        if (len < 0x20 || !in_guest(buf, 0x20)) return 0xC0000004u;
        memset(K.cpu.mem + buf, 0, 0x20);
        wr32(buf + 0, 0xffffffffu); wr32(buf + 4, 0xffffffffu); wr32(buf + 16, 0xffffffffu);   // paged, non-paged pool, page file limits
        if (ret) wr32(ret, 0x20);
        return STATUS_SUCCESS;
    }
    if (cls == 0x18) { // ProcessSessionInformation: the session id (everything here is session 0)
        if (len < 4 || !in_guest(buf, 4)) return 0xC0000004u;
        wr32(buf, 0);
        if (ret) wr32(ret, 4);
        return STATUS_SUCCESS;
    }
    if (cls == 12) { // DefaultHardErrorMode
        if (len < 4 || !in_guest(buf, 4)) return 0xC0000004u;
        wr32(buf, 0);
        if (ret) wr32(ret, 4);
        return STATUS_SUCCESS;
    }
    if (cls == 7 || cls == 0x1e || cls == 0x1f) { // DebugPort, DebugObjectHandle, DebugFlags: nothing debugs the process
        if (len < 4 || !in_guest(buf, 4)) return 0xC0000004u;
        wr32(buf, cls == 0x1f ? 1 : 0);                              // DebugFlags 1: not being debugged ("inherit" flag set)
        if (ret) wr32(ret, 4);
        return cls == 0x1e ? 0xC0000353u : STATUS_SUCCESS;            // no debug object: STATUS_PORT_NOT_SET
    }
    if (cls == 26 || cls == 34 || cls == 36) { // Wow64Information, ExecuteFlags, Cookie: one 32-bit value
        if (len < 4 || !in_guest(buf, 4)) return 0xC0000004u;
        wr32(buf, cls == 26 ? 0 : cls == 34 ? 0x22 : 0x5a17c0de);
        if (ret) wr32(ret, 4);
        return STATUS_SUCCESS;
    }
    if (cls == 37) { // ProcessImageInformation: SECTION_IMAGE_INFORMATION of the main image
        char host[1024] = "";

        if (len < 0x30 || !in_guest(buf, 0x30)) return 0xC0000004u;
        for (int m = 0; m < procs[pi].nmods; m++)
            if (procs[pi].mods[m].base == procs[pi].image_base) snprintf(host, sizeof host, "%s/%s", K.dir, procs[pi].mods[m].name);
        fill_image_information(buf, host);
        if (ret && in_guest(ret, 4)) wr32(ret, 0x30);
        return STATUS_SUCCESS;
    }
    if (cls == 49) { // ProcessConsoleHostProcess: basesrv requires it to be the creating process (its pid, low bits clear) when it registers the new process
        if (len < 4 || !in_guest(buf, 4)) return 0xC0000004u;
        wr32(buf, procs[pi].creator & ~3u);
        if (ret && in_guest(ret, 4)) wr32(ret, 4);
        return STATUS_SUCCESS;
    }
    if (cls == 23 || cls == 28 || cls == 64) { // DeviceMap, priority boost, console host process, protection: all "none" (zeroed)
        uint32_t want = cls == 23 ? 36 : 4, n = len < want ? len : want;

        if (!in_guest(buf, n)) return STATUS_ACCESS_VIOLATION;
        memset(K.cpu.mem + buf, 0, n);
        if (ret && in_guest(ret, 4)) wr32(ret, want);
        return len < want ? 0xC0000004u : STATUS_SUCCESS;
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
    case 3: // SystemTimeOfDayInformation: BootTime, CurrentTime, TimeZoneBias, TimeZoneId, BootTimeBias, SleepTimeBias (UTC)
        need = 48;
        if (len >= need && in_guest(buf, need)) {
            memset(K.cpu.mem + buf, 0, need);
            wr32(buf, rd32(KUSER + 0x14));                // BootTime: the time the system data was built
            wr32(buf + 4, rd32(KUSER + 0x18));
            wr32(buf + 8, rd32(KUSER + 0x14));            // CurrentTime
            wr32(buf + 12, rd32(KUSER + 0x18));
        }
        break;
    case 0x7b: // memory list counts (GlobalMemoryStatusEx reads the first ULONG as the available pages, 100 <= it <= NumberOfPhysicalPages)
        need = 16;
        if (len >= need && in_guest(buf, need)) {
            memset(K.cpu.mem + buf, 0, need);
            wr32(buf, 0x60000);          // available pages: three quarters of the 0x80000
        }
        break;
    case 0x23: // SystemKernelDebuggerInformation: KernelDebuggerEnabled 0, KernelDebuggerNotPresent 1
        need = 2;
        if (len >= need && in_guest(buf, need)) { K.cpu.mem[buf] = 0; K.cpu.mem[buf + 1] = 1; }
        break;
    case 9: // SystemFlagsInformation: no global debug flags
        need = 4;
        if (len >= need && in_guest(buf, need)) wr32(buf, 0);
        break;
    case 0x37: // SystemNumaProcessorMap: highest node 0, one node owning processor 0
        need = 264;
        if (len >= need && in_guest(buf, need)) {
            memset(K.cpu.mem + buf, 0, need);
            wr32(buf + 8, 1);            // ActiveProcessorsAffinityMask of node 0
        }
        break;
    case 0x85: // SystemPlatformBinaryInformation: no ACPI WPBT table
        return 0xC0000225u; // STATUS_NOT_FOUND
    case 0x9d: // SystemManufacturingInformation: Options, ProfileName (UNICODE_STRING): not in manufacturing mode
        need = 12;
        if (len >= need && in_guest(buf, need)) memset(K.cpu.mem + buf, 0, need);
        break;
    case 0x5a: case 0x8a: // code integrity / policy information (0x5a, 0x8a): nothing enabled, all zero
        need = len < 8240 ? len : 8240;
        if (len < 8 && cls == 0x5a) { need = 8; break; }
        if (need && in_guest(buf, need)) memset(K.cpu.mem + buf, 0, need);
        if (cls == 0x5a && need >= 8) wr32(buf, 8);       // SYSTEM_CODEINTEGRITY_INFORMATION.Length
        if (ret && in_guest(ret, 4)) wr32(ret, cls == 0x5a ? 8 : need);
        return STATUS_SUCCESS;
    case 0x32: // SystemRangeStart
        need = 4;
        if (len >= need && in_guest(buf, need)) wr32(buf, 0x80000000u);
        break;
    default:
        fprintf(stderr, "nt-boot: NtQuerySystemInformation class %#x (buffer %u bytes) not handled\n", cls, len);
        if (K.trace) {
            char b[160];
            uint32_t fp = K.cpu.r[11];

            fprintf(stderr, "    caller chain: %s\n", symbolize(K.cpu.r[14], b, sizeof b));
            for (int d = 0; d < 12 && in_guest(fp, 8) && (fp & 3) == 0; d++) {
                fprintf(stderr, "      %s\n", symbolize(rd32(fp + 4), b, sizeof b));
                if (rd32(fp) <= fp) break;
                fp = rd32(fp);
            }
        }
        return STATUS_INVALID_INFO_CLASS;
    }
    if (ret && in_guest(ret, 4)) wr32(ret, need);
    return len < need ? 0xC0000004u : STATUS_SUCCESS;
}

// NtQueryVirtualMemory(process, address, class, buffer, length, return length *)
static uint32_t sys_query_virtual_memory(kernel *k)
{
    uint32_t addr = arg(1), cls = arg(2), buf = arg(3), len = arg(4), ret = arg(5);
    const module *m = module_of(addr);

    (void)k;
    if (!in_guest(addr, 1)) return 0xC000000Du; // STATUS_INVALID_PARAMETER
    for (int i = 0; i < nviews; i++)
        if (addr >= views[i].base && addr < views[i].base + views[i].size) m = &views[i];
    if (cls == 6) { // MemoryImageInformation: ImageBase, SizeOfImage, ImageFlags
        if (len < 12 || !in_guest(buf, 12)) return 0xC0000004u;
        if (!m) return 0xC0000141u; // STATUS_INVALID_ADDRESS
        wr32(buf, m->base);
        wr32(buf + 4, m->size);
        wr32(buf + 8, 0);
        if (ret) wr32(ret, 12);
        return STATUS_SUCCESS;
    }
    // A view of a section: the whole view is one region.
    const sview *sv = NULL;
    for (int i = 0; i < nsviews; i++)
        if (sviews[i].proc == curproc && addr >= sviews[i].base && addr < sviews[i].base + sviews[i].size) sv = &sviews[i];
    if (cls == 3) { // MemoryRegionInformation: AllocationBase, AllocationProtect, RegionType, RegionSize, CommitSize
        uint32_t abase = sv ? sv->base : m ? m->base : (addr & ~0xfffu);
        uint32_t rsize = sv ? sv->size : m ? m->size : 0x1000;
        uint32_t rtype = sv ? 0x8 : m ? 0x4 : 0x1;       // MappedPageFile / MappedImage / Private

        if (len < 20 || !in_guest(buf, 20)) return 0xC0000004u;
        wr32(buf, abase);
        wr32(buf + 4, 4);                                // PAGE_READWRITE
        wr32(buf + 8, rtype);
        wr32(buf + 12, rsize);
        wr32(buf + 16, rsize);
        if (ret && in_guest(ret, 4)) wr32(ret, 20);
        return STATUS_SUCCESS;
    }
    if (cls == 0) { // MemoryBasicInformation
        uint32_t page = addr & ~0xfffu, end = m ? m->base + m->size : page + 0x1000;

        if (sv) end = sv->base + sv->size;
        if (len < 28 || !in_guest(buf, 28)) return 0xC0000004u;
        wr32(buf, page);                         // BaseAddress
        wr32(buf + 4, sv ? sv->base : m ? m->base : page); // AllocationBase
        wr32(buf + 8, 4);                        // AllocationProtect: PAGE_READWRITE
        wr32(buf + 12, end - page);              // RegionSize
        wr32(buf + 16, 0x1000);                  // State: MEM_COMMIT
        wr32(buf + 20, 4);                       // Protect
        wr32(buf + 24, sv ? 0x40000 : m ? 0x1000000 : 0x20000); // Type: MEM_MAPPED, MEM_IMAGE or MEM_PRIVATE
        if (ret) wr32(ret, 28);
        return STATUS_SUCCESS;
    }
    fprintf(stderr, "nt-boot: NtQueryVirtualMemory class %u not handled\n", cls);
    return STATUS_INVALID_INFO_CLASS;
}

// NtInitializeNlsFiles(void **base, LCID *default locale, LARGE_INTEGER *casing table size): the kernel maps locale.nls
// (the locale and calendar data) into the process; kernelbase's initialisation fails without it. The file comes from the
// folder with the extracted DLLs, and the default locale is en-US.
static uint32_t sys_initialize_nls_files(kernel *k)
{
    uint32_t pbase = arg(0), plcid = arg(1), psize = arg(2), at;
    char path[512];
    size_t len;
    uint8_t *b;

    (void)k;
    if (!in_guest(pbase, 4)) return STATUS_ACCESS_VIOLATION;
    snprintf(path, sizeof path, "%s/locale.nls", K.dir);
    if (!(b = slurp(path, &len))) {
        fprintf(stderr, "nt-boot: locale.nls not found next to ntdll.dll\n");
        return 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
    }
    at = guest_alloc((uint32_t)len);
    if (!at) { free(b); return 0xC0000017u; }
    memcpy(K.cpu.mem + at, b, len);
    free(b);
    wr32(pbase, at);
    if (plcid && in_guest(plcid, 4)) wr32(plcid, 0x409);
    if (psize && in_guest(psize, 8)) wr64(psize, len);
    return STATUS_SUCCESS;
}

static uint32_t sys_hard_error(kernel *k)
{
    uint32_t status = arg(0), count = arg(1), mask = arg(2), params = arg(3);

    (void)k;
    fprintf(stderr, "nt-boot: NtRaiseHardError status=%#x, %u parameter(s), caller %s, insn %llu\n", status, count,
            symbolize(K.cpu.r[14], (char[160]){0}, 160), (unsigned long long)K.cpu.icount);
    if (K.trace) {
        uint32_t tb = rd32(0x411608);

        fprintf(stderr, "  fatal function called from %s\n", symbolize(rd32(K.cpu.r[13] + 36), (char[160]){0}, 160));

        fprintf(stderr, "  subsystem table %#x:", tb);
        for (int q = 0; tb && q < 8 && in_guest(tb + 24u * q, 24); q++)
            fprintf(stderr, " [%d: %x %x %x %x %x %x]", q, rd32(tb + 24u * q), rd32(tb + 24u * q + 4), rd32(tb + 24u * q + 8),
                    rd32(tb + 24u * q + 12), rd32(tb + 24u * q + 16), rd32(tb + 24u * q + 20));
        fputc('\n', stderr);
    }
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

// ---- threads, waits and completion ports --------------------------------------------------------
// A cooperative scheduler on one host thread: every guest thread has its own thumb_cpu, and the running one keeps
// going until it blocks (wait, sleep, empty completion port), dies or yields. Then the next ready thread is loaded
// into K.cpu. A blocked thread is woken by whoever satisfies its wait; that writes the wait result into the thread's
// saved r0. There is no preemption: a thread that spins on a flag another thread must set never gives way.
// Time is virtual when every thread sleeps: the clock jumps to the first deadline instead of waiting.

#define MAX_WAIT 16
#define MAX_FACTORIES 64
#define MAX_WORKERS 8

enum { TS_FREE, TS_READY, TS_RUNNING, TS_BLOCKED, TS_SUSPENDED, TS_DEAD };
enum { WK_NONE, WK_ALERT, WK_OBJECTS, WK_PORT, WK_FACTORY, WK_SLEEP, WK_ALPC, WK_CONNECT };

typedef struct {
    int state, wait;            // TS_*, WK_*
    int proc;                   // index in procs[]
    uint32_t tid, teb;
    thumb_cpu cpu;              // registers while the thread is not running
    int alerted;                // NtAlertThreadByThreadId arrived before the wait
    uint64_t deadline;          // virtual ns, NT_FOREVER = none
    int nwait, wait_obj[MAX_WAIT], wait_all;
    int port;                   // WK_PORT, WK_FACTORY: the completion port object
    uint32_t cap;               // WK_FACTORY: capacity (in packets) of the buffer out[0]
    uint32_t attrs;             // WK_ALPC: the receive message attributes buffer (0: none)
    uint32_t cinfo, clen;       // WK_CONNECT of a legacy NtConnectPort: the raw connection information buffer and its length pointer
    uint32_t out[3];            // where to put the packet: WK_PORT key*, apc*, iosb*; WK_FACTORY packet*; WK_ALPC message*, length*, request id (0: any); WK_CONNECT message*, length*
    int obj;                    // the thread's own object
    int fac, fresh;             // worker thread of this factory; has not asked for work yet
    uint32_t exit_status;
} thread;

typedef struct { int obj, port, proc; uint32_t start, param, max; unsigned credits; } factory;   // credits: releases no worker has taken yet

static thread thr[MAX_THREADS];
static factory facs[MAX_FACTORIES];
static int nfacs, cur;
static uint64_t skew_ns;

// The address space of thread i. A blocked thread's saved cpu.mem is its process memory; the running thread uses
// K.cpu.mem, which is loaded at every switch. Waking a thread from another process must write through this, not wr32.
static uint8_t *thread_mem(int i) { return i == cur ? K.cpu.mem : thr[i].cpu.mem; }

static uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + skew_ns;
}

// The deadline of a PLARGE_INTEGER timeout argument (NULL = forever).
static uint64_t deadline_from(uint32_t ptr)
{
    struct timespec ts;
    int64_t v;

    if (!ptr || !in_guest(ptr, 8)) return NT_FOREVER;
    v = (int64_t)((uint64_t)rd32(ptr) | (uint64_t)rd32(ptr + 4) << 32);
    clock_gettime(CLOCK_REALTIME, &ts);
    return nt_deadline_ns(1, v, now_ns(), nt_from_unix_ns((uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + skew_ns));
}

static int thread_of_tid(uint32_t tid)
{
    for (int i = 0; i < MAX_THREADS; i++)
        if (thr[i].state != TS_FREE && thr[i].tid == tid) return i;
    return -1;
}

// A thread handle; 0 and the pseudo handle -2 mean the calling thread.
static int thread_of_handle(uint32_t h)
{
    object *o;

    if (h == 0 || h == 0xfffffffeu) return cur;
    o = ob_from_handle(h);
    return o && o->type == OB_THREAD ? (int)o->aux : -1;
}

static int live_threads(void)
{
    int n = 0;

    for (int i = 0; i < MAX_THREADS; i++) n += thr[i].state != TS_FREE && thr[i].state != TS_DEAD;
    return n;
}

static int proc_threads(int pi)
{
    int n = 0;

    for (int i = 0; i < MAX_THREADS; i++) n += thr[i].proc == pi && thr[i].state != TS_FREE && thr[i].state != TS_DEAD;
    return n;
}

static void wake(int i, uint32_t status)
{
    thr[i].state = TS_READY;
    thr[i].wait = WK_NONE;
    thr[i].deadline = NT_FOREVER;
    thr[i].cpu.r[0] = status;
}

static void threads_init(void)
{
    thr[0].state = TS_RUNNING;
    thr[0].proc = 0;
    thr[0].tid = 0x104;
    thr[0].teb = TEB;
    thr[0].deadline = NT_FOREVER;
    thr[0].fac = -1;
    thr[0].obj = ob_add(OB_THREAD, "", NULL);
    objs[thr[0].obj].aux = 0;
}

// -- waitable objects --

static int obj_waitable(const object *o)
{
    return o->type == OB_EVENT || o->type == OB_THREAD || o->type == OB_MUTANT || o->type == OB_SEMAPHORE || o->type == OB_PROCESS;
}

static int obj_ready(const object *o, int t)
{
    switch (o->type) {
    case OB_EVENT: case OB_THREAD: case OB_PROCESS: return o->signaled;
    case OB_MUTANT: return o->aux == 0 || o->aux == (uint32_t)t + 1;   // aux: owner thread + 1
    case OB_SEMAPHORE: return o->aux > 0;                               // aux: count, size: maximum
    default: return 0;
    }
}

static void obj_take(object *o, int t)
{
    if (o->type == OB_EVENT && o->auto_reset) o->signaled = 0;
    else if (o->type == OB_MUTANT) { o->aux = (uint32_t)t + 1; o->pos++; }
    else if (o->type == OB_SEMAPHORE) o->aux--;
}

// Satisfy the wait of thread t on objects ob[0..n) if possible: takes them and returns the wait result, else -1.
static int try_wait(int t, const int *ob, int n, int all)
{
    if (all) {
        for (int i = 0; i < n; i++) if (!obj_ready(&objs[ob[i]], t)) return -1;
        for (int i = 0; i < n; i++) obj_take(&objs[ob[i]], t);
        return 0;
    }
    for (int i = 0; i < n; i++)
        if (obj_ready(&objs[ob[i]], t)) { obj_take(&objs[ob[i]], t); return i; }
    return -1;
}

// Something was signaled: let the blocked waiters have it.
static void wake_check(void)
{
    for (int t = 0; t < MAX_THREADS; t++) {
        int r;

        if (thr[t].state != TS_BLOCKED || thr[t].wait != WK_OBJECTS) continue;
        if ((r = try_wait(t, thr[t].wait_obj, thr[t].nwait, thr[t].wait_all)) >= 0) wake(t, (uint32_t)r);
    }
}

static uint32_t do_wait(const int *ob, int n, int all, uint32_t timeout_ptr)
{
    thread *t = &thr[cur];
    int r;

    if (n < 1 || n > MAX_WAIT) return 0xC000000Du;                       // STATUS_INVALID_PARAMETER
    for (int i = 0; i < n; i++) if (!obj_waitable(&objs[ob[i]])) return 0xC0000024u;
    if ((r = try_wait(cur, ob, n, all)) >= 0) return (uint32_t)r;
    t->deadline = deadline_from(timeout_ptr);
    if (t->deadline <= now_ns()) { t->deadline = NT_FOREVER; return STATUS_TIMEOUT; }
    t->state = TS_BLOCKED;
    t->wait = WK_OBJECTS;
    t->nwait = n;
    t->wait_all = all;
    memcpy(t->wait_obj, ob, (size_t)n * sizeof *ob);
    return SVC_BLOCKED;
}

// NtWaitForSingleObject(handle, alertable, timeout *)
static uint32_t sys_wait_for_single_object(kernel *k)
{
    object *o = ob_from_handle(arg(0));
    int ix;

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    ix = (int)(o - objs);
    return do_wait(&ix, 1, 0, arg(2));
}

// NtWaitForMultipleObjects(count, handles *, wait type (0 all, 1 any), alertable, timeout *)
static uint32_t sys_wait_for_multiple_objects(kernel *k)
{
    int ix[MAX_WAIT];
    uint32_t n = arg(0), hp = arg(1);

    (void)k;
    if (n < 1 || n > MAX_WAIT) return 0xC000000Du;
    if (!in_guest(hp, 4 * n)) return STATUS_ACCESS_VIOLATION;
    for (uint32_t i = 0; i < n; i++) {
        object *o = ob_from_handle(rd32(hp + 4 * i));

        if (!o) return STATUS_INVALID_HANDLE;
        if (K.trace) fprintf(stderr, "  wait[%u] handle %#x type %s object %d\n", i, rd32(hp + 4 * i), ob_type_name(o->type), (int)(o - objs));
        ix[i] = (int)(o - objs);
    }
    return do_wait(ix, (int)n, arg(2) == 0, arg(4));
}

// NtDelayExecution(alertable, timeout *)
static uint32_t sys_delay_execution(kernel *k)
{
    thread *t = &thr[cur];

    (void)k;
    t->deadline = deadline_from(arg(1));
    if (t->deadline <= now_ns()) { t->deadline = NT_FOREVER; t->state = TS_READY; return STATUS_SUCCESS; }   // a zero sleep yields
    t->state = TS_BLOCKED;
    t->wait = WK_SLEEP;
    return SVC_BLOCKED;
}

static uint32_t sys_yield_execution(kernel *k)
{
    (void)k;
    thr[cur].state = TS_READY;
    return STATUS_SUCCESS;
}

// NtWaitForAlertByThreadId(address, timeout *) and NtAlertThreadByThreadId(thread id): the base of ntdll's condition
// variables, SRW locks and WaitOnAddress. An alert that comes first is remembered.
static uint32_t sys_wait_for_alert_by_thread_id(kernel *k)
{
    thread *t = &thr[cur];

    (void)k;
    if (t->alerted) { t->alerted = 0; return STATUS_ALERTED; }
    t->deadline = deadline_from(arg(1));
    if (t->deadline <= now_ns()) { t->deadline = NT_FOREVER; return STATUS_TIMEOUT; }
    t->state = TS_BLOCKED;
    t->wait = WK_ALERT;
    return SVC_BLOCKED;
}

static uint32_t sys_alert_thread_by_thread_id(kernel *k)
{
    int i = thread_of_tid(arg(0));

    (void)k;
    if (i < 0 || thr[i].state == TS_DEAD) return 0xC000000Bu;            // STATUS_INVALID_CID
    if (thr[i].state == TS_BLOCKED && thr[i].wait == WK_ALERT) wake(i, STATUS_ALERTED);
    else thr[i].alerted = 1;
    return STATUS_SUCCESS;
}

// -- events, mutants, semaphores --

// The object a create call just made (its handle is in *arg(0)), when `st` says it did.
static object *created_object(uint32_t st)
{
    uint32_t h = in_guest(arg(0), 4) ? rd32(arg(0)) : 0;

    return (st == STATUS_SUCCESS || st == 0x40000000u) && h ? ob_from_handle(h) : NULL;
}

// NtCreateMutant(handle *, access, OBJECT_ATTRIBUTES *, initial owner)
static uint32_t sys_create_mutant(kernel *k)
{
    uint32_t st = ob_create(2, OB_MUTANT, "NtCreateMutant");
    object *o = created_object(st);

    (void)k;
    if (o && st == STATUS_SUCCESS && arg(3)) { o->aux = (uint32_t)cur + 1; o->pos = 1; }
    return st;
}

// NtReleaseMutant(handle, previous count *)
static uint32_t sys_release_mutant(kernel *k)
{
    object *o = ob_from_handle(arg(0));

    (void)k;
    if (!o || o->type != OB_MUTANT) return STATUS_INVALID_HANDLE;
    if (o->aux != (uint32_t)cur + 1) return 0xC0000046u;                 // STATUS_MUTANT_NOT_OWNED
    if (arg(1) && in_guest(arg(1), 4)) wr32(arg(1), (uint32_t)o->pos);
    if (--o->pos == 0) { o->aux = 0; wake_check(); }
    return STATUS_SUCCESS;
}

// NtCreateSemaphore(handle *, access, OBJECT_ATTRIBUTES *, initial count, maximum count)
static uint32_t sys_create_semaphore(kernel *k)
{
    uint32_t st = ob_create(2, OB_SEMAPHORE, "NtCreateSemaphore");
    object *o = created_object(st);

    (void)k;
    if (o && st == STATUS_SUCCESS) { o->aux = arg(3); o->size = arg(4); }
    return st;
}

// NtReleaseSemaphore(handle, release count, previous count *)
static uint32_t sys_release_semaphore(kernel *k)
{
    object *o = ob_from_handle(arg(0));

    (void)k;
    if (!o || o->type != OB_SEMAPHORE) return STATUS_INVALID_HANDLE;
    if ((uint64_t)o->aux + arg(1) > o->size) return 0xC0000047u;         // STATUS_SEMAPHORE_LIMIT_EXCEEDED
    if (arg(2) && in_guest(arg(2), 4)) wr32(arg(2), o->aux);
    o->aux += arg(1);
    wake_check();
    return STATUS_SUCCESS;
}

static uint32_t sys_open_mutant(kernel *k) { (void)k; return ob_open(2, OB_MUTANT, "NtOpenMutant"); }
static uint32_t sys_open_semaphore(kernel *k) { (void)k; return ob_open(2, OB_SEMAPHORE, "NtOpenSemaphore"); }

// -- threads --

// A new thread starts the way the kernel starts one: in LdrInitializeThunk with a CONTEXT whose pc is
// RtlUserThreadStart(start, param); the loader does its per-thread work and then NtContinues into it.
// `pi` is the process the thread belongs to; all of its memory comes from that address space.
static int thread_create(int pi, uint32_t start, uint32_t param, uint32_t stack_size, int suspended, int fac)
{
    process *p = &procs[pi];
    uint32_t stack, teb, ctx;
    thread *t;
    int i, obj;

    for (i = 0; i < MAX_THREADS && thr[i].state != TS_FREE; i++) ;
    if (i == MAX_THREADS) return -1;
    if (stack_size < 0x10000 || stack_size > 0x400000) stack_size = 0x100000;
    stack = proc_alloc(p, stack_size);
    teb = proc_alloc(p, 0x1000);
    ctx = proc_alloc(p, 0x1000);
    if (!stack || !teb || !ctx) return -1;
    if ((obj = ob_add(OB_THREAD, "", NULL)) < 0) return -1;
    t = &thr[i];
    memset(t, 0, sizeof *t);
    t->proc = pi;
    t->tid = next_tid;
    next_tid += 4;
    t->teb = teb;
    t->obj = obj;
    t->fac = fac;
    t->fresh = fac >= 0;
    t->deadline = NT_FOREVER;
    objs[obj].aux = (uint32_t)i;

    mem_wr32(p->mem, teb + 0x04, stack + stack_size);                    // NtTib.StackBase
    mem_wr32(p->mem, teb + 0x08, stack);                                 // NtTib.StackLimit
    mem_wr32(p->mem, teb + 0x18, teb);                                   // NtTib.Self
    mem_wr32(p->mem, teb + 0x20, p->pid);                                // ClientId.UniqueProcess
    mem_wr32(p->mem, teb + 0x24, t->tid);                                // ClientId.UniqueThread
    mem_wr32(p->mem, teb + 0x30, PEB);                                   // ProcessEnvironmentBlock
    mem_wr32(p->mem, ctx + 0x04, start);                                 // r0
    mem_wr32(p->mem, ctx + 0x08, param);                                 // r1
    mem_wr32(p->mem, ctx + 0x38, stack + stack_size - 0x20);             // sp
    mem_wr32(p->mem, ctx + 0x40, K.rtl_start);                           // pc
    mem_wr32(p->mem, ctx + 0x44, 0x01000000);                            // cpsr: Thumb

    t->cpu.mem = p->mem;
    t->cpu.mem_size = GUEST_SIZE;
    t->cpu.r[0] = ctx;
    t->cpu.r[1] = K.ntdll_base;
    t->cpu.r[13] = stack + stack_size - 0x40;
    t->cpu.r[14] = RETURN_TRAP | 1;
    t->cpu.r[15] = K.ldr_init & ~1u;
    t->cpu.tpidrurw = teb;
    t->cpu.tpidruro = teb;
    t->state = suspended ? TS_SUSPENDED : TS_READY;
    return i;
}

static uint32_t thread_id_of(int i) { return thr[i].tid; }
static int thread_object_of(int i) { return thr[i].obj; }
static int cur_thread(void) { return cur; }

// Creation failed after the thread was built: drop every thread that points at that process.
static void process_threads_forget(int pi)
{
    for (int i = 0; i < MAX_THREADS; i++)
        if (thr[i].proc == pi && thr[i].state != TS_FREE && thr[i].state != TS_DEAD) {
            thr[i].state = TS_FREE;
            thr[i].wait = WK_NONE;
        }
}

// NtCreateThreadEx(handle *, access, OBJECT_ATTRIBUTES *, process, start, argument, flags, zero bits, stack size,
// maximum stack size, PS_ATTRIBUTE_LIST *). The attribute list may ask for the ClientId (3) and the TEB address (1).
static uint32_t sys_create_thread_ex(kernel *k)
{
    uint32_t st, alist = arg(10), stack = arg(9) ? arg(9) : arg(8);
    int i, pi = process_of_handle(arg(3));

    (void)k;
    if (!in_guest(arg(0), 4)) return STATUS_ACCESS_VIOLATION;
    if (pi < 0) return STATUS_INVALID_HANDLE;
    if ((i = thread_create(pi, arg(4), arg(5), stack, (arg(6) & 1) != 0, -1)) < 0) return 0xC000009Au;
    if ((st = put_handle(arg(0), thr[i].obj))) return st;
    if (alist && in_guest(alist, 4)) {
        uint32_t total = rd32(alist);

        for (uint32_t off = 4; off + 16 <= total && in_guest(alist + off, 16); off += 16) {
            uint32_t attr = rd32(alist + off) & 0xffff, value = rd32(alist + off + 8), retlen = rd32(alist + off + 12);

            if (attr == 3 && in_guest(value, 8)) { wr32(value, procs[pi].pid); wr32(value + 4, thr[i].tid); if (retlen && in_guest(retlen, 4)) wr32(retlen, 8); }
            else if (attr == 1 && in_guest(value, 4)) { wr32(value, thr[i].teb); if (retlen && in_guest(retlen, 4)) wr32(retlen, 4); }
        }
    }
    fprintf(stderr, "nt-boot: thread %#x created in process %#x, start %#x(%#x)%s\n", thr[i].tid, procs[pi].pid, arg(4), arg(5),
            (arg(6) & 1) ? " suspended" : "");
    return STATUS_SUCCESS;
}

// NtWriteVirtualMemory / NtReadVirtualMemory(process, base, buffer, size, bytes *): copy between this process and another one.
static uint32_t vm_copy(int write)
{
    int pi = process_of_handle(arg(0));
    uint32_t base = arg(1), buf = arg(2), n = arg(3);

    if (pi < 0) return STATUS_INVALID_HANDLE;
    if (!procs[pi].mem || !in_guest(base, n) || !in_guest(buf, n)) return 0xC0000005u;
    if (write) memmove(procs[pi].mem + base, K.cpu.mem + buf, n);
    else memmove(K.cpu.mem + buf, procs[pi].mem + base, n);
    if (arg(4) && in_guest(arg(4), 4)) wr32(arg(4), n);
    return STATUS_SUCCESS;
}
static uint32_t sys_write_virtual_memory(kernel *k) { (void)k; return vm_copy(1); }
static uint32_t sys_read_virtual_memory(kernel *k) { (void)k; return vm_copy(0); }

// NtOpenProcess(handle *, access, OBJECT_ATTRIBUTES *, CLIENT_ID *): csrss opens the process a client just created.
static uint32_t sys_open_process(kernel *k)
{
    uint32_t cid = arg(3), pid, tid;

    (void)k;
    if (!in_guest(cid, 8)) return STATUS_ACCESS_VIOLATION;
    pid = rd32(cid); tid = rd32(cid + 4);
    if (!pid && tid) {                               // only a thread id: its process
        for (int i = 0; i < MAX_THREADS; i++)
            if (thr[i].state != TS_FREE && thr[i].tid == tid) pid = procs[thr[i].proc].pid;
    }
    for (int pi = 0; pi < nprocs; pi++)
        if (procs[pi].pid == pid && procs[pi].obj >= 0) return put_handle(arg(0), procs[pi].obj);
    return 0xC000000Bu;                              // STATUS_INVALID_CID
}

// NtOpenThread(handle *, access, OBJECT_ATTRIBUTES *, CLIENT_ID *)
static uint32_t sys_open_thread(kernel *k)
{
    uint32_t cid = arg(3);

    (void)k;
    if (!in_guest(cid, 8)) return STATUS_ACCESS_VIOLATION;
    for (int i = 0; i < MAX_THREADS; i++)
        if (thr[i].state != TS_FREE && thr[i].tid == rd32(cid + 4)) return put_handle(arg(0), thread_object_of(i));
    return 0xC000000Bu;
}

// NtResumeThread(handle, previous suspend count *)
static uint32_t sys_resume_thread(kernel *k)
{
    int i = thread_of_handle(arg(0));

    (void)k;
    if (i < 0) return STATUS_INVALID_HANDLE;
    if (arg(1) && in_guest(arg(1), 4)) wr32(arg(1), thr[i].state == TS_SUSPENDED);
    if (thr[i].state == TS_SUSPENDED) thr[i].state = TS_READY;
    return STATUS_SUCCESS;
}

// The last thread of a process is gone: signal its process object and wake whoever waits on it.
static void process_mark_exited(int pi, uint32_t status)
{
    if (procs[pi].exited) return;
    procs[pi].exited = 1;
    procs[pi].exit_status = status;
    if (procs[pi].obj >= 0) objs[procs[pi].obj].signaled = 1;
    wake_check();
    if (!live_threads()) {                // every process is gone: the run is over
        K.full_status = status;
        K.status = (int)(status & 0xff);
        K.exited = 1;
    }
}

static void thread_die(int i, uint32_t status)
{
    if (thr[i].state == TS_DEAD) return;
    thr[i].state = TS_DEAD;
    thr[i].wait = WK_NONE;
    thr[i].exit_status = status;
    objs[thr[i].obj].signaled = 1;
    if (!proc_threads(thr[i].proc)) process_mark_exited(thr[i].proc, status);
    else wake_check();
}

// NtTerminateProcess(handle, status): the process object's threads all die.
static void process_terminate(int pi, uint32_t status)
{
    for (int i = 0; i < MAX_THREADS; i++)
        if (thr[i].proc == pi && thr[i].state != TS_FREE && thr[i].state != TS_DEAD) {
            thr[i].state = TS_DEAD;
            thr[i].wait = WK_NONE;
            thr[i].exit_status = status;
            objs[thr[i].obj].signaled = 1;
        }
    process_mark_exited(pi, status);
}

// NtTerminateThread(handle, status)
static uint32_t sys_terminate_thread(kernel *k)
{
    int i = thread_of_handle(arg(0));

    (void)k;
    if (i < 0) return STATUS_INVALID_HANDLE;
    thread_die(i, arg(1));
    return i == cur ? SVC_BLOCKED : STATUS_SUCCESS;
}

// NtQueryInformationThread(handle, class, buffer, length, return length *): only ThreadBasicInformation so far.
static uint32_t sys_query_information_thread(kernel *k)
{
    int i = thread_of_handle(arg(0));
    uint32_t buf = arg(2);

    (void)k;
    if (i < 0) return STATUS_INVALID_HANDLE;
    if (arg(1) == 12) {                                                  // ThreadAmILastThread: ULONG, 1 when no other thread of the process lives
        int others = 0;

        if (arg(3) < 4) return 0xC0000004u;
        if (!in_guest(buf, 4)) return STATUS_ACCESS_VIOLATION;
        for (int j = 0; j < MAX_THREADS; j++)
            if (j != i && thr[j].proc == thr[i].proc && thr[j].state != TS_DEAD && thr[j].state != TS_FREE) others = 1;
        wr32(buf, !others);
        if (arg(4) && in_guest(arg(4), 4)) wr32(arg(4), 4);
        return STATUS_SUCCESS;
    }
    if (arg(1) == 0x14) {                                                // ThreadIsTerminated: ULONG
        if (arg(3) < 4) return 0xC0000004u;
        if (!in_guest(buf, 4)) return STATUS_ACCESS_VIOLATION;
        wr32(buf, thr[i].state == TS_DEAD);
        if (arg(4) && in_guest(arg(4), 4)) wr32(arg(4), 4);
        return STATUS_SUCCESS;
    }
    if (arg(1) == 1) {                                                   // ThreadTimes: KERNEL_USER_TIMES (creation, exit, kernel, user)
        if (arg(3) < 0x20) return 0xC0000004u;
        if (!in_guest(buf, 0x20)) return STATUS_ACCESS_VIOLATION;
        memset(K.cpu.mem + buf, 0, 0x20);                                // CPU time is not accounted: all zero
        if (arg(4) && in_guest(arg(4), 4)) wr32(arg(4), 0x20);
        return STATUS_SUCCESS;
    }
    if (arg(1) != 0) return STATUS_INVALID_INFO_CLASS;
    if (arg(3) < 0x1c) return 0xC0000004u;                               // STATUS_INFO_LENGTH_MISMATCH
    if (!in_guest(buf, 0x1c)) return STATUS_ACCESS_VIOLATION;
    wr32(buf + 0x00, thr[i].state == TS_DEAD ? thr[i].exit_status : 0x103);   // ExitStatus, STILL_ACTIVE
    wr32(buf + 0x04, thr[i].teb);                                        // TebBaseAddress
    wr32(buf + 0x08, procs[thr[i].proc].pid);                            // ClientId.UniqueProcess
    wr32(buf + 0x0c, thr[i].tid);                                        // ClientId.UniqueThread
    wr32(buf + 0x10, 1);                                                 // AffinityMask
    wr32(buf + 0x14, 8);                                                 // Priority
    wr32(buf + 0x18, 8);                                                 // BasePriority
    if (arg(4) && in_guest(arg(4), 4)) wr32(arg(4), 0x1c);
    return STATUS_SUCCESS;
}

// -- I/O completion ports and worker factories --
// A completion port is a FIFO of packets. A worker factory is bound to a port and starts its worker threads at
// StartRoutine(StartParameter) when packets wait and no worker is idle; workers take packets with
// NtWaitForWorkViaWorkerFactory. Threads on a plain port take them with NtRemoveIoCompletion.

static int fac_count(int fi, int state, int fresh_only)
{
    int n = 0;

    for (int i = 0; i < MAX_THREADS; i++)
        if (thr[i].fac == fi && thr[i].state != TS_FREE && thr[i].state != TS_DEAD && (state < 0 || thr[i].state == state) && (!fresh_only || thr[i].fresh)) n++;
    return n;
}

static void factory_spawn(int fi)
{
    factory *f = &facs[fi];
    unsigned cap = f->max && f->max < MAX_WORKERS ? f->max : MAX_WORKERS;

    if ((unsigned)fac_count(fi, -1, 0) >= cap) return;
    if (fac_count(fi, TS_BLOCKED, 0) || fac_count(fi, -1, 1)) return;   // an idle or not yet started worker will take it
    if (thread_create(f->proc, f->start, f->param, 0, 0, fi) >= 0)
        fprintf(stderr, "nt-boot: worker factory %d starts worker thread %#x at %#x(%#x)\n", fi, next_tid - 4, f->start, f->param);
}

// What NtWaitForWorkViaWorkerFactory reports besides the packets: how many, and the deferred work (always none).
// `mem` is the address space of the thread the packet is for, which is not always the running thread's.
static void worker_result(uint8_t *mem, uint32_t returned, uint32_t deferred, uint32_t count)
{
    if (returned && in_guest(returned, 4)) mem_wr32(mem, returned, count);
    if (deferred && in_guest(deferred, 16)) memset(mem + deferred, 0, 16);
}

// Trace aid (-t): show what a worker thread gets back from NtWaitForWorkViaWorkerFactory (the whole packet buffer).
static void worker_trace(const uint8_t *mem, const thread *t, uint32_t buf, uint32_t cap, uint32_t returned, const char *what)
{
    if (!K.trace || !buf || !in_guest(buf, 16)) return;
    fprintf(stderr, "nt-boot: worker wait %s tid %#x packets %#x capacity %u returned %u:", what, t->tid, buf, cap, returned);
    for (uint32_t i = 0; i < cap && i < 8 && in_guest(buf + 16 * i, 16); i++) {
        uint32_t w[4];

        memcpy(w, mem + buf + 16 * i, 16);
        fprintf(stderr, " [%u: %x %x %x %x]", i, w[0], w[1], w[2], w[3]);
    }
    fputc('\n', stderr);
}

// Fill the packet into thread t's buffers. `mem` is t's address space: a port pump can run in another process's
// syscall, and the packet belongs to the waiter's memory, not to the caller's.
static void fill_packet(uint8_t *mem, const thread *t, const ioq_packet *pk)
{
    if (t->wait == WK_PORT) {
        if (t->out[0] && in_guest(t->out[0], 4)) mem_wr32(mem, t->out[0], pk->key);
        if (t->out[1] && in_guest(t->out[1], 4)) mem_wr32(mem, t->out[1], pk->apc);
        if (t->out[2] && in_guest(t->out[2], 8)) { mem_wr32(mem, t->out[2], pk->status); mem_wr32(mem, t->out[2] + 4, pk->info); }
    } else {                                   // worker: FILE_IO_COMPLETION_INFORMATION, packets returned, no deferred work
        if (in_guest(t->out[0], 16)) { mem_wr32(mem, t->out[0], pk->key); mem_wr32(mem, t->out[0] + 4, pk->apc); mem_wr32(mem, t->out[0] + 8, pk->status); mem_wr32(mem, t->out[0] + 12, pk->info); }
        worker_result(mem, t->out[1], t->out[2], 1);
        worker_trace(mem, t, t->out[0], t->cap, 1, "packet");
    }
}

// Hand queued packets to the threads waiting on port object `po`; start a worker if some are left over.
static void port_pump(int po)
{
    object *p = &objs[po];

    while (p->q && ioq_count(p->q)) {
        ioq_packet pk;
        int i;

        for (i = 0; i < MAX_THREADS; i++)
            if (thr[i].state == TS_BLOCKED && thr[i].port == po && (thr[i].wait == WK_PORT || thr[i].wait == WK_FACTORY)) break;
        if (i == MAX_THREADS) break;
        ioq_pop(p->q, &pk);
        fill_packet(thread_mem(i), &thr[i], &pk);
        wake(i, STATUS_SUCCESS);
    }
    for (int fi = 0; fi < nfacs; fi++)
        if (facs[fi].port == po && p->q && ioq_count(p->q)) factory_spawn(fi);
}

static object *port_from_handle(uint32_t h)
{
    object *o = ob_from_handle(h);

    return o && o->type == OB_IOPORT && o->q ? o : NULL;
}

// NtCreateIoCompletion(handle *, access, OBJECT_ATTRIBUTES *, concurrent thread count)
static uint32_t sys_create_io_completion(kernel *k)
{
    uint32_t st = ob_create(2, OB_IOPORT, "NtCreateIoCompletion");
    object *o = created_object(st);

    (void)k;
    if (o && !o->q) {
        if (!(o->q = malloc(sizeof *o->q))) return 0xC000009Au;
        ioq_init(o->q);
    }
    return st;
}

// NtSetIoCompletion(port, key context, apc context, io status, io status information)
static uint32_t sys_set_io_completion(kernel *k)
{
    object *p = port_from_handle(arg(0));
    ioq_packet pk = { arg(1), arg(2), arg(3), arg(4) };

    (void)k;
    if (!p) return STATUS_INVALID_HANDLE;
    if (ioq_push(p->q, pk)) return 0xC000009Au;
    port_pump((int)(p - objs));
    return STATUS_SUCCESS;
}

// Take a packet now or block until one comes: the common part of NtRemoveIoCompletion and the worker wait.
static uint32_t take_packet(object *p, int kind, uint32_t o0, uint32_t o1, uint32_t o2, uint32_t timeout_ptr)
{
    thread *t = &thr[cur];
    ioq_packet pk;

    t->wait = kind;
    t->out[0] = o0; t->out[1] = o1; t->out[2] = o2;
    if (ioq_pop(p->q, &pk) == 0) { fill_packet(K.cpu.mem, t, &pk); t->wait = WK_NONE; return STATUS_SUCCESS; }
    t->deadline = deadline_from(timeout_ptr);
    if (t->deadline <= now_ns()) { t->deadline = NT_FOREVER; t->wait = WK_NONE; return STATUS_TIMEOUT; }
    t->state = TS_BLOCKED;
    t->port = (int)(p - objs);
    return SVC_BLOCKED;
}

// NtRemoveIoCompletion(port, key context *, apc context *, io status block *, timeout *)
static uint32_t sys_remove_io_completion(kernel *k)
{
    object *p = port_from_handle(arg(0));

    (void)k;
    if (!p) return STATUS_INVALID_HANDLE;
    return take_packet(p, WK_PORT, arg(1), arg(2), arg(3), arg(4));
}

// NtCreateWorkerFactory(handle *, access, OBJECT_ATTRIBUTES *, completion port, process, start routine,
// start parameter, maximum thread count, stack reserve, stack commit)
static uint32_t sys_create_worker_factory(kernel *k)
{
    object *port = port_from_handle(arg(3)), *o;
    uint32_t st;
    int pi = process_of_handle(arg(4));

    (void)k;
    if (!port) return STATUS_INVALID_HANDLE;
    if (pi < 0) return STATUS_INVALID_HANDLE;
    if (nfacs == MAX_FACTORIES) return 0xC000009Au;
    if ((st = ob_create(2, OB_FACTORY, "NtCreateWorkerFactory")) || !(o = created_object(st))) return st;
    facs[nfacs] = (factory){ .obj = (int)(o - objs), .port = (int)(port - objs), .proc = pi, .start = arg(5), .param = arg(6), .max = arg(7) };
    o->fac = nfacs++;
    return STATUS_SUCCESS;
}

static int factory_of_handle(uint32_t h)
{
    object *o = ob_from_handle(h);

    return o && o->type == OB_FACTORY ? o->fac : -1;
}

// NtSetInformationWorkerFactory(handle, class, buffer, length): the thread maximum (5) is the only one that matters.
static uint32_t sys_set_information_worker_factory(kernel *k)
{
    int fi = factory_of_handle(arg(0));

    (void)k;
    if (fi < 0) return STATUS_INVALID_HANDLE;
    if (arg(1) == 5 && arg(3) >= 4 && in_guest(arg(2), 4)) facs[fi].max = rd32(arg(2));
    return STATUS_SUCCESS;
}

// NtReleaseWorkerFactoryWorker(handle): "there is work in the pool's own queue". An idle worker wakes with an empty packet;
// otherwise the release is kept as a credit that the next NtWaitForWorkViaWorkerFactory takes, and a worker is started.
static uint32_t sys_release_worker_factory_worker(kernel *k)
{
    int fi = factory_of_handle(arg(0));

    (void)k;
    if (fi < 0) return STATUS_INVALID_HANDLE;
    for (int i = 0; i < MAX_THREADS; i++)
        if (thr[i].state == TS_BLOCKED && thr[i].wait == WK_FACTORY && thr[i].fac == fi) {
            uint8_t *mem = thread_mem(i);

            if (in_guest(thr[i].out[0], 16)) memset(mem + thr[i].out[0], 0, 16);
            worker_result(mem, thr[i].out[1], thr[i].out[2], 1);   // the release packet: all zero
            wake(i, STATUS_SUCCESS);
            return STATUS_SUCCESS;
        }
    facs[fi].credits++;
    factory_spawn(fi);
    return STATUS_SUCCESS;
}

static uint32_t alpc_send_wait_receive(uint32_t handle, uint32_t flags, uint32_t send, uint32_t recv, uint32_t lenp, uint32_t attrs, uint32_t timeout);

// WORKER_FACTORY_DEFERRED_WORK { PORT_MESSAGE *AlpcSendMessage; HANDLE AlpcSendMessagePort; ULONG AlpcSendMessageFlags;
// ULONG Flags }. TpCallbackSendAlpcMessageOnCompletion (rpcrt4 uses it for the reply to an RPC request) leaves the
// message there; the kernel sends it when the worker comes back for more work.
static void worker_deferred_send(uint32_t def)
{
    uint32_t msg, port, flags;

    if (!def || !in_guest(def, 16)) return;
    msg = rd32(def); port = rd32(def + 4); flags = rd32(def + 8);
    if (!msg) return;
    if (K.trace) fprintf(stderr, "nt-boot: deferred ALPC send tid %#x port %#x flags %#x msg %#x\n", thr[cur].tid, port, flags, msg);
    memset(K.cpu.mem + def, 0, 16);
    alpc_send_wait_receive(port, flags, msg, 0, 0, 0, 0);
}

// NtWaitForWorkViaWorkerFactory(handle, packets *, capacity, packets returned *, deferred work *): a worker asks for its next packet.
static uint32_t sys_wait_for_work_via_worker_factory(kernel *k)
{
    int fi = factory_of_handle(arg(0));

    (void)k;
    if (fi < 0) return STATUS_INVALID_HANDLE;
    worker_deferred_send(arg(4));
    thr[cur].fresh = 0;
    thr[cur].cap = arg(2);
    if (!ioq_count(objs[facs[fi].port].q) && facs[fi].credits) {      // a release is waiting: an empty packet
        facs[fi].credits--;
        if (in_guest(arg(1), 16)) memset(K.cpu.mem + arg(1), 0, 16);
        worker_result(K.cpu.mem, arg(3), arg(4), 1);   // the release packet: all zero
        worker_trace(K.cpu.mem, &thr[cur], arg(1), arg(2), 1, "release");
        return STATUS_SUCCESS;
    }
    return take_packet(&objs[facs[fi].port], WK_FACTORY, arg(1), arg(3), arg(4), 0);
}

// -- ALPC --
// A connection port (kind 1) is created by the server. A client connect makes a pair of communication ports (the
// client's, kind 3, and the server's, kind 2) and queues a connection request on the connection port; the server
// receives it (a thread, or a completion packet when the port is associated with an IO completion port) and accepts
// it, which wakes the client. Requests go to the peer's queue; a reply is handed to the thread waiting for that id.
// Message data is copied at send time (up to ALPC_DATA bytes) and written into the receiver's buffer at receive time.
#define ALPC_HDR 0x18                  // 32-bit PORT_MESSAGE
#define ALPC_DATA 320
#define ALPC_QMAX 16
#define ALPC_CONNECTION_REQUEST 10
#define ALPC_REQUEST 1
#define ALPC_REPLY 2
#define ALPC_SYNC_REQUEST 0x20000
typedef struct { uint16_t type, len; uint32_t pid, tid, id; int from; uint32_t vobj, vsize; uint8_t data[ALPC_DATA]; } amsg;   // vobj: section object + 1 of a data view (0 none)
typedef struct {
    int kind;                          // 0 not a port, 1 connection, 2 server communication, 3 client communication
    int peer;                          // communication ports: the other end
    int parent;                        // server communication ports: the connection port that accepted them
    int comp;                          // associated IO completion port object, -1 none
    uint32_t key;                      // its completion key
    uint32_t ctx;                      // server communication ports: the PortContext given to NtAlpcAcceptConnectPort
    uint32_t vbase, vsize;             // client ports (legacy connect): where the client's view was mapped in the server
    int responder;                     // client ports: the kernel answers requests itself (rpc_respond), nobody serves the port
    amsg q[ALPC_QMAX];
    unsigned head, n;
} alpcp;
static alpcp ap[MAX_OBJECTS];
static uint32_t alpc_msgid;
static struct { uint32_t id; int client; } alpc_pend[32];   // connection request or sync request id -> client port

static void alpc_new(int o, int kind) { memset(&ap[o], 0, sizeof ap[o]); ap[o].kind = kind; ap[o].peer = -1; ap[o].parent = -1; ap[o].comp = -1; }

static void alpc_pend_add(uint32_t id, int client)
{
    for (unsigned i = 0; i < 32; i++) if (!alpc_pend[i].id) { alpc_pend[i].id = id; alpc_pend[i].client = client; return; }
}

static int alpc_pend_take(uint32_t id)
{
    for (unsigned i = 0; i < 32; i++)
        if (id && alpc_pend[i].id == id) { int c = alpc_pend[i].client; alpc_pend[i].id = 0; return c; }
    return -1;
}

// Write message m into thread i's buffer `buf` (length in `lenp`). 0 or STATUS_BUFFER_TOO_SMALL.
static uint32_t alpc_seq;

// The Context message attribute (ALPC_CONTEXT_ATTR: PortContext, MessageContext, Sequence, MessageId, CallbackId; 20
// bytes in a 32-bit process), when the receive attributes buffer has room for it: it sits after the 8-byte header and
// after the larger-numbered attributes that were allocated (security 12 bytes, data view 16 bytes). smss reads the
// PortContext of a request from it (the pointer it passed to NtAlpcAcceptConnectPort); a NULL one is refused.
static void alpc_write_context(uint8_t *mem, uint32_t attrs, const amsg *m)
{
    uint32_t alloc, valid, off = 8, ctx = 0;

    if (!attrs || attrs + 8 > GUEST_SIZE) return;
    memcpy(&alloc, mem + attrs, 4);
    if (!(alloc & 0x20000000u)) return;
    if (alloc & 0x80000000u) off += 12;
    if (alloc & 0x40000000u) off += 16;
    if (attrs + off + 20 > GUEST_SIZE) return;
    if (m->type == ALPC_REQUEST && m->from >= 0 && ap[m->from].peer >= 0) ctx = ap[ap[m->from].peer].ctx;
    memset(mem + attrs + off, 0, 20);
    memcpy(mem + attrs + off, &ctx, 4);                // PortContext; MessageContext stays 0
    { uint32_t seq = ++alpc_seq; memcpy(mem + attrs + off + 8, &seq, 4); }
    memcpy(mem + attrs + off + 12, &m->id, 4);         // MessageId
    memcpy(&valid, mem + attrs + 4, 4);
    valid |= 0x20000000u;
    memcpy(mem + attrs + 4, &valid, 4);
}

// The data view attribute (ALPC_DATA_VIEW_ATTR: Flags, SectionHandle, ViewBase, ViewSize; 16 bytes), after the security attribute
// when that one is allocated. Written for a connection request that carries a client view, mapped into the receiver's process.
// csrss refuses a connection that arrives without it.
static void alpc_write_view(int ti, uint32_t attrs, const amsg *m)
{
    uint8_t *mem = thread_mem(ti);
    uint32_t alloc, valid, off = 8, base, size = m->vsize;
    object *o;

    if (!m->vobj || !attrs || attrs + 8 > GUEST_SIZE) return;
    memcpy(&alloc, mem + attrs, 4);
    if (!(alloc & 0x40000000u)) return;
    if (alloc & 0x80000000u) off += 12;
    if (attrs + off + 16 > GUEST_SIZE) return;
    o = &objs[m->vobj - 1];
    if (!size) size = (uint32_t)o->size;
    if (!(base = map_shared_into(thr[ti].proc, o, size))) return;
    if (m->from >= 0) { ap[m->from].vbase = base; ap[m->from].vsize = size; }
    memset(mem + attrs + off, 0, 16);
    memcpy(mem + attrs + off + 8, &base, 4);
    memcpy(mem + attrs + off + 12, &size, 4);
    memcpy(&valid, mem + attrs + 4, 4);
    valid |= 0x40000000u;
    memcpy(mem + attrs + 4, &valid, 4);
    if (K.trace) fprintf(stderr, "nt-boot: ALPC data view: section object %d mapped at %#x size %#x in pid %#x\n", m->vobj - 1, base, size, procs[thr[ti].proc].pid);
}

static uint32_t alpc_deliver(int i, uint32_t buf, uint32_t lenp, uint32_t attrs, const amsg *m)
{
    uint8_t *mem = thread_mem(i);
    uint32_t total = ALPC_HDR + m->len, cap;

    if (!buf || buf + total > GUEST_SIZE) return 0xC0000005u;
    if (lenp && lenp + 4 <= GUEST_SIZE) {
        memcpy(&cap, mem + lenp, 4);
        if (cap && cap < total) return 0xC0000023u;
        memcpy(mem + lenp, &total, 4);
    }
    if (K.trace) fprintf(stderr, "nt-boot: ALPC deliver to tid %#x at %#x: type %u len %u id %u client %#x.%#x\n", thr[i].tid, buf, m->type, m->len, m->id, m->pid, m->tid);
    memset(mem + buf, 0, ALPC_HDR);
    memcpy(mem + buf, &m->len, 2);
    { uint16_t t16 = (uint16_t)total; memcpy(mem + buf + 2, &t16, 2); }
    memcpy(mem + buf + 4, &m->type, 2);
    memcpy(mem + buf + 8, &m->pid, 4);
    memcpy(mem + buf + 12, &m->tid, 4);
    memcpy(mem + buf + 16, &m->id, 4);
    memcpy(mem + buf + ALPC_HDR, m->data, m->len);
    alpc_write_context(mem, attrs, m);
    alpc_write_view(i, attrs, m);
    return 0;
}

// Read the message at guest address msg into m.
static void alpc_read(uint32_t msg, amsg *m)
{
    memset(m, 0, sizeof *m);
    m->len = rd16(msg);
    if (m->len > ALPC_DATA) m->len = ALPC_DATA;
    if (in_guest(msg + ALPC_HDR, m->len)) memcpy(m->data, K.cpu.mem + msg + ALPC_HDR, m->len);
    m->id = rd32(msg + 0x10);
    m->pid = procs[curproc].pid;
    m->tid = rd32(K.cpu.tpidrurw + 0x24);
    m->from = -1;
}

// A blocked thread waiting on port po (id 0: any message, else the reply to that request).
static int alpc_waiter(int po, uint32_t id)
{
    for (int i = 0; i < MAX_THREADS; i++)
        if (thr[i].state == TS_BLOCKED && thr[i].wait == WK_ALPC && thr[i].port == po && (thr[i].out[2] == 0 || thr[i].out[2] == id)) return i;
    return -1;
}

static void alpc_to_waiter(int i, const amsg *m)
{
    wake(i, alpc_deliver(i, thr[i].out[0], thr[i].out[1], thr[i].attrs, m));
}

// Queue a message on port po: a waiting receiver gets it at once, otherwise it waits in the queue and the port's
// completion port (if any) gets a packet. A server receive on the connection port also receives the messages of its
// accepted communication ports (the real smss serves both from one callback on the connection port handle).
static void alpc_post(int po, const amsg *m)
{
    alpcp *a = &ap[po];
    uint32_t id = m->type == ALPC_REPLY ? m->id : 0;
    int i = alpc_waiter(po, id);

    if (i < 0 && a->kind == 2 && a->parent >= 0) i = alpc_waiter(a->parent, id);
    if (i >= 0) { alpc_to_waiter(i, m); return; }
    if (a->n == ALPC_QMAX) return;
    a->q[(a->head + a->n++) % ALPC_QMAX] = *m;
    if (a->comp >= 0 && objs[a->comp].q) {
        ioq_packet pk = { a->key, 0, 0, 0 };

        ioq_push(objs[a->comp].q, pk);
        port_pump(a->comp);
    }
}

static int alpc_pop_one(int po, amsg *m)
{
    alpcp *a = &ap[po];

    if (!a->n) return 0;
    *m = a->q[a->head];
    a->head = (a->head + 1) % ALPC_QMAX;
    a->n--;
    return 1;
}

// The next message a receive on po takes: its own queue, or (connection port) the queue of a communication port it
// accepted.
static int alpc_pop(int po, amsg *m)
{
    if (alpc_pop_one(po, m)) return 1;
    if (ap[po].kind == 1)
        for (int i = 0; i < MAX_OBJECTS; i++)
            if (ap[i].kind == 2 && ap[i].parent == po && alpc_pop_one(i, m)) return 1;
    return 0;
}

// NtAlpcCreatePort(handle *, OBJECT_ATTRIBUTES *, ALPC_PORT_ATTRIBUTES *)
// NtDeviceIoControlFile(handle, event, apc, apc context, IO_STATUS_BLOCK *, code, in, in len, out, out len). Only the console
// driver (\\Device\\ConDrv, a handle with nothing behind it) is accepted: every code succeeds and returns no data.
static uint32_t sys_device_io_control_file(kernel *k)
{
    object *o = file_from_handle(arg(0));

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    if (o->fd < 0 && (!strcasecmp(o->name, "\\Device\\CNG") || !strcasecmp(o->name, "\\Device\\KsecDD"))) { // CNG: answer every code with random bytes (the contract of each code is not decoded)
        uint32_t out = arg(8), olen = arg(9);

        fprintf(stderr, "nt-boot: \\Device\\CNG ioctl %#x (in %u, out %u bytes) answered with random data\n", arg(5), arg(7), olen);
        if (olen && in_guest(out, olen))
            for (uint32_t i = 0; i < olen; i++) K.cpu.mem[out + i] = (uint8_t)random();
        put_iosb(arg(4), STATUS_SUCCESS, olen);
        return STATUS_SUCCESS;
    }
    if (o->fd >= 0 || strncasecmp(o->name, "\\Device\\ConDrv", 14)) return STATUS_NOT_IMPLEMENTED;
    put_iosb(arg(4), STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

// NtCreateNamedPipeFile(handle *, access, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, share, disposition, options, ...): a pipe server end is
// a virtual file under \\Device\\NamedPipe; nobody connects to it (no client program talks over a pipe here).
static uint32_t sys_create_named_pipe_file(kernel *k)
{
    char path[384];
    uint32_t st = oa_path(arg(2), path, sizeof path);

    (void)k;
    if (st) return st;
    fprintf(stderr, "nt-boot: NtCreateNamedPipeFile \"%s\"\n", path);
    if (!strncasecmp(path, "\\??\\PIPE\\", 8)) {                       // the DOS device name of \\Device\\NamedPipe
        char moved[384];

        snprintf(moved, sizeof moved, "\\Device\\NamedPipe\\%s", path + 8);
        snprintf(path, sizeof path, "%s", moved);
    }
    return file_open(path, 3, 0, arg(1), arg(0), arg(3));
}

// NtFsControlFile(handle, event, apc, apc context, IO_STATUS_BLOCK *, code, in, in len, out, out len). On a pipe server end
// FSCTL_PIPE_LISTEN stays pending for good (no client comes); the other codes succeed with no data.
static uint32_t sys_fs_control_file(kernel *k)
{
    object *o = file_from_handle(arg(0));

    (void)k;
    if (!o) return STATUS_INVALID_HANDLE;
    if (o->fd >= 0 || strncasecmp(o->name, "\\Device\\NamedPipe", 17)) return STATUS_NOT_IMPLEMENTED;
    if (arg(5) == 0x110008u) {                                          // FSCTL_PIPE_LISTEN
        put_iosb(arg(4), 0x103u, 0);
        return 0x103u;                                                  // STATUS_PENDING
    }
    fprintf(stderr, "nt-boot: NtFsControlFile on the pipe \"%s\": code %#x accepted\n", o->name, arg(5));
    put_iosb(arg(4), STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

// NtSetDefaultHardErrorPort(port): there is no hard-error server; csrss registers itself and the call is accepted.
static uint32_t sys_set_default_hard_error_port(kernel *k)
{
    (void)k;
    return ob_from_handle(arg(0)) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
}

// NtQueryDebugFilterState(component, level): FALSE, so DbgPrint output is dropped before it raises an exception.
static uint32_t sys_query_debug_filter_state(kernel *k) { (void)k; return 0; }

// NtQuerySystemTime(LARGE_INTEGER *): the system time of the KUSER data (the clock is virtual and does not move on its own).
static uint32_t sys_query_system_time(kernel *k)
{
    (void)k;
    if (!in_guest(arg(0), 8)) return STATUS_ACCESS_VIOLATION;
    wr32(arg(0), rd32(KUSER + 0x14));
    wr32(arg(0) + 4, rd32(KUSER + 0x18));
    return STATUS_SUCCESS;
}

// NtQuerySecurityObject(handle, SecurityInformation, descriptor, length, return length *): every object has the same
// self-relative descriptor: owner and group SYSTEM, a DACL that gives Everyone full access (72 bytes).
static uint32_t sys_query_security_object(kernel *k)
{
    static const uint8_t sd[72] = {
        1, 0, 0x04, 0x80,  0x14, 0, 0, 0,  0x20, 0, 0, 0,  0, 0, 0, 0,  0x2c, 0, 0, 0,   // revision, control, owner, group, sacl, dacl offsets
        1, 1, 0, 0, 0, 0, 0, 5, 0x12, 0, 0, 0,                                              // owner S-1-5-18
        1, 1, 0, 0, 0, 0, 0, 5, 0x12, 0, 0, 0,                                              // group S-1-5-18
        2, 0, 28, 0, 1, 0, 0, 0,                                                            // ACL: revision 2, size 28, one ACE
        0, 0, 20, 0, 0, 0, 0, 0x10,                                                         // ACCESS_ALLOWED_ACE with GENERIC_ALL
        1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,                                                 // Everyone S-1-1-0
    };

    (void)k;
    if (!ob_from_handle(arg(0))) return STATUS_INVALID_HANDLE;
    if (arg(4) && in_guest(arg(4), 4)) wr32(arg(4), sizeof sd);
    if (arg(3) < sizeof sd) return 0xC0000023u;                    // STATUS_BUFFER_TOO_SMALL
    if (!in_guest(arg(2), sizeof sd)) return STATUS_ACCESS_VIOLATION;
    memcpy(K.cpu.mem + arg(2), sd, sizeof sd);
    return STATUS_SUCCESS;
}

static uint32_t sys_alpc_create_port(kernel *k)
{
    uint32_t st = ob_create(1, OB_PORT, "NtAlpcCreatePort");
    object *o = created_object(st);

    (void)k;
    if (o && ap[o - objs].kind == 0) alpc_new((int)(o - objs), 1);
    return st;
}

// NtAlpcQueryInformation(port, class, buffer, length, return length *): class 0 AlpcBasicInformation {Flags, SequenceNo, PortContext}.
static uint32_t sys_alpc_query_information(kernel *k)
{
    object *o = ob_from_handle(arg(0));
    uint32_t buf = arg(2), len = arg(3), ret = arg(4);

    (void)k;
    if (!o || o->type != OB_PORT) return STATUS_INVALID_HANDLE;
    if (arg(1) != 0) return STATUS_INVALID_INFO_CLASS;
    if (len < 12 || !in_guest(buf, 12)) return 0xC0000004u;
    memset(K.cpu.mem + buf, 0, 12);
    wr32(buf + 8, ap[o - objs].ctx);
    if (ret && in_guest(ret, 4)) wr32(ret, 12);
    return STATUS_SUCCESS;
}

// NtAlpcSetInformation(port, class, info, length): class 2 associates the port with an IO completion port
// (ALPC_PORT_ASSOCIATE_COMPLETION_PORT: key, completion port handle). Other classes are accepted and ignored.
static uint32_t sys_alpc_set_information(kernel *k)
{
    object *o = ob_from_handle(arg(0));
    uint32_t info = arg(2);

    (void)k;
    if (!o || o->type != OB_PORT) return STATUS_INVALID_HANDLE;
    if (arg(1) == 2 && arg(3) >= 8 && in_guest(info, 8)) {
        object *c = ob_from_handle(rd32(info + 4));

        if (!c || c->type != OB_IOPORT) return STATUS_INVALID_HANDLE;
        ap[o - objs].comp = (int)(c - objs);
        ap[o - objs].key = rd32(info);
        fprintf(stderr, "nt-boot: ALPC port %d completes to IO completion port %d (key %#x)\n", (int)(o - objs), ap[o - objs].comp, ap[o - objs].key);
    }
    return STATUS_SUCCESS;
}

// NtAlpcConnectPort(handle *, UNICODE_STRING *name, OBJECT_ATTRIBUTES *, ALPC_PORT_ATTRIBUTES *, flags,
// server sid, PORT_MESSAGE *connection message, ULONG *buffer length, out attrs, in attrs, timeout *).
// Queues the connection request and blocks until the server accepts or refuses it.
static uint32_t rd32_buf(const uint8_t *b) { uint32_t v; memcpy(&v, b, 4); return v; }
static void wr32_buf(uint8_t *b, uint32_t v) { memcpy(b, &v, 4); }

// ---- the RPC server the kernel plays ------------------------------------------------------------
// wininit reaches LSA through \RPC Control\lsapolicylookup (sechost!LsaLookupManageSidNameMapping). lsass.exe is not
// running, so nt-boot answers the RPC itself. Only the calls wininit makes are known; the rest are logged.
static int rpc_port_known(const char *name) { return strcasecmp(name, "lsapolicylookup") == 0; }

// Build the answer to the message `m` of a client of such a port into `r`. 0: answered, else nothing to say.
static int rpc_respond(const amsg *m, amsg *r)
{
    char line[1024], *q = line;

    for (unsigned i = 0; i < m->len && i < 200; i++) q += snprintf(q, 4, " %02x", m->data[i]);
    fprintf(stderr, "nt-boot: RPC request (%u bytes):%s\n", m->len, line);
    if (K.trace) {
        char b[160];
        uint32_t fp = K.cpu.r[11];

        fprintf(stderr, "    asked by: %s\n", symbolize(K.cpu.r[14], b, sizeof b));
        for (int d = 0; d < 12 && in_guest(fp, 8) && (fp & 3) == 0; d++) {
            fprintf(stderr, "      %s\n", symbolize(rd32(fp + 4), b, sizeof b));
            if (rd32(fp) <= fp) break;
            fp = rd32(fp);
        }
    }
    memset(r, 0, sizeof *r);
    r->type = ALPC_REPLY;
    r->id = m->id;
    if (rd32_buf(m->data) == 0 && m->len >= 16) {
        // LRPC request (type 0, flags at +8, call id at +12): the answer is a response (type 3, rpcrt4's 0x2fe28 checks the type,
        // the call id and a length of at least 0x18 data bytes) whose stub data starts at +24: here a single NTSTATUS, 0.
        r->len = 28;
        wr32_buf(r->data, 3);
        wr32_buf(r->data + 12, rd32_buf(m->data + 12));
        wr32_buf(r->data + 24, 0);
        fprintf(stderr, "nt-boot: RPC call id %u answered with status 0\n", rd32_buf(m->data + 12));
        return 0;
    }
    r->len = m->len;                                            // bind: the same bytes come back and rpcrt4 takes them as accepted
    memcpy(r->data, m->data, m->len);
    return 0;
}

// The Security Reference Monitor port (\\SeRmCommandPort): lsass sends its commands (RmComponentTestCommand and the like) and waits
// for the answer. The message layout is not decoded: log it and answer with the same bytes and status 0 in the first dword after the
// PORT_MESSAGE header's own fields (data offset 0).
static int srm_respond(const amsg *m, amsg *r)
{
    char line[1024], *q = line;

    for (unsigned i = 0; i < m->len && i < 120; i++) q += snprintf(q, 4, " %02x", m->data[i]);
    fprintf(stderr, "nt-boot: SRM request (%u bytes):%s\n", m->len, line);
    memset(r, 0, sizeof *r);
    r->type = ALPC_REPLY;
    r->id = m->id;
    r->len = m->len;
    memcpy(r->data, m->data, m->len);
    return 0;
}

static uint32_t alpc_connect_impl(uint32_t name)
{
    uint32_t ph = arg(0), msg = arg(6), st;
    char path[192];
    int server, c;
    amsg m;
    thread *t = &thr[cur];

    if (!in_guest(ph, 4)) return STATUS_ACCESS_VIOLATION;
    ustr_read(name, path, sizeof path);
    server = ob_find(path);
    fprintf(stderr, "nt-boot: NtAlpcConnectPort \"%s\"%s\n", path, server < 0 ? " (not found)" : "");
    alpc_dump("connect", msg, arg(4));
    if (server < 0 && strncasecmp(path, "\\RPC Control\\", 13) == 0 && rpc_port_known(path + 13)) {
        // An RPC server the kernel plays (lsass.exe is not running): accept at once, answer the requests in rpc_respond().
        int sp;

        if ((c = ob_add(OB_PORT, "", NULL)) < 0 || (sp = ob_add(OB_PORT, "", NULL)) < 0) return 0xC000009Au;
        alpc_new(c, 3);
        alpc_new(sp, 2);
        ap[c].peer = sp;
        ap[sp].peer = c;
        ap[c].responder = 1;
        if ((st = put_handle(ph, c))) return st;
        fprintf(stderr, "nt-boot: NtAlpcConnectPort \"%s\": RPC port played by the kernel, connection accepted\n", path);
        return STATUS_SUCCESS;
    }
    if (server < 0 || ap[server].kind != 1) {
        if (K.trace) {                                   // who asked: the r11 frame chain (push {r11, lr}; mov r11, sp)
            uint32_t fp = K.cpu.r[11];
            char b[160];

            fprintf(stderr, "    caller chain: %s\n", symbolize(K.cpu.r[14], b, sizeof b));
            for (int d = 0; d < 40 && in_guest(fp, 8) && (fp & 3) == 0; d++) {
                fprintf(stderr, "      %s\n", symbolize(rd32(fp + 4), b, sizeof b));
                if (rd32(fp) <= fp) break;
                fp = rd32(fp);
            }
        }
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if ((c = ob_add(OB_PORT, "", NULL)) < 0) return 0xC000009Au;
    alpc_new(c, 3);
    if ((st = put_handle(ph, c))) return st;
    if (msg && in_guest(msg, ALPC_HDR)) alpc_read(msg, &m); else { memset(&m, 0, sizeof m); m.pid = procs[curproc].pid; m.tid = rd32(K.cpu.tpidrurw + 0x24); }
    m.type = ALPC_CONNECTION_REQUEST;
    m.id = ++alpc_msgid;
    m.from = c;
    alpc_pend_add(m.id, c);
    t->deadline = deadline_from(arg(10));
    t->state = TS_BLOCKED;
    t->wait = WK_CONNECT;
    t->cinfo = t->clen = 0;
    t->port = c;
    t->out[0] = msg; t->out[1] = arg(7); t->out[2] = 0;
    alpc_post(server, &m);
    return SVC_BLOCKED;
}

static uint32_t sys_alpc_connect_port(kernel *k) { (void)k; return alpc_connect_impl(arg(1)); }

// NtAlpcConnectPortEx: the port name comes from the OBJECT_ATTRIBUTES (ObjectName at +8) of the connection port.
static uint32_t sys_alpc_connect_port_ex(kernel *k)
{
    (void)k;
    if (!in_guest(arg(1), 12)) return STATUS_ACCESS_VIOLATION;
    return alpc_connect_impl(rd32(arg(1) + 8));
}

// NtAlpcAcceptConnectPort(handle *, connection port, flags, OBJECT_ATTRIBUTES *, ALPC_PORT_ATTRIBUTES *, context,
// PORT_MESSAGE *connection request (also the reply), message attrs, accept).
static uint32_t rd32_buf_of(const uint8_t *mem, uint32_t a) { uint32_t v; memcpy(&v, mem + a, 4); return v; }

static uint32_t alpc_accept(object *cp, uint32_t outh, uint32_t pctx, uint32_t reqmsg, int accept)
{
    uint32_t st;
    int client = -1, sp, ci = -1;
    uint32_t id = reqmsg && in_guest(reqmsg, ALPC_HDR) ? rd32(reqmsg + 0x10) : 0;

    if (!cp || cp->type != OB_PORT || ap[cp - objs].kind != 1) return STATUS_INVALID_HANDLE;
    for (unsigned i = 0; i < 32; i++) if (id && alpc_pend[i].id == id) { client = alpc_pend[i].client; alpc_pend[i].id = 0; break; }
    if (K.trace && reqmsg && in_guest(reqmsg, 0x40)) {
        fprintf(stderr, "nt-boot: ALPC accept %u reply message at %#x, data length %u:", id, reqmsg, rd32(reqmsg) & 0xffff);
        for (unsigned i = 0; i < 0x28; i++) fprintf(stderr, " %02x", K.cpu.mem[reqmsg + ALPC_HDR + i]);
        fputc('\n', stderr);
    }
    if (client < 0) return 0xC000000Du;                                  // STATUS_INVALID_PARAMETER
    for (int i = 0; i < MAX_THREADS; i++)
        if (thr[i].state == TS_BLOCKED && thr[i].wait == WK_CONNECT && thr[i].port == client) { ci = i; break; }
    if (accept) {
        amsg reply;

        if ((sp = ob_add(OB_PORT, "", NULL)) < 0) return 0xC000009Au;
        alpc_new(sp, 2);
        ap[sp].peer = client;
        ap[sp].parent = (int)(cp - objs);
        ap[sp].ctx = pctx;                                             // PortContext, handed back with every request
        ap[client].peer = sp;
        ap[sp].comp = ap[cp - objs].comp;                                // communication ports report to the same completion port
        ap[sp].key = ap[cp - objs].key;
        if ((st = put_handle(outh, sp))) return st;
        fprintf(stderr, "nt-boot: ALPC accepted connection %u: server port %d, client port %d\n", id, sp, client);
        if (ci >= 0) {
            alpc_read(reqmsg, &reply);
            reply.type = 0;
            alpc_deliver(ci, thr[ci].out[0], thr[ci].out[1], 0, &reply);    // the reply data returns in the client's connection message
            if (thr[ci].cinfo && thr[ci].clen) {                             // legacy connect: raw bytes in the connection information buffer
                uint8_t *cm = thread_mem(ci);
                uint32_t cap = rd32_buf_of(cm, thr[ci].clen), n = reply.len < cap ? reply.len : cap;

                if (n && thr[ci].cinfo + n <= GUEST_SIZE) memcpy(cm + thr[ci].cinfo, reply.data, n);
                if (thr[ci].clen + 4 <= GUEST_SIZE) memcpy(cm + thr[ci].clen, &n, 4);
            }
            if (thr[ci].attrs && ap[client].vbase) {                         // legacy connect: ViewRemoteBase of the client view, and the server view
                uint8_t *cm = thread_mem(ci);

                if (thr[ci].attrs + 0x18 <= GUEST_SIZE) memcpy(cm + thr[ci].attrs + 0x14, &ap[client].vbase, 4);
                // The server view (REMOTE_PORT_VIEW: Length, ViewSize, ViewBase) is where the section sits in the server: ntdll keeps it in
                // PEB.CsrServerReadOnlySharedMemoryBase and kernelbase rebases BaseStaticServerData with it.
                if (thr[ci].out[2] && thr[ci].out[2] + 12 <= GUEST_SIZE && rd32_buf_of(cm, thr[ci].out[2]) >= 12) {
                    uint32_t vs = ap[client].vsize ? ap[client].vsize : rd32_buf_of(cm, thr[ci].attrs + 0xc);

                    memcpy(cm + thr[ci].out[2] + 4, &vs, 4);
                    memcpy(cm + thr[ci].out[2] + 8, &ap[client].vbase, 4);
                }
            }
            wake(ci, STATUS_SUCCESS);
        }
    } else {
        fprintf(stderr, "nt-boot: ALPC refused connection %u\n", id);
        if (K.trace) {
            char b[160];
            uint32_t fp = K.cpu.r[11];

            fprintf(stderr, "    refused by: %s\n", symbolize(K.cpu.r[14], b, sizeof b));
            for (int d = 0; d < 12 && in_guest(fp, 8) && (fp & 3) == 0; d++) {
                fprintf(stderr, "      %s\n", symbolize(rd32(fp + 4), b, sizeof b));
                if (rd32(fp) <= fp) break;
                fp = rd32(fp);
            }
        }
        if (ci >= 0) wake(ci, 0xC0000041u);                              // STATUS_PORT_CONNECTION_REFUSED
    }
    return STATUS_SUCCESS;
}

static uint32_t sys_alpc_accept_connect_port(kernel *k)
{
    (void)k;
    return alpc_accept(ob_from_handle(arg(1)), arg(0), arg(5), arg(6), (int)(arg(8) & 0xff));
}

static uint32_t alpc_send_wait_receive(uint32_t handle, uint32_t flags, uint32_t send, uint32_t recv, uint32_t lenp, uint32_t attrs, uint32_t timeout);

// -- legacy LPC (NtConnectPort and friends) on the same queues. The connect information is raw bytes (no PORT_MESSAGE
// header), carried as the data of the connection request. The connection port is not an argument of the accept: the
// client port remembers it in `parent`. The accept already wakes the client, so NtCompleteConnectPort does nothing.

// NtConnectPort(handle *, name, security QoS, client view, server view, max message length *, connect info, info length *)
static uint32_t sys_connect_port(kernel *k)
{
    uint32_t ph = arg(0), name = arg(1), info = arg(6), lenp = arg(7), st;
    char path[192];
    int server, c;
    amsg m;
    thread *t = &thr[cur];

    (void)k;
    if (!in_guest(ph, 4)) return STATUS_ACCESS_VIOLATION;
    ustr_read(name, path, sizeof path);
    server = ob_find(path);
    fprintf(stderr, "nt-boot: NtConnectPort \"%s\"%s\n", path, server < 0 ? " (not found)" : "");
    if (server < 0 && strcasecmp(path, "\\SeRmCommandPort") == 0) {
        // The Security Reference Monitor lives in the kernel: accept lsass' connection at once and answer its commands in srm_respond().
        int sp;

        if ((c = ob_add(OB_PORT, "", NULL)) < 0 || (sp = ob_add(OB_PORT, "", NULL)) < 0) return 0xC000009Au;
        alpc_new(c, 3);
        alpc_new(sp, 2);
        ap[c].peer = sp;
        ap[sp].peer = c;
        ap[c].responder = 2;
        if ((st = put_handle(ph, c))) return st;
        if (arg(5) && in_guest(arg(5), 4)) wr32(arg(5), 0x100);       // lsass compares it with 0x100 (lsass.exe+0x4724)
        if (K.trace) {
            char b[160];
            uint32_t fp = K.cpu.r[11];

            fprintf(stderr, "    caller chain: %s\n", symbolize(K.cpu.r[14], b, sizeof b));
            for (int d = 0; d < 8 && in_guest(fp, 8) && (fp & 3) == 0; d++) {
                fprintf(stderr, "      %s\n", symbolize(rd32(fp + 4), b, sizeof b));
                if (rd32(fp) <= fp) break;
                fp = rd32(fp);
            }
        }
        fprintf(stderr, "nt-boot: NtConnectPort \"%s\": SRM played by the kernel, connection accepted\n", path);
        return STATUS_SUCCESS;
    }
    if (server < 0 || ap[server].kind != 1) return STATUS_OBJECT_NAME_NOT_FOUND;
    if ((c = ob_add(OB_PORT, "", NULL)) < 0) return 0xC000009Au;
    alpc_new(c, 3);
    ap[c].parent = server;
    if ((st = put_handle(ph, c))) return st;
    // MaximumMessageLength out value: the real smss accepts the connection only when it is 0x110 (the length csrss created its
    // SbApiPort with, as the caller compares it), so report that.
    if (arg(5) && in_guest(arg(5), 4)) wr32(arg(5), 0x110);
    memset(&m, 0, sizeof m);
    m.pid = procs[curproc].pid;
    m.tid = rd32(K.cpu.tpidrurw + 0x24);
    if (info && lenp && in_guest(lenp, 4)) {
        uint32_t n = rd32(lenp);

        if (n > ALPC_DATA) n = ALPC_DATA;
        if (n && in_guest(info, n)) { memcpy(m.data, K.cpu.mem + info, n); m.len = (uint16_t)n; }
    }
    // Client view (PORT_VIEW: Length, SectionHandle, SectionOffset, ViewSize, ViewBase, ViewRemoteBase): the kernel maps the
    // section into the client (ViewBase) and into the server (ViewRemoteBase, set when the server accepts).
    if (arg(3) && in_guest(arg(3), 0x18) && rd32(arg(3)) >= 0x18 && rd32(arg(3) + 4)) {
        object *so = ob_from_handle(rd32(arg(3) + 4));

        if (so && so->type == OB_SECTION && !so->image) {
            uint32_t size = rd32(arg(3) + 0xc) ? rd32(arg(3) + 0xc) : (uint32_t)so->size;

            if (map_shared_section(so, arg(3) + 0x10, arg(3) + 0xc, size) == STATUS_SUCCESS) {
                m.vobj = (uint32_t)(so - objs) + 1;
                m.vsize = size;
            }
        }
    }
    t->attrs = arg(3);                                                   // where accept reports the server's base
    if (K.trace) {
        fprintf(stderr, "nt-boot: NtConnectPort info %#x length ptr %#x -> %u bytes, client view %#x server view %#x:", info, lenp, m.len, arg(3), arg(4));
        for (unsigned i = 0; i < m.len && i < 48; i++) fprintf(stderr, " %02x", m.data[i]);
        fprintf(stderr, "\n");
    }
    m.type = ALPC_CONNECTION_REQUEST;
    m.id = ++alpc_msgid;
    m.from = c;
    alpc_pend_add(m.id, c);
    t->deadline = NT_FOREVER;
    t->state = TS_BLOCKED;
    t->wait = WK_CONNECT;
    t->port = c;
    t->cinfo = info; t->clen = lenp;
    t->out[0] = 0; t->out[1] = 0; t->out[2] = arg(4);                    // out[2]: the REMOTE_PORT_VIEW the accept fills in
    alpc_post(server, &m);
    return SVC_BLOCKED;
}

// NtListenPort(port, connection request message *): lsass listens on \\SeLsaCommandPort for the Security Reference Monitor, which
// connects to it from the kernel. The SRM is played by nt-boot, so a connection request (no data) is handed over at once.
static uint32_t sys_listen_port(kernel *k)
{
    object *o = ob_from_handle(arg(0));
    int c;
    amsg m;

    (void)k;
    if (!o || o->type != OB_PORT || ap[o - objs].kind != 1) return STATUS_INVALID_HANDLE;
    if ((c = ob_add(OB_PORT, "", NULL)) < 0) return 0xC000009Au;
    alpc_new(c, 3);
    ap[c].parent = (int)(o - objs);
    memset(&m, 0, sizeof m);
    m.type = ALPC_CONNECTION_REQUEST;
    m.id = ++alpc_msgid;
    m.from = c;
    alpc_pend_add(m.id, c);
    fprintf(stderr, "nt-boot: NtListenPort \"%s\": the SRM connects (request %u)\n", o->name, m.id);
    return alpc_deliver(cur, arg(1), 0, 0, &m);
}

// NtAcceptConnectPort(handle *, port context, connection request, accept, server view, client view)
static uint32_t sys_accept_connect_port(kernel *k)
{
    uint32_t req = arg(2), id = req && in_guest(req, ALPC_HDR) ? rd32(req + 0x10) : 0;
    int cp = -1;

    (void)k;
    for (unsigned i = 0; i < 32; i++) if (id && alpc_pend[i].id == id) { cp = ap[alpc_pend[i].client].parent; break; }
    if (cp < 0) return 0xC000000Du;
    return alpc_accept(&objs[cp], arg(0), arg(1), req, (int)(arg(3) & 0xff));
}

static uint32_t sys_complete_connect_port(kernel *k) { (void)k; return ob_from_handle(arg(0)) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE; }

// NtRequestWaitReplyPort(port, request, reply): a synchronous request. NtRequestPort: a datagram. NtReplyPort(port, reply).
static uint32_t sys_request_wait_reply_port(kernel *k) { (void)k; return alpc_send_wait_receive(arg(0), ALPC_SYNC_REQUEST, arg(1), arg(2), 0, 0, 0); }
static uint32_t sys_request_port(kernel *k) { (void)k; return alpc_send_wait_receive(arg(0), 0, arg(1), 0, 0, 0, 0); }
static uint32_t sys_reply_port(kernel *k) { (void)k; return alpc_send_wait_receive(arg(0), 0, arg(1), 0, 0, 0, 0); }

// NtAlpcOpenSenderProcess(handle *, port, client id, flags, desired access): a process handle for the sender of a
// received message. The thread pool opens the sender of every connection request and refuses the connection when it
// cannot, so this must succeed for the real smss to accept its child. The real smss passes the received PORT_MESSAGE
// itself as this argument (pid at +8, as its own code shows), while the documented form is a bare CLIENT_ID; accept
// the message form when the first word is not a live process id.
static uint32_t sys_alpc_open_sender_process(kernel *k)
{
    uint32_t hp = arg(0), cid = arg(2), pid;
    int pi = -1;

    (void)k;
    if (!in_guest(hp, 4)) return STATUS_ACCESS_VIOLATION;
    if (!cid || !in_guest(cid, 0x18)) return 0xC000000Du;               // STATUS_INVALID_PARAMETER
    pid = rd32(cid);
    for (int i = 0; i < nprocs; i++) if (procs[i].mem && procs[i].pid == pid) { pi = i; break; }
    if (pi < 0 && (pid = rd32(cid + 8)) != 0)                           // a PORT_MESSAGE: ClientId.UniqueProcess at +8
        for (int i = 0; i < nprocs; i++) if (procs[i].mem && procs[i].pid == pid) { pi = i; break; }
    if (pi < 0 || procs[pi].obj < 0) return 0xC000000Du;
    return put_handle(hp, procs[pi].obj);
}

// NtAlpcSendWaitReceivePort(port, flags, send message, send attrs, receive message, buffer length, receive attrs, timeout).
// A send on a client port is a request (ALPC_SYNC_REQUEST: wait for its reply); on a server port it is a reply.
// A receive message takes the next queued message or blocks.
static uint32_t alpc_send_wait_receive(uint32_t handle, uint32_t flags, uint32_t send, uint32_t recv, uint32_t lenp, uint32_t attrs, uint32_t timeout)
{
    object *o = ob_from_handle(handle);
    thread *t = &thr[cur];
    int po;
    amsg m;

    if (!o || o->type != OB_PORT || !ap[o - objs].kind) return STATUS_INVALID_HANDLE;
    po = (int)(o - objs);
    alpc_dump(send ? "send" : "receive", send, flags);
    if (send && in_guest(send, ALPC_HDR)) {
        alpc_read(send, &m);
        if (ap[po].kind == 3) {                                          // request from a client
            m.type = ALPC_REQUEST;
            m.id = ++alpc_msgid;
            m.from = po;
            wr32(send + 0x10, m.id);
            if (ap[po].peer < 0) return STATUS_INVALID_HANDLE;
            if (ap[po].responder) {                                      // the kernel plays the server: answer at once
                amsg r;

                if ((ap[po].responder == 2 ? srm_respond(&m, &r) : rpc_respond(&m, &r)) == 0 && recv) {
                    uint32_t st = alpc_deliver(cur, recv, lenp, attrs, &r);

                    return st ? st : STATUS_SUCCESS;
                }
                return STATUS_SUCCESS;
            }
            alpc_post(ap[po].peer, &m);
            if (also_ti >= 0 && !also_msgid && m.len >= 28 && rd32_buf(m.data) == 3) {
                // smss tells csrss about the process it just created (SbCreateProcess: process and thread handle, client id, entry
                // point, image information). The -a program was created behind smss's back: send the same message for it, copied
                // with its own handles and ids, then let it run. csrss's answer to it is dropped.
                amsg m2 = m;

                wr32_buf(m2.data + 12, also_ph); wr32_buf(m2.data + 16, also_th);
                wr32_buf(m2.data + 20, also_pid); wr32_buf(m2.data + 24, also_tid);
                wr32_buf(m2.data + 28, also_entry);
                m2.id = ++alpc_msgid;
                also_msgid = m2.id;
                alpc_post(ap[po].peer, &m2);
                fprintf(stderr, "nt-boot: -a: SbCreateProcess for process %#x sent to csrss; its thread starts when csrss answers\n", also_pid);
            }
            if (flags & ALPC_SYNC_REQUEST) {
                alpc_pend_add(m.id, po);                                 // the reply comes back by message id
                t->deadline = deadline_from(timeout);
                t->state = TS_BLOCKED;
                t->wait = WK_ALPC;
                t->port = po;
                t->out[0] = recv; t->out[1] = lenp; t->out[2] = m.id; t->attrs = attrs;
                return SVC_BLOCKED;
            }
        } else if (ap[po].kind == 2) {                                   // reply from the server
            m.type = ALPC_REPLY;
            alpc_pend_take(m.id);
            if (ap[po].peer < 0) return STATUS_INVALID_HANDLE;
            if (m.id && m.id == also_msgid) {                             // the answer to the -a SbCreateProcess: nobody waits for it
                also_msgid = 0;
                if (also_ti >= 0 && thr[also_ti].state == TS_SUSPENDED) thr[also_ti].state = TS_READY;
                fprintf(stderr, "nt-boot: -a: csrss answered SbCreateProcess (status %#x), process %#x runs\n", rd32_buf(m.data + 4), also_pid);
                also_ti = -1;
            }
            else alpc_post(ap[po].peer, &m);
        } else if (ap[po].kind == 1) {                                   // reply sent on the connection port handle
            int ci = alpc_pend_take(m.id);

            if (ci >= 0) {                                               // its request is from an accepted connection
                m.type = ALPC_REPLY;
                m.from = po;
                alpc_post(ci, &m);
            }
        }
    }
    if (recv) {
        uint32_t st;

        if (alpc_pop(po, &m)) {
            if ((st = alpc_deliver(cur, recv, lenp, attrs, &m))) return st;
            return STATUS_SUCCESS;
        }
        t->deadline = deadline_from(timeout);
        if (t->deadline <= now_ns()) { t->deadline = NT_FOREVER; return STATUS_TIMEOUT; }
        t->state = TS_BLOCKED;
        t->wait = WK_ALPC;
        t->port = po;
        t->out[0] = recv; t->out[1] = lenp; t->out[2] = 0; t->attrs = attrs;
        return SVC_BLOCKED;
    }
    return STATUS_SUCCESS;
}

static uint32_t sys_alpc_send_wait_receive_port(kernel *k)
{
    (void)k;
    return alpc_send_wait_receive(arg(0), arg(1), arg(2), arg(4), arg(5), arg(6), arg(7));
}

// Legacy LPC: NtReplyWaitReceivePort(port, PVOID *context, PORT_MESSAGE *reply, PORT_MESSAGE *receive) is a reply (when
// `reply` is set) followed by a receive, on the same message queues as ALPC. The context out value is 0.
static uint32_t sys_reply_wait_receive_port(kernel *k)
{
    uint32_t ctx = arg(1);

    (void)k;
    if (ctx && in_guest(ctx, 4)) wr32(ctx, 0);
    return alpc_send_wait_receive(arg(0), 0, arg(2), arg(3), 0, 0, 0);
}

// -- the scheduler --

static int deadlock(void)
{
    static const char *states[] = { "free", "ready", "running", "blocked", "suspended", "dead" };
    static const char *kinds[] = { "-", "NtWaitForAlertByThreadId", "wait on objects", "NtRemoveIoCompletion", "NtWaitForWorkViaWorkerFactory", "NtDelayExecution",
                                  "NtAlpcSendWaitReceivePort", "NtAlpcConnectPort" };

    fprintf(stderr, "nt-boot: ALL THREADS ARE BLOCKED and no timeout is pending: nothing can wake them (deadlock, or the program is idle)\n");
    for (int i = 0; i < MAX_THREADS; i++) {
        char a[160], b[160];

        if (thr[i].state == TS_FREE || thr[i].state == TS_DEAD) continue;
        fprintf(stderr, "  thread %#x%s: %s, %s\n    pc=%s lr=%s\n", thr[i].tid, i == 0 ? " (main)" : "", states[thr[i].state], kinds[thr[i].wait],
                symbolize(thr[i].cpu.r[15], a, sizeof a), symbolize(thr[i].cpu.r[14], b, sizeof b));
    }
    return 127;
}

// The calling thread can no longer run (it blocked, died or yielded): load the next ready one into K.cpu. When every
// thread waits, the clock jumps to the first deadline. Returns 0, or 127 when nothing can ever run again.
static int schedule(void)
{
    uint64_t icount = K.cpu.icount;

    thr[cur].cpu = K.cpu;           // also when the same thread continues: a wake may write its saved r0
    for (;;) {
        uint64_t now = now_ns(), earliest = NT_FOREVER;
        int next = -1;

        for (int i = 0; i < MAX_THREADS; i++) {
            if (thr[i].state != TS_BLOCKED || thr[i].deadline == NT_FOREVER) continue;
            if (thr[i].deadline <= now) wake(i, thr[i].wait == WK_SLEEP ? STATUS_SUCCESS : STATUS_TIMEOUT);
            else if (thr[i].deadline < earliest) earliest = thr[i].deadline;
        }
        for (int j = 1; j <= MAX_THREADS && next < 0; j++)
            if (thr[(cur + j) % MAX_THREADS].state == TS_READY) next = (cur + j) % MAX_THREADS;
        if (next >= 0) {
            int old = curproc, newp = thr[next].proc;

            cur = next;
            K.cpu = thr[cur].cpu;
            K.cpu.icount = icount;
            if (newp != old) { shm_sync_out(old); shm_sync_in(newp); }   // anonymous sections are shared between processes
            curproc = newp;                // address space, heap cursor and derived pointers follow the thread
            thr[cur].state = TS_RUNNING;
            return 0;
        }
        if (earliest == NT_FOREVER) return deadlock();
        skew_ns += earliest - now;
    }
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
    { "NtCreateUserProcess", sys_create_user_process },
    { "NtContinue", sys_continue },
    { "NtAllocateVirtualMemory", sys_allocate_virtual_memory },
    { "NtFreeVirtualMemory", sys_ok },
    { "NtProtectVirtualMemory", sys_protect_virtual_memory },
    { "NtSetInformationThread", sys_ok },
    { "NtSetInformationProcess", sys_ok },
    { "NtQueryInformationProcess", sys_query_information_process },
    { "NtOpenKey", sys_open_key },
    { "NtOpenKeyEx", sys_open_key },
    { "NtCreateKey", sys_create_key },
    { "NtQueryValueKey", sys_query_value_key },
    { "NtEnumerateValueKey", sys_enumerate_value_key },
    { "NtEnumerateKey", sys_enumerate_key },
    { "NtQueryKey", sys_query_key },
    { "NtSetValueKey", sys_set_value_key },
    { "NtDeleteValueKey", sys_registry_write },
    { "NtFlushKey", sys_registry_write },
    { "NtOpenDirectoryObject", sys_open_directory_object },
    { "NtCreateEvent", sys_create_event },
    { "NtCreateMutant", sys_create_mutant },
    { "NtOpenMutant", sys_open_mutant },
    { "NtReleaseMutant", sys_release_mutant },
    { "NtOpenEvent", sys_open_event },
    { "NtCreateDirectoryObject", sys_create_directory_object },
    { "NtCreateSymbolicLinkObject", sys_create_symbolic_link_object },
    { "NtAlpcCreatePort", sys_alpc_create_port },
    { "NtRegisterThreadTerminatePort", sys_ok },   // csrss asks for a message when a thread ends: nobody is told
    { "NtQuerySecurityObject", sys_query_security_object },
    { "NtQuerySystemTime", sys_query_system_time },
    { "NtQueryDebugFilterState", sys_query_debug_filter_state },
    { "NtConnectPort", sys_connect_port },
    { "NtListenPort", sys_listen_port },
    { "NtAcceptConnectPort", sys_accept_connect_port },
    { "NtCompleteConnectPort", sys_complete_connect_port },
    { "NtRequestWaitReplyPort", sys_request_wait_reply_port },
    { "NtRequestPort", sys_request_port },
    { "NtReplyPort", sys_reply_port },
    { "NtSetDefaultHardErrorPort", sys_set_default_hard_error_port },
    { "NtReplyWaitReceivePort", sys_reply_wait_receive_port },
    { "NtCreatePort", sys_alpc_create_port }, // legacy LPC server port (csrsrv's SbApiPort): same object, same first two arguments
    { "NtDeviceIoControlFile", sys_device_io_control_file },
    { "NtFsControlFile", sys_fs_control_file },
    { "NtCreateNamedPipeFile", sys_create_named_pipe_file },
    { "NtAlpcConnectPort", sys_alpc_connect_port },
    { "NtAlpcConnectPortEx", sys_alpc_connect_port_ex },
    { "NtAlpcSendWaitReceivePort", sys_alpc_send_wait_receive_port },
    { "NtCreateWaitCompletionPacket", sys_create_object },
    { "NtCreateIoCompletion", sys_create_io_completion },
    { "NtSetIoCompletion", sys_set_io_completion },
    { "NtRemoveIoCompletion", sys_remove_io_completion },
    { "NtCreateTimer", sys_create_object },
    { "NtCreateTimer2", sys_create_object },
    { "NtSetTimer2", sys_set_timer2 },
    { "NtAllocateLocallyUniqueId", sys_allocate_luid },
    { "NtQueryWnfStateData", sys_query_wnf_state_data },
    { "NtDuplicateToken", sys_duplicate_token },
    { "NtQuerySecurityAttributesToken", sys_query_security_attributes_token },
    { "NtQueryWnfStateNameInformation", sys_query_wnf_state_name_information },
    { "NtShutdownSystem", sys_shutdown_system },
    { "NtAccessCheck", sys_access_check },
    { "NtAlpcQueryInformationMessage", sys_alpc_query_information_message },
    { "NtNotifyChangeKey", sys_notify_change_key },
    { "NtMapCMFModule", sys_map_cmf_module },
    { "NtPrivilegeCheck", sys_privilege_check },
    { "NtSubscribeWnfStateChange", sys_ok },            // subscriptions are accepted and never fire
    { "NtUnsubscribeWnfStateChange", sys_ok },
    { "NtSetWnfProcessNotificationEvent", sys_ok },     // WNF notifications never come: nothing publishes states
    { "NtCancelTimer2", sys_ok },
    { "NtSetInformationWorkerFactory", sys_set_information_worker_factory },
    { "NtShutdownWorkerFactory", sys_ok },
    { "NtTraceControl", sys_status_not_supported },
    { "NtAssociateWaitCompletionPacket", sys_ok },
    { "NtCancelWaitCompletionPacket", sys_ok },
    { "NtCreateWorkerFactory", sys_create_worker_factory },
    { "NtWaitForWorkViaWorkerFactory", sys_wait_for_work_via_worker_factory },
    { "NtQuerySystemInformationEx", sys_query_system_information_ex },
    { "NtApphelpCacheControl", sys_status_not_found },
    { "NtQueryInformationJobObject", sys_status_access_denied },
    { "NtOpenThreadToken", sys_open_thread_token },
    { "NtOpenThreadTokenEx", sys_open_thread_token },
    { "NtOpenProcessToken", sys_open_process_token },
    { "NtOpenProcessTokenEx", sys_open_process_token_ex },
    { "NtCreateSemaphore", sys_create_semaphore },
    { "NtOpenSemaphore", sys_open_semaphore },
    { "NtReleaseSemaphore", sys_release_semaphore },
    { "NtSetSecurityObject", sys_ok },
    { "NtInitializeRegistry", sys_ok },
    { "NtReleaseWorkerFactoryWorker", sys_release_worker_factory_worker },
    { "NtWorkerFactoryWorkerReady", sys_ok },
    { "NtSerializeBoot", sys_ok },
    { "NtSetSystemInformation", sys_ok },
    { "NtCreateThreadEx", sys_create_thread_ex },
    { "NtResumeThread", sys_resume_thread },
    { "NtOpenProcess", sys_open_process },
    { "NtWriteVirtualMemory", sys_write_virtual_memory },
    { "NtReadVirtualMemory", sys_read_virtual_memory },
    { "NtOpenThread", sys_open_thread },
    { "NtTerminateThread", sys_terminate_thread },
    { "NtQueryInformationThread", sys_query_information_thread },
    { "NtQueryInformationToken", sys_query_information_token },
    { "NtAdjustPrivilegesToken", sys_adjust_privileges_token },
    { "NtWaitForSingleObject", sys_wait_for_single_object },
    { "NtWaitForMultipleObjects", sys_wait_for_multiple_objects },
    { "NtWaitForMultipleObjects32", sys_wait_for_multiple_objects },
    { "NtDelayExecution", sys_delay_execution },
    { "NtYieldExecution", sys_yield_execution },
    { "NtWaitForAlertByThreadId", sys_wait_for_alert_by_thread_id },
    { "NtAlertThreadByThreadId", sys_alert_thread_by_thread_id },
    { "NtQueryLicenseValue", sys_status_object_name_not_found },
    { "NtSetEvent", sys_set_event },
    { "NtQueryEvent", sys_query_event },
    { "NtSetInformationObject", sys_set_information_object },
    { "NtInitializeNlsFiles", sys_initialize_nls_files },
    { "NtResetEvent", sys_reset_event },
    { "NtClearEvent", sys_reset_event },
    { "NtOpenFile", sys_open_file },
    { "NtCreateFile", sys_create_file },
    { "NtQueryAttributesFile", sys_query_attributes_file },
    { "NtQueryFullAttributesFile", sys_query_full_attributes_file },
    { "NtQueryInformationFile", sys_query_information_file },
    { "NtSetInformationFile", sys_set_information_file },
    { "NtReadFile", sys_read_file },
    { "NtQueryVolumeInformationFile", sys_query_volume_information_file },
    { "NtOpenSection", sys_open_section },
    { "NtCreateSection", sys_create_section },
    { "NtQuerySection", sys_query_section },
    { "NtDuplicateObject", sys_duplicate_object },
    { "NtQueryDirectoryObject", sys_query_directory_object },
    { "NtAlpcSetInformation", sys_alpc_set_information },
    { "NtAlpcQueryInformation", sys_alpc_query_information },
    { "NtAlpcAcceptConnectPort", sys_alpc_accept_connect_port },
    { "NtAlpcOpenSenderProcess", sys_alpc_open_sender_process },
    { "NtAlpcImpersonateClientOfPort", sys_ok },
    { "NtMapViewOfSection", sys_map_view_of_section },
    { "NtUnmapViewOfSection", sys_ok },
    { "NtMakeTemporaryObject", sys_ok },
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
            K.ring[slot].result = result == 0xfffffffeu || result == SVC_BLOCKED ? 0 : result;
            K.ring[slot].lr = K.cpu.r[14];
        }
        if (result != 0xfffffffeu && result != SVC_BLOCKED) K.cpu.r[0] = result;
        if (K.trace)
            fprintf(stderr, "svc %-34s tid %#x (%#x %#x %#x %#x %#x %#x) -> %#x  insn %llu\n", name, rd32(K.cpu.tpidrurw + 0x24),
                    a[0], a[1], a[2], a[3], a[4], a[5], result == 0xfffffffeu ? K.cpu.r[0] : result, (unsigned long long)K.cpu.icount);
        if (getenv("NTB_ITRACE") && !K.itrace_from && !strcmp(name, "NtSetInformationThread") && a[1] == 5 && rd32(K.cpu.tpidrurw + 0x24) == (uint32_t)strtoul(getenv("NTB_ITRACE"), NULL, 0)) {
            K.itrace_from = K.cpu.icount + 1;                  // debugging: trace the instructions after this call (a new window per run)
            K.itrace_to = K.cpu.icount + 14000;
        }
        if (K.trace && getenv("NTB_CALLERS") && (uint32_t)strtoul(getenv("NTB_CALLERS"), NULL, 0) == rd32(K.cpu.tpidrurw + 0x24)) {
            char b[160];
            uint32_t fp = K.cpu.r[11];

            fprintf(stderr, "    caller: %s", symbolize(K.cpu.r[14], b, sizeof b));
            for (int d = 0; d < 6 && in_guest(fp, 8) && (fp & 3) == 0; d++) {
                fprintf(stderr, " < %s", symbolize(rd32(fp + 4), b, sizeof b));
                if (rd32(fp) <= fp) break;
                fp = rd32(fp);
            }
            fputc('\n', stderr);
        }
        return 0;
    }
    if ((num & 0xf000u) == 0x1000u) {
        // win32k service (shadow table): there is no window station or GDI behind it. Every call
        // succeeds with 0 so csrss can go on; the first use of each number is logged.
        static uint8_t seen[0x1000 / 8];
        unsigned idx = num & 0xfffu;
        unsigned slot = K.ring_n++ % 48;

        if (!(seen[idx / 8] & (1u << (idx % 8)))) {
            seen[idx / 8] |= (uint8_t)(1u << (idx % 8));
            fprintf(stderr, "nt-boot: win32k stub service %#x (%#x %#x %#x %#x) caller %s\n", num, a[0], a[1], a[2], a[3],
                    symbolize(K.cpu.r[14], caller, sizeof caller));
        }
        K.ring[slot].num = num;
        memcpy(K.ring[slot].a, a, sizeof K.ring[slot].a);
        // Services whose result the user-mode DLLs check must return TRUE: 0x114f (minuser's initialization, called as (2, 0)) and
        // 0x1102 (GDI32's initialization: GdiDllInitialize fails when it returns 0).
        // 0x1006 is RegisterLogonProcess(pid, secure), whose caller (wininit) quits when it returns FALSE.
        uint32_t res = (num == 0x114f || num == 0x1102 || num == 0x1006) ? 1 : 0;

        K.ring[slot].result = res;
        K.ring[slot].lr = K.cpu.r[14];
        K.cpu.r[0] = res;
        return 0;
    }
    if (K.keep_going) {
        fprintf(stderr, "unimplemented %-30s #%#x (%#x %#x %#x %#x | %#x %#x) caller %s\n", name ? name : "?", num, a[0], a[1], a[2], a[3], a[4], a[5],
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
        else if (!strcmp(argv[ai], "-a") && ai + 1 < argc) also_program = argv[++ai];
        else if (!strcmp(argv[ai], "-w") && ai + 1 < argc) K.watch = (uint32_t)strtoul(argv[++ai], NULL, 0);
        else if (!strcmp(argv[ai], "-i") && ai + 1 < argc) { K.itrace_from = strtoull(argv[++ai], NULL, 0); K.itrace_to = strtoull(strchr(argv[ai], ',') + 1, NULL, 0); }
        else if (!strcmp(argv[ai], "-n") && ai + 1 < argc) limit = strtoull(argv[++ai], NULL, 0);
        else return die("usage: nt-boot [-t] [-k] [-a also.exe] [-w addr] [-n max_insns] dir program.exe", NULL);
        ai++;
    }
    if (argc - ai != 2) return die("usage: nt-boot [-t] [-k] [-a also.exe] [-w addr] [-n max_insns] dir program.exe", NULL);
    K.dir = argv[ai];

    procs[0].mem = mmap(NULL, GUEST_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    if (procs[0].mem == MAP_FAILED) return die("cannot map guest memory", strerror(errno));
    procs[0].heap_next = HEAP_START;
    procs[0].pid = 0x100;
    procs[0].obj = -1;
    nprocs = 1;
    curproc = 0;
    K.cpu.mem = procs[0].mem;
    K.cpu.mem_size = GUEST_SIZE;
    ob_seed();
    procs[0].obj = ob_add(OB_PROCESS, "", NULL);
    objs[procs[0].obj].aux = 0;
    reg_seed();
    threads_init();

    snprintf(path, sizeof path, "%s/ntdll.dll", K.dir);
    if ((rc = load_image("ntdll.dll", path))) return rc;
    snprintf(path, sizeof path, "%s/%s", K.dir, argv[ai + 1]);
    if ((rc = load_image(argv[ai + 1], path))) return rc;
    ntdll = find_module_in(&procs[0], "ntdll.dll");
    prog = find_module_in(&procs[0], argv[ai + 1]);
    fprintf(stderr, "nt-boot: %s at 0x%08x, ntdll.dll at 0x%08x; learned %d system call names\n", prog->name, prog->base,
            ntdll->base, learn_services(ntdll));

    build_kuser();
    snprintf(image, sizeof image, "C:\\Windows\\System32\\%s", argv[ai + 1]);
    build_process(image, prog->base, ntdll->base);

    // Initial CONTEXT: the thread will run RtlUserThreadStart(entry, peb) once the loader calls NtContinue.
    init = pe_export(K.cpu.mem + ntdll->base, ntdll->size, ntdll->base, "RtlUserThreadStart");
    if (!init) return die("ntdll.dll", "no RtlUserThreadStart export");
    K.rtl_start = init;
    K.ntdll_base = ntdll->base;
    wr32(CONTEXT_ADDR + 0x04, prog->entry | 1);                 // r0
    wr32(CONTEXT_ADDR + 0x08, PEB);                                 // r1
    wr32(CONTEXT_ADDR + 0x38, STACK_BASE - 0x20);                   // sp
    wr32(CONTEXT_ADDR + 0x3c, 0);                                   // lr
    wr32(CONTEXT_ADDR + 0x40, init);                                // pc
    wr32(CONTEXT_ADDR + 0x44, 0x01000000);                          // cpsr: Thumb
    init = pe_export(K.cpu.mem + ntdll->base, ntdll->size, ntdll->base, "LdrInitializeThunk");
    if (!init) return die("ntdll.dll", "no LdrInitializeThunk export");
    K.ldr_init = init;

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

                fprintf(stderr, "i%llu %s %02x%02x %02x%02x r0=%x r1=%x r2=%x r3=%x r4=%x r5=%x r6=%x r7=%x r8=%x\n", (unsigned long long)K.cpu.icount, symbolize(pc0, a, sizeof a),
                        K.cpu.mem[pc0 + 1], K.cpu.mem[pc0], K.cpu.mem[pc0 + 3], K.cpu.mem[pc0 + 2], K.cpu.r[0], K.cpu.r[1], K.cpu.r[2], K.cpu.r[3], K.cpu.r[4], K.cpu.r[5],
                        K.cpu.r[6], K.cpu.r[7], K.cpu.r[8]);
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
            if (!K.exited && thr[cur].state != TS_RUNNING && (rc = schedule())) return rc;
            continue;
        }
        if (st == STEP_UDF && K.cpu.svc_imm == 0xfa) {
            // ntdll's ReadTimeStampCounter is "push {r11, lr}; mov r11, sp; udf #0xfa; pop {r11, pc}": the undefined instruction
            // is a trap to the kernel. Assumed (not documented): the kernel answers with a 64-bit counter in r0:r1.
            uint64_t t = now_ns();

            K.cpu.r[0] = (uint32_t)t;
            K.cpu.r[1] = (uint32_t)(t >> 32);
            continue;
        }
        {
            char what[96];

            snprintf(what, sizeof what, "%s (fault address %#x)", st == STEP_MEM_FAULT ? "MEMORY FAULT" : st == STEP_UNSUPPORTED ? "UNSUPPORTED INSTRUCTION" :
                     st == STEP_ARM_STATE ? "BRANCH TO ARM STATE" : st == STEP_UDF ? "UNDEFINED INSTRUCTION (udf)" : "BREAKPOINT", K.cpu.fault_addr);
            report(what);
        }
        return 126;
    }
    fprintf(stderr, "nt-boot: process exited, status %#x, insns=%llu\n", K.full_status, (unsigned long long)K.cpu.icount);
    if (K.full_status) dump_ring();
    return K.status;
}
