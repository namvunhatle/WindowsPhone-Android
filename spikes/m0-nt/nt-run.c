// SPDX-License-Identifier: GPL-3.0-or-later
// nt-run: minimal ntkernel for M0.4. Loads an ARM32 PE executable (and the DLLs it imports, searched in
// the executable's directory) into the Thumb-2 interpreter and serves its NT system calls.
//
//   nt-run [-s] program.exe
//
// Services (spike numbering, not Windows'): 1 NtWriteFile, 2 NtTerminateProcess.
// Pseudo handles: 4 = stdout, 8 = stderr. The process exit code is the NtTerminateProcess status & 0xff.
#include <errno.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <unistd.h>

#include "pe.h"
#include "thumb.h"

#define EXIT_RUNNER 126
#define GUEST_MIB 512
#define STACK_SIZE (1u << 20)
#define MAX_MODULES 8
#define SVC_NT 1
#define EXIT_MAGIC 0xfffffff0u // lr at program entry: returning from the entry point ends the process

#define STATUS_SUCCESS 0u
#define STATUS_ACCESS_VIOLATION 0xC0000005u
#define STATUS_INVALID_HANDLE 0xC0000008u
#define STATUS_INVALID_SYSTEM_SERVICE 0xC000001Cu
#define STATUS_IO_DEVICE_ERROR 0xC0000185u

enum { SVC_WRITE_FILE = 1, SVC_TERMINATE_PROCESS = 2 };

typedef struct {
    char name[64];
    uint32_t base, size;
    uint32_t entry; // 0 if none
} module;

typedef struct {
    thumb_cpu cpu;
    const char *dir;
    module mods[MAX_MODULES];
    int nmods;
    uint32_t next_base; // where the next DLL is loaded
    int exited, status;
} kernel;

static int fail(const char *what, const char *detail)
{
    fprintf(stderr, "nt-run: %s%s%s\n", what, detail ? ": " : "", detail ? detail : "");
    return EXIT_RUNNER;
}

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

static int in_guest(const thumb_cpu *cpu, uint32_t addr, uint32_t len) { return (uint64_t)addr + len <= cpu->mem_size; }

static uint32_t rd32(const thumb_cpu *cpu, uint32_t a) { uint32_t v; memcpy(&v, cpu->mem + a, 4); return v; }
static void wr32(thumb_cpu *cpu, uint32_t a, uint32_t v) { memcpy(cpu->mem + a, &v, 4); }

// ---- loader ----------------------------------------------------------------------------------

static int load_module(kernel *k, const char *name, uint32_t *base_out);

static int resolve_import(void *ctx, const char *dll, const char *name, uint16_t ordinal, uint32_t *addr)
{
    kernel *k = ctx;
    uint32_t base = 0;

    (void)ordinal;
    if (!name || load_module(k, dll, &base) != 0) return 1;
    for (int i = 0; i < k->nmods; i++) {
        if (k->mods[i].base != base) continue;
        *addr = pe_export(k->cpu.mem + base, k->mods[i].size, base, name);
        return *addr == 0;
    }
    return 1;
}

// Map `file` at `base` (its preferred base when free) and resolve its imports.
static int map_image(kernel *k, const char *name, const uint8_t *file, size_t len, uint32_t base, struct pe_info *info)
{
    module *m = &k->mods[k->nmods];
    int rc;

    if (k->nmods == MAX_MODULES) return fail(name, "too many modules");
    if (!in_guest(&k->cpu, base, info->size_of_image)) return fail(name, "image outside guest memory");
    snprintf(m->name, sizeof m->name, "%s", name);
    m->base = base;
    m->size = info->size_of_image;
    m->entry = info->entry_rva ? base + (info->entry_rva & ~1u) : 0;
    k->nmods++; // registered first so an import cycle finds it
    rc = pe_map(file, len, k->cpu.mem + base, info->size_of_image, base, resolve_import, k);
    if (rc != PE_OK) { char buf[32]; snprintf(buf, sizeof buf, "pe_map status %d", rc); return fail(name, buf); }
    return 0;
}

static int load_module(kernel *k, const char *name, uint32_t *base_out)
{
    char path[512];
    struct pe_info info;
    size_t len;
    uint8_t *file = NULL;
    uint32_t base;
    int rc;

    for (int i = 0; i < k->nmods; i++)
        if (strcasecmp(k->mods[i].name, name) == 0) { *base_out = k->mods[i].base; return 0; }
    snprintf(path, sizeof path, "%s/%s", k->dir, name);
    file = slurp(path, &len);
    if (!file) { for (char *p = path + strlen(k->dir); *p; p++) *p = (char)((*p >= 'A' && *p <= 'Z') ? *p + 32 : *p); file = slurp(path, &len); }
    if (!file) return fail(name, "import not found next to the executable");
    if (pe_probe(file, len, &info) != PE_OK) { free(file); return fail(name, "not a valid ARMNT PE"); }
    base = (info.image_base + 0xffffu) & ~0xffffu;
    if (base < 0x10000000u || base >= k->cpu.mem_size) base = k->next_base;
    k->next_base = (base + info.size_of_image + 0xffffu) & ~0xffffu;
    rc = map_image(k, name, file, len, base, &info);
    free(file);
    *base_out = base;
    return rc;
}

// ---- system calls ----------------------------------------------------------------------------

// Argument i of the current service: r0-r3, then the stack as it was at the svc.
static uint32_t sysarg(const thumb_cpu *cpu, unsigned i)
{
    uint32_t sp = cpu->r[13] + 4 * (i - 4);

    if (i < 4) return cpu->r[i];
    return in_guest(cpu, sp, 4) ? rd32(cpu, sp) : 0;
}

static uint32_t nt_write_file(kernel *k)
{
    thumb_cpu *cpu = &k->cpu;
    uint32_t handle = sysarg(cpu, 0), iosb = sysarg(cpu, 4), buf = sysarg(cpu, 5), len = sysarg(cpu, 6);
    int fd = handle == 4 ? 1 : handle == 8 ? 2 : -1;
    ssize_t n;

    if (fd < 0) return STATUS_INVALID_HANDLE;
    if (!in_guest(cpu, buf, len) || !in_guest(cpu, iosb, 8)) return STATUS_ACCESS_VIOLATION;
    n = write(fd, cpu->mem + buf, len);
    wr32(cpu, iosb, n < 0 ? STATUS_IO_DEVICE_ERROR : STATUS_SUCCESS);
    wr32(cpu, iosb + 4, n < 0 ? 0 : (uint32_t)n);
    return n < 0 ? STATUS_IO_DEVICE_ERROR : STATUS_SUCCESS;
}

static void nt_syscall(kernel *k)
{
    thumb_cpu *cpu = &k->cpu;

    switch (cpu->r[12]) {
    case SVC_WRITE_FILE:
        cpu->r[0] = nt_write_file(k);
        break;
    case SVC_TERMINATE_PROCESS:
        // Handle 0 or -1 means the current process; others are not supported yet.
        if (cpu->r[0] != 0 && cpu->r[0] != 0xffffffffu) { cpu->r[0] = STATUS_INVALID_HANDLE; break; }
        k->status = (int)(cpu->r[1] & 0xff);
        k->exited = 1;
        break;
    default:
        cpu->r[0] = STATUS_INVALID_SYSTEM_SERVICE;
    }
}

// ---- main ------------------------------------------------------------------------------------

static const char *step_name(thumb_step st)
{
    switch (st) {
    case STEP_MEM_FAULT: return "memory fault";
    case STEP_UNSUPPORTED: return "unsupported instruction";
    case STEP_ARM_STATE: return "branch to ARM state";
    case STEP_BKPT: return "breakpoint";
    default: return "stop";
    }
}

int main(int argc, char **argv)
{
    static kernel k;
    char *copy, *exe_name;
    struct pe_info info;
    size_t len;
    uint8_t *file;
    int stats = argc > 2 && strcmp(argv[1], "-s") == 0, rc;
    const char *path = argv[stats ? 2 : 1];

    if (argc < 2 + stats) return fail("usage: nt-run [-s] program.exe", NULL);
    copy = strdup(path);
    k.dir = dirname(copy);
    exe_name = strrchr(path, '/') ? strrchr(path, '/') + 1 : (char *)path;

    k.cpu.mem_size = (size_t)GUEST_MIB << 20;
    k.cpu.mem = mmap(NULL, k.cpu.mem_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (k.cpu.mem == MAP_FAILED) return fail("cannot map guest memory", strerror(errno));
    k.next_base = 0x10000000u;

    file = slurp(path, &len);
    if (!file) return fail(path, strerror(errno));
    if (pe_probe(file, len, &info) != PE_OK) return fail(path, "not a valid ARMNT PE");
    if (!info.entry_rva) return fail(path, "no entry point");
    rc = map_image(&k, exe_name, file, len, info.image_base, &info);
    free(file);
    if (rc) return rc;

    k.cpu.r[13] = (uint32_t)k.cpu.mem_size - 16;
    k.cpu.r[14] = EXIT_MAGIC | 1;
    k.cpu.r[15] = k.mods[0].entry;
    while (!k.exited) {
        thumb_step st;

        if (k.cpu.r[15] == (EXIT_MAGIC & ~1u)) { k.status = (int)(k.cpu.r[0] & 0xff); break; }
        st = thumb_run_one(&k.cpu);
        if (st == STEP_OK) continue;
        if (st == STEP_SVC && k.cpu.svc_imm == SVC_NT) { nt_syscall(&k); continue; }
        fprintf(stderr, "nt-run: %s at pc=0x%08x (fault address 0x%08x)\n", step_name(st), k.cpu.r[15], k.cpu.fault_addr);
        return EXIT_RUNNER;
    }
    if (stats) fprintf(stderr, "insns=%llu\n", (unsigned long long)k.cpu.icount);
    return k.status;
}
