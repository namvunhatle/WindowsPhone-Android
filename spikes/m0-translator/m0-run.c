// SPDX-License-Identifier: GPL-3.0-or-later
// m0-run: runs a static ARM32 (Thumb-2) Linux ELF executable in the interpreter.
//
//   m0-run [-s] [-t] [-m MiB] program [args...]
//   -s prints instruction count and speed, -t prints every executed pc and r0-r3 (very verbose)
//
// Guest memory is one flat host mapping that starts at guest address 0. System calls are the
// ARM EABI Linux ones (r7 = number); only exit, exit_group, read and write are implemented.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "thumb.h"

#define EXIT_RUNNER 126

typedef struct {
    uint8_t ident[16];
    uint16_t type, machine;
    uint32_t version, entry, phoff, shoff, flags;
    uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
} elf32_header;

typedef struct {
    uint32_t type, offset, vaddr, paddr, filesz, memsz, flags, align;
} elf32_phdr;

enum { PT_LOAD = 1, ET_EXEC = 2, EM_ARM = 40, AT_NULL = 0, AT_PAGESZ = 6 };

static int fail(const char *what, const char *detail)
{
    fprintf(stderr, "m0-run: %s%s%s\n", what, detail ? ": " : "", detail ? detail : "");
    return EXIT_RUNNER;
}

// Copy the PT_LOAD segments into guest memory. Returns 0 and sets *entry, or an error text.
static const char *load_elf(const uint8_t *file, size_t size, thumb_cpu *cpu, uint32_t *entry)
{
    elf32_header h;

    if (size < sizeof h) return "file too small";
    memcpy(&h, file, sizeof h);
    if (memcmp(h.ident, "\177ELF", 4) != 0) return "not an ELF file";
    if (h.ident[4] != 1 || h.ident[5] != 1) return "not a 32-bit little-endian ELF";
    if (h.machine != EM_ARM) return "not an ARM executable";
    if (h.type != ET_EXEC) return "only static ET_EXEC executables are supported";
    if (h.phentsize != sizeof(elf32_phdr) || h.phoff > size || (size_t)h.phnum * sizeof(elf32_phdr) > size - h.phoff)
        return "bad program headers";
    if (!(h.entry & 1)) return "entry point is ARM state, only Thumb is supported";
    for (unsigned i = 0; i < h.phnum; i++) {
        elf32_phdr p;
        memcpy(&p, file + h.phoff + i * sizeof p, sizeof p);
        if (p.type != PT_LOAD) continue;
        if (p.filesz > p.memsz || p.offset > size || p.filesz > size - p.offset) return "bad segment";
        if ((uint64_t)p.vaddr + p.memsz > cpu->mem_size) return "segment outside guest memory";
        memcpy(cpu->mem + p.vaddr, file + p.offset, p.filesz); // the rest of memsz is already zero
    }
    *entry = h.entry;
    return NULL;
}

// Lay out argc, argv, envp and auxv at the top of guest memory. Returns the initial sp.
static uint32_t build_stack(thumb_cpu *cpu, int argc, char **argv)
{
    uint32_t top = (uint32_t)cpu->mem_size, strs = top, ptrs[64];
    uint32_t words[64 + 8], n = 0, sp;

    if (argc > 60) argc = 60;
    for (int i = 0; i < argc; i++) {
        size_t len = strlen(argv[i]) + 1;
        strs -= (uint32_t)len;
        memcpy(cpu->mem + strs, argv[i], len);
        ptrs[i] = strs;
    }
    words[n++] = (uint32_t)argc;
    for (int i = 0; i < argc; i++) words[n++] = ptrs[i];
    words[n++] = 0; // argv terminator
    words[n++] = 0; // empty environment
    words[n++] = AT_PAGESZ;
    words[n++] = 4096;
    words[n++] = AT_NULL;
    words[n++] = 0;
    sp = (strs - n * 4) & ~7u;
    memcpy(cpu->mem + sp, words, n * 4);
    return sp;
}

// Emulate one system call. Returns 1 when the program exited, with the status in *status.
static int syscall_arm(thumb_cpu *cpu, int *status)
{
    uint32_t *r = cpu->r, buf = r[1], len = r[2];
    ssize_t n;

    switch (r[7]) {
    case 1: case 248: // exit, exit_group
        *status = (int)(r[0] & 0xff);
        return 1;
    case 3: case 4: // read, write
        if (r[7] == 3 ? r[0] != 0 : (r[0] != 1 && r[0] != 2)) { r[0] = (uint32_t)-EBADF; return 0; }
        if ((uint64_t)buf + len > cpu->mem_size) { r[0] = (uint32_t)-EFAULT; return 0; }
        n = r[7] == 3 ? read(0, cpu->mem + buf, len) : write((int)r[0], cpu->mem + buf, len);
        r[0] = n < 0 ? (uint32_t)-errno : (uint32_t)n;
        return 0;
    default:
        r[0] = (uint32_t)-ENOSYS;
        return 0;
    }
}

static const char *step_name(thumb_step s)
{
    switch (s) {
    case STEP_MEM_FAULT: return "memory fault";
    case STEP_UNSUPPORTED: return "unsupported instruction";
    case STEP_ARM_STATE: return "branch to ARM state";
    default: return "stopped";
    }
}

int main(int argc, char **argv)
{
    int stats = 0, trace = 0, opt;
    size_t mem_mib = 64;
    FILE *f;
    uint8_t *file;
    long size;
    thumb_cpu cpu;
    uint32_t entry;
    const char *err;
    struct timespec t0, t1;
    int status = 0;
    thumb_step st;

    while ((opt = getopt(argc, argv, "+stm:")) != -1) {
        if (opt == 's') stats = 1;
        else if (opt == 't') trace = 1;
        else if (opt == 'm') mem_mib = strtoul(optarg, NULL, 10);
        else return EXIT_RUNNER;
    }
    if (optind >= argc || mem_mib == 0 || mem_mib > 3072) {
        fprintf(stderr, "usage: m0-run [-s] [-t] [-m MiB] program [args...]\n");
        return EXIT_RUNNER;
    }

    f = fopen(argv[optind], "rb");
    if (!f) return fail(argv[optind], strerror(errno));
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    fseek(f, 0, SEEK_SET);
    file = size > 0 ? malloc((size_t)size) : NULL;
    if (!file || fread(file, 1, (size_t)size, f) != (size_t)size) return fail("cannot read", argv[optind]);
    fclose(f);

    memset(&cpu, 0, sizeof cpu);
    cpu.mem_size = mem_mib << 20;
    cpu.mem = mmap(NULL, cpu.mem_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (cpu.mem == MAP_FAILED) return fail("cannot map guest memory", strerror(errno));
    if ((err = load_elf(file, (size_t)size, &cpu, &entry))) return fail(argv[optind], err);
    free(file);
    cpu.r[13] = build_stack(&cpu, argc - optind, argv + optind);
    cpu.r[15] = entry & ~1u;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        if (trace) fprintf(stderr, "%08x: r0=%08x r1=%08x r2=%08x r3=%08x sp=%08x lr=%08x\n", cpu.r[15], cpu.r[0], cpu.r[1], cpu.r[2], cpu.r[3], cpu.r[13], cpu.r[14]);
        st = thumb_run_one(&cpu);
        if (st == STEP_OK) continue;
        if (st == STEP_SVC) {
            if (syscall_arm(&cpu, &status)) break;
            continue;
        }
        fprintf(stderr, "m0-run: %s at pc=0x%08x (fault address 0x%08x)\n", step_name(st), cpu.r[15], cpu.fault_addr);
        return EXIT_RUNNER;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (stats) {
        double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
        fprintf(stderr, "insns=%llu seconds=%.3f mips=%.1f\n", (unsigned long long)cpu.icount, secs,
                secs > 0 ? (double)cpu.icount / secs / 1e6 : 0.0);
    }
    return status;
}
