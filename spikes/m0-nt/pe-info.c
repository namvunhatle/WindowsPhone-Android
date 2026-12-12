// SPDX-License-Identifier: GPL-3.0-or-later
// pe-info: inspect an ARM32 PE (for example ntdll.dll from your own firmware). Prints the header, the
// imports per DLL and, for ntdll-style Nt* exports, the system call number found by running each stub in
// the Thumb-2 interpreter until it executes `svc`.
//
//   pe-info [-v] file.dll     -v lists every import name and every stub
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "pe.h"
#include "thumb.h"

#define BASE 0x10000000u

static uint32_t r32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

static int dummy_resolve(void *ctx, const char *dll, const char *name, uint16_t ord, uint32_t *addr)
{
    (void)ctx; (void)dll; (void)name; (void)ord;
    *addr = 0x0f000001u;
    return 0;
}

typedef struct { char name[96]; uint32_t addr; long num; const char *why; } stub;
typedef struct { stub *v; size_t n, cap; } stubs;

static void collect(void *ctx, const char *name, uint32_t addr)
{
    stubs *s = ctx;

    if (strncmp(name, "Nt", 2) != 0) return;
    if (s->n == s->cap) { s->cap = s->cap ? s->cap * 2 : 256; s->v = realloc(s->v, s->cap * sizeof *s->v); }
    snprintf(s->v[s->n].name, sizeof s->v[s->n].name, "%s", name);
    s->v[s->n++].addr = addr;
}

static int by_num(const void *a, const void *b)
{
    const stub *x = a, *y = b;

    if (x->num != y->num) return x->num < y->num ? -1 : 1;
    return strcmp(x->name, y->name);
}

static const char *step_why(thumb_step st)
{
    switch (st) {
    case STEP_UNSUPPORTED: return "unsupported instruction";
    case STEP_MEM_FAULT: return "memory fault";
    case STEP_ARM_STATE: return "ARM state";
    case STEP_BKPT: return "bkpt";
    default: return "no svc within 16 instructions";
    }
}

int main(int argc, char **argv)
{
    int verbose = argc > 2 && strcmp(argv[1], "-v") == 0;
    const char *path = argv[verbose ? 2 : 1];
    FILE *f;
    long n;
    uint8_t *file, *img;
    struct pe_info info;
    thumb_cpu cpu;
    stubs s = {0};
    size_t mem_size;
    int rc;

    if (argc < 2 + verbose) { fprintf(stderr, "usage: pe-info [-v] file.dll\n"); return 2; }
    f = fopen(path, "rb");
    if (!f) { perror(path); return 2; }
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    rewind(f);
    file = malloc((size_t)n);
    if (!file || fread(file, 1, (size_t)n, f) != (size_t)n) { fprintf(stderr, "cannot read %s\n", path); return 2; }
    fclose(f);

    if ((rc = pe_probe(file, (size_t)n, &info)) != PE_OK) { fprintf(stderr, "%s: pe_probe failed (%d), not an ARMNT PE\n", path, rc); return 1; }
    mem_size = BASE + info.size_of_image + (1u << 20);
    memset(&cpu, 0, sizeof cpu);
    cpu.mem_size = mem_size;
    cpu.mem = mmap(NULL, mem_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (cpu.mem == MAP_FAILED) { perror("mmap"); return 2; }
    img = cpu.mem + BASE;
    if ((rc = pe_map(file, (size_t)n, img, info.size_of_image, BASE, dummy_resolve, NULL)) != PE_OK) {
        fprintf(stderr, "%s: pe_map failed (%d)\n", path, rc);
        return 1;
    }

    printf("file:        %s\n", path);
    printf("image base:  0x%08x   size: 0x%x   entry rva: 0x%x\n", info.image_base, info.size_of_image, info.entry_rva);

    // Sections, straight from the file headers.
    {
        uint32_t pe = r32(file + 0x3c), nsec = file[pe + 6] | file[pe + 7] << 8, opt = file[pe + 20] | file[pe + 21] << 8;
        const uint8_t *sh = file + pe + 24 + opt;

        printf("sections:    %u\n", nsec);
        for (uint32_t i = 0; i < nsec && (size_t)(sh - file) + 40 * (i + 1) <= (size_t)n; i++)
            printf("  %-8.8s rva=0x%08x vsize=0x%08x flags=0x%08x\n", (const char *)(sh + 40 * i), r32(sh + 40 * i + 12),
                   r32(sh + 40 * i + 8), r32(sh + 40 * i + 36));
    }

    // Imports: walk the import directory of the mapped image (the lookup table is unchanged by the IAT fill).
    {
        uint32_t pe = r32(img + 0x3c), irva = r32(img + pe + 24 + 96 + 8), isz = r32(img + pe + 24 + 96 + 12);
        unsigned total = 0;

        printf("imports:\n");
        for (uint32_t d = irva; irva && d + 20 <= irva + isz && d + 20 <= info.size_of_image; d += 20) {
            uint32_t name = r32(img + d + 12), lookup = r32(img + d), count = 0;

            if (!name) break;
            if (!lookup) lookup = r32(img + d + 16);
            printf("  %s", (const char *)img + name);
            for (uint32_t t = lookup; t && t + 4 <= info.size_of_image; t += 4) {
                uint32_t e = r32(img + t);

                if (!e) break;
                count++;
                if (verbose) printf("\n      %s", (e & 0x80000000u) ? "(ordinal)" : (const char *)img + (e & 0x7fffffffu) + 2);
            }
            printf(": %u\n", count);
            total += count;
        }
        printf("  total: %u\n", total);
    }

    // Nt* exports: find the service number by running the stub.
    printf("exports:     %d named\n", pe_each_export(img, info.size_of_image, BASE, collect, &s));
    if (s.n) {
        size_t ok = 0;

        for (size_t i = 0; i < s.n; i++) {
            thumb_step st = STEP_OK;

            memset(cpu.r, 0, sizeof cpu.r);
            cpu.itstate = 0;
            cpu.r[12] = 0xffffffffu;
            cpu.r[13] = (uint32_t)mem_size - 64;
            cpu.r[14] = 0;
            cpu.r[15] = s.v[i].addr & ~1u;
            for (int k = 0; k < 16 && st == STEP_OK; k++) st = thumb_run_one(&cpu);
            s.v[i].num = st == STEP_SVC ? (long)cpu.r[12] : -1;
            s.v[i].why = st == STEP_SVC ? NULL : step_why(st);
            ok += st == STEP_SVC;
        }
        qsort(s.v, s.n, sizeof *s.v, by_num);
        printf("Nt* exports: %zu, system call stubs decoded: %zu\n", s.n, ok);
        for (size_t i = 0; i < s.n; i++)
            if (verbose || s.v[i].num < 0) {
                if (s.v[i].num < 0) printf("  ?      %s (%s)\n", s.v[i].name, s.v[i].why);
                else printf("  %5ld  %s\n", s.v[i].num, s.v[i].name);
            }
        if (ok && !verbose) printf("  (run with -v to list every stub)\n");
    }
    return 0;
}
