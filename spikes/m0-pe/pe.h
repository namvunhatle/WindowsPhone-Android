/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Minimal PE/COFF ARMNT (Thumb-2) loader. Parses from a byte buffer, maps into a caller-provided image. */
#ifndef PE_H
#define PE_H
#include <stddef.h>
#include <stdint.h>

#define PE_MACHINE_ARMNT 0x01C4

enum pe_status {
  PE_OK = 0, PE_E_BAD_HEADER, PE_E_MACHINE, PE_E_TRUNCATED, PE_E_IMAGE_TOO_SMALL,
  PE_E_RELOC, PE_E_IMPORT, PE_E_UNRESOLVED
};

struct pe_info {
  uint32_t image_base;      /* preferred base */
  uint32_t size_of_image;
  uint32_t entry_rva;       /* 0 if none */
  uint32_t export_dir_rva, export_dir_size;
  uint32_t subsystem;       /* optional header Subsystem (1 native, 2 GUI, 3 console) */
  uint16_t subsys_major, subsys_minor, os_major, os_minor;
  uint32_t stack_reserve, stack_commit, checksum;
  uint16_t machine, characteristics, dll_characteristics;
};

/* Reads and validates headers only. */
int pe_probe(const uint8_t *file, size_t len, struct pe_info *out);

/* Finds the section named `name` (at most 8 characters): its raw data in the file and its virtual size. 0 on success. */
int pe_section(const uint8_t *file, size_t len, const char *name, uint32_t *raw_off, uint32_t *raw_size, uint32_t *virt_size);

/* Resolves one import: `dll`/`name` (or `ordinal` when name is NULL). Return 0 and set *addr, or non-zero. Returning
   PE_RESOLVE_KEEP leaves the IAT slot as the file has it (the hint/name RVA), for a loader that snaps the import itself. */
#define PE_RESOLVE_KEEP 2
typedef int (*pe_resolver)(void *ctx, const char *dll, const char *name, uint16_t ordinal, uint32_t *addr);

/* Maps `file` into `image` (size >= size_of_image, zeroed by the caller), as if loaded at `base`.
   Applies relocations (delta = base - preferred) and fills the IAT through `resolve`. */
int pe_map(const uint8_t *file, size_t len, uint8_t *image, size_t image_len, uint32_t base,
           pe_resolver resolve, void *ctx);

/* Looks up an export in a mapped image; returns its address (base + rva) or 0. */
uint32_t pe_export(const uint8_t *image, size_t image_len, uint32_t base, const char *name);

/* Iterates exports of a mapped image; returns count, calls cb(name, address) for each named export. */
int pe_each_export(const uint8_t *image, size_t image_len, uint32_t base,
                   void (*cb)(void *ctx, const char *name, uint32_t addr), void *ctx);
#endif
