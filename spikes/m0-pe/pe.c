/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pe.h"
#include <string.h>

static uint16_t r16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t r32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static void w16(uint8_t *p, uint16_t v) { p[0] = v; p[1] = v >> 8; }
static void w32(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }

struct hdr {
  uint32_t nsec, sec_off, opt_off, base, size_img, size_hdr, entry;
  uint32_t dir_off; /* offset of data directories */
  uint32_t ndirs;
  uint32_t pe_off;  /* offset of the "PE\0\0" signature */
};

static int parse(const uint8_t *f, size_t len, struct hdr *h) {
  if (len < 0x40 || f[0] != 'M' || f[1] != 'Z') return PE_E_BAD_HEADER;
  uint32_t pe = r32(f + 0x3C);
  if (pe > len || len - pe < 24 + 96 || memcmp(f + pe, "PE\0\0", 4)) return PE_E_BAD_HEADER;
  if (r16(f + pe + 4) != PE_MACHINE_ARMNT) return PE_E_MACHINE;
  h->pe_off = pe;
  h->nsec = r16(f + pe + 6);
  uint32_t optsz = r16(f + pe + 20);
  h->opt_off = pe + 24;
  if (optsz < 96 || (uint64_t)h->opt_off + optsz > len || r16(f + h->opt_off) != 0x10B) return PE_E_BAD_HEADER;
  h->entry = r32(f + h->opt_off + 16);
  h->base = r32(f + h->opt_off + 28);
  h->size_img = r32(f + h->opt_off + 56);
  h->size_hdr = r32(f + h->opt_off + 60);
  h->ndirs = r32(f + h->opt_off + 92);
  h->dir_off = h->opt_off + 96;
  if (h->ndirs > 16 || (uint64_t)h->dir_off + h->ndirs * 8 > h->opt_off + optsz) return PE_E_BAD_HEADER;
  h->sec_off = h->opt_off + optsz;
  if ((uint64_t)h->sec_off + (uint64_t)h->nsec * 40 > len || h->size_hdr > len) return PE_E_TRUNCATED;
  return PE_OK;
}

static void dir(const uint8_t *f, const struct hdr *h, unsigned i, uint32_t *rva, uint32_t *sz) {
  *rva = *sz = 0;
  if (i < h->ndirs) { *rva = r32(f + h->dir_off + i * 8); *sz = r32(f + h->dir_off + i * 8 + 4); }
}

int pe_section(const uint8_t *f, size_t len, const char *name, uint32_t *raw_off, uint32_t *raw_size, uint32_t *virt_size) {
  struct hdr h; int s = parse(f, len, &h);
  if (s) return s;
  for (uint32_t i = 0; i < h.nsec; i++) {
    const uint8_t *sh = f + h.sec_off + i * 40;
    if (strncmp((const char *)sh, name, 8)) continue;
    uint32_t off = r32(sh + 20), sz = r32(sh + 16);
    if (off > len || sz > len - off) return PE_E_TRUNCATED;
    *raw_off = off; *raw_size = sz; *virt_size = r32(sh + 8);
    return PE_OK;
  }
  return PE_E_BAD_HEADER;
}

int pe_probe(const uint8_t *f, size_t len, struct pe_info *o) {
  struct hdr h; int s = parse(f, len, &h);
  if (s) return s;
  o->image_base = h.base; o->size_of_image = h.size_img; o->entry_rva = h.entry;
  o->subsystem = r16(f + h.opt_off + 68);
  o->os_major = r16(f + h.opt_off + 40); o->os_minor = r16(f + h.opt_off + 42);
  o->subsys_major = r16(f + h.opt_off + 48); o->subsys_minor = r16(f + h.opt_off + 50);
  o->checksum = r32(f + h.opt_off + 64);
  o->dll_characteristics = r16(f + h.opt_off + 70);
  o->stack_reserve = r32(f + h.opt_off + 72); o->stack_commit = r32(f + h.opt_off + 76);
  o->machine = r16(f + h.pe_off + 4); o->characteristics = r16(f + h.pe_off + 22);
  dir(f, &h, 0, &o->export_dir_rva, &o->export_dir_size);
  return PE_OK;
}

/* Bounds-checked pointer into the image. */
static uint8_t *at(uint8_t *img, size_t n, uint32_t rva, size_t need) {
  return ((uint64_t)rva + need <= n) ? img + rva : NULL;
}
static const char *cstr(const uint8_t *img, size_t n, uint32_t rva) {
  if (rva >= n) return NULL;
  return memchr(img + rva, 0, n - rva) ? (const char *)img + rva : NULL;
}

/* Thumb-2 MOV.W/MOVT immediate pair (IMAGE_REL_BASED_ARM_MOV32T / THUMB_MOV32). */
static uint32_t thumb_get(const uint8_t *p) {
  uint32_t a = r16(p), b = r16(p + 2);
  return ((a & 0xF) << 12) | (((a >> 10) & 1) << 11) | (((b >> 12) & 7) << 8) | (b & 0xFF);
}
static void thumb_set(uint8_t *p, uint16_t v) {
  uint16_t a = r16(p), b = r16(p + 2);
  a = (a & 0xFBF0) | ((v >> 12) & 0xF) | (((v >> 11) & 1) << 10);
  b = (b & 0x8F00) | (((v >> 8) & 7) << 12) | (v & 0xFF);
  w16(p, a); w16(p + 2, b);
}

int pe_map(const uint8_t *f, size_t len, uint8_t *img, size_t n, uint32_t base,
           pe_resolver resolve, void *ctx) {
  struct hdr h; int s = parse(f, len, &h);
  if (s) return s;
  if (n < h.size_img || h.size_hdr > n) return PE_E_IMAGE_TOO_SMALL;
  memcpy(img, f, h.size_hdr);
  for (uint32_t i = 0; i < h.nsec; i++) {
    const uint8_t *sh = f + h.sec_off + i * 40;
    uint32_t vsz = r32(sh + 8), va = r32(sh + 12), rsz = r32(sh + 16), raw = r32(sh + 20);
    uint32_t cp = rsz < vsz ? rsz : vsz;
    if ((uint64_t)va + cp > n || (uint64_t)raw + cp > len) return PE_E_TRUNCATED;
    memcpy(img + va, f + raw, cp);
  }
  uint32_t delta = base - h.base, rva, sz;
  /* Base relocations */
  dir(f, &h, 5, &rva, &sz);
  if (delta && sz) {
    uint32_t off = 0;
    while (off + 8 <= sz) {
      uint8_t *b = at(img, n, rva + off, 8);
      if (!b) return PE_E_RELOC;
      uint32_t page = r32(b), bsz = r32(b + 4);
      if (bsz < 8 || off + bsz > sz) return PE_E_RELOC;
      for (uint32_t e = 8; e + 2 <= bsz; e += 2) {
        uint16_t ent = r16(b + e);
        uint32_t t = page + (ent & 0xFFF);
        switch (ent >> 12) {
        case 0: break;
        case 3: { uint8_t *p = at(img, n, t, 4); if (!p) return PE_E_RELOC; w32(p, r32(p) + delta); break; }
        case 7: { /* THUMB_MOV32: movw + movt */
          uint8_t *p = at(img, n, t, 8); if (!p) return PE_E_RELOC;
          uint32_t v = thumb_get(p) | (thumb_get(p + 4) << 16);
          v += delta; thumb_set(p, v & 0xFFFF); thumb_set(p + 4, v >> 16); break; }
        default: return PE_E_RELOC;
        }
      }
      off += bsz;
    }
  }
  /* Imports */
  dir(f, &h, 1, &rva, &sz);
  if (sz) {
    for (uint32_t d = rva;; d += 20) {
      uint8_t *id = at(img, n, d, 20);
      if (!id) return PE_E_IMPORT;
      uint32_t oft = r32(id), nm = r32(id + 12), ft = r32(id + 16);
      if (!nm && !ft) break;
      const char *dll = cstr(img, n, nm);
      if (!dll) return PE_E_IMPORT;
      uint32_t look = oft ? oft : ft;
      for (uint32_t k = 0;; k += 4) {
        uint8_t *le = at(img, n, look + k, 4), *ie = at(img, n, ft + k, 4);
        if (!le || !ie) return PE_E_IMPORT;
        uint32_t v = r32(le);
        if (!v) break;
        uint32_t addr = 0;
        const char *name = NULL; uint16_t ord = 0;
        if (v >> 31) ord = v & 0xFFFF;
        else { if (!(name = cstr(img, n, (v & 0x7FFFFFFF) + 2))) return PE_E_IMPORT; }
        int rc = resolve ? resolve(ctx, dll, name, ord, &addr) : 1;
        if (rc == PE_RESOLVE_KEEP) continue;
        if (rc) return PE_E_UNRESOLVED;
        w32(ie, addr);
      }
    }
  }
  return PE_OK;
}

static int exports(const uint8_t *img, size_t n, uint32_t base, const char *want,
                   void (*cb)(void *, const char *, uint32_t), void *ctx, uint32_t *found) {
  if (n < 0x40 || img[0] != 'M') return -1;
  uint32_t pe = r32(img + 0x3C);
  if (pe + 24 + 96 > n) return -1;
  uint32_t dd = pe + 24 + 96, rva = r32(img + dd), sz = r32(img + dd + 4);
  if (!sz) return 0;
  const uint8_t *e = at((uint8_t *)img, n, rva, 40);
  if (!e) return -1;
  uint32_t cnt = r32(e + 24), fn = r32(e + 28), nm = r32(e + 32), od = r32(e + 36), nfn = r32(e + 20);
  int c = 0;
  for (uint32_t i = 0; i < cnt; i++) {
    const uint8_t *np = at((uint8_t *)img, n, nm + i * 4, 4), *op = at((uint8_t *)img, n, od + i * 2, 2);
    if (!np || !op) return -1;
    uint32_t idx = r16(op);
    const char *name = cstr(img, n, r32(np));
    const uint8_t *fp = idx < nfn ? at((uint8_t *)img, n, fn + idx * 4, 4) : NULL;
    if (!name || !fp) return -1;
    uint32_t addr = base + r32(fp);
    if (cb) cb(ctx, name, addr);
    if (want && !strcmp(want, name)) *found = addr;
    c++;
  }
  return c;
}

uint32_t pe_export(const uint8_t *img, size_t n, uint32_t base, const char *name) {
  uint32_t a = 0; exports(img, n, base, name, NULL, NULL, &a); return a;
}
int pe_each_export(const uint8_t *img, size_t n, uint32_t base,
                   void (*cb)(void *, const char *, uint32_t), void *ctx) {
  uint32_t d; return exports(img, n, base, NULL, cb, ctx, &d);
}
