/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "pe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *slurp(const char *p, size_t *n) {
  FILE *f = fopen(p, "rb"); if (!f) { perror(p); exit(2); }
  fseek(f, 0, SEEK_END); *n = ftell(f); rewind(f);
  uint8_t *b = malloc(*n); if (fread(b, 1, *n, f) != *n) exit(2); fclose(f); return b;
}
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static uint8_t *libimg; static size_t libn; static uint32_t libbase = 0x20000000;
static int resolve(void *ctx, const char *dll, const char *name, uint16_t ord, uint32_t *a) {
  (void)ctx; (void)ord;
  if (strcasecmp(dll, "lib.dll") || !name) return 1;
  *a = pe_export(libimg, libn, libbase, name); return !*a;
}
static int keep(void *ctx, const char *dll, const char *name, uint16_t ord, uint32_t *a) { (void)ctx; (void)dll; (void)name; (void)ord; (void)a; return PE_RESOLVE_KEEP; }
static void show(void *ctx, const char *n, uint32_t a) { (void)ctx; printf("  export %s @ 0x%08x\n", n, a); }

int main(int argc, char **argv) {
  if (argc < 3) return 2;
  size_t ln, an; uint8_t *lf = slurp(argv[1], &ln), *af = slurp(argv[2], &an);
  struct pe_info li, ai;
  CHECK(pe_probe(lf, ln, &li) == PE_OK); CHECK(pe_probe(af, an, &ai) == PE_OK);
  CHECK(pe_probe(lf, 10, &li) != PE_OK);
  { uint32_t ro, rs, vs;
    CHECK(pe_section(lf, ln, ".text", &ro, &rs, &vs) == PE_OK && rs != 0 && vs != 0 && ro + rs <= ln);
    CHECK(pe_section(lf, ln, ".nosuch", &ro, &rs, &vs) != PE_OK); }
  CHECK(ai.subsystem == 3 && ai.machine == PE_MACHINE_ARMNT && ai.stack_reserve != 0);   /* linked /subsystem:console */
  uint8_t bad[64]; memcpy(bad, lf, 64); bad[0] = 'X'; CHECK(pe_probe(bad, 64, &li) == PE_E_BAD_HEADER);

  libn = li.size_of_image; libimg = calloc(1, libn);
  CHECK(pe_map(lf, ln, libimg, libn, libbase, NULL, NULL) == PE_OK);
  printf("lib.dll base 0x%08x\n", libbase);
  CHECK(pe_each_export(libimg, libn, libbase, show, NULL) == 2);
  CHECK(pe_export(libimg, libn, libbase, "lib_add") != 0);
  CHECK(pe_export(libimg, libn, libbase, "nope") == 0);

  size_t n = ai.size_of_image; uint8_t *img = calloc(1, n);
  CHECK(pe_map(af, an, img, n - 1, 0x10000000, resolve, NULL) == PE_E_IMAGE_TOO_SMALL);
  CHECK(pe_map(af, an, img, n, 0x10000000, NULL, NULL) == PE_E_UNRESOLVED);
  memset(img, 0, n);
  CHECK(pe_map(af, an, img, n, 0x10000000, resolve, NULL) == PE_OK);
  /* Relocated pointer and IAT must point where we expect. */
  uint32_t want = 0, cnt = 0;
  for (size_t i = 0; i + 4 <= n; i += 4) {
    uint32_t v = img[i] | img[i+1] << 8 | img[i+2] << 16 | (uint32_t)img[i+3] << 24;
    if (v == pe_export(libimg, libn, libbase, "lib_add")) cnt++;
    if (v == pe_export(libimg, libn, libbase, "lib_value")) cnt++;
    if (v >= 0x10000000 && v < 0x10000000 + n && !memcmp(img + (v - 0x10000000), "hello", 6)) want++;
  }
  CHECK(cnt == 2); CHECK(want == 1);
  /* A resolver that keeps the slots leaves the file's hint/name RVAs in the IAT (a loader will snap them itself). */
  memset(img, 0, n);
  CHECK(pe_map(af, an, img, n, 0x10000000, keep, NULL) == PE_OK);
  uint32_t kept = 0, bound = 0;
  for (size_t i = 0; i + 4 <= n; i += 4) {
    uint32_t v = img[i] | img[i+1] << 8 | img[i+2] << 16 | (uint32_t)img[i+3] << 24;
    if (v == pe_export(libimg, libn, libbase, "lib_add") || v == pe_export(libimg, libn, libbase, "lib_value")) bound++;
    if (v && v + 9 < n && !memcmp(img + v + 2, "lib_add", 8)) kept++;
  }
  CHECK(bound == 0); CHECK(kept >= 1);
  /* Wrong machine. */
  memcpy(bad, af, 64); uint32_t pe = af[0x3C]; uint8_t *c = malloc(an); memcpy(c, af, an); c[pe + 4] = 0x4c; c[pe + 5] = 1;
  CHECK(pe_probe(c, an, &ai) == PE_E_MACHINE);
  printf(fails ? "FAILED\n" : "pe tests passed\n");
  return fails != 0;
}
