// SPDX-License-Identifier: GPL-3.0-or-later
// Builds a tiny registry hive in memory (root with subkeys Alpha and Beta, Alpha with two values) and reads it back.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../hive.h"

static uint8_t img[0x4000];
static uint32_t pos = 0x20;
static int failures;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "hive_test: FAILED %s (line %d)\n", #c, __LINE__); failures++; } } while (0)

static void w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v); w16(p + 2, v >> 16); }

static uint32_t put(const uint8_t *payload, uint32_t len)
{
    uint32_t sz = (len + 4 + 7) & ~7u, off = pos;

    w32(img + 0x1000 + off, (uint32_t)-(int32_t)sz);
    memcpy(img + 0x1000 + off + 4, payload, len);
    pos += sz;
    return off;
}

static uint32_t put_nk(const char *name, uint32_t nsub, uint32_t sublist, uint32_t nval, uint32_t vallist)
{
    uint8_t b[96] = { 'n', 'k' };

    w16(b + 2, 0x20);
    w32(b + 20, nsub);
    w32(b + 28, sublist ? sublist : 0xffffffffu);
    w32(b + 36, nval);
    w32(b + 40, vallist ? vallist : 0xffffffffu);
    w16(b + 72, (uint32_t)strlen(name));
    memcpy(b + 76, name, strlen(name));
    return put(b, 76 + (uint32_t)strlen(name));
}

static uint32_t put_vk(const char *name, uint32_t type, uint32_t len_field, uint32_t data)
{
    uint8_t b[40] = { 'v', 'k' };

    w16(b + 2, (uint32_t)strlen(name));
    w32(b + 4, len_field);
    w32(b + 8, data);
    w32(b + 12, type);
    w16(b + 16, 1);
    memcpy(b + 20, name, strlen(name));
    return put(b, 20 + (uint32_t)strlen(name));
}

int main(void)
{
    static const uint8_t hi[] = { 'h', 0, 'i', 0, 0, 0 };
    uint8_t lf[4 + 16] = { 'l', 'f' }, vals[8];
    uint32_t a_data, vk1, vk2, alpha, beta, root, vlist;
    hive h;
    hive_value v;
    hive_key_info info;
    char name[64];

    memcpy(img, "regf", 4);
    a_data = put(hi, sizeof hi);
    vk1 = put_vk("Name", 1, sizeof hi, a_data);
    vk2 = put_vk("Num", 4, 0x80000004u, 0x2a);
    w32(vals, vk1);
    w32(vals + 4, vk2);
    vlist = put(vals, 8);
    alpha = put_nk("Alpha", 0, 0, 2, vlist);
    beta = put_nk("Beta", 0, 0, 0, 0);
    w16(lf + 2, 2);
    w32(lf + 4, alpha);
    w32(lf + 12, beta);
    root = put_nk("ROOT", 2, put(lf, sizeof lf), 0, 0);
    w32(img + 0x24, root);

    CHECK(hive_open(&h, img, 0x1000 + pos) == 0);
    CHECK(hive_root(&h) == root);
    CHECK(hive_find_subkey(&h, root, "alpha") == alpha);
    CHECK(hive_find_subkey(&h, root, "BETA") == beta);
    CHECK(hive_find_subkey(&h, root, "Gamma") == 0);
    CHECK(hive_subkey(&h, root, 0) == alpha && hive_subkey(&h, root, 1) == beta && hive_subkey(&h, root, 2) == 0);
    hive_key_name(&h, beta, name, sizeof name);
    CHECK(!strcmp(name, "Beta"));
    CHECK(hive_key_info_get(&h, alpha, &info) == 0 && info.values == 2 && info.subkeys == 0);
    CHECK(hive_find_value(&h, alpha, "NAME", &v) == 0 && v.type == 1 && v.len == sizeof hi && v.data && !memcmp(v.data, hi, sizeof hi));
    CHECK(hive_find_value(&h, alpha, "num", &v) == 0 && v.type == 4 && v.len == 4 && v.data && v.data[0] == 0x2a);
    CHECK(hive_find_value(&h, alpha, "Nope", &v) != 0);
    CHECK(hive_value_at(&h, alpha, 1, &v) == 0 && !strcmp(v.name, "Num"));
    CHECK(hive_value_at(&h, alpha, 2, &v) != 0);
    CHECK(hive_open(&h, img, 16) != 0);
    if (failures) return 1;
    if (getenv("HIVE_OUT")) {                       // also a fixture for nt-boot's tests: <dir>/config/SOFTWARE
        FILE *f = fopen(getenv("HIVE_OUT"), "wb");

        if (!f || fwrite(img, 1, 0x1000 + pos, f) != 0x1000 + pos) { fputs("hive_test: cannot write HIVE_OUT\n", stderr); return 1; }
        fclose(f);
    }
    puts("ok: hive reader");
    return 0;
}
