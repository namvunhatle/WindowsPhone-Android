// SPDX-License-Identifier: GPL-3.0-or-later
#include "hive.h"

#include <string.h>
#include <strings.h>

#define BASE 0x1000u

static uint32_t u32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t u16(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }

// The payload of the cell at `off` (after its 4 byte size) and its size; NULL when it does not fit in the file.
static const uint8_t *cell(const hive *h, uint32_t off, uint32_t *size)
{
    uint64_t at = (uint64_t)BASE + off;
    int32_t sz;
    uint32_t abs;

    if (off == 0 || off == 0xffffffffu || at + 8 > h->n) return NULL;
    sz = (int32_t)u32(h->d + at);
    abs = sz < 0 ? (uint32_t)(-(int64_t)sz) : (uint32_t)sz;
    if (abs < 8 || at + abs > h->n) return NULL;
    if (size) *size = abs - 4;
    return h->d + at + 4;
}

static const uint8_t *nk(const hive *h, uint32_t key, uint32_t *size)
{
    const uint8_t *c = cell(h, key, size);

    return c && c[0] == 'n' && c[1] == 'k' && *size >= 76 ? c : NULL;
}

int hive_open(hive *h, const uint8_t *data, size_t n)
{
    h->d = data;
    h->n = n;
    if (n < BASE + 32 || memcmp(data, "regf", 4) != 0) return -1;
    return nk(h, u32(data + 0x24), &(uint32_t){0}) ? 0 : -1;
}

uint32_t hive_root(const hive *h) { return u32(h->d + 0x24); }

// ASCII name of a key or value record: `flags_ascii` says whether the characters are 8 or 16 bit.
static void name_of(const uint8_t *p, unsigned len, int ascii, char *out, size_t n)
{
    size_t j = 0;

    for (unsigned i = 0; i < len && j + 1 < n; j++) {
        if (ascii) { out[j] = (char)p[i]; i++; }
        else { uint32_t c = u16(p + i); out[j] = c < 0x80 ? (char)c : '?'; i += 2; }
    }
    out[j] = 0;
}

void hive_key_name(const hive *h, uint32_t key, char *out, size_t n)
{
    uint32_t size;
    const uint8_t *k = nk(h, key, &size);
    unsigned len;

    out[0] = 0;
    if (!k) return;
    len = u16(k + 72);
    if (76 + len > size) return;
    name_of(k + 76, len, (u16(k + 2) & 0x20) != 0, out, n);
}

// The key offsets listed by the subkey list at `list`, appended through `visit`. Handles lf, lh, li and ri.
typedef struct { uint32_t want, count, found; const char *name; const hive *h; } walk;

static int walk_list(walk *w, uint32_t list, int depth)
{
    uint32_t size, count;
    const uint8_t *l = cell(w->h, list, &size);
    char buf[256];

    if (!l || depth > 2 || size < 4) return 0;
    count = u16(l + 2);
    if (l[0] == 'r' && l[1] == 'i') {
        for (uint32_t i = 0; i < count && 4 + 4 * (i + 1) <= size; i++)
            if (walk_list(w, u32(l + 4 + 4 * i), depth + 1)) return 1;
        return 0;
    }
    if (l[0] == 'l' && (l[1] == 'f' || l[1] == 'h' || l[1] == 'i')) {
        unsigned step = l[1] == 'i' ? 4 : 8;

        for (uint32_t i = 0; i < count && 4 + step * (i + 1) <= size; i++) {
            uint32_t k = u32(l + 4 + step * i);

            if (w->name) {
                hive_key_name(w->h, k, buf, sizeof buf);
                if (!strcasecmp(buf, w->name)) { w->found = k; return 1; }
            } else if (w->count++ == w->want) {
                w->found = k;
                return 1;
            }
        }
    }
    return 0;
}

uint32_t hive_find_subkey(const hive *h, uint32_t key, const char *name)
{
    uint32_t size;
    const uint8_t *k = nk(h, key, &size);
    walk w = { 0, 0, 0, name, h };

    if (!k || u32(k + 20) == 0) return 0;
    walk_list(&w, u32(k + 28), 0);
    return w.found;
}

uint32_t hive_subkey(const hive *h, uint32_t key, uint32_t index)
{
    uint32_t size;
    const uint8_t *k = nk(h, key, &size);
    walk w = { index, 0, 0, NULL, h };

    if (!k || index >= u32(k + 20)) return 0;
    walk_list(&w, u32(k + 28), 0);
    return w.found;
}

int hive_key_info_get(const hive *h, uint32_t key, hive_key_info *out)
{
    uint32_t size;
    const uint8_t *k = nk(h, key, &size);

    if (!k) return -1;
    out->last_write = (uint64_t)u32(k + 4) | (uint64_t)u32(k + 8) << 32;
    out->subkeys = u32(k + 20);
    out->values = u32(k + 36);
    out->max_subkey_name = u32(k + 52);
    out->max_value_name = u32(k + 60);
    out->max_value_data = u32(k + 64);
    return 0;
}

int hive_value_at(const hive *h, uint32_t key, uint32_t index, hive_value *out)
{
    uint32_t size, lsize, vsize, len;
    const uint8_t *k = nk(h, key, &size), *list, *v;
    unsigned nlen;

    if (!k || index >= u32(k + 36)) return -1;
    list = cell(h, u32(k + 40), &lsize);
    if (!list || 4 * (index + 1) > lsize) return -1;
    v = cell(h, u32(list + 4 * index), &vsize);
    if (!v || v[0] != 'v' || v[1] != 'k' || vsize < 20) return -1;
    nlen = u16(v + 2);
    if (20 + nlen > vsize) return -1;
    name_of(v + 20, nlen, (u16(v + 16) & 1) != 0, out->name, sizeof out->name);
    out->type = u32(v + 12);
    len = u32(v + 4);
    if (len & 0x80000000u) { // data stored in the offset field itself
        out->len = len & 0x7fffffffu;
        out->data = out->len <= 4 ? v + 8 : NULL;
    } else {
        const uint8_t *d = len ? cell(h, u32(v + 8), &lsize) : (const uint8_t *)"";

        out->len = len;
        out->data = d && len <= 16344 && len <= lsize ? d : NULL; // bigger values use 'db' blocks, which are not read
    }
    return 0;
}

int hive_find_value(const hive *h, uint32_t key, const char *name, hive_value *out)
{
    uint32_t size;
    const uint8_t *k = nk(h, key, &size);

    if (!k) return -1;
    for (uint32_t i = 0; i < u32(k + 36); i++)
        if (hive_value_at(h, key, i, out) == 0 && !strcasecmp(out->name, name)) return 0;
    return -1;
}
