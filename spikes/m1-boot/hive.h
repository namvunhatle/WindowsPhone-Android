// SPDX-License-Identifier: GPL-3.0-or-later
// Read-only reader for registry hive files ("regf", the public on-disk format): keys, subkeys and values.
// Offsets are cell offsets as stored in the file (relative to the first hbin at 0x1000); 0 means "none".
#ifndef HIVE_H
#define HIVE_H

#include <stddef.h>
#include <stdint.h>

typedef struct { const uint8_t *d; size_t n; } hive;

typedef struct {
    char name[256];          // ASCII (non-ASCII characters become '?'); "" is the default value
    uint32_t type;           // REG_SZ = 1, REG_EXPAND_SZ = 2, REG_BINARY = 3, REG_DWORD = 4, REG_MULTI_SZ = 7, ...
    const uint8_t *data;     // points into the hive image; NULL when the data is not readable (big data blocks)
    uint32_t len;
} hive_value;

typedef struct {
    uint64_t last_write;     // FILETIME
    uint32_t subkeys, values;
    uint32_t max_subkey_name, max_value_name, max_value_data;  // bytes, as UTF-16 where Windows reports names
} hive_key_info;

int hive_open(hive *h, const uint8_t *data, size_t n);        // 0 when `data` is a hive
uint32_t hive_root(const hive *h);
uint32_t hive_find_subkey(const hive *h, uint32_t key, const char *name);    // case-insensitive
uint32_t hive_subkey(const hive *h, uint32_t key, uint32_t index);           // in file order
void hive_key_name(const hive *h, uint32_t key, char *out, size_t n);
int hive_key_info_get(const hive *h, uint32_t key, hive_key_info *out);      // 0 on success
int hive_value_at(const hive *h, uint32_t key, uint32_t index, hive_value *out);  // 0 on success
int hive_find_value(const hive *h, uint32_t key, const char *name, hive_value *out);

#endif
