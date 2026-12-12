// SPDX-License-Identifier: GPL-3.0-or-later
// Integer workload shared by the guest (armv7 Thumb-2) and native.c. Both print the same lines, so
// a mismatch means the interpreter computed something differently from the host. Keep it free of
// libc calls, floating point and 64-bit division.
#ifndef WORKLOAD_H
#define WORKLOAD_H

#include <stdint.h>

#ifndef REPS
#define REPS 1
#endif

#define N_RESULTS 16

static volatile uint32_t workload_zero; // stops the compiler from hoisting repeated runs

static uint32_t xorshift(uint32_t *s)
{
    uint32_t x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return *s = x;
}

static uint32_t w_mix(uint32_t seed)
{
    uint32_t a = seed, h = 0;
    for (int i = 0; i < 2000; i++) {
        a = a * 1664525u + 1013904223u;
        h = ((h << 5) | (h >> 27)) ^ a;
        h += (a >> 3) - (a & 0xff);
    }
    return h;
}

static uint32_t w_bits(uint32_t seed)
{
    uint32_t s = seed, h = 0;
    for (int i = 0; i < 300; i++) {
        uint32_t x = xorshift(&s) | 1;
        h += (uint32_t)__builtin_popcount(x) + (uint32_t)__builtin_clz(x) + (uint32_t)__builtin_ctz(x);
        h ^= __builtin_bswap32(x) >> (i & 15);
        h += ((x >> 5) & 0x3ff) + (uint32_t)(((int32_t)(x << 10)) >> 22);
        h = (h >> (x & 31)) | (h << ((32 - (x & 31)) & 31));
    }
    return h;
}

static uint32_t w_div(uint32_t seed)
{
    uint32_t s = seed, h = 0;
    for (int i = 0; i < 300; i++) {
        uint32_t a = xorshift(&s), b = (xorshift(&s) & 0xfffff) | 1;
        h += a / b + a % b;
        h ^= (uint32_t)((int32_t)a / (int32_t)b) + (uint32_t)((int32_t)a % (int32_t)b);
    }
    return h;
}

static uint32_t w_mul64(uint32_t seed)
{
    uint32_t s = seed;
    uint64_t acc = 0;
    uint64_t sacc = 0; // unsigned: wraparound is defined
    for (int i = 0; i < 300; i++) {
        uint32_t a = xorshift(&s), b = xorshift(&s);
        acc += (uint64_t)a * b;
        sacc += (uint64_t)((int64_t)(int32_t)a * (int32_t)b);
        acc = (acc << 1) | (acc >> 63);
    }
    return (uint32_t)(acc >> 32) ^ (uint32_t)acc ^ (uint32_t)(sacc >> 32) ^ (uint32_t)sacc;
}

static uint8_t buf8[1024];
static uint16_t buf16[512];
static int8_t sbuf8[256];

static uint32_t w_memory(uint32_t seed)
{
    uint32_t s = seed, h = 0;
    for (int i = 0; i < 1024; i++) buf8[i] = (uint8_t)xorshift(&s);
    for (int i = 0; i < 512; i++) buf16[i] = (uint16_t)xorshift(&s);
    for (int i = 0; i < 256; i++) sbuf8[i] = (int8_t)xorshift(&s);
    for (int i = 0; i < 512; i++) h = h * 31 + buf8[2 * i] + buf16[i] + (uint32_t)(int32_t)sbuf8[i & 255];
    for (int i = 1; i < 1024; i++) buf8[i] = (uint8_t)(buf8[i] + buf8[i - 1]);
    for (int i = 0; i < 1024; i += 7) h ^= (uint32_t)buf8[i] << (i & 24);
    return h;
}

static uint32_t sort_data[96];

static uint32_t w_sort(uint32_t seed)
{
    uint32_t s = seed, h = 0;
    for (int i = 0; i < 96; i++) sort_data[i] = xorshift(&s) & 0xffff;
    for (int i = 1; i < 96; i++) {
        uint32_t v = sort_data[i];
        int j = i - 1;
        while (j >= 0 && sort_data[j] > v) {
            sort_data[j + 1] = sort_data[j];
            j--;
        }
        sort_data[j + 1] = v;
    }
    for (int i = 0; i < 96; i++) h = h * 33 + sort_data[i];
    return h;
}

static uint8_t sieve_flags[4000];

static uint32_t w_sieve(uint32_t seed)
{
    uint32_t count = seed & 0;
    for (int i = 0; i < 4000; i++) sieve_flags[i] = 1;
    for (int i = 2; i * i < 4000; i++)
        if (sieve_flags[i])
            for (int j = i * i; j < 4000; j += i) sieve_flags[j] = 0;
    for (int i = 2; i < 4000; i++) count += sieve_flags[i];
    return count;
}

static uint32_t fib(uint32_t n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

static uint32_t w_fib(uint32_t seed) { return fib(18 + (seed & 0)); }

static uint32_t w_switch(uint32_t seed)
{
    uint32_t s = seed, h = 0;
    for (int i = 0; i < 400; i++) {
        uint32_t x = xorshift(&s);
        switch (x & 15) {
        case 0: h += x; break;
        case 1: h ^= x >> 3; break;
        case 2: h -= x << 2; break;
        case 3: h = h * 3 + 1; break;
        case 4: h += 77; break;
        case 5: h ^= 0xdeadbeef; break;
        case 6: h = (h << 7) | (h >> 25); break;
        case 7: h += x & 0xff; break;
        case 8: h = ~h; break;
        case 9: h -= 5; break;
        case 10: h ^= x; break;
        case 11: h += h >> 1; break;
        case 12: h = h * 7; break;
        case 13: h += 0x12345678; break;
        case 14: h ^= h << 3; break;
        default: h -= x >> 9; break;
        }
    }
    return h;
}

static uint32_t w_cond(uint32_t seed)
{
    uint32_t s = seed, h = 0;
    for (int i = 0; i < 400; i++) {
        int32_t a = (int32_t)xorshift(&s), b = (int32_t)xorshift(&s);
        int32_t mn = a < b ? a : b, mx = a > b ? a : b;
        uint32_t ua = (uint32_t)a, ub = (uint32_t)b;
        h += (uint32_t)mx - (uint32_t)mn + (ua < ub ? 1u : 2u) + (a < 0 ? 0u - ua : ua);
        h ^= (ua >= ub) ? ub : ua;
        h += (uint32_t)((a ^ b) < 0) + (uint32_t)(mn == mx);
    }
    return h;
}

static uint32_t w_shift(uint32_t seed)
{
    uint32_t s = seed, h = 0;
    for (int i = 0; i < 300; i++) {
        uint32_t x = xorshift(&s), n = xorshift(&s) & 63;
        h += (n < 32 ? x << n : 0) + (n < 32 ? x >> n : 0) + (uint32_t)((int32_t)x >> (n & 31));
        uint64_t y = ((uint64_t)x << 32) | h;
        h ^= (uint32_t)((y + (y << 3)) >> 29);
    }
    return h;
}

static uint32_t w_extend(uint32_t seed)
{
    uint32_t s = seed, h = 0;
    for (int i = 0; i < 300; i++) {
        uint32_t x = xorshift(&s);
        h += (uint32_t)(int32_t)(int8_t)x + (uint32_t)(int32_t)(int16_t)(x >> 8) + (uint8_t)(x >> 16) + (uint16_t)(x >> 3);
        h = (h & 0xff00ff00u) >> 8 | (h & 0x00ff00ffu) << 8;
    }
    return h;
}

typedef uint32_t (*workload_fn)(uint32_t);

static const workload_fn workloads[N_RESULTS - 4] = {
    w_mix, w_bits, w_div, w_mul64, w_memory, w_sort, w_sieve, w_fib, w_switch, w_cond, w_shift, w_extend,
};

// Runs the workload REPS times and calls emit() with N_RESULTS values from the last run.
static void run_workload(void (*emit)(uint32_t))
{
    uint32_t out[N_RESULTS];

    for (int i = 0; i < N_RESULTS; i++) out[i] = 0;

    for (int rep = 0; rep < REPS; rep++) {
        uint32_t seed = 0x2545f491u + workload_zero * (uint32_t)rep;
        for (int i = 0; i < N_RESULTS - 4; i++) out[i] = workloads[i](seed + (uint32_t)i);
        out[12] = out[0] + out[1] + out[2];
        out[13] = out[3] ^ out[4] ^ out[5];
        out[14] = out[6] * out[7] + out[8];
        out[15] = out[9] - out[10] + out[11];
    }
    for (int i = 0; i < N_RESULTS; i++) emit(out[i]);
}

#endif
