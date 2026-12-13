// SPDX-License-Identifier: GPL-3.0-or-later
// Thumb-2 interpreter: decodes and executes one instruction per call. No translation cache.
#include <math.h>
#include <string.h>

#include "thumb.h"

// vmla and friends round the product before the sum: no fused multiply-add.
#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#elif defined(__GNUC__)
#pragma GCC optimize("fp-contract=off")
#endif

_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "guest memory is accessed in host byte order");

// ---- memory ----------------------------------------------------------------------------------

static int mem_read(thumb_cpu *c, uint32_t a, unsigned n, uint32_t *v)
{
    uint32_t x = 0;

    if ((uint64_t)a + n > c->mem_size) { c->fault_addr = a; return 0; }
    memcpy(&x, c->mem + a, n);
    *v = x;
    return 1;
}

static int mem_write(thumb_cpu *c, uint32_t a, unsigned n, uint32_t v)
{
    if ((uint64_t)a + n > c->mem_size) { c->fault_addr = a; return 0; }
    memcpy(c->mem + a, &v, n);
    return 1;
}

// ---- arithmetic ------------------------------------------------------------------------------

static uint32_t add_carry(uint32_t x, uint32_t y, uint32_t carry_in, uint8_t *carry, uint8_t *overflow)
{
    uint64_t u = (uint64_t)x + y + carry_in;
    int64_t s = (int64_t)(int32_t)x + (int32_t)y + carry_in;
    uint32_t r = (uint32_t)u;

    *carry = (uint8_t)(u >> 32);
    *overflow = (int64_t)(int32_t)r != s;
    return r;
}

// Shift `v` by `amt` (0..255 for register shifts); `carry` is the carry in and out.
static uint32_t shift_c(uint32_t v, unsigned type, uint32_t amt, uint8_t *carry)
{
    if (type == SH_RRX) {
        uint32_t r = (v >> 1) | ((uint32_t)*carry << 31);
        *carry = v & 1;
        return r;
    }
    if (amt == 0) return v;
    switch (type) {
    case SH_LSL:
        if (amt < 32) { *carry = (v >> (32 - amt)) & 1; return v << amt; }
        *carry = amt == 32 ? v & 1 : 0;
        return 0;
    case SH_LSR:
        if (amt < 32) { *carry = (v >> (amt - 1)) & 1; return v >> amt; }
        *carry = amt == 32 ? v >> 31 : 0;
        return 0;
    case SH_ASR:
        if (amt < 32) { *carry = (v >> (amt - 1)) & 1; return (uint32_t)((int32_t)v >> amt); }
        *carry = v >> 31;
        return (uint32_t)((int32_t)v >> 31);
    default: // SH_ROR
        amt &= 31;
        if (amt) v = (v >> amt) | (v << (32 - amt));
        *carry = v >> 31;
        return v;
    }
}

static uint32_t ror32(uint32_t v, unsigned n)
{
    n &= 31;
    return n ? (v >> n) | (v << (32 - n)) : v;
}

static int cond_pass(const thumb_cpu *c, unsigned cond)
{
    int r;

    switch (cond >> 1) {
    case 0: r = c->z; break;
    case 1: r = c->c; break;
    case 2: r = c->n; break;
    case 3: r = c->v; break;
    case 4: r = c->c && !c->z; break;
    case 5: r = c->n == c->v; break;
    case 6: r = c->n == c->v && !c->z; break;
    default: return 1; // al
    }
    return (cond & 1) ? !r : r;
}

static uint32_t field_mask(unsigned width) { return width >= 32 ? 0xffffffffu : (1u << width) - 1; }

// ---- instruction execution -------------------------------------------------------------------

typedef struct {
    thumb_cpu *c;
    const thumb_insn *d;
    uint32_t pc;     // address of this instruction; the architectural pc reads as pc + 4
    int in_it;
} ctx;

static uint32_t reg(const ctx *x, unsigned n) { return n == 15 ? x->pc + 4 : x->c->r[n]; }

// BXWritePC: bit 0 clear means ARM state, which this interpreter does not support.
static thumb_step interwork(thumb_cpu *c, uint32_t target)
{
    c->r[15] = target & ~1u;
    return (target & 1) ? STEP_OK : STEP_ARM_STATE;
}

static void set_nz(thumb_cpu *c, uint32_t r)
{
    c->n = r >> 31;
    c->z = r == 0;
}

static thumb_step exec_dp(ctx *x)
{
    thumb_cpu *c = x->c;
    const thumb_insn *d = x->d;
    uint8_t carry = c->c, overflow = c->v;
    uint32_t a, b, r = 0;
    int setflags = d->s == S_YES || (d->s == S_OUTSIDE_IT && !x->in_it), arith = 0, write = 1;

    a = (d->rn == 15 && d->o2 == O2_IMM) ? (x->pc + 4) & ~3u : reg(x, d->rn);
    switch (d->o2) {
    case O2_IMM:
        b = d->imm;
        if (d->imm_carry >= 0) carry = (uint8_t)d->imm_carry;
        break;
    case O2_REG: b = shift_c(reg(x, d->rm), d->sh, d->shamt, &carry); break;
    case O2_RSR: b = shift_c(reg(x, d->rm), d->sh, c->r[d->rs] & 0xff, &carry); break;
    default: b = 0; break;
    }

    switch (d->op) {
    case T_AND: case T_TST: r = a & b; break;
    case T_EOR: case T_TEQ: r = a ^ b; break;
    case T_ORR: r = a | b; break;
    case T_BIC: r = a & ~b; break;
    case T_ORN: r = a | ~b; break;
    case T_MOV: r = b; break;
    case T_MVN: r = ~b; break;
    case T_ADD: case T_CMN: arith = 1; r = add_carry(a, b, 0, &carry, &overflow); break;
    case T_ADC: arith = 1; r = add_carry(a, b, c->c, &carry, &overflow); break;
    case T_SUB: case T_CMP: arith = 1; r = add_carry(a, ~b, 1, &carry, &overflow); break;
    case T_SBC: arith = 1; r = add_carry(a, ~b, c->c, &carry, &overflow); break;
    case T_RSB: arith = 1; r = add_carry(b, ~a, 1, &carry, &overflow); break;
    case T_MOVT: r = (a & 0xffff) | (d->imm << 16); break;
    }
    if (d->op == T_TST || d->op == T_TEQ || d->op == T_CMP || d->op == T_CMN) write = 0;
    if (setflags) {
        set_nz(c, r);
        c->c = carry;
        if (arith) c->v = overflow;
    }
    if (write) {
        if (d->rd == 15) c->r[15] = r & ~1u;
        else c->r[d->rd] = r;
    }
    return STEP_OK;
}

static thumb_step exec_misc_alu(ctx *x)
{
    thumb_cpu *c = x->c;
    const thumb_insn *d = x->d;
    uint32_t m = c->r[d->rm], n = c->r[d->rn], r = 0;
    uint64_t p;

    switch (d->op) {
    case T_UBFX: r = (n >> d->imm) & field_mask(d->shamt); break;
    case T_SBFX: {
        unsigned w = d->shamt;
        r = (n >> d->imm) & field_mask(w);
        if (w < 32 && (r >> (w - 1))) r |= ~field_mask(w);
        break;
    }
    case T_BFI: case T_BFC: {
        uint32_t mask = field_mask(d->shamt) << d->imm;
        r = (c->r[d->rd] & ~mask) | (d->op == T_BFI ? (n << d->imm) & mask : 0);
        break;
    }
    case T_CLZ: r = m ? (uint32_t)__builtin_clz(m) : 32; break;
    case T_RBIT:
        for (int i = 0; i < 32; i++) r |= ((m >> i) & 1u) << (31 - i);
        break;
    case T_REV: r = __builtin_bswap32(m); break;
    case T_REV16: r = ((m & 0x00ff00ffu) << 8) | ((m >> 8) & 0x00ff00ffu); break;
    case T_REVSH: r = (uint32_t)(int32_t)(int16_t)__builtin_bswap16((uint16_t)m); break;
    case T_SXTB: case T_UXTB: case T_SXTH: case T_UXTH:
        r = ror32(m, d->imm);
        if (d->op == T_SXTB) r = (uint32_t)(int32_t)(int8_t)r;
        else if (d->op == T_UXTB) r &= 0xff;
        else if (d->op == T_SXTH) r = (uint32_t)(int32_t)(int16_t)r;
        else r &= 0xffff;
        if (d->rn != 15) r += n;
        break;
    case T_SXTB16: case T_UXTB16: {
        uint32_t t = ror32(m, d->imm), lo, hi;
        lo = d->op == T_SXTB16 ? (uint32_t)(int32_t)(int8_t)t : t & 0xff;
        hi = d->op == T_SXTB16 ? (uint32_t)(int32_t)(int8_t)(t >> 16) : (t >> 16) & 0xff;
        if (d->rn != 15) { lo += n; hi += n >> 16; }
        r = (lo & 0xffff) | (hi << 16);
        break;
    }
    case T_MUL: r = n * m; break;
    case T_MLA: r = n * m + c->r[d->rs]; break;
    case T_MLS: r = c->r[d->rs] - n * m; break;
    case T_UDIV: r = m ? n / m : 0; break;
    case T_SDIV:
        if (!m) r = 0;
        else if ((int32_t)n == INT32_MIN && (int32_t)m == -1) r = n;
        else r = (uint32_t)((int32_t)n / (int32_t)m);
        break;
    case T_UMULL: case T_UMLAL: case T_SMULL: case T_SMLAL:
        p = (d->op == T_UMULL || d->op == T_UMLAL) ? (uint64_t)n * m
                                                   : (uint64_t)((int64_t)(int32_t)n * (int32_t)m);
        if (d->op == T_UMLAL || d->op == T_SMLAL) p += ((uint64_t)c->r[d->rd] << 32) | c->r[d->rs];
        c->r[d->rs] = (uint32_t)p; // RdLo
        c->r[d->rd] = (uint32_t)(p >> 32); // RdHi
        return STEP_OK;
    }
    c->r[d->rd] = r;
    if (d->op == T_MUL && d->s != S_NO && (d->s == S_YES || !x->in_it)) set_nz(c, r);
    return STEP_OK;
}

static thumb_step exec_branch(ctx *x)
{
    thumb_cpu *c = x->c;
    const thumb_insn *d = x->d;
    uint32_t next = x->pc + d->len, target = x->pc + 4 + d->imm;

    switch (d->op) {
    case T_B:
        if (d->cond == 14 || x->in_it || cond_pass(c, d->cond)) c->r[15] = target;
        return STEP_OK;
    case T_BL: c->r[14] = next | 1; c->r[15] = target; return STEP_OK;
    case T_BX: return interwork(c, reg(x, d->rm));
    case T_BLX: {
        uint32_t t = reg(x, d->rm);
        c->r[14] = next | 1;
        return interwork(c, t);
    }
    case T_CBZ: if (c->r[d->rn] == 0) c->r[15] = target; return STEP_OK;
    case T_CBNZ: if (c->r[d->rn] != 0) c->r[15] = target; return STEP_OK;
    case T_TBB: case T_TBH: {
        uint32_t base = reg(x, d->rn), v;
        int ok = d->op == T_TBB ? mem_read(c, base + c->r[d->rm], 1, &v) : mem_read(c, base + 2 * c->r[d->rm], 2, &v);
        if (!ok) return STEP_MEM_FAULT;
        c->r[15] = x->pc + 4 + 2 * v;
        return STEP_OK;
    }
    case T_IT: c->itstate = (uint8_t)d->list; return STEP_OK;
    default: // T_SVC
        c->svc_imm = d->imm;
        return STEP_SVC;
    }
}

static unsigned access_size(unsigned op)
{
    switch (op) {
    case T_LDRB: case T_LDRSB: case T_STRB: case T_LDREXB: case T_STREXB: return 1;
    case T_LDRH: case T_LDRSH: case T_STRH: case T_LDREXH: case T_STREXH: return 2;
    default: return 4;
    }
}

static thumb_step exec_mem(ctx *x)
{
    thumb_cpu *c = x->c;
    const thumb_insn *d = x->d;
    uint32_t base = d->rn == 15 ? (x->pc + 4) & ~3u : c->r[d->rn], v = 0;
    unsigned size = access_size(d->op);
    uint32_t offset, off_addr, addr;
    uint8_t carry = 0;

    offset = d->o2 == O2_REG ? shift_c(c->r[d->rm], SH_LSL, d->shamt, &carry) : d->imm;
    off_addr = d->add ? base + offset : base - offset;
    addr = d->idx ? off_addr : base;

    switch (d->op) {
    case T_LDR: case T_LDRB: case T_LDRH: case T_LDRSB: case T_LDRSH:
        if (!mem_read(c, addr, size, &v)) return STEP_MEM_FAULT;
        if (d->op == T_LDRSB) v = (uint32_t)(int32_t)(int8_t)v;
        else if (d->op == T_LDRSH) v = (uint32_t)(int32_t)(int16_t)v;
        if (d->wb) c->r[d->rn] = off_addr;
        if (d->rd == 15) return interwork(c, v);
        c->r[d->rd] = v;
        return STEP_OK;
    case T_STR: case T_STRB: case T_STRH:
        if (!mem_write(c, addr, size, c->r[d->rd])) return STEP_MEM_FAULT;
        if (d->wb) c->r[d->rn] = off_addr;
        return STEP_OK;
    case T_LDRD: {
        uint32_t v2;
        if (!mem_read(c, addr, 4, &v) || !mem_read(c, addr + 4, 4, &v2)) return STEP_MEM_FAULT;
        if (d->wb) c->r[d->rn] = off_addr;
        c->r[d->rd] = v;
        c->r[d->rs] = v2;
        return STEP_OK;
    }
    case T_STRD:
        if (!mem_write(c, addr, 4, c->r[d->rd]) || !mem_write(c, addr + 4, 4, c->r[d->rs])) return STEP_MEM_FAULT;
        if (d->wb) c->r[d->rn] = off_addr;
        return STEP_OK;
    case T_LDREXD: {
        uint32_t v2;
        if (!mem_read(c, base, 4, &v) || !mem_read(c, base + 4, 4, &v2)) return STEP_MEM_FAULT;
        c->excl_valid = 1;
        c->excl_addr = base;
        c->r[d->rd] = v;
        c->r[d->rs] = v2;
        return STEP_OK;
    }
    case T_STREXD:
        if (c->excl_valid && c->excl_addr == base) {
            if (!mem_write(c, base, 4, c->r[d->rm]) || !mem_write(c, base + 4, 4, c->r[d->rs])) return STEP_MEM_FAULT;
            c->r[d->rd] = 0;
        } else {
            c->r[d->rd] = 1;
        }
        c->excl_valid = 0;
        return STEP_OK;
    case T_LDREX: case T_LDREXB: case T_LDREXH:
        addr = base + d->imm;
        if (!mem_read(c, addr, size, &v)) return STEP_MEM_FAULT;
        c->excl_valid = 1;
        c->excl_addr = addr;
        c->r[d->rd] = v;
        return STEP_OK;
    default: // T_STREX, T_STREXB, T_STREXH
        addr = base + d->imm;
        if (c->excl_valid && c->excl_addr == addr) {
            if (!mem_write(c, addr, size, c->r[d->rm])) return STEP_MEM_FAULT;
            c->r[d->rd] = 0;
        } else {
            c->r[d->rd] = 1;
        }
        c->excl_valid = 0;
        return STEP_OK;
    }
}

// ---- DSP extension ---------------------------------------------------------------------------

static int32_t sat32(int64_t v, uint8_t *q)
{
    if (v > INT32_MAX) { *q = 1; return INT32_MAX; }
    if (v < INT32_MIN) { *q = 1; return INT32_MIN; }
    return (int32_t)v;
}

static uint32_t sat_signed(int64_t v, unsigned bits, uint8_t *q)
{
    int64_t hi = ((int64_t)1 << (bits - 1)) - 1, lo = -hi - 1;
    if (v > hi) { *q = 1; v = hi; }
    else if (v < lo) { *q = 1; v = lo; }
    return (uint32_t)v;
}

static uint32_t sat_unsigned(int64_t v, unsigned bits, uint8_t *q)
{
    int64_t hi = ((int64_t)1 << bits) - 1;
    if (v > hi) { *q = 1; v = hi; }
    else if (v < 0) { *q = 1; v = 0; }
    return (uint32_t)v;
}

static int16_t half(uint32_t v, unsigned hi) { return (int16_t)(hi ? v >> 16 : v & 0xffff); }

// Parallel add/subtract. op: 0 add8, 1 add16, 2 asx, 4 sub8, 5 sub16, 6 sax. kind: 0 s, 1 q, 2 sh, 4 u, 5 uq, 6 uh.
static void exec_parallel(thumb_cpu *c, const thumb_insn *d)
{
    unsigned op = d->imm >> 8, kind = d->imm & 0xff, w = (op == 0 || op == 4) ? 8 : 16, lanes = 32 / w, ge = 0;
    int is_signed = kind < 4;
    uint32_t n = c->r[d->rn], m = c->r[d->rm], r = 0, mask = (1u << w) - 1;

    for (unsigned i = 0; i < lanes; i++) {
        unsigned mi = (op == 2 || op == 6) ? i ^ 1 : i; // asx and sax pair opposite halves
        int sub = op >= 4;
        int64_t a = (n >> (i * w)) & mask, b = (m >> (mi * w)) & mask, res;

        if (op == 2) sub = i == 0;           // asx: low half subtracts, high half adds
        if (op == 6) sub = i == 1;           // sax: high half subtracts, low half adds
        if (is_signed) {
            if (a >> (w - 1)) a -= (int64_t)1 << w;
            if (b >> (w - 1)) b -= (int64_t)1 << w;
        }
        res = sub ? a - b : a + b;
        if (kind == 0 || kind == 4) {
            if ((is_signed && res >= 0) || (!is_signed && (sub ? res >= 0 : res >= ((int64_t)1 << w)))) ge |= (w == 8 ? 1u << i : 3u << (2 * i));
        } else if (kind == 1) {
            res = (int64_t)(int32_t)sat_signed(res, w, &c->q);
            if (w == 16) res = (int16_t)res;
        } else if (kind == 5) {
            res = sat_unsigned(res, w, &c->q);
        } else {
            res >>= 1; // sh, uh: halving
        }
        r |= ((uint32_t)res & mask) << (i * w);
    }
    if (kind == 0 || kind == 4) c->ge = (uint8_t)ge;
    c->r[d->rd] = r;
}

static thumb_step exec_dsp(ctx *x)
{
    thumb_cpu *c = x->c;
    const thumb_insn *d = x->d;
    uint32_t n = c->r[d->rn], m = c->r[d->rm], r = 0;
    int64_t p;
    unsigned sel = d->imm & 3;

    switch (d->op) {
    case T_PAR: exec_parallel(c, d); return STEP_OK;
    case T_SEL:
        for (unsigned i = 0; i < 4; i++) r |= (((c->ge >> i) & 1 ? n : m) & (0xffu << (8 * i)));
        break;
    case T_QADD: r = (uint32_t)sat32((int64_t)(int32_t)m + (int32_t)n, &c->q); break;
    case T_QSUB: r = (uint32_t)sat32((int64_t)(int32_t)m - (int32_t)n, &c->q); break;
    case T_QDADD: r = (uint32_t)sat32((int64_t)(int32_t)m + sat32(2 * (int64_t)(int32_t)n, &c->q), &c->q); break;
    case T_QDSUB: r = (uint32_t)sat32((int64_t)(int32_t)m - sat32(2 * (int64_t)(int32_t)n, &c->q), &c->q); break;
    case T_SSAT: case T_USAT: {
        int64_t v = d->sh == SH_ASR ? (int64_t)(int32_t)n >> (d->imm >= 32 ? 31 : d->imm) : (int64_t)(int32_t)(n << d->imm);
        r = d->op == T_SSAT ? sat_signed(v, d->shamt, &c->q) : sat_unsigned(v, d->shamt, &c->q);
        break;
    }
    case T_SMULXY: // imm bit 1 selects the top half of Rn, bit 0 the top half of Rm
        p = (int64_t)half(n, sel >> 1) * half(m, sel & 1);
        if (d->rs != 15) p += (int32_t)c->r[d->rs];
        if (p != (int32_t)p) c->q = 1;
        r = (uint32_t)p;
        break;
    case T_SMULWY:
        p = ((int64_t)(int32_t)n * half(m, d->imm & 1)) >> 16;
        if (d->rs != 15) p += (int32_t)c->r[d->rs];
        if (p != (int32_t)p) c->q = 1;
        r = (uint32_t)p;
        break;
    case T_SMUAD: case T_SMUSD: {
        uint32_t mm = (d->imm & 1) ? (m >> 16) | (m << 16) : m;
        p = (int64_t)half(n, 0) * half(mm, 0);
        p = d->op == T_SMUAD ? p + (int64_t)half(n, 1) * half(mm, 1) : p - (int64_t)half(n, 1) * half(mm, 1);
        if (d->rs != 15) p += (int32_t)c->r[d->rs];
        if (p != (int32_t)p) c->q = 1;
        r = (uint32_t)p;
        break;
    }
    case T_SMMUL: case T_SMMLS: {
        int64_t acc = d->rs != 15 ? (int64_t)(int32_t)c->r[d->rs] << 32 : 0;
        p = (int64_t)(int32_t)n * (int32_t)m;
        p = d->op == T_SMMLS ? acc - p : acc + p;
        if (d->imm & 1) p += 0x80000000ll;
        r = (uint32_t)(p >> 32);
        break;
    }
    case T_USAD8:
        for (unsigned i = 0; i < 4; i++) {
            int a = (n >> (8 * i)) & 0xff, b = (m >> (8 * i)) & 0xff;
            r += (uint32_t)(a > b ? a - b : b - a);
        }
        if (d->rs != 15) r += c->r[d->rs];
        break;
    default: { // T_SMLALXY: RdHi = rd, RdLo = rs
        int64_t acc = (int64_t)(((uint64_t)c->r[d->rd] << 32) | c->r[d->rs]);
        acc += (int64_t)half(n, sel >> 1) * half(m, sel & 1);
        c->r[d->rs] = (uint32_t)acc;
        c->r[d->rd] = (uint32_t)((uint64_t)acc >> 32);
        return STEP_OK;
    }
    }
    c->r[d->rd] = r;
    return STEP_OK;
}

static thumb_step exec_multiple(ctx *x)
{
    thumb_cpu *c = x->c;
    const thumb_insn *d = x->d;
    unsigned count = (unsigned)__builtin_popcount(d->list);
    uint32_t base = c->r[d->rn], addr = d->add ? base : base - 4 * count, v;
    uint32_t wback = d->add ? base + 4 * count : base - 4 * count;
    thumb_step result = STEP_OK;

    for (unsigned i = 0; i < 16; i++) {
        if (!((d->list >> i) & 1)) continue;
        if (d->op == T_STM) {
            if (!mem_write(c, addr, 4, i == 15 ? x->pc + 4 : c->r[i])) return STEP_MEM_FAULT;
        } else {
            if (!mem_read(c, addr, 4, &v)) return STEP_MEM_FAULT;
            if (i == 15) result = interwork(c, v);
            else c->r[i] = v;
        }
        addr += 4;
    }
    if (d->wb) c->r[d->rn] = wback;
    return result;
}

// ---- VFP -------------------------------------------------------------------------------------
// IEEE arithmetic on the host: flush-to-zero, default NaN mode and the cumulative exception flags are not modelled.

static uint32_t s_get(const thumb_cpu *c, unsigned n) { return (uint32_t)(c->d[n >> 1] >> (32 * (n & 1))); }

static void s_set(thumb_cpu *c, unsigned n, uint32_t v)
{
    unsigned sh = 32 * (n & 1);

    c->d[n >> 1] = (c->d[n >> 1] & ~(0xffffffffull << sh)) | ((uint64_t)v << sh);
}

static float f_get(const thumb_cpu *c, unsigned n) { uint32_t b = s_get(c, n); float f; memcpy(&f, &b, 4); return f; }
static void f_set(thumb_cpu *c, unsigned n, float f) { uint32_t b; memcpy(&b, &f, 4); s_set(c, n, b); }
static double d_get(const thumb_cpu *c, unsigned n) { double f; memcpy(&f, &c->d[n], 8); return f; }
static void d_set(thumb_cpu *c, unsigned n, double f) { memcpy(&c->d[n], &f, 8); }

// Round to an integral value following the FPSCR rounding mode (0 nearest even, 1 up, 2 down, 3 toward zero).
static double round_mode(double v, unsigned mode)
{
    double t;

    if (!(v > -4503599627370496.0 && v < 4503599627370496.0)) return v; // |v| >= 2^52, infinity or NaN
    t = (double)(int64_t)v;                                              // toward zero
    if (t == v || mode == 3) return t;
    if (mode == 1) return v > 0 ? t + 1 : t;
    if (mode == 2) return v < 0 ? t - 1 : t;
    {
        double diff = v > t ? v - t : t - v, away = v > 0 ? t + 1 : t - 1;

        if (diff > 0.5) return away;
        if (diff < 0.5) return t;
        return fmod(t, 2.0) == 0 ? t : away;
    }
}

static uint32_t to_int(double v, int is_signed, unsigned mode)
{
    if (v != v) return 0;
    v = round_mode(v, mode);
    if (is_signed) return v >= 2147483647.0 ? 0x7fffffffu : v <= -2147483648.0 ? 0x80000000u : (uint32_t)(int32_t)v;
    return v >= 4294967295.0 ? 0xffffffffu : v <= 0 ? 0 : (uint32_t)v;
}

static void vfp_flags(thumb_cpu *c, uint32_t nzcv) { c->fpscr = (c->fpscr & 0x0fffffffu) | nzcv; }

static void vfp_compare(thumb_cpu *c, double a, double b)
{
    if (a != a || b != b) vfp_flags(c, 0x30000000u);   // unordered: C V
    else if (a == b) vfp_flags(c, 0x60000000u);        // equal: Z C
    else if (a < b) vfp_flags(c, 0x80000000u);         // less: N
    else vfp_flags(c, 0x20000000u);                    // greater: C
}

// One data-processing instruction on doubles (dbl) or singles; singles go through float so each result is rounded once.
static void exec_vfp_data(thumb_cpu *c, const thumb_insn *d)
{
    unsigned rd = d->rd, rn = d->rn, rm = d->rm, mode = (c->fpscr >> 22) & 3;

    switch (d->rs) {
    case VF_MOVI: {
        unsigned i = d->imm, a = (i >> 7) & 1, b = (i >> 6) & 1, rest = i & 0x3f;

        if (d->sh) c->d[rd] = ((uint64_t)a << 63) | ((uint64_t)!b << 62) | ((uint64_t)(b ? 0xff : 0) << 54) | ((uint64_t)rest << 48);
        else s_set(c, rd, (a << 31) | (!b << 30) | ((b ? 0x1fu : 0) << 25) | (rest << 19));
        return;
    }
    case VF_CVT_FF:
        if (d->sh) f_set(c, rd, (float)d_get(c, rm));
        else d_set(c, rd, (double)f_get(c, rm));
        return;
    case VF_CVT_IF: {
        uint32_t v = s_get(c, rm);

        if (d->sh) d_set(c, rd, d->imm ? (double)(int32_t)v : (double)v);
        else f_set(c, rd, d->imm ? (float)(int32_t)v : (float)v);
        return;
    }
    case VF_CVT_FI: {
        double v = d->sh ? d_get(c, rm) : (double)f_get(c, rm);

        s_set(c, rd, to_int(v, d->imm & 1, (d->imm & 2) ? 3 : mode));
        return;
    }
    default: break;
    }
    if (d->sh) {
        double n = d_get(c, rn), m = d_get(c, rm), dd = d_get(c, rd), p, r;

        switch (d->rs) {
        case VF_MLA: p = n * m; r = dd + p; break;
        case VF_MLS: p = n * m; r = dd - p; break;
        case VF_NMLA: p = n * m; r = -dd - p; break;
        case VF_NMLS: p = n * m; r = -dd + p; break;
        case VF_MUL: r = n * m; break;
        case VF_NMUL: r = -(n * m); break;
        case VF_ADD: r = n + m; break;
        case VF_SUB: r = n - m; break;
        case VF_DIV: r = n / m; break;
        case VF_MOV: c->d[rd] = c->d[rm]; return;
        case VF_ABS: c->d[rd] = c->d[rm] & ~(1ull << 63); return;
        case VF_NEG: c->d[rd] = c->d[rm] ^ (1ull << 63); return;
        case VF_SQRT: r = sqrt(m); break;
        case VF_CMP: vfp_compare(c, dd, (d->imm & 1) ? 0.0 : m); return;
        default: return;
        }
        d_set(c, rd, r);
    } else {
        float n = f_get(c, rn), m = f_get(c, rm), dd = f_get(c, rd), p, r;

        switch (d->rs) {
        case VF_MLA: p = n * m; r = dd + p; break;
        case VF_MLS: p = n * m; r = dd - p; break;
        case VF_NMLA: p = n * m; r = -dd - p; break;
        case VF_NMLS: p = n * m; r = -dd + p; break;
        case VF_MUL: r = n * m; break;
        case VF_NMUL: r = -(n * m); break;
        case VF_ADD: r = n + m; break;
        case VF_SUB: r = n - m; break;
        case VF_DIV: r = n / m; break;
        case VF_MOV: s_set(c, rd, s_get(c, rm)); return;
        case VF_ABS: s_set(c, rd, s_get(c, rm) & 0x7fffffffu); return;
        case VF_NEG: s_set(c, rd, s_get(c, rm) ^ 0x80000000u); return;
        case VF_SQRT: r = sqrtf(m); break;
        case VF_CMP: vfp_compare(c, dd, (d->imm & 1) ? 0.0f : m); return;
        default: return;
        }
        f_set(c, rd, r);
    }
}

// vldr, vstr, vldm, vstm, vpush, vpop.
static thumb_step exec_vfp_mem(ctx *x)
{
    thumb_cpu *c = x->c;
    const thumb_insn *d = x->d;
    uint32_t base = d->rn == 15 ? (x->pc + 4) & ~3u : c->r[d->rn];
    unsigned size = d->sh ? 8 : 4, count = 1;
    uint32_t addr, end;

    if (d->op == T_VLDM || d->op == T_VSTM) {
        count = d->list;
        end = d->add ? base + d->imm : base - d->imm;
        addr = d->idx ? end : base;           // decrement before starts at the lowest address
    } else {
        addr = d->add ? base + d->imm : base - d->imm;
        end = 0;
    }
    if ((uint64_t)addr + (uint64_t)size * count > c->mem_size) { c->fault_addr = addr; return STEP_MEM_FAULT; }
    for (unsigned i = 0; i < count; i++) {
        unsigned r = d->rd + i;
        uint8_t *m = c->mem + addr + size * i;

        if (d->op == T_VLDR || d->op == T_VLDM) {
            if (d->sh) memcpy(&c->d[r], m, 8);
            else { uint32_t v; memcpy(&v, m, 4); s_set(c, r, v); }
        } else {
            if (d->sh) memcpy(m, &c->d[r], 8);
            else { uint32_t v = s_get(c, r); memcpy(m, &v, 4); }
        }
    }
    if ((d->op == T_VLDM || d->op == T_VSTM) && d->wb) c->r[d->rn] = end;
    return STEP_OK;
}

static thumb_step execute(ctx *x)
{
    const thumb_insn *d = x->d;

    switch (d->op) {
    case T_AND: case T_EOR: case T_SUB: case T_RSB: case T_ADD: case T_ADC: case T_SBC: case T_ORR:
    case T_BIC: case T_ORN: case T_MOV: case T_MVN: case T_TST: case T_TEQ: case T_CMP: case T_CMN:
    case T_MOVT:
        return exec_dp(x);
    case T_UBFX: case T_SBFX: case T_BFI: case T_BFC: case T_CLZ: case T_RBIT: case T_REV: case T_REV16:
    case T_REVSH: case T_SXTB: case T_SXTH: case T_UXTB: case T_UXTH: case T_SXTB16: case T_UXTB16: case T_MUL: case T_MLA: case T_MLS:
    case T_UMULL: case T_SMULL: case T_UMLAL: case T_SMLAL: case T_UDIV: case T_SDIV:
        return exec_misc_alu(x);
    case T_B: case T_BL: case T_BX: case T_BLX: case T_CBZ: case T_CBNZ: case T_TBB: case T_TBH: case T_IT:
    case T_SVC:
        return exec_branch(x);
    case T_UDF:
        x->c->svc_imm = x->d->imm;
        return STEP_UDF;
    case T_PAR: case T_SEL: case T_QADD: case T_QSUB: case T_QDADD: case T_QDSUB: case T_SSAT: case T_USAT:
    case T_SMULXY: case T_SMULWY: case T_SMUAD: case T_SMUSD: case T_SMMUL: case T_SMMLS: case T_USAD8: case T_SMLALXY:
        return exec_dsp(x);
    case T_LDM: case T_STM: return exec_multiple(x);
    case T_VLDR: case T_VSTR: case T_VLDM: case T_VSTM: return exec_vfp_mem(x);
    case T_VMOVRS: {
        thumb_cpu *c = x->c;

        if (d->imm) c->r[d->rd] = s_get(c, d->rn);
        else s_set(c, d->rn, c->r[d->rd]);
        return STEP_OK;
    }
    case T_VMOV2: {
        thumb_cpu *c = x->c;

        if (d->sh) {
            if (d->imm) { c->r[d->rd] = (uint32_t)c->d[d->rm]; c->r[d->rs] = (uint32_t)(c->d[d->rm] >> 32); }
            else c->d[d->rm] = (uint64_t)c->r[d->rd] | ((uint64_t)c->r[d->rs] << 32);
        } else if (d->imm) {
            c->r[d->rd] = s_get(c, d->rm);
            c->r[d->rs] = s_get(c, d->rm + 1);
        } else {
            s_set(c, d->rm, c->r[d->rd]);
            s_set(c, d->rm + 1, c->r[d->rs]);
        }
        return STEP_OK;
    }
    case T_VFP: exec_vfp_data(x->c, d); return STEP_OK;
    case T_CLREX: x->c->excl_valid = 0; return STEP_OK;
    case T_NOP: return STEP_OK;
    case T_VLD1: case T_VST1: {
        thumb_cpu *c = x->c;
        uint32_t a = c->r[d->rn], bytes = 8u * d->rs;

        if ((uint64_t)a + bytes > c->mem_size) { c->fault_addr = a; return STEP_MEM_FAULT; }
        for (unsigned i = 0; i < d->rs; i++) {
            if (d->op == T_VLD1) memcpy(&c->d[d->imm + i], c->mem + a + 8 * i, 8);
            else memcpy(c->mem + a + 8 * i, &c->d[d->imm + i], 8);
        }
        if (d->rm == 13) c->r[d->rn] = a + bytes;
        else if (d->rm != 15) c->r[d->rn] = a + c->r[d->rm];
        return STEP_OK;
    }
    case T_VLDL: case T_VSTL: case T_VLDA: {
        thumb_cpu *c = x->c;
        uint32_t a = c->r[d->rn], es = 1u << d->sh, bytes = es * d->rs;

        if ((uint64_t)a + bytes > c->mem_size) { c->fault_addr = a; return STEP_MEM_FAULT; }
        for (unsigned i = 0; i < d->rs; i++) {
            uint32_t addr = a + es * i;

            if (d->op == T_VLDA) {
                unsigned first = d->rs == 1 ? 0 : i, count = d->rs == 1 ? d->list : 1;

                for (unsigned r = 0; r < count; r++) {
                    uint8_t *reg = (uint8_t *)&c->d[d->imm + (d->rs == 1 ? r : first * d->s)];
                    for (unsigned l = 0; l < 8 / es; l++) memcpy(reg + l * es, c->mem + addr, es);
                }
            } else {
                uint8_t *reg = (uint8_t *)&c->d[d->imm + i * d->s] + d->shamt * es;
                if (d->op == T_VLDL) memcpy(reg, c->mem + addr, es);
                else memcpy(c->mem + addr, reg, es);
            }
        }
        if (d->rm == 13) c->r[d->rn] = a + bytes;
        else if (d->rm != 15) c->r[d->rn] = a + c->r[d->rm];
        return STEP_OK;
    }
    case T_MRS: {
        thumb_cpu *c = x->c;
        c->r[d->rd] = ((uint32_t)c->n << 31) | ((uint32_t)c->z << 30) | ((uint32_t)c->c << 29) | ((uint32_t)c->v << 28) |
                      ((uint32_t)c->q << 27) | ((uint32_t)(c->ge & 15) << 16);
        return STEP_OK;
    }
    case T_MSR: {
        thumb_cpu *c = x->c;
        uint32_t v = c->r[d->rn];
        if (d->imm & 2) { c->n = (v >> 31) & 1; c->z = (v >> 30) & 1; c->c = (v >> 29) & 1; c->v = (v >> 28) & 1; c->q = (v >> 27) & 1; }
        if (d->imm & 1) c->ge = (v >> 16) & 15;
        return STEP_OK;
    }
    case T_MRC: case T_MCR: {
        // Only the thread ID registers (c13, c0, opc2 2 = TPIDRURW, 3 = TPIDRURO) exist.
        uint32_t reg = d->imm & 0xff0f; // opc1, crn, crm kept; opc2 handled below
        unsigned opc2 = (d->imm >> 4) & 7;
        thumb_cpu *c = x->c;

        if (reg != 0x0d00 || (opc2 != 2 && opc2 != 3) || d->rd == 15) return STEP_UNSUPPORTED;
        if (d->op == T_MRC) c->r[d->rd] = opc2 == 2 ? c->tpidrurw : c->tpidruro;
        else if (opc2 == 2) c->tpidrurw = c->r[d->rd];
        else return STEP_UNSUPPORTED; // TPIDRURO is read-only from user mode
        return STEP_OK;
    }
    case T_VMRS: case T_VMSR: {
        thumb_cpu *c = x->c;

        if (d->op == T_VMRS) {
            uint32_t v;

            switch (d->imm) {
            case 0: v = 0x410430f0; break;       // FPSID: ARM, VFPv4
            case 1: v = c->fpscr; break;
            case 6: v = 0x12111111; break;       // MVFR1
            case 7: v = 0x10110222; break;       // MVFR0
            case 8: v = c->fpexc; break;
            default: return STEP_UNSUPPORTED;
            }
            if (d->rd == 15) { // vmrs APSR_nzcv, fpscr
                if (d->imm != 1) return STEP_UNSUPPORTED;
                c->n = (v >> 31) & 1; c->z = (v >> 30) & 1; c->c = (v >> 29) & 1; c->v = (v >> 28) & 1;
            } else {
                c->r[d->rd] = v;
            }
        } else {
            if (d->rd == 15) return STEP_UNSUPPORTED;
            if (d->imm == 1) c->fpscr = c->r[d->rd] & 0xf7ffff9f; // keep the writable bits
            else if (d->imm == 8) c->fpexc = c->r[d->rd];
            else return STEP_UNSUPPORTED;
        }
        return STEP_OK;
    }
    case T_UNSUPPORTED: return STEP_UNSUPPORTED;
    default: return exec_mem(x);
    }
}

thumb_step thumb_run_one(thumb_cpu *c)
{
    uint32_t pc = c->r[15], v = 0;
    uint16_t hw2 = 0;
    thumb_insn d;
    ctx x = { c, &d, pc, c->itstate != 0 };
    thumb_step result = STEP_OK;

    if (!mem_read(c, pc, 2, &v)) return STEP_MEM_FAULT;
    if (thumb_is_wide((uint16_t)v)) {
        uint32_t w;
        if (!mem_read(c, pc + 2, 2, &w)) return STEP_MEM_FAULT;
        hw2 = (uint16_t)w;
    }
    thumb_decode((uint16_t)v, hw2, &d);

    c->r[15] = pc + d.len;
    if (!x.in_it || cond_pass(c, c->itstate >> 4)) result = execute(&x);
    if (result == STEP_MEM_FAULT || result == STEP_UNSUPPORTED) {
        c->r[15] = pc; // leave the pc on the faulting instruction
        return result;
    }
    if (x.in_it) c->itstate = (c->itstate & 7) ? (uint8_t)((c->itstate & 0xe0) | ((c->itstate << 1) & 0x1f)) : 0;
    c->icount++;
    return result;
}
