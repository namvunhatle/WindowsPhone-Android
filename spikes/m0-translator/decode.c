// SPDX-License-Identifier: GPL-3.0-or-later
// Thumb-2 decoder: turns one 16- or 32-bit encoding into a thumb_insn. No state, no memory access.
#include <string.h>

#include "thumb.h"

#define BITS(x, hi, lo) (((x) >> (lo)) & ((1u << ((hi) - (lo) + 1)) - 1))

static uint32_t sext(uint32_t v, int bits)
{
    return (uint32_t)((int32_t)(v << (32 - bits)) >> (32 - bits));
}

static void unsupported(thumb_insn *d) { d->op = T_UNSUPPORTED; }

// Immediate shift: type and imm5 as encoded; 0 means 32 for LSR and ASR and turns ROR into RRX.
static void imm_shift(thumb_insn *d, unsigned type, unsigned imm5)
{
    d->o2 = O2_REG;
    d->sh = (uint8_t)type;
    d->shamt = (uint8_t)imm5;
    if (imm5 == 0 && (type == SH_LSR || type == SH_ASR)) d->shamt = 32;
    if (imm5 == 0 && type == SH_ROR) d->sh = SH_RRX;
}

static void reg_op(thumb_insn *d, enum thumb_op op, unsigned rd, unsigned rn, unsigned rm, uint8_t s)
{
    d->op = (uint8_t)op;
    d->rd = (uint8_t)rd;
    d->rn = (uint8_t)rn;
    d->rm = (uint8_t)rm;
    d->o2 = O2_REG;
    d->s = s;
}

static void imm_op(thumb_insn *d, enum thumb_op op, unsigned rd, unsigned rn, uint32_t imm, uint8_t s)
{
    d->op = (uint8_t)op;
    d->rd = (uint8_t)rd;
    d->rn = (uint8_t)rn;
    d->o2 = O2_IMM;
    d->imm = imm;
    d->s = s;
}

// Load or store with an immediate offset (pre-indexed, added, no write back unless changed after).
static void mem_imm(thumb_insn *d, enum thumb_op op, unsigned rt, unsigned rn, uint32_t imm)
{
    d->op = (uint8_t)op;
    d->rd = (uint8_t)rt;
    d->rn = (uint8_t)rn;
    d->o2 = O2_IMM;
    d->imm = imm;
    d->idx = 1;
    d->add = 1;
}

static void mem_reg(thumb_insn *d, enum thumb_op op, unsigned rt, unsigned rn, unsigned rm, unsigned lsl)
{
    d->op = (uint8_t)op;
    d->rd = (uint8_t)rt;
    d->rn = (uint8_t)rn;
    d->rm = (uint8_t)rm;
    d->o2 = O2_REG;
    d->sh = SH_LSL;
    d->shamt = (uint8_t)lsl;
    d->idx = 1;
    d->add = 1;
}

static const uint8_t dp16_op[16] = {
    T_AND, T_EOR, T_MOV, T_MOV, T_MOV, T_ADC, T_SBC, T_MOV, T_TST, T_RSB, T_CMP, T_CMN, T_ORR, T_MUL, T_BIC, T_MVN,
};

static void decode16_misc(uint16_t h, thumb_insn *d)
{
    unsigned rm = BITS(h, 5, 3), rd = BITS(h, 2, 0);

    if (BITS(h, 11, 8) == 0x0) { // add/sub sp, #imm7*4
        imm_op(d, BITS(h, 7, 7) ? T_SUB : T_ADD, 13, 13, BITS(h, 6, 0) * 4, S_NO);
    } else if (BITS(h, 11, 8) == 0x2) { // sxth sxtb uxth uxtb
        static const uint8_t ext[4] = { T_SXTH, T_SXTB, T_UXTH, T_UXTB };
        d->op = ext[BITS(h, 7, 6)];
        d->rd = (uint8_t)rd;
        d->rm = (uint8_t)rm;
        d->rn = 15;
    } else if (!BITS(h, 10, 10) && BITS(h, 8, 8)) { // 1011 x0x1 cbz, cbnz
        d->op = BITS(h, 11, 11) ? T_CBNZ : T_CBZ;
        d->rn = (uint8_t)rd;
        d->imm = (BITS(h, 9, 9) << 6) | (BITS(h, 7, 3) << 1);
    } else if (BITS(h, 11, 9) == 0x2) { // push
        d->op = T_STM;
        d->rn = 13;
        d->wb = 1;
        d->list = (uint16_t)(BITS(h, 7, 0) | (BITS(h, 8, 8) << 14));
    } else if (BITS(h, 11, 9) == 0x6) { // pop
        d->op = T_LDM;
        d->rn = 13;
        d->wb = 1;
        d->add = 1;
        d->list = (uint16_t)(BITS(h, 7, 0) | (BITS(h, 8, 8) << 15));
    } else if (BITS(h, 11, 8) == 0xa) { // rev rev16 revsh
        switch (BITS(h, 7, 6)) {
        case 0: d->op = T_REV; break;
        case 1: d->op = T_REV16; break;
        case 3: d->op = T_REVSH; break;
        default: unsupported(d); return;
        }
        d->rd = (uint8_t)rd;
        d->rm = (uint8_t)rm;
    } else if (BITS(h, 11, 8) == 0xe) { // bkpt
        unsupported(d);
    } else if (BITS(h, 11, 8) == 0xf) { // it and hints
        if (BITS(h, 3, 0)) {
            d->op = T_IT;
            d->list = (uint16_t)BITS(h, 7, 0);
        } else {
            d->op = T_NOP; // nop, yield, wfe, wfi, sev
        }
    } else {
        unsupported(d); // cps, ...
    }
}

static void decode16_dp(uint16_t h, thumb_insn *d)
{
    unsigned op = BITS(h, 9, 6), rd = BITS(h, 2, 0), rm = BITS(h, 5, 3);

    d->op = dp16_op[op];
    d->s = (op >= 8 && op <= 11) ? S_YES : S_OUTSIDE_IT; // tst, cmp, cmn always set the flags
    d->rd = (uint8_t)rd;
    d->rn = (uint8_t)rd;
    d->rm = (uint8_t)rm;
    d->o2 = O2_REG;
    switch (op) {
    case 2: case 3: case 4: case 7: { // lsl lsr asr ror by register: rd = rd shifted by rm
        static const uint8_t type[8] = { 0, 0, SH_LSL, SH_LSR, SH_ASR, 0, 0, SH_ROR };
        d->o2 = O2_RSR;
        d->rm = (uint8_t)rd;
        d->rs = (uint8_t)rm;
        d->sh = type[op];
        break;
    }
    case 9: // rsbs rd, rm, #0
        d->rn = (uint8_t)rm;
        d->o2 = O2_IMM;
        break;
    case 13: // muls rd, rm, rd
        d->rn = (uint8_t)rm;
        d->rm = (uint8_t)rd;
        break;
    }
}

static void decode16_special(uint16_t h, thumb_insn *d)
{
    unsigned rdn = (BITS(h, 7, 7) << 3) | BITS(h, 2, 0), rm = BITS(h, 6, 3);

    switch (BITS(h, 9, 8)) {
    case 0: reg_op(d, T_ADD, rdn, rdn, rm, S_NO); break;
    case 1: reg_op(d, T_CMP, 0, rdn, rm, S_YES); break;
    case 2: reg_op(d, T_MOV, rdn, 0, rm, S_NO); break;
    default:
        d->op = BITS(h, 7, 7) ? T_BLX : T_BX;
        d->rm = (uint8_t)rm;
        break;
    }
}

static void decode16(uint16_t h, thumb_insn *d)
{
    unsigned rd = BITS(h, 2, 0), rn = BITS(h, 5, 3), rm = BITS(h, 8, 6), r8 = BITS(h, 10, 8);
    unsigned imm8 = BITS(h, 7, 0);

    switch (h >> 11) {
    case 0x00: case 0x01: case 0x02: // lsl lsr asr (immediate)
        reg_op(d, T_MOV, rd, 0, rn, S_OUTSIDE_IT);
        imm_shift(d, h >> 11, BITS(h, 10, 6));
        break;
    case 0x03: // add/sub register or 3-bit immediate
        if (BITS(h, 10, 10)) imm_op(d, BITS(h, 9, 9) ? T_SUB : T_ADD, rd, rn, rm, S_OUTSIDE_IT);
        else reg_op(d, BITS(h, 9, 9) ? T_SUB : T_ADD, rd, rn, rm, S_OUTSIDE_IT);
        break;
    case 0x04: imm_op(d, T_MOV, r8, 0, imm8, S_OUTSIDE_IT); break;
    case 0x05: imm_op(d, T_CMP, 0, r8, imm8, S_YES); break;
    case 0x06: imm_op(d, T_ADD, r8, r8, imm8, S_OUTSIDE_IT); break;
    case 0x07: imm_op(d, T_SUB, r8, r8, imm8, S_OUTSIDE_IT); break;
    case 0x08: if (BITS(h, 10, 10)) decode16_special(h, d); else decode16_dp(h, d); break;
    case 0x09: mem_imm(d, T_LDR, r8, 15, imm8 * 4); break; // ldr literal
    case 0x0a: case 0x0b: { // load/store register offset
        static const uint8_t ops[8] = { T_STR, T_STRH, T_STRB, T_LDRSB, T_LDR, T_LDRH, T_LDRB, T_LDRSH };
        mem_reg(d, ops[BITS(h, 11, 9)], rd, rn, rm, 0);
        break;
    }
    case 0x0c: case 0x0d: mem_imm(d, BITS(h, 11, 11) ? T_LDR : T_STR, rd, rn, BITS(h, 10, 6) * 4); break;
    case 0x0e: case 0x0f: mem_imm(d, BITS(h, 11, 11) ? T_LDRB : T_STRB, rd, rn, BITS(h, 10, 6)); break;
    case 0x10: case 0x11: mem_imm(d, BITS(h, 11, 11) ? T_LDRH : T_STRH, rd, rn, BITS(h, 10, 6) * 2); break;
    case 0x12: case 0x13: mem_imm(d, BITS(h, 11, 11) ? T_LDR : T_STR, r8, 13, imm8 * 4); break;
    case 0x14: imm_op(d, T_ADD, r8, 15, imm8 * 4, S_NO); break; // adr
    case 0x15: imm_op(d, T_ADD, r8, 13, imm8 * 4, S_NO); break; // add rd, sp, #imm
    case 0x16: case 0x17: decode16_misc(h, d); break;
    case 0x18: case 0x19: // stm / ldm
        d->op = BITS(h, 11, 11) ? T_LDM : T_STM;
        d->rn = (uint8_t)r8;
        d->add = 1;
        d->list = (uint16_t)imm8;
        d->wb = d->op == T_STM || !((imm8 >> r8) & 1);
        break;
    case 0x1a: case 0x1b: { // conditional branch, svc
        unsigned cond = BITS(h, 11, 8);
        if (cond == 0xf) { d->op = T_SVC; d->imm = imm8; }
        else if (cond == 0xe) { d->op = T_UDF; d->imm = imm8; }
        else { d->op = T_B; d->cond = (uint8_t)cond; d->imm = sext(imm8 << 1, 9); }
        break;
    }
    case 0x1c: // b
        d->op = T_B;
        d->cond = 14;
        d->imm = sext(BITS(h, 10, 0) << 1, 12);
        break;
    }
}

// ---- 32-bit encodings ------------------------------------------------------------------------

// Data-processing opcode field (bits 8:5 of the first halfword) to operation, 0xff when unallocated.
static const uint8_t dp32_op[16] = {
    T_AND, T_BIC, T_ORR, T_ORN, T_EOR, 0xff, 0xff, 0xff, T_ADD, 0xff, T_ADC, T_SBC, 0xff, T_SUB, T_RSB, 0xff,
};

// Common part of the modified-immediate and shifted-register forms: picks the operation, turns
// and/eor/add/sub with rd = pc and S into tst/teq/cmn/cmp, and orr/orn with rn = pc into mov/mvn.
static int dp32_select(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    unsigned op = BITS(hw1, 8, 5), s = BITS(hw1, 4, 4), rn = BITS(hw1, 3, 0), rd = BITS(hw2, 11, 8);

    if (dp32_op[op] == 0xff) return 0;
    d->op = dp32_op[op];
    d->rd = (uint8_t)rd;
    d->rn = (uint8_t)rn;
    d->s = s ? S_YES : S_NO;
    if (rd == 15 && s) {
        switch (d->op) {
        case T_AND: d->op = T_TST; break;
        case T_EOR: d->op = T_TEQ; break;
        case T_ADD: d->op = T_CMN; break;
        case T_SUB: d->op = T_CMP; break;
        default: return 0;
        }
    } else if (d->op == T_ORR && rn == 15) {
        d->op = T_MOV;
    } else if (d->op == T_ORN && rn == 15) {
        d->op = T_MVN;
    }
    return 1;
}

static uint32_t ror32(uint32_t v, unsigned n) { return n ? (v >> n) | (v << (32 - n)) : v; }

static void decode_modified_imm(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    unsigned imm12 = (BITS(hw1, 10, 10) << 11) | (BITS(hw2, 14, 12) << 8) | BITS(hw2, 7, 0);
    unsigned imm8 = imm12 & 0xff;

    if (!dp32_select(hw1, hw2, d)) { unsupported(d); return; }
    d->o2 = O2_IMM;
    d->imm_carry = -1;
    if ((imm12 >> 10) == 0) {
        switch ((imm12 >> 8) & 3) {
        case 0: d->imm = imm8; break;
        case 1: d->imm = (imm8 << 16) | imm8; break;
        case 2: d->imm = (imm8 << 24) | (imm8 << 8); break;
        default: d->imm = imm8 * 0x01010101u; break;
        }
    } else {
        d->imm = ror32(0x80 | (imm12 & 0x7f), imm12 >> 7);
        d->imm_carry = (int8_t)(d->imm >> 31);
    }
}

static void decode_shifted_reg(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    if (!dp32_select(hw1, hw2, d)) { unsupported(d); return; }
    d->rm = (uint8_t)BITS(hw2, 3, 0);
    imm_shift(d, BITS(hw2, 5, 4), (BITS(hw2, 14, 12) << 2) | BITS(hw2, 7, 6));
}

static void decode_plain_imm(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    unsigned op = BITS(hw1, 8, 4), rn = BITS(hw1, 3, 0), rd = BITS(hw2, 11, 8);
    unsigned i = BITS(hw1, 10, 10), imm3 = BITS(hw2, 14, 12), imm8 = BITS(hw2, 7, 0);
    unsigned lsb = (imm3 << 2) | BITS(hw2, 7, 6), top = BITS(hw2, 4, 0);

    switch (op) {
    case 0x00: imm_op(d, T_ADD, rd, rn, (i << 11) | (imm3 << 8) | imm8, S_NO); break; // addw, adr
    case 0x0a: imm_op(d, T_SUB, rd, rn, (i << 11) | (imm3 << 8) | imm8, S_NO); break; // subw, adr
    case 0x04: // movw
        imm_op(d, T_MOV, rd, 0, (BITS(hw1, 3, 0) << 12) | (i << 11) | (imm3 << 8) | imm8, S_NO);
        break;
    case 0x0c: // movt
        imm_op(d, T_MOVT, rd, rd, (BITS(hw1, 3, 0) << 12) | (i << 11) | (imm3 << 8) | imm8, S_NO);
        break;
    case 0x14: case 0x1c: // sbfx ubfx: lsb in imm, width in shamt
        d->op = op == 0x14 ? T_SBFX : T_UBFX;
        d->rd = (uint8_t)rd;
        d->rn = (uint8_t)rn;
        d->imm = lsb;
        d->shamt = (uint8_t)(top + 1);
        if (lsb + top + 1 > 32) unsupported(d);
        break;
    case 0x16: // bfi, bfc
        if (top < lsb) { unsupported(d); break; }
        d->op = rn == 15 ? T_BFC : T_BFI;
        d->rd = (uint8_t)rd;
        d->rn = (uint8_t)rn;
        d->imm = lsb;
        d->shamt = (uint8_t)(top - lsb + 1);
        break;
    case 0x10: case 0x12: case 0x18: case 0x1a: { // ssat, usat: saturate (Rn shifted) to sat_imm bits
        unsigned sh = BITS(hw1, 5, 5), amt = lsb;
        d->op = op < 0x18 ? T_SSAT : T_USAT;
        d->rd = (uint8_t)rd;
        d->rn = (uint8_t)rn;
        d->sh = sh ? SH_ASR : SH_LSL;
        d->imm = amt;
        d->shamt = (uint8_t)(op < 0x18 ? top + 1 : top);
        if (sh && amt == 0) d->imm = 32;
        if (sh == 0 && (op & 2)) unsupported(d);
        if (sh && !(op & 2)) unsupported(d);
        break;
    }
    default: unsupported(d); break;
    }
}

static void decode_branch_misc(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    unsigned s = BITS(hw1, 10, 10), j1 = BITS(hw2, 13, 13), j2 = BITS(hw2, 11, 11);

    switch ((BITS(hw2, 14, 14) << 1) | BITS(hw2, 12, 12)) {
    case 0: // conditional branch, or hints and barriers
        if (BITS(hw1, 9, 7) != 7) {
            d->op = T_B;
            d->cond = (uint8_t)BITS(hw1, 9, 6);
            d->imm = sext((s << 20) | (j2 << 19) | (j1 << 18) | (BITS(hw1, 5, 0) << 12) | (BITS(hw2, 10, 0) << 1), 21);
        } else if (hw1 == 0xf3af && (hw2 & 0xff00) == 0x8000) {
            d->op = T_NOP; // nop.w and other hints
        } else if (hw1 == 0xf3bf && (hw2 & 0xff00) == 0x8f00 && BITS(hw2, 7, 4) >= 2 && BITS(hw2, 7, 4) <= 6) {
            d->op = BITS(hw2, 7, 4) == 2 ? T_CLREX : T_NOP; // clrex; dsb, dmb, isb
        } else if (hw1 == 0xf3ef && (hw2 & 0xf0ff) == 0x8000) {
            d->op = T_MRS; // mrs rd, apsr/cpsr
            d->rd = (uint8_t)BITS(hw2, 11, 8);
            if (d->rd >= 13) unsupported(d);
        } else if ((hw1 & 0xfff0) == 0xf380 && (hw2 & 0xf3ff) == 0x8000 && BITS(hw2, 11, 10) != 0 && BITS(hw1, 3, 0) < 13) {
            d->op = T_MSR; // msr apsr_<nzcvq|g|nzcvqg>, rn
            d->rn = (uint8_t)BITS(hw1, 3, 0);
            d->imm = (int32_t)(((BITS(hw2, 11, 11)) << 1) | BITS(hw2, 10, 10));
        } else {
            unsupported(d); // other msr/mrs, udf.w, ...
        }
        break;
    case 1: case 3: { // b.w, bl
        unsigned i1 = !(j1 ^ s), i2 = !(j2 ^ s);
        d->op = BITS(hw2, 14, 14) ? T_BL : T_B;
        d->cond = 14;
        d->imm = sext((s << 24) | (i1 << 23) | (i2 << 22) | (BITS(hw1, 9, 0) << 12) | (BITS(hw2, 10, 0) << 1), 25);
        break;
    }
    default: unsupported(d); break; // blx immediate switches to ARM state
    }
}

static void decode_load_store_multiple(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    unsigned mode = BITS(hw1, 8, 7);

    if (mode != 1 && mode != 2) { unsupported(d); return; } // srs, rfe
    d->op = BITS(hw1, 4, 4) ? T_LDM : T_STM;
    d->rn = (uint8_t)BITS(hw1, 3, 0);
    d->add = mode == 1;
    d->wb = (uint8_t)BITS(hw1, 5, 5);
    d->list = hw2;
}

static void decode_dual_exclusive(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    unsigned p = BITS(hw1, 8, 8), u = BITS(hw1, 7, 7), w = BITS(hw1, 5, 5), l = BITS(hw1, 4, 4);
    unsigned rn = BITS(hw1, 3, 0), rt = BITS(hw2, 15, 12), op3 = BITS(hw2, 7, 4);

    d->rn = (uint8_t)rn;
    d->rd = (uint8_t)rt;
    if (!p && !w) {
        if (!u) {
            d->imm = BITS(hw2, 7, 0) * 4;
            if (l) { d->op = T_LDREX; }
            else { d->op = T_STREX; d->rd = (uint8_t)BITS(hw2, 11, 8); d->rm = (uint8_t)rt; }
        } else if (!l && (op3 == 4 || op3 == 5)) {
            d->op = op3 == 4 ? T_STREXB : T_STREXH;
            d->rd = (uint8_t)BITS(hw2, 3, 0);
            d->rm = (uint8_t)rt;
        } else if (l && op3 <= 1) {
            d->op = op3 ? T_TBH : T_TBB;
            d->rm = (uint8_t)BITS(hw2, 3, 0);
        } else if (l && (op3 == 4 || op3 == 5)) {
            d->op = op3 == 4 ? T_LDREXB : T_LDREXH;
        } else if (l && op3 == 7) {
            d->op = T_LDREXD;                       // rd = Rt, rs = Rt2
            d->rs = (uint8_t)BITS(hw2, 11, 8);
        } else if (!l && op3 == 7) {
            d->op = T_STREXD;                       // rd = status, rm = Rt, rs = Rt2
            d->rd = (uint8_t)BITS(hw2, 3, 0);
            d->rm = (uint8_t)rt;
            d->rs = (uint8_t)BITS(hw2, 11, 8);
        } else {
            unsupported(d);
        }
        return;
    }
    d->op = l ? T_LDRD : T_STRD; // ldrd, strd with an 8-bit immediate scaled by 4
    d->rs = (uint8_t)BITS(hw2, 11, 8);
    d->imm = BITS(hw2, 7, 0) * 4;
    d->o2 = O2_IMM;
    d->idx = (uint8_t)p;
    d->add = (uint8_t)u;
    d->wb = (uint8_t)w;
}

static void decode_load_store_single(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    unsigned sign = BITS(hw1, 8, 8), imm12_form = BITS(hw1, 7, 7), size = BITS(hw1, 6, 5), load = BITS(hw1, 4, 4);
    unsigned rn = BITS(hw1, 3, 0), rt = BITS(hw2, 15, 12);
    static const uint8_t loads[2][3] = { { T_LDRB, T_LDRH, T_LDR }, { T_LDRSB, T_LDRSH, T_UNSUPPORTED } };
    static const uint8_t stores[3] = { T_STRB, T_STRH, T_STR };

    if (size == 3 || (!load && sign) || (sign && size == 2)) { unsupported(d); return; }
    d->op = load ? loads[sign][size] : stores[size];
    d->rd = (uint8_t)rt;
    d->rn = (uint8_t)rn;
    d->o2 = O2_IMM;
    d->idx = 1;
    d->add = 1;
    if (load && rn == 15) { // literal: bit 7 is the sign of the offset
        d->imm = BITS(hw2, 11, 0);
        d->add = (uint8_t)imm12_form;
    } else if (imm12_form) {
        d->imm = BITS(hw2, 11, 0);
    } else if (BITS(hw2, 11, 11)) { // 8-bit immediate with P, U, W
        unsigned p = BITS(hw2, 10, 10), w = BITS(hw2, 8, 8);
        if (!p && !w) { unsupported(d); return; }
        d->imm = BITS(hw2, 7, 0);
        d->idx = (uint8_t)p;
        d->add = (uint8_t)BITS(hw2, 9, 9);
        d->wb = (uint8_t)w;
    } else if (BITS(hw2, 11, 6) == 0) { // register offset
        mem_reg(d, d->op, rt, rn, BITS(hw2, 3, 0), BITS(hw2, 5, 4));
    } else {
        unsupported(d); // unprivileged forms are handled as normal ones above; the rest is undefined
        return;
    }
    if (load && size < 2 && rt == 15) d->op = T_NOP; // pld, pli, preload hints
}

static void decode_dp_register(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    unsigned op1 = BITS(hw1, 7, 4), op2 = BITS(hw2, 7, 4), rn = BITS(hw1, 3, 0);
    unsigned rd = BITS(hw2, 11, 8), rm = BITS(hw2, 3, 0);

    if (BITS(hw2, 15, 12) != 0xf) { unsupported(d); return; }
    if (op2 == 0 && op1 < 8) { // lsl lsr asr ror by register
        d->op = T_MOV;
        d->o2 = O2_RSR;
        d->sh = (uint8_t)(op1 >> 1);
        d->s = (op1 & 1) ? S_YES : S_NO;
        d->rd = (uint8_t)rd;
        d->rm = (uint8_t)rn;
        d->rs = (uint8_t)rm;
    } else if ((op2 & 8) && (op1 <= 5)) { // sxt[a]h uxt[a]h sxt[a]b16 uxt[a]b16 sxt[a]b uxt[a]b
        static const uint8_t ext[6] = { T_SXTH, T_UXTH, T_SXTB16, T_UXTB16, T_SXTB, T_UXTB };
        d->op = ext[op1];
        d->rd = (uint8_t)rd;
        d->rn = (uint8_t)rn;
        d->rm = (uint8_t)rm;
        d->imm = BITS(hw2, 5, 4) * 8;
    } else if (op1 == 9 && (op2 & 0xc) == 8) { // rev rev16 rbit revsh
        static const uint8_t ops[4] = { T_REV, T_REV16, T_RBIT, T_REVSH };
        d->op = ops[op2 & 3];
        d->rd = (uint8_t)rd;
        d->rm = (uint8_t)rm;
    } else if (op1 == 11 && op2 == 8) {
        d->op = T_CLZ;
        d->rd = (uint8_t)rd;
        d->rm = (uint8_t)rm;
    } else if (op1 == 8 && op2 >= 8 && op2 <= 11) { // qadd qdadd qsub qdsub: Rd = Rm op Rn
        static const uint8_t ops[4] = { T_QADD, T_QDADD, T_QSUB, T_QDSUB };
        d->op = ops[op2 - 8];
        d->rd = (uint8_t)rd;
        d->rn = (uint8_t)rn;
        d->rm = (uint8_t)rm;
    } else if (op1 == 10 && op2 == 8) {
        d->op = T_SEL;
        d->rd = (uint8_t)rd;
        d->rn = (uint8_t)rn;
        d->rm = (uint8_t)rm;
    } else if (op1 >= 8 && op2 < 8 && (op1 & 7) != 3 && (op1 & 7) != 7 && op2 != 3 && op2 != 7) {
        d->op = T_PAR; // s/q/sh/u/uq/uh add16 asx sax sub16 add8 sub8
        d->rd = (uint8_t)rd;
        d->rn = (uint8_t)rn;
        d->rm = (uint8_t)rm;
        d->imm = ((op1 & 7) << 8) | op2;
    } else {
        unsupported(d);
    }
}

static void decode_multiply(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    unsigned rn = BITS(hw1, 3, 0), ra = BITS(hw2, 15, 12), rd = BITS(hw2, 11, 8), rm = BITS(hw2, 3, 0);
    unsigned op1 = BITS(hw1, 6, 4), op2 = BITS(hw2, 7, 4);

    d->rd = (uint8_t)rd;
    d->rn = (uint8_t)rn;
    d->rm = (uint8_t)rm;
    d->rs = (uint8_t)ra;
    if (!BITS(hw1, 7, 7)) { // 32-bit multiply
        if (op1 == 0 && op2 == 0) d->op = ra == 15 ? T_MUL : T_MLA;
        else if (op1 == 0 && op2 == 1) d->op = T_MLS;
        else if (op1 == 1 && (op2 & 0xc) == 0) { d->op = T_SMULXY; d->imm = op2 & 3; }        // smulxy, smlaxy
        else if (op1 == 3 && (op2 & 0xe) == 0) { d->op = T_SMULWY; d->imm = op2 & 1; }       // smulwy, smlawy
        else if (op1 == 2 && (op2 & 0xe) == 0) { d->op = T_SMUAD; d->imm = op2 & 1; }        // smuad, smlad
        else if (op1 == 4 && (op2 & 0xe) == 0) { d->op = T_SMUSD; d->imm = op2 & 1; }        // smusd, smlsd
        else if (op1 == 5 && (op2 & 0xe) == 0) { d->op = T_SMMUL; d->imm = op2 & 1; }        // smmul, smmla
        else if (op1 == 6 && (op2 & 0xe) == 0) { d->op = T_SMMLS; d->imm = op2 & 1; }
        else if (op1 == 7 && op2 == 0) d->op = T_USAD8;                                         // usad8, usada8
        else unsupported(d);
        return;
    }
    // long multiply and divide: RdLo is in bits 15:12 (rs), RdHi in bits 11:8 (rd)
    if (op1 == 0 && op2 == 0) d->op = T_SMULL;
    else if (op1 == 2 && op2 == 0) d->op = T_UMULL;
    else if (op1 == 4 && op2 == 0) d->op = T_SMLAL;
    else if (op1 == 4 && (op2 & 0xc) == 8) { d->op = T_SMLALXY; d->imm = op2 & 3; }
    else if (op1 == 6 && op2 == 0) d->op = T_UMLAL;
    else if (op1 == 1 && op2 == 0xf && ra == 0xf) d->op = T_SDIV;
    else if (op1 == 3 && op2 == 0xf && ra == 0xf) d->op = T_UDIV;
    else unsupported(d);
}

// VFP load/store and register transfers (coprocessors 10 and 11). Register fields are flat indices: a single is
// Vx:bit (0..31), a double is bit:Vx (0..31). Only the VFPv3/v4 subset the interpreter executes is decoded.
static void decode_vfp(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    unsigned dbl = BITS(hw2, 8, 8), vd = BITS(hw2, 15, 12), dbit = BITS(hw1, 6, 6);
    unsigned vn = BITS(hw1, 3, 0), nbit = BITS(hw2, 7, 7), mbit = BITS(hw2, 5, 5), vm = BITS(hw2, 3, 0);
#define VREG(v, b) (dbl ? ((b) << 4) | (v) : ((v) << 1) | (b))
#define VSINGLE(v, b) (((v) << 1) | (b))
#define VDOUBLE(v, b) (((b) << 4) | (v))

    if (BITS(hw2, 11, 9) != 5) { unsupported(d); return; }
    d->sh = (uint8_t)dbl;
    if (BITS(hw1, 10, 9) == 2) { // 1110 110x: load/store, 64-bit transfers
        unsigned p = BITS(hw1, 8, 8), u = BITS(hw1, 7, 7), w = BITS(hw1, 5, 5), l = BITS(hw1, 4, 4), imm8 = BITS(hw2, 7, 0);
        unsigned rn = BITS(hw1, 3, 0);

        if (BITS(hw1, 8, 5) == 2) { // vmov Rt, Rt2, Dm / Sm, Sm+1
            if (BITS(hw2, 7, 6) != 0 || !BITS(hw2, 4, 4) || BITS(hw1, 3, 0) == 15 || BITS(hw2, 15, 12) == 15 ||
                (!dbl && BITS(hw2, 3, 0) * 2 + mbit >= 31)) { unsupported(d); return; }
            d->op = T_VMOV2;
            d->rd = (uint8_t)BITS(hw2, 15, 12);
            d->rs = (uint8_t)BITS(hw1, 3, 0);
            d->rm = (uint8_t)VREG(vm, mbit);
            d->imm = l;
            return;
        }
        if (p && !w) { // vldr, vstr
            d->op = l ? T_VLDR : T_VSTR;
            d->rd = (uint8_t)VREG(vd, dbit);
            d->rn = (uint8_t)rn;
            d->add = (uint8_t)u;
            d->imm = imm8 * 4;
            return;
        }
        if ((!p && u) || (p && !u && w)) { // vldm/vstm increment after, decrement before; vpop, vpush
            unsigned first = VREG(vd, dbit), count = dbl ? imm8 / 2 : imm8;

            if (!count || (dbl && ((imm8 & 1) || count > 16)) || first + count > 32 || (rn == 15 && w)) { unsupported(d); return; }
            d->op = l ? T_VLDM : T_VSTM;
            d->rd = (uint8_t)first;
            d->list = (uint16_t)count;
            d->rn = (uint8_t)rn;
            d->idx = (uint8_t)p;
            d->add = (uint8_t)u;
            d->wb = (uint8_t)w;
            d->imm = imm8 * 4;
            return;
        }
        unsupported(d);
        return;
    }
    // 1110 1110: register transfer or data processing (1110 1111 is Advanced SIMD)
    if (BITS(hw1, 8, 8)) { unsupported(d); return; }
    if (BITS(hw2, 4, 4)) {
        if (!dbl && BITS(hw1, 7, 5) == 0 && BITS(hw2, 6, 5) == 0 && vm == 0 && BITS(hw2, 15, 12) != 15) { // vmov Rt, Sn
            d->op = T_VMOVRS;
            d->rd = (uint8_t)BITS(hw2, 15, 12);
            d->rn = (uint8_t)VSINGLE(vn, nbit);
            d->imm = BITS(hw1, 4, 4);
            return;
        }
        unsupported(d);
        return;
    }
    {
        unsigned pqr = BITS(hw1, 7, 7) << 2 | BITS(hw1, 5, 4), op = BITS(hw2, 6, 6);

        d->op = T_VFP;
        d->rd = (uint8_t)VREG(vd, dbit);
        d->rn = (uint8_t)VREG(vn, nbit);
        d->rm = (uint8_t)VREG(vm, mbit);
        switch (pqr) {
        case 0: d->rs = op ? VF_MLS : VF_MLA; return;
        case 1: d->rs = op ? VF_NMLA : VF_NMLS; return;
        case 2: d->rs = op ? VF_NMUL : VF_MUL; return;
        case 3: d->rs = op ? VF_SUB : VF_ADD; return;
        case 4: if (!op) { d->rs = VF_DIV; return; } break;
        case 7:
            if (!BITS(hw2, 7, 6) && !mbit) { // vmov immediate
                d->rs = VF_MOVI;
                d->imm = (vn << 4) | vm;
                return;
            }
            if (!op) break;
            switch (vn) {
            case 0: d->rs = nbit ? VF_ABS : VF_MOV; return;
            case 1: d->rs = nbit ? VF_SQRT : VF_NEG; return;
            case 4: case 5:
                if (vn == 5 && (vm || mbit)) break;
                d->rs = VF_CMP;
                d->imm = (vn == 5) | (nbit << 1);
                return;
            case 7:
                if (!nbit) break;
                d->rs = VF_CVT_FF;
                d->rd = (uint8_t)(dbl ? VSINGLE(vd, dbit) : VDOUBLE(vd, dbit));
                d->rm = (uint8_t)(dbl ? VDOUBLE(vm, mbit) : VSINGLE(vm, mbit));
                return;
            case 8:
                d->rs = VF_CVT_IF;
                d->rm = (uint8_t)VSINGLE(vm, mbit);
                d->imm = nbit;
                return;
            case 12: case 13:
                d->rs = VF_CVT_FI;
                d->rd = (uint8_t)VSINGLE(vd, dbit);
                d->imm = (vn == 13) | (nbit << 1);
                return;
            default: break;
            }
            break;
        default: break; // fused multiply-add, vmaxnm, vrint, ...
        }
        unsupported(d);
        d->rd = d->rn = d->rm = d->rs = 0;
    }
#undef VREG
#undef VSINGLE
#undef VDOUBLE
}

static void decode32(uint16_t hw1, uint16_t hw2, thumb_insn *d)
{
    d->len = 4;
    switch (BITS(hw1, 12, 11)) {
    case 1: // 11101
        if (BITS(hw1, 10, 9) == 0) {
            if (BITS(hw1, 6, 6)) decode_dual_exclusive(hw1, hw2, d);
            else decode_load_store_multiple(hw1, hw2, d);
        } else if (BITS(hw1, 10, 9) == 1) {
            decode_shifted_reg(hw1, hw2, d);
        } else if ((hw1 & 0xffe0) == 0xeee0 && (hw2 & 0x0fff) == 0x0a10) {
            d->op = BITS(hw1, 4, 4) ? T_VMRS : T_VMSR; // vmrs/vmsr Rt, <system register>
            d->rd = (uint8_t)BITS(hw2, 15, 12);
            d->imm = BITS(hw1, 3, 0);
        } else if (BITS(hw1, 15, 8) == 0xee && BITS(hw2, 4, 4) == 1 && BITS(hw2, 11, 8) == 15) {
            d->op = BITS(hw1, 4, 4) ? T_MRC : T_MCR; // mrc/mcr p15
            d->rd = (uint8_t)BITS(hw2, 15, 12);
            d->imm = (BITS(hw1, 7, 5) << 12) | (BITS(hw1, 3, 0) << 8) | (BITS(hw2, 7, 5) << 4) | BITS(hw2, 3, 0);
        } else if (BITS(hw1, 10, 9) >= 2) {
            decode_vfp(hw1, hw2, d); // VFP; other coprocessors and NEON data processing stay unsupported
        } else {
            unsupported(d);
        }
        break;
    case 2: // 11110
        if (BITS(hw2, 15, 15)) decode_branch_misc(hw1, hw2, d);
        else if (BITS(hw1, 9, 9)) decode_plain_imm(hw1, hw2, d);
        else decode_modified_imm(hw1, hw2, d);
        break;
    default: // 11111
        if (BITS(hw1, 15, 8) == 0xf9 && !BITS(hw1, 4, 4)) { // advanced SIMD element/structure load/store
            unsigned type = BITS(hw2, 11, 8);
            unsigned n = type == 7 ? 1 : type == 10 ? 2 : type == 6 ? 3 : type == 2 ? 4 : 0;

            if (BITS(hw1, 7, 7)) { // single element structures: one lane, or all lanes (size field 3)
                unsigned size = BITS(hw2, 11, 10), nn = BITS(hw2, 9, 8) + 1, load = BITS(hw1, 5, 5), ia = BITS(hw2, 7, 4);
                unsigned stride = 1, lane = 0, regs = nn;

                d->imm = (BITS(hw1, 6, 6) << 4) | BITS(hw2, 15, 12);
                d->rn = (uint8_t)BITS(hw1, 3, 0);
                d->rm = (uint8_t)BITS(hw2, 3, 0);
                d->rs = (uint8_t)nn;
                if (size == 3) {
                    if (!load) { unsupported(d); break; }
                    stride = BITS(ia, 1, 1) ? 2 : 1;
                    if (nn == 1) { regs = stride; stride = 1; }
                    size = (nn == 4 && BITS(ia, 3, 2) == 3) ? 2 : BITS(ia, 3, 2);
                    if (size == 3) { unsupported(d); break; }
                    d->op = T_VLDA;
                } else {
                    if (size == 0) lane = BITS(ia, 3, 1);
                    else if (size == 1) { lane = BITS(ia, 3, 2); stride = BITS(ia, 1, 1) ? 2 : 1; }
                    else { lane = BITS(ia, 3, 3); stride = BITS(ia, 2, 2) ? 2 : 1; }
                    if (nn == 1) stride = 1;
                    d->op = load ? T_VLDL : T_VSTL;
                }
                d->sh = (uint8_t)size;
                d->shamt = (uint8_t)lane;
                d->s = (uint8_t)stride;
                d->list = (uint16_t)regs;
                if (d->rn == 15 || d->imm + (nn == 1 ? regs - 1 : (nn - 1) * stride) > 31) unsupported(d);
                break;
            }
            if (!n || BITS(hw1, 3, 0) == 15) { unsupported(d); break; }
            d->op = BITS(hw1, 5, 5) ? T_VLD1 : T_VST1; // vld1/vst1, multiple single-element structures
            d->imm = (BITS(hw1, 6, 6) << 4) | BITS(hw2, 15, 12);
            d->rn = (uint8_t)BITS(hw1, 3, 0);
            d->rm = (uint8_t)BITS(hw2, 3, 0);
            d->rs = (uint8_t)n;
            if (d->imm + n > 32) unsupported(d);
            break;
        }
        switch (BITS(hw1, 10, 8)) {
        case 0: case 1: decode_load_store_single(hw1, hw2, d); break;
        case 2: decode_dp_register(hw1, hw2, d); break;
        case 3: decode_multiply(hw1, hw2, d); break;
        default: unsupported(d); break; // coprocessor, VFP, NEON
        }
        break;
    }
}

void thumb_decode(uint16_t hw1, uint16_t hw2, thumb_insn *out)
{
    memset(out, 0, sizeof(*out));
    out->len = 2;
    out->imm_carry = -1;
    if (thumb_is_wide(hw1)) decode32(hw1, hw2, out);
    else decode16(hw1, out);
}
