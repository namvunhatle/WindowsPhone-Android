// SPDX-License-Identifier: GPL-3.0-or-later
// Unit tests for the Thumb-2 decoder and interpreter. The encodings were produced with llvm-mc
// (`--triple=thumbv7`); each case lists the assembly it stands for.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "thumb.h"

#define CODE_ADDR 0x100
#define MEM_SIZE 0x10000

static int failures, checks;

#define CHECK(cond, ...)                                                                           \
    do {                                                                                           \
        checks++;                                                                                  \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            printf("FAIL: " __VA_ARGS__);                                                          \
            printf("\n");                                                                          \
        }                                                                                          \
    } while (0)

// ---- decoder ---------------------------------------------------------------------------------

typedef struct {
    const char *text;
    uint16_t hw1, hw2;
    thumb_insn want; // fields left zero are not compared, except op and len
    uint32_t mask;   // which of rd rn rm rs imm s o2 shamt cond to compare, see below
} decode_case;

enum { C_RD = 1, C_RN = 2, C_RM = 4, C_RS = 8, C_IMM = 16, C_S = 32, C_O2 = 64, C_SH = 128, C_COND = 256, C_LIST = 512, C_MEM = 1024 };

#define D(text, hw1, hw2, mask, ...) { text, hw1, hw2, { __VA_ARGS__ }, mask }

static const decode_case decode_cases[] = {
    D("adds r0, r1, r2", 0x1888, 0, C_RD | C_RN | C_RM | C_S | C_O2,
      .op = T_ADD, .len = 2, .rd = 0, .rn = 1, .rm = 2, .s = S_OUTSIDE_IT, .o2 = O2_REG),
    D("movs r3, #200", 0x23c8, 0, C_RD | C_IMM | C_S | C_O2,
      .op = T_MOV, .len = 2, .rd = 3, .imm = 200, .s = S_OUTSIDE_IT, .o2 = O2_IMM),
    D("cmp r0, #5", 0x2805, 0, C_RN | C_IMM | C_S, .op = T_CMP, .len = 2, .rn = 0, .imm = 5, .s = S_YES),
    D("lsrs r0, r1, #32", 0x0808, 0, C_RD | C_RM | C_SH,
      .op = T_MOV, .len = 2, .rd = 0, .rm = 1, .sh = SH_LSR, .shamt = 32),
    D("rors r0, r1", 0x41c8, 0, C_RD | C_RM | C_RS | C_O2,
      .op = T_MOV, .len = 2, .rd = 0, .rm = 0, .rs = 1, .o2 = O2_RSR),
    D("rsbs r0, r1, #0", 0x4248, 0, C_RD | C_RN | C_IMM, .op = T_RSB, .len = 2, .rd = 0, .rn = 1, .imm = 0),
    D("mov r8, r1", 0x4688, 0, C_RD | C_RM | C_S, .op = T_MOV, .len = 2, .rd = 8, .rm = 1, .s = S_NO),
    D("bx lr", 0x4770, 0, C_RM, .op = T_BX, .len = 2, .rm = 14),
    D("blx r0", 0x4780, 0, C_RM, .op = T_BLX, .len = 2, .rm = 0),
    D("ldr r0, [pc, #4]", 0x4801, 0, C_RD | C_RN | C_IMM, .op = T_LDR, .len = 2, .rd = 0, .rn = 15, .imm = 4),
    D("ldrsb r0, [r1, r2]", 0x5688, 0, C_RD | C_RN | C_RM, .op = T_LDRSB, .len = 2, .rd = 0, .rn = 1, .rm = 2),
    D("strh r0, [r1, #2]", 0x8048, 0, C_RD | C_RN | C_IMM, .op = T_STRH, .len = 2, .rd = 0, .rn = 1, .imm = 2),
    D("add r0, sp, #8", 0xa802, 0, C_RD | C_RN | C_IMM | C_S, .op = T_ADD, .len = 2, .rd = 0, .rn = 13, .imm = 8, .s = S_NO),
    D("sub sp, #16", 0xb084, 0, C_RD | C_IMM, .op = T_SUB, .len = 2, .rd = 13, .imm = 16),
    D("push {r4, lr}", 0xb510, 0, C_RN | C_LIST, .op = T_STM, .len = 2, .rn = 13, .list = 0x4010),
    D("pop {r4, pc}", 0xbd10, 0, C_RN | C_LIST, .op = T_LDM, .len = 2, .rn = 13, .list = 0x8010),
    D("cbnz r0, #8", 0xb920, 0, C_RN | C_IMM, .op = T_CBNZ, .len = 2, .rn = 0, .imm = 8),
    D("ite eq", 0xbf0c, 0, C_LIST, .op = T_IT, .len = 2, .list = 0x0c),
    D("nop", 0xbf00, 0, 0, .op = T_NOP, .len = 2),
    D("ldm r0!, {r1, r2}", 0xc806, 0, C_RN | C_LIST, .op = T_LDM, .len = 2, .rn = 0, .list = 6),
    D("bne #-4", 0xd1fe, 0, C_COND | C_IMM, .op = T_B, .len = 2, .cond = 1, .imm = (uint32_t)-4),
    D("svc #5", 0xdf05, 0, C_IMM, .op = T_SVC, .len = 2, .imm = 5),
    D("udf #250", 0xdefa, 0, C_IMM, .op = T_UDF, .len = 2, .imm = 250),
    D("b #-8", 0xe7fc, 0, C_COND | C_IMM, .op = T_B, .len = 2, .cond = 14, .imm = (uint32_t)-8),
    D("movw r0, #0x1234", 0xf241, 0x2034, C_RD | C_IMM, .op = T_MOV, .len = 4, .rd = 0, .imm = 0x1234),
    D("movt r0, #0xabcd", 0xf6ca, 0x30cd, C_RD | C_IMM, .op = T_MOVT, .len = 4, .rd = 0, .imm = 0xabcd),
    D("mov.w r0, #0xab00ab", 0xf04f, 0x10ab, C_RD | C_IMM | C_S, .op = T_MOV, .len = 4, .rd = 0, .imm = 0x00ab00ab, .s = S_NO),
    D("orrs.w r0, r1, #0xff000000", 0xf051, 0x407f, C_RD | C_RN | C_IMM | C_S,
      .op = T_ORR, .len = 4, .rd = 0, .rn = 1, .imm = 0xff000000, .s = S_YES),
    D("cmp.w r0, #0x100", 0xf5b0, 0x7f80, C_RN | C_IMM, .op = T_CMP, .len = 4, .rn = 0, .imm = 0x100),
    D("tst.w r0, #0x80000000", 0xf010, 0x4f00, C_RN | C_IMM, .op = T_TST, .len = 4, .rn = 0, .imm = 0x80000000),
    D("add.w r0, r1, r2, lsl #2", 0xeb01, 0x0082, C_RD | C_RN | C_RM | C_SH | C_S,
      .op = T_ADD, .len = 4, .rd = 0, .rn = 1, .rm = 2, .sh = SH_LSL, .shamt = 2, .s = S_NO),
    D("rrx r0, r1", 0xea4f, 0x0031, C_RD | C_RM | C_SH, .op = T_MOV, .len = 4, .rd = 0, .rm = 1, .sh = SH_RRX),
    D("teq r0, r1", 0xea90, 0x0f01, C_RN | C_RM, .op = T_TEQ, .len = 4, .rn = 0, .rm = 1),
    D("lsl.w r0, r1, r2", 0xfa01, 0xf002, C_RD | C_RM | C_RS | C_O2,
      .op = T_MOV, .len = 4, .rd = 0, .rm = 1, .rs = 2, .o2 = O2_RSR),
    D("ubfx r0, r1, #4, #8", 0xf3c1, 0x1007, C_RD | C_RN | C_IMM | C_SH, .op = T_UBFX, .len = 4, .rd = 0, .rn = 1, .imm = 4, .shamt = 8),
    D("bfc r0, #4, #8", 0xf36f, 0x100b, C_RD | C_IMM | C_SH, .op = T_BFC, .len = 4, .rd = 0, .imm = 4, .shamt = 8),
    D("clz r0, r1", 0xfab1, 0xf081, C_RD | C_RM, .op = T_CLZ, .len = 4, .rd = 0, .rm = 1),
    D("umull r0, r1, r2, r3", 0xfba2, 0x0103, C_RD | C_RN | C_RM | C_RS, .op = T_UMULL, .len = 4, .rd = 1, .rn = 2, .rm = 3, .rs = 0),
    D("udiv r0, r1, r2", 0xfbb1, 0xf0f2, C_RD | C_RN | C_RM, .op = T_UDIV, .len = 4, .rd = 0, .rn = 1, .rm = 2),
    D("ldr.w r0, [r1, #2048]", 0xf8d1, 0x0800, C_RD | C_RN | C_IMM, .op = T_LDR, .len = 4, .rd = 0, .rn = 1, .imm = 2048),
    D("ldr r0, [r1], #4", 0xf851, 0x0b04, C_RD | C_RN | C_IMM | C_MEM,
      .op = T_LDR, .len = 4, .rd = 0, .rn = 1, .imm = 4, .idx = 0, .add = 1, .wb = 1),
    D("ldr r0, [r1, #-4]", 0xf851, 0x0c04, C_RD | C_RN | C_IMM | C_MEM, .op = T_LDR, .len = 4, .rd = 0, .rn = 1, .imm = 4, .idx = 1, .add = 0),
    D("ldr.w r0, [r1, r2, lsl #2]", 0xf851, 0x0022, C_RD | C_RN | C_RM | C_SH,
      .op = T_LDR, .len = 4, .rd = 0, .rn = 1, .rm = 2, .shamt = 2),
    D("ldrd r0, r1, [r2]", 0xe9d2, 0x0100, C_RD | C_RN | C_RS, .op = T_LDRD, .len = 4, .rd = 0, .rs = 1, .rn = 2),
    D("ldrex r0, [r1]", 0xe851, 0x0f00, C_RD | C_RN, .op = T_LDREX, .len = 4, .rd = 0, .rn = 1),
    D("strex r2, r3, [r1]", 0xe841, 0x3200, C_RD | C_RN | C_RM, .op = T_STREX, .len = 4, .rd = 2, .rn = 1, .rm = 3),
    D("tbb [pc, r0]", 0xe8df, 0xf000, C_RN | C_RM, .op = T_TBB, .len = 4, .rn = 15, .rm = 0),
    D("push.w {r4, r5}", 0xe92d, 0x0030, C_RN | C_LIST, .op = T_STM, .len = 4, .rn = 13, .list = 0x30),
    D("b.w #1000", 0xf000, 0xb9f4, C_COND | C_IMM, .op = T_B, .len = 4, .cond = 14, .imm = 1000),
    D("b.w #-1000", 0xf7ff, 0xbe0c, C_COND | C_IMM, .op = T_B, .len = 4, .cond = 14, .imm = (uint32_t)-1000),
    D("bne.w #1000", 0xf040, 0x81f4, C_COND | C_IMM, .op = T_B, .len = 4, .cond = 1, .imm = 1000),
    D("bl #0x100", 0xf000, 0xf880, C_IMM, .op = T_BL, .len = 4, .imm = 0x100),
    D("bl #-0x100", 0xf7ff, 0xff80, C_IMM, .op = T_BL, .len = 4, .imm = (uint32_t)-0x100),
    D("nop.w", 0xf3af, 0x8000, 0, .op = T_NOP, .len = 4),
    D("dmb ish", 0xf3bf, 0x8f5b, 0, .op = T_NOP, .len = 4),
    D("mrs r4, apsr", 0xf3ef, 0x8400, C_RD, .op = T_MRS, .len = 4, .rd = 4),
    D("vld1.8 {d0-d3}, [r1]!", 0xf921, 0x020d, C_IMM, .op = T_VLD1, .len = 4, .imm = 0, .rn = 1, .rm = 13, .rs = 4),
    D("clrex", 0xf3bf, 0x8f2f, 0, .op = T_CLREX, .len = 4),
    D("mrc p15, 0, r0, c13, c0, 2", 0xee1d, 0x0f50, C_RD | C_IMM, .op = T_MRC, .len = 4, .rd = 0, .imm = 0x0d20),
    D("vmrs r3, fpscr", 0xeef1, 0x3a10, C_RD | C_IMM, .op = T_VMRS, .len = 4, .rd = 3, .imm = 1),
    D("vmsr fpscr, r2", 0xeee1, 0x2a10, C_RD | C_IMM, .op = T_VMSR, .len = 4, .rd = 2, .imm = 1),
    D("vfma.f32 s0, s1, s2", 0xeea0, 0x0a81, 0, .op = T_UNSUPPORTED, .len = 4),
    D("vpush {d0-d7}", 0xed2d, 0x0b10, C_RD | C_RN | C_IMM, .op = T_VSTM, .len = 4, .rd = 0, .rn = 13, .imm = 0x40),
    D("vadd.f32 s0, s1, s2", 0xee30, 0x0a81, C_RD | C_RN | C_RM, .op = T_VFP, .len = 4, .rd = 0, .rn = 1, .rm = 2),
    D("mrs r0, apsr", 0xf3ef, 0x8000, C_RD, .op = T_MRS, .len = 4, .rd = 0),
    D("msr apsr_nzcvq, r1", 0xf381, 0x8800, C_RN | C_IMM, .op = T_MSR, .len = 4, .rn = 1, .imm = 2),
    D("ssat r0, #8, r1", 0xf301, 0x0007, C_RD | C_RN, .op = T_SSAT, .len = 4, .rd = 0, .rn = 1),
    D("uqsub16 r2, r3, r2", 0xfad3, 0xf252, C_RD | C_RN | C_RM, .op = T_PAR, .len = 4, .rd = 2, .rn = 3, .rm = 2),
};

static void test_decoder(void)
{
    for (size_t i = 0; i < sizeof decode_cases / sizeof decode_cases[0]; i++) {
        const decode_case *t = &decode_cases[i];
        thumb_insn d;

        thumb_decode(t->hw1, t->hw2, &d);
        CHECK(d.op == t->want.op, "%s: op %d, want %d", t->text, d.op, t->want.op);
        CHECK(d.len == t->want.len, "%s: len %d, want %d", t->text, d.len, t->want.len);
        CHECK(thumb_is_wide(t->hw1) == (t->want.len == 4), "%s: wide", t->text);
        if (t->mask & C_RD) CHECK(d.rd == t->want.rd, "%s: rd %d, want %d", t->text, d.rd, t->want.rd);
        if (t->mask & C_RN) CHECK(d.rn == t->want.rn, "%s: rn %d, want %d", t->text, d.rn, t->want.rn);
        if (t->mask & C_RM) CHECK(d.rm == t->want.rm, "%s: rm %d, want %d", t->text, d.rm, t->want.rm);
        if (t->mask & C_RS) CHECK(d.rs == t->want.rs, "%s: rs %d, want %d", t->text, d.rs, t->want.rs);
        if (t->mask & C_IMM) CHECK(d.imm == t->want.imm, "%s: imm 0x%x, want 0x%x", t->text, d.imm, t->want.imm);
        if (t->mask & C_S) CHECK(d.s == t->want.s, "%s: s %d, want %d", t->text, d.s, t->want.s);
        if (t->mask & C_O2) CHECK(d.o2 == t->want.o2, "%s: o2 %d, want %d", t->text, d.o2, t->want.o2);
        if (t->mask & C_SH) {
            CHECK(d.sh == t->want.sh, "%s: shift type %d, want %d", t->text, d.sh, t->want.sh);
            CHECK(d.shamt == t->want.shamt, "%s: shift amount %d, want %d", t->text, d.shamt, t->want.shamt);
        }
        if (t->mask & C_COND) CHECK(d.cond == t->want.cond, "%s: cond %d, want %d", t->text, d.cond, t->want.cond);
        if (t->mask & C_LIST) CHECK(d.list == t->want.list, "%s: list 0x%x, want 0x%x", t->text, d.list, t->want.list);
        if (t->mask & C_MEM) {
            CHECK(d.idx == t->want.idx && d.add == t->want.add && d.wb == t->want.wb,
                  "%s: idx/add/wb %d/%d/%d, want %d/%d/%d", t->text, d.idx, d.add, d.wb, t->want.idx, t->want.add, t->want.wb);
        }
    }
}

// Every 16-bit pattern and a sweep of 32-bit patterns decode without leaving invalid fields.
static void test_decoder_sweep(void)
{
    uint32_t seed = 12345;

    for (uint32_t v = 0; v < 0x10000; v++) {
        thumb_insn d;
        thumb_decode((uint16_t)v, 0, &d);
        if (thumb_is_wide((uint16_t)v)) continue;
        CHECK(d.len == 2 && d.op < T_OP_COUNT && d.rd < 16 && d.rn < 16 && d.rm < 16 && d.rs < 16, "sweep16 0x%04x", v);
    }
    for (int i = 0; i < 2000000; i++) {
        thumb_insn d;
        seed = seed * 1664525u + 1013904223u;
        uint16_t hw1 = (uint16_t)(0xe800 | (seed >> 16 & 0x1fff)), hw2 = (uint16_t)(seed * 2654435761u >> 16);
        thumb_decode(hw1, hw2, &d);
        unsigned lim = (d.op >= T_VLDR && d.op <= T_VFP) ? 32 : 16; // VFP register fields are flat indices 0..31

        if (!(d.len == 4 && d.op < T_OP_COUNT && d.rd < lim && d.rn < lim && d.rm < lim && d.rs < lim)) {
            CHECK(0, "sweep32 0x%04x 0x%04x", hw1, hw2);
            break;
        }
    }
    checks++;
}

// ---- executor --------------------------------------------------------------------------------

typedef struct { uint8_t r; uint32_t v; } regval; // r is the register number + 1, 0 ends the list
typedef struct { uint32_t a, v; } memval;

typedef struct {
    const char *text;
    uint16_t code[8];
    int ncode, steps;
    regval in[6];
    const char *flags_in;
    regval out[6];
    const char *flags_out;
    memval mem_in[3], mem_out[3];
    thumb_step step;
    uint32_t svc, fault;
} exec_case;

static const exec_case exec_cases[] = {
  { "adds r0, r1, r2", .code = {0x1888}, .ncode = 1, .steps = 1, .in = {{2, 0x5}, {3, 0x7}}, .out = {{1, 0xc}}, .flags_out = "", },
  { "adds r0, r1, r2", .code = {0x1888}, .ncode = 1, .steps = 1, .in = {{2, 0x7fffffff}, {3, 0x1}}, .out = {{1, 0x80000000}}, .flags_out = "NV", },
  { "adds r0, r1, r2", .code = {0x1888}, .ncode = 1, .steps = 1, .in = {{2, 0xffffffff}, {3, 0x1}}, .out = {{1, 0x0}}, .flags_out = "ZC", },
  { "subs r0, r1, r2", .code = {0x1a88}, .ncode = 1, .steps = 1, .in = {{2, 0x5}, {3, 0x7}}, .out = {{1, 0xfffffffe}}, .flags_out = "N", },
  { "subs r0, r1, r2", .code = {0x1a88}, .ncode = 1, .steps = 1, .in = {{2, 0x9}, {3, 0x9}}, .out = {{1, 0x0}}, .flags_out = "ZC", },
  { "subs r0, r1, #3", .code = {0x1ec8}, .ncode = 1, .steps = 1, .in = {{2, 0x2}}, .out = {{1, 0xffffffff}}, .flags_out = "N", },
  { "cmp r0, #5", .code = {0x2805}, .ncode = 1, .steps = 1, .in = {{1, 0x5}}, .flags_out = "ZC", },
  { "cmp r0, r1", .code = {0x4288}, .ncode = 1, .steps = 1, .in = {{1, 0x80000000}, {2, 0x1}}, .flags_out = "CV", },
  { "cmn r0, r1", .code = {0x42c8}, .ncode = 1, .steps = 1, .in = {{1, 0xffffffff}, {2, 0x1}}, .flags_out = "ZC", },
  { "tst r0, r1", .code = {0x4208}, .ncode = 1, .steps = 1, .in = {{1, 0xf0}, {2, 0xf}}, .flags_out = "Z", },
  { "movs r0, #0", .code = {0x2000}, .ncode = 1, .steps = 1, .in = {{1, 0x9}}, .flags_in = "C", .out = {{1, 0x0}}, .flags_out = "ZC", },
  { "mov r8, r1", .code = {0x4688}, .ncode = 1, .steps = 1, .in = {{2, 0x4d}}, .out = {{9, 0x4d}}, .flags_out = "", },
  { "add r8, r1", .code = {0x4488}, .ncode = 1, .steps = 1, .in = {{2, 0x2}, {9, 0x1}}, .out = {{9, 0x3}}, .flags_out = "", },
  { "lsls r0, r1, #1", .code = {0x0048}, .ncode = 1, .steps = 1, .in = {{2, 0x80000001}}, .out = {{1, 0x2}}, .flags_out = "C", },
  { "lsrs r0, r1, #32", .code = {0x0808}, .ncode = 1, .steps = 1, .in = {{2, 0x80000000}}, .out = {{1, 0x0}}, .flags_out = "ZC", },
  { "asrs r0, r1, #4", .code = {0x1108}, .ncode = 1, .steps = 1, .in = {{2, 0x80000000}}, .out = {{1, 0xf8000000}}, .flags_out = "N", },
  { "rors r0, r1", .code = {0x41c8}, .ncode = 1, .steps = 1, .in = {{1, 0x80000001}, {2, 0x1}}, .out = {{1, 0xc0000000}}, .flags_out = "NC", },
  { "lsls r0, r1", .code = {0x4088}, .ncode = 1, .steps = 1, .in = {{1, 0x1}, {2, 0x28}}, .out = {{1, 0x0}}, .flags_out = "Z", },
  { "adcs r0, r1", .code = {0x4148}, .ncode = 1, .steps = 1, .in = {{1, 0x1}, {2, 0x2}}, .flags_in = "C", .out = {{1, 0x4}}, .flags_out = "", },
  { "sbcs r0, r1", .code = {0x4188}, .ncode = 1, .steps = 1, .in = {{1, 0x5}, {2, 0x2}}, .out = {{1, 0x2}}, .flags_out = "C", },
  { "rsbs r0, r1, #0", .code = {0x4248}, .ncode = 1, .steps = 1, .in = {{2, 0x5}}, .out = {{1, 0xfffffffb}}, .flags_out = "N", },
  { "muls r0, r1, r0", .code = {0x4348}, .ncode = 1, .steps = 1, .in = {{1, 0x6}, {2, 0x7}}, .out = {{1, 0x2a}}, .flags_out = "", },
  { "mvns r0, r1", .code = {0x43c8}, .ncode = 1, .steps = 1, .in = {{2, 0x0}}, .out = {{1, 0xffffffff}}, .flags_out = "N", },
  { "ands r0, r1", .code = {0x4008}, .ncode = 1, .steps = 1, .in = {{1, 0xff}, {2, 0x3c}}, .out = {{1, 0x3c}}, .flags_out = "", },
  { "eors r0, r1", .code = {0x4048}, .ncode = 1, .steps = 1, .in = {{1, 0xff}, {2, 0xf}}, .out = {{1, 0xf0}}, .flags_out = "", },
  { "orrs r0, r1", .code = {0x4308}, .ncode = 1, .steps = 1, .in = {{1, 0xf0}, {2, 0xf}}, .out = {{1, 0xff}}, .flags_out = "", },
  { "bics r0, r1", .code = {0x4388}, .ncode = 1, .steps = 1, .in = {{1, 0xff}, {2, 0xf}}, .out = {{1, 0xf0}}, .flags_out = "", },
  { "sxtb r0, r1", .code = {0xb248}, .ncode = 1, .steps = 1, .in = {{2, 0x1280}}, .out = {{1, 0xffffff80}}, .flags_out = "", },
  { "uxth r0, r1", .code = {0xb288}, .ncode = 1, .steps = 1, .in = {{2, 0x12345678}}, .out = {{1, 0x5678}}, .flags_out = "", },
  { "sxth r0, r1", .code = {0xb208}, .ncode = 1, .steps = 1, .in = {{2, 0x8000}}, .out = {{1, 0xffff8000}}, .flags_out = "", },
  { "add r0, sp, #8", .code = {0xa802}, .ncode = 1, .steps = 1, .in = {{14, 0x2000}}, .out = {{1, 0x2008}}, .flags_out = "", },
  { "sub sp, #16", .code = {0xb084}, .ncode = 1, .steps = 1, .in = {{14, 0x2000}}, .out = {{14, 0x1ff0}}, .flags_out = "", },
  { "movw r0, #0x1234", .code = {0xf241, 0x2034}, .ncode = 2, .steps = 1, .out = {{1, 0x1234}}, .flags_out = "", },
  { "movt r0, #0xabcd", .code = {0xf6ca, 0x30cd}, .ncode = 2, .steps = 1, .in = {{1, 0x1234}}, .out = {{1, 0xabcd1234}}, .flags_out = "", },
  { "mov.w r0, #0xab00ab", .code = {0xf04f, 0x10ab}, .ncode = 2, .steps = 1, .out = {{1, 0xab00ab}}, .flags_out = "", },
  { "mov.w r0, #0xab00ab00", .code = {0xf04f, 0x20ab}, .ncode = 2, .steps = 1, .out = {{1, 0xab00ab00}}, .flags_out = "", },
  { "mov.w r0, #0xabababab", .code = {0xf04f, 0x30ab}, .ncode = 2, .steps = 1, .out = {{1, 0xabababab}}, .flags_out = "", },
  { "orrs.w r0, r1, #0xff000000", .code = {0xf051, 0x407f}, .ncode = 2, .steps = 1, .in = {{2, 0x1}}, .out = {{1, 0xff000001}}, .flags_out = "NC", },
  { "mvn r0, #0", .code = {0xf06f, 0x0000}, .ncode = 2, .steps = 1, .out = {{1, 0xffffffff}}, .flags_out = "", },
  { "add.w r0, r1, r2, lsl #2", .code = {0xeb01, 0x0082}, .ncode = 2, .steps = 1, .in = {{2, 0x1}, {3, 0x3}}, .out = {{1, 0xd}}, .flags_out = "", },
  { "sub.w r0, r1, r2, asr #1", .code = {0xeba1, 0x0062}, .ncode = 2, .steps = 1, .in = {{2, 0xa}, {3, 0x8}}, .out = {{1, 0x6}}, .flags_out = "", },
  { "addw r0, r1, #4095", .code = {0xf601, 0x70ff}, .ncode = 2, .steps = 1, .in = {{2, 0x1}}, .out = {{1, 0x1000}}, .flags_out = "", },
  { "subw r0, r1, #1", .code = {0xf2a1, 0x0001}, .ncode = 2, .steps = 1, .in = {{2, 0x0}}, .out = {{1, 0xffffffff}}, .flags_out = "", },
  { "subs.w r0, r1, #1", .code = {0xf1b1, 0x0001}, .ncode = 2, .steps = 1, .in = {{2, 0x1}}, .out = {{1, 0x0}}, .flags_out = "ZC", },
  { "rsb.w r0, r1, #100", .code = {0xf1c1, 0x0064}, .ncode = 2, .steps = 1, .in = {{2, 0x1}}, .out = {{1, 0x63}}, .flags_out = "", },
  { "orn r0, r1, r2", .code = {0xea61, 0x0002}, .ncode = 2, .steps = 1, .in = {{2, 0xf0}, {3, 0xffffff0f}}, .out = {{1, 0xf0}}, .flags_out = "", },
  { "eors.w r0, r1, r2, lsl #1", .code = {0xea91, 0x0042}, .ncode = 2, .steps = 1, .in = {{2, 0x3}, {3, 0x1}}, .out = {{1, 0x1}}, .flags_out = "", },
  { "teq r0, r1", .code = {0xea90, 0x0f01}, .ncode = 2, .steps = 1, .in = {{1, 0x5}, {2, 0x5}}, .flags_out = "Z", },
  { "cmp.w r0, #0x100", .code = {0xf5b0, 0x7f80}, .ncode = 2, .steps = 1, .in = {{1, 0x100}}, .flags_out = "ZC", },
  { "cmn.w r0, #1", .code = {0xf110, 0x0f01}, .ncode = 2, .steps = 1, .in = {{1, 0xffffffff}}, .flags_out = "ZC", },
  { "tst.w r0, #0x80000000", .code = {0xf010, 0x4f00}, .ncode = 2, .steps = 1, .in = {{1, 0x80000000}}, .flags_out = "NC", },
  { "rrx r0, r1", .code = {0xea4f, 0x0031}, .ncode = 2, .steps = 1, .in = {{2, 0x3}}, .flags_in = "C", .out = {{1, 0x80000001}}, .flags_out = "C", },
  { "lsl.w r0, r1, r2", .code = {0xfa01, 0xf002}, .ncode = 2, .steps = 1, .in = {{2, 0x1}, {3, 0x1f}}, .out = {{1, 0x80000000}}, .flags_out = "", },
  { "lsrs.w r0, r1, r2", .code = {0xfa31, 0xf002}, .ncode = 2, .steps = 1, .in = {{2, 0x80000000}, {3, 0x20}}, .out = {{1, 0x0}}, .flags_out = "ZC", },
  { "asr.w r0, r1, r2", .code = {0xfa41, 0xf002}, .ncode = 2, .steps = 1, .in = {{2, 0x80000000}, {3, 0x64}}, .out = {{1, 0xffffffff}}, .flags_out = "", },
  { "ror.w r0, r1, r2", .code = {0xfa61, 0xf002}, .ncode = 2, .steps = 1, .in = {{2, 0x12345678}, {3, 0x8}}, .out = {{1, 0x78123456}}, .flags_out = "", },
  { "ubfx r0, r1, #4, #8", .code = {0xf3c1, 0x1007}, .ncode = 2, .steps = 1, .in = {{2, 0x12345678}}, .out = {{1, 0x67}}, .flags_out = "", },
  { "sbfx r0, r1, #4, #8", .code = {0xf341, 0x1007}, .ncode = 2, .steps = 1, .in = {{2, 0xf80}}, .out = {{1, 0xfffffff8}}, .flags_out = "", },
  { "bfi r0, r1, #8, #4", .code = {0xf361, 0x200b}, .ncode = 2, .steps = 1, .in = {{1, 0xffffffff}, {2, 0x0}}, .out = {{1, 0xfffff0ff}}, .flags_out = "", },
  { "bfc r0, #4, #8", .code = {0xf36f, 0x100b}, .ncode = 2, .steps = 1, .in = {{1, 0xffffffff}}, .out = {{1, 0xfffff00f}}, .flags_out = "", },
  { "clz r0, r1", .code = {0xfab1, 0xf081}, .ncode = 2, .steps = 1, .in = {{2, 0x10000}}, .out = {{1, 0xf}}, .flags_out = "", },
  { "clz r0, r1", .code = {0xfab1, 0xf081}, .ncode = 2, .steps = 1, .in = {{2, 0x0}}, .out = {{1, 0x20}}, .flags_out = "", },
  { "rbit r0, r1", .code = {0xfa91, 0xf0a1}, .ncode = 2, .steps = 1, .in = {{2, 0x1}}, .out = {{1, 0x80000000}}, .flags_out = "", },
  { "rev r0, r1", .code = {0xba08}, .ncode = 1, .steps = 1, .in = {{2, 0x11223344}}, .out = {{1, 0x44332211}}, .flags_out = "", },
  { "rev16 r0, r1", .code = {0xba48}, .ncode = 1, .steps = 1, .in = {{2, 0x11223344}}, .out = {{1, 0x22114433}}, .flags_out = "", },
  { "revsh r0, r1", .code = {0xbac8}, .ncode = 1, .steps = 1, .in = {{2, 0x1280}}, .out = {{1, 0xffff8012}}, .flags_out = "", },
  { "uxtb.w r0, r1, ror #8", .code = {0xfa5f, 0xf091}, .ncode = 2, .steps = 1, .in = {{2, 0x1234}}, .out = {{1, 0x12}}, .flags_out = "", },
  { "uxtab r0, r1, r2", .code = {0xfa51, 0xf082}, .ncode = 2, .steps = 1, .in = {{2, 0xa}, {3, 0x1ff}}, .out = {{1, 0x109}}, .flags_out = "", },
  { "sxth.w r0, r1", .code = {0xfa0f, 0xf081}, .ncode = 2, .steps = 1, .in = {{2, 0x12348000}}, .out = {{1, 0xffff8000}}, .flags_out = "", },
  { "uxtb16 r0, r1", .code = {0xfa3f, 0xf081}, .ncode = 2, .steps = 1, .in = {{2, 0x11223344}}, .out = {{1, 0x220044}}, .flags_out = "", },
  { "sxtb16 r0, r1", .code = {0xfa2f, 0xf081}, .ncode = 2, .steps = 1, .in = {{2, 0xff0080}}, .out = {{1, 0xffffff80}}, .flags_out = "", },
  { "mul r0, r1, r2", .code = {0xfb01, 0xf002}, .ncode = 2, .steps = 1, .in = {{2, 0x10001}, {3, 0x10001}}, .out = {{1, 0x20001}}, .flags_out = "", },
  { "mla r0, r1, r2, r3", .code = {0xfb01, 0x3002}, .ncode = 2, .steps = 1, .in = {{2, 0x3}, {3, 0x4}, {4, 0x5}}, .out = {{1, 0x11}}, .flags_out = "", },
  { "mls r0, r1, r2, r3", .code = {0xfb01, 0x3012}, .ncode = 2, .steps = 1, .in = {{2, 0x3}, {3, 0x4}, {4, 0x14}}, .out = {{1, 0x8}}, .flags_out = "", },
  { "umull r0, r1, r2, r3", .code = {0xfba2, 0x0103}, .ncode = 2, .steps = 1, .in = {{3, 0xffffffff}, {4, 0x2}}, .out = {{1, 0xfffffffe}, {2, 0x1}}, .flags_out = "", },
  { "smull r0, r1, r2, r3", .code = {0xfb82, 0x0103}, .ncode = 2, .steps = 1, .in = {{3, 0xffffffff}, {4, 0x2}}, .out = {{1, 0xfffffffe}, {2, 0xffffffff}}, .flags_out = "", },
  { "umlal r0, r1, r2, r3", .code = {0xfbe2, 0x0103}, .ncode = 2, .steps = 1, .in = {{1, 0xffffffff}, {2, 0x0}, {3, 0x1}, {4, 0x1}}, .out = {{1, 0x0}, {2, 0x1}}, .flags_out = "", },
  { "smlal r0, r1, r2, r3", .code = {0xfbc2, 0x0103}, .ncode = 2, .steps = 1, .in = {{1, 0x5}, {2, 0x0}, {3, 0xfffffffe}, {4, 0x3}}, .out = {{1, 0xffffffff}, {2, 0xffffffff}}, .flags_out = "", },
  { "udiv r0, r1, r2", .code = {0xfbb1, 0xf0f2}, .ncode = 2, .steps = 1, .in = {{2, 0x64}, {3, 0x7}}, .out = {{1, 0xe}}, .flags_out = "", },
  { "sdiv r0, r1, r2", .code = {0xfb91, 0xf0f2}, .ncode = 2, .steps = 1, .in = {{2, 0xffffff9c}, {3, 0x7}}, .out = {{1, 0xfffffff2}}, .flags_out = "", },
  { "udiv r0, r1, r2", .code = {0xfbb1, 0xf0f2}, .ncode = 2, .steps = 1, .in = {{2, 0x64}, {3, 0x0}}, .out = {{1, 0x0}}, .flags_out = "", },
  { "sdiv r0, r1, r2", .code = {0xfb91, 0xf0f2}, .ncode = 2, .steps = 1, .in = {{2, 0x80000000}, {3, 0xffffffff}}, .out = {{1, 0x80000000}}, .flags_out = "", },
  { "ldr r0, [r1, #4]", .code = {0x6848}, .ncode = 1, .steps = 1, .in = {{2, 0x1000}}, .out = {{1, 0xdeadbeef}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldrb r0, [r1]", .code = {0x7808}, .ncode = 1, .steps = 1, .in = {{2, 0x1000}}, .out = {{1, 0x80}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldrh r0, [r1]", .code = {0x8808}, .ncode = 1, .steps = 1, .in = {{2, 0x1000}}, .out = {{1, 0xff80}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldrsb r0, [r1, r2]", .code = {0x5688}, .ncode = 1, .steps = 1, .in = {{2, 0x1000}, {3, 0x0}}, .out = {{1, 0xffffff80}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldrsh r0, [r1]", .code = {0xf9b1, 0x0000}, .ncode = 2, .steps = 1, .in = {{2, 0x1000}}, .out = {{1, 0xffffff80}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldrsb.w r0, [r1, #1]", .code = {0xf991, 0x0001}, .ncode = 2, .steps = 1, .in = {{2, 0x1000}}, .out = {{1, 0xffffffff}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldr r0, [r1], #4", .code = {0xf851, 0x0b04}, .ncode = 2, .steps = 1, .in = {{2, 0x1000}}, .out = {{1, 0x3412ff80}, {2, 0x1004}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldr r0, [r1, #4]!", .code = {0xf851, 0x0f04}, .ncode = 2, .steps = 1, .in = {{2, 0x1000}}, .out = {{1, 0xdeadbeef}, {2, 0x1004}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldr r0, [r1, #-4]", .code = {0xf851, 0x0c04}, .ncode = 2, .steps = 1, .in = {{2, 0x1004}}, .out = {{1, 0x3412ff80}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldr.w r0, [r1, r2, lsl #2]", .code = {0xf851, 0x0022}, .ncode = 2, .steps = 1, .in = {{2, 0x1000}, {3, 0x1}}, .out = {{1, 0xdeadbeef}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldr.w r0, [r1, #2048]", .code = {0xf8d1, 0x0800}, .ncode = 2, .steps = 1, .in = {{2, 0x800}}, .out = {{1, 0x3412ff80}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldrd r0, r1, [r2]", .code = {0xe9d2, 0x0100}, .ncode = 2, .steps = 1, .in = {{3, 0x1000}}, .out = {{1, 0x3412ff80}, {2, 0xdeadbeef}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldrd r0, r1, [r2, #-8]!", .code = {0xe972, 0x0102}, .ncode = 2, .steps = 1, .in = {{3, 0x1008}}, .out = {{1, 0x3412ff80}, {2, 0xdeadbeef}, {3, 0x1000}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldr r0, [pc, #4]", .code = {0x4801}, .ncode = 1, .steps = 1, .out = {{1, 0x12345678}}, .flags_out = "", .mem_in = {{0x108, 0x12345678}}, },
  { "ldr.w r0, [pc, #-8]", .code = {0xf85f, 0x0008}, .ncode = 2, .steps = 1, .out = {{1, 0x12345678}}, .flags_out = "", .mem_in = {{0xfc, 0x12345678}}, },
  { "ldr r0, [sp, #8]", .code = {0x9802}, .ncode = 1, .steps = 1, .in = {{14, 0x1000}}, .out = {{1, 0xdeadbeef}}, .flags_out = "", .mem_in = {{0x1008, 0xdeadbeef}}, },
  { "str r0, [r1, #8]", .code = {0x6088}, .ncode = 1, .steps = 1, .in = {{1, 0xcafe}, {2, 0x1000}}, .flags_out = "", .mem_out = {{0x1008, 0xcafe}}, },
  { "strb r0, [r1, #1]", .code = {0x7048}, .ncode = 1, .steps = 1, .in = {{1, 0x1ab}, {2, 0x1000}}, .flags_out = "", .mem_in = {{0x1000, 0xffffffff}}, .mem_out = {{0x1000, 0xffffabff}}, },
  { "strh r0, [r1, #2]", .code = {0x8048}, .ncode = 1, .steps = 1, .in = {{1, 0x11234}, {2, 0x1000}}, .flags_out = "", .mem_in = {{0x1000, 0xffffffff}}, .mem_out = {{0x1000, 0x1234ffff}}, },
  { "str r0, [r1, #-4]!", .code = {0xf841, 0x0d04}, .ncode = 2, .steps = 1, .in = {{1, 0x7}, {2, 0x1004}}, .out = {{2, 0x1000}}, .flags_out = "", .mem_out = {{0x1000, 0x7}}, },
  { "str r0, [r1], #4", .code = {0xf841, 0x0b04}, .ncode = 2, .steps = 1, .in = {{1, 0x7}, {2, 0x1000}}, .out = {{2, 0x1004}}, .flags_out = "", .mem_out = {{0x1000, 0x7}}, },
  { "strd r0, r1, [r2]", .code = {0xe9c2, 0x0100}, .ncode = 2, .steps = 1, .in = {{1, 0x1}, {2, 0x2}, {3, 0x1000}}, .flags_out = "", .mem_out = {{0x1000, 0x1}, {0x1004, 0x2}}, },
  { "ldm r0!, {r1, r2}", .code = {0xc806}, .ncode = 1, .steps = 1, .in = {{1, 0x1000}}, .out = {{1, 0x1008}, {2, 0x3412ff80}, {3, 0xdeadbeef}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldm r0, {r0, r1}", .code = {0xc803}, .ncode = 1, .steps = 1, .in = {{1, 0x1000}}, .out = {{1, 0x3412ff80}, {2, 0xdeadbeef}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "stm r0!, {r1, r2}", .code = {0xc006}, .ncode = 1, .steps = 1, .in = {{1, 0x1000}, {2, 0x1}, {3, 0x2}}, .out = {{1, 0x1008}}, .flags_out = "", .mem_out = {{0x1000, 0x1}, {0x1004, 0x2}}, },
  { "push {r0, r1}", .code = {0xb403}, .ncode = 1, .steps = 1, .in = {{1, 0x1}, {2, 0x2}, {14, 0x2000}}, .out = {{14, 0x1ff8}}, .flags_out = "", .mem_out = {{0x1ff8, 0x1}, {0x1ffc, 0x2}}, },
  { "push {r4, lr}", .code = {0xb510}, .ncode = 1, .steps = 1, .in = {{5, 0x4}, {14, 0x2000}, {15, 0x105}}, .out = {{14, 0x1ff8}}, .flags_out = "", .mem_out = {{0x1ff8, 0x4}, {0x1ffc, 0x105}}, },
  { "pop {r4, pc}", .code = {0xbd10}, .ncode = 1, .steps = 1, .in = {{14, 0x1ff8}}, .out = {{5, 0x4}, {14, 0x2000}, {16, 0x104}}, .flags_out = "", .mem_in = {{0x1ff8, 0x4}, {0x1ffc, 0x105}}, },
  { "pop.w {r4, r5}", .code = {0xe8bd, 0x0030}, .ncode = 2, .steps = 1, .in = {{14, 0x1ff8}}, .out = {{5, 0x4}, {6, 0x5}, {14, 0x2000}}, .flags_out = "", .mem_in = {{0x1ff8, 0x4}, {0x1ffc, 0x5}}, },
  { "stmdb r0!, {r1, r2}", .code = {0xe920, 0x0006}, .ncode = 2, .steps = 1, .in = {{1, 0x1008}, {2, 0x1}, {3, 0x2}}, .out = {{1, 0x1000}}, .flags_out = "", .mem_out = {{0x1000, 0x1}, {0x1004, 0x2}}, },
  { "ldrex r0, [r1]", .code = {0xe851, 0x0f00}, .ncode = 2, .steps = 1, .in = {{2, 0x1000}}, .out = {{1, 0x3412ff80}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldrex r0, [r1]; strex r2, r3, [r1]", .code = {0xe851, 0x0f00, 0xe841, 0x3200}, .ncode = 4, .steps = 2, .in = {{2, 0x1000}, {4, 0x9}}, .out = {{1, 0x3412ff80}, {3, 0x0}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, .mem_out = {{0x1000, 0x9}}, },
  { "strex r2, r3, [r1]", .code = {0xe841, 0x3200}, .ncode = 2, .steps = 1, .in = {{2, 0x1000}, {4, 0x9}}, .out = {{3, 0x1}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, .mem_out = {{0x1000, 0x3412ff80}}, },
  { "ldrex r0, [r1]; clrex; strex r2, r3, [r1]", .code = {0xe851, 0x0f00, 0xf3bf, 0x8f2f, 0xe841, 0x3200}, .ncode = 6, .steps = 3, .in = {{2, 0x1000}, {4, 0x9}}, .out = {{1, 0x3412ff80}, {3, 0x1}}, .flags_out = "", .mem_in = {{0x1000, 0x3412ff80}, {0x1004, 0xdeadbeef}}, },
  { "ldr r0, [r1]", .code = {0x6808}, .ncode = 1, .steps = 1, .in = {{2, 0x20000}}, .flags_out = "", .step = STEP_MEM_FAULT, .fault = 0x20000, },
  { "str r0, [r1, #-4]", .code = {0xf841, 0x0c04}, .ncode = 2, .steps = 1, .in = {{2, 0x0}}, .flags_out = "", .step = STEP_MEM_FAULT, .fault = 0xfffffffc, },
  { "b #8", .code = {0xe004}, .ncode = 1, .steps = 1, .out = {{16, 0x10c}}, .flags_out = "", },
  { "b #-8", .code = {0xe7fc}, .ncode = 1, .steps = 1, .out = {{16, 0xfc}}, .flags_out = "", },
  { "b.w #1000", .code = {0xf000, 0xb9f4}, .ncode = 2, .steps = 1, .out = {{16, 0x4ec}}, .flags_out = "", },
  { "b.w #-1000", .code = {0xf7ff, 0xbe0c}, .ncode = 2, .steps = 1, .out = {{16, 0xfffffd1c}}, .flags_out = "", },
  { "beq #8", .code = {0xd004}, .ncode = 1, .steps = 1, .flags_in = "Z", .out = {{16, 0x10c}}, .flags_out = "Z", },
  { "beq #8", .code = {0xd004}, .ncode = 1, .steps = 1, .out = {{16, 0x102}}, .flags_out = "", },
  { "bne #-4", .code = {0xd1fe}, .ncode = 1, .steps = 1, .out = {{16, 0x100}}, .flags_out = "", },
  { "bhi #8", .code = {0xd804}, .ncode = 1, .steps = 1, .flags_in = "C", .out = {{16, 0x10c}}, .flags_out = "C", },
  { "bhi #8", .code = {0xd804}, .ncode = 1, .steps = 1, .flags_in = "CZ", .out = {{16, 0x102}}, .flags_out = "ZC", },
  { "blt #8", .code = {0xdb04}, .ncode = 1, .steps = 1, .flags_in = "N", .out = {{16, 0x10c}}, .flags_out = "N", },
  { "bge #8", .code = {0xda04}, .ncode = 1, .steps = 1, .flags_in = "NV", .out = {{16, 0x10c}}, .flags_out = "NV", },
  { "ble #8", .code = {0xdd04}, .ncode = 1, .steps = 1, .flags_in = "Z", .out = {{16, 0x10c}}, .flags_out = "Z", },
  { "bne.w #1000", .code = {0xf040, 0x81f4}, .ncode = 2, .steps = 1, .out = {{16, 0x4ec}}, .flags_out = "", },
  { "bl #0x100", .code = {0xf000, 0xf880}, .ncode = 2, .steps = 1, .out = {{15, 0x105}, {16, 0x204}}, .flags_out = "", },
  { "bl #-0x100", .code = {0xf7ff, 0xff80}, .ncode = 2, .steps = 1, .out = {{15, 0x105}, {16, 0x4}}, .flags_out = "", },
  { "bx lr", .code = {0x4770}, .ncode = 1, .steps = 1, .in = {{15, 0x201}}, .out = {{16, 0x200}}, .flags_out = "", },
  { "bx lr", .code = {0x4770}, .ncode = 1, .steps = 1, .in = {{15, 0x200}}, .out = {{16, 0x200}}, .flags_out = "", .step = STEP_ARM_STATE, },
  { "blx r0", .code = {0x4780}, .ncode = 1, .steps = 1, .in = {{1, 0x301}}, .out = {{15, 0x103}, {16, 0x300}}, .flags_out = "", },
  { "cbz r0, #8", .code = {0xb120}, .ncode = 1, .steps = 1, .in = {{1, 0x0}}, .out = {{16, 0x10c}}, .flags_out = "", },
  { "cbz r0, #8", .code = {0xb120}, .ncode = 1, .steps = 1, .in = {{1, 0x1}}, .out = {{1, 0x1}}, .flags_out = "", },
  { "cbnz r0, #8", .code = {0xb920}, .ncode = 1, .steps = 1, .in = {{1, 0x1}}, .out = {{1, 0x1}, {16, 0x10c}}, .flags_out = "", },
  { "tbb [pc, r0]", .code = {0xe8df, 0xf000}, .ncode = 2, .steps = 1, .in = {{1, 0x1}}, .out = {{16, 0x118}}, .flags_out = "", .mem_in = {{0x104, 0xa05}}, },
  { "tbh [pc, r0, lsl #1]", .code = {0xe8df, 0xf010}, .ncode = 2, .steps = 1, .in = {{1, 0x1}}, .out = {{16, 0x144}}, .flags_out = "", .mem_in = {{0x104, 0x200005}}, },
  { "mov pc, r0", .code = {0x4687}, .ncode = 1, .steps = 1, .in = {{1, 0x301}}, .out = {{16, 0x300}}, .flags_out = "", },
  { "svc #5", .code = {0xdf05}, .ncode = 1, .steps = 1, .flags_out = "", .step = STEP_SVC, .svc = 5, },
  { "udf #250", .code = {0xdefa}, .ncode = 1, .steps = 1, .flags_out = "", .step = STEP_UDF, .svc = 250, },
  { "nop; nop.w", .code = {0xbf00, 0xf3af, 0x8000}, .ncode = 3, .steps = 2, .flags_out = "", },
  { "dmb ish", .code = {0xf3bf, 0x8f5b}, .ncode = 2, .steps = 1, .flags_out = "", },
  { "ite eq; moveq r0, #1; movne r0, #2", .code = {0xbf0c, 0x2001, 0x2002}, .ncode = 3, .steps = 3, .flags_in = "Z", .out = {{1, 0x1}}, .flags_out = "Z", },
  { "ite eq; moveq r0, #1; movne r0, #2", .code = {0xbf0c, 0x2001, 0x2002}, .ncode = 3, .steps = 3, .out = {{1, 0x2}}, .flags_out = "", },
  { "it ne; addne r0, r0, #1; add r1, r1, #1", .code = {0xbf18, 0x1c40, 0xf101, 0x0101}, .ncode = 4, .steps = 3, .in = {{1, 0x5}, {2, 0x7}}, .flags_in = "Z", .out = {{2, 0x8}}, .flags_out = "Z", },
  { "itt hi; movhi r0, #1; movhi r1, #2", .code = {0xbf84, 0x2001, 0x2102}, .ncode = 3, .steps = 3, .in = {{1, 0x9}, {2, 0x9}}, .flags_in = "C", .out = {{1, 0x1}, {2, 0x2}}, .flags_out = "C", },
  { "it eq; addeq r0, r0, #1; adds r1, r1, #1", .code = {0xbf08, 0x1c40, 0x1c49}, .ncode = 3, .steps = 3, .in = {{1, 0x1}, {2, 0xffffffff}}, .flags_in = "Z", .out = {{1, 0x2}, {2, 0x0}}, .flags_out = "ZC", },
  { "it ne; movne r0, #7; movs r1, #0", .code = {0xbf18, 0x2007, 0x2100}, .ncode = 3, .steps = 3, .in = {{2, 0x3}}, .flags_in = "Z", .out = {{2, 0x0}}, .flags_out = "Z", },
  { "vfma.f32 s0, s1, s2", .code = {0xeea0, 0x0a81}, .ncode = 2, .steps = 1, .flags_out = "", .step = STEP_UNSUPPORTED, },
  { "mrs r0, apsr", .code = {0xf3ef, 0x8000}, .ncode = 2, .steps = 1, .flags_in = "NC", .out = {{1, 0xa0000000}}, .flags_out = "NC", },
  { "msr apsr_nzcvq, r1", .code = {0xf381, 0x8800}, .ncode = 2, .steps = 1, .in = {{2, 0x50000000}}, .flags_out = "ZV", },
  { "vld1.8 {d0-d1}, [r1]!", .code = {0xf921, 0x0a0d}, .ncode = 2, .steps = 1, .in = {{2, 0x1000}}, .out = {{2, 0x1010}}, .flags_out = "", .mem_in = {{0x1000, 0x11223344}}, },
  { "vld4.8 {d0[0],d1[0],d2[0],d3[0]}, [r1]!; vst4.8 {...}, [r3]!", .code = {0xf9a1, 0x030d, 0xf983, 0x030d}, .ncode = 4, .steps = 2, .in = {{2, 0x1000}, {4, 0x2000}}, .out = {{2, 0x1004}, {4, 0x2004}}, .flags_out = "", .mem_in = {{0x1000, 0x04030201}}, .mem_out = {{0x2000, 0x04030201}}, },
  { "vld1.8 {d0[]}, [r1]; vst1.8 {d0[3]}, [r3]; vld1.16 {d1[2]},[r1]", .code = {0xf9a1, 0x0c0f, 0xf983, 0x006f, 0xf9a1, 0x148f}, .ncode = 6, .steps = 3, .in = {{2, 0x1000}, {4, 0x2000}}, .flags_out = "", .mem_in = {{0x1000, 0x00000007}}, .mem_out = {{0x2000, 0x00000007}}, },
  { "ssat r0, #8, r1", .code = {0xf301, 0x0007}, .ncode = 2, .steps = 1, .in = {{2, 0x100}}, .out = {{1, 0x7f}}, .flags_out = "", },
  { "ssat r0, #8, r1", .code = {0xf301, 0x0007}, .ncode = 2, .steps = 1, .in = {{2, 0xffffff00}}, .out = {{1, 0xffffff80}}, .flags_out = "", },
  { "uqsub16 r2, r3, r2", .code = {0xfad3, 0xf252}, .ncode = 2, .steps = 1, .in = {{3, 0x20000}, {4, 0x10001}}, .out = {{3, 0x1}}, .flags_out = "", },
  { "smulbb r0, r1, r2", .code = {0xfb11, 0xf002}, .ncode = 2, .steps = 1, .in = {{2, 0xffff0003}, {3, 0x5}}, .out = {{1, 0xf}}, .flags_out = "", },
  { "smultt r0, r1, r2", .code = {0xfb11, 0xf032}, .ncode = 2, .steps = 1, .in = {{2, 0xfffe0003}, {3, 0x00030005}}, .out = {{1, 0xfffffffa}}, .flags_out = "", },
};

static const char *flag_string(const thumb_cpu *c)
{
    static char s[5];
    int n = 0;

    if (c->n) s[n++] = 'N';
    if (c->z) s[n++] = 'Z';
    if (c->c) s[n++] = 'C';
    if (c->v) s[n++] = 'V';
    s[n] = 0;
    return s;
}

static void test_exec_case(const exec_case *t, uint8_t *mem)
{
    thumb_cpu c;
    uint32_t want[16];
    thumb_step st = STEP_OK;

    memset(mem, 0, MEM_SIZE);
    memset(&c, 0, sizeof c);
    c.mem = mem;
    c.mem_size = MEM_SIZE;
    c.r[13] = 0x2000;
    c.r[15] = CODE_ADDR;
    for (int i = 0; i < t->ncode; i++) memcpy(mem + CODE_ADDR + 2 * i, &t->code[i], 2);
    for (int i = 0; i < 3 && t->mem_in[i].a; i++) memcpy(mem + t->mem_in[i].a, &t->mem_in[i].v, 4);
    for (int i = 0; i < 6 && t->in[i].r; i++) c.r[t->in[i].r - 1] = t->in[i].v;
    for (const char *f = t->flags_in; f && *f; f++) {
        if (*f == 'N') c.n = 1;
        if (*f == 'Z') c.z = 1;
        if (*f == 'C') c.c = 1;
        if (*f == 'V') c.v = 1;
    }

    memcpy(want, c.r, sizeof want);
    want[15] = (t->step == STEP_OK || t->step == STEP_SVC || t->step == STEP_UDF || t->step == STEP_ARM_STATE) ? CODE_ADDR + 2u * (unsigned)t->ncode
                                                                                        : CODE_ADDR;
    for (int i = 0; i < 6 && t->out[i].r; i++) want[t->out[i].r - 1] = t->out[i].v;

    for (int i = 0; i < t->steps && st == STEP_OK; i++) st = thumb_run_one(&c);
    CHECK(st == t->step, "%s: step result %d, want %d", t->text, st, t->step);
    for (int i = 0; i < 16; i++) CHECK(c.r[i] == want[i], "%s: r%d = 0x%x, want 0x%x", t->text, i, c.r[i], want[i]);
    CHECK(strcmp(flag_string(&c), t->flags_out) == 0, "%s: flags %s, want %s", t->text, flag_string(&c), t->flags_out);
    for (int i = 0; i < 3 && t->mem_out[i].a; i++) {
        uint32_t v;
        memcpy(&v, mem + t->mem_out[i].a, 4);
        CHECK(v == t->mem_out[i].v, "%s: mem[0x%x] = 0x%x, want 0x%x", t->text, t->mem_out[i].a, v, t->mem_out[i].v);
    }
    if (t->step == STEP_SVC || t->step == STEP_UDF) CHECK(c.svc_imm == t->svc, "%s: svc #%u, want #%u", t->text, c.svc_imm, t->svc);
    if (t->step == STEP_MEM_FAULT) CHECK(c.fault_addr == t->fault, "%s: fault 0x%x, want 0x%x", t->text, c.fault_addr, t->fault);
}

static void test_executor(void)
{
    uint8_t *mem = malloc(MEM_SIZE);

    for (size_t i = 0; i < sizeof exec_cases / sizeof exec_cases[0]; i++) test_exec_case(&exec_cases[i], mem);
    free(mem);
}

// Run random instructions on random state: nothing may crash or touch memory outside the guest.
static void test_executor_random(void)
{
    enum { SIZE = 0x4000 };
    uint8_t *mem = malloc(SIZE + 64);
    uint32_t seed = 99;
    thumb_cpu c;

    for (int i = 0; i < 400000; i++) {
        seed = seed * 1664525u + 1013904223u;
        memset(&c, 0, sizeof c);
        c.mem = mem;
        c.mem_size = SIZE;
        for (int k = 0; k < 16; k++) {
            seed = seed * 1664525u + 1013904223u;
            c.r[k] = (seed & 0x300) ? seed : (seed >> 4) & 0x3fff;
        }
        c.r[15] = 0x1000;
        seed = seed * 1664525u + 1013904223u;
        uint32_t w = seed;
        mem[0x1000] = (uint8_t)w; mem[0x1001] = (uint8_t)(w >> 8);
        mem[0x1002] = (uint8_t)(w >> 16); mem[0x1003] = (uint8_t)(w >> 24);
        c.itstate = (i & 7) == 0 ? (uint8_t)(w >> 5) : 0;
        thumb_run_one(&c);
    }
    free(mem);
    checks++;
}

// mcr/mrc p15 on the thread ID registers: TPIDRURW round trips, TPIDRURO is read-only, others are unsupported.
static void test_cp15(void)
{
    static uint8_t mem[MEM_SIZE];
    thumb_cpu c;
    // mcr p15,0,r1,c13,c0,2 ; mrc p15,0,r2,c13,c0,2 ; mrc p15,0,r3,c13,c0,3 ; mcr p15,0,r1,c13,c0,3 ; mrc p15,0,r4,c1,c0,0
    static const uint16_t code[] = { 0xee0d, 0x1f50, 0xee1d, 0x2f50, 0xee1d, 0x3f70, 0xee0d, 0x1f70, 0xee11, 0x4f10 };

    memset(&c, 0, sizeof c);
    memcpy(mem + CODE_ADDR, code, sizeof code);
    c.mem = mem;
    c.mem_size = sizeof mem;
    c.r[15] = CODE_ADDR;
    c.r[1] = 0x7ffde000;
    c.tpidruro = 0x1234;
    CHECK(thumb_run_one(&c) == STEP_OK && c.tpidrurw == 0x7ffde000, "mcr tpidrurw");
    CHECK(thumb_run_one(&c) == STEP_OK && c.r[2] == 0x7ffde000, "mrc tpidrurw");
    CHECK(thumb_run_one(&c) == STEP_OK && c.r[3] == 0x1234, "mrc tpidruro");
    CHECK(thumb_run_one(&c) == STEP_UNSUPPORTED && c.r[15] == CODE_ADDR + 12, "mcr tpidruro is not allowed");
    c.r[15] += 4;
    CHECK(thumb_run_one(&c) == STEP_UNSUPPORTED, "other cp15 registers are unsupported");
}

// VFP: load/store, register transfers and arithmetic. Encodings from llvm-mc --triple=thumbv7 -mattr=+vfp4.
typedef struct { const char *text; uint16_t code[2]; } vfp_insn;

static void s_poke(thumb_cpu *c, unsigned n, uint32_t v) { unsigned sh = 32 * (n & 1); c->d[n >> 1] = (c->d[n >> 1] & ~(0xffffffffull << sh)) | ((uint64_t)v << sh); }
static uint32_t s_peek(const thumb_cpu *c, unsigned n) { return (uint32_t)(c->d[n >> 1] >> (32 * (n & 1))); }
static float fbits(uint32_t b) { float f; memcpy(&f, &b, 4); return f; }
static uint32_t bitsf(float f) { uint32_t b; memcpy(&b, &f, 4); return b; }
static double dbits(uint64_t b) { double f; memcpy(&f, &b, 8); return f; }
static uint64_t bitsd(double f) { uint64_t b; memcpy(&b, &f, 8); return b; }

static void vfp_run(thumb_cpu *c, const vfp_insn *i)
{
    memcpy(c->mem + CODE_ADDR, i->code, 4);
    c->r[15] = CODE_ADDR;
    CHECK(thumb_run_one(c) == STEP_OK && c->r[15] == CODE_ADDR + 4, "%s executes", i->text);
}

static void test_vfp(void)
{
    static uint8_t mem[MEM_SIZE];
    thumb_cpu c;

    memset(&c, 0, sizeof c);
    c.mem = mem;
    c.mem_size = sizeof mem;

    // vpush {d0-d7} then vpop {d0-d7}: round trip through the stack
    for (int i = 0; i < 8; i++) c.d[i] = 0x1111111100000000ull * (i + 1) + i;
    c.r[13] = 0x8000;
    vfp_run(&c, &(vfp_insn){ "vpush {d0-d7}", {0xed2d, 0x0b10} });
    CHECK(c.r[13] == 0x8000 - 64, "vpush moves sp down 64 (%x)", c.r[13]);
    CHECK(memcmp(mem + 0x8000 - 64, &c.d[0], 8) == 0 && memcmp(mem + 0x8000 - 8, &c.d[7], 8) == 0, "vpush stores d0 lowest, d7 highest");
    for (int i = 0; i < 8; i++) c.d[i] = 0;
    vfp_run(&c, &(vfp_insn){ "vpop {d0-d7}", {0xecbd, 0x0b10} });
    CHECK(c.r[13] == 0x8000 && c.d[0] == 0x1111111100000000ull && c.d[7] == 0x8888888800000007ull, "vpop restores d0-d7");

    // vpush {s16-s19}: singles share the D registers
    for (int i = 0; i < 4; i++) s_poke(&c, 16 + i, 0xa0 + i);
    vfp_run(&c, &(vfp_insn){ "vpush {s16-s19}", {0xed2d, 0x8a04} });
    CHECK(c.r[13] == 0x8000 - 16, "vpush singles moves sp down 16");
    {
        uint32_t w[4];

        memcpy(w, mem + 0x8000 - 16, 16);
        CHECK(w[0] == 0xa0 && w[1] == 0xa1 && w[2] == 0xa2 && w[3] == 0xa3, "vpush singles order");
    }
    c.r[13] = 0x8000;

    // vldr d1, [r2, #8]; vstr s3, [r1, #-4]
    c.r[2] = 0x4000;
    memcpy(mem + 0x4008, &(uint64_t){ 0x0123456789abcdefull }, 8);
    vfp_run(&c, &(vfp_insn){ "vldr d1, [r2, #8]", {0xed92, 0x1b02} });
    CHECK(c.d[1] == 0x0123456789abcdefull, "vldr d1");
    c.r[1] = 0x5004;
    s_poke(&c, 3, 0xcafe0001);
    vfp_run(&c, &(vfp_insn){ "vstr s3, [r1, #-4]", {0xed41, 0x1a01} });
    {
        uint32_t w;

        memcpy(&w, mem + 0x5000, 4);
        CHECK(w == 0xcafe0001, "vstr s3 (%x)", w);
    }

    // vldmia r0!, {d2-d4}; vstmdb r1!, {s2-s3}
    c.r[0] = 0x6000;
    for (int i = 0; i < 24; i++) mem[0x6000 + i] = (uint8_t)(i + 1);
    vfp_run(&c, &(vfp_insn){ "vldmia r0!, {d2-d4}", {0xecb0, 0x2b06} });
    CHECK(c.r[0] == 0x6018 && c.d[2] == 0x0807060504030201ull && c.d[4] == 0x1817161514131211ull, "vldmia writes back");
    c.r[1] = 0x7008;
    vfp_run(&c, &(vfp_insn){ "vstmdb r1!, {s2-s3}", {0xed21, 0x1a02} });
    CHECK(c.r[1] == 0x7000, "vstmdb writes back");

    // register transfers
    s_poke(&c, 5, 0x55aa);
    vfp_run(&c, &(vfp_insn){ "vmov r0, s5", {0xee12, 0x0a90} });
    CHECK(c.r[0] == 0x55aa, "vmov r0, s5");
    c.r[1] = 0x1234;
    vfp_run(&c, &(vfp_insn){ "vmov s6, r1", {0xee03, 0x1a10} });
    CHECK((uint32_t)c.d[3] == 0x1234, "vmov s6, r1");
    c.d[3] = 0x1122334455667788ull;
    vfp_run(&c, &(vfp_insn){ "vmov r0, r1, d3", {0xec51, 0x0b13} });
    CHECK(c.r[0] == 0x55667788 && c.r[1] == 0x11223344, "vmov r0, r1, d3");
    c.r[2] = 0xdeadbeef; c.r[3] = 0x01020304;
    vfp_run(&c, &(vfp_insn){ "vmov d4, r2, r3", {0xec43, 0x2b14} });
    CHECK(c.d[4] == 0x01020304deadbeefull, "vmov d4, r2, r3");
    vfp_run(&c, &(vfp_insn){ "vmov r0, r1, s2, s3", {0xec51, 0x0a11} });
    CHECK(c.r[0] == s_peek(&c, 2) && c.r[1] == s_peek(&c, 3), "vmov r0, r1, s2, s3");

    // arithmetic, singles
    c.d[0] = c.d[1] = c.d[2] = 0;
    s_poke(&c, 1, bitsf(1.5f)); s_poke(&c, 2, bitsf(2.25f));
    vfp_run(&c, &(vfp_insn){ "vadd.f32 s0, s1, s2", {0xee30, 0x0a81} });
    CHECK(fbits(s_peek(&c, 0)) == 3.75f, "vadd.f32");
    s_poke(&c, 3, bitsf(0.5f));
    vfp_run(&c, &(vfp_insn){ "vmla.f32 s0, s1, s2", {0xee00, 0x0a81} });
    CHECK(fbits(s_peek(&c, 0)) == 3.75f + 1.5f * 2.25f, "vmla.f32");
    vfp_run(&c, &(vfp_insn){ "vnmls.f32 s0, s1, s2", {0xee10, 0x0a81} });
    CHECK(fbits(s_peek(&c, 0)) == -(3.75f + 1.5f * 2.25f) + 1.5f * 2.25f, "vnmls.f32");
    vfp_run(&c, &(vfp_insn){ "vdiv.f32 s0, s1, s2", {0xee80, 0x0a81} });
    CHECK(fbits(s_peek(&c, 0)) == 1.5f / 2.25f, "vdiv.f32");
    vfp_run(&c, &(vfp_insn){ "vmov.f32 s0, #1.0", {0xeeb7, 0x0a00} });
    CHECK(fbits(s_peek(&c, 0)) == 1.0f, "vmov.f32 #1.0");
    vfp_run(&c, &(vfp_insn){ "vmov.f32 s1, s2", {0xeef0, 0x0a41} });
    CHECK(s_peek(&c, 1) == bitsf(2.25f), "vmov.f32 s1, s2");
    s_poke(&c, 1, bitsf(-2.0f));
    vfp_run(&c, &(vfp_insn){ "vabs.f32 s0, s1", {0xeeb0, 0x0ae0} });
    CHECK(fbits(s_peek(&c, 0)) == 2.0f, "vabs.f32");

    // arithmetic, doubles
    c.d[1] = bitsd(9.0); c.d[2] = bitsd(0.25);
    vfp_run(&c, &(vfp_insn){ "vsub.f64 d0, d1, d2", {0xee31, 0x0b42} });
    CHECK(dbits(c.d[0]) == 8.75, "vsub.f64");
    vfp_run(&c, &(vfp_insn){ "vmul.f64 d0, d1, d2", {0xee21, 0x0b02} });
    CHECK(dbits(c.d[0]) == 2.25, "vmul.f64");
    vfp_run(&c, &(vfp_insn){ "vnmul.f64 d0, d1, d2", {0xee21, 0x0b42} });
    CHECK(dbits(c.d[0]) == -2.25, "vnmul.f64");
    vfp_run(&c, &(vfp_insn){ "vsqrt.f64 d0, d1", {0xeeb1, 0x0bc1} });
    CHECK(dbits(c.d[0]) == 3.0, "vsqrt.f64");
    vfp_run(&c, &(vfp_insn){ "vneg.f64 d0, d1", {0xeeb1, 0x0b41} });
    CHECK(dbits(c.d[0]) == -9.0, "vneg.f64");
    vfp_run(&c, &(vfp_insn){ "vmov.f64 d0, #-2.5", {0xeeb8, 0x0b04} });
    CHECK(dbits(c.d[0]) == -2.5, "vmov.f64 #-2.5");
    vfp_run(&c, &(vfp_insn){ "vmov.f64 d1, d2", {0xeeb0, 0x1b42} });
    CHECK(dbits(c.d[1]) == 0.25, "vmov.f64 d1, d2");

    // compare sets fpscr N Z C V; vmrs APSR_nzcv, fpscr copies them
    s_poke(&c, 0, bitsf(1.0f)); s_poke(&c, 1, bitsf(2.0f));
    vfp_run(&c, &(vfp_insn){ "vcmp.f32 s0, s1", {0xeeb4, 0x0a60} });
    CHECK((c.fpscr >> 28) == 0x8, "vcmp less -> N (%x)", c.fpscr >> 28);
    vfp_run(&c, &(vfp_insn){ "vcmp.f32 s1, s0", {0xeef4, 0x0a40} });
    CHECK((c.fpscr >> 28) == 0x2, "vcmp greater -> C (%x)", c.fpscr >> 28);
    s_poke(&c, 1, bitsf(1.0f));
    vfp_run(&c, &(vfp_insn){ "vcmp.f32 s0, s1", {0xeeb4, 0x0a60} });
    CHECK((c.fpscr >> 28) == 0x6, "vcmp equal -> Z C");
    c.d[0] = bitsd(0.0 / 0.0 * 1.0 + 0.0 * 0.0 / (c.d[7] ? 1.0 : 0.0));
    vfp_run(&c, &(vfp_insn){ "vcmp.f64 d0, #0", {0xeeb5, 0x0b40} });
    CHECK((c.fpscr >> 28) == 0x3, "vcmp with NaN -> C V (%x)", c.fpscr >> 28);

    // conversions
    s_poke(&c, 1, bitsf(2.5f));
    vfp_run(&c, &(vfp_insn){ "vcvt.f64.f32 d0, s1", {0xeeb7, 0x0ae0} });
    CHECK(dbits(c.d[0]) == 2.5, "vcvt.f64.f32");
    c.d[1] = bitsd(-7.75);
    vfp_run(&c, &(vfp_insn){ "vcvt.f32.f64 s0, d1", {0xeeb7, 0x0bc1} });
    CHECK(fbits(s_peek(&c, 0)) == -7.75f, "vcvt.f32.f64");
    s_poke(&c, 1, (uint32_t)-5);
    vfp_run(&c, &(vfp_insn){ "vcvt.f32.s32 s0, s1", {0xeeb8, 0x0ae0} });
    CHECK(fbits(s_peek(&c, 0)) == -5.0f, "vcvt.f32.s32");
    s_poke(&c, 2, 0xfffffffeu);
    vfp_run(&c, &(vfp_insn){ "vcvt.f64.u32 d0, s2", {0xeeb8, 0x0b41} });
    CHECK(dbits(c.d[0]) == 4294967294.0, "vcvt.f64.u32");
    s_poke(&c, 1, bitsf(-2.75f));
    vfp_run(&c, &(vfp_insn){ "vcvt.s32.f32 s0, s1", {0xeebd, 0x0ae0} });
    CHECK((int32_t)s_peek(&c, 0) == -2, "vcvt.s32.f32 truncates");
    vfp_run(&c, &(vfp_insn){ "vcvtr.s32.f32 s0, s1", {0xeebd, 0x0a60} });
    CHECK((int32_t)s_peek(&c, 0) == -3, "vcvtr.s32.f32 rounds to nearest");
    c.d[1] = bitsd(-1.0);
    vfp_run(&c, &(vfp_insn){ "vcvt.u32.f64 s0, d1", {0xeebc, 0x0bc1} });
    CHECK(s_peek(&c, 0) == 0, "vcvt.u32.f64 saturates at 0");
    c.d[1] = bitsd(1e20);
    vfp_run(&c, &(vfp_insn){ "vcvt.u32.f64 s0, d1", {0xeebc, 0x0bc1} });
    CHECK(s_peek(&c, 0) == 0xffffffffu, "vcvt.u32.f64 saturates high");

    // a fault stays a fault
    c.r[2] = MEM_SIZE - 4;
    memcpy(mem + CODE_ADDR, (uint16_t[]){0xed92, 0x1b00}, 4);
    c.r[15] = CODE_ADDR;
    CHECK(thumb_run_one(&c) == STEP_MEM_FAULT && c.fault_addr == MEM_SIZE - 4, "vldr beyond memory faults");
}

// uadd8 sets GE, sel uses it; qadd saturates and sets Q.
static void test_dsp(void)
{
    static uint8_t mem[MEM_SIZE];
    thumb_cpu c;
    // uadd8 r0, r1, r2 ; sel r3, r4, r5 ; qadd r6, r7, r8 (Rd = Rm + Rn, Rm = r7, Rn = r8)
    static const uint16_t code[] = { 0xfa81, 0xf042, 0xfaa4, 0xf385, 0xfa88, 0xf687 };

    memset(&c, 0, sizeof c);
    memcpy(mem + CODE_ADDR, code, sizeof code);
    c.mem = mem;
    c.mem_size = sizeof mem;
    c.r[15] = CODE_ADDR;
    c.r[1] = 0x01ff0280;
    c.r[2] = 0x01010101;
    c.r[4] = 0xaaaaaaaa;
    c.r[5] = 0x55555555;
    c.r[7] = 0x7fffffff;
    c.r[8] = 1;
    CHECK(thumb_run_one(&c) == STEP_OK && c.r[0] == 0x02000381 && c.ge == 4, "uadd8 result %08x ge %x", c.r[0], c.ge);
    CHECK(thumb_run_one(&c) == STEP_OK && c.r[3] == 0x55aa5555, "sel %08x", c.r[3]);
    CHECK(thumb_run_one(&c) == STEP_OK && c.r[6] == 0x7fffffff && c.q == 1, "qadd saturates and sets Q");
}

// ldrexd r6, r7, [r0] ; strexd r2, r4, r5, [r0] ; strexd r3, r4, r5, [r0]
static void test_exclusive_dword(void)
{
    static uint8_t mem[MEM_SIZE];
    thumb_cpu c;
    static const uint16_t code[] = { 0xe8d0, 0x677f, 0xe8c0, 0x4572, 0xe8c0, 0x4573 };
    uint32_t lo, hi;

    memset(&c, 0, sizeof c);
    memcpy(mem + CODE_ADDR, code, sizeof code);
    c.mem = mem;
    c.mem_size = sizeof mem;
    c.r[15] = CODE_ADDR;
    c.r[0] = 0x2000;
    c.r[4] = 0x11111111;
    c.r[5] = 0x22222222;
    memcpy(mem + 0x2000, "\x78\x56\x34\x12\xf0\xde\xbc\x9a", 8);
    CHECK(thumb_run_one(&c) == STEP_OK && c.r[6] == 0x12345678 && c.r[7] == 0x9abcdef0, "ldrexd");
    CHECK(thumb_run_one(&c) == STEP_OK && c.r[2] == 0, "strexd succeeds after ldrexd");
    memcpy(&lo, mem + 0x2000, 4);
    memcpy(&hi, mem + 0x2004, 4);
    CHECK(lo == 0x11111111 && hi == 0x22222222, "strexd stored both words");
    CHECK(thumb_run_one(&c) == STEP_OK && c.r[3] == 1, "strexd fails without a monitor");
}

int main(void)
{
    test_decoder();
    test_decoder_sweep();
    test_executor();
    test_executor_random();
    test_cp15();
    test_vfp();
    test_exclusive_dword();
    test_dsp();
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
