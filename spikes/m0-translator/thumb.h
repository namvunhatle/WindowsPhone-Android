// SPDX-License-Identifier: GPL-3.0-or-later
// Thumb-2 (ARMv7-A, user mode) decoder and interpreter. Integer instructions plus the VFPv3/v4 subset
// listed at T_VLDR below; no NEON arithmetic, ARM state or system instructions. Written from the public ARM Architecture Reference Manual.
#ifndef THUMB_H
#define THUMB_H

#include <stddef.h>
#include <stdint.h>

enum thumb_op {
    // Data processing. Operand 2 is selected by `o2`; compare and test forms write no register.
    T_AND, T_EOR, T_SUB, T_RSB, T_ADD, T_ADC, T_SBC, T_ORR, T_BIC, T_ORN, T_MOV, T_MVN,
    T_TST, T_TEQ, T_CMP, T_CMN,
    T_MOVT, T_UBFX, T_SBFX, T_BFI, T_BFC,
    T_CLZ, T_RBIT, T_REV, T_REV16, T_REVSH,
    T_SXTB, T_SXTH, T_UXTB, T_UXTH, T_SXTB16, T_UXTB16,         // rotate by `imm`; add rn when rn != 15
    T_MUL, T_MLA, T_MLS, T_UMULL, T_SMULL, T_UMLAL, T_SMLAL, T_UDIV, T_SDIV,
    // DSP extension: parallel add/subtract (imm = op << 8 | kind), sel, saturating arithmetic, 16-bit multiplies.
    T_PAR, T_SEL, T_QADD, T_QSUB, T_QDADD, T_QDSUB, T_SSAT, T_USAT,
    T_SMULXY, T_SMULWY, T_SMUAD, T_SMUSD, T_SMMUL, T_SMMLS, T_USAD8, T_SMLALXY,
    // Branches.
    T_B, T_BL, T_BX, T_BLX, T_CBZ, T_CBNZ, T_TBB, T_TBH, T_IT, T_SVC, T_UDF,
    // Memory.
    T_LDR, T_LDRB, T_LDRH, T_LDRSB, T_LDRSH, T_STR, T_STRB, T_STRH, T_LDRD, T_STRD,
    T_LDM, T_STM,
    T_LDREX, T_LDREXB, T_LDREXH, T_STREX, T_STREXB, T_STREXH, T_CLREX, T_LDREXD, T_STREXD,
    T_VLD1, T_VST1,                           // NEON vld1/vst1 multiple registers: imm = first D register, rs = count, rn, rm (13 = write back by size, 15 = none)
    T_VLDL, T_VSTL, T_VLDA,                   // NEON vldN/vstN to one lane, vldN to all lanes: imm = first D, rs = N, sh = log2 element size, shamt = lane, s = register stride, list = D registers (all lanes)
    T_MRS, T_MSR,                             // apsr read/write; msr imm = mask (bit1 nzcvq, bit0 ge)
    T_MRC, T_MCR,                             // coprocessor 15 register transfers; imm = opc1<<12 | crn<<8 | opc2<<4 | crm
    T_VMRS, T_VMSR,                           // VFP system registers: imm = FPSID 0, FPSCR 1, MVFR1 6, MVFR0 7, FPEXC 8; vmrs with rd = 15 copies the flags
    // VFP. Register fields hold a flat index: S0..S31 as 0..31, D0..D31 as 0..31 (sh = 1 for double).
    T_VLDR, T_VSTR,                           // rd = register, rn, imm = byte offset, add = U, sh = double
    T_VLDM, T_VSTM,                           // vldm/vstm/vpush/vpop: rd = first register, list = register count, rn, imm = bytes, idx = P (decrement before), wb, sh = double
    T_VMOVRS,                                 // vmov Rt <-> Sn: rd = Rt, rn = Sn, imm = 1 when Rt is the destination
    T_VMOV2,                                  // vmov Rt, Rt2 <-> Dm or <-> Sm, Sm+1: rd = Rt, rs = Rt2, rm = register, sh = double, imm = 1 when the core registers are the destination
    T_VFP,                                    // data processing: rs = VF_* operation, rd/rn/rm = registers, sh = double, imm = operation argument
    T_NOP,
    T_UNSUPPORTED,                            // valid encoding outside the supported subset
    T_OP_COUNT
};

enum thumb_vf {                                   // T_VFP operations
    VF_MLA, VF_MLS, VF_NMLA, VF_NMLS, VF_MUL, VF_NMUL, VF_ADD, VF_SUB, VF_DIV,
    VF_MOVI,                                      // imm = the 8-bit immediate
    VF_MOV, VF_ABS, VF_NEG, VF_SQRT,
    VF_CMP,                                       // imm bit 0 = compare with zero, bit 1 = vcmpe
    VF_CVT_FF,                                    // single <-> double: sh = 1 narrows (Dm to Sd), sh = 0 widens
    VF_CVT_IF,                                    // integer in Sm to float: imm = 1 signed
    VF_CVT_FI                                     // float to integer in Sd: imm bit 0 = signed, bit 1 = round toward zero
};

enum thumb_o2 { O2_NONE, O2_IMM, O2_REG, O2_RSR };   // none, immediate, register shifted by imm or by register
enum thumb_shift { SH_LSL, SH_LSR, SH_ASR, SH_ROR, SH_RRX };
enum thumb_s { S_NO, S_YES, S_OUTSIDE_IT };          // update flags: never, always, only outside an IT block

typedef struct {
    uint8_t op, len;          // len is 2 or 4 bytes
    uint8_t cond;             // T_B only: condition 0..14, 14 = always
    uint8_t rd, rn, rm, rs;   // rs: ra, RdHi, Rt2 or the register holding a shift amount
    uint8_t o2, sh, shamt, s;
    uint8_t idx, add, wb;     // memory: pre-index, add offset, write back
    int8_t imm_carry;         // modified immediate: carry out (0/1), -1 keeps the carry flag
    uint16_t list;            // register list; IT: firstcond << 4 | mask
    uint32_t imm;
} thumb_insn;

// Decode one instruction. `hw2` is only read when the first halfword starts a 32-bit encoding.
void thumb_decode(uint16_t hw1, uint16_t hw2, thumb_insn *out);
// 1 when the first halfword starts a 32-bit encoding.
static inline int thumb_is_wide(uint16_t hw1) { return (hw1 >> 11) >= 0x1d; }

typedef enum {
    STEP_OK,
    STEP_SVC,          // svc executed, pc already advanced; the host emulates the system call
    STEP_MEM_FAULT,    // access outside guest memory, `fault_addr` is set
    STEP_UNSUPPORTED,  // instruction outside the supported subset (VFP, NEON, system, ...)
    STEP_ARM_STATE,    // branch to an ARM-state address (bit 0 clear)
    STEP_BKPT,
    STEP_UDF           // 16-bit udf executed, pc already advanced, `svc_imm` holds the immediate: the host decides what it means
} thumb_step;

typedef struct {
    uint32_t r[16];           // r[15] is the address of the next instruction to execute
    uint8_t n, z, c, v;       // condition flags, 0 or 1
    uint8_t q, ge;            // sticky saturation flag; GE[3:0] from parallel add/subtract
    uint8_t itstate;
    uint64_t d[32];           // NEON/VFP D registers; S(2n) is the low and S(2n+1) the high half of D(n)
    uint8_t excl_valid;       // exclusive monitor: set by ldrex, cleared by strex and clrex
    uint32_t excl_addr;
    uint32_t fpscr, fpexc;    // VFP control and exception registers (fpscr N Z C V hold the vcmp result)
    uint32_t tpidrurw, tpidruro; // CP15 c13 thread ID registers (user read/write and user read-only): the TEB pointer
    uint8_t *mem;             // guest address a is mem[a]
    size_t mem_size;
    uint32_t fault_addr;
    uint32_t svc_imm;
    uint64_t icount;
} thumb_cpu;

thumb_step thumb_run_one(thumb_cpu *cpu);

#endif
