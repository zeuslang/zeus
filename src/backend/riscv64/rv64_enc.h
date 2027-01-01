#ifndef ZEUS_RV64_ENC_H
#define ZEUS_RV64_ENC_H

#include "core/buf.h"
#include "core/zeus_core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* =========================================================================
 * RISC-V 64-bit (RV64IMAFD / RV64G) Direct 32-Bit Machine-Code Encoder
 * ========================================================================= */

/* Integer registers (x0..x31) */
#define RV64_ZERO 0u
#define RV64_RA   1u
#define RV64_SP   2u
#define RV64_GP   3u
#define RV64_TP   4u
#define RV64_T0   5u
#define RV64_T1   6u
#define RV64_T2   7u
#define RV64_S0   8u
#define RV64_FP   8u
#define RV64_S1   9u
#define RV64_A0   10u
#define RV64_A1   11u
#define RV64_A2   12u
#define RV64_A3   13u
#define RV64_A4   14u
#define RV64_A5   15u
#define RV64_A6   16u
#define RV64_A7   17u
#define RV64_S2   18u
#define RV64_S3   19u
#define RV64_S4   20u
#define RV64_S5   21u
#define RV64_S6   22u
#define RV64_S7   23u
#define RV64_S8   24u
#define RV64_S9   25u
#define RV64_S10  26u
#define RV64_S11  27u
#define RV64_T3   28u
#define RV64_T4   29u
#define RV64_T5   30u
#define RV64_T6   31u

/* Floating-point registers (f0..f31) */
#define RV64_FT0  0u
#define RV64_FT1  1u
#define RV64_FT2  2u
#define RV64_FT3  3u
#define RV64_FT4  4u
#define RV64_FT5  5u
#define RV64_FT6  6u
#define RV64_FT7  7u
#define RV64_FS0  8u
#define RV64_FS1  9u
#define RV64_FA0  10u
#define RV64_FA1  11u
#define RV64_FA2  12u
#define RV64_FA3  13u
#define RV64_FA4  14u
#define RV64_FA5  15u
#define RV64_FA6  16u
#define RV64_FA7  17u
#define RV64_FS2  18u
#define RV64_FS3  19u
#define RV64_FS4  20u
#define RV64_FS5  21u
#define RV64_FS6  22u
#define RV64_FS7  23u
#define RV64_FS8  24u
#define RV64_FS9  25u
#define RV64_FS10 26u
#define RV64_FS11 27u
#define RV64_FT8  28u
#define RV64_FT9  29u
#define RV64_FT10 30u
#define RV64_FT11 31u

/* Rounding modes */
#define RV64_RM_RNE 0u
#define RV64_RM_RTZ 1u
#define RV64_RM_RDN 2u
#define RV64_RM_RUP 3u
#define RV64_RM_RMM 4u
#define RV64_RM_DYN 7u

/* Branch condition funct3 values */
typedef enum Rv64BrCond {
    RV64_BR_EQ  = 0u,
    RV64_BR_NE  = 1u,
    RV64_BR_LT  = 4u,
    RV64_BR_GE  = 5u,
    RV64_BR_LTU = 6u,
    RV64_BR_GEU = 7u
} Rv64BrCond;

/* Generic instruction format builders */
static inline uint32_t rv64_enc_r(uint32_t funct7, uint32_t rs2, uint32_t rs1,
                                  uint32_t funct3, uint32_t rd, uint32_t opcode) {
    return ((funct7 & 0x7fu) << 25) | ((rs2 & 31u) << 20) | ((rs1 & 31u) << 15) |
           ((funct3 & 7u) << 12) | ((rd & 31u) << 7) | (opcode & 0x7fu);
}

static inline uint32_t rv64_enc_r4(uint32_t rs3, uint32_t fmt, uint32_t rs2, uint32_t rs1,
                                   uint32_t rm, uint32_t rd, uint32_t opcode) {
    return ((rs3 & 31u) << 27) | ((fmt & 3u) << 25) | ((rs2 & 31u) << 20) |
           ((rs1 & 31u) << 15) | ((rm & 7u) << 12) | ((rd & 31u) << 7) | (opcode & 0x7fu);
}

static inline uint32_t rv64_enc_i(int32_t imm12, uint32_t rs1, uint32_t funct3,
                                  uint32_t rd, uint32_t opcode) {
    ZEUS_ASSERT(imm12 >= -2048 && imm12 <= 2047);
    return (((uint32_t)imm12 & 0xfffu) << 20) | ((rs1 & 31u) << 15) |
           ((funct3 & 7u) << 12) | ((rd & 31u) << 7) | (opcode & 0x7fu);
}

static inline uint32_t rv64_enc_s(int32_t imm12, uint32_t rs2, uint32_t rs1,
                                  uint32_t funct3, uint32_t opcode) {
    ZEUS_ASSERT(imm12 >= -2048 && imm12 <= 2047);
    uint32_t u = (uint32_t)imm12;
    return (((u >> 5) & 0x7fu) << 25) | ((rs2 & 31u) << 20) | ((rs1 & 31u) << 15) |
           ((funct3 & 7u) << 12) | ((u & 0x1fu) << 7) | (opcode & 0x7fu);
}

static inline uint32_t rv64_enc_b(int32_t imm13, uint32_t rs2, uint32_t rs1,
                                  uint32_t funct3, uint32_t opcode) {
    ZEUS_ASSERT((imm13 & 1) == 0 && imm13 >= -4096 && imm13 <= 4094);
    uint32_t u = (uint32_t)imm13;
    return (((u >> 12) & 1u) << 31) | (((u >> 5) & 0x3fu) << 25) |
           ((rs2 & 31u) << 20) | ((rs1 & 31u) << 15) | ((funct3 & 7u) << 12) |
           (((u >> 1) & 0xfu) << 8) | (((u >> 11) & 1u) << 7) | (opcode & 0x7fu);
}

static inline uint32_t rv64_enc_u(uint32_t imm20, uint32_t rd, uint32_t opcode) {
    return ((imm20 & 0xfffffu) << 12) | ((rd & 31u) << 7) | (opcode & 0x7fu);
}

static inline uint32_t rv64_enc_j(int32_t imm21, uint32_t rd, uint32_t opcode) {
    ZEUS_ASSERT((imm21 & 1) == 0 && imm21 >= -1048576 && imm21 <= 1048574);
    uint32_t u = (uint32_t)imm21;
    return (((u >> 20) & 1u) << 31) | (((u >> 1) & 0x3ffu) << 21) |
           (((u >> 11) & 1u) << 20) | (((u >> 12) & 0xffu) << 12) |
           ((rd & 31u) << 7) | (opcode & 0x7fu);
}

/* =========================================================================
 * RV64I Base Integer Instructions
 * ========================================================================= */

static inline uint32_t rv64_lui(uint32_t rd, uint32_t imm20) {
    return rv64_enc_u(imm20, rd, 0x37u);
}

static inline uint32_t rv64_auipc(uint32_t rd, uint32_t imm20) {
    return rv64_enc_u(imm20, rd, 0x17u);
}

static inline uint32_t rv64_jal(uint32_t rd, int32_t offset) {
    return rv64_enc_j(offset, rd, 0x6fu);
}

static inline uint32_t rv64_jalr(uint32_t rd, uint32_t rs1, int32_t offset) {
    return rv64_enc_i(offset, rs1, 0u, rd, 0x67u);
}

static inline uint32_t rv64_branch(Rv64BrCond cond, uint32_t rs1, uint32_t rs2, int32_t offset) {
    return rv64_enc_b(offset, rs2, rs1, (uint32_t)cond, 0x63u);
}
static inline uint32_t rv64_beq(uint32_t rs1, uint32_t rs2, int32_t off) {
    return rv64_branch(RV64_BR_EQ, rs1, rs2, off);
}
static inline uint32_t rv64_bne(uint32_t rs1, uint32_t rs2, int32_t off) {
    return rv64_branch(RV64_BR_NE, rs1, rs2, off);
}
static inline uint32_t rv64_blt(uint32_t rs1, uint32_t rs2, int32_t off) {
    return rv64_branch(RV64_BR_LT, rs1, rs2, off);
}
static inline uint32_t rv64_bge(uint32_t rs1, uint32_t rs2, int32_t off) {
    return rv64_branch(RV64_BR_GE, rs1, rs2, off);
}
static inline uint32_t rv64_bltu(uint32_t rs1, uint32_t rs2, int32_t off) {
    return rv64_branch(RV64_BR_LTU, rs1, rs2, off);
}
static inline uint32_t rv64_bgeu(uint32_t rs1, uint32_t rs2, int32_t off) {
    return rv64_branch(RV64_BR_GEU, rs1, rs2, off);
}

/* Loads */
static inline uint32_t rv64_lb(uint32_t rd, uint32_t rs1, int32_t off) {
    return rv64_enc_i(off, rs1, 0u, rd, 0x03u);
}
static inline uint32_t rv64_lh(uint32_t rd, uint32_t rs1, int32_t off) {
    return rv64_enc_i(off, rs1, 1u, rd, 0x03u);
}
static inline uint32_t rv64_lw(uint32_t rd, uint32_t rs1, int32_t off) {
    return rv64_enc_i(off, rs1, 2u, rd, 0x03u);
}
static inline uint32_t rv64_ld(uint32_t rd, uint32_t rs1, int32_t off) {
    return rv64_enc_i(off, rs1, 3u, rd, 0x03u);
}
static inline uint32_t rv64_lbu(uint32_t rd, uint32_t rs1, int32_t off) {
    return rv64_enc_i(off, rs1, 4u, rd, 0x03u);
}
static inline uint32_t rv64_lhu(uint32_t rd, uint32_t rs1, int32_t off) {
    return rv64_enc_i(off, rs1, 5u, rd, 0x03u);
}
static inline uint32_t rv64_lwu(uint32_t rd, uint32_t rs1, int32_t off) {
    return rv64_enc_i(off, rs1, 6u, rd, 0x03u);
}

/* Stores */
static inline uint32_t rv64_sb(uint32_t rs2, uint32_t rs1, int32_t off) {
    return rv64_enc_s(off, rs2, rs1, 0u, 0x23u);
}
static inline uint32_t rv64_sh(uint32_t rs2, uint32_t rs1, int32_t off) {
    return rv64_enc_s(off, rs2, rs1, 1u, 0x23u);
}
static inline uint32_t rv64_sw(uint32_t rs2, uint32_t rs1, int32_t off) {
    return rv64_enc_s(off, rs2, rs1, 2u, 0x23u);
}
static inline uint32_t rv64_sd(uint32_t rs2, uint32_t rs1, int32_t off) {
    return rv64_enc_s(off, rs2, rs1, 3u, 0x23u);
}

/* Integer ALU immediate (64-bit) */
static inline uint32_t rv64_addi(uint32_t rd, uint32_t rs1, int32_t imm12) {
    return rv64_enc_i(imm12, rs1, 0u, rd, 0x13u);
}
static inline uint32_t rv64_slti(uint32_t rd, uint32_t rs1, int32_t imm12) {
    return rv64_enc_i(imm12, rs1, 2u, rd, 0x13u);
}
static inline uint32_t rv64_sltiu(uint32_t rd, uint32_t rs1, int32_t imm12) {
    return rv64_enc_i(imm12, rs1, 3u, rd, 0x13u);
}
static inline uint32_t rv64_xori(uint32_t rd, uint32_t rs1, int32_t imm12) {
    return rv64_enc_i(imm12, rs1, 4u, rd, 0x13u);
}
static inline uint32_t rv64_ori(uint32_t rd, uint32_t rs1, int32_t imm12) {
    return rv64_enc_i(imm12, rs1, 6u, rd, 0x13u);
}
static inline uint32_t rv64_andi(uint32_t rd, uint32_t rs1, int32_t imm12) {
    return rv64_enc_i(imm12, rs1, 7u, rd, 0x13u);
}
static inline uint32_t rv64_slli(uint32_t rd, uint32_t rs1, uint32_t shamt) {
    ZEUS_ASSERT(shamt < 64u);
    return ((shamt & 0x3fu) << 20) | ((rs1 & 31u) << 15) | (1u << 12) | ((rd & 31u) << 7) | 0x13u;
}
static inline uint32_t rv64_srli(uint32_t rd, uint32_t rs1, uint32_t shamt) {
    ZEUS_ASSERT(shamt < 64u);
    return ((shamt & 0x3fu) << 20) | ((rs1 & 31u) << 15) | (5u << 12) | ((rd & 31u) << 7) | 0x13u;
}
static inline uint32_t rv64_srai(uint32_t rd, uint32_t rs1, uint32_t shamt) {
    ZEUS_ASSERT(shamt < 64u);
    return (0x10u << 26) | ((shamt & 0x3fu) << 20) | ((rs1 & 31u) << 15) | (5u << 12) | ((rd & 31u) << 7) | 0x13u;
}

/* Integer ALU immediate (32-bit word) */
static inline uint32_t rv64_addiw(uint32_t rd, uint32_t rs1, int32_t imm12) {
    return rv64_enc_i(imm12, rs1, 0u, rd, 0x1bu);
}
static inline uint32_t rv64_slliw(uint32_t rd, uint32_t rs1, uint32_t shamt) {
    ZEUS_ASSERT(shamt < 32u);
    return rv64_enc_r(0x00u, shamt, rs1, 1u, rd, 0x1bu);
}
static inline uint32_t rv64_srliw(uint32_t rd, uint32_t rs1, uint32_t shamt) {
    ZEUS_ASSERT(shamt < 32u);
    return rv64_enc_r(0x00u, shamt, rs1, 5u, rd, 0x1bu);
}
static inline uint32_t rv64_sraiw(uint32_t rd, uint32_t rs1, uint32_t shamt) {
    ZEUS_ASSERT(shamt < 32u);
    return rv64_enc_r(0x20u, shamt, rs1, 5u, rd, 0x1bu);
}

/* Integer ALU register-register (64-bit) */
static inline uint32_t rv64_add(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x00u, rs2, rs1, 0u, rd, 0x33u);
}
static inline uint32_t rv64_sub(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x20u, rs2, rs1, 0u, rd, 0x33u);
}
static inline uint32_t rv64_sll(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x00u, rs2, rs1, 1u, rd, 0x33u);
}
static inline uint32_t rv64_slt(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x00u, rs2, rs1, 2u, rd, 0x33u);
}
static inline uint32_t rv64_sltu(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x00u, rs2, rs1, 3u, rd, 0x33u);
}
static inline uint32_t rv64_xor(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x00u, rs2, rs1, 4u, rd, 0x33u);
}
static inline uint32_t rv64_srl(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x00u, rs2, rs1, 5u, rd, 0x33u);
}
static inline uint32_t rv64_sra(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x20u, rs2, rs1, 5u, rd, 0x33u);
}
static inline uint32_t rv64_or(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x00u, rs2, rs1, 6u, rd, 0x33u);
}
static inline uint32_t rv64_and(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x00u, rs2, rs1, 7u, rd, 0x33u);
}

/* Integer ALU register-register (32-bit word) */
static inline uint32_t rv64_addw(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x00u, rs2, rs1, 0u, rd, 0x3bu);
}
static inline uint32_t rv64_subw(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x20u, rs2, rs1, 0u, rd, 0x3bu);
}
static inline uint32_t rv64_sllw(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x00u, rs2, rs1, 1u, rd, 0x3bu);
}
static inline uint32_t rv64_srlw(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x00u, rs2, rs1, 5u, rd, 0x3bu);
}
static inline uint32_t rv64_sraw(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x20u, rs2, rs1, 5u, rd, 0x3bu);
}

/* System & Memory Ordering */
static inline uint32_t rv64_fence(uint32_t pred, uint32_t succ) {
    return ((pred & 0xfu) << 24) | ((succ & 0xfu) << 20) | 0x0000000fu;
}
static inline uint32_t rv64_fence_i(void) { return 0x0000100fu; }
static inline uint32_t rv64_ecall(void)   { return 0x00000073u; }
static inline uint32_t rv64_ebreak(void)  { return 0x00100073u; }

/* Common RV64I pseudo-instructions */
static inline uint32_t rv64_nop(void) { return rv64_addi(RV64_ZERO, RV64_ZERO, 0); }
static inline uint32_t rv64_mv(uint32_t rd, uint32_t rs) { return rv64_addi(rd, rs, 0); }
static inline uint32_t rv64_not(uint32_t rd, uint32_t rs) { return rv64_xori(rd, rs, -1); }
static inline uint32_t rv64_neg(uint32_t rd, uint32_t rs) { return rv64_sub(rd, RV64_ZERO, rs); }
static inline uint32_t rv64_negw(uint32_t rd, uint32_t rs) { return rv64_subw(rd, RV64_ZERO, rs); }
static inline uint32_t rv64_sextw(uint32_t rd, uint32_t rs) { return rv64_addiw(rd, rs, 0); }
static inline uint32_t rv64_seqz(uint32_t rd, uint32_t rs) { return rv64_sltiu(rd, rs, 1); }
static inline uint32_t rv64_snez(uint32_t rd, uint32_t rs) { return rv64_sltu(rd, RV64_ZERO, rs); }
static inline uint32_t rv64_ret(void) { return rv64_jalr(RV64_ZERO, RV64_RA, 0); }
static inline uint32_t rv64_j(int32_t off) { return rv64_jal(RV64_ZERO, off); }
static inline uint32_t rv64_jr(uint32_t rs) { return rv64_jalr(RV64_ZERO, rs, 0); }

/* =========================================================================
 * RV64M Multiply / Divide Extension
 * ========================================================================= */

static inline uint32_t rv64_mul(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 0u, rd, 0x33u);
}
static inline uint32_t rv64_mulh(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 1u, rd, 0x33u);
}
static inline uint32_t rv64_mulhsu(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 2u, rd, 0x33u);
}
static inline uint32_t rv64_mulhu(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 3u, rd, 0x33u);
}
static inline uint32_t rv64_div(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 4u, rd, 0x33u);
}
static inline uint32_t rv64_divu(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 5u, rd, 0x33u);
}
static inline uint32_t rv64_rem(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 6u, rd, 0x33u);
}
static inline uint32_t rv64_remu(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 7u, rd, 0x33u);
}
static inline uint32_t rv64_mulw(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 0u, rd, 0x3bu);
}
static inline uint32_t rv64_divw(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 4u, rd, 0x3bu);
}
static inline uint32_t rv64_divuw(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 5u, rd, 0x3bu);
}
static inline uint32_t rv64_remw(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 6u, rd, 0x3bu);
}
static inline uint32_t rv64_remuw(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return rv64_enc_r(0x01u, rs2, rs1, 7u, rd, 0x3bu);
}

/* =========================================================================
 * RV64A Atomic Extension (LR / SC / AMO*)
 * ========================================================================= */

static inline uint32_t rv64_amo_enc(uint32_t funct5, bool is64, bool aq, bool rl,
                                    uint32_t rd, uint32_t rs2, uint32_t rs1) {
    uint32_t f7 = ((funct5 & 0x1fu) << 2) | (aq ? 2u : 0u) | (rl ? 1u : 0u);
    return rv64_enc_r(f7, rs2, rs1, is64 ? 3u : 2u, rd, 0x2fu);
}

static inline uint32_t rv64_lr(bool is64, bool aq, bool rl, uint32_t rd, uint32_t rs1) {
    return rv64_amo_enc(0x02u, is64, aq, rl, rd, 0u, rs1);
}
static inline uint32_t rv64_sc(bool is64, bool aq, bool rl, uint32_t rd, uint32_t rs2, uint32_t rs1) {
    return rv64_amo_enc(0x03u, is64, aq, rl, rd, rs2, rs1);
}
static inline uint32_t rv64_amoswap(bool is64, bool aq, bool rl, uint32_t rd, uint32_t rs2, uint32_t rs1) {
    return rv64_amo_enc(0x01u, is64, aq, rl, rd, rs2, rs1);
}
static inline uint32_t rv64_amoadd(bool is64, bool aq, bool rl, uint32_t rd, uint32_t rs2, uint32_t rs1) {
    return rv64_amo_enc(0x00u, is64, aq, rl, rd, rs2, rs1);
}
static inline uint32_t rv64_amoxor(bool is64, bool aq, bool rl, uint32_t rd, uint32_t rs2, uint32_t rs1) {
    return rv64_amo_enc(0x04u, is64, aq, rl, rd, rs2, rs1);
}
static inline uint32_t rv64_amoand(bool is64, bool aq, bool rl, uint32_t rd, uint32_t rs2, uint32_t rs1) {
    return rv64_amo_enc(0x0cu, is64, aq, rl, rd, rs2, rs1);
}
static inline uint32_t rv64_amoor(bool is64, bool aq, bool rl, uint32_t rd, uint32_t rs2, uint32_t rs1) {
    return rv64_amo_enc(0x08u, is64, aq, rl, rd, rs2, rs1);
}
static inline uint32_t rv64_amomin(bool is64, bool aq, bool rl, uint32_t rd, uint32_t rs2, uint32_t rs1) {
    return rv64_amo_enc(0x10u, is64, aq, rl, rd, rs2, rs1);
}
static inline uint32_t rv64_amomax(bool is64, bool aq, bool rl, uint32_t rd, uint32_t rs2, uint32_t rs1) {
    return rv64_amo_enc(0x14u, is64, aq, rl, rd, rs2, rs1);
}
static inline uint32_t rv64_amominu(bool is64, bool aq, bool rl, uint32_t rd, uint32_t rs2, uint32_t rs1) {
    return rv64_amo_enc(0x18u, is64, aq, rl, rd, rs2, rs1);
}
static inline uint32_t rv64_amomaxu(bool is64, bool aq, bool rl, uint32_t rd, uint32_t rs2, uint32_t rs1) {
    return rv64_amo_enc(0x1cu, is64, aq, rl, rd, rs2, rs1);
}

/* =========================================================================
 * RV64F / RV64D Single & Double-Precision Floating-Point Extensions
 * ========================================================================= */

static inline uint32_t rv64_flw(uint32_t fd, uint32_t rs1, int32_t off) {
    return rv64_enc_i(off, rs1, 2u, fd, 0x07u);
}
static inline uint32_t rv64_fld(uint32_t fd, uint32_t rs1, int32_t off) {
    return rv64_enc_i(off, rs1, 3u, fd, 0x07u);
}
static inline uint32_t rv64_fsw(uint32_t fs2, uint32_t rs1, int32_t off) {
    return rv64_enc_s(off, fs2, rs1, 2u, 0x27u);
}
static inline uint32_t rv64_fsd(uint32_t fs2, uint32_t rs1, int32_t off) {
    return rv64_enc_s(off, fs2, rs1, 3u, 0x27u);
}

static inline uint32_t rv64_fp_op(uint32_t funct5, bool is_f64, uint32_t rs2, uint32_t rs1,
                                  uint32_t rm_or_f3, uint32_t rd) {
    uint32_t f7 = ((funct5 & 0x1fu) << 2) | (is_f64 ? 1u : 0u);
    return rv64_enc_r(f7, rs2, rs1, rm_or_f3, rd, 0x53u);
}

static inline uint32_t rv64_fadd(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x00u, is_f64, fs2, fs1, RV64_RM_DYN, fd);
}
static inline uint32_t rv64_fsub(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x01u, is_f64, fs2, fs1, RV64_RM_DYN, fd);
}
static inline uint32_t rv64_fmul(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x02u, is_f64, fs2, fs1, RV64_RM_DYN, fd);
}
static inline uint32_t rv64_fdiv(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x03u, is_f64, fs2, fs1, RV64_RM_DYN, fd);
}
static inline uint32_t rv64_fsqrt(bool is_f64, uint32_t fd, uint32_t fs1) {
    return rv64_fp_op(0x0bu, is_f64, 0u, fs1, RV64_RM_DYN, fd);
}
static inline uint32_t rv64_fsgnj(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x04u, is_f64, fs2, fs1, 0u, fd);
}
static inline uint32_t rv64_fsgnjn(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x04u, is_f64, fs2, fs1, 1u, fd);
}
static inline uint32_t rv64_fsgnjx(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x04u, is_f64, fs2, fs1, 2u, fd);
}
static inline uint32_t rv64_fmv_fp(bool is_f64, uint32_t fd, uint32_t fs) {
    return rv64_fsgnj(is_f64, fd, fs, fs);
}
static inline uint32_t rv64_fneg(bool is_f64, uint32_t fd, uint32_t fs) {
    return rv64_fsgnjn(is_f64, fd, fs, fs);
}
static inline uint32_t rv64_fabs(bool is_f64, uint32_t fd, uint32_t fs) {
    return rv64_fsgnjx(is_f64, fd, fs, fs);
}
static inline uint32_t rv64_fmin(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x05u, is_f64, fs2, fs1, 0u, fd);
}
static inline uint32_t rv64_fmax(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x05u, is_f64, fs2, fs1, 1u, fd);
}
static inline uint32_t rv64_feq(bool is_f64, uint32_t rd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x14u, is_f64, fs2, fs1, 2u, rd);
}
static inline uint32_t rv64_flt(bool is_f64, uint32_t rd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x14u, is_f64, fs2, fs1, 1u, rd);
}
static inline uint32_t rv64_fle(bool is_f64, uint32_t rd, uint32_t fs1, uint32_t fs2) {
    return rv64_fp_op(0x14u, is_f64, fs2, fs1, 0u, rd);
}

/* Float <-> Float conversions */
static inline uint32_t rv64_fcvt_s_d(uint32_t fd, uint32_t fs1) {
    return rv64_fp_op(0x08u, false, 1u, fs1, RV64_RM_DYN, fd);
}
static inline uint32_t rv64_fcvt_d_s(uint32_t fd, uint32_t fs1) {
    return rv64_fp_op(0x08u, true, 0u, fs1, RV64_RM_RNE, fd);
}

/* Float -> Integer (truncating toward zero per C semantics: rm = RTZ = 1) */
static inline uint32_t rv64_fcvt_w_f(bool is_f64, bool is_unsigned, uint32_t rd, uint32_t fs1) {
    return rv64_fp_op(0x18u, is_f64, is_unsigned ? 1u : 0u, fs1, RV64_RM_RTZ, rd);
}
static inline uint32_t rv64_fcvt_l_f(bool is_f64, bool is_unsigned, uint32_t rd, uint32_t fs1) {
    return rv64_fp_op(0x18u, is_f64, is_unsigned ? 3u : 2u, fs1, RV64_RM_RTZ, rd);
}

/* Integer -> Float */
static inline uint32_t rv64_fcvt_f_w(bool is_f64, bool is_unsigned, uint32_t fd, uint32_t rs1) {
    return rv64_fp_op(0x1au, is_f64, is_unsigned ? 1u : 0u, rs1,
                      is_f64 ? RV64_RM_RNE : RV64_RM_DYN, fd);
}
static inline uint32_t rv64_fcvt_f_l(bool is_f64, bool is_unsigned, uint32_t fd, uint32_t rs1) {
    return rv64_fp_op(0x1au, is_f64, is_unsigned ? 3u : 2u, rs1, RV64_RM_DYN, fd);
}

/* Bitwise GP <-> FP moves */
static inline uint32_t rv64_fmv_x_w(uint32_t rd, uint32_t fs1) {
    return rv64_fp_op(0x1cu, false, 0u, fs1, 0u, rd);
}
static inline uint32_t rv64_fmv_w_x(uint32_t fd, uint32_t rs1) {
    return rv64_fp_op(0x1eu, false, 0u, rs1, 0u, fd);
}
static inline uint32_t rv64_fmv_x_d(uint32_t rd, uint32_t fs1) {
    return rv64_fp_op(0x1cu, true, 0u, fs1, 0u, rd);
}
static inline uint32_t rv64_fmv_d_x(uint32_t fd, uint32_t rs1) {
    return rv64_fp_op(0x1eu, true, 0u, rs1, 0u, fd);
}

/* Fused multiply-add */
static inline uint32_t rv64_fmadd(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2, uint32_t fs3) {
    return rv64_enc_r4(fs3, is_f64 ? 1u : 0u, fs2, fs1, RV64_RM_DYN, fd, 0x43u);
}
static inline uint32_t rv64_fmsub(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2, uint32_t fs3) {
    return rv64_enc_r4(fs3, is_f64 ? 1u : 0u, fs2, fs1, RV64_RM_DYN, fd, 0x47u);
}
static inline uint32_t rv64_fnmsub(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2, uint32_t fs3) {
    return rv64_enc_r4(fs3, is_f64 ? 1u : 0u, fs2, fs1, RV64_RM_DYN, fd, 0x4bu);
}
static inline uint32_t rv64_fnmadd(bool is_f64, uint32_t fd, uint32_t fs1, uint32_t fs2, uint32_t fs3) {
    return rv64_enc_r4(fs3, is_f64 ? 1u : 0u, fs2, fs1, RV64_RM_DYN, fd, 0x4fu);
}

/* =========================================================================
 * RV64C 16-Bit Compressed Instruction Encoders (RISC-V ISA Ch. 16)
 * Prime registers r' encode x8..x15 (s0, s1, a0..a5) / f8..f15 (fs0, fs1, fa0..fa5)
 * ========================================================================= */

static inline bool rv64_is_creg(uint32_t r) { return r >= 8u && r <= 15u; }

static inline uint16_t rv64_c_nop(void) { return 0x0001u; }
static inline uint16_t rv64_c_ebreak(void) { return 0x9002u; }

/* Quadrant 0 (op = 00) */
static inline uint16_t rv64_c_addi4spn(uint32_t rd, uint32_t nzuimm) {
    /* nzuimm[5:4|9:6|2|3] in bits [12:5] */
    uint32_t u = nzuimm;
    uint32_t w = (((u >> 4) & 3u) << 11) | (((u >> 6) & 0xfu) << 7) |
                 (((u >> 2) & 1u) << 6)  | (((u >> 3) & 1u) << 5) |
                 ((rd - 8u) << 2);
    return (uint16_t)w;
}
static inline uint16_t rv64_c_fld(uint32_t fd, uint32_t rs1, uint32_t uimm) {
    uint32_t w = (1u << 13) | (((uimm >> 3) & 7u) << 10) | ((rs1 - 8u) << 7) |
                 (((uimm >> 6) & 3u) << 5) | ((fd - 8u) << 2);
    return (uint16_t)w;
}
static inline uint16_t rv64_c_lw(uint32_t rd, uint32_t rs1, uint32_t uimm) {
    uint32_t w = (2u << 13) | (((uimm >> 3) & 7u) << 10) | ((rs1 - 8u) << 7) |
                 (((uimm >> 2) & 1u) << 6) | (((uimm >> 6) & 1u) << 5) | ((rd - 8u) << 2);
    return (uint16_t)w;
}
static inline uint16_t rv64_c_ld(uint32_t rd, uint32_t rs1, uint32_t uimm) {
    uint32_t w = (3u << 13) | (((uimm >> 3) & 7u) << 10) | ((rs1 - 8u) << 7) |
                 (((uimm >> 6) & 3u) << 5) | ((rd - 8u) << 2);
    return (uint16_t)w;
}
static inline uint16_t rv64_c_fsd(uint32_t fs2, uint32_t rs1, uint32_t uimm) {
    uint32_t w = (5u << 13) | (((uimm >> 3) & 7u) << 10) | ((rs1 - 8u) << 7) |
                 (((uimm >> 6) & 3u) << 5) | ((fs2 - 8u) << 2);
    return (uint16_t)w;
}
static inline uint16_t rv64_c_sw(uint32_t rs2, uint32_t rs1, uint32_t uimm) {
    uint32_t w = (6u << 13) | (((uimm >> 3) & 7u) << 10) | ((rs1 - 8u) << 7) |
                 (((uimm >> 2) & 1u) << 6) | (((uimm >> 6) & 1u) << 5) | ((rs2 - 8u) << 2);
    return (uint16_t)w;
}
static inline uint16_t rv64_c_sd(uint32_t rs2, uint32_t rs1, uint32_t uimm) {
    uint32_t w = (7u << 13) | (((uimm >> 3) & 7u) << 10) | ((rs1 - 8u) << 7) |
                 (((uimm >> 6) & 3u) << 5) | ((rs2 - 8u) << 2);
    return (uint16_t)w;
}

/* Quadrant 1 (op = 01) */
static inline uint16_t rv64_c_ci(uint32_t funct3, uint32_t rd, int32_t imm6, uint32_t op) {
    uint32_t u = (uint32_t)imm6;
    uint32_t w = (funct3 << 13) | (((u >> 5) & 1u) << 12) | ((rd & 0x1fu) << 7) |
                 ((u & 0x1fu) << 2) | (op & 3u);
    return (uint16_t)w;
}
static inline uint16_t rv64_c_addi(uint32_t rd, int32_t nzimm) {
    return rv64_c_ci(0u, rd, nzimm, 1u);
}
static inline uint16_t rv64_c_addiw(uint32_t rd, int32_t imm) {
    return rv64_c_ci(1u, rd, imm, 1u);
}
static inline uint16_t rv64_c_li(uint32_t rd, int32_t imm) {
    return rv64_c_ci(2u, rd, imm, 1u);
}
static inline uint16_t rv64_c_addi16sp(int32_t nzimm) {
    /* nzimm[9] at bit 12, nzimm[4|6|8:7|5] at bits [6:2] */
    uint32_t u = (uint32_t)nzimm;
    uint32_t w = (3u << 13) | (((u >> 9) & 1u) << 12) | (2u << 7) |
                 (((u >> 4) & 1u) << 6) | (((u >> 6) & 1u) << 5) |
                 (((u >> 7) & 3u) << 3) | (((u >> 5) & 1u) << 2) | 1u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_lui(uint32_t rd, int32_t nzimm6) {
    return rv64_c_ci(3u, rd, nzimm6, 1u);
}
static inline uint16_t rv64_c_srli(uint32_t rd, uint32_t shamt) {
    uint32_t w = (4u << 13) | (((shamt >> 5) & 1u) << 12) | (0u << 10) |
                 ((rd - 8u) << 7) | ((shamt & 0x1fu) << 2) | 1u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_srai(uint32_t rd, uint32_t shamt) {
    uint32_t w = (4u << 13) | (((shamt >> 5) & 1u) << 12) | (1u << 10) |
                 ((rd - 8u) << 7) | ((shamt & 0x1fu) << 2) | 1u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_andi(uint32_t rd, int32_t imm) {
    uint32_t u = (uint32_t)imm;
    uint32_t w = (4u << 13) | (((u >> 5) & 1u) << 12) | (2u << 10) |
                 ((rd - 8u) << 7) | ((u & 0x1fu) << 2) | 1u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_ca(uint32_t bit12, uint32_t funct2, uint32_t rd, uint32_t rs2) {
    uint32_t w = (4u << 13) | (bit12 << 12) | (3u << 10) |
                 ((rd - 8u) << 7) | (funct2 << 5) | ((rs2 - 8u) << 2) | 1u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_sub(uint32_t rd, uint32_t rs2)  { return rv64_c_ca(0u, 0u, rd, rs2); }
static inline uint16_t rv64_c_xor(uint32_t rd, uint32_t rs2)  { return rv64_c_ca(0u, 1u, rd, rs2); }
static inline uint16_t rv64_c_or(uint32_t rd, uint32_t rs2)   { return rv64_c_ca(0u, 2u, rd, rs2); }
static inline uint16_t rv64_c_and(uint32_t rd, uint32_t rs2)  { return rv64_c_ca(0u, 3u, rd, rs2); }
static inline uint16_t rv64_c_subw(uint32_t rd, uint32_t rs2) { return rv64_c_ca(1u, 0u, rd, rs2); }
static inline uint16_t rv64_c_addw(uint32_t rd, uint32_t rs2) { return rv64_c_ca(1u, 1u, rd, rs2); }
static inline uint16_t rv64_c_j(int32_t off) {
    /* off[11|4|9:8|10|6|7|3:1|5] in bits [12:2] */
    uint32_t u = (uint32_t)off;
    uint32_t w = (5u << 13) | (((u >> 11) & 1u) << 12) | (((u >> 4) & 1u) << 11) |
                 (((u >> 8) & 3u) << 9) | (((u >> 10) & 1u) << 8) | (((u >> 6) & 1u) << 7) |
                 (((u >> 7) & 1u) << 6) | (((u >> 1) & 7u) << 3) | (((u >> 5) & 1u) << 2) | 1u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_cb(uint32_t funct3, uint32_t rs1, int32_t off) {
    /* off[8|4:3] in [12:10], off[7:6|2:1|5] in [6:2] */
    uint32_t u = (uint32_t)off;
    uint32_t w = (funct3 << 13) | (((u >> 8) & 1u) << 12) | (((u >> 3) & 3u) << 10) |
                 ((rs1 - 8u) << 7) | (((u >> 6) & 3u) << 5) | (((u >> 1) & 3u) << 3) |
                 (((u >> 5) & 1u) << 2) | 1u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_beqz(uint32_t rs1, int32_t off) { return rv64_c_cb(6u, rs1, off); }
static inline uint16_t rv64_c_bnez(uint32_t rs1, int32_t off) { return rv64_c_cb(7u, rs1, off); }

/* Quadrant 2 (op = 10) */
static inline uint16_t rv64_c_slli(uint32_t rd, uint32_t shamt) {
    return rv64_c_ci(0u, rd, (int32_t)shamt, 2u);
}
static inline uint16_t rv64_c_fldsp(uint32_t fd, uint32_t uimm) {
    uint32_t w = (1u << 13) | (((uimm >> 5) & 1u) << 12) | ((fd & 0x1fu) << 7) |
                 (((uimm >> 3) & 3u) << 5) | (((uimm >> 6) & 7u) << 2) | 2u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_lwsp(uint32_t rd, uint32_t uimm) {
    uint32_t w = (2u << 13) | (((uimm >> 5) & 1u) << 12) | ((rd & 0x1fu) << 7) |
                 (((uimm >> 2) & 7u) << 4) | (((uimm >> 6) & 3u) << 2) | 2u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_ldsp(uint32_t rd, uint32_t uimm) {
    uint32_t w = (3u << 13) | (((uimm >> 5) & 1u) << 12) | ((rd & 0x1fu) << 7) |
                 (((uimm >> 3) & 3u) << 5) | (((uimm >> 6) & 7u) << 2) | 2u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_jr(uint32_t rs1) {
    return (uint16_t)((4u << 13) | ((rs1 & 0x1fu) << 7) | 2u);
}
static inline uint16_t rv64_c_mv(uint32_t rd, uint32_t rs2) {
    return (uint16_t)((4u << 13) | ((rd & 0x1fu) << 7) | ((rs2 & 0x1fu) << 2) | 2u);
}
static inline uint16_t rv64_c_jalr(uint32_t rs1) {
    return (uint16_t)((4u << 13) | (1u << 12) | ((rs1 & 0x1fu) << 7) | 2u);
}
static inline uint16_t rv64_c_add(uint32_t rd, uint32_t rs2) {
    return (uint16_t)((4u << 13) | (1u << 12) | ((rd & 0x1fu) << 7) | ((rs2 & 0x1fu) << 2) | 2u);
}
static inline uint16_t rv64_c_fsdsp(uint32_t fs2, uint32_t uimm) {
    uint32_t w = (5u << 13) | (((uimm >> 3) & 7u) << 10) | (((uimm >> 6) & 7u) << 7) |
                 ((fs2 & 0x1fu) << 2) | 2u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_swsp(uint32_t rs2, uint32_t uimm) {
    uint32_t w = (6u << 13) | (((uimm >> 2) & 0xfu) << 9) | (((uimm >> 6) & 3u) << 7) |
                 ((rs2 & 0x1fu) << 2) | 2u;
    return (uint16_t)w;
}
static inline uint16_t rv64_c_sdsp(uint32_t rs2, uint32_t uimm) {
    uint32_t w = (7u << 13) | (((uimm >> 3) & 7u) << 10) | (((uimm >> 6) & 7u) << 7) |
                 ((rs2 & 0x1fu) << 2) | 2u;
    return (uint16_t)w;
}

/* =========================================================================
 * Multi-Instruction Materialization & Patching Helpers (zeus_rv64_*)
 * ========================================================================= */

bool zeus_rv64_emit(ZeusBuf *b, uint32_t insn);
bool zeus_rv64_emit16(ZeusBuf *b, uint16_t insn);
bool zeus_rv64_try_compress(uint32_t insn32, uint16_t *out16);
bool zeus_rv64_emit_c(ZeusBuf *b, uint32_t insn32);
bool zeus_rv64_emit_li_c(ZeusBuf *b, uint32_t rd, uint64_t imm, bool use_rvc);
bool zeus_rv64_emit_add_imm_c(ZeusBuf *b, uint32_t rd, uint32_t rs1, int64_t imm,
                              uint32_t scratch, bool use_rvc);
bool zeus_rv64_emit_load_off_c(ZeusBuf *b, uint32_t rd, uint32_t base, int64_t off,
                               uint32_t bytes, bool is_signed, uint32_t scratch, bool use_rvc);
bool zeus_rv64_emit_store_off_c(ZeusBuf *b, uint32_t val, uint32_t base, int64_t off,
                                uint32_t bytes, uint32_t scratch, bool use_rvc);
bool zeus_rv64_emit_fload_off_c(ZeusBuf *b, uint32_t fd, uint32_t base, int64_t off,
                                bool is_f64, uint32_t scratch, bool use_rvc);
bool zeus_rv64_emit_fstore_off_c(ZeusBuf *b, uint32_t fs, uint32_t base, int64_t off,
                                 bool is_f64, uint32_t scratch, bool use_rvc);
bool zeus_rv64_emit_li(ZeusBuf *b, uint32_t rd, uint64_t imm);
bool zeus_rv64_emit_add_imm(ZeusBuf *b, uint32_t rd, uint32_t rs1, int64_t imm, uint32_t scratch);
bool zeus_rv64_emit_load_off(ZeusBuf *b, uint32_t rd, uint32_t base, int64_t off,
                            uint32_t bytes, bool is_signed, uint32_t scratch);
bool zeus_rv64_emit_store_off(ZeusBuf *b, uint32_t val, uint32_t base, int64_t off,
                             uint32_t bytes, uint32_t scratch);
bool zeus_rv64_emit_fload_off(ZeusBuf *b, uint32_t fd, uint32_t base, int64_t off,
                             bool is_f64, uint32_t scratch);
bool zeus_rv64_emit_fstore_off(ZeusBuf *b, uint32_t fs, uint32_t base, int64_t off,
                              bool is_f64, uint32_t scratch);

static inline bool zeus_rv64_in_pcrel32_range(int64_t delta) {
    /* AUIPC + signed 12-bit LO12 can encode [-2 GiB - 2048, +2 GiB - 2049];
     * offsets in [+0x7ffff800, +0x7fffffff] would wrap hi20 to 0x80000 (-2 GiB). */
    return delta >= -INT64_C(0x80000800) && delta <= INT64_C(0x7ffff7ff);
}

bool zeus_rv64_patch_branch(ZeusBuf *b, size_t off, int64_t delta);
bool zeus_rv64_patch_jal(ZeusBuf *b, size_t off, int64_t delta);
void zeus_rv64_split_hi20_lo12(int64_t delta, uint32_t *out_hi20, int32_t *out_lo12);
bool zeus_rv64_patch_u_imm20(uint8_t *insn_ptr, uint32_t hi20);
bool zeus_rv64_patch_i_imm12(uint8_t *insn_ptr, int32_t lo12);
bool zeus_rv64_patch_s_imm12(uint8_t *insn_ptr, int32_t lo12);

#endif /* ZEUS_RV64_ENC_H */
