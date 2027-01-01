#ifndef ZEUS_ARM64_ENC_H
#define ZEUS_ARM64_ENC_H

#include "core/buf.h"
#include "core/zeus_core.h"

#include <stdbool.h>
#include <stdint.h>

/* Internal namespace prefixing: keep static-archive exports strictly zeus_* */
#define arm64_add_ext zeus_arm64_add_ext
#define arm64_add_lsl zeus_arm64_add_lsl
#define arm64_add_shifted zeus_arm64_add_shifted
#define arm64_addv_8b zeus_arm64_addv_8b
#define arm64_adr zeus_arm64_adr
#define arm64_and_imm_raw zeus_arm64_and_imm_raw
#define arm64_and_shifted zeus_arm64_and_shifted
#define arm64_asr_imm zeus_arm64_asr_imm
#define arm64_bfxil zeus_arm64_bfxil
#define arm64_ccmp_imm zeus_arm64_ccmp_imm
#define arm64_ccmp_reg zeus_arm64_ccmp_reg
#define arm64_clz zeus_arm64_clz
#define arm64_cmp_shifted zeus_arm64_cmp_shifted
#define arm64_cnt_8b zeus_arm64_cnt_8b
#define arm64_csel zeus_arm64_csel
#define arm64_csinc zeus_arm64_csinc
#define arm64_csinv zeus_arm64_csinv
#define arm64_csneg zeus_arm64_csneg
#define arm64_dup_8h zeus_arm64_dup_8h
#define arm64_emit_mov_imm64 zeus_arm64_emit_mov_imm64
#define arm64_encode_bitmask_run zeus_arm64_encode_bitmask_run
#define arm64_eor_imm_raw zeus_arm64_eor_imm_raw
#define arm64_eor_shifted zeus_arm64_eor_shifted
#define arm64_extr zeus_arm64_extr
#define arm64_fabs zeus_arm64_fabs
#define arm64_fadd zeus_arm64_fadd
#define arm64_fcmp zeus_arm64_fcmp
#define arm64_fcsel zeus_arm64_fcsel
#define arm64_fcvt_d_to_s zeus_arm64_fcvt_d_to_s
#define arm64_fcvt_h_to_s zeus_arm64_fcvt_h_to_s
#define arm64_fcvt_s_to_d zeus_arm64_fcvt_s_to_d
#define arm64_fcvt_s_to_h zeus_arm64_fcvt_s_to_h
#define arm64_fcvtzs zeus_arm64_fcvtzs
#define arm64_fcvtzu zeus_arm64_fcvtzu
#define arm64_fdiv zeus_arm64_fdiv
#define arm64_fmadd zeus_arm64_fmadd
#define arm64_fmov_fp_to_gp zeus_arm64_fmov_fp_to_gp
#define arm64_fmov_gp_to_fp zeus_arm64_fmov_gp_to_fp
#define arm64_fmov_reg zeus_arm64_fmov_reg
#define arm64_fmsub zeus_arm64_fmsub
#define arm64_fmul zeus_arm64_fmul
#define arm64_fneg zeus_arm64_fneg
#define arm64_frinta zeus_arm64_frinta
#define arm64_frintm zeus_arm64_frintm
#define arm64_frintp zeus_arm64_frintp
#define arm64_frintz zeus_arm64_frintz
#define arm64_fsqrt zeus_arm64_fsqrt
#define arm64_fsub zeus_arm64_fsub
#define arm64_ldp_fp_off zeus_arm64_ldp_fp_off
#define arm64_ldp_q_off zeus_arm64_ldp_q_off
#define arm64_ldp_q_post zeus_arm64_ldp_q_post
#define arm64_ldr_fp_reg zeus_arm64_ldr_fp_reg
#define arm64_ldr_fp_uoff zeus_arm64_ldr_fp_uoff
#define arm64_ldr_h_uoff zeus_arm64_ldr_h_uoff
#define arm64_ldr_lit64 zeus_arm64_ldr_lit64
#define arm64_ldr_q_uoff zeus_arm64_ldr_q_uoff
#define arm64_ldr_reg zeus_arm64_ldr_reg
#define arm64_ldrs_reg zeus_arm64_ldrs_reg
#define arm64_ldrs_uoff zeus_arm64_ldrs_uoff
#define arm64_ldrsw_reg_lsl2 zeus_arm64_ldrsw_reg_lsl2
#define arm64_ldur zeus_arm64_ldur
#define arm64_ldur_fp zeus_arm64_ldur_fp
#define arm64_ldur_h zeus_arm64_ldur_h
#define arm64_ldur_q zeus_arm64_ldur_q
#define arm64_ldurs zeus_arm64_ldurs
#define arm64_lsl_imm zeus_arm64_lsl_imm
#define arm64_lsr_imm zeus_arm64_lsr_imm
#define arm64_madd zeus_arm64_madd
#define arm64_msub zeus_arm64_msub
#define arm64_orr_imm_raw zeus_arm64_orr_imm_raw
#define arm64_orr_shifted zeus_arm64_orr_shifted
#define arm64_rbit zeus_arm64_rbit
#define arm64_rev zeus_arm64_rev
#define arm64_rev16 zeus_arm64_rev16
#define arm64_ror_imm zeus_arm64_ror_imm
#define arm64_rorv zeus_arm64_rorv
#define arm64_sbfx zeus_arm64_sbfx
#define arm64_scvtf zeus_arm64_scvtf
#define arm64_scvtf_fp zeus_arm64_scvtf_fp
#define arm64_sdiv zeus_arm64_sdiv
#define arm64_smaddl zeus_arm64_smaddl
#define arm64_smsubl zeus_arm64_smsubl
#define arm64_smulh zeus_arm64_smulh
#define arm64_stp_fp_off zeus_arm64_stp_fp_off
#define arm64_stp_q_off zeus_arm64_stp_q_off
#define arm64_stp_q_post zeus_arm64_stp_q_post
#define arm64_str_fp_reg zeus_arm64_str_fp_reg
#define arm64_str_fp_uoff zeus_arm64_str_fp_uoff
#define arm64_str_q_uoff zeus_arm64_str_q_uoff
#define arm64_str_reg zeus_arm64_str_reg
#define arm64_stur zeus_arm64_stur
#define arm64_stur_fp zeus_arm64_stur_fp
#define arm64_stur_q zeus_arm64_stur_q
#define arm64_sub_ext zeus_arm64_sub_ext
#define arm64_sub_lsl zeus_arm64_sub_lsl
#define arm64_sub_shifted zeus_arm64_sub_shifted
#define arm64_tbnz zeus_arm64_tbnz
#define arm64_tbz zeus_arm64_tbz
#define arm64_tst_imm_raw zeus_arm64_tst_imm_raw
#define arm64_ubfx zeus_arm64_ubfx
#define arm64_ucvtf zeus_arm64_ucvtf
#define arm64_udiv zeus_arm64_udiv
#define arm64_umaddl zeus_arm64_umaddl
#define arm64_umov_b0 zeus_arm64_umov_b0
#define arm64_umsubl zeus_arm64_umsubl
#define arm64_umulh zeus_arm64_umulh
#define arm64_uqsub_8h zeus_arm64_uqsub_8h
#define arm64_vec_add_i zeus_arm64_vec_add_i
#define arm64_vec_addp_2d zeus_arm64_vec_addp_2d
#define arm64_vec_addv_4s zeus_arm64_vec_addv_4s
#define arm64_vec_addv_i zeus_arm64_vec_addv_i
#define arm64_vec_and_16b zeus_arm64_vec_and_16b
#define arm64_vec_bif_16b zeus_arm64_vec_bif_16b
#define arm64_vec_bit_16b zeus_arm64_vec_bit_16b
#define arm64_vec_bsl_16b zeus_arm64_vec_bsl_16b
#define arm64_vec_cmeq_4s zeus_arm64_vec_cmeq_4s
#define arm64_vec_cmeq_i zeus_arm64_vec_cmeq_i
#define arm64_vec_cmge_4s zeus_arm64_vec_cmge_4s
#define arm64_vec_cmge_i zeus_arm64_vec_cmge_i
#define arm64_vec_cmgt_4s zeus_arm64_vec_cmgt_4s
#define arm64_vec_cmgt_i zeus_arm64_vec_cmgt_i
#define arm64_vec_cmhi_4s zeus_arm64_vec_cmhi_4s
#define arm64_vec_cmhi_i zeus_arm64_vec_cmhi_i
#define arm64_vec_cmhs_4s zeus_arm64_vec_cmhs_4s
#define arm64_vec_cmhs_i zeus_arm64_vec_cmhs_i
#define arm64_vec_dot zeus_arm64_vec_dot
#define arm64_vec_dup64_gp zeus_arm64_vec_dup64_gp
#define arm64_vec_dup64_s0 zeus_arm64_vec_dup64_s0
#define arm64_vec_dup_d1 zeus_arm64_vec_dup_d1
#define arm64_vec_dup_elem zeus_arm64_vec_dup_elem
#define arm64_vec_dup_gp zeus_arm64_vec_dup_gp
#define arm64_vec_dup_s_lane zeus_arm64_vec_dup_s_lane
#define arm64_vec_eor_16b zeus_arm64_vec_eor_16b
#define arm64_vec_ext_16b zeus_arm64_vec_ext_16b
#define arm64_vec_f16_binop zeus_arm64_vec_f16_binop
#define arm64_vec_f16_fma zeus_arm64_vec_f16_fma
#define arm64_vec_f16_unop zeus_arm64_vec_f16_unop
#define arm64_vec_fadd zeus_arm64_vec_fadd
#define arm64_vec_faddp_2d zeus_arm64_vec_faddp_2d
#define arm64_vec_faddp_2s zeus_arm64_vec_faddp_2s
#define arm64_vec_faddp_4s zeus_arm64_vec_faddp_4s
#define arm64_vec_fcmeq zeus_arm64_vec_fcmeq
#define arm64_vec_fcmge zeus_arm64_vec_fcmge
#define arm64_vec_fcmgt zeus_arm64_vec_fcmgt
#define arm64_vec_fcvtl2_4s_8h zeus_arm64_vec_fcvtl2_4s_8h
#define arm64_vec_fcvtl_4s_4h zeus_arm64_vec_fcvtl_4s_4h
#define arm64_vec_fcvtn2_8h_4s zeus_arm64_vec_fcvtn2_8h_4s
#define arm64_vec_fcvtn_4h_4s zeus_arm64_vec_fcvtn_4h_4s
#define arm64_vec_fcvtzs zeus_arm64_vec_fcvtzs
#define arm64_vec_fdiv zeus_arm64_vec_fdiv
#define arm64_vec_fmax zeus_arm64_vec_fmax
#define arm64_vec_fmla zeus_arm64_vec_fmla
#define arm64_vec_fmul zeus_arm64_vec_fmul
#define arm64_vec_frintp zeus_arm64_vec_frintp
#define arm64_vec_fsqrt zeus_arm64_vec_fsqrt
#define arm64_vec_fsub zeus_arm64_vec_fsub
#define arm64_vec_ins_d1 zeus_arm64_vec_ins_d1
#define arm64_vec_ld1_h zeus_arm64_vec_ld1_h
#define arm64_vec_mla_4s zeus_arm64_vec_mla_4s
#define arm64_vec_mlal zeus_arm64_vec_mlal
#define arm64_vec_mov zeus_arm64_vec_mov
#define arm64_vec_mul_16b zeus_arm64_vec_mul_16b
#define arm64_vec_mul_4s zeus_arm64_vec_mul_4s
#define arm64_vec_mul_8h zeus_arm64_vec_mul_8h
#define arm64_vec_mull zeus_arm64_vec_mull
#define arm64_vec_not_16b zeus_arm64_vec_not_16b
#define arm64_vec_orr_16b zeus_arm64_vec_orr_16b
#define arm64_vec_qxtn zeus_arm64_vec_qxtn
#define arm64_vec_rshrn zeus_arm64_vec_rshrn
#define arm64_vec_sadalp_2d zeus_arm64_vec_sadalp_2d
#define arm64_vec_saddlp_2d zeus_arm64_vec_saddlp_2d
#define arm64_vec_shl_d64 zeus_arm64_vec_shl_d64
#define arm64_vec_shl_imm zeus_arm64_vec_shl_imm
#define arm64_vec_shll zeus_arm64_vec_shll
#define arm64_vec_shrn zeus_arm64_vec_shrn
#define arm64_vec_smax_4s zeus_arm64_vec_smax_4s
#define arm64_vec_smax_i zeus_arm64_vec_smax_i
#define arm64_vec_smaxv_4s zeus_arm64_vec_smaxv_4s
#define arm64_vec_smaxv_i zeus_arm64_vec_smaxv_i
#define arm64_vec_smin_4s zeus_arm64_vec_smin_4s
#define arm64_vec_smin_i zeus_arm64_vec_smin_i
#define arm64_vec_sminv_4s zeus_arm64_vec_sminv_4s
#define arm64_vec_sminv_i zeus_arm64_vec_sminv_i
#define arm64_vec_smlal2_2d zeus_arm64_vec_smlal2_2d
#define arm64_vec_smlal_2d zeus_arm64_vec_smlal_2d
#define arm64_vec_smull_2d zeus_arm64_vec_smull_2d
#define arm64_vec_sqadd zeus_arm64_vec_sqadd
#define arm64_vec_sqrshrun zeus_arm64_vec_sqrshrun
#define arm64_vec_sqxtun zeus_arm64_vec_sqxtun
#define arm64_vec_sshr_imm zeus_arm64_vec_sshr_imm
#define arm64_vec_st1_h zeus_arm64_vec_st1_h
#define arm64_vec_sub_i zeus_arm64_vec_sub_i
#define arm64_vec_tbl1_16b zeus_arm64_vec_tbl1_16b
#define arm64_vec_umax_4s zeus_arm64_vec_umax_4s
#define arm64_vec_umax_i zeus_arm64_vec_umax_i
#define arm64_vec_umaxv_4s zeus_arm64_vec_umaxv_4s
#define arm64_vec_umaxv_i zeus_arm64_vec_umaxv_i
#define arm64_vec_umin_4s zeus_arm64_vec_umin_4s
#define arm64_vec_umin_i zeus_arm64_vec_umin_i
#define arm64_vec_uminv_4s zeus_arm64_vec_uminv_4s
#define arm64_vec_uminv_i zeus_arm64_vec_uminv_i
#define arm64_vec_umov_b zeus_arm64_vec_umov_b
#define arm64_vec_umov_b0 zeus_arm64_vec_umov_b0
#define arm64_vec_umov_d0 zeus_arm64_vec_umov_d0
#define arm64_vec_umov_d1 zeus_arm64_vec_umov_d1
#define arm64_vec_umov_h0 zeus_arm64_vec_umov_h0
#define arm64_vec_umov_lane zeus_arm64_vec_umov_lane
#define arm64_vec_umov_s zeus_arm64_vec_umov_s
#define arm64_vec_umov_s0 zeus_arm64_vec_umov_s0
#define arm64_vec_ushr_d63 zeus_arm64_vec_ushr_d63
#define arm64_vec_ushr_imm zeus_arm64_vec_ushr_imm
#define arm64_vec_ushr_s31 zeus_arm64_vec_ushr_s31
#define arm64_vec_xtn zeus_arm64_vec_xtn


/* ARM64 general-purpose register indices (x18 is reserved globally and never allocated). */
#define ARM64_X0  0u
#define ARM64_X1  1u
#define ARM64_X2  2u
#define ARM64_X3  3u
#define ARM64_X4  4u
#define ARM64_X5  5u
#define ARM64_X6  6u
#define ARM64_X7  7u
#define ARM64_X8  8u
#define ARM64_X9  9u
#define ARM64_X10 10u
#define ARM64_X11 11u
#define ARM64_X12 12u
#define ARM64_X13 13u
#define ARM64_X14 14u
#define ARM64_X15 15u
#define ARM64_X16 16u
#define ARM64_X17 17u
#define ARM64_FP  29u
#define ARM64_LR  30u
#define ARM64_SP  31u
#define ARM64_XZR 31u

typedef enum Arm64Cond {
    ARM64_COND_EQ = 0x0,
    ARM64_COND_NE = 0x1,
    ARM64_COND_CS = 0x2, /* HS: unsigned >= */
    ARM64_COND_CC = 0x3, /* LO: unsigned < */
    ARM64_COND_MI = 0x4,
    ARM64_COND_PL = 0x5,
    ARM64_COND_VS = 0x6,
    ARM64_COND_VC = 0x7,
    ARM64_COND_HI = 0x8, /* unsigned > */
    ARM64_COND_LS = 0x9, /* unsigned <= */
    ARM64_COND_GE = 0xa, /* signed >= */
    ARM64_COND_LT = 0xb, /* signed < */
    ARM64_COND_GT = 0xc, /* signed > */
    ARM64_COND_LE = 0xd, /* signed <= */
    ARM64_COND_AL = 0xe
} Arm64Cond;

static inline uint32_t arm64_sf_bit(bool sf64) {
    return sf64 ? (1u << 31) : 0u;
}

/* Data processing — register (hot 1-line encoders static inline to avoid cross-TU calls) */
static inline uint32_t arm64_add_reg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x0b000000u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_adds_reg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x2b000000u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_add_lsl(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t shift);
uint32_t arm64_add_shifted(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm,
                           uint32_t stype, uint32_t shift);
uint32_t arm64_add_ext(uint32_t rd, uint32_t rn, uint32_t rm, bool is_signed, uint32_t shift);
static inline uint32_t arm64_sub_reg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x4b000000u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_sub_lsl(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t shift);
uint32_t arm64_sub_shifted(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm,
                           uint32_t stype, uint32_t shift);
uint32_t arm64_sub_ext(uint32_t rd, uint32_t rn, uint32_t rm, bool is_signed, uint32_t shift);
static inline uint32_t arm64_subs_reg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x6b000000u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_and_reg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x0a000000u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_bic_reg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x0a200000u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_and_shifted(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm,
                           uint32_t stype, uint32_t shift);
static inline uint32_t arm64_orr_reg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x2a000000u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_orr_shifted(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm,
                           uint32_t stype, uint32_t shift);
static inline uint32_t arm64_eor_reg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x4a000000u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_eor_shifted(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm,
                           uint32_t stype, uint32_t shift);
static inline uint32_t arm64_mov_reg(bool sf64, uint32_t rd, uint32_t rm) {
    return arm64_orr_reg(sf64, rd, ARM64_XZR, rm);
}
static inline uint32_t arm64_neg_reg(bool sf64, uint32_t rd, uint32_t rm) {
    return arm64_sub_reg(sf64, rd, ARM64_XZR, rm);
}
static inline uint32_t arm64_mvn_reg(bool sf64, uint32_t rd, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x2a2003e0u | ((rm & 31u) << 16) | (rd & 31u);
}
static inline uint32_t arm64_orn_reg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x2a200000u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_eon_reg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x4a200000u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_cmp_reg(bool sf64, uint32_t rn, uint32_t rm) {
    return arm64_subs_reg(sf64, ARM64_XZR, rn, rm);
}
uint32_t arm64_cmp_shifted(bool sf64, uint32_t rn, uint32_t rm, uint32_t stype, uint32_t shift);
static inline uint32_t arm64_lslv(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x1ac02000u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_lsrv(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x1ac02400u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_asrv(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x1ac02800u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_rorv(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t arm64_lsl_imm(bool sf64, uint32_t rd, uint32_t rn, uint32_t shift);
uint32_t arm64_lsr_imm(bool sf64, uint32_t rd, uint32_t rn, uint32_t shift);
uint32_t arm64_asr_imm(bool sf64, uint32_t rd, uint32_t rn, uint32_t shift);
uint32_t arm64_ror_imm(bool sf64, uint32_t rd, uint32_t rn, uint32_t shift);
uint32_t arm64_ubfx(bool sf64, uint32_t rd, uint32_t rn, uint32_t lsb, uint32_t width);
uint32_t arm64_bfxil(bool sf64, uint32_t rd, uint32_t rn, uint32_t lsb, uint32_t width);
uint32_t arm64_sbfx(bool sf64, uint32_t rd, uint32_t rn, uint32_t lsb, uint32_t width);
uint32_t arm64_extr(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t lsb);
uint32_t arm64_vec_dup64_gp(uint32_t vd, uint32_t rn, uint32_t elem_bytes);
uint32_t arm64_vec_dup64_s0(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_dup_d1(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_mlal(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t src_eb, bool is_unsigned);
uint32_t arm64_vec_mull(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t src_eb, bool is_unsigned);
uint32_t arm64_vec_xtn(uint32_t vd, uint32_t vn, uint32_t dst_eb);
uint32_t arm64_vec_qxtn(uint32_t vd, uint32_t vn, uint32_t dst_eb, bool is_unsigned);
uint32_t arm64_vec_sqxtun(uint32_t vd, uint32_t vn, uint32_t dst_eb);
uint32_t arm64_vec_shll(uint32_t vd, uint32_t vn, uint32_t src_eb, uint32_t shift, bool is_unsigned);
uint32_t arm64_vec_shrn(uint32_t vd, uint32_t vn, uint32_t dst_eb, uint32_t shift);
uint32_t arm64_vec_sqrshrun(uint32_t vd, uint32_t vn, uint32_t dst_eb, uint32_t shift);
static inline uint32_t arm64_mul(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return arm64_sf_bit(sf64) | 0x1b007c00u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_madd(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra);
uint32_t arm64_msub(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra);
uint32_t arm64_smaddl(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra);
uint32_t arm64_smsubl(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra);
uint32_t arm64_umaddl(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra);
uint32_t arm64_umsubl(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra);
uint32_t arm64_umulh(uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t arm64_smulh(uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t arm64_sdiv(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t arm64_udiv(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t arm64_clz(bool sf64, uint32_t rd, uint32_t rn);
uint32_t arm64_rbit(bool sf64, uint32_t rd, uint32_t rn);
uint32_t arm64_rev16(uint32_t rd, uint32_t rn);
uint32_t arm64_rev(bool sf64, uint32_t rd, uint32_t rn);
uint32_t arm64_cnt_8b(uint32_t vd, uint32_t vn);
uint32_t arm64_addv_8b(uint32_t vd, uint32_t vn);
uint32_t arm64_umov_b0(uint32_t rd, uint32_t vn);
uint32_t arm64_dup_8h(uint32_t vd, uint32_t rn);
uint32_t arm64_uqsub_8h(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_ldp_q_off(uint32_t qt1, uint32_t qt2, uint32_t rn, int32_t byte_offset);
uint32_t arm64_stp_q_off(uint32_t qt1, uint32_t qt2, uint32_t rn, int32_t byte_offset);
uint32_t arm64_ldp_q_post(uint32_t qt1, uint32_t qt2, uint32_t rn, int32_t byte_offset);
uint32_t arm64_stp_q_post(uint32_t qt1, uint32_t qt2, uint32_t rn, int32_t byte_offset);
uint32_t arm64_ldp_fp_off(bool is_f64, uint32_t vt1, uint32_t vt2, uint32_t rn, int32_t byte_offset);
uint32_t arm64_stp_fp_off(bool is_f64, uint32_t vt1, uint32_t vt2, uint32_t rn, int32_t byte_offset);
uint32_t arm64_vec_mov(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_dup_gp(uint32_t vd, uint32_t rn, uint32_t elem_bytes);
uint32_t arm64_vec_dup_elem(uint32_t vd, uint32_t vn, uint32_t elem_bytes);
uint32_t arm64_vec_ins_d1(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_bsl_16b(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_fdiv(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_cmeq_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_cmgt_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_cmge_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_cmhi_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_cmhs_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_fcmeq(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_fcmgt(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_fcmge(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_ushr_d63(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_ushr_s31(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_umov_d1(uint32_t rd, uint32_t vn);
uint32_t arm64_vec_umov_s(uint32_t rd, uint32_t vn, uint32_t idx);
uint32_t arm64_vec_add_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes);
uint32_t arm64_vec_sub_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes);
uint32_t arm64_vec_mul_16b(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_mul_8h(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_mul_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_and_16b(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_orr_16b(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_eor_16b(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_smin_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes);
uint32_t arm64_vec_smax_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes);
uint32_t arm64_vec_umin_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes);
uint32_t arm64_vec_umax_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes);
uint32_t arm64_vec_smin_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_smax_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_umin_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_umax_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_ext_16b(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t imm4);
uint32_t arm64_vec_tbl1_16b(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_shl_imm(uint32_t vd, uint32_t vn, uint32_t elem_bytes, uint32_t shift);
uint32_t arm64_vec_ushr_imm(uint32_t vd, uint32_t vn, uint32_t elem_bytes, uint32_t shift);
uint32_t arm64_vec_sshr_imm(uint32_t vd, uint32_t vn, uint32_t elem_bytes, uint32_t shift);
uint32_t arm64_vec_cmeq_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes);
uint32_t arm64_vec_cmgt_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes);
uint32_t arm64_vec_cmge_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes);
uint32_t arm64_vec_cmhi_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes);
uint32_t arm64_vec_cmhs_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes);
uint32_t arm64_vec_addv_i(uint32_t vd, uint32_t vn, uint32_t elem_bytes);
uint32_t arm64_vec_sminv_i(uint32_t vd, uint32_t vn, uint32_t elem_bytes);
uint32_t arm64_vec_smaxv_i(uint32_t vd, uint32_t vn, uint32_t elem_bytes);
uint32_t arm64_vec_uminv_i(uint32_t vd, uint32_t vn, uint32_t elem_bytes);
uint32_t arm64_vec_umaxv_i(uint32_t vd, uint32_t vn, uint32_t elem_bytes);
uint32_t arm64_vec_umov_b0(uint32_t rd, uint32_t vn);
uint32_t arm64_vec_umov_h0(uint32_t rd, uint32_t vn);
uint32_t arm64_vec_umov_b(uint32_t rd, uint32_t vn, uint32_t idx);
uint32_t arm64_vec_fadd(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_fsub(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_fmul(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_mla_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_fmla(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_addv_4s(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_sminv_4s(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_smaxv_4s(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_uminv_4s(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_umaxv_4s(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_faddp_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_faddp_2s(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_faddp_2d(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_umov_s0(uint32_t rd, uint32_t vn);
uint32_t arm64_vec_umov_d0(uint32_t rd, uint32_t vn);
uint32_t arm64_vec_addp_2d(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_saddlp_2d(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_sadalp_2d(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_smull_2d(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_smlal_2d(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_smlal2_2d(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_fdiv(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_ins_d1(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_bsl_16b(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_bit_16b(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_bif_16b(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_not_16b(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_cmeq_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_cmgt_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_cmge_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_cmhi_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_cmhs_4s(uint32_t vd, uint32_t vn, uint32_t vm);
uint32_t arm64_vec_fcmeq(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_fcmgt(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_fcmge(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64);
uint32_t arm64_vec_ushr_d63(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_ushr_s31(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_umov_d1(uint32_t rd, uint32_t vn);
uint32_t arm64_vec_umov_s(uint32_t rd, uint32_t vn, uint32_t idx);
uint32_t arm64_ldp_q_post(uint32_t qt1, uint32_t qt2, uint32_t rn, int32_t byte_offset);
uint32_t arm64_stp_q_post(uint32_t qt1, uint32_t qt2, uint32_t rn, int32_t byte_offset);
uint32_t arm64_ldp_fp_off(bool is_f64, uint32_t vt1, uint32_t vt2, uint32_t rn, int32_t byte_offset);
uint32_t arm64_stp_fp_off(bool is_f64, uint32_t vt1, uint32_t vt2, uint32_t rn, int32_t byte_offset);
uint32_t arm64_bfxil(bool sf64, uint32_t rd, uint32_t rn, uint32_t lsb, uint32_t width);
uint32_t arm64_sbfx(bool sf64, uint32_t rd, uint32_t rn, uint32_t lsb, uint32_t width);
uint32_t arm64_extr(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t lsb);
uint32_t arm64_vec_dup64_gp(uint32_t vd, uint32_t rn, uint32_t elem_bytes);
uint32_t arm64_vec_dup64_s0(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_dup_d1(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_mlal(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t src_eb, bool is_unsigned);
uint32_t arm64_vec_mull(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t src_eb, bool is_unsigned);
uint32_t arm64_vec_xtn(uint32_t vd, uint32_t vn, uint32_t dst_eb);
uint32_t arm64_vec_qxtn(uint32_t vd, uint32_t vn, uint32_t dst_eb, bool is_unsigned);
uint32_t arm64_vec_sqxtun(uint32_t vd, uint32_t vn, uint32_t dst_eb);
uint32_t arm64_vec_shll(uint32_t vd, uint32_t vn, uint32_t src_eb, uint32_t shift, bool is_unsigned);
uint32_t arm64_vec_shrn(uint32_t vd, uint32_t vn, uint32_t dst_eb, uint32_t shift);
uint32_t arm64_vec_rshrn(uint32_t vd, uint32_t vn, uint32_t dst_eb, uint32_t shift);
uint32_t arm64_vec_sqrshrun(uint32_t vd, uint32_t vn, uint32_t dst_eb, uint32_t shift);
uint32_t arm64_vec_dot(uint32_t vd, uint32_t vn, uint32_t vm, bool is_q, bool is_unsigned);
uint32_t arm64_vec_fsqrt(uint32_t vd, uint32_t vn, bool is_q, bool is_f64);
uint32_t arm64_vec_fmax(uint32_t vd, uint32_t vn, uint32_t vm, bool is_q, bool is_f64);
uint32_t arm64_vec_fcvtzs(uint32_t vd, uint32_t vn, bool is_q, bool is_unsigned);
uint32_t arm64_vec_sqadd(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t eb, bool is_q, bool is_unsigned);
uint32_t arm64_vec_frintp(uint32_t vd, uint32_t vn, bool is_q, bool is_f64);
uint32_t arm64_vec_shl_d64(uint32_t vd, uint32_t vn, uint32_t vm, bool is_unsigned);
uint32_t arm64_vec_fcvtl_4s_4h(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_fcvtl2_4s_8h(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_fcvtn_4h_4s(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_fcvtn2_8h_4s(uint32_t vd, uint32_t vn);
uint32_t arm64_fcvt_h_to_s(uint32_t vd, uint32_t vn);
uint32_t arm64_fcvt_s_to_h(uint32_t vd, uint32_t vn);
uint32_t arm64_vec_f16_binop(uint32_t vd, uint32_t vn, uint32_t vm, bool is_q, uint32_t op);
uint32_t arm64_vec_f16_fma(uint32_t vd, uint32_t vn, uint32_t vm, bool is_q, bool is_sub);
uint32_t arm64_vec_f16_unop(uint32_t vd, uint32_t vn, bool is_q, uint32_t op);
uint32_t arm64_vec_ld1_h(uint32_t vt, uint32_t rn, bool is_q);
uint32_t arm64_vec_st1_h(uint32_t vt, uint32_t rn, bool is_q);
uint32_t arm64_vec_dup_s_lane(uint32_t vd, uint32_t vn, uint32_t lane);
uint32_t arm64_vec_umov_lane(uint32_t rd, uint32_t vn, uint32_t eb, uint32_t lane);
uint32_t arm64_scvtf_fp(bool is_f64, uint32_t vd, uint32_t vn);

/* Data processing — immediate & moves */
static inline uint32_t arm64_add_imm(bool sf64, uint32_t rd, uint32_t rn, uint32_t imm12, bool shift12) {
    ZEUS_ASSERT(imm12 <= 0xfffu);
    return arm64_sf_bit(sf64) | 0x11000000u | ((shift12 ? 1u : 0u) << 22) |
           ((imm12 & 0xfffu) << 10) | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_sub_imm(bool sf64, uint32_t rd, uint32_t rn, uint32_t imm12, bool shift12) {
    ZEUS_ASSERT(imm12 <= 0xfffu);
    return arm64_sf_bit(sf64) | 0x51000000u | ((shift12 ? 1u : 0u) << 22) |
           ((imm12 & 0xfffu) << 10) | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_cmp_imm(bool sf64, uint32_t rn, uint32_t imm12) {
    ZEUS_ASSERT(imm12 <= 0xfffu);
    return arm64_sf_bit(sf64) | 0x7100001fu | ((imm12 & 0xfffu) << 10) | ((rn & 31u) << 5);
}
static inline uint32_t arm64_cmp_imm_sh(bool sf64, uint32_t rn, uint32_t imm12, bool shift12) {
    ZEUS_ASSERT(imm12 <= 0xfffu);
    return arm64_sf_bit(sf64) | 0x7100001fu | ((shift12 ? 1u : 0u) << 22) |
           ((imm12 & 0xfffu) << 10) | ((rn & 31u) << 5);
}
static inline uint32_t arm64_cmn_imm(bool sf64, uint32_t rn, uint32_t imm12) {
    ZEUS_ASSERT(imm12 <= 0xfffu);
    return arm64_sf_bit(sf64) | 0x3100001fu | ((imm12 & 0xfffu) << 10) | ((rn & 31u) << 5);
}
bool arm64_encode_bitmask_run(bool sf64, uint64_t mask, uint32_t *out_n,
                              uint32_t *out_immr, uint32_t *out_imms);
uint32_t arm64_and_imm_raw(bool sf64, uint32_t rd, uint32_t rn,
                           uint32_t n, uint32_t immr, uint32_t imms);
uint32_t arm64_orr_imm_raw(bool sf64, uint32_t rd, uint32_t rn,
                           uint32_t n, uint32_t immr, uint32_t imms);
uint32_t arm64_eor_imm_raw(bool sf64, uint32_t rd, uint32_t rn,
                           uint32_t n, uint32_t immr, uint32_t imms);
uint32_t arm64_tst_imm_raw(bool sf64, uint32_t rn,
                           uint32_t n, uint32_t immr, uint32_t imms);
static inline uint32_t arm64_mov_sp(uint32_t rd, uint32_t rn) {
    return arm64_add_imm(true, rd, rn, 0u, false);
}
static inline uint32_t arm64_movz(bool sf64, uint32_t rd, uint16_t imm16, uint32_t hw) {
    ZEUS_ASSERT(hw < (sf64 ? 4u : 2u));
    return arm64_sf_bit(sf64) | 0x52800000u | ((hw & 3u) << 21) |
           ((uint32_t)imm16 << 5) | (rd & 31u);
}
static inline uint32_t arm64_movn(bool sf64, uint32_t rd, uint16_t imm16, uint32_t hw) {
    ZEUS_ASSERT(hw < (sf64 ? 4u : 2u));
    return arm64_sf_bit(sf64) | 0x12800000u | ((hw & 3u) << 21) |
           ((uint32_t)imm16 << 5) | (rd & 31u);
}
static inline uint32_t arm64_movk(bool sf64, uint32_t rd, uint16_t imm16, uint32_t hw) {
    ZEUS_ASSERT(hw < (sf64 ? 4u : 2u));
    return arm64_sf_bit(sf64) | 0x72800000u | ((hw & 3u) << 21) |
           ((uint32_t)imm16 << 5) | (rd & 31u);
}

/* Conditional & extensions */
uint32_t arm64_ccmp_reg(bool sf64, uint32_t rn, uint32_t rm, uint32_t nzcv, Arm64Cond cond);
uint32_t arm64_ccmp_imm(bool sf64, uint32_t rn, uint32_t imm5, uint32_t nzcv, Arm64Cond cond);
static inline uint32_t arm64_cset(bool sf64, uint32_t rd, Arm64Cond cond) {
    uint32_t inv = ((uint32_t)cond ^ 1u) & 0xfu;
    return arm64_sf_bit(sf64) | 0x1a9f07e0u | (inv << 12) | (rd & 31u);
}
uint32_t arm64_csel(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, Arm64Cond cond);
uint32_t arm64_csinc(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, Arm64Cond cond);
uint32_t arm64_csinv(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, Arm64Cond cond);
uint32_t arm64_csneg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, Arm64Cond cond);
static inline uint32_t arm64_sxtb(bool sf64, uint32_t rd, uint32_t rn) {
    return (sf64 ? 0x93401c00u : 0x13001c00u) | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_sxth(bool sf64, uint32_t rd, uint32_t rn) {
    return (sf64 ? 0x93403c00u : 0x13003c00u) | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_sxtw(uint32_t rd, uint32_t rn) {
    return 0x93407c00u | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_uxtb(uint32_t rd, uint32_t rn) {
    return 0x53001c00u | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_uxth(uint32_t rd, uint32_t rn) {
    return 0x53003c00u | ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_brk(uint16_t imm16) {
    return 0xd4200000u | ((uint32_t)imm16 << 5);
}

/* Memory access */
static inline uint32_t arm64_ldr_uoff(uint32_t bytes, uint32_t rt, uint32_t rn, uint32_t byte_offset) {
    uint32_t base = 0u;
    uint32_t shift = 0u;
    switch (bytes) {
        case 1u: base = 0x39400000u; shift = 0u; break;
        case 2u: base = 0x79400000u; shift = 1u; break;
        case 4u: base = 0xb9400000u; shift = 2u; break;
        case 8u: base = 0xf9400000u; shift = 3u; break;
        default: ZEUS_UNREACHABLE();
    }
    ZEUS_ASSERT((byte_offset & ((1u << shift) - 1u)) == 0u);
    uint32_t scaled = byte_offset >> shift;
    ZEUS_ASSERT(scaled <= 0xfffu);
    return base | (scaled << 10) | ((rn & 31u) << 5) | (rt & 31u);
}
uint32_t arm64_ldrs_uoff(uint32_t bytes, bool sf64, uint32_t rt, uint32_t rn, uint32_t byte_offset);
static inline uint32_t arm64_str_uoff(uint32_t bytes, uint32_t rt, uint32_t rn, uint32_t byte_offset) {
    uint32_t base = 0u;
    uint32_t shift = 0u;
    switch (bytes) {
        case 1u: base = 0x39000000u; shift = 0u; break;
        case 2u: base = 0x79000000u; shift = 1u; break;
        case 4u: base = 0xb9000000u; shift = 2u; break;
        case 8u: base = 0xf9000000u; shift = 3u; break;
        default: ZEUS_UNREACHABLE();
    }
    ZEUS_ASSERT((byte_offset & ((1u << shift) - 1u)) == 0u);
    uint32_t scaled = byte_offset >> shift;
    ZEUS_ASSERT(scaled <= 0xfffu);
    return base | (scaled << 10) | ((rn & 31u) << 5) | (rt & 31u);
}
uint32_t arm64_ldur(uint32_t bytes, uint32_t rt, uint32_t rn, int32_t simm9);
uint32_t arm64_ldurs(uint32_t bytes, bool sf64, uint32_t rt, uint32_t rn, int32_t simm9);
uint32_t arm64_stur(uint32_t bytes, uint32_t rt, uint32_t rn, int32_t simm9);
uint32_t arm64_ldr_reg(uint32_t bytes, uint32_t rt, uint32_t rn, uint32_t rm,
                       uint32_t option, bool scale);
uint32_t arm64_ldrs_reg(uint32_t bytes, bool sf64, uint32_t rt, uint32_t rn, uint32_t rm,
                        uint32_t option, bool scale);
uint32_t arm64_ldrsw_reg_lsl2(uint32_t rt, uint32_t rn, uint32_t rm);
uint32_t arm64_str_reg(uint32_t bytes, uint32_t rt, uint32_t rn, uint32_t rm,
                       uint32_t option, bool scale);
static inline uint32_t arm64_stp_pre(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t byte_offset) {
    ZEUS_ASSERT((byte_offset % 8) == 0);
    int32_t imm7 = byte_offset / 8;
    ZEUS_ASSERT(imm7 >= -64 && imm7 <= 63);
    return 0xa9800000u | (((uint32_t)imm7 & 0x7fu) << 15) |
           ((rt2 & 31u) << 10) | ((rn & 31u) << 5) | (rt1 & 31u);
}
static inline uint32_t arm64_ldp_post(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t byte_offset) {
    ZEUS_ASSERT((byte_offset % 8) == 0);
    int32_t imm7 = byte_offset / 8;
    ZEUS_ASSERT(imm7 >= -64 && imm7 <= 63);
    return 0xa8c00000u | (((uint32_t)imm7 & 0x7fu) << 15) |
           ((rt2 & 31u) << 10) | ((rn & 31u) << 5) | (rt1 & 31u);
}
static inline uint32_t arm64_stp_off(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t byte_offset) {
    ZEUS_ASSERT((byte_offset % 8) == 0);
    int32_t imm7 = byte_offset / 8;
    ZEUS_ASSERT(imm7 >= -64 && imm7 <= 63);
    return 0xa9000000u | (((uint32_t)imm7 & 0x7fu) << 15) |
           ((rt2 & 31u) << 10) | ((rn & 31u) << 5) | (rt1 & 31u);
}
static inline uint32_t arm64_ldp_off(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t byte_offset) {
    ZEUS_ASSERT((byte_offset % 8) == 0);
    int32_t imm7 = byte_offset / 8;
    ZEUS_ASSERT(imm7 >= -64 && imm7 <= 63);
    return 0xa9400000u | (((uint32_t)imm7 & 0x7fu) << 15) |
           ((rt2 & 31u) << 10) | ((rn & 31u) << 5) | (rt1 & 31u);
}
static inline uint32_t arm64_stp_w_off(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t byte_offset) {
    ZEUS_ASSERT((byte_offset % 4) == 0);
    int32_t imm7 = byte_offset / 4;
    ZEUS_ASSERT(imm7 >= -64 && imm7 <= 63);
    return 0x29000000u | (((uint32_t)imm7 & 0x7fu) << 15) |
           ((rt2 & 31u) << 10) | ((rn & 31u) << 5) | (rt1 & 31u);
}
static inline uint32_t arm64_ldp_w_off(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t byte_offset) {
    ZEUS_ASSERT((byte_offset % 4) == 0);
    int32_t imm7 = byte_offset / 4;
    ZEUS_ASSERT(imm7 >= -64 && imm7 <= 63);
    return 0x29400000u | (((uint32_t)imm7 & 0x7fu) << 15) |
           ((rt2 & 31u) << 10) | ((rn & 31u) << 5) | (rt1 & 31u);
}
uint32_t arm64_ldr_lit64(uint32_t rt, int32_t inst_offset);

/* PC-relative & branches */
static inline bool arm64_imm26_fits(int64_t inst_offset) {
    return inst_offset >= -(INT64_C(1) << 25) && inst_offset < (INT64_C(1) << 25);
}
static inline bool arm64_imm19_fits(int64_t inst_offset) {
    return inst_offset >= -(INT64_C(1) << 18) && inst_offset < (INT64_C(1) << 18);
}
static inline bool arm64_imm14_fits(int64_t inst_offset) {
    return inst_offset >= -(INT64_C(1) << 13) && inst_offset < (INT64_C(1) << 13);
}
static inline bool arm64_adr_fits(int64_t byte_offset) {
    return byte_offset >= -(INT64_C(1) << 20) && byte_offset < (INT64_C(1) << 20);
}
uint32_t arm64_adr(uint32_t rd, int32_t byte_offset);
static inline uint32_t arm64_adrp(uint32_t rd, int32_t page_offset) {
    uint32_t u = (uint32_t)page_offset;
    uint32_t immlo = u & 0x3u;
    uint32_t immhi = (u >> 2) & 0x7ffffu;
    return 0x90000000u | (immlo << 29) | (immhi << 5) | (rd & 31u);
}
static inline uint32_t arm64_b(int32_t inst_offset) {
    ZEUS_ASSERT(arm64_imm26_fits(inst_offset));
    return 0x14000000u | ((uint32_t)inst_offset & 0x03ffffffu);
}
static inline uint32_t arm64_bl(int32_t inst_offset) {
    ZEUS_ASSERT(arm64_imm26_fits(inst_offset));
    return 0x94000000u | ((uint32_t)inst_offset & 0x03ffffffu);
}
static inline uint32_t arm64_b_cond(Arm64Cond cond, int32_t inst_offset) {
    ZEUS_ASSERT(arm64_imm19_fits(inst_offset));
    return 0x54000000u | (((uint32_t)inst_offset & 0x7ffffu) << 5) | ((uint32_t)cond & 0xfu);
}
static inline uint32_t arm64_cbz(bool sf64, uint32_t rt, int32_t inst_offset) {
    ZEUS_ASSERT(arm64_imm19_fits(inst_offset));
    return arm64_sf_bit(sf64) | 0x34000000u | (((uint32_t)inst_offset & 0x7ffffu) << 5) | (rt & 31u);
}
static inline uint32_t arm64_cbnz(bool sf64, uint32_t rt, int32_t inst_offset) {
    ZEUS_ASSERT(arm64_imm19_fits(inst_offset));
    return arm64_sf_bit(sf64) | 0x35000000u | (((uint32_t)inst_offset & 0x7ffffu) << 5) | (rt & 31u);
}
uint32_t arm64_tbz(uint32_t rt, uint32_t bit, int32_t inst_offset);
uint32_t arm64_tbnz(uint32_t rt, uint32_t bit, int32_t inst_offset);
static inline uint32_t arm64_br(uint32_t rn) {
    return 0xd61f0000u | ((rn & 31u) << 5);
}
static inline uint32_t arm64_blr(uint32_t rn) {
    return 0xd63f0000u | ((rn & 31u) << 5);
}
static inline uint32_t arm64_ret(void) {
    return 0xd65f03c0u;
}

/* Scalar Floating-Point (S = 32-bit float, D = 64-bit double) */
uint32_t arm64_fadd(bool is_f64, uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t arm64_fsub(bool is_f64, uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t arm64_fmul(bool is_f64, uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t arm64_fmadd(bool is_f64, uint32_t vd, uint32_t vn, uint32_t vm, uint32_t va);
uint32_t arm64_fmsub(bool is_f64, uint32_t vd, uint32_t vn, uint32_t vm, uint32_t va);
uint32_t arm64_fdiv(bool is_f64, uint32_t rd, uint32_t rn, uint32_t rm);
uint32_t arm64_fneg(bool is_f64, uint32_t rd, uint32_t rn);
uint32_t arm64_fabs(bool is_f64, uint32_t rd, uint32_t rn);
uint32_t arm64_fsqrt(bool is_f64, uint32_t rd, uint32_t rn);
uint32_t arm64_frintm(bool is_f64, uint32_t rd, uint32_t rn);
uint32_t arm64_frintp(bool is_f64, uint32_t rd, uint32_t rn);
uint32_t arm64_frintz(bool is_f64, uint32_t rd, uint32_t rn);
uint32_t arm64_frinta(bool is_f64, uint32_t rd, uint32_t rn);
uint32_t arm64_fcsel(bool is_f64, uint32_t rd, uint32_t rn, uint32_t rm, Arm64Cond cond);
uint32_t arm64_fmov_reg(bool is_f64, uint32_t rd, uint32_t rn);
uint32_t arm64_fcmp(bool is_f64, uint32_t rn, uint32_t rm);
uint32_t arm64_fcvt_s_to_d(uint32_t rd, uint32_t rn);
uint32_t arm64_fcvt_d_to_s(uint32_t rd, uint32_t rn);
uint32_t arm64_fmov_gp_to_fp(bool is_f64, uint32_t vd, uint32_t rn);
uint32_t arm64_fmov_fp_to_gp(bool is_f64, uint32_t rd, uint32_t vn);
uint32_t arm64_scvtf(bool int64, bool is_f64, uint32_t vd, uint32_t rn);
uint32_t arm64_ucvtf(bool int64, bool is_f64, uint32_t vd, uint32_t rn);
uint32_t arm64_fcvtzs(bool int64, bool is_f64, uint32_t rd, uint32_t vn);
uint32_t arm64_fcvtzu(bool int64, bool is_f64, uint32_t rd, uint32_t vn);
uint32_t arm64_ldr_fp_uoff(bool is_f64, uint32_t vt, uint32_t rn, uint32_t byte_offset);
uint32_t arm64_str_fp_uoff(bool is_f64, uint32_t vt, uint32_t rn, uint32_t byte_offset);
uint32_t arm64_ldr_h_uoff(uint32_t vt, uint32_t rn, uint32_t byte_offset);
uint32_t arm64_ldur_h(uint32_t vt, uint32_t rn, int32_t simm9);
uint32_t arm64_ldr_q_uoff(uint32_t vt, uint32_t rn, uint32_t byte_offset);
uint32_t arm64_str_q_uoff(uint32_t vt, uint32_t rn, uint32_t byte_offset);
uint32_t arm64_ldur_q(uint32_t vt, uint32_t rn, int32_t simm9);
uint32_t arm64_stur_q(uint32_t vt, uint32_t rn, int32_t simm9);
uint32_t arm64_ldur_fp(bool is_f64, uint32_t vt, uint32_t rn, int32_t simm9);
uint32_t arm64_stur_fp(bool is_f64, uint32_t vt, uint32_t rn, int32_t simm9);
uint32_t arm64_ldr_fp_reg(bool is_f64, uint32_t vt, uint32_t rn, uint32_t rm,
                          uint32_t option, bool scale);
uint32_t arm64_str_fp_reg(bool is_f64, uint32_t vt, uint32_t rn, uint32_t rm,
                          uint32_t option, bool scale);

/* Atomic exclusive load/store, acquire/release & memory barriers (ARMv8.0) */
static inline uint32_t arm64_ldar(uint32_t bytes, uint32_t rt, uint32_t rn) {
    uint32_t sz = (bytes == 1u) ? 0u : ((bytes == 2u) ? 1u : ((bytes == 4u) ? 2u : 3u));
    return (sz << 30) | 0x08dffc00u | ((rn & 31u) << 5) | (rt & 31u);
}
static inline uint32_t arm64_stlr(uint32_t bytes, uint32_t rt, uint32_t rn) {
    uint32_t sz = (bytes == 1u) ? 0u : ((bytes == 2u) ? 1u : ((bytes == 4u) ? 2u : 3u));
    return (sz << 30) | 0x089ffc00u | ((rn & 31u) << 5) | (rt & 31u);
}
static inline uint32_t arm64_ldxr(uint32_t bytes, uint32_t rt, uint32_t rn) {
    uint32_t sz = (bytes == 1u) ? 0u : ((bytes == 2u) ? 1u : ((bytes == 4u) ? 2u : 3u));
    return (sz << 30) | 0x085f7c00u | ((rn & 31u) << 5) | (rt & 31u);
}
static inline uint32_t arm64_stxr(uint32_t bytes, uint32_t rs, uint32_t rt, uint32_t rn) {
    uint32_t sz = (bytes == 1u) ? 0u : ((bytes == 2u) ? 1u : ((bytes == 4u) ? 2u : 3u));
    return (sz << 30) | 0x08007c00u | ((rs & 31u) << 16) | ((rn & 31u) << 5) | (rt & 31u);
}
static inline uint32_t arm64_ldaxr(uint32_t bytes, uint32_t rt, uint32_t rn) {
    uint32_t sz = (bytes == 1u) ? 0u : ((bytes == 2u) ? 1u : ((bytes == 4u) ? 2u : 3u));
    return (sz << 30) | 0x085ffc00u | ((rn & 31u) << 5) | (rt & 31u);
}
static inline uint32_t arm64_stlxr(uint32_t bytes, uint32_t rs, uint32_t rt, uint32_t rn) {
    uint32_t sz = (bytes == 1u) ? 0u : ((bytes == 2u) ? 1u : ((bytes == 4u) ? 2u : 3u));
    return (sz << 30) | 0x0800fc00u | ((rs & 31u) << 16) | ((rn & 31u) << 5) | (rt & 31u);
}
/* ARMv8.1 LSE single-instruction atomics (golden-verified vs Apple as):
 * opc: 0=LDADD, 1=LDCLR, 2=LDEOR, 3=LDSET, 8=SWP */
static inline uint32_t arm64_lse_rmw(uint32_t bytes, uint32_t opc, bool acq, bool rel,
                                     uint32_t rs, uint32_t rt, uint32_t rn) {
    uint32_t sz = (bytes == 1u) ? 0u : ((bytes == 2u) ? 1u : ((bytes == 4u) ? 2u : 3u));
    return (sz << 30) | 0x38200000u | ((acq ? 1u : 0u) << 23) | ((rel ? 1u : 0u) << 22) |
           ((rs & 31u) << 16) | ((opc & 15u) << 12) | ((rn & 31u) << 5) | (rt & 31u);
}
static inline uint32_t arm64_cas(uint32_t bytes, bool acq, bool rel,
                                 uint32_t rs, uint32_t rt, uint32_t rn) {
    uint32_t sz = (bytes == 1u) ? 0u : ((bytes == 2u) ? 1u : ((bytes == 4u) ? 2u : 3u));
    return (sz << 30) | 0x08a07c00u | ((acq ? 1u : 0u) << 22) | ((rs & 31u) << 16) |
           ((rel ? 1u : 0u) << 15) | ((rn & 31u) << 5) | (rt & 31u);
}
static inline uint32_t arm64_ldaxp(uint32_t rt1, uint32_t rt2, uint32_t rn) {
    return 0xc87f8000u | ((rt2 & 31u) << 10) | ((rn & 31u) << 5) | (rt1 & 31u);
}
static inline uint32_t arm64_stlxp(uint32_t rs, uint32_t rt1, uint32_t rt2, uint32_t rn) {
    return 0xc8208000u | ((rs & 31u) << 16) | ((rt2 & 31u) << 10) | ((rn & 31u) << 5) | (rt1 & 31u);
}
static inline uint32_t arm64_yield(void) {
    return 0xd503203fu;
}
static inline uint32_t arm64_clrex(void) {
    return 0xd5033f5fu;
}
static inline uint32_t arm64_dmb_ishld(void) {
    return 0xd50339bfu;
}
static inline uint32_t arm64_dmb_ishst(void) {
    return 0xd5033abfu;
}
static inline uint32_t arm64_dmb_ish(void) {
    return 0xd5033bbfu;
}

/* ARMv8 Hardware CRC32 & Crypto (AES / SHA-256) instructions (golden-verified vs Apple as) */
static inline uint32_t arm64_crc32(uint32_t sub, uint32_t rd, uint32_t rn, uint32_t rm) {
    /* sub: 0=b, 1=h, 2=w, 3=x(64b), 4=cb, 5=ch, 6=cw, 7=cx(64b) */
    uint32_t sz = sub & 3u;
    uint32_t c_bit = (sub >> 2) & 1u;
    uint32_t sf = (sz == 3u) ? (1u << 31) : 0u;
    return sf | 0x1ac04000u | ((rm & 31u) << 16) | (c_bit << 12) | (sz << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}
static inline uint32_t arm64_aese(uint32_t vd, uint32_t vn) {
    return 0x4e284800u | ((vn & 31u) << 5) | (vd & 31u);
}
static inline uint32_t arm64_aesd(uint32_t vd, uint32_t vn) {
    return 0x4e285800u | ((vn & 31u) << 5) | (vd & 31u);
}
static inline uint32_t arm64_aesmc(uint32_t vd, uint32_t vn) {
    return 0x4e286800u | ((vn & 31u) << 5) | (vd & 31u);
}
static inline uint32_t arm64_aesimc(uint32_t vd, uint32_t vn) {
    return 0x4e287800u | ((vn & 31u) << 5) | (vd & 31u);
}
static inline uint32_t arm64_sha256h(uint32_t qd, uint32_t qn, uint32_t vm) {
    return 0x5e004000u | ((vm & 31u) << 16) | ((qn & 31u) << 5) | (qd & 31u);
}
static inline uint32_t arm64_sha256h2(uint32_t qd, uint32_t qn, uint32_t vm) {
    return 0x5e005000u | ((vm & 31u) << 16) | ((qn & 31u) << 5) | (qd & 31u);
}
static inline uint32_t arm64_sha256su0(uint32_t vd, uint32_t vn) {
    return 0x5e282800u | ((vn & 31u) << 5) | (vd & 31u);
}
static inline uint32_t arm64_sha256su1(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x5e006000u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}

/* Thread pointer register read: MRS Xd, TPIDR_EL0 */
static inline uint32_t arm64_mrs_tpidr_el0(uint32_t rd) {
    return 0xd53bd040u | (rd & 31u);
}

/* Multi-instruction helpers */
bool arm64_emit_mov_imm64(ZeusBuf *buf, uint32_t rd, uint64_t val);

#endif /* ZEUS_ARM64_ENC_H */
