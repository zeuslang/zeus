#include "backend/arm64/arm64_enc.h"
#include "core/buf.h"
#include "core/zeus_core.h"

#include <stdio.h>
#include <stdlib.h>

static int g_tests = 0;

#define CHECK_EQ32(actual, expected)                                                          \
    do {                                                                                      \
        uint32_t _a = (actual);                                                               \
        uint32_t _e = (expected);                                                             \
        if (_a != _e) {                                                                       \
            fprintf(stderr, "FAIL: %s:%d: got 0x%08x, expected 0x%08x (%s)\n",                \
                    __FILE__, __LINE__, _a, _e, #actual);                                     \
            exit(1);                                                                          \
        }                                                                                     \
        g_tests++;                                                                            \
    } while (0)

int main(void) {
    /* Prologue / epilogue / veneer golden words */
    CHECK_EQ32(arm64_stp_pre(ARM64_FP, ARM64_LR, ARM64_SP, -16), 0xa9bf7bfdu);
    CHECK_EQ32(arm64_ldp_post(ARM64_FP, ARM64_LR, ARM64_SP, 16), 0xa8c17bfdu);
    CHECK_EQ32(arm64_mov_sp(ARM64_FP, ARM64_SP), 0x910003fdu);
    CHECK_EQ32(arm64_mov_sp(ARM64_SP, ARM64_FP), 0x910003bfu);
    CHECK_EQ32(arm64_ret(), 0xd65f03c0u);
    CHECK_EQ32(arm64_ldr_lit64(ARM64_X16, 2), 0x58000050u);
    CHECK_EQ32(arm64_br(ARM64_X16), 0xd61f0200u);
    CHECK_EQ32(arm64_blr(ARM64_X16), 0xd63f0200u);

    /* ALU & shift & mul/div golden words */
    CHECK_EQ32(arm64_add_reg(true, ARM64_X0, ARM64_X1, ARM64_X2), 0x8b020020u);
    CHECK_EQ32(arm64_add_lsl(true, ARM64_X0, ARM64_X1, ARM64_X2, 3u), 0x8b020c20u);
    CHECK_EQ32(arm64_sub_reg(false, ARM64_X0, ARM64_X1, ARM64_X2), 0x4b020020u);
    CHECK_EQ32(arm64_sub_lsl(false, ARM64_X0, ARM64_X1, ARM64_X2, 2u), 0x4b020820u);
    CHECK_EQ32(arm64_cmp_reg(true, ARM64_X9, ARM64_X10), 0xeb0a013fu);
    CHECK_EQ32(arm64_cset(false, ARM64_X0, ARM64_COND_EQ), 0x1a9f17e0u);
    CHECK_EQ32(arm64_cset(false, ARM64_X0, ARM64_COND_LT), 0x1a9fa7e0u);
    CHECK_EQ32(arm64_mul(true, ARM64_X0, ARM64_X1, ARM64_X2), 0x9b027c20u);
    CHECK_EQ32(arm64_madd(true, ARM64_X0, ARM64_X1, ARM64_X2, ARM64_X3), 0x9b020c20u);
    CHECK_EQ32(arm64_madd(false, ARM64_X4, ARM64_X5, ARM64_X6, ARM64_X7), 0x1b061ca4u);
    CHECK_EQ32(arm64_sdiv(false, ARM64_X0, ARM64_X1, ARM64_X2), 0x1ac20c20u);
    CHECK_EQ32(arm64_udiv(true, ARM64_X0, ARM64_X1, ARM64_X2), 0x9ac20820u);
    CHECK_EQ32(arm64_msub(true, ARM64_X9, ARM64_X11, ARM64_X10, ARM64_X9), 0x9b0aa569u);

    /* Extensions */
    CHECK_EQ32(arm64_sxtb(true, ARM64_X0, ARM64_X1), 0x93401c20u);
    CHECK_EQ32(arm64_sxth(false, ARM64_X0, ARM64_X1), 0x13003c20u);
    CHECK_EQ32(arm64_sxtw(ARM64_X0, ARM64_X1), 0x93407c20u);
    CHECK_EQ32(arm64_uxtb(ARM64_X0, ARM64_X1), 0x53001c20u);
    CHECK_EQ32(arm64_uxth(ARM64_X0, ARM64_X1), 0x53003c20u);

    /* Memory & branches */
    CHECK_EQ32(arm64_ldr_uoff(8u, ARM64_X0, ARM64_SP, 16u), 0xf9400be0u);
    CHECK_EQ32(arm64_str_uoff(4u, ARM64_X1, ARM64_X9, 8u), 0xb9000921u);
    CHECK_EQ32(arm64_b(4), 0x14000004u);
    CHECK_EQ32(arm64_b(-1), 0x17ffffffu);
    CHECK_EQ32(arm64_bl(1), 0x94000001u);
    CHECK_EQ32(arm64_cbz(false, ARM64_X9, 2), 0x34000049u);
    CHECK_EQ32(arm64_cbnz(true, ARM64_X9, -2), 0xb5ffffc9u);
    CHECK_EQ32(arm64_adrp(ARM64_X9, 1), 0xb0000009u);

    /* Scalar FP golden words */
    CHECK_EQ32(arm64_fadd(true, 0u, 0u, 1u), 0x1e612800u);
    CHECK_EQ32(arm64_fsub(false, 0u, 1u, 2u), 0x1e223820u);
    CHECK_EQ32(arm64_fmul(true, 2u, 3u, 4u), 0x1e640862u);
    CHECK_EQ32(arm64_fdiv(false, 0u, 0u, 1u), 0x1e211800u);
    CHECK_EQ32(arm64_fneg(true, 0u, 0u), 0x1e614000u);
    CHECK_EQ32(arm64_fabs(true, 2u, 2u), 0x1e60c042u);
    CHECK_EQ32(arm64_fabs(false, 1u, 3u), 0x1e20c061u);
    CHECK_EQ32(arm64_fsqrt(true, 0u, 1u), 0x1e61c020u);
    CHECK_EQ32(arm64_fsqrt(false, 4u, 5u), 0x1e21c0a4u);
    CHECK_EQ32(arm64_fcmp(true, 0u, 1u), 0x1e612000u);
    CHECK_EQ32(arm64_fcvt_s_to_d(0u, 0u), 0x1e22c000u);
    CHECK_EQ32(arm64_fcvt_d_to_s(0u, 0u), 0x1e624000u);
    CHECK_EQ32(arm64_fmov_gp_to_fp(true, 0u, ARM64_X9), 0x9e670120u);
    CHECK_EQ32(arm64_fmov_fp_to_gp(true, ARM64_X9, 0u), 0x9e660009u);
    CHECK_EQ32(arm64_scvtf(true, true, 0u, ARM64_X9), 0x9e620120u);
    CHECK_EQ32(arm64_ucvtf(false, false, 0u, ARM64_X9), 0x1e230120u);
    CHECK_EQ32(arm64_fcvtzs(true, true, ARM64_X9, 0u), 0x9e780009u);
    CHECK_EQ32(arm64_fcvtzu(false, false, ARM64_X9, 0u), 0x1e390009u);
    CHECK_EQ32(arm64_ldr_fp_uoff(true, 0u, ARM64_X9, 8u), 0xfd400520u);
    CHECK_EQ32(arm64_str_fp_uoff(false, 1u, ARM64_X9, 4u), 0xbd000521u);
    CHECK_EQ32(arm64_ldr_fp_reg(true, 0u, 1u, 2u, 3u, true), 0xfc627820u);
    CHECK_EQ32(arm64_str_fp_reg(false, 0u, 1u, 2u, 3u, true), 0xbc227820u);

    /* Immediate shifts, paired STP/LDP offset, TBZ/TBNZ */
    CHECK_EQ32(arm64_lsr_imm(false, 0u, 1u, 1u), 0x53017c20u);
    CHECK_EQ32(arm64_lsr_imm(true, 0u, 1u, 1u), 0xd341fc20u);
    CHECK_EQ32(arm64_lsl_imm(false, 0u, 1u, 2u), 0x531e7420u);
    CHECK_EQ32(arm64_lsl_imm(true, 0u, 1u, 3u), 0xd37df020u);
    CHECK_EQ32(arm64_asr_imm(false, 0u, 1u, 1u), 0x13017c20u);
    CHECK_EQ32(arm64_stp_off(19u, 20u, ARM64_SP, 0), 0xa90053f3u);
    CHECK_EQ32(arm64_ldp_off(19u, 20u, ARM64_SP, 16), 0xa94153f3u);
    CHECK_EQ32(arm64_tbz(19u, 0u, 4), 0x36000093u);
    CHECK_EQ32(arm64_tbnz(19u, 33u, 2), 0xb7080053u);

    /* Register-indexed load/store (SXTW & LSL scaled) */
    CHECK_EQ32(arm64_str_reg(1u, ARM64_XZR, 13u, 15u, 6u, false), 0x382fc9bfu);
    CHECK_EQ32(arm64_ldr_reg(1u, 14u, 13u, 22u, 6u, false), 0x3876c9aeu);
    CHECK_EQ32(arm64_ldr_reg(4u, 0u, 1u, 2u, 3u, true), 0xb8627820u);
    CHECK_EQ32(arm64_ldrsw_reg_lsl2(ARM64_X11, ARM64_X10, ARM64_X9), 0xb8a9794bu);
    CHECK_EQ32(arm64_ldrs_uoff(1u, false, 0u, 1u, 3u), 0x39c00c20u);
    CHECK_EQ32(arm64_ldrs_uoff(1u, true, 0u, 1u, 3u), 0x39800c20u);
    CHECK_EQ32(arm64_ldrs_uoff(2u, false, 0u, 1u, 6u), 0x79c00c20u);
    CHECK_EQ32(arm64_ldrs_uoff(2u, true, 0u, 1u, 6u), 0x79800c20u);
    CHECK_EQ32(arm64_ldrs_uoff(4u, true, 0u, 1u, 12u), 0xb9800c20u);
    CHECK_EQ32(arm64_ldrs_reg(1u, false, 0u, 1u, 2u, 6u, false), 0x38e2c820u);
    CHECK_EQ32(arm64_ldrs_reg(1u, true, 0u, 1u, 2u, 3u, false), 0x38a26820u);
    CHECK_EQ32(arm64_ldrs_reg(2u, false, 0u, 1u, 2u, 3u, true), 0x78e27820u);
    CHECK_EQ32(arm64_ldrs_reg(2u, true, 0u, 1u, 2u, 6u, true), 0x78a2d820u);
    CHECK_EQ32(arm64_ldrs_reg(4u, true, 0u, 1u, 2u, 3u, true), 0xb8a27820u);
    CHECK_EQ32(arm64_cmn_imm(false, 0u, 1u), 0x3100041fu);
    CHECK_EQ32(arm64_cmn_imm(true, 0u, 4095u), 0xb13ffc1fu);
    CHECK_EQ32(arm64_ubfx(false, 15u, 27u, 16u, 8u), 0x53105f6fu);
    CHECK_EQ32(arm64_ubfx(true, 0u, 1u, 8u, 16u), 0xd3485c20u);
    CHECK_EQ32(arm64_ror_imm(false, 0u, 1u, 16u), 0x13814020u);
    CHECK_EQ32(arm64_ror_imm(true, 0u, 1u, 24u), 0x93c16020u);
    CHECK_EQ32(arm64_rorv(false, 2u, 3u, 4u), 0x1ac42c62u);
    CHECK_EQ32(arm64_rorv(true, 2u, 3u, 4u), 0x9ac42c62u);
    CHECK_EQ32(arm64_smaddl(0u, 1u, 2u, 3u), 0x9b220c20u);
    CHECK_EQ32(arm64_smsubl(0u, 1u, 2u, 3u), 0x9b228c20u);
    CHECK_EQ32(arm64_bic_reg(false, 7u, 25u, 23u), 0x0a370327u);
    CHECK_EQ32(arm64_bic_reg(true, 0u, 1u, 2u), 0x8a220020u);
    CHECK_EQ32(arm64_umaddl(0u, 1u, 2u, 3u), 0x9ba20c20u);
    CHECK_EQ32(arm64_umsubl(0u, 1u, 2u, 3u), 0x9ba28c20u);
    CHECK_EQ32(arm64_smaddl(0u, 1u, 2u, ARM64_XZR), 0x9b227c20u);
    CHECK_EQ32(arm64_umaddl(0u, 1u, 2u, ARM64_XZR), 0x9ba27c20u);
    CHECK_EQ32(arm64_eor_shifted(false, 0u, 1u, 2u, 3u, 7u), 0x4ac21c20u);
    CHECK_EQ32(arm64_eor_shifted(true, 0u, 1u, 2u, 3u, 32u), 0xcac28020u);
    CHECK_EQ32(arm64_orr_shifted(false, 0u, 1u, 2u, 1u, 4u), 0x2a421020u);
    CHECK_EQ32(arm64_and_shifted(true, 0u, 1u, 2u, 2u, 8u), 0x8a822020u);
    CHECK_EQ32(arm64_add_shifted(true, 0u, 1u, 2u, 1u, 3u), 0x8b420c20u);
    CHECK_EQ32(arm64_sub_shifted(false, 0u, 1u, 2u, 2u, 5u), 0x4b821420u);
    CHECK_EQ32(arm64_adr(ARM64_X10, 16), 0x1000008au);
    CHECK_EQ32(arm64_str_reg(8u, 0u, 1u, 2u, 3u, true), 0xf8227820u);
    CHECK_EQ32(arm64_csel(false, 24u, 26u, 27u, ARM64_COND_NE), 0x1a9b1358u);
    CHECK_EQ32(arm64_csel(true, 0u, 1u, 2u, ARM64_COND_EQ), 0x9a820020u);

    /* Bit manipulation & popcount encodings */
    CHECK_EQ32(arm64_clz(false, 0u, 1u), 0x5ac01020u);
    CHECK_EQ32(arm64_clz(true, 0u, 1u), 0xdac01020u);
    CHECK_EQ32(arm64_rbit(false, 0u, 1u), 0x5ac00020u);
    CHECK_EQ32(arm64_rbit(true, 0u, 1u), 0xdac00020u);
    CHECK_EQ32(arm64_rev16(0u, 1u), 0x5ac00420u);
    CHECK_EQ32(arm64_rev(false, 0u, 1u), 0x5ac00820u);
    CHECK_EQ32(arm64_rev(true, 0u, 1u), 0xdac00c20u);
    CHECK_EQ32(arm64_cnt_8b(0u, 1u), 0x0e205820u);
    CHECK_EQ32(arm64_addv_8b(0u, 1u), 0x0e31b820u);
    CHECK_EQ32(arm64_umov_b0(0u, 1u), 0x0e013c20u);

    /* Bitmask immediate AND / TST */
    {
        uint32_t n = 0u, immr = 0u, imms = 0u;
        if (!arm64_encode_bitmask_run(false, 1u, &n, &immr, &imms)) { return 1; }
        CHECK_EQ32(arm64_tst_imm_raw(false, 0u, n, immr, imms), 0x7200001fu);
        if (!arm64_encode_bitmask_run(false, 0xffu, &n, &immr, &imms)) { return 1; }
        CHECK_EQ32(arm64_and_imm_raw(false, 1u, 2u, n, immr, imms), 0x12001c41u);
        if (!arm64_encode_bitmask_run(true, 0x10u, &n, &immr, &imms)) { return 1; }
        CHECK_EQ32(arm64_tst_imm_raw(true, 3u, n, immr, imms), 0xf27c007fu);
        /* ORR/EOR immediate + wrapped bitmask run + 1-inst ORR mov_imm64 */
        if (!arm64_encode_bitmask_run(false, 0x80000000u, &n, &immr, &imms)) { return 1; }
        CHECK_EQ32(arm64_orr_imm_raw(false, 1u, 2u, n, immr, imms), 0x32010041u);
        CHECK_EQ32(arm64_eor_imm_raw(false, 1u, 2u, n, immr, imms), 0x52010041u);
        if (!arm64_encode_bitmask_run(true, UINT64_C(0xffffffffffffff0f), &n, &immr, &imms)) { return 1; }
        CHECK_EQ32(arm64_and_imm_raw(true, 0u, 1u, n, immr, imms), 0x9278ec20u);
    }

    /* Immediate materialization length & encoding checks */
    ZeusBuf buf;
    zeus_buf_init(&buf);

    if (!arm64_emit_mov_imm64(&buf, ARM64_X9, UINT64_C(0x7fffffffffff)) || buf.len != 4u) {
        fprintf(stderr, "FAIL: mov imm 0x7fffffffffff (expected 1-inst ORR)\n");
        return 1;
    }
    CHECK_EQ32(zeus_read_le32(buf.data), 0xb240bbe9u);

    zeus_buf_clear(&buf);
    if (!arm64_emit_mov_imm64(&buf, ARM64_X9, 0u) || buf.len != 4u) {
        fprintf(stderr, "FAIL: mov imm 0\n");
        return 1;
    }
    CHECK_EQ32(zeus_read_le32(buf.data), arm64_movz(true, ARM64_X9, 0u, 0u));

    zeus_buf_clear(&buf);
    if (!arm64_emit_mov_imm64(&buf, ARM64_X9, UINT64_MAX) || buf.len != 4u) {
        fprintf(stderr, "FAIL: mov imm -1\n");
        return 1;
    }
    CHECK_EQ32(zeus_read_le32(buf.data), arm64_movn(true, ARM64_X9, 0u, 0u));

    zeus_buf_clear(&buf);
    if (!arm64_emit_mov_imm64(&buf, ARM64_X9, UINT64_C(0x123456789abcdef0)) || buf.len != 16u) {
        fprintf(stderr, "FAIL: mov imm 64-bit full\n");
        return 1;
    }
    CHECK_EQ32(zeus_read_le32(buf.data + 0u), arm64_movz(true, ARM64_X9, 0xdef0u, 0u));
    CHECK_EQ32(zeus_read_le32(buf.data + 4u), arm64_movk(true, ARM64_X9, 0x9abcu, 1u));
    CHECK_EQ32(zeus_read_le32(buf.data + 8u), arm64_movk(true, ARM64_X9, 0x5678u, 2u));
    CHECK_EQ32(zeus_read_le32(buf.data + 12u), arm64_movk(true, ARM64_X9, 0x1234u, 3u));

    /* Unscaled signed 9-bit offset LDUR / LDURS / STUR / FP LDUR / STUR */
    CHECK_EQ32(arm64_ldur(8u, ARM64_X0, ARM64_X1, -8), 0xf85f8020u);
    CHECK_EQ32(arm64_stur(4u, ARM64_X2, ARM64_X3, -4), 0xb81fc062u);
    CHECK_EQ32(arm64_ldurs(4u, true, ARM64_X4, ARM64_X5, -16), 0xb89f00a4u);
    CHECK_EQ32(arm64_ldurs(1u, false, ARM64_X6, ARM64_X7, -1), 0x38dff0e6u);
    CHECK_EQ32(arm64_ldur_fp(true, 0u, ARM64_X1, -8), 0xfc5f8020u);
    CHECK_EQ32(arm64_stur_fp(false, 2u, ARM64_X3, -4), 0xbc1fc062u);

    /* Conditional select-increment / invert / negate */
    CHECK_EQ32(arm64_csinc(true, ARM64_X0, ARM64_X1, ARM64_XZR, ARM64_COND_NE), 0x9a9f1420u);
    CHECK_EQ32(arm64_csinv(true, ARM64_X0, ARM64_X1, ARM64_X2, ARM64_COND_EQ), 0xda820020u);
    CHECK_EQ32(arm64_csneg(false, ARM64_X0, ARM64_X1, ARM64_X1, ARM64_COND_GE), 0x5a81a420u);

    /* Extended-register ADD / SUB (SXTW / UXTW #0..4) */
    CHECK_EQ32(arm64_add_ext(ARM64_X1, ARM64_X9, ARM64_X1, true, 4u), 0x8b21d121u);
    CHECK_EQ32(arm64_add_ext(ARM64_X0, ARM64_X1, ARM64_X2, false, 0u), 0x8b224020u);
    CHECK_EQ32(arm64_sub_ext(ARM64_X3, ARM64_X4, ARM64_X5, true, 3u), 0xcb25cc83u);
    CHECK_EQ32(arm64_sub_ext(ARM64_X6, ARM64_X7, ARM64_X8, false, 2u), 0xcb2848e6u);

    /* Shifted-register CMP (LSL / LSR / ASR) */
    CHECK_EQ32(arm64_cmp_shifted(true, 22u, 13u, 2u, 4u), 0xeb8d12dfu);
    CHECK_EQ32(arm64_cmp_shifted(false, 1u, 2u, 0u, 3u), 0x6b020c3fu);
    CHECK_EQ32(arm64_cmp_shifted(true, 0u, 1u, 1u, 1u), 0xeb41041fu);

    /* Unsigned multiply high (UMULH) */
    CHECK_EQ32(arm64_umulh(ARM64_X11, ARM64_X9, ARM64_X10), 0x9bca7d2bu);
    CHECK_EQ32(arm64_umulh(ARM64_X0, ARM64_X1, ARM64_X2), 0x9bc27c20u);

    /* NEON 128-bit DUP.8H / UQSUB.8H / LDP Q / STP Q */
    CHECK_EQ32(arm64_dup_8h(0u, ARM64_X9), 0x4e020d20u);
    CHECK_EQ32(arm64_dup_8h(16u, 15u), 0x4e020df0u);
    CHECK_EQ32(arm64_uqsub_8h(1u, 1u, 0u), 0x6e602c21u);
    CHECK_EQ32(arm64_uqsub_8h(17u, 17u, 16u), 0x6e702e31u);
    CHECK_EQ32(arm64_ldp_q_off(16u, 17u, 14u, -32), 0xad7f45d0u);
    CHECK_EQ32(arm64_stp_q_off(16u, 17u, 14u, -32), 0xad3f45d0u);

    /* NEON 128-bit widening i32 -> i64 (DUP.2D, ADD.2D, SUB.2D, SMULL/SMLAL/SMLAL2, SADDLP/SADALP, ADDP, UMOV.D) */
    CHECK_EQ32(arm64_vec_dup_gp(2u, ARM64_X3, 8u), 0x4e080c62u);
    CHECK_EQ32(arm64_vec_add_i(2u, 3u, 4u, 8u), 0x4ee48462u);
    CHECK_EQ32(arm64_vec_sub_i(2u, 3u, 4u, 8u), 0x6ee48462u);
    CHECK_EQ32(arm64_vec_smull_2d(2u, 3u, 4u), 0x0ea4c062u);
    CHECK_EQ32(arm64_vec_smlal_2d(2u, 3u, 4u), 0x0ea48062u);
    CHECK_EQ32(arm64_vec_smlal2_2d(2u, 3u, 4u), 0x4ea48062u);
    CHECK_EQ32(arm64_vec_saddlp_2d(2u, 3u), 0x4ea02862u);
    CHECK_EQ32(arm64_vec_sadalp_2d(2u, 3u), 0x4ea06862u);
    CHECK_EQ32(arm64_vec_addp_2d(2u, 3u), 0x5ef1b862u);
    CHECK_EQ32(arm64_vec_umov_d0(ARM64_X2, 3u), 0x4e083c62u);

    /* Conditional compare (CCMP reg / imm5) */
    CHECK_EQ32(arm64_ccmp_reg(true, ARM64_X1, ARM64_X2, 4u, ARM64_COND_CC), 0xfa423024u);
    CHECK_EQ32(arm64_ccmp_imm(false, ARM64_X3, 5u, 8u, ARM64_COND_EQ), 0x7a450868u);
    CHECK_EQ32(arm64_ccmp_imm(true, ARM64_X4, 0u, 4u, ARM64_COND_NE), 0xfa401884u);

    /* Scalar FP FMADD / FMSUB */
    CHECK_EQ32(arm64_fmadd(false, 0u, 1u, 2u, 3u), 0x1f020c20u);
    CHECK_EQ32(arm64_fmadd(true, 4u, 5u, 6u, 7u), 0x1f461ca4u);
    CHECK_EQ32(arm64_fmsub(false, 8u, 9u, 10u, 11u), 0x1f0aad28u);
    CHECK_EQ32(arm64_fmsub(true, 12u, 13u, 14u, 15u), 0x1f4ebdac);

    /* ARMv8.0 LL/SC, acquire/release atomics & barriers */
    CHECK_EQ32(arm64_ldar(1u, ARM64_X16, ARM64_X9), 0x08dffd30u);
    CHECK_EQ32(arm64_ldar(2u, ARM64_X16, ARM64_X9), 0x48dffd30u);
    CHECK_EQ32(arm64_ldar(4u, ARM64_X16, ARM64_X9), 0x88dffd30u);
    CHECK_EQ32(arm64_ldar(8u, ARM64_X16, ARM64_X9), 0xc8dffd30u);
    CHECK_EQ32(arm64_stlr(1u, ARM64_X11, ARM64_X9), 0x089ffd2bu);
    CHECK_EQ32(arm64_stlr(2u, ARM64_X11, ARM64_X9), 0x489ffd2bu);
    CHECK_EQ32(arm64_stlr(4u, ARM64_X11, ARM64_X9), 0x889ffd2bu);
    CHECK_EQ32(arm64_stlr(8u, ARM64_X11, ARM64_X9), 0xc89ffd2bu);
    CHECK_EQ32(arm64_ldaxr(1u, ARM64_X16, ARM64_X9), 0x085ffd30u);
    CHECK_EQ32(arm64_ldaxr(2u, ARM64_X16, ARM64_X9), 0x485ffd30u);
    CHECK_EQ32(arm64_ldaxr(4u, ARM64_X16, ARM64_X9), 0x885ffd30u);
    CHECK_EQ32(arm64_ldaxr(8u, ARM64_X16, ARM64_X9), 0xc85ffd30u);
    CHECK_EQ32(arm64_stlxr(1u, ARM64_X17, ARM64_X11, ARM64_X9), 0x0811fd2bu);
    CHECK_EQ32(arm64_stlxr(2u, ARM64_X17, ARM64_X11, ARM64_X9), 0x4811fd2bu);
    CHECK_EQ32(arm64_stlxr(4u, ARM64_X17, ARM64_X11, ARM64_X9), 0x8811fd2bu);
    CHECK_EQ32(arm64_stlxr(8u, ARM64_X17, ARM64_X11, ARM64_X9), 0xc811fd2bu);
    CHECK_EQ32(arm64_clrex(), 0xd5033f5fu);
    CHECK_EQ32(arm64_dmb_ishld(), 0xd50339bfu);
    CHECK_EQ32(arm64_dmb_ishst(), 0xd5033abfu);
    CHECK_EQ32(arm64_dmb_ish(), 0xd5033bbfu);

    /* ARM64 TLS system register read (MRS xN, TPIDR_EL0) */
    CHECK_EQ32(arm64_mrs_tpidr_el0(ARM64_X0), 0xd53bd040u);
    CHECK_EQ32(arm64_mrs_tpidr_el0(ARM64_X9), 0xd53bd049u);

    /* Campaign 5 ARM64 encoders: BFXIL, EXTR, LDP/STP post-index & FP, NEON cmp/bsl/fdiv/ins/ushr */
    CHECK_EQ32(arm64_bfxil(false, 0u, 1u, 3u, 5u), 0x33031c20u);
    CHECK_EQ32(arm64_bfxil(true, 0u, 1u, 3u, 5u), 0xb3431c20u);
    CHECK_EQ32(arm64_extr(false, 0u, 1u, 2u, 7u), 0x13821c20u);
    CHECK_EQ32(arm64_extr(true, 0u, 1u, 2u, 7u), 0x93c21c20u);
    CHECK_EQ32(arm64_ldp_q_post(0u, 1u, 2u, 32), 0xacc10440u);
    CHECK_EQ32(arm64_stp_q_post(0u, 1u, 2u, 32), 0xac810440u);
    CHECK_EQ32(arm64_ldp_fp_off(true, 0u, 1u, 2u, 16), 0x6d410440u);
    CHECK_EQ32(arm64_stp_fp_off(true, 0u, 1u, 2u, 16), 0x6d010440u);
    CHECK_EQ32(arm64_ldp_fp_off(false, 0u, 1u, 2u, 8), 0x2d410440u);
    CHECK_EQ32(arm64_stp_fp_off(false, 0u, 1u, 2u, 8), 0x2d010440u);
    CHECK_EQ32(arm64_vec_ins_d1(0u, 1u), 0x6e180420u);
    CHECK_EQ32(arm64_vec_bsl_16b(0u, 1u, 2u), 0x6e621c20u);
    CHECK_EQ32(arm64_vec_bit_16b(0u, 1u, 2u), 0x6ea21c20u);
    CHECK_EQ32(arm64_vec_bif_16b(0u, 1u, 2u), 0x6ee21c20u);
    CHECK_EQ32(arm64_vec_not_16b(0u, 1u), 0x6e205820u);
    CHECK_EQ32(arm64_vec_fdiv(0u, 1u, 2u, false), 0x6e22fc20u);
    CHECK_EQ32(arm64_vec_fdiv(0u, 1u, 2u, true), 0x6e62fc20u);
    CHECK_EQ32(arm64_vec_cmeq_4s(0u, 1u, 2u), 0x6ea28c20u);
    CHECK_EQ32(arm64_vec_cmgt_4s(0u, 1u, 2u), 0x4ea23420u);
    CHECK_EQ32(arm64_vec_cmge_4s(0u, 1u, 2u), 0x4ea23c20u);

    /* ARMv8 Hardware CRC32 & Crypto (AES / SHA-256) golden encodings vs Apple as */
    CHECK_EQ32(arm64_crc32(0u, 0u, 1u, 2u), 0x1ac24020u); /* crc32b w0, w1, w2 */
    CHECK_EQ32(arm64_crc32(1u, 0u, 1u, 2u), 0x1ac24420u); /* crc32h w0, w1, w2 */
    CHECK_EQ32(arm64_crc32(2u, 0u, 1u, 2u), 0x1ac24820u); /* crc32w w0, w1, w2 */
    CHECK_EQ32(arm64_crc32(3u, 0u, 1u, 2u), 0x9ac24c20u); /* crc32x w0, w1, x2 */
    CHECK_EQ32(arm64_crc32(4u, 0u, 1u, 2u), 0x1ac25020u); /* crc32cb w0, w1, w2 */
    CHECK_EQ32(arm64_crc32(5u, 0u, 1u, 2u), 0x1ac25420u); /* crc32ch w0, w1, w2 */
    CHECK_EQ32(arm64_crc32(6u, 0u, 1u, 2u), 0x1ac25820u); /* crc32cw w0, w1, w2 */
    CHECK_EQ32(arm64_crc32(7u, 0u, 1u, 2u), 0x9ac25c20u); /* crc32cx w0, w1, x2 */
    CHECK_EQ32(arm64_aese(0u, 1u), 0x4e284820u);          /* aese.16b v0, v1 */
    CHECK_EQ32(arm64_aesd(0u, 1u), 0x4e285820u);          /* aesd.16b v0, v1 */
    CHECK_EQ32(arm64_aesmc(0u, 1u), 0x4e286820u);         /* aesmc.16b v0, v1 */
    CHECK_EQ32(arm64_aesimc(0u, 1u), 0x4e287820u);        /* aesimc.16b v0, v1 */
    CHECK_EQ32(arm64_sha256h(0u, 1u, 2u), 0x5e024020u);   /* sha256h.4s q0, q1, v2 */
    CHECK_EQ32(arm64_sha256h2(0u, 1u, 2u), 0x5e025020u);  /* sha256h2.4s q0, q1, v2 */
    CHECK_EQ32(arm64_sha256su0(0u, 1u), 0x5e282820u);     /* sha256su0.4s v0, v1 */
    CHECK_EQ32(arm64_sha256su1(0u, 1u, 2u), 0x5e026020u); /* sha256su1.4s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_cmhi_4s(0u, 1u, 2u), 0x6ea23420u);
    CHECK_EQ32(arm64_vec_cmhs_4s(0u, 1u, 2u), 0x6ea23c20u);
    CHECK_EQ32(arm64_vec_fcmeq(0u, 1u, 2u, false), 0x4e22e420u);
    CHECK_EQ32(arm64_vec_fcmeq(0u, 1u, 2u, true), 0x4e62e420u);
    CHECK_EQ32(arm64_vec_fcmgt(0u, 1u, 2u, false), 0x6ea2e420u);
    CHECK_EQ32(arm64_vec_fcmgt(0u, 1u, 2u, true), 0x6ee2e420u);
    CHECK_EQ32(arm64_vec_fcmge(0u, 1u, 2u, false), 0x6e22e420u);
    CHECK_EQ32(arm64_vec_fcmge(0u, 1u, 2u, true), 0x6e62e420u);
    CHECK_EQ32(arm64_vec_ushr_d63(0u, 1u), 0x6f410420u);
    CHECK_EQ32(arm64_vec_ushr_s31(0u, 1u), 0x6f210420u);
    CHECK_EQ32(arm64_vec_umov_d1(0u, 1u), 0x4e183c20u);
    CHECK_EQ32(arm64_vec_umov_s(0u, 1u, 1u), 0x0e0c3c20u);

    /* Campaign 20: 64-bit/widening/narrowing NEON, LSE atomics, FRINT/FCSEL, SBFX/EXTR/EON/ORN */
    CHECK_EQ32(arm64_vec_dup64_gp(0u, 1u, 1u), 0x0e010c20u);             /* dup.8b v0, w1 */
    CHECK_EQ32(arm64_vec_dup64_gp(0u, 1u, 2u), 0x0e020c20u);             /* dup.4h v0, w1 */
    CHECK_EQ32(arm64_vec_dup64_gp(0u, 1u, 4u), 0x0e040c20u);             /* dup.2s v0, w1 */
    CHECK_EQ32(arm64_vec_dup64_s0(0u, 1u), 0x0e040420u);                 /* dup.2s v0, v1[0] */
    CHECK_EQ32(arm64_vec_dup_d1(0u, 1u), 0x5e180420u);                   /* dup d0, v1[1] */
    CHECK_EQ32(arm64_vec_mlal(0u, 1u, 2u, 2u, false), 0x0e628020u);      /* smlal.4s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_mlal(0u, 1u, 2u, 2u, true), 0x2e628020u);       /* umlal.4s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_mull(0u, 1u, 2u, 2u, false), 0x0e62c020u);      /* smull.4s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_mull(0u, 1u, 2u, 2u, true), 0x2e62c020u);       /* umull.4s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_xtn(0u, 1u, 2u), 0x0e612820u);                  /* xtn.4h v0, v1 */
    CHECK_EQ32(arm64_vec_qxtn(0u, 1u, 2u, false), 0x0e614820u);          /* sqxtn.4h v0, v1 */
    CHECK_EQ32(arm64_vec_qxtn(0u, 1u, 2u, true), 0x2e614820u);           /* uqxtn.4h v0, v1 */
    CHECK_EQ32(arm64_vec_sqxtun(0u, 1u, 1u), 0x2e212820u);               /* sqxtun.8b v0, v1 */
    CHECK_EQ32(arm64_vec_shll(0u, 1u, 1u, 0u, false), 0x0f08a420u);      /* sshll.8h v0, v1, #0 */
    CHECK_EQ32(arm64_vec_shll(0u, 1u, 1u, 0u, true), 0x2f08a420u);       /* ushll.8h v0, v1, #0 */
    CHECK_EQ32(arm64_vec_shll(0u, 1u, 1u, 8u, false), 0x2e213820u);      /* shll.8h v0, v1, #8 */
    CHECK_EQ32(arm64_vec_shll(0u, 1u, 1u, 8u, true), 0x2e213820u);       /* shll.8h v0, v1, #8 */
    CHECK_EQ32(arm64_vec_shll(0u, 1u, 2u, 16u, false), 0x2e613820u);     /* shll.4s v0, v1, #16 */
    CHECK_EQ32(arm64_vec_shll(0u, 1u, 2u, 16u, true), 0x2e613820u);      /* shll.4s v0, v1, #16 */
    CHECK_EQ32(arm64_vec_shll(0u, 1u, 4u, 32u, false), 0x2ea13820u);     /* shll.2d v0, v1, #32 */
    CHECK_EQ32(arm64_vec_shll(0u, 1u, 4u, 32u, true), 0x2ea13820u);      /* shll.2d v0, v1, #32 */
    CHECK_EQ32(arm64_vec_shrn(0u, 1u, 2u, 10u), 0x0f168420u);            /* shrn.4h v0, v1, #10 */
    CHECK_EQ32(arm64_vec_sqrshrun(0u, 1u, 1u, 8u), 0x2f088c20u);         /* sqrshrun.8b v0, v1, #8 */
    CHECK_EQ32(arm64_frintm(false, 0u, 1u), 0x1e254020u);                /* frintm s0, s1 */
    CHECK_EQ32(arm64_frintm(true, 0u, 1u), 0x1e654020u);                 /* frintm d0, d1 */
    CHECK_EQ32(arm64_frintp(false, 0u, 1u), 0x1e24c020u);                /* frintp s0, s1 */
    CHECK_EQ32(arm64_frintp(true, 0u, 1u), 0x1e64c020u);                 /* frintp d0, d1 */
    CHECK_EQ32(arm64_frintz(false, 0u, 1u), 0x1e25c020u);                /* frintz s0, s1 */
    CHECK_EQ32(arm64_frintz(true, 0u, 1u), 0x1e65c020u);                 /* frintz d0, d1 */
    CHECK_EQ32(arm64_frinta(false, 0u, 1u), 0x1e264020u);                /* frinta s0, s1 */
    CHECK_EQ32(arm64_frinta(true, 0u, 1u), 0x1e664020u);                 /* frinta d0, d1 */
    CHECK_EQ32(arm64_fcsel(false, 0u, 1u, 2u, ARM64_COND_GT), 0x1e22cc20u); /* fcsel s0, s1, s2, gt */
    CHECK_EQ32(arm64_fcsel(true, 0u, 1u, 2u, ARM64_COND_MI), 0x1e624c20u);  /* fcsel d0, d1, d2, mi */
    CHECK_EQ32(arm64_ldxr(4u, 16u, 9u), 0x885f7d30u);                    /* ldxr w16, [x9] */
    CHECK_EQ32(arm64_stxr(4u, 17u, 11u, 9u), 0x88117d2bu);               /* stxr w17, w11, [x9] */
    CHECK_EQ32(arm64_lse_rmw(1u, 0u, false, false, 10u, 16u, 9u), 0x382a0130u); /* ldaddb */
    CHECK_EQ32(arm64_lse_rmw(4u, 0u, true, true, 10u, 16u, 9u), 0xb8ea0130u);   /* ldaddal w */
    CHECK_EQ32(arm64_lse_rmw(8u, 0u, true, true, 10u, 16u, 9u), 0xf8ea0130u);   /* ldaddal x */
    CHECK_EQ32(arm64_lse_rmw(4u, 1u, false, false, 10u, 16u, 9u), 0xb82a1130u); /* ldclr w */
    CHECK_EQ32(arm64_lse_rmw(4u, 2u, false, false, 10u, 16u, 9u), 0xb82a2130u); /* ldeor w */
    CHECK_EQ32(arm64_lse_rmw(4u, 3u, false, false, 10u, 16u, 9u), 0xb82a3130u); /* ldset w */
    CHECK_EQ32(arm64_lse_rmw(8u, 8u, true, true, 10u, 16u, 9u), 0xf8ea8130u);   /* swpal x */
    CHECK_EQ32(arm64_cas(1u, true, true, 10u, 11u, 9u), 0x08eafd2bu);           /* casalb */
    CHECK_EQ32(arm64_cas(8u, true, true, 10u, 11u, 9u), 0xc8eafd2bu);           /* casal x */
    CHECK_EQ32(arm64_eon_reg(false, 2u, 3u, 4u), 0x4a240062u);           /* eon w2, w3, w4 */
    CHECK_EQ32(arm64_eon_reg(true, 2u, 3u, 4u), 0xca240062u);            /* eon x2, x3, x4 */
    CHECK_EQ32(arm64_orn_reg(false, 2u, 3u, 4u), 0x2a240062u);           /* orn w2, w3, w4 */
    CHECK_EQ32(arm64_orn_reg(true, 2u, 3u, 4u), 0xaa240062u);            /* orn x2, x3, x4 */
    CHECK_EQ32(arm64_extr(true, 8u, 13u, 14u, 1u), 0x93ce05a8u);         /* extr x8, x13, x14, #1 */
    CHECK_EQ32(arm64_sbfx(true, 5u, 12u, 0u, 1u), 0x93400185u);          /* sbfx x5, x12, #0, #1 */
    CHECK_EQ32(arm64_sbfx(true, 5u, 12u, 7u, 1u), 0x93471d85u);          /* sbfx x5, x12, #7, #1 */

    /* Campaign 22: ARMv8.2-A sdot/udot & G-NEON-1..7 golden encodings vs Apple as */
    CHECK_EQ32(arm64_vec_dot(0u, 1u, 2u, true, false), 0x4e829420u);     /* sdot.4s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_dot(3u, 5u, 7u, true, false), 0x4e8794a3u);     /* sdot.4s v3, v5, v7 */
    CHECK_EQ32(arm64_vec_dot(0u, 1u, 2u, true, true), 0x6e829420u);      /* udot.4s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_dot(4u, 6u, 8u, true, true), 0x6e8894c4u);      /* udot.4s v4, v6, v8 */
    CHECK_EQ32(arm64_vec_dot(0u, 1u, 2u, false, false), 0x0e829420u);    /* sdot.2s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_dot(9u, 10u, 11u, false, false), 0x0e8b9549u);  /* sdot.2s v9, v10, v11 */
    CHECK_EQ32(arm64_vec_dot(0u, 1u, 2u, false, true), 0x2e829420u);     /* udot.2s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_dot(12u, 13u, 14u, false, true), 0x2e8e95acu);  /* udot.2s v12, v13, v14 */
    CHECK_EQ32(arm64_vec_fsqrt(0u, 1u, true, false), 0x6ea1f820u);       /* fsqrt.4s v0, v1 */
    CHECK_EQ32(arm64_vec_fsqrt(0u, 1u, true, true), 0x6ee1f820u);        /* fsqrt.2d v0, v1 */
    CHECK_EQ32(arm64_vec_fsqrt(0u, 1u, false, false), 0x2ea1f820u);      /* fsqrt.2s v0, v1 */
    CHECK_EQ32(arm64_vec_fmax(0u, 1u, 2u, true, false), 0x4e22f420u);    /* fmax.4s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_fmax(0u, 1u, 2u, true, true), 0x4e62f420u);     /* fmax.2d v0, v1, v2 */
    CHECK_EQ32(arm64_vec_fmax(0u, 1u, 2u, false, false), 0x0e22f420u);   /* fmax.2s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_fcvtzs(0u, 1u, true, false), 0x4ea1b820u);      /* fcvtzs.4s v0, v1 */
    CHECK_EQ32(arm64_vec_fcvtzs(0u, 1u, true, true), 0x6ea1b820u);       /* fcvtzu.4s v0, v1 */
    CHECK_EQ32(arm64_vec_sqadd(0u, 1u, 2u, 1u, true, false), 0x4e220c20u); /* sqadd.16b v0, v1, v2 */
    CHECK_EQ32(arm64_vec_sqadd(0u, 1u, 2u, 2u, true, false), 0x4e620c20u); /* sqadd.8h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_sqadd(0u, 1u, 2u, 4u, true, false), 0x4ea20c20u); /* sqadd.4s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_sqadd(0u, 1u, 2u, 8u, true, false), 0x4ee20c20u); /* sqadd.2d v0, v1, v2 */
    CHECK_EQ32(arm64_vec_sqadd(0u, 1u, 2u, 4u, true, true), 0x6ea20c20u);  /* uqadd.4s v0, v1, v2 */
    CHECK_EQ32(arm64_vec_frintp(0u, 1u, false, false), 0x0ea18820u);     /* frintp.2s v0, v1 */
    CHECK_EQ32(arm64_vec_frintp(0u, 1u, true, false), 0x4ea18820u);      /* frintp.4s v0, v1 */
    CHECK_EQ32(arm64_vec_frintp(0u, 1u, true, true), 0x4ee18820u);       /* frintp.2d v0, v1 */
    CHECK_EQ32(arm64_vec_shl_d64(0u, 1u, 2u, false), 0x5ee24420u);       /* sshl d0, d1, d2 */
    CHECK_EQ32(arm64_vec_shl_d64(0u, 1u, 2u, true), 0x7ee24420u);        /* ushl d0, d1, d2 */
    CHECK_EQ32(arm64_vec_rshrn(0u, 1u, 1u, 3u), 0x0f0d8c20u);            /* rshrn.8b v0, v1, #3 */
    CHECK_EQ32(arm64_vec_rshrn(0u, 1u, 2u, 5u), 0x0f1b8c20u);            /* rshrn.4h v0, v1, #5 */
    CHECK_EQ32(arm64_vec_rshrn(0u, 1u, 4u, 12u), 0x0f348c20u);           /* rshrn.2s v0, v1, #12 */

    /* ARMv8.0 FP16 convert & ARMv8.2-A FP16 vector arithmetic golden encodings vs Apple as */
    CHECK_EQ32(arm64_vec_fcvtl_4s_4h(0u, 1u), 0x0e217820u);              /* fcvtl v0.4s, v1.4h */
    CHECK_EQ32(arm64_vec_fcvtl2_4s_8h(0u, 1u), 0x4e217820u);             /* fcvtl2 v0.4s, v1.8h */
    CHECK_EQ32(arm64_vec_fcvtn_4h_4s(0u, 1u), 0x0e216820u);              /* fcvtn v0.4h, v1.4s */
    CHECK_EQ32(arm64_vec_fcvtn2_8h_4s(0u, 1u), 0x4e216820u);             /* fcvtn2 v0.8h, v1.4s */
    CHECK_EQ32(arm64_fcvt_h_to_s(0u, 1u), 0x1ee24020u);                  /* fcvt s0, h1 */
    CHECK_EQ32(arm64_fcvt_s_to_h(0u, 1u), 0x1e23c020u);                  /* fcvt h0, s1 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, true, 0u), 0x4e421420u);  /* fadd.8h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, false, 0u), 0x0e421420u); /* fadd.4h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, true, 1u), 0x4ec21420u);  /* fsub.8h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, false, 1u), 0x0ec21420u); /* fsub.4h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, true, 2u), 0x6e421c20u);  /* fmul.8h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, false, 2u), 0x2e421c20u); /* fmul.4h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, true, 3u), 0x6e423c20u);  /* fdiv.8h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, false, 3u), 0x2e423c20u); /* fdiv.4h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, true, 4u), 0x4e423420u);  /* fmax.8h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, false, 4u), 0x0e423420u); /* fmax.4h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, true, 5u), 0x4ec23420u);  /* fmin.8h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_binop(0u, 1u, 2u, false, 5u), 0x0ec23420u); /* fmin.4h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_fma(0u, 1u, 2u, true, false), 0x4e420c20u); /* fmla.8h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_fma(0u, 1u, 2u, false, false), 0x0e420c20u);/* fmla.4h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_fma(0u, 1u, 2u, true, true), 0x4ec20c20u);  /* fmls.8h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_fma(0u, 1u, 2u, false, true), 0x0ec20c20u); /* fmls.4h v0, v1, v2 */
    CHECK_EQ32(arm64_vec_f16_unop(0u, 1u, true, 0u), 0x6ef8f820u);       /* fneg.8h v0, v1 */
    CHECK_EQ32(arm64_vec_f16_unop(0u, 1u, false, 0u), 0x2ef8f820u);      /* fneg.4h v0, v1 */
    CHECK_EQ32(arm64_vec_f16_unop(0u, 1u, true, 1u), 0x4ef8f820u);       /* fabs.8h v0, v1 */
    CHECK_EQ32(arm64_vec_f16_unop(0u, 1u, false, 1u), 0x0ef8f820u);      /* fabs.4h v0, v1 */
    CHECK_EQ32(arm64_vec_f16_unop(0u, 1u, true, 2u), 0x6ef9f820u);       /* fsqrt.8h v0, v1 */
    CHECK_EQ32(arm64_vec_f16_unop(0u, 1u, false, 2u), 0x2ef9f820u);      /* fsqrt.4h v0, v1 */
    CHECK_EQ32(arm64_vec_ld1_h(0u, 1u, false), 0x0c407420u);             /* ld1.4h {v0}, [x1] */
    CHECK_EQ32(arm64_vec_ld1_h(0u, 1u, true), 0x4c407420u);              /* ld1.8h {v0}, [x1] */
    CHECK_EQ32(arm64_vec_st1_h(0u, 1u, false), 0x0c007420u);             /* st1.4h {v0}, [x1] */
    CHECK_EQ32(arm64_vec_st1_h(0u, 1u, true), 0x4c007420u);              /* st1.8h {v0}, [x1] */
    CHECK_EQ32(arm64_vec_dup_s_lane(0u, 1u, 0u), 0x5e040420u);           /* mov s0, v1[0] */
    CHECK_EQ32(arm64_vec_dup_s_lane(0u, 1u, 3u), 0x5e1c0420u);           /* mov s0, v1[3] */
    CHECK_EQ32(arm64_vec_umov_lane(0u, 1u, 2u, 7u), 0x0e1e3c20u);        /* umov.h w0, v1[7] */
    CHECK_EQ32(arm64_vec_umov_lane(0u, 1u, 8u, 1u), 0x4e183c20u);        /* mov.d x0, v1[1] */
    CHECK_EQ32(arm64_scvtf_fp(false, 0u, 1u), 0x5e21d820u);              /* scvtf s0, s1 */
    CHECK_EQ32(arm64_scvtf_fp(true, 0u, 1u), 0x5e61d820u);               /* scvtf d0, d1 */
    CHECK_EQ32(arm64_ldr_h_uoff(0u, 1u, 0u), 0x7d400020u);               /* ldr h0, [x1] */
    CHECK_EQ32(arm64_ldr_h_uoff(5u, 19u, 2u), 0x7d400665u);              /* ldr h5, [x19, #2] */
    CHECK_EQ32(arm64_ldr_h_uoff(20u, 19u, 16u), 0x7d402274u);            /* ldr h20, [x19, #16] */
    CHECK_EQ32(arm64_ldur_h(3u, 9u, -2), 0x7c5fe123u);                   /* ldur h3, [x9, #-2] */
    CHECK_EQ32(arm64_ldur_h(18u, 9u, 2), 0x7c402132u);                   /* ldur h18, [x9, #2] */

    zeus_buf_free(&buf);
    printf("test_arm64_enc: %d assertions passed.\n", g_tests);
    return 0;
}
