#include "backend/riscv64/rv64_enc.h"
#include "core/buf.h"
#include "core/zeus_core.h"
#include "core/target.h"
#include "zeus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

#define CHECK_TRUE(cond)                                                                      \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            exit(1);                                                                          \
        }                                                                                     \
        g_tests++;                                                                            \
    } while (0)

static int64_t sext32(uint32_t v) {
    return (int64_t)(int32_t)v;
}

static int64_t sext12(uint32_t v) {
    v &= 0xfffu;
    return (v & 0x800u) ? (int64_t)(int32_t)(v | 0xfffff000u) : (int64_t)v;
}

/* Simulate RV64I constant-materialization instructions (ADDI, ADDIW, LUI, SLLI) */
static uint64_t sim_li_seq(const ZeusBuf *b, uint32_t rd) {
    uint64_t regs[32];
    memset(regs, 0, sizeof(regs));
    CHECK_TRUE((b->len & 3u) == 0u && b->len > 0u);
    for (size_t off = 0u; off < b->len; off += 4u) {
        uint32_t w = zeus_read_le32(b->data + off);
        uint32_t op = w & 0x7fu;
        uint32_t d = (w >> 7) & 31u;
        uint32_t f3 = (w >> 12) & 7u;
        uint32_t rs1 = (w >> 15) & 31u;
        if (op == 0x37u) { /* LUI */
            regs[d] = (uint64_t)sext32(w & 0xfffff000u);
        } else if (op == 0x13u && f3 == 0u) { /* ADDI */
            regs[d] = regs[rs1] + (uint64_t)sext12(w >> 20);
        } else if (op == 0x13u && f3 == 1u) { /* SLLI */
            uint32_t sh = (w >> 20) & 0x3fu;
            regs[d] = regs[rs1] << sh;
        } else if (op == 0x1bu && f3 == 0u) { /* ADDIW */
            uint32_t res32 = (uint32_t)regs[rs1] + (uint32_t)sext12(w >> 20);
            regs[d] = (uint64_t)sext32(res32);
        } else {
            fprintf(stderr, "FAIL: unexpected opcode 0x%02x in sim_li_seq (word=0x%08x)\n", op, w);
            exit(1);
        }
        regs[0] = 0u;
    }
    return regs[rd];
}

static void test_golden_rv64imafd(void) {
    /* RV64I ALU register & immediate (verified bit-for-bit against GNU binutils 2.44) */
    CHECK_EQ32(rv64_add(RV64_A0, RV64_A1, RV64_A2), 0x00c58533u);
    CHECK_EQ32(rv64_sub(RV64_A0, RV64_A1, RV64_A2), 0x40c58533u);
    CHECK_EQ32(rv64_addi(RV64_A0, RV64_A1, -42), 0xfd658513u);
    CHECK_EQ32(rv64_addw(RV64_A0, RV64_A1, RV64_A2), 0x00c5853bu);
    CHECK_EQ32(rv64_addiw(RV64_A0, RV64_A1, 123), 0x07b5851bu);
    CHECK_EQ32(rv64_subw(RV64_A0, RV64_A1, RV64_A2), 0x40c5853bu);
    CHECK_EQ32(rv64_slt(RV64_A0, RV64_A1, RV64_A2), 0x00c5a533u);
    CHECK_EQ32(rv64_sltu(RV64_A0, RV64_A1, RV64_A2), 0x00c5b533u);
    CHECK_EQ32(rv64_slti(RV64_A0, RV64_A1, -1), 0xfff5a513u);
    CHECK_EQ32(rv64_sltiu(RV64_A0, RV64_A1, 1), 0x0015b513u);
    CHECK_EQ32(rv64_and(RV64_A0, RV64_A1, RV64_A2), 0x00c5f533u);
    CHECK_EQ32(rv64_or(RV64_A0, RV64_A1, RV64_A2), 0x00c5e533u);
    CHECK_EQ32(rv64_xor(RV64_A0, RV64_A1, RV64_A2), 0x00c5c533u);
    CHECK_EQ32(rv64_andi(RV64_A0, RV64_A1, 255), 0x0ff5f513u);
    CHECK_EQ32(rv64_ori(RV64_A0, RV64_A1, 15), 0x00f5e513u);
    CHECK_EQ32(rv64_xori(RV64_A0, RV64_A1, -1), 0xfff5c513u);
    CHECK_EQ32(rv64_sll(RV64_A0, RV64_A1, RV64_A2), 0x00c59533u);
    CHECK_EQ32(rv64_srl(RV64_A0, RV64_A1, RV64_A2), 0x00c5d533u);
    CHECK_EQ32(rv64_sra(RV64_A0, RV64_A1, RV64_A2), 0x40c5d533u);
    CHECK_EQ32(rv64_slli(RV64_A0, RV64_A1, 33u), 0x02159513u);
    CHECK_EQ32(rv64_srli(RV64_A0, RV64_A1, 17u), 0x0115d513u);
    CHECK_EQ32(rv64_srai(RV64_A0, RV64_A1, 63u), 0x43f5d513u);
    CHECK_EQ32(rv64_sllw(RV64_A0, RV64_A1, RV64_A2), 0x00c5953bu);
    CHECK_EQ32(rv64_srlw(RV64_A0, RV64_A1, RV64_A2), 0x00c5d53bu);
    CHECK_EQ32(rv64_sraw(RV64_A0, RV64_A1, RV64_A2), 0x40c5d53bu);
    CHECK_EQ32(rv64_slliw(RV64_A0, RV64_A1, 5u), 0x0055951bu);
    CHECK_EQ32(rv64_srliw(RV64_A0, RV64_A1, 7u), 0x0075d51bu);
    CHECK_EQ32(rv64_sraiw(RV64_A0, RV64_A1, 31u), 0x41f5d51bu);
    CHECK_EQ32(rv64_lui(RV64_T0, 0x12345u), 0x123452b7u);
    CHECK_EQ32(rv64_auipc(RV64_T1, 0xabcdeu), 0xabcde317u);

    /* RV64I loads & stores */
    CHECK_EQ32(rv64_lb(RV64_A0, RV64_SP, -8), 0xff810503u);
    CHECK_EQ32(rv64_lbu(RV64_A0, RV64_SP, 16), 0x01014503u);
    CHECK_EQ32(rv64_lh(RV64_A0, RV64_SP, 24), 0x01811503u);
    CHECK_EQ32(rv64_lhu(RV64_A0, RV64_SP, 32), 0x02015503u);
    CHECK_EQ32(rv64_lw(RV64_A0, RV64_S0, -16), 0xff042503u);
    CHECK_EQ32(rv64_lwu(RV64_A0, RV64_S0, 40), 0x02846503u);
    CHECK_EQ32(rv64_ld(RV64_RA, RV64_SP, 56), 0x03813083u);
    CHECK_EQ32(rv64_sb(RV64_A0, RV64_S0, -1), 0xfea40fa3u);
    CHECK_EQ32(rv64_sh(RV64_A1, RV64_S0, 2), 0x00b41123u);
    CHECK_EQ32(rv64_sw(RV64_A2, RV64_S0, -20), 0xfec42623u);
    CHECK_EQ32(rv64_sd(RV64_RA, RV64_SP, 56), 0x02113c23u);

    /* Branches, jumps & system */
    CHECK_EQ32(rv64_beq(RV64_A0, RV64_A1, 16), 0x00b50863u);
    CHECK_EQ32(rv64_bne(RV64_A0, RV64_A1, -12), 0xfeb51ae3u);
    CHECK_EQ32(rv64_blt(RV64_A0, RV64_A1, 2044), 0x7eb54e63u);
    CHECK_EQ32(rv64_bge(RV64_A0, RV64_A1, -4096), 0x80b55063u);
    CHECK_EQ32(rv64_bltu(RV64_A0, RV64_A1, 8), 0x00b56463u);
    CHECK_EQ32(rv64_bgeu(RV64_A0, RV64_A1, 4), 0x00b57263u);
    CHECK_EQ32(rv64_jal(RV64_RA, 64), 0x040000efu);
    CHECK_EQ32(rv64_jal(RV64_ZERO, -32), 0xfe1ff06fu);
    CHECK_EQ32(rv64_ret(), 0x00008067u);
    CHECK_EQ32(rv64_fence(3u, 3u), 0x0330000fu);
    CHECK_EQ32(rv64_ebreak(), 0x00100073u);

    /* RV64M multiply & divide */
    CHECK_EQ32(rv64_mul(RV64_A0, RV64_A1, RV64_A2), 0x02c58533u);
    CHECK_EQ32(rv64_mulh(RV64_A0, RV64_A1, RV64_A2), 0x02c59533u);
    CHECK_EQ32(rv64_mulhu(RV64_A0, RV64_A1, RV64_A2), 0x02c5b533u);
    CHECK_EQ32(rv64_mulhsu(RV64_A0, RV64_A1, RV64_A2), 0x02c5a533u);
    CHECK_EQ32(rv64_mulw(RV64_A0, RV64_A1, RV64_A2), 0x02c5853bu);
    CHECK_EQ32(rv64_div(RV64_A0, RV64_A1, RV64_A2), 0x02c5c533u);
    CHECK_EQ32(rv64_divu(RV64_A0, RV64_A1, RV64_A2), 0x02c5d533u);
    CHECK_EQ32(rv64_divw(RV64_A0, RV64_A1, RV64_A2), 0x02c5c53bu);
    CHECK_EQ32(rv64_divuw(RV64_A0, RV64_A1, RV64_A2), 0x02c5d53bu);
    CHECK_EQ32(rv64_rem(RV64_A0, RV64_A1, RV64_A2), 0x02c5e533u);
    CHECK_EQ32(rv64_remu(RV64_A0, RV64_A1, RV64_A2), 0x02c5f533u);
    CHECK_EQ32(rv64_remw(RV64_A0, RV64_A1, RV64_A2), 0x02c5e53bu);
    CHECK_EQ32(rv64_remuw(RV64_A0, RV64_A1, RV64_A2), 0x02c5f53bu);

    /* RV64A atomics */
    CHECK_EQ32(rv64_lr(false, true, false, RV64_A0, RV64_A1), 0x1405a52fu);
    CHECK_EQ32(rv64_sc(false, false, true, RV64_A0, RV64_A2, RV64_A1), 0x1ac5a52fu);
    CHECK_EQ32(rv64_lr(true, true, true, RV64_A0, RV64_A1), 0x1605b52fu);
    CHECK_EQ32(rv64_sc(true, false, false, RV64_A0, RV64_A2, RV64_A1), 0x18c5b52fu);
    CHECK_EQ32(rv64_amoswap(false, true, true, RV64_A0, RV64_A2, RV64_A1), 0x0ec5a52fu);
    CHECK_EQ32(rv64_amoadd(true, true, true, RV64_A0, RV64_A2, RV64_A1), 0x06c5b52fu);
    CHECK_EQ32(rv64_amoand(false, false, false, RV64_A0, RV64_A2, RV64_A1), 0x60c5a52fu);
    CHECK_EQ32(rv64_amoor(true, false, true, RV64_A0, RV64_A2, RV64_A1), 0x42c5b52fu);
    CHECK_EQ32(rv64_amoxor(false, true, false, RV64_A0, RV64_A2, RV64_A1), 0x24c5a52fu);
    CHECK_EQ32(rv64_amomin(true, false, false, RV64_A0, RV64_A2, RV64_A1), 0x80c5b52fu);
    CHECK_EQ32(rv64_amomaxu(false, false, false, RV64_A0, RV64_A2, RV64_A1), 0xe0c5a52fu);

    /* RV64F / RV64D floating-point */
    CHECK_EQ32(rv64_flw(RV64_FA0, RV64_SP, 12), 0x00c12507u);
    CHECK_EQ32(rv64_fsw(RV64_FA1, RV64_S0, -12), 0xfeb42a27u);
    CHECK_EQ32(rv64_fld(RV64_FA2, RV64_SP, 24), 0x01813607u);
    CHECK_EQ32(rv64_fsd(RV64_FA3, RV64_S0, -24), 0xfed43427u);
    CHECK_EQ32(rv64_fadd(false, RV64_FA0, RV64_FA1, RV64_FA2), 0x00c5f553u);
    CHECK_EQ32(rv64_fsub(true, RV64_FA0, RV64_FA1, RV64_FA2), 0x0ac5f553u);
    CHECK_EQ32(rv64_fmul(false, RV64_FA0, RV64_FA1, RV64_FA2), 0x10c5f553u);
    CHECK_EQ32(rv64_fdiv(true, RV64_FA0, RV64_FA1, RV64_FA2), 0x1ac5f553u);
    CHECK_EQ32(rv64_fsqrt(false, RV64_FA0, RV64_FA1), 0x5805f553u);
    CHECK_EQ32(rv64_fsqrt(true, RV64_FA0, RV64_FA1), 0x5a05f553u);
    CHECK_EQ32(rv64_fmv_fp(true, RV64_FA0, RV64_FA1), 0x22b58553u);
    CHECK_EQ32(rv64_fneg(false, RV64_FA0, RV64_FA1), 0x20b59553u);
    CHECK_EQ32(rv64_fabs(true, RV64_FA0, RV64_FA1), 0x22b5a553u);
    CHECK_EQ32(rv64_feq(false, RV64_A0, RV64_FA1, RV64_FA2), 0xa0c5a553u);
    CHECK_EQ32(rv64_flt(true, RV64_A0, RV64_FA1, RV64_FA2), 0xa2c59553u);
    CHECK_EQ32(rv64_fle(true, RV64_A0, RV64_FA1, RV64_FA2), 0xa2c58553u);
    CHECK_EQ32(rv64_fcvt_s_d(RV64_FA0, RV64_FA1), 0x4015f553u);
    CHECK_EQ32(rv64_fcvt_d_s(RV64_FA0, RV64_FA1), 0x42058553u);
    CHECK_EQ32(rv64_fcvt_w_f(false, false, RV64_A0, RV64_FA1), 0xc0059553u);
    CHECK_EQ32(rv64_fcvt_w_f(true, true, RV64_A0, RV64_FA1), 0xc2159553u);
    CHECK_EQ32(rv64_fcvt_l_f(true, false, RV64_A0, RV64_FA1), 0xc2259553u);
    CHECK_EQ32(rv64_fcvt_l_f(false, true, RV64_A0, RV64_FA1), 0xc0359553u);
    CHECK_EQ32(rv64_fcvt_f_w(false, false, RV64_FA0, RV64_A1), 0xd005f553u);
    CHECK_EQ32(rv64_fcvt_f_w(true, true, RV64_FA0, RV64_A1), 0xd2158553u);
    CHECK_EQ32(rv64_fcvt_f_l(true, false, RV64_FA0, RV64_A1), 0xd225f553u);
    CHECK_EQ32(rv64_fcvt_f_l(false, true, RV64_FA0, RV64_A1), 0xd035f553u);
    CHECK_EQ32(rv64_fmv_x_w(RV64_A0, RV64_FA1), 0xe0058553u);
    CHECK_EQ32(rv64_fmv_w_x(RV64_FA0, RV64_A1), 0xf0058553u);
    CHECK_EQ32(rv64_fmv_x_d(RV64_A0, RV64_FA1), 0xe2058553u);
    CHECK_EQ32(rv64_fmv_d_x(RV64_FA0, RV64_A1), 0xf2058553u);
}

static void test_li_and_patching(void) {
    static const uint64_t k_edge_imms[] = {
        0u, 1u, 2047u, 2048u, 4095u, 4096u,
        UINT64_C(0xffffffffffffffff),
        UINT64_C(0xfffffffffffff800),
        UINT64_C(0xfffffffffffff7ff),
        UINT64_C(0x000000007ffff7ff),
        UINT64_C(0x000000007ffff800),
        UINT64_C(0x000000007fffffff),
        UINT64_C(0x0000000080000000),
        UINT64_C(0xffffffff80000000),
        UINT64_C(0xffffffff7fffffff),
        UINT64_C(0xffffffff7ffff800),
        UINT64_C(0x7fffffffffffffff),
        UINT64_C(0x8000000000000000),
        UINT64_C(0x80000000000007ff),
        UINT64_C(0x8000000000000800),
        UINT64_C(0x0123456789abcdef),
        UINT64_C(0xfedcba9876543210),
        UINT64_C(0x0000ffff0000ffff),
        UINT64_C(0xffff0000ffff0000),
        UINT64_C(0x5555555555555555),
        UINT64_C(0xaaaaaaaaaaaaaaaa),
        UINT64_C(0x0000000100000800),
        UINT64_C(0xdeadbeefcafebabe)
    };
    ZeusBuf b;
    zeus_buf_init(&b);
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_edge_imms); i++) {
        b.len = 0u;
        CHECK_TRUE(zeus_rv64_emit_li(&b, RV64_A0, k_edge_imms[i]));
        CHECK_TRUE(b.len <= 32u); /* at most 8 RV64I instructions without scratch */
        uint64_t got = sim_li_seq(&b, RV64_A0);
        if (got != k_edge_imms[i]) {
            fprintf(stderr, "FAIL: li(0x%016llx) simulated as 0x%016llx\n",
                    (unsigned long long)k_edge_imms[i], (unsigned long long)got);
            exit(1);
        }
        g_tests++;
    }
    /* Deterministic pseudo-random 64-bit immediates */
    uint64_t rng = UINT64_C(0x9e3779b97f4a7c15);
    for (int i = 0; i < 2000; i++) {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        uint64_t v = rng * UINT64_C(0x2545f4914f6cdd1d);
        b.len = 0u;
        CHECK_TRUE(zeus_rv64_emit_li(&b, RV64_T0, v));
        CHECK_TRUE(b.len <= 32u);
        CHECK_TRUE(sim_li_seq(&b, RV64_T0) == v);
    }

    /* Branch & JAL patching */
    b.len = 0u;
    CHECK_TRUE(zeus_rv64_emit(&b, rv64_bne(RV64_A0, RV64_A1, 0)));
    CHECK_TRUE(zeus_rv64_patch_branch(&b, 0u, -12));
    CHECK_EQ32(zeus_read_le32(b.data), rv64_bne(RV64_A0, RV64_A1, -12));

    b.len = 0u;
    CHECK_TRUE(zeus_rv64_emit(&b, rv64_jal(RV64_RA, 0)));
    CHECK_TRUE(zeus_rv64_patch_jal(&b, 0u, 64));
    CHECK_EQ32(zeus_read_le32(b.data), rv64_jal(RV64_RA, 64));

    /* U/I/S hi20+lo12 split & patch */
    uint32_t hi20 = 0u;
    int32_t lo12 = 0;
    zeus_rv64_split_hi20_lo12(0x12345800, &hi20, &lo12);
    CHECK_TRUE((int64_t)((uint64_t)(int64_t)(int32_t)(hi20 << 12) + (uint64_t)(int64_t)lo12) == 0x12345800);
    b.len = 0u;
    CHECK_TRUE(zeus_rv64_emit(&b, rv64_auipc(RV64_T0, 0u)));
    CHECK_TRUE(zeus_rv64_emit(&b, rv64_addi(RV64_T0, RV64_T0, 0)));
    CHECK_TRUE(zeus_rv64_emit(&b, rv64_sd(RV64_A0, RV64_T0, 0)));
    CHECK_TRUE(zeus_rv64_patch_u_imm20(b.data, hi20));
    CHECK_TRUE(zeus_rv64_patch_i_imm12(b.data + 4u, lo12));
    CHECK_TRUE(zeus_rv64_patch_s_imm12(b.data + 8u, lo12));
    CHECK_EQ32(zeus_read_le32(b.data), rv64_auipc(RV64_T0, hi20));
    CHECK_EQ32(zeus_read_le32(b.data + 4u), rv64_addi(RV64_T0, RV64_T0, lo12));
    CHECK_EQ32(zeus_read_le32(b.data + 8u), rv64_sd(RV64_A0, RV64_T0, lo12));

    /* H5: AUIPC+LO12 exact PC-relative signed 32-bit range boundaries */
    CHECK_TRUE(zeus_rv64_in_pcrel32_range(0));
    CHECK_TRUE(zeus_rv64_in_pcrel32_range(INT64_C(0x7ffff7ff)));
    CHECK_TRUE(!zeus_rv64_in_pcrel32_range(INT64_C(0x7ffff800)));
    CHECK_TRUE(!zeus_rv64_in_pcrel32_range(INT64_C(0x7fffffff)));
    CHECK_TRUE(zeus_rv64_in_pcrel32_range(-INT64_C(0x80000800)));
    CHECK_TRUE(!zeus_rv64_in_pcrel32_range(-INT64_C(0x80000801)));
    CHECK_TRUE(!zeus_rv64_in_pcrel32_range(INT64_MIN));
    CHECK_TRUE(!zeus_rv64_in_pcrel32_range(INT64_MAX));

    /* H5: Extreme 64-bit offsets in load/store helpers must not trigger signed overflow UB */
    static const int64_t extreme_offs[] = {
        INT64_MIN, INT64_MIN + 1, -INT64_C(0x80000800), -2049, -2048,
        0, 2047, 2048, INT64_C(0x7ffff7ff), INT64_C(0x7ffff800), INT64_MAX
    };
    for (size_t i = 0; i < sizeof(extreme_offs) / sizeof(extreme_offs[0]); i++) {
        b.len = 0u;
        CHECK_TRUE(zeus_rv64_emit_load_off(&b, RV64_A0, RV64_S0, extreme_offs[i], 8u, false, RV64_T0));
        CHECK_TRUE(b.len >= 4u);
        b.len = 0u;
        CHECK_TRUE(zeus_rv64_emit_store_off(&b, RV64_A0, RV64_S0, extreme_offs[i], 8u, RV64_T0));
        CHECK_TRUE(b.len >= 4u);
        b.len = 0u;
        CHECK_TRUE(zeus_rv64_emit_fload_off(&b, RV64_FA0, RV64_S0, extreme_offs[i], true, RV64_T0));
        CHECK_TRUE(b.len >= 4u);
        b.len = 0u;
        CHECK_TRUE(zeus_rv64_emit_fstore_off(&b, RV64_FA0, RV64_S0, extreme_offs[i], true, RV64_T0));
        CHECK_TRUE(b.len >= 4u);
    }

    zeus_buf_free(&b);
}

static void test_new_targets(void) {
    ZeusTargetKind tk = ZEUS_TARGET_HOST;
    CHECK_TRUE(zeus_target_parse_name("riscv64-linux", &tk) && tk == ZEUS_TARGET_RISCV64_LINUX);
    CHECK_TRUE(zeus_target_parse_name("riscv64-unknown-linux-gnu", &tk) && tk == ZEUS_TARGET_RISCV64_LINUX);
    const ZeusTarget *rv = zeus_target_get(ZEUS_TARGET_RISCV64_LINUX);
    CHECK_TRUE(rv != NULL && rv->arch == ZEUS_ARCH_RISCV64 && rv->abi == ZEUS_ABI_RISCV64_LP64D);
    CHECK_TRUE(rv->ptr_size == 8u && rv->long_size == 8u && rv->long_double_size == 16u);
    CHECK_TRUE(rv->obj_format == ZEUS_OBJ_ELF && !rv->char_is_signed);

    CHECK_TRUE(zeus_target_parse_name("wasm64", &tk) && tk == ZEUS_TARGET_WASM64);
    CHECK_TRUE(zeus_target_parse_name("wasm64-unknown-wasi", &tk) && tk == ZEUS_TARGET_WASM64);
    const ZeusTarget *w64 = zeus_target_get(ZEUS_TARGET_WASM64);
    CHECK_TRUE(w64 != NULL && w64->arch == ZEUS_ARCH_WASM64 && w64->abi == ZEUS_ABI_WASM64);
    CHECK_TRUE(w64->ptr_size == 8u && w64->long_size == 8u && w64->obj_format == ZEUS_OBJ_WASM);
}

static void test_rvc_golden(void) {
    /* Every 16-bit RVC encoding verified bit-for-bit against riscv64-linux-gnu-as -march=rv64gc */
    CHECK_EQ32(rv64_c_nop(), 0x0001u);
    CHECK_EQ32(rv64_c_ebreak(), 0x9002u);
    CHECK_EQ32(rv64_c_addi4spn(RV64_S0, 16u), 0x0800u);
    CHECK_EQ32(rv64_c_addi4spn(RV64_A5, 1020u), 0x1ffcu);
    CHECK_EQ32(rv64_c_fld(RV64_FA0, RV64_S0, 24u), 0x2c08u);
    CHECK_EQ32(rv64_c_lw(RV64_A1, RV64_A0, 12u), 0x454cu);
    CHECK_EQ32(rv64_c_ld(RV64_A2, RV64_S1, 48u), 0x7890u);
    CHECK_EQ32(rv64_c_fsd(RV64_FA1, RV64_A0, 32u), 0xb10cu);
    CHECK_EQ32(rv64_c_sw(RV64_A3, RV64_A2, 20u), 0xca54u);
    CHECK_EQ32(rv64_c_sd(RV64_A4, RV64_A1, 56u), 0xfd98u);
    CHECK_EQ32(rv64_c_addi(RV64_A0, -16), 0x1541u);
    CHECK_EQ32(rv64_c_addiw(RV64_A1, 0), 0x2581u);
    CHECK_EQ32(rv64_c_addiw(RV64_A1, 15), 0x25bdu);
    CHECK_EQ32(rv64_c_li(RV64_A2, -1), 0x567du);
    CHECK_EQ32(rv64_c_addi16sp(-64), 0x7139u);
    CHECK_EQ32(rv64_c_addi16sp(496), 0x617du);
    CHECK_EQ32(rv64_c_lui(RV64_A3, 0x1f), 0x66fdu);
    CHECK_EQ32(rv64_c_srli(RV64_A0, 5u), 0x8115u);
    CHECK_EQ32(rv64_c_srai(RV64_A1, 31u), 0x85fdu);
    CHECK_EQ32(rv64_c_andi(RV64_A2, -1), 0x9a7du);
    CHECK_EQ32(rv64_c_sub(RV64_A0, RV64_A1), 0x8d0du);
    CHECK_EQ32(rv64_c_xor(RV64_A2, RV64_A3), 0x8e35u);
    CHECK_EQ32(rv64_c_or(RV64_A4, RV64_A5), 0x8f5du);
    CHECK_EQ32(rv64_c_and(RV64_S0, RV64_S1), 0x8c65u);
    CHECK_EQ32(rv64_c_subw(RV64_A0, RV64_A1), 0x9d0du);
    CHECK_EQ32(rv64_c_addw(RV64_A2, RV64_A3), 0x9e35u);
    CHECK_EQ32(rv64_c_j(16), 0xa801u);
    CHECK_EQ32(rv64_c_beqz(RV64_A0, -12), 0xd975u);
    CHECK_EQ32(rv64_c_bnez(RV64_A1, 24), 0xed81u);
    CHECK_EQ32(rv64_c_slli(RV64_A0, 3u), 0x050eu);
    CHECK_EQ32(rv64_c_fldsp(RV64_FA0, 64u), 0x2506u);
    CHECK_EQ32(rv64_c_lwsp(RV64_A1, 12u), 0x45b2u);
    CHECK_EQ32(rv64_c_ldsp(RV64_RA, 24u), 0x60e2u);
    CHECK_EQ32(rv64_c_jr(RV64_RA), 0x8082u);
    CHECK_EQ32(rv64_c_mv(RV64_A0, RV64_T1), 0x851au);
    CHECK_EQ32(rv64_c_jalr(RV64_T0), 0x9282u);
    CHECK_EQ32(rv64_c_add(RV64_A0, RV64_T2), 0x951eu);
    CHECK_EQ32(rv64_c_fsdsp(RV64_FA1, 72u), 0xa4aeu);
    CHECK_EQ32(rv64_c_swsp(RV64_A2, 16u), 0xc832u);
    CHECK_EQ32(rv64_c_sdsp(RV64_RA, 24u), 0xec06u);

    /* Verify zeus_rv64_try_compress matches golden 16-bit encodings */
    uint16_t c16 = 0u;
    CHECK_TRUE(zeus_rv64_try_compress(rv64_ret(), &c16) && c16 == 0x8082u);
    CHECK_TRUE(zeus_rv64_try_compress(rv64_mv(RV64_A0, RV64_T1), &c16) && c16 == 0x851au);
    CHECK_TRUE(zeus_rv64_try_compress(rv64_addi(RV64_SP, RV64_SP, -64), &c16) && c16 == 0x7139u);
    CHECK_TRUE(zeus_rv64_try_compress(rv64_sd(RV64_RA, RV64_SP, 24), &c16) && c16 == 0xec06u);
    CHECK_TRUE(zeus_rv64_try_compress(rv64_ld(RV64_RA, RV64_SP, 24), &c16) && c16 == 0x60e2u);
    CHECK_TRUE(zeus_rv64_try_compress(rv64_sextw(RV64_A1, RV64_A1), &c16) && c16 == 0x2581u);
    CHECK_TRUE(zeus_rv64_try_compress(rv64_add(RV64_A0, RV64_T2, RV64_A0), &c16) && c16 == 0x951eu);
    CHECK_TRUE(zeus_rv64_try_compress(rv64_ebreak(), &c16) && c16 == 0x9002u);
    CHECK_TRUE(!zeus_rv64_try_compress(rv64_auipc(RV64_T0, 0u), &c16));
    CHECK_TRUE(!zeus_rv64_try_compress(rv64_add(RV64_A0, RV64_A1, RV64_A2), &c16));
}

int main(void) {
    test_golden_rv64imafd();
    test_rvc_golden();
    test_li_and_patching();
    test_new_targets();
    printf("test_rv64_enc: ALL %d CHECKS PASSED!\n", g_tests);
    return 0;
}
