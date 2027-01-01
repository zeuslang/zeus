#include "backend/riscv64/rv64_enc.h"

bool zeus_rv64_emit(ZeusBuf *b, uint32_t insn) {
    return zeus_buf_push_le32(b, insn);
}

bool zeus_rv64_emit16(ZeusBuf *b, uint16_t insn) {
    return zeus_buf_push_le16(b, insn);
}

bool zeus_rv64_try_compress(uint32_t w, uint16_t *out16) {
    uint32_t op = w & 0x7fu;
    uint32_t rd = (w >> 7) & 0x1fu;
    uint32_t funct3 = (w >> 12) & 0x7u;
    uint32_t rs1 = (w >> 15) & 0x1fu;
    uint32_t rs2 = (w >> 20) & 0x1fu;
    uint32_t funct7 = (w >> 25) & 0x7fu;

    /* Sign-extended I-type 12-bit immediate */
    int32_t imm_i = (int32_t)w >> 20;

    if (op == 0x13u) { /* OP-IMM */
        if (funct3 == 0u) { /* ADDI */
            if (rd == 0u && rs1 == 0u && imm_i == 0) {
                *out16 = rv64_c_nop();
                return true;
            }
            if (rd != 0u && rs1 == 0u && imm_i >= -32 && imm_i <= 31) {
                *out16 = rv64_c_li(rd, imm_i);
                return true;
            }
            if (rd != 0u && rs1 != 0u && imm_i == 0) {
                *out16 = rv64_c_mv(rd, rs1);
                return true;
            }
            if (rd == RV64_SP && rs1 == RV64_SP && imm_i != 0 &&
                (imm_i & 15) == 0 && imm_i >= -512 && imm_i <= 496) {
                *out16 = rv64_c_addi16sp(imm_i);
                return true;
            }
            if (rd == rs1 && rd != 0u && imm_i != 0 && imm_i >= -32 && imm_i <= 31) {
                *out16 = rv64_c_addi(rd, imm_i);
                return true;
            }
            if (rs1 == RV64_SP && rv64_is_creg(rd) && imm_i > 0 &&
                (imm_i & 3) == 0 && imm_i <= 1020) {
                *out16 = rv64_c_addi4spn(rd, (uint32_t)imm_i);
                return true;
            }
        } else if (funct3 == 7u) { /* ANDI */
            if (rd == rs1 && rv64_is_creg(rd) && imm_i >= -32 && imm_i <= 31) {
                *out16 = rv64_c_andi(rd, imm_i);
                return true;
            }
        } else if (funct3 == 1u) { /* SLLI */
            uint32_t sh = (w >> 20) & 0x3fu;
            if ((w >> 26) == 0u && rd == rs1 && rd != 0u && sh > 0u) {
                *out16 = rv64_c_slli(rd, sh);
                return true;
            }
        } else if (funct3 == 5u) { /* SRLI / SRAI */
            uint32_t sh = (w >> 20) & 0x3fu;
            uint32_t top6 = w >> 26;
            if (rd == rs1 && rv64_is_creg(rd) && sh > 0u) {
                if (top6 == 0x00u) { *out16 = rv64_c_srli(rd, sh); return true; }
                if (top6 == 0x10u) { *out16 = rv64_c_srai(rd, sh); return true; }
            }
        }
        return false;
    }

    if (op == 0x1bu && funct3 == 0u) { /* ADDIW */
        if (rd == rs1 && rd != 0u && imm_i >= -32 && imm_i <= 31) {
            *out16 = rv64_c_addiw(rd, imm_i);
            return true;
        }
        return false;
    }

    if (op == 0x37u) { /* LUI */
        if (rd != 0u && rd != RV64_SP) {
            int32_t hi20 = (int32_t)w >> 12;
            if (hi20 != 0 && hi20 >= -32 && hi20 <= 31) {
                *out16 = rv64_c_lui(rd, hi20);
                return true;
            }
        }
        return false;
    }

    if (op == 0x33u) { /* OP */
        if (funct3 == 0u && funct7 == 0x00u) { /* ADD (commutative) */
            if (rd != 0u && rd == rs1 && rs2 != 0u) {
                *out16 = rv64_c_add(rd, rs2);
                return true;
            }
            if (rd != 0u && rd == rs2 && rs1 != 0u) {
                *out16 = rv64_c_add(rd, rs1);
                return true;
            }
            if (rd != 0u && rs1 == 0u && rs2 != 0u) {
                *out16 = rv64_c_mv(rd, rs2);
                return true;
            }
            if (rd != 0u && rs2 == 0u && rs1 != 0u) {
                *out16 = rv64_c_mv(rd, rs1);
                return true;
            }
        } else if (funct3 == 0u && funct7 == 0x20u) { /* SUB */
            if (rd == rs1 && rv64_is_creg(rd) && rv64_is_creg(rs2)) {
                *out16 = rv64_c_sub(rd, rs2);
                return true;
            }
        } else if (funct7 == 0x00u && (funct3 == 4u || funct3 == 6u || funct3 == 7u)) {
            uint32_t oth = (rd == rs1) ? rs2 : ((rd == rs2) ? rs1 : 0u);
            if ((rd == rs1 || rd == rs2) && rv64_is_creg(rd) && rv64_is_creg(oth)) {
                if (funct3 == 4u)      { *out16 = rv64_c_xor(rd, oth); return true; }
                else if (funct3 == 6u) { *out16 = rv64_c_or(rd, oth);  return true; }
                else                   { *out16 = rv64_c_and(rd, oth); return true; }
            }
        }
        return false;
    }

    if (op == 0x3bu && funct3 == 0u) { /* OP-32 */
        if (funct7 == 0x00u) { /* ADDW (commutative) */
            uint32_t oth = (rd == rs1) ? rs2 : ((rd == rs2) ? rs1 : 0u);
            if ((rd == rs1 || rd == rs2) && rv64_is_creg(rd) && rv64_is_creg(oth)) {
                *out16 = rv64_c_addw(rd, oth);
                return true;
            }
        } else if (funct7 == 0x20u) { /* SUBW */
            if (rd == rs1 && rv64_is_creg(rd) && rv64_is_creg(rs2)) {
                *out16 = rv64_c_subw(rd, rs2);
                return true;
            }
        }
        return false;
    }

    if (op == 0x03u) { /* LOAD */
        if (funct3 == 2u) { /* LW */
            if (rs1 == RV64_SP && rd != 0u && imm_i >= 0 && (imm_i & 3) == 0 && imm_i <= 252) {
                *out16 = rv64_c_lwsp(rd, (uint32_t)imm_i);
                return true;
            }
            if (rv64_is_creg(rd) && rv64_is_creg(rs1) && imm_i >= 0 && (imm_i & 3) == 0 && imm_i <= 124) {
                *out16 = rv64_c_lw(rd, rs1, (uint32_t)imm_i);
                return true;
            }
        } else if (funct3 == 3u) { /* LD */
            if (rs1 == RV64_SP && rd != 0u && imm_i >= 0 && (imm_i & 7) == 0 && imm_i <= 504) {
                *out16 = rv64_c_ldsp(rd, (uint32_t)imm_i);
                return true;
            }
            if (rv64_is_creg(rd) && rv64_is_creg(rs1) && imm_i >= 0 && (imm_i & 7) == 0 && imm_i <= 248) {
                *out16 = rv64_c_ld(rd, rs1, (uint32_t)imm_i);
                return true;
            }
        }
        return false;
    }

    if (op == 0x07u && funct3 == 3u) { /* FLD */
        if (rs1 == RV64_SP && imm_i >= 0 && (imm_i & 7) == 0 && imm_i <= 504) {
            *out16 = rv64_c_fldsp(rd, (uint32_t)imm_i);
            return true;
        }
        if (rv64_is_creg(rd) && rv64_is_creg(rs1) && imm_i >= 0 && (imm_i & 7) == 0 && imm_i <= 248) {
            *out16 = rv64_c_fld(rd, rs1, (uint32_t)imm_i);
            return true;
        }
        return false;
    }

    if (op == 0x23u || op == 0x27u) { /* STORE / FSD */
        int32_t imm_s = (int32_t)((((w >> 25) & 0x7fu) << 5) | ((w >> 7) & 0x1fu));
        if ((imm_s & 0x800) != 0) { imm_s |= (int32_t)0xfffff000u; }
        if (op == 0x23u && funct3 == 2u) { /* SW */
            if (rs1 == RV64_SP && imm_s >= 0 && (imm_s & 3) == 0 && imm_s <= 252) {
                *out16 = rv64_c_swsp(rs2, (uint32_t)imm_s);
                return true;
            }
            if (rv64_is_creg(rs1) && rv64_is_creg(rs2) && imm_s >= 0 && (imm_s & 3) == 0 && imm_s <= 124) {
                *out16 = rv64_c_sw(rs2, rs1, (uint32_t)imm_s);
                return true;
            }
        } else if (op == 0x23u && funct3 == 3u) { /* SD */
            if (rs1 == RV64_SP && imm_s >= 0 && (imm_s & 7) == 0 && imm_s <= 504) {
                *out16 = rv64_c_sdsp(rs2, (uint32_t)imm_s);
                return true;
            }
            if (rv64_is_creg(rs1) && rv64_is_creg(rs2) && imm_s >= 0 && (imm_s & 7) == 0 && imm_s <= 248) {
                *out16 = rv64_c_sd(rs2, rs1, (uint32_t)imm_s);
                return true;
            }
        } else if (op == 0x27u && funct3 == 3u) { /* FSD */
            if (rs1 == RV64_SP && imm_s >= 0 && (imm_s & 7) == 0 && imm_s <= 504) {
                *out16 = rv64_c_fsdsp(rs2, (uint32_t)imm_s);
                return true;
            }
            if (rv64_is_creg(rs1) && rv64_is_creg(rs2) && imm_s >= 0 && (imm_s & 7) == 0 && imm_s <= 248) {
                *out16 = rv64_c_fsd(rs2, rs1, (uint32_t)imm_s);
                return true;
            }
        }
        return false;
    }

    if (op == 0x67u && funct3 == 0u && imm_i == 0 && rs1 != 0u) { /* JALR */
        if (rd == 0u) { *out16 = rv64_c_jr(rs1); return true; }
        if (rd == RV64_RA) { *out16 = rv64_c_jalr(rs1); return true; }
        return false;
    }

    if (w == 0x00100073u) { /* EBREAK */
        *out16 = rv64_c_ebreak();
        return true;
    }

    return false;
}

bool zeus_rv64_emit_c(ZeusBuf *b, uint32_t insn32) {
    uint16_t insn16 = 0u;
    if (zeus_rv64_try_compress(insn32, &insn16)) {
        return zeus_rv64_emit16(b, insn16);
    }
    return zeus_rv64_emit(b, insn32);
}

static bool rv64_emit_opt(ZeusBuf *b, uint32_t insn32, bool use_rvc) {
    return use_rvc ? zeus_rv64_emit_c(b, insn32) : zeus_rv64_emit(b, insn32);
}

static inline int32_t rv64_sext12(uint64_t u) {
    uint32_t low = (uint32_t)(u & 0xfffu);
    return (low & 0x800u) != 0u ? (int32_t)(low | 0xfffff000u) : (int32_t)low;
}

void zeus_rv64_split_hi20_lo12(int64_t delta, uint32_t *out_hi20, int32_t *out_lo12) {
    uint64_t u = (uint64_t)delta;
    int32_t lo12 = rv64_sext12(u);
    uint64_t hi = (u - (uint64_t)(int64_t)lo12) >> 12;
    *out_hi20 = (uint32_t)(hi & 0xfffffu);
    *out_lo12 = lo12;
}

static bool emit_li_rec(ZeusBuf *b, uint32_t rd, uint64_t imm, bool use_rvc) {
    int64_t simm = (int64_t)imm;
    /* 1-instruction: signed 12-bit immediate [-2048, 2047] */
    if (simm >= -2048 && simm <= 2047) {
        return rv64_emit_opt(b, rv64_addi(rd, RV64_ZERO, (int32_t)simm), use_rvc);
    }
    /* 1-2 instructions: signed 32-bit immediate [-2^31, 2^31 - 1] */
    if (simm >= -INT64_C(0x80000000) && simm <= INT64_C(0x7fffffff)) {
        uint32_t hi20 = 0u;
        int32_t lo12 = 0;
        zeus_rv64_split_hi20_lo12(simm, &hi20, &lo12);
        if (!rv64_emit_opt(b, rv64_lui(rd, hi20), use_rvc)) { return false; }
        if (lo12 != 0) {
            if (!rv64_emit_opt(b, rv64_addiw(rd, rd, lo12), use_rvc)) { return false; }
        }
        return true;
    }
    /* General 64-bit: split signed lo12, materialize upper part, shift left, add lo12. */
    int32_t lo12 = rv64_sext12(imm);
    uint64_t upper = imm - (uint64_t)(int64_t)lo12;
    uint32_t tz = 12u;
    while (tz < 63u && ((upper >> tz) & 1u) == 0u) {
        tz++;
    }
    uint64_t sign_mask = ((upper >> 63) != 0u) ? (~UINT64_C(0) << (64u - tz)) : UINT64_C(0);
    uint64_t shifted = (upper >> tz) | sign_mask;
    if (!emit_li_rec(b, rd, shifted, use_rvc)) { return false; }
    if (!rv64_emit_opt(b, rv64_slli(rd, rd, tz), use_rvc)) { return false; }
    if (lo12 != 0) {
        if (!rv64_emit_opt(b, rv64_addi(rd, rd, lo12), use_rvc)) { return false; }
    }
    return true;
}

bool zeus_rv64_emit_li_c(ZeusBuf *b, uint32_t rd, uint64_t imm, bool use_rvc) {
    if (rd == RV64_ZERO) { return true; }
    return emit_li_rec(b, rd, imm, use_rvc);
}

bool zeus_rv64_emit_li(ZeusBuf *b, uint32_t rd, uint64_t imm) {
    return zeus_rv64_emit_li_c(b, rd, imm, false);
}

bool zeus_rv64_emit_add_imm_c(ZeusBuf *b, uint32_t rd, uint32_t rs1, int64_t imm,
                              uint32_t scratch, bool use_rvc) {
    if (imm == 0) {
        if (rd == rs1) { return true; }
        return rv64_emit_opt(b, rv64_mv(rd, rs1), use_rvc);
    }
    if (imm >= -2048 && imm <= 2047) {
        return rv64_emit_opt(b, rv64_addi(rd, rs1, (int32_t)imm), use_rvc);
    }
    /* Two addi instructions for [-4096, 4094] avoids clobbering scratch */
    if (imm >= -4096 && imm <= 4094) {
        int32_t half = (imm > 0) ? 2047 : -2048;
        int32_t rem = (int32_t)(imm - (int64_t)half);
        return rv64_emit_opt(b, rv64_addi(rd, rs1, half), use_rvc) &&
               rv64_emit_opt(b, rv64_addi(rd, rd, rem), use_rvc);
    }
    ZEUS_ASSERT(scratch != rs1 && scratch != RV64_ZERO);
    return zeus_rv64_emit_li_c(b, scratch, (uint64_t)imm, use_rvc) &&
           rv64_emit_opt(b, rv64_add(rd, rs1, scratch), use_rvc);
}

bool zeus_rv64_emit_add_imm(ZeusBuf *b, uint32_t rd, uint32_t rs1, int64_t imm, uint32_t scratch) {
    return zeus_rv64_emit_add_imm_c(b, rd, rs1, imm, scratch, false);
}

static uint32_t rv64_load_word(uint32_t rd, uint32_t base, int32_t off,
                               uint32_t bytes, bool is_signed) {
    if (bytes == 1u) { return is_signed ? rv64_lb(rd, base, off) : rv64_lbu(rd, base, off); }
    if (bytes == 2u) { return is_signed ? rv64_lh(rd, base, off) : rv64_lhu(rd, base, off); }
    if (bytes == 4u) { return is_signed ? rv64_lw(rd, base, off) : rv64_lwu(rd, base, off); }
    return rv64_ld(rd, base, off);
}

static uint32_t rv64_store_word(uint32_t val, uint32_t base, int32_t off, uint32_t bytes) {
    if (bytes == 1u) { return rv64_sb(val, base, off); }
    if (bytes == 2u) { return rv64_sh(val, base, off); }
    if (bytes == 4u) { return rv64_sw(val, base, off); }
    return rv64_sd(val, base, off);
}

bool zeus_rv64_emit_load_off_c(ZeusBuf *b, uint32_t rd, uint32_t base, int64_t off,
                               uint32_t bytes, bool is_signed, uint32_t scratch, bool use_rvc) {
    if (off >= -2048 && off <= 2047) {
        return rv64_emit_opt(b, rv64_load_word(rd, base, (int32_t)off, bytes, is_signed), use_rvc);
    }
    int32_t lo12 = rv64_sext12((uint64_t)off);
    int64_t hi = (int64_t)((uint64_t)off - (uint64_t)(int64_t)lo12);
    uint32_t tmp = (rd != base && rd != RV64_ZERO) ? rd : scratch;
    if (!zeus_rv64_emit_add_imm_c(b, tmp, base, hi, scratch, use_rvc)) { return false; }
    return rv64_emit_opt(b, rv64_load_word(rd, tmp, lo12, bytes, is_signed), use_rvc);
}

bool zeus_rv64_emit_load_off(ZeusBuf *b, uint32_t rd, uint32_t base, int64_t off,
                            uint32_t bytes, bool is_signed, uint32_t scratch) {
    return zeus_rv64_emit_load_off_c(b, rd, base, off, bytes, is_signed, scratch, false);
}

bool zeus_rv64_emit_store_off_c(ZeusBuf *b, uint32_t val, uint32_t base, int64_t off,
                                uint32_t bytes, uint32_t scratch, bool use_rvc) {
    if (off >= -2048 && off <= 2047) {
        return rv64_emit_opt(b, rv64_store_word(val, base, (int32_t)off, bytes), use_rvc);
    }
    int32_t lo12 = rv64_sext12((uint64_t)off);
    int64_t hi = (int64_t)((uint64_t)off - (uint64_t)(int64_t)lo12);
    ZEUS_ASSERT(scratch != val && scratch != base && scratch != RV64_ZERO);
    if (!zeus_rv64_emit_add_imm_c(b, scratch, base, hi, scratch, use_rvc)) { return false; }
    return rv64_emit_opt(b, rv64_store_word(val, scratch, lo12, bytes), use_rvc);
}

bool zeus_rv64_emit_store_off(ZeusBuf *b, uint32_t val, uint32_t base, int64_t off,
                             uint32_t bytes, uint32_t scratch) {
    return zeus_rv64_emit_store_off_c(b, val, base, off, bytes, scratch, false);
}

bool zeus_rv64_emit_fload_off_c(ZeusBuf *b, uint32_t fd, uint32_t base, int64_t off,
                                bool is_f64, uint32_t scratch, bool use_rvc) {
    if (off >= -2048 && off <= 2047) {
        return rv64_emit_opt(b, is_f64 ? rv64_fld(fd, base, (int32_t)off)
                                       : rv64_flw(fd, base, (int32_t)off), use_rvc);
    }
    int32_t lo12 = rv64_sext12((uint64_t)off);
    int64_t hi = (int64_t)((uint64_t)off - (uint64_t)(int64_t)lo12);
    ZEUS_ASSERT(scratch != base && scratch != RV64_ZERO);
    if (!zeus_rv64_emit_add_imm_c(b, scratch, base, hi, scratch, use_rvc)) { return false; }
    return rv64_emit_opt(b, is_f64 ? rv64_fld(fd, scratch, lo12)
                                   : rv64_flw(fd, scratch, lo12), use_rvc);
}

bool zeus_rv64_emit_fload_off(ZeusBuf *b, uint32_t fd, uint32_t base, int64_t off,
                             bool is_f64, uint32_t scratch) {
    return zeus_rv64_emit_fload_off_c(b, fd, base, off, is_f64, scratch, false);
}

bool zeus_rv64_emit_fstore_off_c(ZeusBuf *b, uint32_t fs, uint32_t base, int64_t off,
                                 bool is_f64, uint32_t scratch, bool use_rvc) {
    if (off >= -2048 && off <= 2047) {
        return rv64_emit_opt(b, is_f64 ? rv64_fsd(fs, base, (int32_t)off)
                                       : rv64_fsw(fs, base, (int32_t)off), use_rvc);
    }
    int32_t lo12 = rv64_sext12((uint64_t)off);
    int64_t hi = (int64_t)((uint64_t)off - (uint64_t)(int64_t)lo12);
    ZEUS_ASSERT(scratch != base && scratch != RV64_ZERO);
    if (!zeus_rv64_emit_add_imm_c(b, scratch, base, hi, scratch, use_rvc)) { return false; }
    return rv64_emit_opt(b, is_f64 ? rv64_fsd(fs, scratch, lo12)
                                   : rv64_fsw(fs, scratch, lo12), use_rvc);
}

bool zeus_rv64_emit_fstore_off(ZeusBuf *b, uint32_t fs, uint32_t base, int64_t off,
                              bool is_f64, uint32_t scratch) {
    return zeus_rv64_emit_fstore_off_c(b, fs, base, off, is_f64, scratch, false);
}

bool zeus_rv64_patch_branch(ZeusBuf *b, size_t off, int64_t delta) {
    if (b == NULL || off + 4u > b->len) { return false; }
    if ((delta & 1) != 0 || delta < -4096 || delta > 4094) { return false; }
    uint32_t w = zeus_read_le32(b->data + off);
    uint32_t u = (uint32_t)(int32_t)delta;
    w &= 0x01fff07fu; /* clear imm[12|10:5] and imm[4:1|11] */
    w |= (((u >> 12) & 1u) << 31) | (((u >> 5) & 0x3fu) << 25) |
         (((u >> 1) & 0xfu) << 8) | (((u >> 11) & 1u) << 7);
    zeus_write_le32(b->data + off, w);
    return true;
}

bool zeus_rv64_patch_jal(ZeusBuf *b, size_t off, int64_t delta) {
    if (b == NULL || off + 4u > b->len) { return false; }
    if ((delta & 1) != 0 || delta < -1048576 || delta > 1048574) { return false; }
    uint32_t w = zeus_read_le32(b->data + off);
    uint32_t u = (uint32_t)(int32_t)delta;
    w &= 0x00000fffu; /* keep rd and opcode */
    w |= (((u >> 20) & 1u) << 31) | (((u >> 1) & 0x3ffu) << 21) |
         (((u >> 11) & 1u) << 20) | (((u >> 12) & 0xffu) << 12);
    zeus_write_le32(b->data + off, w);
    return true;
}

bool zeus_rv64_patch_u_imm20(uint8_t *insn_ptr, uint32_t hi20) {
    if (insn_ptr == NULL) { return false; }
    uint32_t w = zeus_read_le32(insn_ptr);
    w = (w & 0x00000fffu) | ((hi20 & 0xfffffu) << 12);
    zeus_write_le32(insn_ptr, w);
    return true;
}

bool zeus_rv64_patch_i_imm12(uint8_t *insn_ptr, int32_t lo12) {
    if (insn_ptr == NULL || lo12 < -2048 || lo12 > 2047) { return false; }
    uint32_t w = zeus_read_le32(insn_ptr);
    w = (w & 0x000fffffu) | (((uint32_t)lo12 & 0xfffu) << 20);
    zeus_write_le32(insn_ptr, w);
    return true;
}

bool zeus_rv64_patch_s_imm12(uint8_t *insn_ptr, int32_t lo12) {
    if (insn_ptr == NULL || lo12 < -2048 || lo12 > 2047) { return false; }
    uint32_t w = zeus_read_le32(insn_ptr);
    uint32_t u = (uint32_t)lo12;
    w = (w & 0x01fff07fu) | (((u >> 5) & 0x7fu) << 25) | ((u & 0x1fu) << 7);
    zeus_write_le32(insn_ptr, w);
    return true;
}
