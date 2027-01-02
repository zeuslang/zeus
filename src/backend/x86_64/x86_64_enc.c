#include "backend/x86_64/x86_64_enc.h"
#include "core/zeus_core.h"

static bool emit_rex(ZeusBuf *b, bool w, bool r, bool x, bool bbit, bool force) {
    uint8_t v = (uint8_t)(0x40u | (w ? 8u : 0u) | (r ? 4u : 0u) | (x ? 2u : 0u) | (bbit ? 1u : 0u));
    if (force || v != 0x40u) {
        return zeus_buf_push_u8(b, v);
    }
    return true;
}

static bool emit_modrm_rr(ZeusBuf *b, uint32_t reg, uint32_t rm) {
    uint8_t m = (uint8_t)(0xc0u | ((reg & 7u) << 3) | (rm & 7u));
    return zeus_buf_push_u8(b, m);
}

static bool emit_modrm_mem(ZeusBuf *b, uint32_t reg, uint32_t base, int32_t disp) {
    uint32_t b3 = base & 7u;
    uint32_t r3 = reg & 7u;
    uint8_t mod = 0u;
    if (disp == 0 && b3 != 5u) {
        mod = 0u;
    } else if (disp >= -128 && disp <= 127) {
        mod = 1u;
    } else {
        mod = 2u;
    }
    if (!zeus_buf_push_u8(b, (uint8_t)(((uint32_t)mod << 6) | (r3 << 3) | b3))) { return false; }
    if (b3 == 4u) {
        /* RSP / R12 requires SIB = 0x24 ([base + disp]) */
        if (!zeus_buf_push_u8(b, 0x24u)) { return false; }
    }
    if (mod == 1u) {
        return zeus_buf_push_u8(b, (uint8_t)(int8_t)disp);
    }
    if (mod == 2u) {
        return zeus_buf_push_le32(b, (uint32_t)disp);
    }
    return true;
}

static bool emit_modrm_sib(ZeusBuf *b, uint32_t reg, uint32_t base, uint32_t idx,
                           uint8_t scale_shift, int32_t disp) {
    ZEUS_ASSERT(idx != X64_RSP && scale_shift <= 3u);
    uint32_t b3 = base & 7u;
    uint32_t i3 = idx & 7u;
    uint32_t r3 = reg & 7u;
    uint8_t mod = 0u;
    if (disp == 0 && b3 != 5u) {
        mod = 0u;
    } else if (disp >= -128 && disp <= 127) {
        mod = 1u;
    } else {
        mod = 2u;
    }
    if (!zeus_buf_push_u8(b, (uint8_t)(((uint32_t)mod << 6) | (r3 << 3) | 4u)) ||
        !zeus_buf_push_u8(b, (uint8_t)(((uint32_t)scale_shift << 6) | (i3 << 3) | b3))) {
        return false;
    }
    if (mod == 1u) {
        return zeus_buf_push_u8(b, (uint8_t)(int8_t)disp);
    }
    if (mod == 2u) {
        return zeus_buf_push_le32(b, (uint32_t)disp);
    }
    return true;
}

bool x64_push(ZeusBuf *b, uint32_t reg) {
    return emit_rex(b, false, false, false, reg >= 8u, false) &&
           zeus_buf_push_u8(b, (uint8_t)(0x50u + (reg & 7u)));
}

bool x64_pop(ZeusBuf *b, uint32_t reg) {
    return emit_rex(b, false, false, false, reg >= 8u, false) &&
           zeus_buf_push_u8(b, (uint8_t)(0x58u + (reg & 7u)));
}

bool x64_ret(ZeusBuf *b) { return zeus_buf_push_u8(b, 0xc3u); }

bool x64_ud2(ZeusBuf *b) {
    return zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x0bu);
}

bool x64_call_rel32(ZeusBuf *b, int32_t rel32, size_t *out_disp_off) {
    if (!zeus_buf_push_u8(b, 0xe8u)) { return false; }
    if (out_disp_off != NULL) { *out_disp_off = b->len; }
    return zeus_buf_push_le32(b, (uint32_t)rel32);
}

bool x64_call_reg(ZeusBuf *b, uint32_t reg) {
    return emit_rex(b, false, false, false, reg >= 8u, false) &&
           zeus_buf_push_u8(b, 0xffu) &&
           emit_modrm_rr(b, 2u, reg);
}

bool x64_jmp_reg(ZeusBuf *b, uint32_t reg) {
    return emit_rex(b, false, false, false, reg >= 8u, false) &&
           zeus_buf_push_u8(b, 0xffu) &&
           emit_modrm_rr(b, 4u, reg);
}

bool x64_jmp_rel32(ZeusBuf *b, int32_t rel32, size_t *out_disp_off) {
    if (!zeus_buf_push_u8(b, 0xe9u)) { return false; }
    if (out_disp_off != NULL) { *out_disp_off = b->len; }
    return zeus_buf_push_le32(b, (uint32_t)rel32);
}

bool x64_jcc_rel32(ZeusBuf *b, X64Cond cc, int32_t rel32, size_t *out_disp_off) {
    if (!zeus_buf_push_u8(b, 0x0fu) || !zeus_buf_push_u8(b, (uint8_t)(0x80u + ((uint32_t)cc & 0xfu)))) {
        return false;
    }
    if (out_disp_off != NULL) { *out_disp_off = b->len; }
    return zeus_buf_push_le32(b, (uint32_t)rel32);
}

bool x64_mov_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return emit_rex(b, is64, src >= 8u, false, dst >= 8u, false) &&
           zeus_buf_push_u8(b, 0x89u) &&
           emit_modrm_rr(b, src, dst);
}

bool x64_mov_ri32(ZeusBuf *b, uint32_t dst, uint32_t imm) {
    if (imm == 0u) {
        /* xor r32, r32 (zero-extends to 64-bit!) */
        return emit_rex(b, false, dst >= 8u, false, dst >= 8u, false) &&
               zeus_buf_push_u8(b, 0x31u) &&
               emit_modrm_rr(b, dst, dst);
    }
    return emit_rex(b, false, false, false, dst >= 8u, false) &&
           zeus_buf_push_u8(b, (uint8_t)(0xb8u + (dst & 7u))) &&
           zeus_buf_push_le32(b, imm);
}

bool x64_mov_ri64(ZeusBuf *b, uint32_t dst, uint64_t imm) {
    if (imm <= UINT32_MAX) {
        return x64_mov_ri32(b, dst, (uint32_t)imm);
    }
    if ((int64_t)imm >= INT32_MIN && (int64_t)imm <= INT32_MAX) {
        /* mov r64, sign-extended imm32 (7 bytes vs 10) */
        return emit_rex(b, true, false, false, dst >= 8u, false) &&
               zeus_buf_push_u8(b, 0xc7u) &&
               emit_modrm_rr(b, 0u, dst) &&
               zeus_buf_push_le32(b, (uint32_t)(int32_t)imm);
    }
    return emit_rex(b, true, false, false, dst >= 8u, false) &&
           zeus_buf_push_u8(b, (uint8_t)(0xb8u + (dst & 7u))) &&
           zeus_buf_push_le64(b, imm);
}

bool x64_lea_mem(ZeusBuf *b, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_rex(b, true, dst >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x8du) &&
           emit_modrm_mem(b, dst, base, disp);
}

bool x64_lea_mem_sz(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_rex(b, is64, dst >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x8du) &&
           emit_modrm_mem(b, dst, base, disp);
}

bool x64_lea_sib(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, uint32_t idx,
                 uint8_t scale_shift, int32_t disp) {
    ZEUS_ASSERT(scale_shift <= 3u);
    if (idx == X64_RSP) {
        ZEUS_ASSERT(scale_shift == 0u && base != X64_RSP);
        uint32_t tmp = base;
        base = idx;
        idx = tmp;
    }
    uint8_t b3 = (uint8_t)(base & 7u);
    uint8_t i3 = (uint8_t)(idx & 7u);
    uint8_t d3 = (uint8_t)(dst & 7u);
    uint8_t mod = 0u;
    if (disp == 0 && b3 != 5u) {
        mod = 0u;
    } else if (disp >= -128 && disp <= 127) {
        mod = 1u;
    } else {
        mod = 2u;
    }
    if (!emit_rex(b, is64, dst >= 8u, idx >= 8u, base >= 8u, false) ||
        !zeus_buf_push_u8(b, 0x8du) ||
        !zeus_buf_push_u8(b, (uint8_t)(((uint32_t)mod << 6) | ((uint32_t)d3 << 3) | 4u)) ||
        !zeus_buf_push_u8(b, (uint8_t)(((uint32_t)scale_shift << 6) | ((uint32_t)i3 << 3) | (uint32_t)b3))) {
        return false;
    }
    if (mod == 1u) {
        return zeus_buf_push_u8(b, (uint8_t)(int8_t)disp);
    }
    if (mod == 2u) {
        return zeus_buf_push_le32(b, (uint32_t)disp);
    }
    return true;
}

bool x64_lea_rip(ZeusBuf *b, uint32_t dst, int32_t disp32, size_t *out_disp_off) {
    if (!emit_rex(b, true, dst >= 8u, false, false, false) ||
        !zeus_buf_push_u8(b, 0x8du) ||
        !zeus_buf_push_u8(b, (uint8_t)(((dst & 7u) << 3) | 5u))) {
        return false;
    }
    if (out_disp_off != NULL) { *out_disp_off = b->len; }
    return zeus_buf_push_le32(b, (uint32_t)disp32);
}

bool x64_mov_rip_load(ZeusBuf *b, uint32_t dst, int32_t disp32, size_t *out_disp_off) {
    if (!emit_rex(b, true, dst >= 8u, false, false, false) ||
        !zeus_buf_push_u8(b, 0x8bu) ||
        !zeus_buf_push_u8(b, (uint8_t)(((dst & 7u) << 3) | 5u))) {
        return false;
    }
    if (out_disp_off != NULL) { *out_disp_off = b->len; }
    return zeus_buf_push_le32(b, (uint32_t)disp32);
}

bool x64_mov_rip_load32(ZeusBuf *b, uint32_t dst, int32_t disp32, size_t *out_disp_off) {
    if (!emit_rex(b, false, dst >= 8u, false, false, false) ||
        !zeus_buf_push_u8(b, 0x8bu) ||
        !zeus_buf_push_u8(b, (uint8_t)(((dst & 7u) << 3) | 5u))) {
        return false;
    }
    if (out_disp_off != NULL) { *out_disp_off = b->len; }
    return zeus_buf_push_le32(b, (uint32_t)disp32);
}

bool x64_call_mem_indirect(ZeusBuf *b, uint32_t base_reg) {
    return emit_rex(b, false, false, false, base_reg >= 8u, false) &&
           zeus_buf_push_u8(b, 0xffu) &&
           emit_modrm_mem(b, 2u, base_reg, 0);
}

bool x64_mov_fs_zero(ZeusBuf *b, uint32_t dst) {
    /* 64 REX.W 8B /r SIB(0x04, 0x25) disp32(0) : movq %fs:0, dst */
    return zeus_buf_push_u8(b, 0x64u) &&
           emit_rex(b, true, dst >= 8u, false, false, false) &&
           zeus_buf_push_u8(b, 0x8bu) &&
           zeus_buf_push_u8(b, (uint8_t)(((dst & 7u) << 3) | 4u)) &&
           zeus_buf_push_u8(b, 0x25u) &&
           zeus_buf_push_le32(b, 0u);
}

bool x64_mov_gs_off32(ZeusBuf *b, uint32_t dst, uint32_t off32) {
    /* 65 REX.W 8B /r SIB(0x04, 0x25) disp32 : movq %gs:off32, dst */
    return zeus_buf_push_u8(b, 0x65u) &&
           emit_rex(b, true, dst >= 8u, false, false, false) &&
           zeus_buf_push_u8(b, 0x8bu) &&
           zeus_buf_push_u8(b, (uint8_t)(((dst & 7u) << 3) | 4u)) &&
           zeus_buf_push_u8(b, 0x25u) &&
           zeus_buf_push_le32(b, off32);
}

bool x64_load_gs_mem(ZeusBuf *b, uint32_t bytes, uint32_t dst, uint32_t base) {
    /* 65 [REX] (0F B6 / 0F B7 / 8B) [base] : zero-extending GS-segment load */
    return zeus_buf_push_u8(b, 0x65u) &&
           x64_load_mem(b, bytes, false, dst, base, 0);
}

bool x64_lea_disp32(ZeusBuf *b, uint32_t dst, uint32_t base, int32_t disp32, size_t *out_disp_off) {
    /* Force 32-bit disp ModRM (mod=10) so relocations always have a 4-byte disp32 slot! */
    if (!emit_rex(b, true, dst >= 8u, false, base >= 8u, false) ||
        !zeus_buf_push_u8(b, 0x8du) ||
        !zeus_buf_push_u8(b, (uint8_t)(0x80u | ((dst & 7u) << 3) | (base & 7u)))) {
        return false;
    }
    if ((base & 7u) == 4u) {
        if (!zeus_buf_push_u8(b, 0x24u)) { return false; }
    }
    if (out_disp_off != NULL) { *out_disp_off = b->len; }
    return zeus_buf_push_le32(b, (uint32_t)disp32);
}

bool x64_load_mem(ZeusBuf *b, uint32_t bytes, bool sign_ext, uint32_t dst,
                  uint32_t base, int32_t disp) {
    if (bytes == 8u) {
        return emit_rex(b, true, dst >= 8u, false, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x8bu) &&
               emit_modrm_mem(b, dst, base, disp);
    }
    if (bytes == 4u) {
        if (sign_ext) {
            /* movsxd r64, [mem] */
            return emit_rex(b, true, dst >= 8u, false, base >= 8u, false) &&
                   zeus_buf_push_u8(b, 0x63u) &&
                   emit_modrm_mem(b, dst, base, disp);
        }
        return emit_rex(b, false, dst >= 8u, false, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x8bu) &&
               emit_modrm_mem(b, dst, base, disp);
    }
    if (bytes == 2u) {
        uint8_t op2 = sign_ext ? 0xbfu : 0xb7u;
        return emit_rex(b, sign_ext, dst >= 8u, false, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, op2) &&
               emit_modrm_mem(b, dst, base, disp);
    }
    if (bytes == 1u) {
        uint8_t op2 = sign_ext ? 0xbeu : 0xb6u;
        return emit_rex(b, sign_ext, dst >= 8u, false, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, op2) &&
               emit_modrm_mem(b, dst, base, disp);
    }
    ZEUS_UNREACHABLE();
}

bool x64_store_mem(ZeusBuf *b, uint32_t bytes, uint32_t src, uint32_t base, int32_t disp) {
    if (bytes == 8u) {
        return emit_rex(b, true, src >= 8u, false, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x89u) &&
               emit_modrm_mem(b, src, base, disp);
    }
    if (bytes == 4u) {
        return emit_rex(b, false, src >= 8u, false, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x89u) &&
               emit_modrm_mem(b, src, base, disp);
    }
    if (bytes == 2u) {
        return zeus_buf_push_u8(b, 0x66u) &&
               emit_rex(b, false, src >= 8u, false, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x89u) &&
               emit_modrm_mem(b, src, base, disp);
    }
    if (bytes == 1u) {
        /* Low byte of RSP/RBP/RSI/RDI requires REX prefix so it's SPL/BPL/SIL/DIL, not AH..BH */
        bool need_rex = (src >= 4u);
        return emit_rex(b, false, src >= 8u, false, base >= 8u, need_rex) &&
               zeus_buf_push_u8(b, 0x88u) &&
               emit_modrm_mem(b, src, base, disp);
    }
    ZEUS_UNREACHABLE();
}

bool x64_store_imm_mem(ZeusBuf *b, uint32_t bytes, uint32_t base, int32_t disp, int32_t imm) {
    if (bytes == 8u) {
        return emit_rex(b, true, false, false, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0xc7u) &&
               emit_modrm_mem(b, 0u, base, disp) &&
               zeus_buf_push_le32(b, (uint32_t)imm);
    }
    if (bytes == 4u) {
        return emit_rex(b, false, false, false, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0xc7u) &&
               emit_modrm_mem(b, 0u, base, disp) &&
               zeus_buf_push_le32(b, (uint32_t)imm);
    }
    if (bytes == 2u) {
        return zeus_buf_push_u8(b, 0x66u) &&
               emit_rex(b, false, false, false, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0xc7u) &&
               emit_modrm_mem(b, 0u, base, disp) &&
               zeus_buf_push_le16(b, (uint16_t)(uint32_t)imm);
    }
    if (bytes == 1u) {
        return emit_rex(b, false, false, false, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0xc6u) &&
               emit_modrm_mem(b, 0u, base, disp) &&
               zeus_buf_push_u8(b, (uint8_t)(uint32_t)imm);
    }
    ZEUS_UNREACHABLE();
}

static bool emit_alu_rr(ZeusBuf *b, bool is64, uint8_t opcode, uint32_t dst, uint32_t src) {
    return emit_rex(b, is64, src >= 8u, false, dst >= 8u, false) &&
           zeus_buf_push_u8(b, opcode) &&
           emit_modrm_rr(b, src, dst);
}

bool x64_add_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return emit_alu_rr(b, is64, 0x01u, dst, src);
}
bool x64_sub_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return emit_alu_rr(b, is64, 0x29u, dst, src);
}
bool x64_and_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return emit_alu_rr(b, is64, 0x21u, dst, src);
}
bool x64_or_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return emit_alu_rr(b, is64, 0x09u, dst, src);
}
bool x64_xor_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return emit_alu_rr(b, is64, 0x31u, dst, src);
}
bool x64_cmp_rr(ZeusBuf *b, bool is64, uint32_t a, uint32_t breg) {
    return emit_alu_rr(b, is64, 0x39u, a, breg);
}
bool x64_test_rr(ZeusBuf *b, bool is64, uint32_t a, uint32_t breg) {
    return emit_alu_rr(b, is64, 0x85u, a, breg);
}

bool x64_test_ri32(ZeusBuf *b, bool is64, uint32_t reg, uint32_t imm) {
    if (imm <= 0x7fu) {
        bool need_rex = (reg >= 4u);
        return emit_rex(b, false, false, false, reg >= 8u, need_rex) &&
               zeus_buf_push_u8(b, 0xf6u) &&
               emit_modrm_rr(b, 0u, reg) &&
               zeus_buf_push_u8(b, (uint8_t)imm);
    }
    return emit_rex(b, is64, false, false, reg >= 8u, false) &&
           zeus_buf_push_u8(b, 0xf7u) &&
           emit_modrm_rr(b, 0u, reg) &&
           zeus_buf_push_le32(b, imm);
}

static bool emit_alu_rm(ZeusBuf *b, bool is64, uint8_t opcode, uint32_t reg,
                        uint32_t base, int32_t disp) {
    return emit_rex(b, is64, reg >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, opcode) &&
           emit_modrm_mem(b, reg, base, disp);
}

bool x64_add_rm(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_alu_rm(b, is64, 0x03u, dst, base, disp);
}
bool x64_sub_rm(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_alu_rm(b, is64, 0x2bu, dst, base, disp);
}
bool x64_and_rm(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_alu_rm(b, is64, 0x23u, dst, base, disp);
}
bool x64_or_rm(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_alu_rm(b, is64, 0x0bu, dst, base, disp);
}
bool x64_xor_rm(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_alu_rm(b, is64, 0x33u, dst, base, disp);
}
bool x64_cmp_rm(ZeusBuf *b, bool is64, uint32_t reg, uint32_t base, int32_t disp) {
    return emit_alu_rm(b, is64, 0x3bu, reg, base, disp);
}

static bool emit_alu_ri32(ZeusBuf *b, bool is64, uint32_t subop, uint32_t dst, int32_t imm) {
    if (imm >= -128 && imm <= 127) {
        return emit_rex(b, is64, false, false, dst >= 8u, false) &&
               zeus_buf_push_u8(b, 0x83u) &&
               emit_modrm_rr(b, subop, dst) &&
               zeus_buf_push_u8(b, (uint8_t)(int8_t)imm);
    }
    return emit_rex(b, is64, false, false, dst >= 8u, false) &&
           zeus_buf_push_u8(b, 0x81u) &&
           emit_modrm_rr(b, subop, dst) &&
           zeus_buf_push_le32(b, (uint32_t)imm);
}

bool x64_add_ri32(ZeusBuf *b, bool is64, uint32_t dst, int32_t imm) {
    return emit_alu_ri32(b, is64, 0u, dst, imm);
}
bool x64_sub_ri32(ZeusBuf *b, bool is64, uint32_t dst, int32_t imm) {
    return emit_alu_ri32(b, is64, 5u, dst, imm);
}
bool x64_and_ri32(ZeusBuf *b, bool is64, uint32_t dst, int32_t imm) {
    return emit_alu_ri32(b, is64, 4u, dst, imm);
}
bool x64_or_ri32(ZeusBuf *b, bool is64, uint32_t dst, int32_t imm) {
    return emit_alu_ri32(b, is64, 1u, dst, imm);
}
bool x64_xor_ri32(ZeusBuf *b, bool is64, uint32_t dst, int32_t imm) {
    return emit_alu_ri32(b, is64, 6u, dst, imm);
}
bool x64_cmp_ri32(ZeusBuf *b, bool is64, uint32_t reg, int32_t imm) {
    return emit_alu_ri32(b, is64, 7u, reg, imm);
}

bool x64_imul_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return emit_rex(b, is64, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0xafu) &&
           emit_modrm_rr(b, dst, src);
}

bool x64_imul_rri(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src, int32_t imm) {
    if (imm >= -128 && imm <= 127) {
        return emit_rex(b, is64, dst >= 8u, false, src >= 8u, false) &&
               zeus_buf_push_u8(b, 0x6bu) &&
               emit_modrm_rr(b, dst, src) &&
               zeus_buf_push_u8(b, (uint8_t)(int8_t)imm);
    }
    return emit_rex(b, is64, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x69u) &&
           emit_modrm_rr(b, dst, src) &&
           zeus_buf_push_le32(b, (uint32_t)imm);
}

bool x64_neg(ZeusBuf *b, bool is64, uint32_t reg) {
    return emit_rex(b, is64, false, false, reg >= 8u, false) &&
           zeus_buf_push_u8(b, 0xf7u) && emit_modrm_rr(b, 3u, reg);
}

bool x64_not(ZeusBuf *b, bool is64, uint32_t reg) {
    return emit_rex(b, is64, false, false, reg >= 8u, false) &&
           zeus_buf_push_u8(b, 0xf7u) && emit_modrm_rr(b, 2u, reg);
}

bool x64_cdq_cqo(ZeusBuf *b, bool is64) {
    return emit_rex(b, is64, false, false, false, false) && zeus_buf_push_u8(b, 0x99u);
}

bool x64_mul_r(ZeusBuf *b, bool is64, uint32_t src) {
    return emit_rex(b, is64, false, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0xf7u) && emit_modrm_rr(b, 4u, src);
}

bool x64_imul_r(ZeusBuf *b, bool is64, uint32_t src) {
    return emit_rex(b, is64, false, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0xf7u) && emit_modrm_rr(b, 5u, src);
}

bool x64_idiv(ZeusBuf *b, bool is64, uint32_t divisor) {
    return emit_rex(b, is64, false, false, divisor >= 8u, false) &&
           zeus_buf_push_u8(b, 0xf7u) && emit_modrm_rr(b, 7u, divisor);
}

bool x64_div(ZeusBuf *b, bool is64, uint32_t divisor) {
    return emit_rex(b, is64, false, false, divisor >= 8u, false) &&
           zeus_buf_push_u8(b, 0xf7u) && emit_modrm_rr(b, 6u, divisor);
}

bool x64_shift_cl(ZeusBuf *b, bool is64, uint32_t subop, uint32_t dst) {
    return emit_rex(b, is64, false, false, dst >= 8u, false) &&
           zeus_buf_push_u8(b, 0xd3u) && emit_modrm_rr(b, subop, dst);
}

bool x64_shift_imm(ZeusBuf *b, bool is64, uint32_t subop, uint32_t dst, uint8_t imm8) {
    return emit_rex(b, is64, false, false, dst >= 8u, false) &&
           zeus_buf_push_u8(b, 0xc1u) && emit_modrm_rr(b, subop, dst) &&
           zeus_buf_push_u8(b, imm8);
}

bool x64_movsx_rr(ZeusBuf *b, bool dst64, uint32_t src_bytes, uint32_t dst, uint32_t src) {
    if (src_bytes == 4u) {
        return emit_rex(b, true, dst >= 8u, false, src >= 8u, false) &&
               zeus_buf_push_u8(b, 0x63u) && emit_modrm_rr(b, dst, src);
    }
    uint8_t op2 = (src_bytes == 1u) ? 0xbeu : 0xbfu;
    bool need_rex = (src_bytes == 1u && src >= 4u);
    return emit_rex(b, dst64, dst >= 8u, false, src >= 8u, need_rex) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, op2) &&
           emit_modrm_rr(b, dst, src);
}

bool x64_movzx_rr(ZeusBuf *b, uint32_t src_bytes, uint32_t dst, uint32_t src) {
    if (src_bytes == 4u) {
        /* 32-bit MOV zero-extends to 64-bit */
        return x64_mov_rr(b, false, dst, src);
    }
    uint8_t op2 = (src_bytes == 1u) ? 0xb6u : 0xb7u;
    bool need_rex = (src_bytes == 1u && src >= 4u);
    return emit_rex(b, false, dst >= 8u, false, src >= 8u, need_rex) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, op2) &&
           emit_modrm_rr(b, dst, src);
}

bool x64_setcc(ZeusBuf *b, X64Cond cc, uint32_t dst) {
    bool need_rex = (dst >= 4u);
    return emit_rex(b, false, false, false, dst >= 8u, need_rex) &&
           zeus_buf_push_u8(b, 0x0fu) &&
           zeus_buf_push_u8(b, (uint8_t)(0x90u + ((uint32_t)cc & 0xfu))) &&
           emit_modrm_rr(b, 0u, dst);
}

bool x64_cmovcc(ZeusBuf *b, bool is64, X64Cond cc, uint32_t dst, uint32_t src) {
    return emit_rex(b, is64, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) &&
           zeus_buf_push_u8(b, (uint8_t)(0x40u + ((uint32_t)cc & 0xfu))) &&
           emit_modrm_rr(b, dst, src);
}

bool x64_bsr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return emit_rex(b, is64, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0xbdu) &&
           emit_modrm_rr(b, dst, src);
}

bool x64_bsf(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return emit_rex(b, is64, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0xbcu) &&
           emit_modrm_rr(b, dst, src);
}

bool x64_tzcnt(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return zeus_buf_push_u8(b, 0xf3u) &&
           emit_rex(b, is64, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0xbcu) &&
           emit_modrm_rr(b, dst, src);
}

bool x64_lzcnt(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return zeus_buf_push_u8(b, 0xf3u) &&
           emit_rex(b, is64, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0xbdu) &&
           emit_modrm_rr(b, dst, src);
}

bool x64_bswap(ZeusBuf *b, bool is64, uint32_t reg) {
    return emit_rex(b, is64, false, false, reg >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) &&
           zeus_buf_push_u8(b, (uint8_t)(0xc8u + (reg & 7u)));
}

bool x64_popcnt(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src) {
    return zeus_buf_push_u8(b, 0xf3u) &&
           emit_rex(b, is64, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0xb8u) &&
           emit_modrm_rr(b, dst, src);
}

/* =========================================================================
 * Scalar SSE2 Floating-Point Encoders
 * ========================================================================= */

static bool emit_sse_rr(ZeusBuf *b, uint8_t prefix, uint8_t op2, uint32_t dst, uint32_t src) {
    return (prefix == 0u || zeus_buf_push_u8(b, prefix)) &&
           emit_rex(b, false, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, op2) &&
           emit_modrm_rr(b, dst, src);
}

static bool emit_sse_mem(ZeusBuf *b, uint8_t prefix, uint8_t op2, uint32_t dst,
                         uint32_t base, int32_t disp) {
    return (prefix == 0u || zeus_buf_push_u8(b, prefix)) &&
           emit_rex(b, false, dst >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, op2) &&
           emit_modrm_mem(b, dst, base, disp);
}

bool x64_fadd_mem(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_sse_mem(b, is_f64 ? 0xf2u : 0xf3u, 0x58u, dst, base, disp);
}
bool x64_fsub_mem(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_sse_mem(b, is_f64 ? 0xf2u : 0xf3u, 0x5cu, dst, base, disp);
}
bool x64_fmul_mem(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_sse_mem(b, is_f64 ? 0xf2u : 0xf3u, 0x59u, dst, base, disp);
}
bool x64_fdiv_mem(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_sse_mem(b, is_f64 ? 0xf2u : 0xf3u, 0x5eu, dst, base, disp);
}

bool x64_movfp_rr(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src) {
    if (dst == src) { return true; }
    /* Use movapd/movaps (full 128-bit overwrite) instead of movsd/movss to avoid false
     * upper-lane read-after-write stalls on out-of-order x86_64 CPUs and Rosetta 2! */
    if (is_f64 && !zeus_buf_push_u8(b, 0x66u)) { return false; }
    return emit_rex(b, false, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x28u) &&
           emit_modrm_rr(b, dst, src);
}

bool x64_load_fp(ZeusBuf *b, bool is_f64, uint32_t dst_xmm, uint32_t base, int32_t disp) {
    return zeus_buf_push_u8(b, is_f64 ? 0xf2u : 0xf3u) &&
           emit_rex(b, false, dst_xmm >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x10u) &&
           emit_modrm_mem(b, dst_xmm, base, disp);
}

bool x64_store_fp(ZeusBuf *b, bool is_f64, uint32_t src_xmm, uint32_t base, int32_t disp) {
    return zeus_buf_push_u8(b, is_f64 ? 0xf2u : 0xf3u) &&
           emit_rex(b, false, src_xmm >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x11u) &&
           emit_modrm_mem(b, src_xmm, base, disp);
}

bool x64_lock_cmpxchg(ZeusBuf *b, uint32_t bytes, uint32_t base, uint32_t src) {
    if (!zeus_buf_push_u8(b, 0xf0u)) { return false; } /* LOCK prefix */
    if (bytes == 2u) {
        if (!zeus_buf_push_u8(b, 0x66u)) { return false; }
    }
    bool force_rex = (bytes == 1u && src >= 4u && src <= 7u);
    bool is64 = (bytes == 8u);
    uint8_t op2 = (bytes == 1u) ? 0xb0u : 0xb1u;
    return emit_rex(b, is64, src >= 8u, false, base >= 8u, force_rex) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, op2) &&
           emit_modrm_mem(b, src, base, 0);
}

bool x64_xchg_mem(ZeusBuf *b, uint32_t bytes, uint32_t base, uint32_t reg) {
    if (bytes == 2u) {
        if (!zeus_buf_push_u8(b, 0x66u)) { return false; }
    }
    bool force_rex = (bytes == 1u && reg >= 4u && reg <= 7u);
    bool is64 = (bytes == 8u);
    uint8_t op = (bytes == 1u) ? 0x86u : 0x87u;
    return emit_rex(b, is64, reg >= 8u, false, base >= 8u, force_rex) &&
           zeus_buf_push_u8(b, op) &&
           emit_modrm_mem(b, reg, base, 0);
}

bool x64_lock_xadd(ZeusBuf *b, uint32_t bytes, uint32_t base, uint32_t reg) {
    if (!zeus_buf_push_u8(b, 0xf0u)) { return false; } /* LOCK prefix */
    if (bytes == 2u) {
        if (!zeus_buf_push_u8(b, 0x66u)) { return false; }
    }
    bool force_rex = (bytes == 1u && reg >= 4u && reg <= 7u);
    bool is64 = (bytes == 8u);
    uint8_t op2 = (bytes == 1u) ? 0xc0u : 0xc1u;
    return emit_rex(b, is64, reg >= 8u, false, base >= 8u, force_rex) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, op2) &&
           emit_modrm_mem(b, reg, base, 0);
}

bool x64_lock_cmpxchg16b(ZeusBuf *b, uint32_t base) {
    return zeus_buf_push_u8(b, 0xf0u) &&
           emit_rex(b, true, false, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0xc7u) &&
           emit_modrm_mem(b, 1u, base, 0);
}

bool x64_mfence(ZeusBuf *b) {
    return zeus_buf_push_u8(b, 0x0fu) &&
           zeus_buf_push_u8(b, 0xaeu) &&
           zeus_buf_push_u8(b, 0xf0u);
}

bool x64_pause(ZeusBuf *b) {
    return zeus_buf_push_u8(b, 0xf3u) &&
           zeus_buf_push_u8(b, 0x90u);
}

bool x64_cpuid(ZeusBuf *b) {
    return zeus_buf_push_u8(b, 0x0fu) &&
           zeus_buf_push_u8(b, 0xa2u);
}

bool x64_load_mem_sib(ZeusBuf *b, uint32_t bytes, bool sign_ext, uint32_t dst,
                      uint32_t base, uint32_t idx, uint8_t scale_shift, int32_t disp) {
    if (bytes == 8u) {
        return emit_rex(b, true, dst >= 8u, idx >= 8u, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x8bu) &&
               emit_modrm_sib(b, dst, base, idx, scale_shift, disp);
    }
    if (bytes == 4u) {
        if (sign_ext) {
            return emit_rex(b, true, dst >= 8u, idx >= 8u, base >= 8u, false) &&
                   zeus_buf_push_u8(b, 0x63u) &&
                   emit_modrm_sib(b, dst, base, idx, scale_shift, disp);
        }
        return emit_rex(b, false, dst >= 8u, idx >= 8u, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x8bu) &&
               emit_modrm_sib(b, dst, base, idx, scale_shift, disp);
    }
    if (bytes == 2u) {
        uint8_t op2 = sign_ext ? 0xbfu : 0xb7u;
        return emit_rex(b, sign_ext, dst >= 8u, idx >= 8u, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, op2) &&
               emit_modrm_sib(b, dst, base, idx, scale_shift, disp);
    }
    uint8_t op2 = sign_ext ? 0xbeu : 0xb6u;
    return emit_rex(b, sign_ext, dst >= 8u, idx >= 8u, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, op2) &&
           emit_modrm_sib(b, dst, base, idx, scale_shift, disp);
}

bool x64_store_mem_sib(ZeusBuf *b, uint32_t bytes, uint32_t src,
                       uint32_t base, uint32_t idx, uint8_t scale_shift, int32_t disp) {
    if (bytes == 8u) {
        return emit_rex(b, true, src >= 8u, idx >= 8u, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x89u) &&
               emit_modrm_sib(b, src, base, idx, scale_shift, disp);
    }
    if (bytes == 4u) {
        return emit_rex(b, false, src >= 8u, idx >= 8u, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x89u) &&
               emit_modrm_sib(b, src, base, idx, scale_shift, disp);
    }
    if (bytes == 2u) {
        return zeus_buf_push_u8(b, 0x66u) &&
               emit_rex(b, false, src >= 8u, idx >= 8u, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0x89u) &&
               emit_modrm_sib(b, src, base, idx, scale_shift, disp);
    }
    bool need_rex = (src >= 4u);
    return emit_rex(b, false, src >= 8u, idx >= 8u, base >= 8u, need_rex) &&
           zeus_buf_push_u8(b, 0x88u) &&
           emit_modrm_sib(b, src, base, idx, scale_shift, disp);
}

bool x64_store_imm_sib(ZeusBuf *b, uint32_t bytes,
                       uint32_t base, uint32_t idx, uint8_t scale_shift, int32_t disp, int32_t imm) {
    if (bytes == 8u) {
        return emit_rex(b, true, false, idx >= 8u, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0xc7u) &&
               emit_modrm_sib(b, 0u, base, idx, scale_shift, disp) &&
               zeus_buf_push_le32(b, (uint32_t)imm);
    }
    if (bytes == 4u) {
        return emit_rex(b, false, false, idx >= 8u, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0xc7u) &&
               emit_modrm_sib(b, 0u, base, idx, scale_shift, disp) &&
               zeus_buf_push_le32(b, (uint32_t)imm);
    }
    if (bytes == 2u) {
        return zeus_buf_push_u8(b, 0x66u) &&
               emit_rex(b, false, false, idx >= 8u, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0xc7u) &&
               emit_modrm_sib(b, 0u, base, idx, scale_shift, disp) &&
               zeus_buf_push_le16(b, (uint16_t)(uint32_t)imm);
    }
    if (bytes == 1u) {
        return emit_rex(b, false, false, idx >= 8u, base >= 8u, false) &&
               zeus_buf_push_u8(b, 0xc6u) &&
               emit_modrm_sib(b, 0u, base, idx, scale_shift, disp) &&
               zeus_buf_push_u8(b, (uint8_t)(uint32_t)imm);
    }
    ZEUS_UNREACHABLE();
}

bool x64_load_fp_sib(ZeusBuf *b, bool is_f64, uint32_t dst_xmm,
                     uint32_t base, uint32_t idx, uint8_t scale_shift, int32_t disp) {
    return zeus_buf_push_u8(b, is_f64 ? 0xf2u : 0xf3u) &&
           emit_rex(b, false, dst_xmm >= 8u, idx >= 8u, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x10u) &&
           emit_modrm_sib(b, dst_xmm, base, idx, scale_shift, disp);
}

bool x64_store_fp_sib(ZeusBuf *b, bool is_f64, uint32_t src_xmm,
                      uint32_t base, uint32_t idx, uint8_t scale_shift, int32_t disp) {
    return zeus_buf_push_u8(b, is_f64 ? 0xf2u : 0xf3u) &&
           emit_rex(b, false, src_xmm >= 8u, idx >= 8u, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x11u) &&
           emit_modrm_sib(b, src_xmm, base, idx, scale_shift, disp);
}

bool x64_mov_gp_to_xmm(ZeusBuf *b, bool is64, uint32_t dst_xmm, uint32_t src_gp) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, is64, dst_xmm >= 8u, false, src_gp >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x6eu) &&
           emit_modrm_rr(b, dst_xmm, src_gp);
}

bool x64_mov_xmm_to_gp(ZeusBuf *b, bool is64, uint32_t dst_gp, uint32_t src_xmm) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, is64, src_xmm >= 8u, false, dst_gp >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x7eu) &&
           emit_modrm_rr(b, src_xmm, dst_gp);
}

bool x64_fadd(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src) {
    return emit_sse_rr(b, is_f64 ? 0xf2u : 0xf3u, 0x58u, dst, src);
}
bool x64_fsub(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src) {
    return emit_sse_rr(b, is_f64 ? 0xf2u : 0xf3u, 0x5cu, dst, src);
}
bool x64_fmul(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src) {
    return emit_sse_rr(b, is_f64 ? 0xf2u : 0xf3u, 0x59u, dst, src);
}
bool x64_fdiv(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src) {
    return emit_sse_rr(b, is_f64 ? 0xf2u : 0xf3u, 0x5eu, dst, src);
}
bool x64_fsqrt(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src) {
    return emit_sse_rr(b, is_f64 ? 0xf2u : 0xf3u, 0x51u, dst, src);
}
bool x64_pcmpeqd(ZeusBuf *b, uint32_t dst, uint32_t src) {
    return emit_sse_rr(b, 0x66u, 0x76u, dst, src);
}
bool x64_psrl_imm(ZeusBuf *b, bool is_q, uint32_t reg, uint8_t imm8) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, false, false, false, reg >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) &&
           zeus_buf_push_u8(b, is_q ? 0x73u : 0x72u) &&
           emit_modrm_rr(b, 2u, reg) &&
           zeus_buf_push_u8(b, imm8);
}
bool x64_psll_imm(ZeusBuf *b, bool is_q, uint32_t reg, uint8_t imm8) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, false, false, false, reg >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) &&
           zeus_buf_push_u8(b, is_q ? 0x73u : 0x72u) &&
           emit_modrm_rr(b, 6u, reg) &&
           zeus_buf_push_u8(b, imm8);
}

bool x64_ucomi(ZeusBuf *b, bool is_f64, uint32_t a, uint32_t breg) {
    return emit_sse_rr(b, is_f64 ? 0x66u : 0u, 0x2eu, a, breg);
}

bool x64_cvtss2sd(ZeusBuf *b, uint32_t dst, uint32_t src) {
    return emit_sse_rr(b, 0xf3u, 0x5au, dst, src);
}
bool x64_cvtsd2ss(ZeusBuf *b, uint32_t dst, uint32_t src) {
    return emit_sse_rr(b, 0xf2u, 0x5au, dst, src);
}

bool x64_cvtsi2fp(ZeusBuf *b, bool dst_f64, bool src_i64, uint32_t dst_xmm, uint32_t src_gp) {
    return zeus_buf_push_u8(b, dst_f64 ? 0xf2u : 0xf3u) &&
           emit_rex(b, src_i64, dst_xmm >= 8u, false, src_gp >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x2au) &&
           emit_modrm_rr(b, dst_xmm, src_gp);
}

bool x64_cvttfp2si(ZeusBuf *b, bool dst_i64, bool src_f64, uint32_t dst_gp, uint32_t src_xmm) {
    return zeus_buf_push_u8(b, src_f64 ? 0xf2u : 0xf3u) &&
           emit_rex(b, dst_i64, dst_gp >= 8u, false, src_xmm >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x2cu) &&
           emit_modrm_rr(b, dst_gp, src_xmm);
}

/* =========================================================================
 * 128-bit SSE2 Packed SIMD Encoders
 * ========================================================================= */

bool x64_movdqu_load(ZeusBuf *b, uint32_t dst_xmm, uint32_t base, int32_t disp) {
    return zeus_buf_push_u8(b, 0xf3u) &&
           emit_rex(b, false, dst_xmm >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x6fu) &&
           emit_modrm_mem(b, dst_xmm, base, disp);
}
bool x64_movdqu_store(ZeusBuf *b, uint32_t src_xmm, uint32_t base, int32_t disp) {
    return zeus_buf_push_u8(b, 0xf3u) &&
           emit_rex(b, false, src_xmm >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x7fu) &&
           emit_modrm_mem(b, src_xmm, base, disp);
}
bool x64_movups_load(ZeusBuf *b, uint32_t dst_xmm, uint32_t base, int32_t disp) {
    return emit_rex(b, false, dst_xmm >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x10u) &&
           emit_modrm_mem(b, dst_xmm, base, disp);
}
bool x64_movups_store(ZeusBuf *b, uint32_t src_xmm, uint32_t base, int32_t disp) {
    return emit_rex(b, false, src_xmm >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x11u) &&
           emit_modrm_mem(b, src_xmm, base, disp);
}
bool x64_movupd_load(ZeusBuf *b, uint32_t dst_xmm, uint32_t base, int32_t disp) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, false, dst_xmm >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x10u) &&
           emit_modrm_mem(b, dst_xmm, base, disp);
}
bool x64_movupd_store(ZeusBuf *b, uint32_t src_xmm, uint32_t base, int32_t disp) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, false, src_xmm >= 8u, false, base >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x11u) &&
           emit_modrm_mem(b, src_xmm, base, disp);
}
bool x64_pshufd(ZeusBuf *b, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_sse_rr(b, 0x66u, 0x70u, dst, src) && zeus_buf_push_u8(b, imm8);
}
bool x64_punpcklbw(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x60u, dst, src); }
bool x64_punpcklwd(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x61u, dst, src); }
bool x64_punpckldq(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x62u, dst, src); }
bool x64_punpcklqdq(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x6cu, dst, src); }
bool x64_paddb(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xfcu, dst, src); }
bool x64_psubb(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xf8u, dst, src); }
bool x64_paddw(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xfdu, dst, src); }
bool x64_psubw(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xf9u, dst, src); }
bool x64_pmullw(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xd5u, dst, src); }
bool x64_paddd(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xfeu, dst, src); }
bool x64_psubd(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xfau, dst, src); }
bool x64_movdqa_rr(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x6fu, dst, src); }
bool x64_paddq(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xd4u, dst, src); }
bool x64_psubq(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xfbu, dst, src); }
bool x64_pmulld(ZeusBuf *b, uint32_t dst, uint32_t src) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, false, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x38u) && zeus_buf_push_u8(b, 0x40u) &&
           emit_modrm_rr(b, dst, src);
}
bool x64_pmuludq(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xf4u, dst, src); }
static bool emit_sse41_rr(ZeusBuf *b, uint8_t op3, uint32_t dst, uint32_t src) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, false, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x38u) && zeus_buf_push_u8(b, op3) &&
           emit_modrm_rr(b, dst, src);
}
bool x64_pminub(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xdau, dst, src); }
bool x64_pmaxub(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xdeu, dst, src); }
bool x64_pminsw(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xeau, dst, src); }
bool x64_pmaxsw(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xeeu, dst, src); }
bool x64_pminsb(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x38u, dst, src); }
bool x64_pmaxsb(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x3cu, dst, src); }
bool x64_pminuw(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x3au, dst, src); }
bool x64_pmaxuw(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x3eu, dst, src); }
bool x64_pminsd(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x39u, dst, src); }
bool x64_pmaxsd(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x3du, dst, src); }
bool x64_pminud(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x3bu, dst, src); }
bool x64_pmaxud(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x3fu, dst, src); }
bool x64_pmovsxdq(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x25u, dst, src); }
bool x64_pmuldq(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x28u, dst, src); }
bool x64_pand(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xdbu, dst, src); }
bool x64_pandn(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xdfu, dst, src); }
bool x64_por(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xebu, dst, src); }
bool x64_pxor(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0xefu, dst, src); }
bool x64_pcmpeqb(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x74u, dst, src); }
bool x64_pcmpeqw(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x75u, dst, src); }
bool x64_pcmpeqq(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x29u, dst, src); }
bool x64_pcmpgtb(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x64u, dst, src); }
bool x64_pcmpgtw(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x65u, dst, src); }
bool x64_pcmpgtd(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x66u, dst, src); }
bool x64_pcmpgtq(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x37u, dst, src); }
bool x64_pmovmskb(ZeusBuf *b, uint32_t dst_gp, uint32_t src_xmm) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, false, dst_gp >= 8u, false, src_xmm >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0xd7u) &&
           emit_modrm_rr(b, dst_gp, src_xmm);
}
bool x64_pshufb(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse41_rr(b, 0x00u, dst, src); }
bool x64_palignr(ZeusBuf *b, uint32_t dst, uint32_t src, uint8_t imm8) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, false, dst >= 8u, false, src >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x3au) && zeus_buf_push_u8(b, 0x0fu) &&
           emit_modrm_rr(b, dst, src) && zeus_buf_push_u8(b, imm8);
}
static bool emit_sse_shift_imm(ZeusBuf *b, uint8_t op, uint32_t ext, uint32_t reg, uint8_t imm8) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, false, false, false, reg >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, op) &&
           emit_modrm_rr(b, ext, reg) && zeus_buf_push_u8(b, imm8);
}
bool x64_psllw_imm(ZeusBuf *b, uint32_t reg, uint8_t imm8) { return emit_sse_shift_imm(b, 0x71u, 6u, reg, imm8); }
bool x64_psrlw_imm(ZeusBuf *b, uint32_t reg, uint8_t imm8) { return emit_sse_shift_imm(b, 0x71u, 2u, reg, imm8); }
bool x64_psraw_imm(ZeusBuf *b, uint32_t reg, uint8_t imm8) { return emit_sse_shift_imm(b, 0x71u, 4u, reg, imm8); }
bool x64_psrad_imm(ZeusBuf *b, uint32_t reg, uint8_t imm8) { return emit_sse_shift_imm(b, 0x72u, 4u, reg, imm8); }
bool x64_cmpps(ZeusBuf *b, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_sse_rr(b, 0u, 0xc2u, dst, src) && zeus_buf_push_u8(b, imm8);
}
bool x64_cmppd(ZeusBuf *b, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_sse_rr(b, 0x66u, 0xc2u, dst, src) && zeus_buf_push_u8(b, imm8);
}
bool x64_movmskps(ZeusBuf *b, uint32_t dst_gp, uint32_t src_xmm) {
    return emit_rex(b, false, dst_gp >= 8u, false, src_xmm >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x50u) &&
           emit_modrm_rr(b, dst_gp, src_xmm);
}
bool x64_movmskpd(ZeusBuf *b, uint32_t dst_gp, uint32_t src_xmm) {
    return zeus_buf_push_u8(b, 0x66u) &&
           emit_rex(b, false, dst_gp >= 8u, false, src_xmm >= 8u, false) &&
           zeus_buf_push_u8(b, 0x0fu) && zeus_buf_push_u8(b, 0x50u) &&
           emit_modrm_rr(b, dst_gp, src_xmm);
}
bool x64_addps(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0u, 0x58u, dst, src); }
bool x64_subps(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0u, 0x5cu, dst, src); }
bool x64_mulps(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0u, 0x59u, dst, src); }
bool x64_divps(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0u, 0x5eu, dst, src); }
bool x64_addpd(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x58u, dst, src); }
bool x64_subpd(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x5cu, dst, src); }
bool x64_mulpd(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x59u, dst, src); }
bool x64_divpd(ZeusBuf *b, uint32_t dst, uint32_t src) { return emit_sse_rr(b, 0x66u, 0x5eu, dst, src); }

/* =========================================================================
 * AVX2 (128/256-bit VEX) & FMA3 Encoders
 * mmmmm: 1=0F, 2=0F38, 3=0F3A; pp: 0=none, 1=66, 2=F3, 3=F2
 * ========================================================================= */

static bool emit_vex(ZeusBuf *b, uint8_t mmmmm, uint8_t pp, bool w, bool l256,
                     uint32_t reg, uint32_t vvvv_reg, uint32_t rm, uint32_t idx) {
    uint32_t r_inv = (reg >= 8u) ? 0u : 1u;
    uint32_t x_inv = (idx >= 8u) ? 0u : 1u;
    uint32_t b_inv = (rm >= 8u) ? 0u : 1u;
    uint32_t v_inv = (~vvvv_reg) & 0xfu;
    uint32_t l_bit = l256 ? 1u : 0u;
    if (mmmmm == 1u && !w && x_inv == 1u && b_inv == 1u) {
        uint8_t b1 = (uint8_t)((r_inv << 7) | (v_inv << 3) | (l_bit << 2) | ((uint32_t)pp & 3u));
        return zeus_buf_push_u8(b, 0xc5u) && zeus_buf_push_u8(b, b1);
    }
    uint8_t b1 = (uint8_t)((r_inv << 7) | (x_inv << 6) | (b_inv << 5) | ((uint32_t)mmmmm & 0x1fu));
    uint8_t b2 = (uint8_t)(((w ? 1u : 0u) << 7) | (v_inv << 3) | (l_bit << 2) | ((uint32_t)pp & 3u));
    return zeus_buf_push_u8(b, 0xc4u) && zeus_buf_push_u8(b, b1) && zeus_buf_push_u8(b, b2);
}

bool x64_vmovdqa_rr(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src) {
    return emit_vex(b, 1u, 1u, false, is256, dst, 0u, src, 0u) &&
           zeus_buf_push_u8(b, 0x6fu) && emit_modrm_rr(b, dst, src);
}
bool x64_vmovdqu_load(ZeusBuf *b, bool is256, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_vex(b, 1u, 2u, false, is256, dst, 0u, base, 0u) &&
           zeus_buf_push_u8(b, 0x6fu) &&
           emit_modrm_mem(b, dst, base, disp);
}
bool x64_vmovdqu_store(ZeusBuf *b, bool is256, uint32_t src, uint32_t base, int32_t disp) {
    return emit_vex(b, 1u, 2u, false, is256, src, 0u, base, 0u) &&
           zeus_buf_push_u8(b, 0x7fu) &&
           emit_modrm_mem(b, src, base, disp);
}
bool x64_vmovups_load(ZeusBuf *b, bool is256, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_vex(b, 1u, 0u, false, is256, dst, 0u, base, 0u) &&
           zeus_buf_push_u8(b, 0x10u) &&
           emit_modrm_mem(b, dst, base, disp);
}
bool x64_vmovups_store(ZeusBuf *b, bool is256, uint32_t src, uint32_t base, int32_t disp) {
    return emit_vex(b, 1u, 0u, false, is256, src, 0u, base, 0u) &&
           zeus_buf_push_u8(b, 0x11u) &&
           emit_modrm_mem(b, src, base, disp);
}
bool x64_vmovupd_load(ZeusBuf *b, bool is256, uint32_t dst, uint32_t base, int32_t disp) {
    return emit_vex(b, 1u, 1u, false, is256, dst, 0u, base, 0u) &&
           zeus_buf_push_u8(b, 0x10u) &&
           emit_modrm_mem(b, dst, base, disp);
}
bool x64_vmovupd_store(ZeusBuf *b, bool is256, uint32_t src, uint32_t base, int32_t disp) {
    return emit_vex(b, 1u, 1u, false, is256, src, 0u, base, 0u) &&
           zeus_buf_push_u8(b, 0x11u) &&
           emit_modrm_mem(b, src, base, disp);
}
bool x64_vmov_gp_to_xmm(ZeusBuf *b, bool is64, uint32_t xmm, uint32_t gp) {
    return emit_vex(b, 1u, 1u, is64, false, xmm, 0u, gp, 0u) &&
           zeus_buf_push_u8(b, 0x6eu) && emit_modrm_rr(b, xmm, gp);
}
bool x64_vmov_xmm_to_gp(ZeusBuf *b, bool is64, uint32_t gp, uint32_t xmm) {
    return emit_vex(b, 1u, 1u, is64, false, xmm, 0u, gp, 0u) &&
           zeus_buf_push_u8(b, 0x7eu) && emit_modrm_rr(b, xmm, gp);
}
bool x64_vpbroadcastb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src) {
    return emit_vex(b, 2u, 1u, false, is256, dst, 0u, src, 0u) &&
           zeus_buf_push_u8(b, 0x78u) && emit_modrm_rr(b, dst, src);
}
bool x64_vpbroadcastw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src) {
    return emit_vex(b, 2u, 1u, false, is256, dst, 0u, src, 0u) &&
           zeus_buf_push_u8(b, 0x79u) && emit_modrm_rr(b, dst, src);
}
bool x64_vpbroadcastd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src) {
    return emit_vex(b, 2u, 1u, false, is256, dst, 0u, src, 0u) &&
           zeus_buf_push_u8(b, 0x58u) && emit_modrm_rr(b, dst, src);
}
bool x64_vpbroadcastq(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src) {
    return emit_vex(b, 2u, 1u, false, is256, dst, 0u, src, 0u) &&
           zeus_buf_push_u8(b, 0x59u) && emit_modrm_rr(b, dst, src);
}
bool x64_vbroadcastss(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src) {
    return emit_vex(b, 2u, 1u, false, is256, dst, 0u, src, 0u) &&
           zeus_buf_push_u8(b, 0x18u) && emit_modrm_rr(b, dst, src);
}
bool x64_vbroadcastsd(ZeusBuf *b, uint32_t dst, uint32_t src) {
    return emit_vex(b, 2u, 1u, false, true, dst, 0u, src, 0u) &&
           zeus_buf_push_u8(b, 0x19u) && emit_modrm_rr(b, dst, src);
}
bool x64_vpaddb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xfcu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpaddw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xfdu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpaddd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xfeu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpaddq(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xd4u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpsubb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xf8u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpsubw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xf9u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpsubd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xfau) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpsubq(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xfbu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpmullw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xd5u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpmulld(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x40u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpand(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xdbu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpandn(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xdfu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpor(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xebu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpxor(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xefu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpminub(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xdau) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpmaxub(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xdeu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpminsw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xeau) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpmaxsw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xeeu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpminsb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x38u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpmaxsb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x3cu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpminuw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x3au) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpmaxuw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x3eu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpminsd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x39u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpmaxsd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x3du) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpminud(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x3bu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpmaxud(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x3fu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpcmpeqb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x74u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpcmpeqw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x75u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpcmpeqd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x76u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpcmpgtb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x64u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpcmpgtw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x65u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpcmpgtd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x66u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpcmpeqq(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x29u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpcmpgtq(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x37u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpmovmskb(ZeusBuf *b, bool is256, uint32_t dst_gp, uint32_t src) {
    return emit_vex(b, 1u, 1u, false, is256, dst_gp, 0u, src, 0u) &&
           zeus_buf_push_u8(b, 0xd7u) && emit_modrm_rr(b, dst_gp, src);
}
bool x64_vpshufb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x00u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vpalignr(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2, uint8_t imm8) {
    return emit_vex(b, 3u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x0fu) && emit_modrm_rr(b, dst, src2) &&
           zeus_buf_push_u8(b, imm8);
}
bool x64_vpsllw_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_vex(b, 1u, 1u, false, is256, 6u, dst, src, 0u) &&
           zeus_buf_push_u8(b, 0x71u) && emit_modrm_rr(b, 6u, src) && zeus_buf_push_u8(b, imm8);
}
bool x64_vpsrlw_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_vex(b, 1u, 1u, false, is256, 2u, dst, src, 0u) &&
           zeus_buf_push_u8(b, 0x71u) && emit_modrm_rr(b, 2u, src) && zeus_buf_push_u8(b, imm8);
}
bool x64_vpsraw_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_vex(b, 1u, 1u, false, is256, 4u, dst, src, 0u) &&
           zeus_buf_push_u8(b, 0x71u) && emit_modrm_rr(b, 4u, src) && zeus_buf_push_u8(b, imm8);
}
bool x64_vpslld_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_vex(b, 1u, 1u, false, is256, 6u, dst, src, 0u) &&
           zeus_buf_push_u8(b, 0x72u) && emit_modrm_rr(b, 6u, src) && zeus_buf_push_u8(b, imm8);
}
bool x64_vpsrld_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_vex(b, 1u, 1u, false, is256, 2u, dst, src, 0u) &&
           zeus_buf_push_u8(b, 0x72u) && emit_modrm_rr(b, 2u, src) && zeus_buf_push_u8(b, imm8);
}
bool x64_vpsrad_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_vex(b, 1u, 1u, false, is256, 4u, dst, src, 0u) &&
           zeus_buf_push_u8(b, 0x72u) && emit_modrm_rr(b, 4u, src) && zeus_buf_push_u8(b, imm8);
}
bool x64_vpsllq_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_vex(b, 1u, 1u, false, is256, 6u, dst, src, 0u) &&
           zeus_buf_push_u8(b, 0x73u) && emit_modrm_rr(b, 6u, src) && zeus_buf_push_u8(b, imm8);
}
bool x64_vpsrlq_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_vex(b, 1u, 1u, false, is256, 2u, dst, src, 0u) &&
           zeus_buf_push_u8(b, 0x73u) && emit_modrm_rr(b, 2u, src) && zeus_buf_push_u8(b, imm8);
}
bool x64_vaddps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 0u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x58u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vsubps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 0u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x5cu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vmulps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 0u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x59u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vdivps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 0u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x5eu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vaddpd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x58u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vsubpd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x5cu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vmulpd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x59u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vdivpd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x5eu) && emit_modrm_rr(b, dst, src2);
}
bool x64_vcmpps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2, uint8_t imm8) {
    return emit_vex(b, 1u, 0u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xc2u) && emit_modrm_rr(b, dst, src2) &&
           zeus_buf_push_u8(b, imm8);
}
bool x64_vcmppd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2, uint8_t imm8) {
    return emit_vex(b, 1u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xc2u) && emit_modrm_rr(b, dst, src2) &&
           zeus_buf_push_u8(b, imm8);
}
bool x64_vmovmskps(ZeusBuf *b, bool is256, uint32_t dst_gp, uint32_t src) {
    return emit_vex(b, 1u, 0u, false, is256, dst_gp, 0u, src, 0u) &&
           zeus_buf_push_u8(b, 0x50u) && emit_modrm_rr(b, dst_gp, src);
}
bool x64_vmovmskpd(ZeusBuf *b, bool is256, uint32_t dst_gp, uint32_t src) {
    return emit_vex(b, 1u, 1u, false, is256, dst_gp, 0u, src, 0u) &&
           zeus_buf_push_u8(b, 0x50u) && emit_modrm_rr(b, dst_gp, src);
}
bool x64_vextracti128(ZeusBuf *b, uint32_t dst_xmm, uint32_t src_ymm, uint8_t imm8) {
    return emit_vex(b, 3u, 1u, false, true, src_ymm, 0u, dst_xmm, 0u) &&
           zeus_buf_push_u8(b, 0x39u) && emit_modrm_rr(b, src_ymm, dst_xmm) &&
           zeus_buf_push_u8(b, imm8);
}
bool x64_vextractf128(ZeusBuf *b, uint32_t dst_xmm, uint32_t src_ymm, uint8_t imm8) {
    return emit_vex(b, 3u, 1u, false, true, src_ymm, 0u, dst_xmm, 0u) &&
           zeus_buf_push_u8(b, 0x19u) && emit_modrm_rr(b, src_ymm, dst_xmm) &&
           zeus_buf_push_u8(b, imm8);
}
bool x64_vpshufd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8) {
    return emit_vex(b, 1u, 1u, false, is256, dst, 0u, src, 0u) &&
           zeus_buf_push_u8(b, 0x70u) && emit_modrm_rr(b, dst, src) &&
           zeus_buf_push_u8(b, imm8);
}
bool x64_vaddss(ZeusBuf *b, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 2u, false, false, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x58u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vaddsd(ZeusBuf *b, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 1u, 3u, false, false, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0x58u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vfmadd231ps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xb8u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vfmadd231pd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, true, is256, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xb8u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vfmadd231ss(ZeusBuf *b, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, false, false, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xb9u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vfmadd231sd(ZeusBuf *b, uint32_t dst, uint32_t src1, uint32_t src2) {
    return emit_vex(b, 2u, 1u, true, false, dst, src1, src2, 0u) &&
           zeus_buf_push_u8(b, 0xb9u) && emit_modrm_rr(b, dst, src2);
}
bool x64_vzeroupper(ZeusBuf *b) {
    return zeus_buf_push_u8(b, 0xc5u) && zeus_buf_push_u8(b, 0xf8u) && zeus_buf_push_u8(b, 0x77u);
}
