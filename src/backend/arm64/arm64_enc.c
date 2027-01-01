#include "backend/arm64/arm64_enc.h"
#include "core/zeus_core.h"

static uint32_t sf_bit(bool sf64) {
    return sf64 ? (1u << 31) : 0u;
}

uint32_t arm64_add_lsl(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t shift) {
    ZEUS_ASSERT(shift < (sf64 ? 64u : 32u));
    return sf_bit(sf64) | 0x0b000000u | ((rm & 31u) << 16) | ((shift & 63u) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_add_shifted(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm,
                           uint32_t stype, uint32_t shift) {
    ZEUS_ASSERT(stype <= 2u && shift < (sf64 ? 64u : 32u));
    return sf_bit(sf64) | 0x0b000000u | ((stype & 3u) << 22) | ((rm & 31u) << 16) |
           ((shift & 63u) << 10) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_add_ext(uint32_t rd, uint32_t rn, uint32_t rm, bool is_signed, uint32_t shift) {
    ZEUS_ASSERT(shift <= 4u);
    uint32_t option = is_signed ? 6u : 2u; /* SXTW=6, UXTW=2 */
    return 0x8b200000u | ((rm & 31u) << 16) | (option << 13) | ((shift & 7u) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_sub_lsl(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t shift) {
    ZEUS_ASSERT(shift < (sf64 ? 64u : 32u));
    return sf_bit(sf64) | 0x4b000000u | ((rm & 31u) << 16) | ((shift & 63u) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_sub_shifted(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm,
                           uint32_t stype, uint32_t shift) {
    ZEUS_ASSERT(stype <= 2u && shift < (sf64 ? 64u : 32u));
    return sf_bit(sf64) | 0x4b000000u | ((stype & 3u) << 22) | ((rm & 31u) << 16) |
           ((shift & 63u) << 10) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_sub_ext(uint32_t rd, uint32_t rn, uint32_t rm, bool is_signed, uint32_t shift) {
    ZEUS_ASSERT(shift <= 4u);
    uint32_t option = is_signed ? 6u : 2u; /* SXTW=6, UXTW=2 */
    return 0xcb200000u | ((rm & 31u) << 16) | (option << 13) | ((shift & 7u) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_and_shifted(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm,
                           uint32_t stype, uint32_t shift) {
    ZEUS_ASSERT(stype <= 3u && shift < (sf64 ? 64u : 32u));
    return sf_bit(sf64) | 0x0a000000u | ((stype & 3u) << 22) | ((rm & 31u) << 16) |
           ((shift & 63u) << 10) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_orr_shifted(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm,
                           uint32_t stype, uint32_t shift) {
    ZEUS_ASSERT(stype <= 3u && shift < (sf64 ? 64u : 32u));
    return sf_bit(sf64) | 0x2a000000u | ((stype & 3u) << 22) | ((rm & 31u) << 16) |
           ((shift & 63u) << 10) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_eor_shifted(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm,
                           uint32_t stype, uint32_t shift) {
    ZEUS_ASSERT(stype <= 3u && shift < (sf64 ? 64u : 32u));
    return sf_bit(sf64) | 0x4a000000u | ((stype & 3u) << 22) | ((rm & 31u) << 16) |
           ((shift & 63u) << 10) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_cmp_shifted(bool sf64, uint32_t rn, uint32_t rm, uint32_t stype, uint32_t shift) {
    ZEUS_ASSERT(stype <= 2u && shift < (sf64 ? 64u : 32u));
    return sf_bit(sf64) | 0x6b00001fu | ((stype & 3u) << 22) | ((rm & 31u) << 16) |
           ((shift & 63u) << 10) | ((rn & 31u) << 5);
}

uint32_t arm64_rorv(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return sf_bit(sf64) | 0x1ac02c00u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_lsl_imm(bool sf64, uint32_t rd, uint32_t rn, uint32_t shift) {
    uint32_t width = sf64 ? 64u : 32u;
    uint32_t s = shift & (width - 1u);
    if (s == 0u) { return arm64_mov_reg(sf64, rd, rn); }
    uint32_t immr = (width - s) & (width - 1u);
    uint32_t imms = width - 1u - s;
    uint32_t nbit = sf64 ? (1u << 22) : 0u;
    return sf_bit(sf64) | 0x53000000u | nbit | (immr << 16) | (imms << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_lsr_imm(bool sf64, uint32_t rd, uint32_t rn, uint32_t shift) {
    uint32_t width = sf64 ? 64u : 32u;
    uint32_t s = shift & (width - 1u);
    uint32_t imms = width - 1u;
    uint32_t nbit = sf64 ? (1u << 22) : 0u;
    return sf_bit(sf64) | 0x53000000u | nbit | (s << 16) | (imms << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_asr_imm(bool sf64, uint32_t rd, uint32_t rn, uint32_t shift) {
    uint32_t width = sf64 ? 64u : 32u;
    uint32_t s = shift & (width - 1u);
    uint32_t imms = width - 1u;
    uint32_t nbit = sf64 ? (1u << 22) : 0u;
    return sf_bit(sf64) | 0x13000000u | nbit | (s << 16) | (imms << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_ror_imm(bool sf64, uint32_t rd, uint32_t rn, uint32_t shift) {
    uint32_t width = sf64 ? 64u : 32u;
    uint32_t s = shift & (width - 1u);
    if (s == 0u) { return arm64_mov_reg(sf64, rd, rn); }
    uint32_t nbit = sf64 ? (1u << 22) : 0u;
    return sf_bit(sf64) | 0x13800000u | nbit | ((rn & 31u) << 16) |
           ((s & 63u) << 10) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_ubfx(bool sf64, uint32_t rd, uint32_t rn, uint32_t lsb, uint32_t width) {
    uint32_t reg_bits = sf64 ? 64u : 32u;
    ZEUS_ASSERT(width >= 1u && lsb < reg_bits && lsb + width <= reg_bits);
    uint32_t immr = lsb;
    uint32_t imms = lsb + width - 1u;
    uint32_t nbit = sf64 ? (1u << 22) : 0u;
    return sf_bit(sf64) | 0x53000000u | nbit | (immr << 16) | (imms << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_madd(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra) {
    return sf_bit(sf64) | 0x1b000000u | ((rm & 31u) << 16) | ((ra & 31u) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_msub(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra) {
    return sf_bit(sf64) | 0x1b008000u | ((rm & 31u) << 16) | ((ra & 31u) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_smaddl(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra) {
    return 0x9b200000u | ((rm & 31u) << 16) | ((ra & 31u) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_smsubl(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra) {
    return 0x9b208000u | ((rm & 31u) << 16) | ((ra & 31u) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_umaddl(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra) {
    return 0x9ba00000u | ((rm & 31u) << 16) | ((ra & 31u) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_umsubl(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t ra) {
    return 0x9ba08000u | ((rm & 31u) << 16) | ((ra & 31u) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_umulh(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x9bc07c00u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_smulh(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x9b407c00u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_sdiv(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return sf_bit(sf64) | 0x1ac00c00u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_udiv(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return sf_bit(sf64) | 0x1ac00800u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_clz(bool sf64, uint32_t rd, uint32_t rn) {
    return sf_bit(sf64) | 0x5ac01000u | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_rbit(bool sf64, uint32_t rd, uint32_t rn) {
    return sf_bit(sf64) | 0x5ac00000u | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_rev16(uint32_t rd, uint32_t rn) {
    return 0x5ac00400u | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_rev(bool sf64, uint32_t rd, uint32_t rn) {
    return (sf64 ? 0xdac00c00u : 0x5ac00800u) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_cnt_8b(uint32_t vd, uint32_t vn) {
    return 0x0e205800u | ((vn & 31u) << 5) | (vd & 31u);
}

uint32_t arm64_addv_8b(uint32_t vd, uint32_t vn) {
    return 0x0e31b800u | ((vn & 31u) << 5) | (vd & 31u);
}

uint32_t arm64_umov_b0(uint32_t rd, uint32_t vn) {
    return 0x0e013c00u | ((vn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_dup_8h(uint32_t vd, uint32_t rn) {
    return 0x4e020c00u | ((rn & 31u) << 5) | (vd & 31u);
}

uint32_t arm64_uqsub_8h(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x6e602c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}

uint32_t arm64_ldp_q_off(uint32_t qt1, uint32_t qt2, uint32_t rn, int32_t byte_offset) {
    ZEUS_ASSERT((byte_offset & 15) == 0 && byte_offset >= -1024 && byte_offset <= 1008);
    uint32_t imm7 = ((uint32_t)(byte_offset / 16)) & 0x7fu;
    return 0xad400000u | (imm7 << 15) | ((qt2 & 31u) << 10) | ((rn & 31u) << 5) | (qt1 & 31u);
}

uint32_t arm64_stp_q_off(uint32_t qt1, uint32_t qt2, uint32_t rn, int32_t byte_offset) {
    ZEUS_ASSERT((byte_offset & 15) == 0 && byte_offset >= -1024 && byte_offset <= 1008);
    uint32_t imm7 = ((uint32_t)(byte_offset / 16)) & 0x7fu;
    return 0xad000000u | (imm7 << 15) | ((qt2 & 31u) << 10) | ((rn & 31u) << 5) | (qt1 & 31u);
}

bool arm64_encode_bitmask_run(bool sf64, uint64_t mask, uint32_t *out_n,
                              uint32_t *out_immr, uint32_t *out_imms) {
    uint32_t width = sf64 ? 64u : 32u;
    if (!sf64) {
        mask &= UINT32_MAX;
    }
    if (mask == 0u || (sf64 ? (mask == UINT64_MAX) : (mask == UINT32_MAX))) {
        return false;
    }
    /* Case 1: contiguous run of 1-bits */
    uint32_t tz = 0u;
    uint64_t tmp = mask;
    while ((tmp & 1u) == 0u) {
        tmp >>= 1;
        tz++;
    }
    uint32_t ones = 0u;
    while ((tmp & 1u) != 0u) {
        tmp >>= 1;
        ones++;
    }
    if (tmp == 0u && ones > 0u && ones < width) {
        *out_n = sf64 ? 1u : 0u;
        *out_immr = (width - tz) & (width - 1u);
        *out_imms = ones - 1u;
        return true;
    }
    /* Case 2: wrapped run of 1-bits (i.e. ~mask is a contiguous run of 1-bits) */
    uint64_t inv = sf64 ? ~mask : ((~mask) & UINT32_MAX);
    uint32_t z_tz = 0u;
    tmp = inv;
    while ((tmp & 1u) == 0u) {
        tmp >>= 1;
        z_tz++;
    }
    uint32_t z_ones = 0u;
    while ((tmp & 1u) != 0u) {
        tmp >>= 1;
        z_ones++;
    }
    if (tmp == 0u && z_ones > 0u && z_ones < width) {
        uint32_t start = (z_tz + z_ones) & (width - 1u);
        *out_n = sf64 ? 1u : 0u;
        *out_immr = (width - start) & (width - 1u);
        *out_imms = (width - z_ones) - 1u;
        return true;
    }
    return false;
}

uint32_t arm64_and_imm_raw(bool sf64, uint32_t rd, uint32_t rn,
                           uint32_t n, uint32_t immr, uint32_t imms) {
    return sf_bit(sf64) | 0x12000000u | ((n & 1u) << 22) |
           ((immr & 0x3fu) << 16) | ((imms & 0x3fu) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_orr_imm_raw(bool sf64, uint32_t rd, uint32_t rn,
                           uint32_t n, uint32_t immr, uint32_t imms) {
    return sf_bit(sf64) | 0x32000000u | ((n & 1u) << 22) |
           ((immr & 0x3fu) << 16) | ((imms & 0x3fu) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_eor_imm_raw(bool sf64, uint32_t rd, uint32_t rn,
                           uint32_t n, uint32_t immr, uint32_t imms) {
    return sf_bit(sf64) | 0x52000000u | ((n & 1u) << 22) |
           ((immr & 0x3fu) << 16) | ((imms & 0x3fu) << 10) |
           ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_tst_imm_raw(bool sf64, uint32_t rn,
                           uint32_t n, uint32_t immr, uint32_t imms) {
    return sf_bit(sf64) | 0x72000000u | ((n & 1u) << 22) |
           ((immr & 0x3fu) << 16) | ((imms & 0x3fu) << 10) |
           ((rn & 31u) << 5) | 31u;
}

uint32_t arm64_ccmp_reg(bool sf64, uint32_t rn, uint32_t rm, uint32_t nzcv, Arm64Cond cond) {
    ZEUS_ASSERT(nzcv <= 15u);
    return sf_bit(sf64) | 0x7a400000u | ((rm & 31u) << 16) | (((uint32_t)cond & 15u) << 12) |
           ((rn & 31u) << 5) | (nzcv & 15u);
}

uint32_t arm64_ccmp_imm(bool sf64, uint32_t rn, uint32_t imm5, uint32_t nzcv, Arm64Cond cond) {
    ZEUS_ASSERT(imm5 <= 31u && nzcv <= 15u);
    return sf_bit(sf64) | 0x7a400800u | ((imm5 & 31u) << 16) | (((uint32_t)cond & 15u) << 12) |
           ((rn & 31u) << 5) | (nzcv & 15u);
}

uint32_t arm64_csel(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, Arm64Cond cond) {
    return sf_bit(sf64) | 0x1a800000u | ((rm & 31u) << 16) |
           (((uint32_t)cond & 0xfu) << 12) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_csinc(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, Arm64Cond cond) {
    return sf_bit(sf64) | 0x1a800400u | ((rm & 31u) << 16) |
           (((uint32_t)cond & 0xfu) << 12) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_csinv(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, Arm64Cond cond) {
    return sf_bit(sf64) | 0x5a800000u | ((rm & 31u) << 16) |
           (((uint32_t)cond & 0xfu) << 12) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_csneg(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, Arm64Cond cond) {
    return sf_bit(sf64) | 0x5a800400u | ((rm & 31u) << 16) |
           (((uint32_t)cond & 0xfu) << 12) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_ldrs_uoff(uint32_t bytes, bool sf64, uint32_t rt, uint32_t rn, uint32_t byte_offset) {
    uint32_t base = 0u;
    uint32_t shift = 0u;
    switch (bytes) {
        case 1u: base = sf64 ? 0x39800000u : 0x39c00000u; shift = 0u; break;
        case 2u: base = sf64 ? 0x79800000u : 0x79c00000u; shift = 1u; break;
        case 4u: ZEUS_ASSERT(sf64); base = 0xb9800000u; shift = 2u; break;
        default: ZEUS_UNREACHABLE();
    }
    ZEUS_ASSERT((byte_offset & ((1u << shift) - 1u)) == 0u);
    uint32_t scaled = byte_offset >> shift;
    ZEUS_ASSERT(scaled <= 0xfffu);
    return base | (scaled << 10) | ((rn & 31u) << 5) | (rt & 31u);
}

uint32_t arm64_ldur(uint32_t bytes, uint32_t rt, uint32_t rn, int32_t simm9) {
    ZEUS_ASSERT(simm9 >= -256 && simm9 <= 255);
    uint32_t base = 0u;
    switch (bytes) {
        case 1u: base = 0x38400000u; break;
        case 2u: base = 0x78400000u; break;
        case 4u: base = 0xb8400000u; break;
        case 8u: base = 0xf8400000u; break;
        default: ZEUS_UNREACHABLE();
    }
    return base | (((uint32_t)simm9 & 0x1ffu) << 12) | ((rn & 31u) << 5) | (rt & 31u);
}

uint32_t arm64_ldurs(uint32_t bytes, bool sf64, uint32_t rt, uint32_t rn, int32_t simm9) {
    ZEUS_ASSERT(simm9 >= -256 && simm9 <= 255);
    uint32_t base = 0u;
    switch (bytes) {
        case 1u: base = sf64 ? 0x38800000u : 0x38c00000u; break;
        case 2u: base = sf64 ? 0x78800000u : 0x78c00000u; break;
        case 4u: ZEUS_ASSERT(sf64); base = 0xb8800000u; break;
        default: ZEUS_UNREACHABLE();
    }
    return base | (((uint32_t)simm9 & 0x1ffu) << 12) | ((rn & 31u) << 5) | (rt & 31u);
}

uint32_t arm64_stur(uint32_t bytes, uint32_t rt, uint32_t rn, int32_t simm9) {
    ZEUS_ASSERT(simm9 >= -256 && simm9 <= 255);
    uint32_t base = 0u;
    switch (bytes) {
        case 1u: base = 0x38000000u; break;
        case 2u: base = 0x78000000u; break;
        case 4u: base = 0xb8000000u; break;
        case 8u: base = 0xf8000000u; break;
        default: ZEUS_UNREACHABLE();
    }
    return base | (((uint32_t)simm9 & 0x1ffu) << 12) | ((rn & 31u) << 5) | (rt & 31u);
}

uint32_t arm64_ldr_reg(uint32_t bytes, uint32_t rt, uint32_t rn, uint32_t rm,
                       uint32_t option, bool scale) {
    uint32_t base = 0u;
    switch (bytes) {
        case 1u: base = 0x38600800u; break;
        case 2u: base = 0x78600800u; break;
        case 4u: base = 0xb8600800u; break;
        case 8u: base = 0xf8600800u; break;
        default: ZEUS_UNREACHABLE();
    }
    return base | ((rm & 31u) << 16) | ((option & 7u) << 13) |
           ((scale ? 1u : 0u) << 12) | ((rn & 31u) << 5) | (rt & 31u);
}

uint32_t arm64_ldrs_reg(uint32_t bytes, bool sf64, uint32_t rt, uint32_t rn, uint32_t rm,
                        uint32_t option, bool scale) {
    uint32_t base = 0u;
    switch (bytes) {
        case 1u: base = sf64 ? 0x38a00800u : 0x38e00800u; break;
        case 2u: base = sf64 ? 0x78a00800u : 0x78e00800u; break;
        case 4u: ZEUS_ASSERT(sf64); base = 0xb8a00800u; break;
        default: ZEUS_UNREACHABLE();
    }
    return base | ((rm & 31u) << 16) | ((option & 7u) << 13) |
           ((scale ? 1u : 0u) << 12) | ((rn & 31u) << 5) | (rt & 31u);
}

uint32_t arm64_ldrsw_reg_lsl2(uint32_t rt, uint32_t rn, uint32_t rm) {
    return 0xb8a07800u | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rt & 31u);
}

uint32_t arm64_str_reg(uint32_t bytes, uint32_t rt, uint32_t rn, uint32_t rm,
                       uint32_t option, bool scale) {
    uint32_t base = 0u;
    switch (bytes) {
        case 1u: base = 0x38200800u; break;
        case 2u: base = 0x78200800u; break;
        case 4u: base = 0xb8200800u; break;
        case 8u: base = 0xf8200800u; break;
        default: ZEUS_UNREACHABLE();
    }
    return base | ((rm & 31u) << 16) | ((option & 7u) << 13) |
           ((scale ? 1u : 0u) << 12) | ((rn & 31u) << 5) | (rt & 31u);
}

uint32_t arm64_ldr_lit64(uint32_t rt, int32_t inst_offset) {
    ZEUS_ASSERT(inst_offset >= -(1 << 18) && inst_offset < (1 << 18));
    return 0x58000000u | (((uint32_t)inst_offset & 0x7ffffu) << 5) | (rt & 31u);
}

uint32_t arm64_adr(uint32_t rd, int32_t byte_offset) {
    ZEUS_ASSERT(byte_offset >= -(1 << 20) && byte_offset < (1 << 20));
    uint32_t imm = (uint32_t)byte_offset & 0x1fffffu;
    uint32_t immlo = imm & 3u;
    uint32_t immhi = (imm >> 2) & 0x7ffffu;
    return 0x10000000u | (immlo << 29) | (immhi << 5) | (rd & 31u);
}

uint32_t arm64_tbz(uint32_t rt, uint32_t bit, int32_t inst_offset) {
    ZEUS_ASSERT(bit < 64u);
    ZEUS_ASSERT(inst_offset >= -(1 << 13) && inst_offset < (1 << 13));
    uint32_t b5 = (bit >> 5) & 1u;
    uint32_t b40 = bit & 31u;
    return (b5 << 31) | 0x36000000u | (b40 << 19) | (((uint32_t)inst_offset & 0x3fffu) << 5) |
           (rt & 31u);
}

uint32_t arm64_tbnz(uint32_t rt, uint32_t bit, int32_t inst_offset) {
    ZEUS_ASSERT(bit < 64u);
    ZEUS_ASSERT(inst_offset >= -(1 << 13) && inst_offset < (1 << 13));
    uint32_t b5 = (bit >> 5) & 1u;
    uint32_t b40 = bit & 31u;
    return (b5 << 31) | 0x37000000u | (b40 << 19) | (((uint32_t)inst_offset & 0x3fffu) << 5) |
           (rt & 31u);
}

static uint32_t ftype_bit(bool is_f64) {
    return is_f64 ? (1u << 22) : 0u;
}

uint32_t arm64_fadd(bool is_f64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x1e202800u | ftype_bit(is_f64) | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}

/* 128-bit NEON SIMD encoders */
uint32_t arm64_vec_mov(uint32_t vd, uint32_t vn) {
    /* ORR Vd.16B, Vn.16B, Vn.16B */
    return 0x4ea01c00u | ((vn & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_dup_gp(uint32_t vd, uint32_t rn, uint32_t elem_bytes) {
    uint32_t imm5 = (elem_bytes == 1u) ? 0x01u
                  : (elem_bytes == 2u) ? 0x02u
                  : ((elem_bytes == 8u) ? 0x08u : 0x04u); /* 16B, 8H, 4S, or 2D */
    return 0x4e000c00u | (imm5 << 16) | ((rn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_dup_elem(uint32_t vd, uint32_t vn, uint32_t elem_bytes) {
    uint32_t imm5 = (elem_bytes == 8u) ? 0x08u : 0x04u; /* 2D or 4S */
    return 0x4e000400u | (imm5 << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_add_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes) {
    uint32_t sz = (elem_bytes == 1u) ? 0u
                : (elem_bytes == 2u) ? 1u
                : ((elem_bytes == 8u) ? 3u : 2u); /* 16B, 8H, 4S, or 2D */
    return 0x4e208400u | (sz << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_sub_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes) {
    uint32_t sz = (elem_bytes == 1u) ? 0u
                : (elem_bytes == 2u) ? 1u
                : ((elem_bytes == 8u) ? 3u : 2u); /* 16B, 8H, 4S, or 2D */
    return 0x6e208400u | (sz << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
static uint32_t arm64_vec_sz(uint32_t elem_bytes) {
    return (elem_bytes == 1u) ? 0u
         : (elem_bytes == 2u) ? 1u
         : ((elem_bytes == 8u) ? 3u : 2u);
}
uint32_t arm64_vec_mul_16b(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4e209c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_mul_8h(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4e609c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_mul_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4ea09c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_and_16b(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4e201c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_orr_16b(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4ea01c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_eor_16b(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x6e201c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_smax_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes) {
    return 0x4e206400u | (arm64_vec_sz(elem_bytes) << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_smin_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes) {
    return 0x4e206c00u | (arm64_vec_sz(elem_bytes) << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_umax_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes) {
    return 0x6e206400u | (arm64_vec_sz(elem_bytes) << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_umin_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes) {
    return 0x6e206c00u | (arm64_vec_sz(elem_bytes) << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_smax_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4ea06400u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_smin_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4ea06c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_umax_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x6ea06400u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_umin_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x6ea06c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_ext_16b(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t imm4) {
    return 0x6e000000u | ((vm & 31u) << 16) | ((imm4 & 15u) << 11) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_tbl1_16b(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4e000000u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_shl_imm(uint32_t vd, uint32_t vn, uint32_t elem_bytes, uint32_t shift) {
    uint32_t esize = elem_bytes * 8u;
    uint32_t imm = esize | (shift & (esize - 1u));
    return 0x4f005400u | (imm << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_ushr_imm(uint32_t vd, uint32_t vn, uint32_t elem_bytes, uint32_t shift) {
    uint32_t esize = elem_bytes * 8u;
    uint32_t imm = (2u * esize) - shift;
    return 0x6f000400u | (imm << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_sshr_imm(uint32_t vd, uint32_t vn, uint32_t elem_bytes, uint32_t shift) {
    uint32_t esize = elem_bytes * 8u;
    uint32_t imm = (2u * esize) - shift;
    return 0x4f000400u | (imm << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_cmeq_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes) {
    return 0x6e208c00u | (arm64_vec_sz(elem_bytes) << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_cmgt_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes) {
    return 0x4e203400u | (arm64_vec_sz(elem_bytes) << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_cmge_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes) {
    return 0x4e203c00u | (arm64_vec_sz(elem_bytes) << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_cmhi_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes) {
    return 0x6e203400u | (arm64_vec_sz(elem_bytes) << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_cmhs_i(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t elem_bytes) {
    return 0x6e203c00u | (arm64_vec_sz(elem_bytes) << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_addv_i(uint32_t vd, uint32_t vn, uint32_t elem_bytes) {
    return 0x4e31b800u | (arm64_vec_sz(elem_bytes) << 22) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_smaxv_i(uint32_t vd, uint32_t vn, uint32_t elem_bytes) {
    return 0x4e30a800u | (arm64_vec_sz(elem_bytes) << 22) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_sminv_i(uint32_t vd, uint32_t vn, uint32_t elem_bytes) {
    return 0x4e31a800u | (arm64_vec_sz(elem_bytes) << 22) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_umaxv_i(uint32_t vd, uint32_t vn, uint32_t elem_bytes) {
    return 0x6e30a800u | (arm64_vec_sz(elem_bytes) << 22) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_uminv_i(uint32_t vd, uint32_t vn, uint32_t elem_bytes) {
    return 0x6e31a800u | (arm64_vec_sz(elem_bytes) << 22) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_umov_b0(uint32_t rd, uint32_t vn) {
    return 0x0e013c00u | ((vn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_vec_umov_h0(uint32_t rd, uint32_t vn) {
    return 0x0e023c00u | ((vn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_vec_umov_b(uint32_t rd, uint32_t vn, uint32_t idx) {
    uint32_t imm5 = ((idx & 15u) << 1) | 1u;
    return 0x0e003c00u | (imm5 << 16) | ((vn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_vec_fadd(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64) {
    return (is_f64 ? 0x4e60d400u : 0x4e20d400u) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fsub(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64) {
    return (is_f64 ? 0x4ee0d400u : 0x4ea0d400u) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fmul(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64) {
    return (is_f64 ? 0x6e60dc00u : 0x6e20dc00u) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_mla_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4ea09400u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fmla(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64) {
    return (is_f64 ? 0x4e60cc00u : 0x4e20cc00u) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_addv_4s(uint32_t vd, uint32_t vn) {
    return 0x4eb1b800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_smaxv_4s(uint32_t vd, uint32_t vn) {
    return 0x4eb0a800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_sminv_4s(uint32_t vd, uint32_t vn) {
    return 0x4eb1a800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_umaxv_4s(uint32_t vd, uint32_t vn) {
    return 0x6eb0a800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_uminv_4s(uint32_t vd, uint32_t vn) {
    return 0x6eb1a800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_faddp_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x6e20d400u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_faddp_2s(uint32_t vd, uint32_t vn) {
    return 0x7e30d800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_faddp_2d(uint32_t vd, uint32_t vn) {
    return 0x7e70d800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_umov_s0(uint32_t rd, uint32_t vn) {
    return 0x0e043c00u | ((vn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_vec_umov_d0(uint32_t rd, uint32_t vn) {
    return 0x4e083c00u | ((vn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_vec_addp_2d(uint32_t vd, uint32_t vn) {
    return 0x5ef1b800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_saddlp_2d(uint32_t vd, uint32_t vn) {
    return 0x4ea02800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_sadalp_2d(uint32_t vd, uint32_t vn) {
    return 0x4ea06800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_smull_2d(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x0ea0c000u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_smlal_2d(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x0ea08000u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_smlal2_2d(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4ea08000u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}

uint32_t arm64_vec_fdiv(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64) {
    return (is_f64 ? 0x6e60fc00u : 0x6e20fc00u) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_ins_d1(uint32_t vd, uint32_t vn) {
    return 0x6e180400u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_bsl_16b(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x6e601c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_bit_16b(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x6ea01c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_bif_16b(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x6ee01c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_not_16b(uint32_t vd, uint32_t vn) {
    return 0x6e205800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_cmeq_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x6ea08c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_cmgt_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4ea03400u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_cmge_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x4ea03c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_cmhi_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x6ea03400u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_cmhs_4s(uint32_t vd, uint32_t vn, uint32_t vm) {
    return 0x6ea03c00u | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fcmeq(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64) {
    return (is_f64 ? 0x4e60e400u : 0x4e20e400u) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fcmgt(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64) {
    return (is_f64 ? 0x6ee0e400u : 0x6ea0e400u) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fcmge(uint32_t vd, uint32_t vn, uint32_t vm, bool is_f64) {
    return (is_f64 ? 0x6e60e400u : 0x6e20e400u) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_ushr_d63(uint32_t vd, uint32_t vn) {
    return 0x6f410400u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_ushr_s31(uint32_t vd, uint32_t vn) {
    return 0x6f210400u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_umov_d1(uint32_t rd, uint32_t vn) {
    return 0x4e183c00u | ((vn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_vec_umov_s(uint32_t rd, uint32_t vn, uint32_t idx) {
    uint32_t imm5 = ((idx & 3u) << 3) | 4u;
    return 0x0e003c00u | (imm5 << 16) | ((vn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_ldp_q_post(uint32_t qt1, uint32_t qt2, uint32_t rn, int32_t byte_offset) {
    ZEUS_ASSERT((byte_offset % 16) == 0);
    int32_t imm7 = byte_offset / 16;
    ZEUS_ASSERT(imm7 >= -64 && imm7 <= 63);
    return 0xacc00000u | (((uint32_t)imm7 & 0x7fu) << 15) |
           ((qt2 & 31u) << 10) | ((rn & 31u) << 5) | (qt1 & 31u);
}
uint32_t arm64_stp_q_post(uint32_t qt1, uint32_t qt2, uint32_t rn, int32_t byte_offset) {
    ZEUS_ASSERT((byte_offset % 16) == 0);
    int32_t imm7 = byte_offset / 16;
    ZEUS_ASSERT(imm7 >= -64 && imm7 <= 63);
    return 0xac800000u | (((uint32_t)imm7 & 0x7fu) << 15) |
           ((qt2 & 31u) << 10) | ((rn & 31u) << 5) | (qt1 & 31u);
}
uint32_t arm64_ldp_fp_off(bool is_f64, uint32_t vt1, uint32_t vt2, uint32_t rn, int32_t byte_offset) {
    int32_t scale = is_f64 ? 8 : 4;
    ZEUS_ASSERT((byte_offset % scale) == 0);
    int32_t imm7 = byte_offset / scale;
    ZEUS_ASSERT(imm7 >= -64 && imm7 <= 63);
    return (is_f64 ? 0x6d400000u : 0x2d400000u) | (((uint32_t)imm7 & 0x7fu) << 15) |
           ((vt2 & 31u) << 10) | ((rn & 31u) << 5) | (vt1 & 31u);
}
uint32_t arm64_stp_fp_off(bool is_f64, uint32_t vt1, uint32_t vt2, uint32_t rn, int32_t byte_offset) {
    int32_t scale = is_f64 ? 8 : 4;
    ZEUS_ASSERT((byte_offset % scale) == 0);
    int32_t imm7 = byte_offset / scale;
    ZEUS_ASSERT(imm7 >= -64 && imm7 <= 63);
    return (is_f64 ? 0x6d000000u : 0x2d000000u) | (((uint32_t)imm7 & 0x7fu) << 15) |
           ((vt2 & 31u) << 10) | ((rn & 31u) << 5) | (vt1 & 31u);
}
uint32_t arm64_bfxil(bool sf64, uint32_t rd, uint32_t rn, uint32_t lsb, uint32_t width) {
    uint32_t bits = sf64 ? 64u : 32u;
    ZEUS_ASSERT(width >= 1u && lsb + width <= bits);
    uint32_t n = sf64 ? 1u : 0u;
    uint32_t imms = (lsb + width - 1u) & (bits - 1u);
    return sf_bit(sf64) | 0x33000000u | (n << 22) | ((lsb & 63u) << 16) |
           ((imms & 63u) << 10) | ((rn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_sbfx(bool sf64, uint32_t rd, uint32_t rn, uint32_t lsb, uint32_t width) {
    uint32_t bits = sf64 ? 64u : 32u;
    ZEUS_ASSERT(width >= 1u && lsb + width <= bits);
    uint32_t n = sf64 ? 1u : 0u;
    uint32_t imms = (lsb + width - 1u) & (bits - 1u);
    return sf_bit(sf64) | 0x13000000u | (n << 22) | ((lsb & 63u) << 16) |
           ((imms & 63u) << 10) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_extr(bool sf64, uint32_t rd, uint32_t rn, uint32_t rm, uint32_t lsb) {
    uint32_t bits = sf64 ? 64u : 32u;
    ZEUS_ASSERT(lsb < bits);
    uint32_t n = sf64 ? 1u : 0u;
    return sf_bit(sf64) | 0x13800000u | (n << 22) | ((rm & 31u) << 16) |
           ((lsb & 63u) << 10) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_vec_dup64_gp(uint32_t vd, uint32_t rn, uint32_t elem_bytes) {
    uint32_t imm5 = (elem_bytes == 1u) ? 1u : ((elem_bytes == 2u) ? 2u : 4u);
    return 0x0e000c00u | (imm5 << 16) | ((rn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_dup64_s0(uint32_t vd, uint32_t vn) {
    return 0x0e040400u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_dup_d1(uint32_t vd, uint32_t vn) {
    return 0x5e180400u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_mlal(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t src_eb, bool is_unsigned) {
    uint32_t sz = (src_eb == 1u) ? 0u : ((src_eb == 2u) ? 1u : 2u);
    return (is_unsigned ? 0x2e208000u : 0x0e208000u) | (sz << 22) |
           ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_mull(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t src_eb, bool is_unsigned) {
    uint32_t sz = (src_eb == 1u) ? 0u : ((src_eb == 2u) ? 1u : 2u);
    return (is_unsigned ? 0x2e20c000u : 0x0e20c000u) | (sz << 22) |
           ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_xtn(uint32_t vd, uint32_t vn, uint32_t dst_eb) {
    uint32_t sz = (dst_eb == 1u) ? 0u : ((dst_eb == 2u) ? 1u : 2u);
    return 0x0e212800u | (sz << 22) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_qxtn(uint32_t vd, uint32_t vn, uint32_t dst_eb, bool is_unsigned) {
    uint32_t sz = (dst_eb == 1u) ? 0u : ((dst_eb == 2u) ? 1u : 2u);
    return (is_unsigned ? 0x2e214800u : 0x0e214800u) | (sz << 22) |
           ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_sqxtun(uint32_t vd, uint32_t vn, uint32_t dst_eb) {
    uint32_t sz = (dst_eb == 1u) ? 0u : ((dst_eb == 2u) ? 1u : 2u);
    return 0x2e212800u | (sz << 22) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_shll(uint32_t vd, uint32_t vn, uint32_t src_eb, uint32_t shift, bool is_unsigned) {
    uint32_t ebits = (src_eb == 1u) ? 8u : ((src_eb == 2u) ? 16u : 32u);
    if (shift >= ebits) {
        uint32_t sz = (src_eb == 1u) ? 0u : ((src_eb == 2u) ? 1u : 2u);
        return 0x2e213800u | (sz << 22) | ((vn & 31u) << 5) | (vd & 31u);
    }
    uint32_t imm = (ebits + (shift & (ebits - 1u))) & 0x7fu;
    return (is_unsigned ? 0x2f00a400u : 0x0f00a400u) | (imm << 16) |
           ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_shrn(uint32_t vd, uint32_t vn, uint32_t dst_eb, uint32_t shift) {
    uint32_t dbits = (dst_eb == 1u) ? 8u : ((dst_eb == 2u) ? 16u : 32u);
    uint32_t s = (shift < 1u) ? 1u : ((shift > dbits) ? dbits : shift);
    uint32_t imm = (2u * dbits - s) & 0x7fu;
    return 0x0f008400u | (imm << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_rshrn(uint32_t vd, uint32_t vn, uint32_t dst_eb, uint32_t shift) {
    uint32_t dbits = (dst_eb == 1u) ? 8u : ((dst_eb == 2u) ? 16u : 32u);
    uint32_t s = (shift < 1u) ? 1u : ((shift > dbits) ? dbits : shift);
    uint32_t imm = (2u * dbits - s) & 0x7fu;
    return 0x0f008c00u | (imm << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_sqrshrun(uint32_t vd, uint32_t vn, uint32_t dst_eb, uint32_t shift) {
    uint32_t dbits = (dst_eb == 1u) ? 8u : ((dst_eb == 2u) ? 16u : 32u);
    uint32_t s = (shift < 1u) ? 1u : ((shift > dbits) ? dbits : shift);
    uint32_t imm = (2u * dbits - s) & 0x7fu;
    return 0x2f008c00u | (imm << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_dot(uint32_t vd, uint32_t vn, uint32_t vm, bool is_q, bool is_unsigned) {
    uint32_t base = (is_q ? 0x4e809400u : 0x0e809400u) | (is_unsigned ? 0x20000000u : 0u);
    return base | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fsqrt(uint32_t vd, uint32_t vn, bool is_q, bool is_f64) {
    uint32_t base = (is_q ? 0x6ea1f800u : 0x2ea1f800u) | (is_f64 ? 0x00400000u : 0u);
    return base | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fmax(uint32_t vd, uint32_t vn, uint32_t vm, bool is_q, bool is_f64) {
    uint32_t base = (is_q ? 0x4e20f400u : 0x0e20f400u) | (is_f64 ? 0x00400000u : 0u);
    return base | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fcvtzs(uint32_t vd, uint32_t vn, bool is_q, bool is_unsigned) {
    uint32_t base = (is_q ? 0x4ea1b800u : 0x0ea1b800u) | (is_unsigned ? 0x20000000u : 0u);
    return base | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_sqadd(uint32_t vd, uint32_t vn, uint32_t vm, uint32_t eb, bool is_q, bool is_unsigned) {
    uint32_t sz = (eb == 1u) ? 0u : ((eb == 2u) ? 1u : ((eb == 4u) ? 2u : 3u));
    return (is_q ? 0x40000000u : 0u) | (is_unsigned ? 0x20000000u : 0u) |
           0x0e200c00u | (sz << 22) | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_frintp(uint32_t vd, uint32_t vn, bool is_q, bool is_f64) {
    uint32_t base = (is_q ? 0x4ea18800u : 0x0ea18800u) | (is_f64 ? 0x00400000u : 0u);
    return base | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_shl_d64(uint32_t vd, uint32_t vn, uint32_t vm, bool is_unsigned) {
    return (is_unsigned ? 0x7ee04400u : 0x5ee04400u) |
           ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fcvtl_4s_4h(uint32_t vd, uint32_t vn) {
    return 0x0e217800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fcvtl2_4s_8h(uint32_t vd, uint32_t vn) {
    return 0x4e217800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fcvtn_4h_4s(uint32_t vd, uint32_t vn) {
    return 0x0e216800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_fcvtn2_8h_4s(uint32_t vd, uint32_t vn) {
    return 0x4e216800u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_fcvt_h_to_s(uint32_t vd, uint32_t vn) {
    return 0x1ee24000u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_fcvt_s_to_h(uint32_t vd, uint32_t vn) {
    return 0x1e23c000u | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_f16_binop(uint32_t vd, uint32_t vn, uint32_t vm, bool is_q, uint32_t op) {
    /* op: 0=fadd, 1=fsub, 2=fmul, 3=fdiv, 4=fmax, 5=fmin (golden-verified vs Apple as) */
    uint32_t base = 0x0e401400u;
    switch (op) {
        case 0u: base = 0x0e401400u; break; /* fadd */
        case 1u: base = 0x0ec01400u; break; /* fsub */
        case 2u: base = 0x2e401c00u; break; /* fmul */
        case 3u: base = 0x2e403c00u; break; /* fdiv */
        case 4u: base = 0x0e403400u; break; /* fmax */
        default: base = 0x0ec03400u; break; /* fmin */
    }
    return (is_q ? 0x40000000u : 0u) | base | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_f16_fma(uint32_t vd, uint32_t vn, uint32_t vm, bool is_q, bool is_sub) {
    uint32_t base = is_sub ? 0x0ec00c00u : 0x0e400c00u;
    return (is_q ? 0x40000000u : 0u) | base | ((vm & 31u) << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_f16_unop(uint32_t vd, uint32_t vn, bool is_q, uint32_t op) {
    /* op: 0=fneg, 1=fabs, 2=fsqrt (golden-verified vs Apple as) */
    uint32_t base = (op == 0u) ? 0x2ef8f800u : ((op == 1u) ? 0x0ef8f800u : 0x2ef9f800u);
    return (is_q ? 0x40000000u : 0u) | base | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_ld1_h(uint32_t vt, uint32_t rn, bool is_q) {
    return (is_q ? 0x4c407400u : 0x0c407400u) | ((rn & 31u) << 5) | (vt & 31u);
}
uint32_t arm64_vec_st1_h(uint32_t vt, uint32_t rn, bool is_q) {
    return (is_q ? 0x4c007400u : 0x0c007400u) | ((rn & 31u) << 5) | (vt & 31u);
}
uint32_t arm64_vec_dup_s_lane(uint32_t vd, uint32_t vn, uint32_t lane) {
    uint32_t imm5 = ((lane & 3u) << 3) | 4u;
    return 0x5e000400u | (imm5 << 16) | ((vn & 31u) << 5) | (vd & 31u);
}
uint32_t arm64_vec_umov_lane(uint32_t rd, uint32_t vn, uint32_t eb, uint32_t lane) {
    uint32_t q = 0u;
    uint32_t imm5 = 0u;
    if (eb == 1u) { imm5 = ((lane & 15u) << 1) | 1u; }
    else if (eb == 2u) { imm5 = ((lane & 7u) << 2) | 2u; }
    else if (eb == 4u) { imm5 = ((lane & 3u) << 3) | 4u; }
    else { q = 0x40000000u; imm5 = ((lane & 1u) << 4) | 8u; }
    return q | 0x0e003c00u | (imm5 << 16) | ((vn & 31u) << 5) | (rd & 31u);
}
uint32_t arm64_scvtf_fp(bool is_f64, uint32_t vd, uint32_t vn) {
    return (is_f64 ? 0x5e61d800u : 0x5e21d800u) | ((vn & 31u) << 5) | (vd & 31u);
}

uint32_t arm64_fsub(bool is_f64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x1e203800u | ftype_bit(is_f64) | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_fmul(bool is_f64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x1e200800u | ftype_bit(is_f64) | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_fmadd(bool is_f64, uint32_t vd, uint32_t vn, uint32_t vm, uint32_t va) {
    return 0x1f000000u | ftype_bit(is_f64) | ((vm & 31u) << 16) |
           ((va & 31u) << 10) | ((vn & 31u) << 5) | (vd & 31u);
}

uint32_t arm64_fmsub(bool is_f64, uint32_t vd, uint32_t vn, uint32_t vm, uint32_t va) {
    return 0x1f008000u | ftype_bit(is_f64) | ((vm & 31u) << 16) |
           ((va & 31u) << 10) | ((vn & 31u) << 5) | (vd & 31u);
}

uint32_t arm64_fdiv(bool is_f64, uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x1e201800u | ftype_bit(is_f64) | ((rm & 31u) << 16) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_fneg(bool is_f64, uint32_t rd, uint32_t rn) {
    return 0x1e214000u | ftype_bit(is_f64) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_fabs(bool is_f64, uint32_t rd, uint32_t rn) {
    return 0x1e20c000u | ftype_bit(is_f64) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_fsqrt(bool is_f64, uint32_t rd, uint32_t rn) {
    return 0x1e21c000u | ftype_bit(is_f64) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_frintm(bool is_f64, uint32_t rd, uint32_t rn) {
    return 0x1e254000u | ftype_bit(is_f64) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_frintp(bool is_f64, uint32_t rd, uint32_t rn) {
    return 0x1e24c000u | ftype_bit(is_f64) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_frintz(bool is_f64, uint32_t rd, uint32_t rn) {
    return 0x1e25c000u | ftype_bit(is_f64) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_frinta(bool is_f64, uint32_t rd, uint32_t rn) {
    return 0x1e264000u | ftype_bit(is_f64) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_fcsel(bool is_f64, uint32_t rd, uint32_t rn, uint32_t rm, Arm64Cond cond) {
    return 0x1e200c00u | ftype_bit(is_f64) | ((rm & 31u) << 16) |
           (((uint32_t)cond & 15u) << 12) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_fmov_reg(bool is_f64, uint32_t rd, uint32_t rn) {
    return 0x1e204000u | ftype_bit(is_f64) | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_fcmp(bool is_f64, uint32_t rn, uint32_t rm) {
    return 0x1e202000u | ftype_bit(is_f64) | ((rm & 31u) << 16) | ((rn & 31u) << 5);
}

uint32_t arm64_fcvt_s_to_d(uint32_t rd, uint32_t rn) {
    return 0x1e22c000u | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_fcvt_d_to_s(uint32_t rd, uint32_t rn) {
    return 0x1e624000u | ((rn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_fmov_gp_to_fp(bool is_f64, uint32_t vd, uint32_t rn) {
    return (is_f64 ? 0x9e670000u : 0x1e270000u) | ((rn & 31u) << 5) | (vd & 31u);
}

uint32_t arm64_fmov_fp_to_gp(bool is_f64, uint32_t rd, uint32_t vn) {
    return (is_f64 ? 0x9e660000u : 0x1e260000u) | ((vn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_scvtf(bool int64, bool is_f64, uint32_t vd, uint32_t rn) {
    return sf_bit(int64) | 0x1e220000u | ftype_bit(is_f64) | ((rn & 31u) << 5) | (vd & 31u);
}

uint32_t arm64_ucvtf(bool int64, bool is_f64, uint32_t vd, uint32_t rn) {
    return sf_bit(int64) | 0x1e230000u | ftype_bit(is_f64) | ((rn & 31u) << 5) | (vd & 31u);
}

uint32_t arm64_fcvtzs(bool int64, bool is_f64, uint32_t rd, uint32_t vn) {
    return sf_bit(int64) | 0x1e380000u | ftype_bit(is_f64) | ((vn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_fcvtzu(bool int64, bool is_f64, uint32_t rd, uint32_t vn) {
    return sf_bit(int64) | 0x1e390000u | ftype_bit(is_f64) | ((vn & 31u) << 5) | (rd & 31u);
}

uint32_t arm64_ldr_fp_uoff(bool is_f64, uint32_t vt, uint32_t rn, uint32_t byte_offset) {
    uint32_t shift = is_f64 ? 3u : 2u;
    ZEUS_ASSERT((byte_offset & ((1u << shift) - 1u)) == 0u);
    uint32_t scaled = byte_offset >> shift;
    ZEUS_ASSERT(scaled <= 0xfffu);
    return (is_f64 ? 0xfd400000u : 0xbd400000u) | (scaled << 10) | ((rn & 31u) << 5) | (vt & 31u);
}

uint32_t arm64_str_fp_uoff(bool is_f64, uint32_t vt, uint32_t rn, uint32_t byte_offset) {
    uint32_t shift = is_f64 ? 3u : 2u;
    ZEUS_ASSERT((byte_offset & ((1u << shift) - 1u)) == 0u);
    uint32_t scaled = byte_offset >> shift;
    ZEUS_ASSERT(scaled <= 0xfffu);
    return (is_f64 ? 0xfd000000u : 0xbd000000u) | (scaled << 10) | ((rn & 31u) << 5) | (vt & 31u);
}

uint32_t arm64_ldr_h_uoff(uint32_t vt, uint32_t rn, uint32_t byte_offset) {
    ZEUS_ASSERT((byte_offset & 1u) == 0u);
    uint32_t scaled = byte_offset >> 1;
    ZEUS_ASSERT(scaled <= 0xfffu);
    return 0x7d400000u | (scaled << 10) | ((rn & 31u) << 5) | (vt & 31u);
}

uint32_t arm64_ldur_h(uint32_t vt, uint32_t rn, int32_t simm9) {
    ZEUS_ASSERT(simm9 >= -256 && simm9 <= 255);
    return 0x7c400000u | (((uint32_t)simm9 & 0x1ffu) << 12) | ((rn & 31u) << 5) | (vt & 31u);
}

uint32_t arm64_ldr_q_uoff(uint32_t vt, uint32_t rn, uint32_t byte_offset) {
    ZEUS_ASSERT((byte_offset & 15u) == 0u);
    uint32_t scaled = byte_offset >> 4;
    ZEUS_ASSERT(scaled <= 0xfffu);
    return 0x3dc00000u | (scaled << 10) | ((rn & 31u) << 5) | (vt & 31u);
}

uint32_t arm64_str_q_uoff(uint32_t vt, uint32_t rn, uint32_t byte_offset) {
    ZEUS_ASSERT((byte_offset & 15u) == 0u);
    uint32_t scaled = byte_offset >> 4;
    ZEUS_ASSERT(scaled <= 0xfffu);
    return 0x3d800000u | (scaled << 10) | ((rn & 31u) << 5) | (vt & 31u);
}

uint32_t arm64_ldur_q(uint32_t vt, uint32_t rn, int32_t simm9) {
    ZEUS_ASSERT(simm9 >= -256 && simm9 <= 255);
    return 0x3cc00000u | (((uint32_t)simm9 & 0x1ffu) << 12) | ((rn & 31u) << 5) | (vt & 31u);
}

uint32_t arm64_stur_q(uint32_t vt, uint32_t rn, int32_t simm9) {
    ZEUS_ASSERT(simm9 >= -256 && simm9 <= 255);
    return 0x3c800000u | (((uint32_t)simm9 & 0x1ffu) << 12) | ((rn & 31u) << 5) | (vt & 31u);
}

uint32_t arm64_ldur_fp(bool is_f64, uint32_t vt, uint32_t rn, int32_t simm9) {
    ZEUS_ASSERT(simm9 >= -256 && simm9 <= 255);
    return (is_f64 ? 0xfc400000u : 0xbc400000u) |
           (((uint32_t)simm9 & 0x1ffu) << 12) | ((rn & 31u) << 5) | (vt & 31u);
}

uint32_t arm64_stur_fp(bool is_f64, uint32_t vt, uint32_t rn, int32_t simm9) {
    ZEUS_ASSERT(simm9 >= -256 && simm9 <= 255);
    return (is_f64 ? 0xfc000000u : 0xbc000000u) |
           (((uint32_t)simm9 & 0x1ffu) << 12) | ((rn & 31u) << 5) | (vt & 31u);
}

uint32_t arm64_ldr_fp_reg(bool is_f64, uint32_t vt, uint32_t rn, uint32_t rm,
                          uint32_t option, bool scale) {
    uint32_t base = is_f64 ? 0xfc600800u : 0xbc600800u;
    return base | ((rm & 31u) << 16) | ((option & 7u) << 13) |
           ((scale ? 1u : 0u) << 12) | ((rn & 31u) << 5) | (vt & 31u);
}

uint32_t arm64_str_fp_reg(bool is_f64, uint32_t vt, uint32_t rn, uint32_t rm,
                          uint32_t option, bool scale) {
    uint32_t base = is_f64 ? 0xfc200800u : 0xbc200800u;
    return base | ((rm & 31u) << 16) | ((option & 7u) << 13) |
           ((scale ? 1u : 0u) << 12) | ((rn & 31u) << 5) | (vt & 31u);
}

bool arm64_emit_mov_imm64(ZeusBuf *buf, uint32_t rd, uint64_t val) {
    if (val == 0u) {
        return zeus_buf_push_le32(buf, arm64_movz(true, rd, 0u, 0u));
    }
    /* Single-instruction MOVZ (exactly one non-zero 16-bit chunk) */
    for (uint32_t hw = 0u; hw < 4u; hw++) {
        uint64_t mask = UINT64_C(0xffff) << (hw * 16u);
        if ((val & ~mask) == 0u) {
            uint16_t imm = (uint16_t)((val >> (hw * 16u)) & 0xffffu);
            return zeus_buf_push_le32(buf, arm64_movz(true, rd, imm, hw));
        }
    }
    /* Single-instruction MOVN */
    uint64_t inv = ~val;
    for (uint32_t hw = 0u; hw < 4u; hw++) {
        uint64_t mask = UINT64_C(0xffff) << (hw * 16u);
        if ((inv & ~mask) == 0u) {
            uint16_t imm = (uint16_t)((inv >> (hw * 16u)) & 0xffffu);
            return zeus_buf_push_le32(buf, arm64_movn(true, rd, imm, hw));
        }
    }
    /* Single-instruction ORR Xd, XZR, #bitmask (e.g. 0x7fffffffffff, 0x7fffffff, 0xffffffff) */
    {
        uint32_t n = 0u, immr = 0u, imms = 0u;
        if (arm64_encode_bitmask_run(true, val, &n, &immr, &imms)) {
            return zeus_buf_push_le32(buf, arm64_orr_imm_raw(true, rd, ARM64_XZR, n, immr, imms));
        }
    }

    bool emitted = false;
    for (uint32_t hw = 0u; hw < 4u; hw++) {
        uint16_t chunk = (uint16_t)((val >> (hw * 16u)) & 0xffffu);
        if (chunk == 0u) {
            continue;
        }
        uint32_t ins = emitted ? arm64_movk(true, rd, chunk, hw)
                               : arm64_movz(true, rd, chunk, hw);
        if (!zeus_buf_push_le32(buf, ins)) {
            return false;
        }
        emitted = true;
    }
    return true;
}
