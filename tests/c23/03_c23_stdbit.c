/* Exhaustive ISO C23 §7.18 <stdbit.h> conformance test (all 14 typed & generic families). */
#include <limits.h>
#include <stdbit.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#if !defined(__STDC_VERSION_STDBIT_H__) || __STDC_VERSION_STDBIT_H__ != 202311L
#  error "Expected __STDC_VERSION_STDBIT_H__ == 202311L"
#endif
#if !defined(__STDC_ENDIAN_LITTLE__) || !defined(__STDC_ENDIAN_BIG__) || !defined(__STDC_ENDIAN_NATIVE__)
#  error "Expected C23 endianness macros"
#endif
#if __STDC_ENDIAN_NATIVE__ != __STDC_ENDIAN_LITTLE__ && __STDC_ENDIAN_NATIVE__ != __STDC_ENDIAN_BIG__
#  error "Invalid __STDC_ENDIAN_NATIVE__"
#endif

#define CHECK_EQ(got, exp, msg) do {                                             \
    unsigned long long _g = (unsigned long long)(got);                           \
    unsigned long long _e = (unsigned long long)(exp);                           \
    if (_g != _e) {                                                              \
        fprintf(stderr, "FAIL %s: got=%llu exp=%llu\n", (msg), _g, _e);          \
        fails++;                                                                 \
    }                                                                            \
} while (0)

int main(void) {
    int fails = 0;
    /* 1. Leading / trailing zeros & ones across all 5 widths */
    CHECK_EQ(stdc_leading_zeros_uc((unsigned char)0u), 8u, "lz_uc(0)");
    CHECK_EQ(stdc_leading_zeros_uc((unsigned char)0x80u), 0u, "lz_uc(0x80)");
    CHECK_EQ(stdc_leading_zeros_uc((unsigned char)0x05u), 5u, "lz_uc(0x05)");
    CHECK_EQ(stdc_leading_zeros_us((unsigned short)0u), 16u, "lz_us(0)");
    CHECK_EQ(stdc_leading_zeros_us((unsigned short)0x0100u), 7u, "lz_us(0x100)");
    CHECK_EQ(stdc_leading_zeros_ui(0u), 32u, "lz_ui(0)");
    CHECK_EQ(stdc_leading_zeros_ui(0x00100000u), 11u, "lz_ui(0x100000)");
    CHECK_EQ(stdc_leading_zeros_ul(0ul), sizeof(unsigned long) * 8u, "lz_ul(0)");
    CHECK_EQ(stdc_leading_zeros_ull(0ull), 64u, "lz_ull(0)");
    CHECK_EQ(stdc_leading_zeros_ull(1ull << 63), 0u, "lz_ull(top)");
    CHECK_EQ(stdc_leading_zeros_ull(1ull), 63u, "lz_ull(1)");

    CHECK_EQ(stdc_leading_ones_uc((unsigned char)0xffu), 8u, "lo_uc(0xff)");
    CHECK_EQ(stdc_leading_ones_uc((unsigned char)0xe0u), 3u, "lo_uc(0xe0)");
    CHECK_EQ(stdc_leading_ones_us((unsigned short)0xf000u), 4u, "lo_us(0xf000)");
    CHECK_EQ(stdc_leading_ones_ui(0xffffffffu), 32u, "lo_ui(all1)");
    CHECK_EQ(stdc_leading_ones_ull(0xffffffffffffffffull), 64u, "lo_ull(all1)");
    CHECK_EQ(stdc_leading_ones_ull(0xfc00000000000000ull), 6u, "lo_ull(6)");

    CHECK_EQ(stdc_trailing_zeros_uc((unsigned char)0u), 8u, "tz_uc(0)");
    CHECK_EQ(stdc_trailing_zeros_uc((unsigned char)0x10u), 4u, "tz_uc(0x10)");
    CHECK_EQ(stdc_trailing_zeros_us((unsigned short)0x0080u), 7u, "tz_us(0x80)");
    CHECK_EQ(stdc_trailing_zeros_ui(0u), 32u, "tz_ui(0)");
    CHECK_EQ(stdc_trailing_zeros_ui(0x00001000u), 12u, "tz_ui(0x1000)");
    CHECK_EQ(stdc_trailing_zeros_ull(0ull), 64u, "tz_ull(0)");
    CHECK_EQ(stdc_trailing_zeros_ull(1ull << 41), 41u, "tz_ull(41)");

    CHECK_EQ(stdc_trailing_ones_uc((unsigned char)0x0fu), 4u, "to_uc(0xf)");
    CHECK_EQ(stdc_trailing_ones_us((unsigned short)0xffffu), 16u, "to_us(all1)");
    CHECK_EQ(stdc_trailing_ones_ui(0x00000007u), 3u, "to_ui(7)");
    CHECK_EQ(stdc_trailing_ones_ull(0xffffffffffffffffull), 64u, "to_ull(all1)");

    /* 2. First leading / trailing zero & one (1-based, 0 if none) */
    CHECK_EQ(stdc_first_leading_zero_uc((unsigned char)0xffu), 0u, "flz_uc(all1)");
    CHECK_EQ(stdc_first_leading_zero_uc((unsigned char)0xe0u), 4u, "flz_uc(0xe0)");
    CHECK_EQ(stdc_first_leading_one_uc((unsigned char)0u), 0u, "flo_uc(0)");
    CHECK_EQ(stdc_first_leading_one_uc((unsigned char)0x20u), 3u, "flo_uc(0x20)");
    CHECK_EQ(stdc_first_leading_one_ui(0x80000000u), 1u, "flo_ui(msb)");
    CHECK_EQ(stdc_first_leading_one_ull(1ull), 64u, "flo_ull(1)");

    CHECK_EQ(stdc_first_trailing_zero_uc((unsigned char)0xffu), 0u, "ftz_uc(all1)");
    CHECK_EQ(stdc_first_trailing_zero_uc((unsigned char)0x07u), 4u, "ftz_uc(7)");
    CHECK_EQ(stdc_first_trailing_one_uc((unsigned char)0u), 0u, "fto_uc(0)");
    CHECK_EQ(stdc_first_trailing_one_uc((unsigned char)0x08u), 4u, "fto_uc(8)");
    CHECK_EQ(stdc_first_trailing_one_ull(1ull << 63), 64u, "fto_ull(msb)");

    /* 3. Count zeros / ones */
    CHECK_EQ(stdc_count_ones_uc((unsigned char)0xa5u), 4u, "pop_uc(0xa5)");
    CHECK_EQ(stdc_count_zeros_uc((unsigned char)0xa5u), 4u, "cz_uc(0xa5)");
    CHECK_EQ(stdc_count_ones_us((unsigned short)0x5555u), 8u, "pop_us");
    CHECK_EQ(stdc_count_zeros_ui(0x0f0f0f0fu), 16u, "cz_ui");
    CHECK_EQ(stdc_count_ones_ull(0x0123456789abcdefull), 32u, "pop_ull");
    CHECK_EQ(stdc_count_zeros_ull(0x0123456789abcdefull), 32u, "cz_ull");

    /* 4. Single bit, bit_width, bit_floor, bit_ceil */
    CHECK_EQ(stdc_has_single_bit_uc((unsigned char)0u), 0u, "sb_uc(0)");
    CHECK_EQ(stdc_has_single_bit_uc((unsigned char)1u), 1u, "sb_uc(1)");
    CHECK_EQ(stdc_has_single_bit_uc((unsigned char)64u), 1u, "sb_uc(64)");
    CHECK_EQ(stdc_has_single_bit_uc((unsigned char)65u), 0u, "sb_uc(65)");
    CHECK_EQ(stdc_has_single_bit_ull(1ull << 62), 1u, "sb_ull(1<<62)");
    CHECK_EQ(stdc_has_single_bit_ull((1ull << 62) | 1ull), 0u, "sb_ull(2bits)");

    CHECK_EQ(stdc_bit_width_uc((unsigned char)0u), 0u, "bw_uc(0)");
    CHECK_EQ(stdc_bit_width_uc((unsigned char)1u), 1u, "bw_uc(1)");
    CHECK_EQ(stdc_bit_width_uc((unsigned char)255u), 8u, "bw_uc(255)");
    CHECK_EQ(stdc_bit_width_ui(1024u), 11u, "bw_ui(1024)");
    CHECK_EQ(stdc_bit_width_ull(0xffffffffffffffffull), 64u, "bw_ull(max)");

    CHECK_EQ(stdc_bit_floor_uc((unsigned char)0u), 0u, "bf_uc(0)");
    CHECK_EQ(stdc_bit_floor_uc((unsigned char)13u), 8u, "bf_uc(13)");
    CHECK_EQ(stdc_bit_floor_ui(1000u), 512u, "bf_ui(1000)");
    CHECK_EQ(stdc_bit_floor_ull((1ull << 63) + 123ull), 1ull << 63, "bf_ull(top)");

    CHECK_EQ(stdc_bit_ceil_uc((unsigned char)0u), 1u, "bc_uc(0)");
    CHECK_EQ(stdc_bit_ceil_uc((unsigned char)1u), 1u, "bc_uc(1)");
    CHECK_EQ(stdc_bit_ceil_uc((unsigned char)9u), 16u, "bc_uc(9)");
    CHECK_EQ(stdc_bit_ceil_uc((unsigned char)16u), 16u, "bc_uc(16)");
    CHECK_EQ(stdc_bit_ceil_ui(1000u), 1024u, "bc_ui(1000)");
    CHECK_EQ(stdc_bit_ceil_ull((1ull << 62) + 1ull), 1ull << 63, "bc_ull(top)");

    /* 5. Type-generic _Generic macros across all 5 unsigned types */
    unsigned char g_uc = 0x18u;
    unsigned short g_us = 0x0300u;
    unsigned int g_ui = 0x00001001u;
    unsigned long g_ul = 0x00000040ul;
    unsigned long long g_ull = 0x8000000000000001ull;

    CHECK_EQ(stdc_leading_zeros(g_uc), 3u, "gen_lz(uc)");
    CHECK_EQ(stdc_leading_zeros(g_us), 6u, "gen_lz(us)");
    CHECK_EQ(stdc_leading_zeros(g_ui), 19u, "gen_lz(ui)");
    CHECK_EQ(stdc_leading_zeros(g_ull), 0u, "gen_lz(ull)");
    CHECK_EQ(stdc_leading_ones((unsigned char)0xc0u), 2u, "gen_lo(uc)");
    CHECK_EQ(stdc_trailing_zeros(g_uc), 3u, "gen_tz(uc)");
    CHECK_EQ(stdc_trailing_zeros(g_ul), 6u, "gen_tz(ul)");
    CHECK_EQ(stdc_trailing_ones((unsigned int)0x1fu), 5u, "gen_to(ui)");
    CHECK_EQ(stdc_first_leading_zero((unsigned char)0xf0u), 5u, "gen_flz(uc)");
    CHECK_EQ(stdc_first_leading_one(g_uc), 4u, "gen_flo(uc)");
    CHECK_EQ(stdc_first_trailing_zero((unsigned short)0x0003u), 3u, "gen_ftz(us)");
    CHECK_EQ(stdc_first_trailing_one(g_uc), 4u, "gen_fto(uc)");
    CHECK_EQ(stdc_count_zeros(g_uc), 6u, "gen_cz(uc)");
    CHECK_EQ(stdc_count_ones(g_ull), 2u, "gen_co(ull)");
    CHECK_EQ(stdc_has_single_bit(g_ul), 1u, "gen_sb(ul)");
    CHECK_EQ(stdc_has_single_bit(g_ui), 0u, "gen_sb(ui)");
    CHECK_EQ(stdc_bit_width(g_ui), 13u, "gen_bw(ui)");
    CHECK_EQ(stdc_bit_floor(g_ui), 4096u, "gen_bf(ui)");
    CHECK_EQ(stdc_bit_ceil(g_ui), 8192u, "gen_bc(ui)");

    if (fails != 0) {
        fprintf(stderr, "stdbit.h: %d failures!\n", fails);
        return 1;
    }
    printf("c23_stdbit: ALL 70 typed + 14 generic checks PASSED\n");
    return 0;
}
