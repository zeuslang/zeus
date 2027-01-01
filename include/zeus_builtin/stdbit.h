#ifndef ZEUS_BUILTIN_STDBIT_H
#define ZEUS_BUILTIN_STDBIT_H

/* ISO/IEC 9899:2024 (C23) §7.18 — Bit and byte utilities <stdbit.h>.
 * Zero-UB, hardware-backed via __builtin_clz / ctz / popcount. */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define __STDC_VERSION_STDBIT_H__ 202311L

#define __STDC_ENDIAN_LITTLE__ 1234
#define __STDC_ENDIAN_BIG__    4321
#define __STDC_ENDIAN_NATIVE__ __STDC_ENDIAN_LITTLE__

#ifdef __cplusplus
extern "C" {
#endif

/* --- 7.18.3 Count Leading Zeros --- */
static inline unsigned int stdc_leading_zeros_uc(unsigned char v) {
    return v == 0u ? (unsigned int)CHAR_BIT
                   : (unsigned int)__builtin_clz((unsigned int)v) -
                         (unsigned int)(sizeof(unsigned int) * CHAR_BIT - CHAR_BIT);
}
static inline unsigned int stdc_leading_zeros_us(unsigned short v) {
    return v == 0u ? (unsigned int)(sizeof(unsigned short) * CHAR_BIT)
                   : (unsigned int)__builtin_clz((unsigned int)v) -
                         (unsigned int)(sizeof(unsigned int) * CHAR_BIT -
                                        sizeof(unsigned short) * CHAR_BIT);
}
static inline unsigned int stdc_leading_zeros_ui(unsigned int v) {
    return v == 0u ? (unsigned int)(sizeof(unsigned int) * CHAR_BIT)
                   : (unsigned int)__builtin_clz(v);
}
static inline unsigned int stdc_leading_zeros_ul(unsigned long v) {
    return v == 0ul ? (unsigned int)(sizeof(unsigned long) * CHAR_BIT)
                    : (unsigned int)__builtin_clzl(v);
}
static inline unsigned int stdc_leading_zeros_ull(unsigned long long v) {
    return v == 0ull ? (unsigned int)(sizeof(unsigned long long) * CHAR_BIT)
                     : (unsigned int)__builtin_clzll(v);
}

/* --- 7.18.4 Count Leading Ones --- */
static inline unsigned int stdc_leading_ones_uc(unsigned char v) {
    return stdc_leading_zeros_uc((unsigned char)(~v));
}
static inline unsigned int stdc_leading_ones_us(unsigned short v) {
    return stdc_leading_zeros_us((unsigned short)(~v));
}
static inline unsigned int stdc_leading_ones_ui(unsigned int v) {
    return stdc_leading_zeros_ui(~v);
}
static inline unsigned int stdc_leading_ones_ul(unsigned long v) {
    return stdc_leading_zeros_ul(~v);
}
static inline unsigned int stdc_leading_ones_ull(unsigned long long v) {
    return stdc_leading_zeros_ull(~v);
}

/* --- 7.18.5 Count Trailing Zeros --- */
static inline unsigned int stdc_trailing_zeros_uc(unsigned char v) {
    return v == 0u ? (unsigned int)CHAR_BIT : (unsigned int)__builtin_ctz((unsigned int)v);
}
static inline unsigned int stdc_trailing_zeros_us(unsigned short v) {
    return v == 0u ? (unsigned int)(sizeof(unsigned short) * CHAR_BIT)
                   : (unsigned int)__builtin_ctz((unsigned int)v);
}
static inline unsigned int stdc_trailing_zeros_ui(unsigned int v) {
    return v == 0u ? (unsigned int)(sizeof(unsigned int) * CHAR_BIT)
                   : (unsigned int)__builtin_ctz(v);
}
static inline unsigned int stdc_trailing_zeros_ul(unsigned long v) {
    return v == 0ul ? (unsigned int)(sizeof(unsigned long) * CHAR_BIT)
                    : (unsigned int)__builtin_ctzl(v);
}
static inline unsigned int stdc_trailing_zeros_ull(unsigned long long v) {
    return v == 0ull ? (unsigned int)(sizeof(unsigned long long) * CHAR_BIT)
                     : (unsigned int)__builtin_ctzll(v);
}

/* --- 7.18.6 Count Trailing Ones --- */
static inline unsigned int stdc_trailing_ones_uc(unsigned char v) {
    return stdc_trailing_zeros_uc((unsigned char)(~v));
}
static inline unsigned int stdc_trailing_ones_us(unsigned short v) {
    return stdc_trailing_zeros_us((unsigned short)(~v));
}
static inline unsigned int stdc_trailing_ones_ui(unsigned int v) {
    return stdc_trailing_zeros_ui(~v);
}
static inline unsigned int stdc_trailing_ones_ul(unsigned long v) {
    return stdc_trailing_zeros_ul(~v);
}
static inline unsigned int stdc_trailing_ones_ull(unsigned long long v) {
    return stdc_trailing_zeros_ull(~v);
}

/* --- 7.18.7 First Leading Zero (1-based from MSB, 0 if all ones) --- */
static inline unsigned int stdc_first_leading_zero_uc(unsigned char v) {
    return (unsigned char)(~v) == 0u ? 0u : stdc_leading_ones_uc(v) + 1u;
}
static inline unsigned int stdc_first_leading_zero_us(unsigned short v) {
    return (unsigned short)(~v) == 0u ? 0u : stdc_leading_ones_us(v) + 1u;
}
static inline unsigned int stdc_first_leading_zero_ui(unsigned int v) {
    return (~v) == 0u ? 0u : stdc_leading_ones_ui(v) + 1u;
}
static inline unsigned int stdc_first_leading_zero_ul(unsigned long v) {
    return (~v) == 0ul ? 0u : stdc_leading_ones_ul(v) + 1u;
}
static inline unsigned int stdc_first_leading_zero_ull(unsigned long long v) {
    return (~v) == 0ull ? 0u : stdc_leading_ones_ull(v) + 1u;
}

/* --- 7.18.8 First Leading One (1-based from MSB, 0 if zero) --- */
static inline unsigned int stdc_first_leading_one_uc(unsigned char v) {
    return v == 0u ? 0u : stdc_leading_zeros_uc(v) + 1u;
}
static inline unsigned int stdc_first_leading_one_us(unsigned short v) {
    return v == 0u ? 0u : stdc_leading_zeros_us(v) + 1u;
}
static inline unsigned int stdc_first_leading_one_ui(unsigned int v) {
    return v == 0u ? 0u : stdc_leading_zeros_ui(v) + 1u;
}
static inline unsigned int stdc_first_leading_one_ul(unsigned long v) {
    return v == 0ul ? 0u : stdc_leading_zeros_ul(v) + 1u;
}
static inline unsigned int stdc_first_leading_one_ull(unsigned long long v) {
    return v == 0ull ? 0u : stdc_leading_zeros_ull(v) + 1u;
}

/* --- 7.18.9 First Trailing Zero (1-based from LSB, 0 if all ones) --- */
static inline unsigned int stdc_first_trailing_zero_uc(unsigned char v) {
    return (unsigned char)(~v) == 0u ? 0u : stdc_trailing_ones_uc(v) + 1u;
}
static inline unsigned int stdc_first_trailing_zero_us(unsigned short v) {
    return (unsigned short)(~v) == 0u ? 0u : stdc_trailing_ones_us(v) + 1u;
}
static inline unsigned int stdc_first_trailing_zero_ui(unsigned int v) {
    return (~v) == 0u ? 0u : stdc_trailing_ones_ui(v) + 1u;
}
static inline unsigned int stdc_first_trailing_zero_ul(unsigned long v) {
    return (~v) == 0ul ? 0u : stdc_trailing_ones_ul(v) + 1u;
}
static inline unsigned int stdc_first_trailing_zero_ull(unsigned long long v) {
    return (~v) == 0ull ? 0u : stdc_trailing_ones_ull(v) + 1u;
}

/* --- 7.18.10 First Trailing One (1-based from LSB, 0 if zero) --- */
static inline unsigned int stdc_first_trailing_one_uc(unsigned char v) {
    return v == 0u ? 0u : stdc_trailing_zeros_uc(v) + 1u;
}
static inline unsigned int stdc_first_trailing_one_us(unsigned short v) {
    return v == 0u ? 0u : stdc_trailing_zeros_us(v) + 1u;
}
static inline unsigned int stdc_first_trailing_one_ui(unsigned int v) {
    return v == 0u ? 0u : stdc_trailing_zeros_ui(v) + 1u;
}
static inline unsigned int stdc_first_trailing_one_ul(unsigned long v) {
    return v == 0ul ? 0u : stdc_trailing_zeros_ul(v) + 1u;
}
static inline unsigned int stdc_first_trailing_one_ull(unsigned long long v) {
    return v == 0ull ? 0u : stdc_trailing_zeros_ull(v) + 1u;
}

/* --- 7.18.11 Count Zeros --- */
static inline unsigned int stdc_count_zeros_uc(unsigned char v) {
    return (unsigned int)CHAR_BIT - (unsigned int)__builtin_popcount((unsigned int)v);
}
static inline unsigned int stdc_count_zeros_us(unsigned short v) {
    return (unsigned int)(sizeof(unsigned short) * CHAR_BIT) -
           (unsigned int)__builtin_popcount((unsigned int)v);
}
static inline unsigned int stdc_count_zeros_ui(unsigned int v) {
    return (unsigned int)(sizeof(unsigned int) * CHAR_BIT) -
           (unsigned int)__builtin_popcount(v);
}
static inline unsigned int stdc_count_zeros_ul(unsigned long v) {
    return (unsigned int)(sizeof(unsigned long) * CHAR_BIT) -
           (unsigned int)__builtin_popcountl(v);
}
static inline unsigned int stdc_count_zeros_ull(unsigned long long v) {
    return (unsigned int)(sizeof(unsigned long long) * CHAR_BIT) -
           (unsigned int)__builtin_popcountll(v);
}

/* --- 7.18.12 Count Ones --- */
static inline unsigned int stdc_count_ones_uc(unsigned char v) {
    return (unsigned int)__builtin_popcount((unsigned int)v);
}
static inline unsigned int stdc_count_ones_us(unsigned short v) {
    return (unsigned int)__builtin_popcount((unsigned int)v);
}
static inline unsigned int stdc_count_ones_ui(unsigned int v) {
    return (unsigned int)__builtin_popcount(v);
}
static inline unsigned int stdc_count_ones_ul(unsigned long v) {
    return (unsigned int)__builtin_popcountl(v);
}
static inline unsigned int stdc_count_ones_ull(unsigned long long v) {
    return (unsigned int)__builtin_popcountll(v);
}

/* --- 7.18.13 Single-bit Check --- */
static inline bool stdc_has_single_bit_uc(unsigned char v) {
    return v != 0u && ((unsigned char)(v & (unsigned char)(v - 1u)) == 0u);
}
static inline bool stdc_has_single_bit_us(unsigned short v) {
    return v != 0u && ((unsigned short)(v & (unsigned short)(v - 1u)) == 0u);
}
static inline bool stdc_has_single_bit_ui(unsigned int v) {
    return v != 0u && ((v & (v - 1u)) == 0u);
}
static inline bool stdc_has_single_bit_ul(unsigned long v) {
    return v != 0ul && ((v & (v - 1ul)) == 0ul);
}
static inline bool stdc_has_single_bit_ull(unsigned long long v) {
    return v != 0ull && ((v & (v - 1ull)) == 0ull);
}

/* --- 7.18.14 Bit Width --- */
static inline unsigned int stdc_bit_width_uc(unsigned char v) {
    return (unsigned int)CHAR_BIT - stdc_leading_zeros_uc(v);
}
static inline unsigned int stdc_bit_width_us(unsigned short v) {
    return (unsigned int)(sizeof(unsigned short) * CHAR_BIT) - stdc_leading_zeros_us(v);
}
static inline unsigned int stdc_bit_width_ui(unsigned int v) {
    return (unsigned int)(sizeof(unsigned int) * CHAR_BIT) - stdc_leading_zeros_ui(v);
}
static inline unsigned int stdc_bit_width_ul(unsigned long v) {
    return (unsigned int)(sizeof(unsigned long) * CHAR_BIT) - stdc_leading_zeros_ul(v);
}
static inline unsigned int stdc_bit_width_ull(unsigned long long v) {
    return (unsigned int)(sizeof(unsigned long long) * CHAR_BIT) - stdc_leading_zeros_ull(v);
}

/* --- 7.18.15 Bit Floor --- */
static inline unsigned char stdc_bit_floor_uc(unsigned char v) {
    return v == 0u ? (unsigned char)0u
                   : (unsigned char)(1u << (stdc_bit_width_uc(v) - 1u));
}
static inline unsigned short stdc_bit_floor_us(unsigned short v) {
    return v == 0u ? (unsigned short)0u
                   : (unsigned short)(1u << (stdc_bit_width_us(v) - 1u));
}
static inline unsigned int stdc_bit_floor_ui(unsigned int v) {
    return v == 0u ? 0u : (1u << (stdc_bit_width_ui(v) - 1u));
}
static inline unsigned long stdc_bit_floor_ul(unsigned long v) {
    return v == 0ul ? 0ul : (1ul << (stdc_bit_width_ul(v) - 1u));
}
static inline unsigned long long stdc_bit_floor_ull(unsigned long long v) {
    return v == 0ull ? 0ull : (1ull << (stdc_bit_width_ull(v) - 1u));
}

/* --- 7.18.16 Bit Ceiling (returns 0 on unrepresentable overflow per C23) --- */
static inline unsigned char stdc_bit_ceil_uc(unsigned char v) {
    if (v <= 1u) { return (unsigned char)1u; }
    unsigned int w = stdc_bit_width_uc((unsigned char)(v - 1u));
    return w >= (unsigned int)CHAR_BIT ? (unsigned char)0u : (unsigned char)(1u << w);
}
static inline unsigned short stdc_bit_ceil_us(unsigned short v) {
    if (v <= 1u) { return (unsigned short)1u; }
    unsigned int w = stdc_bit_width_us((unsigned short)(v - 1u));
    return w >= (unsigned int)(sizeof(unsigned short) * CHAR_BIT)
               ? (unsigned short)0u
               : (unsigned short)(1u << w);
}
static inline unsigned int stdc_bit_ceil_ui(unsigned int v) {
    if (v <= 1u) { return 1u; }
    unsigned int w = stdc_bit_width_ui(v - 1u);
    return w >= (unsigned int)(sizeof(unsigned int) * CHAR_BIT) ? 0u : (1u << w);
}
static inline unsigned long stdc_bit_ceil_ul(unsigned long v) {
    if (v <= 1ul) { return 1ul; }
    unsigned int w = stdc_bit_width_ul(v - 1ul);
    return w >= (unsigned int)(sizeof(unsigned long) * CHAR_BIT) ? 0ul : (1ul << w);
}
static inline unsigned long long stdc_bit_ceil_ull(unsigned long long v) {
    if (v <= 1ull) { return 1ull; }
    unsigned int w = stdc_bit_width_ull(v - 1ull);
    return w >= (unsigned int)(sizeof(unsigned long long) * CHAR_BIT) ? 0ull : (1ull << w);
}

#ifdef __cplusplus
}
#endif

/* --- Type-Generic Macros (C23 §7.18) --- */
#define _ZEUS_STDBIT_GEN(fn, v) _Generic((v), \
    unsigned char:      fn##_uc,              \
    unsigned short:     fn##_us,              \
    unsigned int:       fn##_ui,              \
    unsigned long:      fn##_ul,              \
    unsigned long long: fn##_ull)(v)

#define stdc_leading_zeros(v)       _ZEUS_STDBIT_GEN(stdc_leading_zeros, (v))
#define stdc_leading_ones(v)        _ZEUS_STDBIT_GEN(stdc_leading_ones, (v))
#define stdc_trailing_zeros(v)      _ZEUS_STDBIT_GEN(stdc_trailing_zeros, (v))
#define stdc_trailing_ones(v)       _ZEUS_STDBIT_GEN(stdc_trailing_ones, (v))
#define stdc_first_leading_zero(v)  _ZEUS_STDBIT_GEN(stdc_first_leading_zero, (v))
#define stdc_first_leading_one(v)   _ZEUS_STDBIT_GEN(stdc_first_leading_one, (v))
#define stdc_first_trailing_zero(v) _ZEUS_STDBIT_GEN(stdc_first_trailing_zero, (v))
#define stdc_first_trailing_one(v)  _ZEUS_STDBIT_GEN(stdc_first_trailing_one, (v))
#define stdc_count_zeros(v)         _ZEUS_STDBIT_GEN(stdc_count_zeros, (v))
#define stdc_count_ones(v)          _ZEUS_STDBIT_GEN(stdc_count_ones, (v))
#define stdc_has_single_bit(v)      _ZEUS_STDBIT_GEN(stdc_has_single_bit, (v))
#define stdc_bit_width(v)           _ZEUS_STDBIT_GEN(stdc_bit_width, (v))
#define stdc_bit_floor(v)           _ZEUS_STDBIT_GEN(stdc_bit_floor, (v))
#define stdc_bit_ceil(v)            _ZEUS_STDBIT_GEN(stdc_bit_ceil, (v))

#endif /* ZEUS_BUILTIN_STDBIT_H */
