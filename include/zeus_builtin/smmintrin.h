/* ZEUS bundled <smmintrin.h> — SSE4.1 intrinsics. */
#ifndef ZEUS_BUILTIN_SMMINTRIN_H
#define ZEUS_BUILTIN_SMMINTRIN_H

#include <tmmintrin.h>

#ifdef __cplusplus
extern "C" {
#endif

#define _mm_mullo_epi32(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmul(__builtin_zeus_vbitcast_v4i32((__m128i)(a)), __builtin_zeus_vbitcast_v4i32((__m128i)(b))))
#define _mm_min_epi8(a, b)    __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v16i8((__m128i)(a)), __builtin_zeus_vbitcast_v16i8((__m128i)(b))))
#define _mm_max_epi8(a, b)    __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v16i8((__m128i)(a)), __builtin_zeus_vbitcast_v16i8((__m128i)(b))))
#define _mm_min_epu16(a, b)   __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v8u16((__m128i)(a)), __builtin_zeus_vbitcast_v8u16((__m128i)(b))))
#define _mm_max_epu16(a, b)   __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v8u16((__m128i)(a)), __builtin_zeus_vbitcast_v8u16((__m128i)(b))))
#define _mm_min_epi32(a, b)   __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v4i32((__m128i)(a)), __builtin_zeus_vbitcast_v4i32((__m128i)(b))))
#define _mm_max_epi32(a, b)   __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v4i32((__m128i)(a)), __builtin_zeus_vbitcast_v4i32((__m128i)(b))))
#define _mm_min_epu32(a, b)   __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v4u32((__m128i)(a)), __builtin_zeus_vbitcast_v4u32((__m128i)(b))))
#define _mm_max_epu32(a, b)   __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v4u32((__m128i)(a)), __builtin_zeus_vbitcast_v4u32((__m128i)(b))))
#define _mm_cmpeq_epi64(a, b) __builtin_zeus_vcmp((__m128i)(a), (__m128i)(b), 0)

/* MSB-based byte blend: selects lane from b where MSB(m) == 1, else a */
#define _mm_blendv_epi8(a, b, m) \
    __builtin_zeus_vselect( \
        __builtin_zeus_vcmp(__builtin_zeus_vsplat_v16i8(0), __builtin_zeus_vbitcast_v16i8((__m128i)(m)), 4), \
        (__m128i)(b), (__m128i)(a))
#define _mm_blendv_ps(a, b, m) \
    __builtin_zeus_vselect( \
        __builtin_zeus_vcmp(__builtin_zeus_vsplat_v4i32(0), __builtin_zeus_vbitcast_v4i32((__m128)(m)), 4), \
        (__m128)(b), (__m128)(a))
#define _mm_blendv_pd(a, b, m) \
    __builtin_zeus_vselect( \
        __builtin_zeus_vcmp(__builtin_zeus_vsplat_v2i64(0LL), __builtin_zeus_vbitcast_v2i64((__m128d)(m)), 4), \
        (__m128d)(b), (__m128d)(a))

static inline int _mm_extract_epi8(__m128i a, int imm8) {
    uint8_t x[16]; memcpy(x, &a, 16u); return (int)x[imm8 & 15];
}
static inline int _mm_extract_epi32(__m128i a, int imm8) {
    int32_t x[4]; memcpy(x, &a, 16u); return (int)x[imm8 & 3];
}
static inline long long _mm_extract_epi64(__m128i a, int imm8) {
    long long x[2]; memcpy(x, &a, 16u); return x[imm8 & 1];
}
static inline __m128i _mm_insert_epi8(__m128i a, int v, int imm8) {
    uint8_t x[16]; memcpy(x, &a, 16u); x[imm8 & 15] = (uint8_t)v;
    __m128i r; memcpy(&r, x, 16u); return r;
}
static inline __m128i _mm_insert_epi32(__m128i a, int v, int imm8) {
    int32_t x[4]; memcpy(x, &a, 16u); x[imm8 & 3] = (int32_t)v;
    __m128i r; memcpy(&r, x, 16u); return r;
}
static inline __m128i _mm_insert_epi64(__m128i a, long long v, int imm8) {
    long long x[2]; memcpy(x, &a, 16u); x[imm8 & 1] = v;
    __m128i r; memcpy(&r, x, 16u); return r;
}
static inline __m128i _mm_mul_epi32(__m128i a, __m128i b) {
    int32_t x[4], y[4]; int64_t z[2]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = (int64_t)x[0] * (int64_t)y[0];
    z[1] = (int64_t)x[2] * (int64_t)y[2];
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_packus_epi32(__m128i a, __m128i b) {
    int32_t x[4], y[4]; uint16_t z[8]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 4; i++) {
        z[i]     = x[i] < 0 ? 0u : (x[i] > 65535 ? 65535u : (uint16_t)x[i]);
        z[i + 4] = y[i] < 0 ? 0u : (y[i] > 65535 ? 65535u : (uint16_t)y[i]);
    }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline int _mm_testz_si128(__m128i a, __m128i b) {
    uint64_t x[2], y[2]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    return ((x[0] & y[0]) | (x[1] & y[1])) == 0u ? 1 : 0;
}
static inline int _mm_testc_si128(__m128i a, __m128i b) {
    uint64_t x[2], y[2]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    return ((~x[0] & y[0]) | (~x[1] & y[1])) == 0u ? 1 : 0;
}
static inline int _mm_testnzc_si128(__m128i a, __m128i b) {
    return (!_mm_testz_si128(a, b) && !_mm_testc_si128(a, b)) ? 1 : 0;
}
static inline __m128i _mm_cvtepu8_epi16(__m128i a) {
    uint8_t s[16]; int16_t d[8]; memcpy(s, &a, 16u);
    for (int i = 0; i < 8; i++) { d[i] = (int16_t)s[i]; }
    __m128i r; memcpy(&r, d, 16u); return r;
}
static inline __m128i _mm_cvtepi8_epi16(__m128i a) {
    int8_t s[16]; int16_t d[8]; memcpy(s, &a, 16u);
    for (int i = 0; i < 8; i++) { d[i] = (int16_t)s[i]; }
    __m128i r; memcpy(&r, d, 16u); return r;
}
static inline __m128i _mm_cvtepu8_epi32(__m128i a) {
    uint8_t s[16]; int32_t d[4]; memcpy(s, &a, 16u);
    for (int i = 0; i < 4; i++) { d[i] = (int32_t)s[i]; }
    __m128i r; memcpy(&r, d, 16u); return r;
}
static inline __m128i _mm_cvtepu16_epi32(__m128i a) {
    uint16_t s[8]; int32_t d[4]; memcpy(s, &a, 16u);
    for (int i = 0; i < 4; i++) { d[i] = (int32_t)s[i]; }
    __m128i r; memcpy(&r, d, 16u); return r;
}
static inline __m128i _mm_cvtepi32_epi64(__m128i a) {
    int32_t s[4]; int64_t d[2]; memcpy(s, &a, 16u);
    d[0] = (int64_t)s[0]; d[1] = (int64_t)s[1];
    __m128i r; memcpy(&r, d, 16u); return r;
}
static inline __m128i _mm_cvtepu32_epi64(__m128i a) {
    uint32_t s[4]; uint64_t d[2]; memcpy(s, &a, 16u);
    d[0] = (uint64_t)s[0]; d[1] = (uint64_t)s[1];
    __m128i r; memcpy(&r, d, 16u); return r;
}

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_BUILTIN_SMMINTRIN_H */
