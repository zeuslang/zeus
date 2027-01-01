/* ZEUS bundled <immintrin.h> — Umbrella x86 SIMD header (SSE..SSE4.2 + AVX + AVX2 + FMA3 + BMI).
 * Hot 256-bit AVX2/FMA3 operations lower directly to native VEX/YMM SSA IR_V* instructions. */
#ifndef ZEUS_BUILTIN_IMMINTRIN_H
#define ZEUS_BUILTIN_IMMINTRIN_H

#include <nmmintrin.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef float     __m256   __attribute__((vector_size(32), aligned(32)));
typedef float     __m256_u __attribute__((vector_size(32), aligned(1)));
typedef double    __m256d   __attribute__((vector_size(32), aligned(32)));
typedef double    __m256d_u __attribute__((vector_size(32), aligned(1)));
typedef long long __m256i   __attribute__((vector_size(32), aligned(32)));
typedef long long __m256i_u __attribute__((vector_size(32), aligned(1)));

static inline unsigned int _tzcnt_u32(unsigned int a) {
    return a == 0u ? 32u : (unsigned int)__builtin_ctz(a);
}
static inline unsigned long long _tzcnt_u64(unsigned long long a) {
    return a == 0ull ? 64ull : (unsigned long long)__builtin_ctzll(a);
}
static inline unsigned int _lzcnt_u32(unsigned int a) {
    return a == 0u ? 32u : (unsigned int)__builtin_clz(a);
}
static inline unsigned long long _lzcnt_u64(unsigned long long a) {
    return a == 0ull ? 64ull : (unsigned long long)__builtin_clzll(a);
}
static inline void _mm256_zeroupper(void) {}

/* 128-bit FMA3 */
#define _mm_fmadd_ps(a, b, c)  _mm_add_ps(_mm_mul_ps((a), (b)), (c))
#define _mm_fmsub_ps(a, b, c)  _mm_sub_ps(_mm_mul_ps((a), (b)), (c))
#define _mm_fnmadd_ps(a, b, c) _mm_sub_ps((c), _mm_mul_ps((a), (b)))
#define _mm_fmadd_pd(a, b, c)  _mm_add_pd(_mm_mul_pd((a), (b)), (c))
#define _mm_fmsub_pd(a, b, c)  _mm_sub_pd(_mm_mul_pd((a), (b)), (c))
#define _mm_fnmadd_pd(a, b, c) _mm_sub_pd((c), _mm_mul_pd((a), (b)))

/* 256-bit zero-cost casts */
#define _mm256_castps_pd(a)    __builtin_zeus_vbitcast_v4f64((__m256)(a))
#define _mm256_castps_si256(a) __builtin_zeus_vbitcast_v4i64((__m256)(a))
#define _mm256_castpd_ps(a)    __builtin_zeus_vbitcast_v8f32((__m256d)(a))
#define _mm256_castpd_si256(a) __builtin_zeus_vbitcast_v4i64((__m256d)(a))
#define _mm256_castsi256_ps(a) __builtin_zeus_vbitcast_v8f32((__m256i)(a))
#define _mm256_castsi256_pd(a) __builtin_zeus_vbitcast_v4f64((__m256i)(a))

static inline __m128i _mm256_castsi256_si128(__m256i a) {
    __m128i r; memcpy(&r, &a, 16u); return r;
}
static inline __m128 _mm256_castps256_ps128(__m256 a) {
    __m128 r; memcpy(&r, &a, 16u); return r;
}
static inline __m128d _mm256_castpd256_pd128(__m256d a) {
    __m128d r; memcpy(&r, &a, 16u); return r;
}
static inline __m256i _mm256_castsi128_si256(__m128i a) {
    uint8_t b[32]; memset(b, 0, 32u); memcpy(b, &a, 16u);
    __m256i r; memcpy(&r, b, 32u); return r;
}
static inline __m128i _mm256_extracti128_si256(__m256i a, int imm8) {
    uint8_t b[32]; memcpy(b, &a, 32u);
    __m128i r; memcpy(&r, b + ((imm8 & 1) * 16), 16u); return r;
}
static inline __m128 _mm256_extractf128_ps(__m256 a, int imm8) {
    uint8_t b[32]; memcpy(b, &a, 32u);
    __m128 r; memcpy(&r, b + ((imm8 & 1) * 16), 16u); return r;
}
static inline __m128d _mm256_extractf128_pd(__m256d a, int imm8) {
    uint8_t b[32]; memcpy(b, &a, 32u);
    __m128d r; memcpy(&r, b + ((imm8 & 1) * 16), 16u); return r;
}
static inline __m256i _mm256_inserti128_si256(__m256i a, __m128i v, int imm8) {
    uint8_t b[32]; memcpy(b, &a, 32u);
    memcpy(b + ((imm8 & 1) * 16), &v, 16u);
    __m256i r; memcpy(&r, b, 32u); return r;
}
static inline __m256i _mm256_set_m128i(__m128i hi, __m128i lo) {
    uint8_t b[32]; memcpy(b, &lo, 16u); memcpy(b + 16, &hi, 16u);
    __m256i r; memcpy(&r, b, 32u); return r;
}

/* 256-bit loads, stores & splats (direct native VEX YMM IR_V*) */
#define _mm256_load_si256(p)     __builtin_zeus_vload_v4i64((const void *)(p))
#define _mm256_loadu_si256(p)    __builtin_zeus_vload_v4i64((const void *)(p))
#define _mm256_lddqu_si256(p)    __builtin_zeus_vload_v4i64((const void *)(p))
#define _mm256_store_si256(p,v)  __builtin_zeus_vstore((void *)(p), (__m256i)(v))
#define _mm256_storeu_si256(p,v) __builtin_zeus_vstore((void *)(p), (__m256i)(v))
#define _mm256_load_ps(p)        __builtin_zeus_vload_v8f32((const float *)(p))
#define _mm256_loadu_ps(p)       __builtin_zeus_vload_v8f32((const float *)(p))
#define _mm256_store_ps(p, v)    __builtin_zeus_vstore((float *)(p), (__m256)(v))
#define _mm256_storeu_ps(p, v)   __builtin_zeus_vstore((float *)(p), (__m256)(v))
#define _mm256_load_pd(p)        __builtin_zeus_vload_v4f64((const double *)(p))
#define _mm256_loadu_pd(p)       __builtin_zeus_vload_v4f64((const double *)(p))
#define _mm256_store_pd(p, v)    __builtin_zeus_vstore((double *)(p), (__m256d)(v))
#define _mm256_storeu_pd(p, v)   __builtin_zeus_vstore((double *)(p), (__m256d)(v))

#define _mm256_setzero_si256() __builtin_zeus_vsplat_v4i64(0LL)
#define _mm256_setzero_ps()    __builtin_zeus_vsplat_v8f32(0.0f)
#define _mm256_setzero_pd()    __builtin_zeus_vsplat_v4f64(0.0)
#define _mm256_set1_ps(x)      __builtin_zeus_vsplat_v8f32((float)(x))
#define _mm256_set1_pd(x)      __builtin_zeus_vsplat_v4f64((double)(x))
#define _mm256_set1_epi8(x)    __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vsplat_v32i8((signed char)(x)))
#define _mm256_set1_epi16(x)   __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vsplat_v16i16((short)(x)))
#define _mm256_set1_epi32(x)   __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vsplat_v8i32((int)(x)))
#define _mm256_set1_epi64x(x)  __builtin_zeus_vsplat_v4i64((long long)(x))

static inline __m256i _mm256_set_epi64x(long long e3, long long e2, long long e1, long long e0) {
    long long a[4] = { e0, e1, e2, e3 }; __m256i r; memcpy(&r, a, 32u); return r;
}
static inline __m256i _mm256_setr_epi64x(long long e0, long long e1, long long e2, long long e3) {
    return _mm256_set_epi64x(e3, e2, e1, e0);
}
static inline __m256i _mm256_set_epi32(int e7, int e6, int e5, int e4,
                                       int e3, int e2, int e1, int e0) {
    int a[8] = { e0, e1, e2, e3, e4, e5, e6, e7 }; __m256i r; memcpy(&r, a, 32u); return r;
}
static inline __m256i _mm256_setr_epi32(int e0, int e1, int e2, int e3,
                                        int e4, int e5, int e6, int e7) {
    return _mm256_set_epi32(e7, e6, e5, e4, e3, e2, e1, e0);
}
static inline __m256i _mm256_set_epi8(
    char e31, char e30, char e29, char e28, char e27, char e26, char e25, char e24,
    char e23, char e22, char e21, char e20, char e19, char e18, char e17, char e16,
    char e15, char e14, char e13, char e12, char e11, char e10, char e9,  char e8,
    char e7,  char e6,  char e5,  char e4,  char e3,  char e2,  char e1,  char e0) {
    char a[32] = {
        e0, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12, e13, e14, e15,
        e16, e17, e18, e19, e20, e21, e22, e23, e24, e25, e26, e27, e28, e29, e30, e31
    };
    __m256i r; memcpy(&r, a, 32u); return r;
}
static inline __m256i _mm256_setr_epi8(
    char e0,  char e1,  char e2,  char e3,  char e4,  char e5,  char e6,  char e7,
    char e8,  char e9,  char e10, char e11, char e12, char e13, char e14, char e15,
    char e16, char e17, char e18, char e19, char e20, char e21, char e22, char e23,
    char e24, char e25, char e26, char e27, char e28, char e29, char e30, char e31) {
    return _mm256_set_epi8(
        e31, e30, e29, e28, e27, e26, e25, e24, e23, e22, e21, e20, e19, e18, e17, e16,
        e15, e14, e13, e12, e11, e10, e9, e8, e7, e6, e5, e4, e3, e2, e1, e0);
}
static inline __m256 _mm256_set_ps(float e7, float e6, float e5, float e4,
                                   float e3, float e2, float e1, float e0) {
    float a[8] = { e0, e1, e2, e3, e4, e5, e6, e7 }; __m256 r; memcpy(&r, a, 32u); return r;
}
static inline __m256 _mm256_setr_ps(float e0, float e1, float e2, float e3,
                                    float e4, float e5, float e6, float e7) {
    return _mm256_set_ps(e7, e6, e5, e4, e3, e2, e1, e0);
}
static inline __m256d _mm256_set_pd(double e3, double e2, double e1, double e0) {
    double a[4] = { e0, e1, e2, e3 }; __m256d r; memcpy(&r, a, 32u); return r;
}
static inline __m256d _mm256_setr_pd(double e0, double e1, double e2, double e3) {
    return _mm256_set_pd(e3, e2, e1, e0);
}

/* 256-bit Bitwise, Arithmetic, Min/Max, Compare, Blend, Movemask, Shuffle, Shifts */
#define _mm256_and_si256(a, b)    __builtin_zeus_vand((__m256i)(a), (__m256i)(b))
#define _mm256_andnot_si256(a, b) __builtin_zeus_vandnot((__m256i)(a), (__m256i)(b))
#define _mm256_or_si256(a, b)     __builtin_zeus_vor((__m256i)(a), (__m256i)(b))
#define _mm256_xor_si256(a, b)    __builtin_zeus_vxor((__m256i)(a), (__m256i)(b))

#define _mm256_add_epi8(a, b)  __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vadd(__builtin_zeus_vbitcast_v32i8((__m256i)(a)), __builtin_zeus_vbitcast_v32i8((__m256i)(b))))
#define _mm256_add_epi16(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vadd(__builtin_zeus_vbitcast_v16i16((__m256i)(a)), __builtin_zeus_vbitcast_v16i16((__m256i)(b))))
#define _mm256_add_epi32(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vadd(__builtin_zeus_vbitcast_v8i32((__m256i)(a)), __builtin_zeus_vbitcast_v8i32((__m256i)(b))))
#define _mm256_add_epi64(a, b) __builtin_zeus_vadd((__m256i)(a), (__m256i)(b))

#define _mm256_sub_epi8(a, b)  __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vsub(__builtin_zeus_vbitcast_v32i8((__m256i)(a)), __builtin_zeus_vbitcast_v32i8((__m256i)(b))))
#define _mm256_sub_epi16(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vsub(__builtin_zeus_vbitcast_v16i16((__m256i)(a)), __builtin_zeus_vbitcast_v16i16((__m256i)(b))))
#define _mm256_sub_epi32(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vsub(__builtin_zeus_vbitcast_v8i32((__m256i)(a)), __builtin_zeus_vbitcast_v8i32((__m256i)(b))))
#define _mm256_sub_epi64(a, b) __builtin_zeus_vsub((__m256i)(a), (__m256i)(b))

#define _mm256_mullo_epi16(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmul(__builtin_zeus_vbitcast_v16i16((__m256i)(a)), __builtin_zeus_vbitcast_v16i16((__m256i)(b))))
#define _mm256_mullo_epi32(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmul(__builtin_zeus_vbitcast_v8i32((__m256i)(a)), __builtin_zeus_vbitcast_v8i32((__m256i)(b))))

#define _mm256_add_ps(a, b) __builtin_zeus_vadd((__m256)(a), (__m256)(b))
#define _mm256_sub_ps(a, b) __builtin_zeus_vsub((__m256)(a), (__m256)(b))
#define _mm256_mul_ps(a, b) __builtin_zeus_vmul((__m256)(a), (__m256)(b))
#define _mm256_div_ps(a, b) __builtin_zeus_vfdiv((__m256)(a), (__m256)(b))
#define _mm256_add_pd(a, b) __builtin_zeus_vadd((__m256d)(a), (__m256d)(b))
#define _mm256_sub_pd(a, b) __builtin_zeus_vsub((__m256d)(a), (__m256d)(b))
#define _mm256_mul_pd(a, b) __builtin_zeus_vmul((__m256d)(a), (__m256d)(b))
#define _mm256_div_pd(a, b) __builtin_zeus_vfdiv((__m256d)(a), (__m256d)(b))
#define _mm256_fmadd_ps(a, b, c)  _mm256_add_ps(_mm256_mul_ps((a), (b)), (c))
#define _mm256_fmsub_ps(a, b, c)  _mm256_sub_ps(_mm256_mul_ps((a), (b)), (c))
#define _mm256_fnmadd_ps(a, b, c) _mm256_sub_ps((c), _mm256_mul_ps((a), (b)))
#define _mm256_fmadd_pd(a, b, c)  _mm256_add_pd(_mm256_mul_pd((a), (b)), (c))
#define _mm256_fmsub_pd(a, b, c)  _mm256_sub_pd(_mm256_mul_pd((a), (b)), (c))
#define _mm256_fnmadd_pd(a, b, c) _mm256_sub_pd((c), _mm256_mul_pd((a), (b)))

#define _mm256_min_epi8(a, b)  __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v32i8((__m256i)(a)), __builtin_zeus_vbitcast_v32i8((__m256i)(b))))
#define _mm256_max_epi8(a, b)  __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v32i8((__m256i)(a)), __builtin_zeus_vbitcast_v32i8((__m256i)(b))))
#define _mm256_min_epu8(a, b)  __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v32u8((__m256i)(a)), __builtin_zeus_vbitcast_v32u8((__m256i)(b))))
#define _mm256_max_epu8(a, b)  __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v32u8((__m256i)(a)), __builtin_zeus_vbitcast_v32u8((__m256i)(b))))
#define _mm256_min_epi16(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v16i16((__m256i)(a)), __builtin_zeus_vbitcast_v16i16((__m256i)(b))))
#define _mm256_max_epi16(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v16i16((__m256i)(a)), __builtin_zeus_vbitcast_v16i16((__m256i)(b))))
#define _mm256_min_epu16(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v16u16((__m256i)(a)), __builtin_zeus_vbitcast_v16u16((__m256i)(b))))
#define _mm256_max_epu16(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v16u16((__m256i)(a)), __builtin_zeus_vbitcast_v16u16((__m256i)(b))))
#define _mm256_min_epi32(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v8i32((__m256i)(a)), __builtin_zeus_vbitcast_v8i32((__m256i)(b))))
#define _mm256_max_epi32(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v8i32((__m256i)(a)), __builtin_zeus_vbitcast_v8i32((__m256i)(b))))
#define _mm256_min_epu32(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v8u32((__m256i)(a)), __builtin_zeus_vbitcast_v8u32((__m256i)(b))))
#define _mm256_max_epu32(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v8u32((__m256i)(a)), __builtin_zeus_vbitcast_v8u32((__m256i)(b))))

#define _mm256_cmpeq_epi8(a, b)  __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v32i8((__m256i)(a)), __builtin_zeus_vbitcast_v32i8((__m256i)(b)), 0))
#define _mm256_cmpeq_epi16(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v16i16((__m256i)(a)), __builtin_zeus_vbitcast_v16i16((__m256i)(b)), 0))
#define _mm256_cmpeq_epi32(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v8i32((__m256i)(a)), __builtin_zeus_vbitcast_v8i32((__m256i)(b)), 0))
#define _mm256_cmpeq_epi64(a, b) __builtin_zeus_vcmp((__m256i)(a), (__m256i)(b), 0)
#define _mm256_cmpgt_epi8(a, b)  __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v32i8((__m256i)(a)), __builtin_zeus_vbitcast_v32i8((__m256i)(b)), 4))
#define _mm256_cmpgt_epi16(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v16i16((__m256i)(a)), __builtin_zeus_vbitcast_v16i16((__m256i)(b)), 4))
#define _mm256_cmpgt_epi32(a, b) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v8i32((__m256i)(a)), __builtin_zeus_vbitcast_v8i32((__m256i)(b)), 4))
#define _mm256_cmpgt_epi64(a, b) __builtin_zeus_vcmp((__m256i)(a), (__m256i)(b), 4)

#define _mm256_movemask_epi8(a) __builtin_zeus_vmovmask(__builtin_zeus_vbitcast_v32i8((__m256i)(a)))
#define _mm256_movemask_ps(a)   __builtin_zeus_vmovmask(__builtin_zeus_vbitcast_v8i32((__m256)(a)))
#define _mm256_movemask_pd(a)   __builtin_zeus_vmovmask(__builtin_zeus_vbitcast_v4i64((__m256d)(a)))

#define _mm256_blendv_epi8(a, b, m) \
    __builtin_zeus_vselect( \
        __builtin_zeus_vcmp(__builtin_zeus_vsplat_v32i8(0), __builtin_zeus_vbitcast_v32i8((__m256i)(m)), 4), \
        (__m256i)(b), (__m256i)(a))

#define _mm256_shuffle_epi8(a, b) \
    __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vshuffle( \
        __builtin_zeus_vbitcast_v32u8((__m256i)(a)), \
        __builtin_zeus_vbitcast_v32u8((__m256i)(b)), 1))

#define _mm256_alignr_epi8(a, b, n) \
    __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vext( \
        __builtin_zeus_vbitcast_v32u8((__m256i)(b)), \
        __builtin_zeus_vbitcast_v32u8((__m256i)(a)), (n)))

#define _mm256_slli_epi16(a, n) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v16i16((__m256i)(a)), (n), 0))
#define _mm256_slli_epi32(a, n) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v8i32((__m256i)(a)), (n), 0))
#define _mm256_slli_epi64(a, n) __builtin_zeus_vshift((__m256i)(a), (n), 0)
#define _mm256_srli_epi16(a, n) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v16i16((__m256i)(a)), (n), 1))
#define _mm256_srli_epi32(a, n) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v8i32((__m256i)(a)), (n), 1))
#define _mm256_srli_epi64(a, n) __builtin_zeus_vshift((__m256i)(a), (n), 1)
#define _mm256_srai_epi16(a, n) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v16i16((__m256i)(a)), (n), 2))
#define _mm256_srai_epi32(a, n) __builtin_zeus_vbitcast_v4i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v8i32((__m256i)(a)), (n), 2))

/* 256-bit lane-wise multiply-add, mul_epu32, shuffle_epi32, unpack, pack */
static inline __m256i _mm256_maddubs_epi16(__m256i a, __m256i b) {
    uint8_t x[32]; int8_t y[32]; int16_t z[16];
    memcpy(x, &a, 32u); memcpy(y, &b, 32u);
    for (int i = 0; i < 16; i++) {
        int32_t s = (int32_t)x[2 * i] * (int32_t)y[2 * i] +
                    (int32_t)x[2 * i + 1] * (int32_t)y[2 * i + 1];
        z[i] = s < -32768 ? (int16_t)-32768 : (s > 32767 ? (int16_t)32767 : (int16_t)s);
    }
    __m256i r; memcpy(&r, z, 32u); return r;
}
static inline __m256i _mm256_madd_epi16(__m256i a, __m256i b) {
    int16_t x[16], y[16]; int32_t z[8];
    memcpy(x, &a, 32u); memcpy(y, &b, 32u);
    for (int i = 0; i < 8; i++) {
        z[i] = (int32_t)((uint32_t)((int32_t)x[2 * i] * (int32_t)y[2 * i]) +
                         (uint32_t)((int32_t)x[2 * i + 1] * (int32_t)y[2 * i + 1]));
    }
    __m256i r; memcpy(&r, z, 32u); return r;
}
static inline __m256i _mm256_mul_epu32(__m256i a, __m256i b) {
    uint32_t x[8], y[8]; uint64_t z[4];
    memcpy(x, &a, 32u); memcpy(y, &b, 32u);
    z[0] = (uint64_t)x[0] * (uint64_t)y[0];
    z[1] = (uint64_t)x[2] * (uint64_t)y[2];
    z[2] = (uint64_t)x[4] * (uint64_t)y[4];
    z[3] = (uint64_t)x[6] * (uint64_t)y[6];
    __m256i r; memcpy(&r, z, 32u); return r;
}
static inline __m256i _mm256_shuffle_epi32(__m256i a, int imm8) {
    uint32_t x[8], z[8]; memcpy(x, &a, 32u);
    for (int lane = 0; lane < 2; lane++) {
        int base = lane * 4;
        z[base + 0] = x[base + (imm8 & 3)];
        z[base + 1] = x[base + ((imm8 >> 2) & 3)];
        z[base + 2] = x[base + ((imm8 >> 4) & 3)];
        z[base + 3] = x[base + ((imm8 >> 6) & 3)];
    }
    __m256i r; memcpy(&r, z, 32u); return r;
}
static inline __m256i _mm256_permute4x64_epi64(__m256i a, int imm8) {
    uint64_t x[4], z[4]; memcpy(x, &a, 32u);
    z[0] = x[imm8 & 3];
    z[1] = x[(imm8 >> 2) & 3];
    z[2] = x[(imm8 >> 4) & 3];
    z[3] = x[(imm8 >> 6) & 3];
    __m256i r; memcpy(&r, z, 32u); return r;
}
static inline __m256i _mm256_permute2x128_si256(__m256i a, __m256i b, int imm8) {
    uint8_t x[32], y[32], z[32]; memcpy(x, &a, 32u); memcpy(y, &b, 32u);
    for (int half = 0; half < 2; half++) {
        int sel = (imm8 >> (half * 4)) & 0xf;
        uint8_t *dst = z + half * 16;
        if ((sel & 8) != 0) { memset(dst, 0, 16u); }
        else if ((sel & 3) == 0) { memcpy(dst, x, 16u); }
        else if ((sel & 3) == 1) { memcpy(dst, x + 16, 16u); }
        else if ((sel & 3) == 2) { memcpy(dst, y, 16u); }
        else { memcpy(dst, y + 16, 16u); }
    }
    __m256i r; memcpy(&r, z, 32u); return r;
}
static inline __m256i _mm256_unpacklo_epi8(__m256i a, __m256i b) {
    uint8_t x[32], y[32], z[32]; memcpy(x, &a, 32u); memcpy(y, &b, 32u);
    for (int lane = 0; lane < 2; lane++) {
        for (int i = 0; i < 8; i++) {
            z[lane * 16 + 2 * i]     = x[lane * 16 + i];
            z[lane * 16 + 2 * i + 1] = y[lane * 16 + i];
        }
    }
    __m256i r; memcpy(&r, z, 32u); return r;
}
static inline __m256i _mm256_unpackhi_epi8(__m256i a, __m256i b) {
    uint8_t x[32], y[32], z[32]; memcpy(x, &a, 32u); memcpy(y, &b, 32u);
    for (int lane = 0; lane < 2; lane++) {
        for (int i = 0; i < 8; i++) {
            z[lane * 16 + 2 * i]     = x[lane * 16 + 8 + i];
            z[lane * 16 + 2 * i + 1] = y[lane * 16 + 8 + i];
        }
    }
    __m256i r; memcpy(&r, z, 32u); return r;
}

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_BUILTIN_IMMINTRIN_H */
