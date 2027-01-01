/* ZEUS bundled <emmintrin.h> — SSE2 (128-bit integer & double-precision FP) intrinsics.
 * Strict ISO C11; hot operations lower directly to native SSE2 SSA IR_V* instructions. */
#ifndef ZEUS_BUILTIN_EMMINTRIN_H
#define ZEUS_BUILTIN_EMMINTRIN_H

#include <xmmintrin.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef double    __m128d   __attribute__((vector_size(16), aligned(16)));
typedef double    __m128d_u __attribute__((vector_size(16), aligned(1)));
typedef long long __m128i   __attribute__((vector_size(16), aligned(16)));
typedef long long __m128i_u __attribute__((vector_size(16), aligned(1)));

#ifndef _ZEUS_MM_PAUSE_DEFINED
#define _ZEUS_MM_PAUSE_DEFINED
static inline void _mm_pause(void) {
#if defined(__aarch64__) || defined(_M_ARM64)
    __asm__ __volatile__("yield" ::: "memory");
#elif defined(__x86_64__) || defined(_M_AMD64) || defined(_M_X64)
    __asm__ __volatile__("pause" ::: "memory");
#else
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
#endif
}
#endif

static inline void _mm_lfence(void) { __atomic_thread_fence(__ATOMIC_ACQUIRE); }
static inline void _mm_mfence(void) { __atomic_thread_fence(__ATOMIC_SEQ_CST); }

/* Casts (zero-cost IR_VBITCAST) */
#define _mm_castps_pd(a)    __builtin_zeus_vbitcast_v2f64((__m128)(a))
#define _mm_castps_si128(a) __builtin_zeus_vbitcast_v2i64((__m128)(a))
#define _mm_castpd_ps(a)    __builtin_zeus_vbitcast_v4f32((__m128d)(a))
#define _mm_castpd_si128(a) __builtin_zeus_vbitcast_v2i64((__m128d)(a))
#define _mm_castsi128_ps(a) __builtin_zeus_vbitcast_v4f32((__m128i)(a))
#define _mm_castsi128_pd(a) __builtin_zeus_vbitcast_v2f64((__m128i)(a))

/* 128-bit integer & double loads/stores */
#define _mm_load_si128(p)     __builtin_zeus_vload_v2i64((const void *)(p))
#define _mm_loadu_si128(p)    __builtin_zeus_vload_v2i64((const void *)(p))
#define _mm_store_si128(p, v) __builtin_zeus_vstore((void *)(p), (__m128i)(v))
#define _mm_storeu_si128(p,v) __builtin_zeus_vstore((void *)(p), (__m128i)(v))
#define _mm_load_pd(p)        __builtin_zeus_vload_v2f64((const double *)(p))
#define _mm_loadu_pd(p)       __builtin_zeus_vload_v2f64((const double *)(p))
#define _mm_store_pd(p, v)    __builtin_zeus_vstore((double *)(p), (__m128d)(v))
#define _mm_storeu_pd(p, v)   __builtin_zeus_vstore((double *)(p), (__m128d)(v))

static inline __m128i _mm_loadl_epi64(const __m128i *p) {
    uint64_t lo = 0u, v[2];
    memcpy(&lo, p, 8u);
    v[0] = lo; v[1] = 0u;
    __m128i r; memcpy(&r, v, 16u); return r;
}
static inline void _mm_storel_epi64(__m128i *p, __m128i a) {
    uint64_t v[2];
    memcpy(v, &a, 16u);
    memcpy(p, &v[0], 8u);
}

/* Set / splat / scalar-vector conversions */
#define _mm_setzero_si128() __builtin_zeus_vsplat_v2i64(0LL)
#define _mm_setzero_pd()    __builtin_zeus_vsplat_v2f64(0.0)
#define _mm_set1_pd(x)      __builtin_zeus_vsplat_v2f64((double)(x))
#define _mm_set1_epi8(x)    __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vsplat_v16i8((signed char)(x)))
#define _mm_set1_epi16(x)   __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vsplat_v8i16((short)(x)))
#define _mm_set1_epi32(x)   __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vsplat_v4i32((int)(x)))
#define _mm_set1_epi64x(x)  __builtin_zeus_vsplat_v2i64((long long)(x))

static inline __m128d _mm_set_pd(double e1, double e0) {
    double a[2] = { e0, e1 }; __m128d r; memcpy(&r, a, 16u); return r;
}
static inline __m128d _mm_setr_pd(double e0, double e1) { return _mm_set_pd(e1, e0); }
static inline __m128d _mm_set_sd(double w) { return _mm_set_pd(0.0, w); }
static inline double _mm_cvtsd_f64(__m128d a) { double v[2]; memcpy(v, &a, 16u); return v[0]; }

static inline __m128i _mm_set_epi64x(long long e1, long long e0) {
    long long a[2] = { e0, e1 }; __m128i r; memcpy(&r, a, 16u); return r;
}
static inline __m128i _mm_set_epi32(int e3, int e2, int e1, int e0) {
    int a[4] = { e0, e1, e2, e3 }; __m128i r; memcpy(&r, a, 16u); return r;
}
static inline __m128i _mm_setr_epi32(int e0, int e1, int e2, int e3) {
    return _mm_set_epi32(e3, e2, e1, e0);
}
static inline __m128i _mm_set_epi16(short e7, short e6, short e5, short e4,
                                    short e3, short e2, short e1, short e0) {
    short a[8] = { e0, e1, e2, e3, e4, e5, e6, e7 };
    __m128i r; memcpy(&r, a, 16u); return r;
}
static inline __m128i _mm_setr_epi16(short e0, short e1, short e2, short e3,
                                     short e4, short e5, short e6, short e7) {
    return _mm_set_epi16(e7, e6, e5, e4, e3, e2, e1, e0);
}
static inline __m128i _mm_set_epi8(char e15, char e14, char e13, char e12,
                                   char e11, char e10, char e9,  char e8,
                                   char e7,  char e6,  char e5,  char e4,
                                   char e3,  char e2,  char e1,  char e0) {
    char a[16] = { e0, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12, e13, e14, e15 };
    __m128i r; memcpy(&r, a, 16u); return r;
}
static inline __m128i _mm_setr_epi8(char e0,  char e1,  char e2,  char e3,
                                    char e4,  char e5,  char e6,  char e7,
                                    char e8,  char e9,  char e10, char e11,
                                    char e12, char e13, char e14, char e15) {
    return _mm_set_epi8(e15, e14, e13, e12, e11, e10, e9, e8, e7, e6, e5, e4, e3, e2, e1, e0);
}

static inline __m128i _mm_cvtsi32_si128(int a) { return _mm_set_epi32(0, 0, 0, a); }
static inline int _mm_cvtsi128_si32(__m128i a) { int v[4]; memcpy(v, &a, 16u); return v[0]; }
static inline __m128i _mm_cvtsi64_si128(long long a) { return _mm_set_epi64x(0LL, a); }
static inline long long _mm_cvtsi128_si64(__m128i a) { long long v[2]; memcpy(v, &a, 16u); return v[0]; }

/* Bitwise 128-bit integer & double (direct native IR_V*) */
#define _mm_and_si128(a, b)    __builtin_zeus_vand((__m128i)(a), (__m128i)(b))
#define _mm_andnot_si128(a, b) __builtin_zeus_vandnot((__m128i)(a), (__m128i)(b))
#define _mm_or_si128(a, b)     __builtin_zeus_vor((__m128i)(a), (__m128i)(b))
#define _mm_xor_si128(a, b)    __builtin_zeus_vxor((__m128i)(a), (__m128i)(b))

#define _mm_and_pd(a, b)    _mm_castsi128_pd(_mm_and_si128(_mm_castpd_si128(a), _mm_castpd_si128(b)))
#define _mm_andnot_pd(a, b) _mm_castsi128_pd(_mm_andnot_si128(_mm_castpd_si128(a), _mm_castpd_si128(b)))
#define _mm_or_pd(a, b)     _mm_castsi128_pd(_mm_or_si128(_mm_castpd_si128(a), _mm_castpd_si128(b)))
#define _mm_xor_pd(a, b)    _mm_castsi128_pd(_mm_xor_si128(_mm_castpd_si128(a), _mm_castpd_si128(b)))

/* Integer & double arithmetic (direct native IR_V*) */
#define _mm_add_epi8(a, b)  __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vadd(__builtin_zeus_vbitcast_v16i8((__m128i)(a)), __builtin_zeus_vbitcast_v16i8((__m128i)(b))))
#define _mm_add_epi16(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vadd(__builtin_zeus_vbitcast_v8i16((__m128i)(a)), __builtin_zeus_vbitcast_v8i16((__m128i)(b))))
#define _mm_add_epi32(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vadd(__builtin_zeus_vbitcast_v4i32((__m128i)(a)), __builtin_zeus_vbitcast_v4i32((__m128i)(b))))
#define _mm_add_epi64(a, b) __builtin_zeus_vadd((__m128i)(a), (__m128i)(b))

#define _mm_sub_epi8(a, b)  __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vsub(__builtin_zeus_vbitcast_v16i8((__m128i)(a)), __builtin_zeus_vbitcast_v16i8((__m128i)(b))))
#define _mm_sub_epi16(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vsub(__builtin_zeus_vbitcast_v8i16((__m128i)(a)), __builtin_zeus_vbitcast_v8i16((__m128i)(b))))
#define _mm_sub_epi32(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vsub(__builtin_zeus_vbitcast_v4i32((__m128i)(a)), __builtin_zeus_vbitcast_v4i32((__m128i)(b))))
#define _mm_sub_epi64(a, b) __builtin_zeus_vsub((__m128i)(a), (__m128i)(b))

#define _mm_mullo_epi16(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmul(__builtin_zeus_vbitcast_v8i16((__m128i)(a)), __builtin_zeus_vbitcast_v8i16((__m128i)(b))))

#define _mm_add_pd(a, b) __builtin_zeus_vadd((__m128d)(a), (__m128d)(b))
#define _mm_sub_pd(a, b) __builtin_zeus_vsub((__m128d)(a), (__m128d)(b))
#define _mm_mul_pd(a, b) __builtin_zeus_vmul((__m128d)(a), (__m128d)(b))
#define _mm_div_pd(a, b) __builtin_zeus_vfdiv((__m128d)(a), (__m128d)(b))

#define _mm_min_epu8(a, b)  __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v16u8((__m128i)(a)), __builtin_zeus_vbitcast_v16u8((__m128i)(b))))
#define _mm_max_epu8(a, b)  __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v16u8((__m128i)(a)), __builtin_zeus_vbitcast_v16u8((__m128i)(b))))
#define _mm_min_epi16(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmin(__builtin_zeus_vbitcast_v8i16((__m128i)(a)), __builtin_zeus_vbitcast_v8i16((__m128i)(b))))
#define _mm_max_epi16(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vmax(__builtin_zeus_vbitcast_v8i16((__m128i)(a)), __builtin_zeus_vbitcast_v8i16((__m128i)(b))))

/* Comparisons & movemask (direct native IR_VCMP / IR_VMOVMASK -> pcmpeqb/pcmpgtb/pmovmskb) */
#define _mm_cmpeq_epi8(a, b)  __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v16i8((__m128i)(a)), __builtin_zeus_vbitcast_v16i8((__m128i)(b)), 0))
#define _mm_cmpeq_epi16(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v8i16((__m128i)(a)), __builtin_zeus_vbitcast_v8i16((__m128i)(b)), 0))
#define _mm_cmpeq_epi32(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v4i32((__m128i)(a)), __builtin_zeus_vbitcast_v4i32((__m128i)(b)), 0))
#define _mm_cmpgt_epi8(a, b)  __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v16i8((__m128i)(a)), __builtin_zeus_vbitcast_v16i8((__m128i)(b)), 4))
#define _mm_cmpgt_epi16(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v8i16((__m128i)(a)), __builtin_zeus_vbitcast_v8i16((__m128i)(b)), 4))
#define _mm_cmpgt_epi32(a, b) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vcmp(__builtin_zeus_vbitcast_v4i32((__m128i)(a)), __builtin_zeus_vbitcast_v4i32((__m128i)(b)), 4))
#define _mm_cmplt_epi8(a, b)  _mm_cmpgt_epi8((b), (a))
#define _mm_cmplt_epi16(a, b) _mm_cmpgt_epi16((b), (a))
#define _mm_cmplt_epi32(a, b) _mm_cmpgt_epi32((b), (a))

#define _mm_cmpeq_pd(a, b)  __builtin_zeus_vbitcast_v2f64(__builtin_zeus_vcmp((__m128d)(a), (__m128d)(b), 0))
#define _mm_cmpneq_pd(a, b) __builtin_zeus_vbitcast_v2f64(__builtin_zeus_vcmp((__m128d)(a), (__m128d)(b), 1))
#define _mm_cmplt_pd(a, b)  __builtin_zeus_vbitcast_v2f64(__builtin_zeus_vcmp((__m128d)(a), (__m128d)(b), 2))
#define _mm_cmple_pd(a, b)  __builtin_zeus_vbitcast_v2f64(__builtin_zeus_vcmp((__m128d)(a), (__m128d)(b), 3))
#define _mm_cmpgt_pd(a, b)  __builtin_zeus_vbitcast_v2f64(__builtin_zeus_vcmp((__m128d)(a), (__m128d)(b), 4))
#define _mm_cmpge_pd(a, b)  __builtin_zeus_vbitcast_v2f64(__builtin_zeus_vcmp((__m128d)(a), (__m128d)(b), 5))

#define _mm_movemask_epi8(a) __builtin_zeus_vmovmask(__builtin_zeus_vbitcast_v16i8((__m128i)(a)))
#define _mm_movemask_pd(a)   __builtin_zeus_vmovmask(__builtin_zeus_vbitcast_v2i64((__m128d)(a)))

/* Immediate lane shifts (direct native IR_VSHIFT -> psll, psrl, psra) */
#define _mm_slli_epi16(a, n) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v8i16((__m128i)(a)), (n), 0))
#define _mm_slli_epi32(a, n) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v4i32((__m128i)(a)), (n), 0))
#define _mm_slli_epi64(a, n) __builtin_zeus_vshift((__m128i)(a), (n), 0)
#define _mm_srli_epi16(a, n) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v8i16((__m128i)(a)), (n), 1))
#define _mm_srli_epi32(a, n) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v4i32((__m128i)(a)), (n), 1))
#define _mm_srli_epi64(a, n) __builtin_zeus_vshift((__m128i)(a), (n), 1)
#define _mm_srai_epi16(a, n) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v8i16((__m128i)(a)), (n), 2))
#define _mm_srai_epi32(a, n) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vshift(__builtin_zeus_vbitcast_v4i32((__m128i)(a)), (n), 2))

/* Byte shifts, saturating ops, widening muls, packs, unpacks, shuffles */
static inline __m128i _mm_slli_si128(__m128i a, int imm8) {
    uint8_t s[16], d[16]; memcpy(s, &a, 16u); memset(d, 0, 16u);
    int sh = imm8 & 255;
    if (sh < 16) {
        for (int i = sh; i < 16; i++) { d[i] = s[i - sh]; }
    }
    __m128i r; memcpy(&r, d, 16u); return r;
}
static inline __m128i _mm_srli_si128(__m128i a, int imm8) {
    uint8_t s[16], d[16]; memcpy(s, &a, 16u); memset(d, 0, 16u);
    int sh = imm8 & 255;
    if (sh < 16) {
        for (int i = 0; i < 16 - sh; i++) { d[i] = s[i + sh]; }
    }
    __m128i r; memcpy(&r, d, 16u); return r;
}
#define _mm_bslli_si128(a, n) _mm_slli_si128((a), (n))
#define _mm_bsrli_si128(a, n) _mm_srli_si128((a), (n))

static inline __m128i _mm_adds_epu8(__m128i a, __m128i b) {
    uint8_t x[16], y[16], z[16]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 16; i++) { unsigned s = (unsigned)x[i] + (unsigned)y[i]; z[i] = s > 255u ? 255u : (uint8_t)s; }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_subs_epu8(__m128i a, __m128i b) {
    uint8_t x[16], y[16], z[16]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 16; i++) { z[i] = x[i] > y[i] ? (uint8_t)(x[i] - y[i]) : 0u; }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_adds_epi16(__m128i a, __m128i b) {
    int16_t x[8], y[8], z[8]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 8; i++) {
        int32_t s = (int32_t)x[i] + (int32_t)y[i];
        z[i] = s < -32768 ? (int16_t)-32768 : (s > 32767 ? (int16_t)32767 : (int16_t)s);
    }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_subs_epi16(__m128i a, __m128i b) {
    int16_t x[8], y[8], z[8]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 8; i++) {
        int32_t s = (int32_t)x[i] - (int32_t)y[i];
        z[i] = s < -32768 ? (int16_t)-32768 : (s > 32767 ? (int16_t)32767 : (int16_t)s);
    }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_avg_epu8(__m128i a, __m128i b) {
    uint8_t x[16], y[16], z[16]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 16; i++) { z[i] = (uint8_t)(((unsigned)x[i] + (unsigned)y[i] + 1u) >> 1); }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_mulhi_epi16(__m128i a, __m128i b) {
    int16_t x[8], y[8], z[8]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 8; i++) { z[i] = (int16_t)(((int32_t)x[i] * (int32_t)y[i]) >> 16); }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_mulhi_epu16(__m128i a, __m128i b) {
    uint16_t x[8], y[8], z[8]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 8; i++) { z[i] = (uint16_t)(((uint32_t)x[i] * (uint32_t)y[i]) >> 16); }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_mul_epu32(__m128i a, __m128i b) {
    uint32_t x[4], y[4]; uint64_t z[2]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = (uint64_t)x[0] * (uint64_t)y[0];
    z[1] = (uint64_t)x[2] * (uint64_t)y[2];
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_madd_epi16(__m128i a, __m128i b) {
    int16_t x[8], y[8]; int32_t z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 4; i++) {
        z[i] = (int32_t)((uint32_t)((int32_t)x[2 * i] * (int32_t)y[2 * i]) +
                         (uint32_t)((int32_t)x[2 * i + 1] * (int32_t)y[2 * i + 1]));
    }
    __m128i r; memcpy(&r, z, 16u); return r;
}

static inline __m128i _mm_packs_epi32(__m128i a, __m128i b) {
    int32_t x[4], y[4]; int16_t z[8]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 4; i++) {
        z[i]     = x[i] < -32768 ? (int16_t)-32768 : (x[i] > 32767 ? (int16_t)32767 : (int16_t)x[i]);
        z[i + 4] = y[i] < -32768 ? (int16_t)-32768 : (y[i] > 32767 ? (int16_t)32767 : (int16_t)y[i]);
    }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_packs_epi16(__m128i a, __m128i b) {
    int16_t x[8], y[8]; int8_t z[16]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 8; i++) {
        z[i]     = x[i] < -128 ? (int8_t)-128 : (x[i] > 127 ? (int8_t)127 : (int8_t)x[i]);
        z[i + 8] = y[i] < -128 ? (int8_t)-128 : (y[i] > 127 ? (int8_t)127 : (int8_t)y[i]);
    }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_packus_epi16(__m128i a, __m128i b) {
    int16_t x[8], y[8]; uint8_t z[16]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 8; i++) {
        z[i]     = x[i] < 0 ? 0u : (x[i] > 255 ? 255u : (uint8_t)x[i]);
        z[i + 8] = y[i] < 0 ? 0u : (y[i] > 255 ? 255u : (uint8_t)y[i]);
    }
    __m128i r; memcpy(&r, z, 16u); return r;
}

static inline __m128i _mm_unpacklo_epi8(__m128i a, __m128i b) {
    uint8_t x[16], y[16], z[16]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 8; i++) { z[2 * i] = x[i]; z[2 * i + 1] = y[i]; }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_unpackhi_epi8(__m128i a, __m128i b) {
    uint8_t x[16], y[16], z[16]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 8; i++) { z[2 * i] = x[i + 8]; z[2 * i + 1] = y[i + 8]; }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_unpacklo_epi16(__m128i a, __m128i b) {
    uint16_t x[8], y[8], z[8]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 4; i++) { z[2 * i] = x[i]; z[2 * i + 1] = y[i]; }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_unpackhi_epi16(__m128i a, __m128i b) {
    uint16_t x[8], y[8], z[8]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 4; i++) { z[2 * i] = x[i + 4]; z[2 * i + 1] = y[i + 4]; }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_unpacklo_epi32(__m128i a, __m128i b) {
    uint32_t x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[0]; z[1] = y[0]; z[2] = x[1]; z[3] = y[1];
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_unpackhi_epi32(__m128i a, __m128i b) {
    uint32_t x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[2]; z[1] = y[2]; z[2] = x[3]; z[3] = y[3];
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_unpacklo_epi64(__m128i a, __m128i b) {
    uint64_t x[2], y[2], z[2]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[0]; z[1] = y[0];
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_unpackhi_epi64(__m128i a, __m128i b) {
    uint64_t x[2], y[2], z[2]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[1]; z[1] = y[1];
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_shuffle_epi32(__m128i a, int imm8) {
    uint32_t x[4], z[4]; memcpy(x, &a, 16u);
    z[0] = x[imm8 & 3];
    z[1] = x[(imm8 >> 2) & 3];
    z[2] = x[(imm8 >> 4) & 3];
    z[3] = x[(imm8 >> 6) & 3];
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_shufflelo_epi16(__m128i a, int imm8) {
    uint16_t x[8], z[8]; memcpy(x, &a, 16u); memcpy(z, x, 16u);
    z[0] = x[imm8 & 3];
    z[1] = x[(imm8 >> 2) & 3];
    z[2] = x[(imm8 >> 4) & 3];
    z[3] = x[(imm8 >> 6) & 3];
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_shufflehi_epi16(__m128i a, int imm8) {
    uint16_t x[8], z[8]; memcpy(x, &a, 16u); memcpy(z, x, 16u);
    z[4] = x[4 + (imm8 & 3)];
    z[5] = x[4 + ((imm8 >> 2) & 3)];
    z[6] = x[4 + ((imm8 >> 4) & 3)];
    z[7] = x[4 + ((imm8 >> 6) & 3)];
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline int _mm_extract_epi16(__m128i a, int imm8) {
    uint16_t x[8]; memcpy(x, &a, 16u);
    return (int)x[imm8 & 7];
}
static inline __m128i _mm_insert_epi16(__m128i a, int i, int imm8) {
    uint16_t x[8]; memcpy(x, &a, 16u);
    x[imm8 & 7] = (uint16_t)i;
    __m128i r; memcpy(&r, x, 16u); return r;
}

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_BUILTIN_EMMINTRIN_H */
