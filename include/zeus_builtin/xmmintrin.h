/* ZEUS bundled <xmmintrin.h> — SSE (128-bit single-precision FP) intrinsics.
 * Strict ISO C11; hot vector ops lower directly to native SSA IR_V* instructions. */
#ifndef ZEUS_BUILTIN_XMMINTRIN_H
#define ZEUS_BUILTIN_XMMINTRIN_H

#include <mm_malloc.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef float __m128 __attribute__((vector_size(16), aligned(16)));
typedef float __m128_u __attribute__((vector_size(16), aligned(1)));

#define _MM_SHUFFLE(fp3, fp2, fp1, fp0) \
    ((((fp3) & 3) << 6) | (((fp2) & 3) << 4) | (((fp1) & 3) << 2) | ((fp0) & 3))

#define _MM_HINT_T0  3
#define _MM_HINT_T1  2
#define _MM_HINT_T2  1
#define _MM_HINT_NTA 0

static inline void _mm_prefetch(const void *p, int hint) {
    (void)hint;
    __builtin_prefetch(p, 0, 3);
}

static inline void _mm_sfence(void) {
    __atomic_thread_fence(__ATOMIC_RELEASE);
}

#define _mm_load_ps(p)    __builtin_zeus_vload_v4f32((const float *)(p))
#define _mm_loadu_ps(p)   __builtin_zeus_vload_v4f32((const float *)(p))
#define _mm_store_ps(p,v) __builtin_zeus_vstore((float *)(p), (__m128)(v))
#define _mm_storeu_ps(p,v) __builtin_zeus_vstore((float *)(p), (__m128)(v))
#define _mm_setzero_ps()  __builtin_zeus_vsplat_v4f32(0.0f)
#define _mm_set1_ps(x)    __builtin_zeus_vsplat_v4f32((float)(x))
#define _mm_set_ps1(x)    __builtin_zeus_vsplat_v4f32((float)(x))

static inline __m128 _mm_set_ps(float e3, float e2, float e1, float e0) {
    float a[4] = { e0, e1, e2, e3 };
    __m128 r;
    memcpy(&r, a, 16u);
    return r;
}
static inline __m128 _mm_setr_ps(float e0, float e1, float e2, float e3) {
    return _mm_set_ps(e3, e2, e1, e0);
}
static inline __m128 _mm_set_ss(float w) {
    return _mm_set_ps(0.0f, 0.0f, 0.0f, w);
}
static inline __m128 _mm_load_ss(const float *p) {
    return _mm_set_ss(*p);
}
static inline void _mm_store_ss(float *p, __m128 a) {
    float v[4];
    memcpy(v, &a, 16u);
    *p = v[0];
}
static inline float _mm_cvtss_f32(__m128 a) {
    float v[4];
    memcpy(v, &a, 16u);
    return v[0];
}

#define _mm_add_ps(a, b) __builtin_zeus_vadd((__m128)(a), (__m128)(b))
#define _mm_sub_ps(a, b) __builtin_zeus_vsub((__m128)(a), (__m128)(b))
#define _mm_mul_ps(a, b) __builtin_zeus_vmul((__m128)(a), (__m128)(b))
#define _mm_div_ps(a, b) __builtin_zeus_vfdiv((__m128)(a), (__m128)(b))

#define _mm_and_ps(a, b) \
    __builtin_zeus_vbitcast_v4f32(__builtin_zeus_vand( \
        __builtin_zeus_vbitcast_v4u32((__m128)(a)), \
        __builtin_zeus_vbitcast_v4u32((__m128)(b))))
#define _mm_andnot_ps(a, b) \
    __builtin_zeus_vbitcast_v4f32(__builtin_zeus_vandnot( \
        __builtin_zeus_vbitcast_v4u32((__m128)(a)), \
        __builtin_zeus_vbitcast_v4u32((__m128)(b))))
#define _mm_or_ps(a, b) \
    __builtin_zeus_vbitcast_v4f32(__builtin_zeus_vor( \
        __builtin_zeus_vbitcast_v4u32((__m128)(a)), \
        __builtin_zeus_vbitcast_v4u32((__m128)(b))))
#define _mm_xor_ps(a, b) \
    __builtin_zeus_vbitcast_v4f32(__builtin_zeus_vxor( \
        __builtin_zeus_vbitcast_v4u32((__m128)(a)), \
        __builtin_zeus_vbitcast_v4u32((__m128)(b))))

#define _mm_cmpeq_ps(a, b)  __builtin_zeus_vbitcast_v4f32(__builtin_zeus_vcmp((__m128)(a), (__m128)(b), 0))
#define _mm_cmpneq_ps(a, b) __builtin_zeus_vbitcast_v4f32(__builtin_zeus_vcmp((__m128)(a), (__m128)(b), 1))
#define _mm_cmplt_ps(a, b)  __builtin_zeus_vbitcast_v4f32(__builtin_zeus_vcmp((__m128)(a), (__m128)(b), 2))
#define _mm_cmple_ps(a, b)  __builtin_zeus_vbitcast_v4f32(__builtin_zeus_vcmp((__m128)(a), (__m128)(b), 3))
#define _mm_cmpgt_ps(a, b)  __builtin_zeus_vbitcast_v4f32(__builtin_zeus_vcmp((__m128)(a), (__m128)(b), 4))
#define _mm_cmpge_ps(a, b)  __builtin_zeus_vbitcast_v4f32(__builtin_zeus_vcmp((__m128)(a), (__m128)(b), 5))
#define _mm_movemask_ps(a)  __builtin_zeus_vmovmask(__builtin_zeus_vbitcast_v4i32((__m128)(a)))

static inline __m128 _mm_min_ps(__m128 a, __m128 b) {
    float x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 4; i++) { z[i] = x[i] < y[i] ? x[i] : y[i]; }
    __m128 r; memcpy(&r, z, 16u); return r;
}
static inline __m128 _mm_max_ps(__m128 a, __m128 b) {
    float x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 4; i++) { z[i] = x[i] > y[i] ? x[i] : y[i]; }
    __m128 r; memcpy(&r, z, 16u); return r;
}
static inline __m128 _mm_unpacklo_ps(__m128 a, __m128 b) {
    float x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[0]; z[1] = y[0]; z[2] = x[1]; z[3] = y[1];
    __m128 r; memcpy(&r, z, 16u); return r;
}
static inline __m128 _mm_unpackhi_ps(__m128 a, __m128 b) {
    float x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[2]; z[1] = y[2]; z[2] = x[3]; z[3] = y[3];
    __m128 r; memcpy(&r, z, 16u); return r;
}
static inline __m128 _mm_movehl_ps(__m128 a, __m128 b) {
    float x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = y[2]; z[1] = y[3]; z[2] = x[2]; z[3] = x[3];
    __m128 r; memcpy(&r, z, 16u); return r;
}
static inline __m128 _mm_movelh_ps(__m128 a, __m128 b) {
    float x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[0]; z[1] = x[1]; z[2] = y[0]; z[3] = y[1];
    __m128 r; memcpy(&r, z, 16u); return r;
}
static inline __m128 _mm_shuffle_ps(__m128 a, __m128 b, int imm8) {
    float x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[imm8 & 3];
    z[1] = x[(imm8 >> 2) & 3];
    z[2] = y[(imm8 >> 4) & 3];
    z[3] = y[(imm8 >> 6) & 3];
    __m128 r; memcpy(&r, z, 16u); return r;
}

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_BUILTIN_XMMINTRIN_H */
