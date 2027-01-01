/* ZEUS bundled <arm_neon.h> — AArch64 NEON SIMD intrinsics.
 * Hot 128-bit vector operations lower directly to native ARM64 NEON SSA IR
 * instructions via __builtin_zeus_v*; remaining widening/narrowing/64-bit
 * intrinsics use strict ISO C11, zero-UB memcpy-based inline helpers. */
#ifndef ZEUS_BUILTIN_ARM_NEON_H
#define ZEUS_BUILTIN_ARM_NEON_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * 1. NEON Vector & Multi-Vector Types (AAPCS64 layout & alignment)
 * ------------------------------------------------------------------------- */
typedef __fp16 float16_t;
typedef float  float32_t;
typedef double float64_t;
typedef uint8_t  poly8_t;
typedef uint16_t poly16_t;
typedef uint64_t poly64_t;

typedef signed char        int8x8_t    __attribute__((vector_size(8)));
typedef unsigned char      uint8x8_t   __attribute__((vector_size(8)));
typedef short              int16x4_t   __attribute__((vector_size(8)));
typedef unsigned short     uint16x4_t  __attribute__((vector_size(8)));
typedef int                int32x2_t   __attribute__((vector_size(8)));
typedef unsigned int       uint32x2_t  __attribute__((vector_size(8)));
typedef long long          int64x1_t   __attribute__((vector_size(8)));
typedef unsigned long long uint64x1_t  __attribute__((vector_size(8)));
typedef float16_t          float16x4_t __attribute__((vector_size(8)));
typedef float              float32x2_t __attribute__((vector_size(8)));
typedef double             float64x1_t __attribute__((vector_size(8)));
typedef unsigned char      poly8x8_t   __attribute__((vector_size(8)));
typedef unsigned short     poly16x4_t  __attribute__((vector_size(8)));
typedef unsigned long long poly64x1_t  __attribute__((vector_size(8)));

typedef signed char        int8x16_t   __attribute__((vector_size(16)));
typedef unsigned char      uint8x16_t  __attribute__((vector_size(16)));
typedef short              int16x8_t   __attribute__((vector_size(16)));
typedef unsigned short     uint16x8_t  __attribute__((vector_size(16)));
typedef int                int32x4_t   __attribute__((vector_size(16)));
typedef unsigned int       uint32x4_t  __attribute__((vector_size(16)));
typedef long long          int64x2_t   __attribute__((vector_size(16)));
typedef unsigned long long uint64x2_t  __attribute__((vector_size(16)));
typedef float16_t          float16x8_t __attribute__((vector_size(16)));
typedef float              float32x4_t __attribute__((vector_size(16)));
typedef double             float64x2_t __attribute__((vector_size(16)));
typedef unsigned char      poly8x16_t  __attribute__((vector_size(16)));
typedef unsigned short     poly16x8_t  __attribute__((vector_size(16)));
typedef unsigned long long poly64x2_t  __attribute__((vector_size(16)));

#define _ZNEON_DEF_TUPLE(T) \
    typedef struct T##x2_t { T##_t val[2]; } T##x2_t; \
    typedef struct T##x3_t { T##_t val[3]; } T##x3_t; \
    typedef struct T##x4_t { T##_t val[4]; } T##x4_t

_ZNEON_DEF_TUPLE(int8x8);
_ZNEON_DEF_TUPLE(uint8x8);
_ZNEON_DEF_TUPLE(int16x4);
_ZNEON_DEF_TUPLE(uint16x4);
_ZNEON_DEF_TUPLE(int32x2);
_ZNEON_DEF_TUPLE(uint32x2);
_ZNEON_DEF_TUPLE(int64x1);
_ZNEON_DEF_TUPLE(uint64x1);
_ZNEON_DEF_TUPLE(float16x4);
_ZNEON_DEF_TUPLE(float32x2);
_ZNEON_DEF_TUPLE(float64x1);

_ZNEON_DEF_TUPLE(int8x16);
_ZNEON_DEF_TUPLE(uint8x16);
_ZNEON_DEF_TUPLE(int16x8);
_ZNEON_DEF_TUPLE(uint16x8);
_ZNEON_DEF_TUPLE(int32x4);
_ZNEON_DEF_TUPLE(uint32x4);
_ZNEON_DEF_TUPLE(int64x2);
_ZNEON_DEF_TUPLE(uint64x2);
_ZNEON_DEF_TUPLE(float16x8);
_ZNEON_DEF_TUPLE(float32x4);
_ZNEON_DEF_TUPLE(float64x2);
#undef _ZNEON_DEF_TUPLE

/* -------------------------------------------------------------------------
 * 2. Native Hardware-Backed 128-bit NEON Intrinsics (Direct SSA IR_V*)
 * ------------------------------------------------------------------------- */
#define vld1q_s8(p)  __builtin_zeus_vload_v16i8((const signed char *)(p))
#define vld1q_u8(p)  __builtin_zeus_vload_v16u8((const unsigned char *)(p))
#define vld1q_s16(p) __builtin_zeus_vload_v8i16((const short *)(p))
#define vld1q_u16(p) __builtin_zeus_vload_v8u16((const unsigned short *)(p))
#define vld1q_s32(p) __builtin_zeus_vload_v4i32((const int *)(p))
#define vld1q_u32(p) __builtin_zeus_vload_v4u32((const unsigned int *)(p))
#define vld1q_s64(p) __builtin_zeus_vload_v2i64((const long long *)(p))
#define vld1q_u64(p) __builtin_zeus_vload_v2u64((const unsigned long long *)(p))
#define vld1q_f16(p) __builtin_zeus_vload_v8f16((const float16_t *)(p))
#define vld1q_f32(p) __builtin_zeus_vload_v4f32((const float *)(p))
#define vld1q_f64(p) __builtin_zeus_vload_v2f64((const double *)(p))

#define vst1q_s8(p, v)  __builtin_zeus_vstore((p), (int8x16_t)(v))
#define vst1q_u8(p, v)  __builtin_zeus_vstore((p), (uint8x16_t)(v))
#define vst1q_s16(p, v) __builtin_zeus_vstore((p), (int16x8_t)(v))
#define vst1q_u16(p, v) __builtin_zeus_vstore((p), (uint16x8_t)(v))
#define vst1q_s32(p, v) __builtin_zeus_vstore((p), (int32x4_t)(v))
#define vst1q_u32(p, v) __builtin_zeus_vstore((p), (uint32x4_t)(v))
#define vst1q_s64(p, v) __builtin_zeus_vstore((p), (int64x2_t)(v))
#define vst1q_u64(p, v) __builtin_zeus_vstore((p), (uint64x2_t)(v))
#define vst1q_f16(p, v) __builtin_zeus_vstore((p), (float16x8_t)(v))
#define vst1q_f32(p, v) __builtin_zeus_vstore((p), (float32x4_t)(v))
#define vst1q_f64(p, v) __builtin_zeus_vstore((p), (float64x2_t)(v))

#define vdupq_n_s8(x)  __builtin_zeus_vsplat_v16i8((signed char)(x))
#define vdupq_n_u8(x)  __builtin_zeus_vsplat_v16u8((unsigned char)(x))
#define vdupq_n_s16(x) __builtin_zeus_vsplat_v8i16((short)(x))
#define vdupq_n_u16(x) __builtin_zeus_vsplat_v8u16((unsigned short)(x))
#define vdupq_n_s32(x) __builtin_zeus_vsplat_v4i32((int)(x))
#define vdupq_n_u32(x) __builtin_zeus_vsplat_v4u32((unsigned int)(x))
#define vdupq_n_s64(x) __builtin_zeus_vsplat_v2i64((long long)(x))
#define vdupq_n_u64(x) __builtin_zeus_vsplat_v2u64((unsigned long long)(x))
#define vdupq_n_f16(x) __builtin_zeus_vsplat_v8f16((float16_t)(x))
#define vdupq_n_f32(x) __builtin_zeus_vsplat_v4f32((float)(x))
#define vdupq_n_f64(x) __builtin_zeus_vsplat_v2f64((double)(x))
#define vmovq_n_s8(x)  vdupq_n_s8(x)
#define vmovq_n_u8(x)  vdupq_n_u8(x)
#define vmovq_n_s16(x) vdupq_n_s16(x)
#define vmovq_n_u16(x) vdupq_n_u16(x)
#define vmovq_n_s32(x) vdupq_n_s32(x)
#define vmovq_n_u32(x) vdupq_n_u32(x)
#define vmovq_n_s64(x) vdupq_n_s64(x)
#define vmovq_n_u64(x) vdupq_n_u64(x)
#define vmovq_n_f16(x) vdupq_n_f16(x)
#define vmovq_n_f32(x) vdupq_n_f32(x)
#define vmovq_n_f64(x) vdupq_n_f64(x)

/* 128-bit arithmetic */
#define vaddq_s8(a, b)  __builtin_zeus_vadd((int8x16_t)(a), (int8x16_t)(b))
#define vaddq_u8(a, b)  __builtin_zeus_vadd((uint8x16_t)(a), (uint8x16_t)(b))
#define vaddq_s16(a, b) __builtin_zeus_vadd((int16x8_t)(a), (int16x8_t)(b))
#define vaddq_u16(a, b) __builtin_zeus_vadd((uint16x8_t)(a), (uint16x8_t)(b))
#define vaddq_s32(a, b) __builtin_zeus_vadd((int32x4_t)(a), (int32x4_t)(b))
#define vaddq_u32(a, b) __builtin_zeus_vadd((uint32x4_t)(a), (uint32x4_t)(b))
#define vaddq_s64(a, b) __builtin_zeus_vadd((int64x2_t)(a), (int64x2_t)(b))
#define vaddq_u64(a, b) __builtin_zeus_vadd((uint64x2_t)(a), (uint64x2_t)(b))
#define vaddq_f32(a, b) __builtin_zeus_vadd((float32x4_t)(a), (float32x4_t)(b))
#define vaddq_f64(a, b) __builtin_zeus_vadd((float64x2_t)(a), (float64x2_t)(b))

#define vsubq_s8(a, b)  __builtin_zeus_vsub((int8x16_t)(a), (int8x16_t)(b))
#define vsubq_u8(a, b)  __builtin_zeus_vsub((uint8x16_t)(a), (uint8x16_t)(b))
#define vsubq_s16(a, b) __builtin_zeus_vsub((int16x8_t)(a), (int16x8_t)(b))
#define vsubq_u16(a, b) __builtin_zeus_vsub((uint16x8_t)(a), (uint16x8_t)(b))
#define vsubq_s32(a, b) __builtin_zeus_vsub((int32x4_t)(a), (int32x4_t)(b))
#define vsubq_u32(a, b) __builtin_zeus_vsub((uint32x4_t)(a), (uint32x4_t)(b))
#define vsubq_s64(a, b) __builtin_zeus_vsub((int64x2_t)(a), (int64x2_t)(b))
#define vsubq_u64(a, b) __builtin_zeus_vsub((uint64x2_t)(a), (uint64x2_t)(b))
#define vsubq_f32(a, b) __builtin_zeus_vsub((float32x4_t)(a), (float32x4_t)(b))
#define vsubq_f64(a, b) __builtin_zeus_vsub((float64x2_t)(a), (float64x2_t)(b))

#define vmulq_s8(a, b)  __builtin_zeus_vmul((int8x16_t)(a), (int8x16_t)(b))
#define vmulq_u8(a, b)  __builtin_zeus_vmul((uint8x16_t)(a), (uint8x16_t)(b))
#define vmulq_s16(a, b) __builtin_zeus_vmul((int16x8_t)(a), (int16x8_t)(b))
#define vmulq_u16(a, b) __builtin_zeus_vmul((uint16x8_t)(a), (uint16x8_t)(b))
#define vmulq_s32(a, b) __builtin_zeus_vmul((int32x4_t)(a), (int32x4_t)(b))
#define vmulq_u32(a, b) __builtin_zeus_vmul((uint32x4_t)(a), (uint32x4_t)(b))
#define vmulq_f32(a, b) __builtin_zeus_vmul((float32x4_t)(a), (float32x4_t)(b))
#define vmulq_f64(a, b) __builtin_zeus_vmul((float64x2_t)(a), (float64x2_t)(b))
#define vdivq_f32(a, b) __builtin_zeus_vfdiv((float32x4_t)(a), (float32x4_t)(b))
#define vdivq_f64(a, b) __builtin_zeus_vfdiv((float64x2_t)(a), (float64x2_t)(b))
#define vmlaq_s32(a, b, c) vaddq_s32((a), vmulq_s32((b), (c)))
#define vmlaq_u32(a, b, c) vaddq_u32((a), vmulq_u32((b), (c)))
#define vmlaq_f32(a, b, c) vaddq_f32((a), vmulq_f32((b), (c)))
#define vfmaq_f32(a, b, c) vaddq_f32((a), vmulq_f32((b), (c)))
#define vfmaq_f64(a, b, c) vaddq_f64((a), vmulq_f64((b), (c)))

/* 128-bit bitwise & select */
#define vandq_s8(a, b)  __builtin_zeus_vand((int8x16_t)(a), (int8x16_t)(b))
#define vandq_u8(a, b)  __builtin_zeus_vand((uint8x16_t)(a), (uint8x16_t)(b))
#define vandq_s16(a, b) __builtin_zeus_vand((int16x8_t)(a), (int16x8_t)(b))
#define vandq_u16(a, b) __builtin_zeus_vand((uint16x8_t)(a), (uint16x8_t)(b))
#define vandq_s32(a, b) __builtin_zeus_vand((int32x4_t)(a), (int32x4_t)(b))
#define vandq_u32(a, b) __builtin_zeus_vand((uint32x4_t)(a), (uint32x4_t)(b))
#define vandq_s64(a, b) __builtin_zeus_vand((int64x2_t)(a), (int64x2_t)(b))
#define vandq_u64(a, b) __builtin_zeus_vand((uint64x2_t)(a), (uint64x2_t)(b))

#define vorrq_s8(a, b)  __builtin_zeus_vor((int8x16_t)(a), (int8x16_t)(b))
#define vorrq_u8(a, b)  __builtin_zeus_vor((uint8x16_t)(a), (uint8x16_t)(b))
#define vorrq_s16(a, b) __builtin_zeus_vor((int16x8_t)(a), (int16x8_t)(b))
#define vorrq_u16(a, b) __builtin_zeus_vor((uint16x8_t)(a), (uint16x8_t)(b))
#define vorrq_s32(a, b) __builtin_zeus_vor((int32x4_t)(a), (int32x4_t)(b))
#define vorrq_u32(a, b) __builtin_zeus_vor((uint32x4_t)(a), (uint32x4_t)(b))
#define vorrq_s64(a, b) __builtin_zeus_vor((int64x2_t)(a), (int64x2_t)(b))
#define vorrq_u64(a, b) __builtin_zeus_vor((uint64x2_t)(a), (uint64x2_t)(b))

#define veorq_s8(a, b)  __builtin_zeus_vxor((int8x16_t)(a), (int8x16_t)(b))
#define veorq_u8(a, b)  __builtin_zeus_vxor((uint8x16_t)(a), (uint8x16_t)(b))
#define veorq_s16(a, b) __builtin_zeus_vxor((int16x8_t)(a), (int16x8_t)(b))
#define veorq_u16(a, b) __builtin_zeus_vxor((uint16x8_t)(a), (uint16x8_t)(b))
#define veorq_s32(a, b) __builtin_zeus_vxor((int32x4_t)(a), (int32x4_t)(b))
#define veorq_u32(a, b) __builtin_zeus_vxor((uint32x4_t)(a), (uint32x4_t)(b))
#define veorq_s64(a, b) __builtin_zeus_vxor((int64x2_t)(a), (int64x2_t)(b))
#define veorq_u64(a, b) __builtin_zeus_vxor((uint64x2_t)(a), (uint64x2_t)(b))

#define vmvnq_s8(a)  __builtin_zeus_vnot((int8x16_t)(a))
#define vmvnq_u8(a)  __builtin_zeus_vnot((uint8x16_t)(a))
#define vmvnq_s16(a) __builtin_zeus_vnot((int16x8_t)(a))
#define vmvnq_u16(a) __builtin_zeus_vnot((uint16x8_t)(a))
#define vmvnq_s32(a) __builtin_zeus_vnot((int32x4_t)(a))
#define vmvnq_u32(a) __builtin_zeus_vnot((uint32x4_t)(a))

#define vbicq_s8(a, b)  __builtin_zeus_vandnot((int8x16_t)(b), (int8x16_t)(a))
#define vbicq_u8(a, b)  __builtin_zeus_vandnot((uint8x16_t)(b), (uint8x16_t)(a))
#define vbicq_s16(a, b) __builtin_zeus_vandnot((int16x8_t)(b), (int16x8_t)(a))
#define vbicq_u16(a, b) __builtin_zeus_vandnot((uint16x8_t)(b), (uint16x8_t)(a))
#define vbicq_s32(a, b) __builtin_zeus_vandnot((int32x4_t)(b), (int32x4_t)(a))
#define vbicq_u32(a, b) __builtin_zeus_vandnot((uint32x4_t)(b), (uint32x4_t)(a))
#define vbicq_s64(a, b) __builtin_zeus_vandnot((int64x2_t)(b), (int64x2_t)(a))
#define vbicq_u64(a, b) __builtin_zeus_vandnot((uint64x2_t)(b), (uint64x2_t)(a))

#define vbslq_s8(m, a, b)  __builtin_zeus_vselect((uint8x16_t)(m), (int8x16_t)(a), (int8x16_t)(b))
#define vbslq_u8(m, a, b)  __builtin_zeus_vselect((uint8x16_t)(m), (uint8x16_t)(a), (uint8x16_t)(b))
#define vbslq_s16(m, a, b) __builtin_zeus_vselect((uint16x8_t)(m), (int16x8_t)(a), (int16x8_t)(b))
#define vbslq_u16(m, a, b) __builtin_zeus_vselect((uint16x8_t)(m), (uint16x8_t)(a), (uint16x8_t)(b))
#define vbslq_s32(m, a, b) __builtin_zeus_vselect((uint32x4_t)(m), (int32x4_t)(a), (int32x4_t)(b))
#define vbslq_u32(m, a, b) __builtin_zeus_vselect((uint32x4_t)(m), (uint32x4_t)(a), (uint32x4_t)(b))
#define vbslq_s64(m, a, b) __builtin_zeus_vselect((uint64x2_t)(m), (int64x2_t)(a), (int64x2_t)(b))
#define vbslq_u64(m, a, b) __builtin_zeus_vselect((uint64x2_t)(m), (uint64x2_t)(a), (uint64x2_t)(b))
#define vbslq_f16(m, a, b) __builtin_zeus_vselect((uint16x8_t)(m), (float16x8_t)(a), (float16x8_t)(b))
#define vbslq_f32(m, a, b) __builtin_zeus_vselect((uint32x4_t)(m), (float32x4_t)(a), (float32x4_t)(b))
#define vbslq_f64(m, a, b) __builtin_zeus_vselect((uint64x2_t)(m), (float64x2_t)(a), (float64x2_t)(b))

/* 128-bit lane-wise min/max */
#define vminq_s8(a, b)  __builtin_zeus_vmin((int8x16_t)(a), (int8x16_t)(b))
#define vminq_u8(a, b)  __builtin_zeus_vmin((uint8x16_t)(a), (uint8x16_t)(b))
#define vminq_s16(a, b) __builtin_zeus_vmin((int16x8_t)(a), (int16x8_t)(b))
#define vminq_u16(a, b) __builtin_zeus_vmin((uint16x8_t)(a), (uint16x8_t)(b))
#define vminq_s32(a, b) __builtin_zeus_vmin((int32x4_t)(a), (int32x4_t)(b))
#define vminq_u32(a, b) __builtin_zeus_vmin((uint32x4_t)(a), (uint32x4_t)(b))
#define vmaxq_s8(a, b)  __builtin_zeus_vmax((int8x16_t)(a), (int8x16_t)(b))
#define vmaxq_u8(a, b)  __builtin_zeus_vmax((uint8x16_t)(a), (uint8x16_t)(b))
#define vmaxq_s16(a, b) __builtin_zeus_vmax((int16x8_t)(a), (int16x8_t)(b))
#define vmaxq_u16(a, b) __builtin_zeus_vmax((uint16x8_t)(a), (uint16x8_t)(b))
#define vmaxq_s32(a, b) __builtin_zeus_vmax((int32x4_t)(a), (int32x4_t)(b))
#define vmaxq_u32(a, b) __builtin_zeus_vmax((uint32x4_t)(a), (uint32x4_t)(b))

/* 128-bit comparisons (IR_CMP: EQ=0, SLT=2, SLE=3, SGT=4, SGE=5, ULT=6, ULE=7, UGT=8, UGE=9) */
#define vceqq_s8(a, b)  __builtin_zeus_vbitcast_v16u8(__builtin_zeus_vcmp((int8x16_t)(a), (int8x16_t)(b), 0))
#define vceqq_u8(a, b)  __builtin_zeus_vcmp((uint8x16_t)(a), (uint8x16_t)(b), 0)
#define vceqq_s16(a, b) __builtin_zeus_vbitcast_v8u16(__builtin_zeus_vcmp((int16x8_t)(a), (int16x8_t)(b), 0))
#define vceqq_u16(a, b) __builtin_zeus_vcmp((uint16x8_t)(a), (uint16x8_t)(b), 0)
#define vceqq_s32(a, b) __builtin_zeus_vbitcast_v4u32(__builtin_zeus_vcmp((int32x4_t)(a), (int32x4_t)(b), 0))
#define vceqq_u32(a, b) __builtin_zeus_vcmp((uint32x4_t)(a), (uint32x4_t)(b), 0)
#define vceqq_s64(a, b) __builtin_zeus_vbitcast_v2u64(__builtin_zeus_vcmp((int64x2_t)(a), (int64x2_t)(b), 0))
#define vceqq_u64(a, b) __builtin_zeus_vcmp((uint64x2_t)(a), (uint64x2_t)(b), 0)
#define vceqq_f32(a, b) __builtin_zeus_vcmp((float32x4_t)(a), (float32x4_t)(b), 0)
#define vceqq_f64(a, b) __builtin_zeus_vcmp((float64x2_t)(a), (float64x2_t)(b), 0)

#define vcgtq_s8(a, b)  __builtin_zeus_vbitcast_v16u8(__builtin_zeus_vcmp((int8x16_t)(a), (int8x16_t)(b), 4))
#define vcgtq_u8(a, b)  __builtin_zeus_vcmp((uint8x16_t)(a), (uint8x16_t)(b), 8)
#define vcgtq_s16(a, b) __builtin_zeus_vbitcast_v8u16(__builtin_zeus_vcmp((int16x8_t)(a), (int16x8_t)(b), 4))
#define vcgtq_u16(a, b) __builtin_zeus_vcmp((uint16x8_t)(a), (uint16x8_t)(b), 8)
#define vcgtq_s32(a, b) __builtin_zeus_vbitcast_v4u32(__builtin_zeus_vcmp((int32x4_t)(a), (int32x4_t)(b), 4))
#define vcgtq_u32(a, b) __builtin_zeus_vcmp((uint32x4_t)(a), (uint32x4_t)(b), 8)
#define vcgtq_s64(a, b) __builtin_zeus_vbitcast_v2u64(__builtin_zeus_vcmp((int64x2_t)(a), (int64x2_t)(b), 4))
#define vcgtq_u64(a, b) __builtin_zeus_vcmp((uint64x2_t)(a), (uint64x2_t)(b), 8)
#define vcgtq_f32(a, b) __builtin_zeus_vcmp((float32x4_t)(a), (float32x4_t)(b), 4)
#define vcgtq_f64(a, b) __builtin_zeus_vcmp((float64x2_t)(a), (float64x2_t)(b), 4)

#define vcgeq_s8(a, b)  __builtin_zeus_vbitcast_v16u8(__builtin_zeus_vcmp((int8x16_t)(a), (int8x16_t)(b), 5))
#define vcgeq_u8(a, b)  __builtin_zeus_vcmp((uint8x16_t)(a), (uint8x16_t)(b), 9)
#define vcgeq_s16(a, b) __builtin_zeus_vbitcast_v8u16(__builtin_zeus_vcmp((int16x8_t)(a), (int16x8_t)(b), 5))
#define vcgeq_u16(a, b) __builtin_zeus_vcmp((uint16x8_t)(a), (uint16x8_t)(b), 9)
#define vcgeq_s32(a, b) __builtin_zeus_vbitcast_v4u32(__builtin_zeus_vcmp((int32x4_t)(a), (int32x4_t)(b), 5))
#define vcgeq_u32(a, b) __builtin_zeus_vcmp((uint32x4_t)(a), (uint32x4_t)(b), 9)
#define vcgeq_s64(a, b) __builtin_zeus_vbitcast_v2u64(__builtin_zeus_vcmp((int64x2_t)(a), (int64x2_t)(b), 5))
#define vcgeq_u64(a, b) __builtin_zeus_vcmp((uint64x2_t)(a), (uint64x2_t)(b), 9)
#define vcgeq_f32(a, b) __builtin_zeus_vcmp((float32x4_t)(a), (float32x4_t)(b), 5)
#define vcgeq_f64(a, b) __builtin_zeus_vcmp((float64x2_t)(a), (float64x2_t)(b), 5)

#define vcltq_s8(a, b)  __builtin_zeus_vbitcast_v16u8(__builtin_zeus_vcmp((int8x16_t)(a), (int8x16_t)(b), 2))
#define vcltq_u8(a, b)  __builtin_zeus_vcmp((uint8x16_t)(a), (uint8x16_t)(b), 6)
#define vcltq_s16(a, b) __builtin_zeus_vbitcast_v8u16(__builtin_zeus_vcmp((int16x8_t)(a), (int16x8_t)(b), 2))
#define vcltq_u16(a, b) __builtin_zeus_vcmp((uint16x8_t)(a), (uint16x8_t)(b), 6)
#define vcltq_s32(a, b) __builtin_zeus_vbitcast_v4u32(__builtin_zeus_vcmp((int32x4_t)(a), (int32x4_t)(b), 2))
#define vcltq_u32(a, b) __builtin_zeus_vcmp((uint32x4_t)(a), (uint32x4_t)(b), 6)
#define vcltq_s64(a, b) __builtin_zeus_vbitcast_v2u64(__builtin_zeus_vcmp((int64x2_t)(a), (int64x2_t)(b), 2))
#define vcltq_u64(a, b) __builtin_zeus_vcmp((uint64x2_t)(a), (uint64x2_t)(b), 6)
#define vcltq_f32(a, b) __builtin_zeus_vcmp((float32x4_t)(a), (float32x4_t)(b), 2)
#define vcltq_f64(a, b) __builtin_zeus_vcmp((float64x2_t)(a), (float64x2_t)(b), 2)

#define vcleq_s8(a, b)  __builtin_zeus_vbitcast_v16u8(__builtin_zeus_vcmp((int8x16_t)(a), (int8x16_t)(b), 3))
#define vcleq_u8(a, b)  __builtin_zeus_vcmp((uint8x16_t)(a), (uint8x16_t)(b), 7)
#define vcleq_s16(a, b) __builtin_zeus_vbitcast_v8u16(__builtin_zeus_vcmp((int16x8_t)(a), (int16x8_t)(b), 3))
#define vcleq_u16(a, b) __builtin_zeus_vcmp((uint16x8_t)(a), (uint16x8_t)(b), 7)
#define vcleq_s32(a, b) __builtin_zeus_vbitcast_v4u32(__builtin_zeus_vcmp((int32x4_t)(a), (int32x4_t)(b), 3))
#define vcleq_u32(a, b) __builtin_zeus_vcmp((uint32x4_t)(a), (uint32x4_t)(b), 7)
#define vcleq_s64(a, b) __builtin_zeus_vbitcast_v2u64(__builtin_zeus_vcmp((int64x2_t)(a), (int64x2_t)(b), 3))
#define vcleq_u64(a, b) __builtin_zeus_vcmp((uint64x2_t)(a), (uint64x2_t)(b), 7)
#define vcleq_f32(a, b) __builtin_zeus_vcmp((float32x4_t)(a), (float32x4_t)(b), 3)
#define vcleq_f64(a, b) __builtin_zeus_vcmp((float64x2_t)(a), (float64x2_t)(b), 3)

/* 128-bit horizontal reductions */
#define vaddvq_s8(v)  ((int8_t)__builtin_zeus_vreduce((int8x16_t)(v), 0))
#define vaddvq_u8(v)  ((uint8_t)__builtin_zeus_vreduce((uint8x16_t)(v), 0))
#define vaddvq_s16(v) ((int16_t)__builtin_zeus_vreduce((int16x8_t)(v), 0))
#define vaddvq_u16(v) ((uint16_t)__builtin_zeus_vreduce((uint16x8_t)(v), 0))
#define vaddvq_s32(v) ((int32_t)__builtin_zeus_vreduce((int32x4_t)(v), 0))
#define vaddvq_u32(v) ((uint32_t)__builtin_zeus_vreduce((uint32x4_t)(v), 0))
#define vaddvq_s64(v) ((int64_t)__builtin_zeus_vreduce((int64x2_t)(v), 0))
#define vaddvq_u64(v) ((uint64_t)__builtin_zeus_vreduce((uint64x2_t)(v), 0))
#define vaddvq_f32(v) __builtin_zeus_vreduce((float32x4_t)(v), 0)
#define vaddvq_f64(v) __builtin_zeus_vreduce((float64x2_t)(v), 0)

#define vminvq_s8(v)  ((int8_t)__builtin_zeus_vreduce((int8x16_t)(v), 4))
#define vmaxvq_s8(v)  ((int8_t)__builtin_zeus_vreduce((int8x16_t)(v), 5))
#define vminvq_u8(v)  ((uint8_t)__builtin_zeus_vreduce((uint8x16_t)(v), 6))
#define vmaxvq_u8(v)  ((uint8_t)__builtin_zeus_vreduce((uint8x16_t)(v), 7))
#define vminvq_s16(v) ((int16_t)__builtin_zeus_vreduce((int16x8_t)(v), 4))
#define vmaxvq_s16(v) ((int16_t)__builtin_zeus_vreduce((int16x8_t)(v), 5))
#define vminvq_u16(v) ((uint16_t)__builtin_zeus_vreduce((uint16x8_t)(v), 6))
#define vmaxvq_u16(v) ((uint16_t)__builtin_zeus_vreduce((uint16x8_t)(v), 7))
#define vminvq_s32(v) ((int32_t)__builtin_zeus_vreduce((int32x4_t)(v), 4))
#define vmaxvq_s32(v) ((int32_t)__builtin_zeus_vreduce((int32x4_t)(v), 5))
#define vminvq_u32(v) ((uint32_t)__builtin_zeus_vreduce((uint32x4_t)(v), 6))
#define vmaxvq_u32(v) ((uint32_t)__builtin_zeus_vreduce((uint32x4_t)(v), 7))

/* 128-bit table lookup, extract, and immediate shifts */
#define vqtbl1q_u8(t, i) __builtin_zeus_vshuffle((uint8x16_t)(t), (uint8x16_t)(i), 0)
#define vqtbl1q_s8(t, i) __builtin_zeus_vbitcast_v16i8(__builtin_zeus_vshuffle(__builtin_zeus_vbitcast_v16u8((int8x16_t)(t)), (uint8x16_t)(i), 0))

#define vextq_u8(a, b, n)  __builtin_zeus_vext((uint8x16_t)(a), (uint8x16_t)(b), (n))
#define vextq_s8(a, b, n)  __builtin_zeus_vbitcast_v16i8(__builtin_zeus_vext(__builtin_zeus_vbitcast_v16u8((int8x16_t)(a)), __builtin_zeus_vbitcast_v16u8((int8x16_t)(b)), (n)))
#define vextq_s16(a, b, n) __builtin_zeus_vbitcast_v8i16(__builtin_zeus_vext(__builtin_zeus_vbitcast_v16u8((int16x8_t)(a)), __builtin_zeus_vbitcast_v16u8((int16x8_t)(b)), (n) * 2))
#define vextq_u16(a, b, n) __builtin_zeus_vbitcast_v8u16(__builtin_zeus_vext(__builtin_zeus_vbitcast_v16u8((uint16x8_t)(a)), __builtin_zeus_vbitcast_v16u8((uint16x8_t)(b)), (n) * 2))
#define vextq_s32(a, b, n) __builtin_zeus_vbitcast_v4i32(__builtin_zeus_vext(__builtin_zeus_vbitcast_v16u8((int32x4_t)(a)), __builtin_zeus_vbitcast_v16u8((int32x4_t)(b)), (n) * 4))
#define vextq_u32(a, b, n) __builtin_zeus_vbitcast_v4u32(__builtin_zeus_vext(__builtin_zeus_vbitcast_v16u8((uint32x4_t)(a)), __builtin_zeus_vbitcast_v16u8((uint32x4_t)(b)), (n) * 4))
#define vextq_s64(a, b, n) __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vext(__builtin_zeus_vbitcast_v16u8((int64x2_t)(a)), __builtin_zeus_vbitcast_v16u8((int64x2_t)(b)), (n) * 8))
#define vextq_u64(a, b, n) __builtin_zeus_vbitcast_v2u64(__builtin_zeus_vext(__builtin_zeus_vbitcast_v16u8((uint64x2_t)(a)), __builtin_zeus_vbitcast_v16u8((uint64x2_t)(b)), (n) * 8))

#define vshlq_n_s8(a, n)  __builtin_zeus_vshift((int8x16_t)(a), (n), 0)
#define vshlq_n_u8(a, n)  __builtin_zeus_vshift((uint8x16_t)(a), (n), 0)
#define vshlq_n_s16(a, n) __builtin_zeus_vshift((int16x8_t)(a), (n), 0)
#define vshlq_n_u16(a, n) __builtin_zeus_vshift((uint16x8_t)(a), (n), 0)
#define vshlq_n_s32(a, n) __builtin_zeus_vshift((int32x4_t)(a), (n), 0)
#define vshlq_n_u32(a, n) __builtin_zeus_vshift((uint32x4_t)(a), (n), 0)
#define vshlq_n_s64(a, n) __builtin_zeus_vshift((int64x2_t)(a), (n), 0)
#define vshlq_n_u64(a, n) __builtin_zeus_vshift((uint64x2_t)(a), (n), 0)

#define vshrq_n_u8(a, n)  __builtin_zeus_vshift((uint8x16_t)(a), (n), 1)
#define vshrq_n_u16(a, n) __builtin_zeus_vshift((uint16x8_t)(a), (n), 1)
#define vshrq_n_u32(a, n) __builtin_zeus_vshift((uint32x4_t)(a), (n), 1)
#define vshrq_n_u64(a, n) __builtin_zeus_vshift((uint64x2_t)(a), (n), 1)
#define vshrq_n_s8(a, n)  __builtin_zeus_vshift((int8x16_t)(a), (n), 2)
#define vshrq_n_s16(a, n) __builtin_zeus_vshift((int16x8_t)(a), (n), 2)
#define vshrq_n_s32(a, n) __builtin_zeus_vshift((int32x4_t)(a), (n), 2)
#define vshrq_n_s64(a, n) __builtin_zeus_vshift((int64x2_t)(a), (n), 2)

/* -------------------------------------------------------------------------
 * 3. Zero-Cost 128-bit Reinterpret Casts (IR_VBITCAST)
 * ------------------------------------------------------------------------- */
/* Direct macro reinterprets for 128-bit types so they stay 100% register-inlined! */
#define vreinterpretq_s8_s8(v)   ((int8x16_t)(v))
#define vreinterpretq_s8_u8(v)   __builtin_zeus_vbitcast_v16i8((uint8x16_t)(v))
#define vreinterpretq_s8_s16(v)  __builtin_zeus_vbitcast_v16i8((int16x8_t)(v))
#define vreinterpretq_s8_u16(v)  __builtin_zeus_vbitcast_v16i8((uint16x8_t)(v))
#define vreinterpretq_s8_s32(v)  __builtin_zeus_vbitcast_v16i8((int32x4_t)(v))
#define vreinterpretq_s8_u32(v)  __builtin_zeus_vbitcast_v16i8((uint32x4_t)(v))
#define vreinterpretq_s8_s64(v)  __builtin_zeus_vbitcast_v16i8((int64x2_t)(v))
#define vreinterpretq_s8_u64(v)  __builtin_zeus_vbitcast_v16i8((uint64x2_t)(v))
#define vreinterpretq_s8_f32(v)  __builtin_zeus_vbitcast_v16i8((float32x4_t)(v))
#define vreinterpretq_s8_f64(v)  __builtin_zeus_vbitcast_v16i8((float64x2_t)(v))

#define vreinterpretq_u8_s8(v)   __builtin_zeus_vbitcast_v16u8((int8x16_t)(v))
#define vreinterpretq_u8_u8(v)   ((uint8x16_t)(v))
#define vreinterpretq_u8_s16(v)  __builtin_zeus_vbitcast_v16u8((int16x8_t)(v))
#define vreinterpretq_u8_u16(v)  __builtin_zeus_vbitcast_v16u8((uint16x8_t)(v))
#define vreinterpretq_u8_s32(v)  __builtin_zeus_vbitcast_v16u8((int32x4_t)(v))
#define vreinterpretq_u8_u32(v)  __builtin_zeus_vbitcast_v16u8((uint32x4_t)(v))
#define vreinterpretq_u8_s64(v)  __builtin_zeus_vbitcast_v16u8((int64x2_t)(v))
#define vreinterpretq_u8_u64(v)  __builtin_zeus_vbitcast_v16u8((uint64x2_t)(v))
#define vreinterpretq_u8_f32(v)  __builtin_zeus_vbitcast_v16u8((float32x4_t)(v))
#define vreinterpretq_u8_f64(v)  __builtin_zeus_vbitcast_v16u8((float64x2_t)(v))

#define vreinterpretq_s16_s8(v)  __builtin_zeus_vbitcast_v8i16((int8x16_t)(v))
#define vreinterpretq_s16_u8(v)  __builtin_zeus_vbitcast_v8i16((uint8x16_t)(v))
#define vreinterpretq_s16_s16(v) ((int16x8_t)(v))
#define vreinterpretq_s16_u16(v) __builtin_zeus_vbitcast_v8i16((uint16x8_t)(v))
#define vreinterpretq_s16_s32(v) __builtin_zeus_vbitcast_v8i16((int32x4_t)(v))
#define vreinterpretq_s16_u32(v) __builtin_zeus_vbitcast_v8i16((uint32x4_t)(v))
#define vreinterpretq_s16_s64(v) __builtin_zeus_vbitcast_v8i16((int64x2_t)(v))
#define vreinterpretq_s16_u64(v) __builtin_zeus_vbitcast_v8i16((uint64x2_t)(v))
#define vreinterpretq_s16_f32(v) __builtin_zeus_vbitcast_v8i16((float32x4_t)(v))
#define vreinterpretq_s16_f64(v) __builtin_zeus_vbitcast_v8i16((float64x2_t)(v))

#define vreinterpretq_u16_s8(v)  __builtin_zeus_vbitcast_v8u16((int8x16_t)(v))
#define vreinterpretq_u16_u8(v)  __builtin_zeus_vbitcast_v8u16((uint8x16_t)(v))
#define vreinterpretq_u16_s16(v) __builtin_zeus_vbitcast_v8u16((int16x8_t)(v))
#define vreinterpretq_u16_u16(v) ((uint16x8_t)(v))
#define vreinterpretq_u16_s32(v) __builtin_zeus_vbitcast_v8u16((int32x4_t)(v))
#define vreinterpretq_u16_u32(v) __builtin_zeus_vbitcast_v8u16((uint32x4_t)(v))
#define vreinterpretq_u16_s64(v) __builtin_zeus_vbitcast_v8u16((int64x2_t)(v))
#define vreinterpretq_u16_u64(v) __builtin_zeus_vbitcast_v8u16((uint64x2_t)(v))
#define vreinterpretq_u16_f32(v) __builtin_zeus_vbitcast_v8u16((float32x4_t)(v))
#define vreinterpretq_u16_f64(v) __builtin_zeus_vbitcast_v8u16((float64x2_t)(v))

#define vreinterpretq_s32_s8(v)  __builtin_zeus_vbitcast_v4i32((int8x16_t)(v))
#define vreinterpretq_s32_u8(v)  __builtin_zeus_vbitcast_v4i32((uint8x16_t)(v))
#define vreinterpretq_s32_s16(v) __builtin_zeus_vbitcast_v4i32((int16x8_t)(v))
#define vreinterpretq_s32_u16(v) __builtin_zeus_vbitcast_v4i32((uint16x8_t)(v))
#define vreinterpretq_s32_s32(v) ((int32x4_t)(v))
#define vreinterpretq_s32_u32(v) __builtin_zeus_vbitcast_v4i32((uint32x4_t)(v))
#define vreinterpretq_s32_s64(v) __builtin_zeus_vbitcast_v4i32((int64x2_t)(v))
#define vreinterpretq_s32_u64(v) __builtin_zeus_vbitcast_v4i32((uint64x2_t)(v))
#define vreinterpretq_s32_f32(v) __builtin_zeus_vbitcast_v4i32((float32x4_t)(v))
#define vreinterpretq_s32_f64(v) __builtin_zeus_vbitcast_v4i32((float64x2_t)(v))

#define vreinterpretq_u32_s8(v)  __builtin_zeus_vbitcast_v4u32((int8x16_t)(v))
#define vreinterpretq_u32_u8(v)  __builtin_zeus_vbitcast_v4u32((uint8x16_t)(v))
#define vreinterpretq_u32_s16(v) __builtin_zeus_vbitcast_v4u32((int16x8_t)(v))
#define vreinterpretq_u32_u16(v) __builtin_zeus_vbitcast_v4u32((uint16x8_t)(v))
#define vreinterpretq_u32_s32(v) __builtin_zeus_vbitcast_v4u32((int32x4_t)(v))
#define vreinterpretq_u32_u32(v) ((uint32x4_t)(v))
#define vreinterpretq_u32_s64(v) __builtin_zeus_vbitcast_v4u32((int64x2_t)(v))
#define vreinterpretq_u32_u64(v) __builtin_zeus_vbitcast_v4u32((uint64x2_t)(v))
#define vreinterpretq_u32_f32(v) __builtin_zeus_vbitcast_v4u32((float32x4_t)(v))
#define vreinterpretq_u32_f64(v) __builtin_zeus_vbitcast_v4u32((float64x2_t)(v))

#define vreinterpretq_s64_s8(v)  __builtin_zeus_vbitcast_v2i64((int8x16_t)(v))
#define vreinterpretq_s64_u8(v)  __builtin_zeus_vbitcast_v2i64((uint8x16_t)(v))
#define vreinterpretq_s64_s16(v) __builtin_zeus_vbitcast_v2i64((int16x8_t)(v))
#define vreinterpretq_s64_u16(v) __builtin_zeus_vbitcast_v2i64((uint16x8_t)(v))
#define vreinterpretq_s64_s32(v) __builtin_zeus_vbitcast_v2i64((int32x4_t)(v))
#define vreinterpretq_s64_u32(v) __builtin_zeus_vbitcast_v2i64((uint32x4_t)(v))
#define vreinterpretq_s64_s64(v) ((int64x2_t)(v))
#define vreinterpretq_s64_u64(v) __builtin_zeus_vbitcast_v2i64((uint64x2_t)(v))
#define vreinterpretq_s64_f32(v) __builtin_zeus_vbitcast_v2i64((float32x4_t)(v))
#define vreinterpretq_s64_f64(v) __builtin_zeus_vbitcast_v2i64((float64x2_t)(v))

#define vreinterpretq_u64_s8(v)  __builtin_zeus_vbitcast_v2u64((int8x16_t)(v))
#define vreinterpretq_u64_u8(v)  __builtin_zeus_vbitcast_v2u64((uint8x16_t)(v))
#define vreinterpretq_u64_s16(v) __builtin_zeus_vbitcast_v2u64((int16x8_t)(v))
#define vreinterpretq_u64_u16(v) __builtin_zeus_vbitcast_v2u64((uint16x8_t)(v))
#define vreinterpretq_u64_s32(v) __builtin_zeus_vbitcast_v2u64((int32x4_t)(v))
#define vreinterpretq_u64_u32(v) __builtin_zeus_vbitcast_v2u64((uint32x4_t)(v))
#define vreinterpretq_u64_s64(v) __builtin_zeus_vbitcast_v2u64((int64x2_t)(v))
#define vreinterpretq_u64_u64(v) ((uint64x2_t)(v))
#define vreinterpretq_u64_f32(v) __builtin_zeus_vbitcast_v2u64((float32x4_t)(v))
#define vreinterpretq_u64_f64(v) __builtin_zeus_vbitcast_v2u64((float64x2_t)(v))

#define vreinterpretq_f32_s8(v)  __builtin_zeus_vbitcast_v4f32((int8x16_t)(v))
#define vreinterpretq_f32_u8(v)  __builtin_zeus_vbitcast_v4f32((uint8x16_t)(v))
#define vreinterpretq_f32_s16(v) __builtin_zeus_vbitcast_v4f32((int16x8_t)(v))
#define vreinterpretq_f32_u16(v) __builtin_zeus_vbitcast_v4f32((uint16x8_t)(v))
#define vreinterpretq_f32_s32(v) __builtin_zeus_vbitcast_v4f32((int32x4_t)(v))
#define vreinterpretq_f32_u32(v) __builtin_zeus_vbitcast_v4f32((uint32x4_t)(v))
#define vreinterpretq_f32_s64(v) __builtin_zeus_vbitcast_v4f32((int64x2_t)(v))
#define vreinterpretq_f32_u64(v) __builtin_zeus_vbitcast_v4f32((uint64x2_t)(v))
#define vreinterpretq_f32_f32(v) ((float32x4_t)(v))
#define vreinterpretq_f32_f64(v) __builtin_zeus_vbitcast_v4f32((float64x2_t)(v))

#define vreinterpretq_f64_s8(v)  __builtin_zeus_vbitcast_v2f64((int8x16_t)(v))
#define vreinterpretq_f64_u8(v)  __builtin_zeus_vbitcast_v2f64((uint8x16_t)(v))
#define vreinterpretq_f64_s16(v) __builtin_zeus_vbitcast_v2f64((int16x8_t)(v))
#define vreinterpretq_f64_u16(v) __builtin_zeus_vbitcast_v2f64((uint16x8_t)(v))
#define vreinterpretq_f64_s32(v) __builtin_zeus_vbitcast_v2f64((int32x4_t)(v))
#define vreinterpretq_f64_u32(v) __builtin_zeus_vbitcast_v2f64((uint32x4_t)(v))
#define vreinterpretq_f64_s64(v) __builtin_zeus_vbitcast_v2f64((int64x2_t)(v))
#define vreinterpretq_f64_u64(v) __builtin_zeus_vbitcast_v2f64((uint64x2_t)(v))
#define vreinterpretq_f64_f32(v) __builtin_zeus_vbitcast_v2f64((float32x4_t)(v))
#define vreinterpretq_f64_f64(v) ((float64x2_t)(v))

#define vreinterpretq_f16_s8(v)  __builtin_zeus_vbitcast_v8f16((int8x16_t)(v))
#define vreinterpretq_f16_u8(v)  __builtin_zeus_vbitcast_v8f16((uint8x16_t)(v))
#define vreinterpretq_f16_s16(v) __builtin_zeus_vbitcast_v8f16((int16x8_t)(v))
#define vreinterpretq_f16_u16(v) __builtin_zeus_vbitcast_v8f16((uint16x8_t)(v))
#define vreinterpretq_f16_s32(v) __builtin_zeus_vbitcast_v8f16((int32x4_t)(v))
#define vreinterpretq_f16_u32(v) __builtin_zeus_vbitcast_v8f16((uint32x4_t)(v))
#define vreinterpretq_f16_s64(v) __builtin_zeus_vbitcast_v8f16((int64x2_t)(v))
#define vreinterpretq_f16_u64(v) __builtin_zeus_vbitcast_v8f16((uint64x2_t)(v))
#define vreinterpretq_f16_f16(v) ((float16x8_t)(v))
#define vreinterpretq_f16_f32(v) __builtin_zeus_vbitcast_v8f16((float32x4_t)(v))
#define vreinterpretq_f16_f64(v) __builtin_zeus_vbitcast_v8f16((float64x2_t)(v))

#define vreinterpretq_s8_f16(v)  __builtin_zeus_vbitcast_v16i8((float16x8_t)(v))
#define vreinterpretq_u8_f16(v)  __builtin_zeus_vbitcast_v16u8((float16x8_t)(v))
#define vreinterpretq_s16_f16(v) __builtin_zeus_vbitcast_v8i16((float16x8_t)(v))
#define vreinterpretq_u16_f16(v) __builtin_zeus_vbitcast_v8u16((float16x8_t)(v))
#define vreinterpretq_s32_f16(v) __builtin_zeus_vbitcast_v4i32((float16x8_t)(v))
#define vreinterpretq_u32_f16(v) __builtin_zeus_vbitcast_v4u32((float16x8_t)(v))
#define vreinterpretq_s64_f16(v) __builtin_zeus_vbitcast_v2i64((float16x8_t)(v))
#define vreinterpretq_u64_f16(v) __builtin_zeus_vbitcast_v2u64((float16x8_t)(v))
#define vreinterpretq_f32_f16(v) __builtin_zeus_vbitcast_v4f32((float16x8_t)(v))
#define vreinterpretq_f64_f16(v) __builtin_zeus_vbitcast_v2f64((float16x8_t)(v))

/* 64-bit zero-cost reinterpret casts (IR_LOAD/STORE f64 SSA pass-through) */
#define vreinterpret_f16_s8(v)   __builtin_zeus_vbitcast_v4f16((int8x8_t)(v))
#define vreinterpret_f16_u8(v)   __builtin_zeus_vbitcast_v4f16((uint8x8_t)(v))
#define vreinterpret_f16_s16(v)  __builtin_zeus_vbitcast_v4f16((int16x4_t)(v))
#define vreinterpret_f16_u16(v)  __builtin_zeus_vbitcast_v4f16((uint16x4_t)(v))
#define vreinterpret_f16_s32(v)  __builtin_zeus_vbitcast_v4f16((int32x2_t)(v))
#define vreinterpret_f16_u32(v)  __builtin_zeus_vbitcast_v4f16((uint32x2_t)(v))
#define vreinterpret_f16_s64(v)  __builtin_zeus_vbitcast_v4f16((int64x1_t)(v))
#define vreinterpret_f16_u64(v)  __builtin_zeus_vbitcast_v4f16((uint64x1_t)(v))
#define vreinterpret_f16_f16(v)  ((float16x4_t)(v))
#define vreinterpret_f16_f32(v)  __builtin_zeus_vbitcast_v4f16((float32x2_t)(v))
#define vreinterpret_f16_f64(v)  __builtin_zeus_vbitcast_v4f16((float64x1_t)(v))

#define vreinterpret_s8_f16(v)   __builtin_zeus_vbitcast_v8i8((float16x4_t)(v))
#define vreinterpret_u8_f16(v)   __builtin_zeus_vbitcast_v8u8((float16x4_t)(v))
#define vreinterpret_s16_f16(v)  __builtin_zeus_vbitcast_v4i16((float16x4_t)(v))
#define vreinterpret_u16_f16(v)  __builtin_zeus_vbitcast_v4u16((float16x4_t)(v))
#define vreinterpret_s32_f16(v)  __builtin_zeus_vbitcast_v2i32((float16x4_t)(v))
#define vreinterpret_u32_f16(v)  __builtin_zeus_vbitcast_v2u32((float16x4_t)(v))
#define vreinterpret_s64_f16(v)  __builtin_zeus_vbitcast_v1i64((float16x4_t)(v))
#define vreinterpret_u64_f16(v)  __builtin_zeus_vbitcast_v1u64((float16x4_t)(v))
#define vreinterpret_f32_f16(v)  __builtin_zeus_vbitcast_v2f32((float16x4_t)(v))
#define vreinterpret_f64_f16(v)  __builtin_zeus_vbitcast_v1f64((float16x4_t)(v))

/* 64-bit reinterpret casts (strict ISO C11 memcpy) */
#define _ZNEON_REINT64(DN, DT, SN, ST) \
    static inline DT vreinterpret_##DN##_##SN(ST v) { DT r; memcpy(&r, &v, 8u); return r; }

#define _ZNEON_REINT64_ROW(DN, DT) \
    _ZNEON_REINT64(DN, DT, s8,  int8x8_t) \
    _ZNEON_REINT64(DN, DT, u8,  uint8x8_t) \
    _ZNEON_REINT64(DN, DT, s16, int16x4_t) \
    _ZNEON_REINT64(DN, DT, u16, uint16x4_t) \
    _ZNEON_REINT64(DN, DT, s32, int32x2_t) \
    _ZNEON_REINT64(DN, DT, u32, uint32x2_t) \
    _ZNEON_REINT64(DN, DT, s64, int64x1_t) \
    _ZNEON_REINT64(DN, DT, u64, uint64x1_t) \
    _ZNEON_REINT64(DN, DT, f32, float32x2_t) \
    _ZNEON_REINT64(DN, DT, f64, float64x1_t)

_ZNEON_REINT64_ROW(s8,  int8x8_t)
_ZNEON_REINT64_ROW(u8,  uint8x8_t)
_ZNEON_REINT64_ROW(s16, int16x4_t)
_ZNEON_REINT64_ROW(u16, uint16x4_t)
_ZNEON_REINT64_ROW(s32, int32x2_t)
_ZNEON_REINT64_ROW(u32, uint32x2_t)
_ZNEON_REINT64_ROW(s64, int64x1_t)
_ZNEON_REINT64_ROW(u64, uint64x1_t)
_ZNEON_REINT64_ROW(f32, float32x2_t)
_ZNEON_REINT64_ROW(f64, float64x1_t)
#undef _ZNEON_REINT64_ROW
#undef _ZNEON_REINT64

/* -------------------------------------------------------------------------
 * 4. 64-bit Vector Loads, Stores, Dups (Direct Hardware NEON), Arithmetic
 * ------------------------------------------------------------------------- */
#define vld1_s8(p)   __builtin_zeus_vload_v8i8((const signed char *)(p))
#define vld1_u8(p)   __builtin_zeus_vload_v8u8((const unsigned char *)(p))
#define vld1_s16(p)  __builtin_zeus_vload_v4i16((const short *)(p))
#define vld1_u16(p)  __builtin_zeus_vload_v4u16((const unsigned short *)(p))
#define vld1_s32(p)  __builtin_zeus_vload_v2i32((const int *)(p))
#define vld1_u32(p)  __builtin_zeus_vload_v2u32((const unsigned int *)(p))
#define vld1_s64(p)  __builtin_zeus_vload_v1i64((const long long *)(p))
#define vld1_u64(p)  __builtin_zeus_vload_v1u64((const unsigned long long *)(p))
#define vld1_f16(p)  __builtin_zeus_vload_v4f16((const float16_t *)(p))
#define vld1_f32(p)  __builtin_zeus_vload_v2f32((const float *)(p))
#define vld1_f64(p)  __builtin_zeus_vload_v1f64((const double *)(p))

#define vst1_s8(p, v)  __builtin_zeus_vstore((p), (int8x8_t)(v))
#define vst1_u8(p, v)  __builtin_zeus_vstore((p), (uint8x8_t)(v))
#define vst1_s16(p, v) __builtin_zeus_vstore((p), (int16x4_t)(v))
#define vst1_u16(p, v) __builtin_zeus_vstore((p), (uint16x4_t)(v))
#define vst1_s32(p, v) __builtin_zeus_vstore((p), (int32x2_t)(v))
#define vst1_u32(p, v) __builtin_zeus_vstore((p), (uint32x2_t)(v))
#define vst1_s64(p, v) __builtin_zeus_vstore((p), (int64x1_t)(v))
#define vst1_u64(p, v) __builtin_zeus_vstore((p), (uint64x1_t)(v))
#define vst1_f16(p, v) __builtin_zeus_vstore((p), (float16x4_t)(v))
#define vst1_f32(p, v) __builtin_zeus_vstore((p), (float32x2_t)(v))
#define vst1_f64(p, v) __builtin_zeus_vstore((p), (float64x1_t)(v))

#define vdup_n_s8(x)   __builtin_zeus_vsplat_v8i8((signed char)(x))
#define vdup_n_u8(x)   __builtin_zeus_vsplat_v8u8((unsigned char)(x))
#define vdup_n_s16(x)  __builtin_zeus_vsplat_v4i16((short)(x))
#define vdup_n_u16(x)  __builtin_zeus_vsplat_v4u16((unsigned short)(x))
#define vdup_n_s32(x)  __builtin_zeus_vsplat_v2i32((int)(x))
#define vdup_n_u32(x)  __builtin_zeus_vsplat_v2u32((unsigned int)(x))
#define vdup_n_s64(x)  __builtin_zeus_vsplat_v1i64((long long)(x))
#define vdup_n_u64(x)  __builtin_zeus_vsplat_v1u64((unsigned long long)(x))
#define vdup_n_f16(x)  __builtin_zeus_vsplat_v4f16((float16_t)(x))
#define vdup_n_f32(x)  __builtin_zeus_vsplat_v2f32((float)(x))
#define vdup_n_f64(x)  __builtin_zeus_vsplat_v1f64((double)(x))
#define vmov_n_s8(x)   vdup_n_s8(x)
#define vmov_n_u8(x)   vdup_n_u8(x)
#define vmov_n_s16(x)  vdup_n_s16(x)
#define vmov_n_u16(x)  vdup_n_u16(x)
#define vmov_n_s32(x)  vdup_n_s32(x)
#define vmov_n_u32(x)  vdup_n_u32(x)
#define vmov_n_s64(x)  vdup_n_s64(x)
#define vmov_n_u64(x)  vdup_n_u64(x)
#define vmov_n_f16(x)  vdup_n_f16(x)
#define vmov_n_f32(x)  vdup_n_f32(x)
#define vmov_n_f64(x)  vdup_n_f64(x)

#define _ZNEON_INT64_OPS(S, VT, UT, ET, UET, N) \
    static inline VT vadd_##S(VT a, VT b) { \
        UET aa[N], bb[N], cc[N]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u); \
        for (size_t i = 0u; i < (N); i++) { cc[i] = (UET)(aa[i] + bb[i]); } \
        VT r; memcpy(&r, cc, 8u); return r; \
    } \
    static inline VT vsub_##S(VT a, VT b) { \
        UET aa[N], bb[N], cc[N]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u); \
        for (size_t i = 0u; i < (N); i++) { cc[i] = (UET)(aa[i] - bb[i]); } \
        VT r; memcpy(&r, cc, 8u); return r; \
    } \
    static inline VT vmul_##S(VT a, VT b) { \
        UET aa[N], bb[N], cc[N]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u); \
        for (size_t i = 0u; i < (N); i++) { cc[i] = (UET)(aa[i] * bb[i]); } \
        VT r; memcpy(&r, cc, 8u); return r; \
    } \
    static inline VT vand_##S(VT a, VT b) { \
        uint64_t x, y, z; memcpy(&x, &a, 8u); memcpy(&y, &b, 8u); z = x & y; \
        VT r; memcpy(&r, &z, 8u); return r; \
    } \
    static inline VT vorr_##S(VT a, VT b) { \
        uint64_t x, y, z; memcpy(&x, &a, 8u); memcpy(&y, &b, 8u); z = x | y; \
        VT r; memcpy(&r, &z, 8u); return r; \
    } \
    static inline VT veor_##S(VT a, VT b) { \
        uint64_t x, y, z; memcpy(&x, &a, 8u); memcpy(&y, &b, 8u); z = x ^ y; \
        VT r; memcpy(&r, &z, 8u); return r; \
    } \
    static inline VT vbic_##S(VT a, VT b) { \
        uint64_t x, y, z; memcpy(&x, &a, 8u); memcpy(&y, &b, 8u); z = x & ~y; \
        VT r; memcpy(&r, &z, 8u); return r; \
    } \
    static inline VT vmvn_##S(VT a) { \
        uint64_t x, z; memcpy(&x, &a, 8u); z = ~x; \
        VT r; memcpy(&r, &z, 8u); return r; \
    } \
    static inline VT vbsl_##S(UT m, VT a, VT b) { \
        uint64_t mm, xx, yy, zz; memcpy(&mm, &m, 8u); memcpy(&xx, &a, 8u); memcpy(&yy, &b, 8u); \
        zz = (mm & xx) | (~mm & yy); VT r; memcpy(&r, &zz, 8u); return r; \
    } \
    static inline UT vceq_##S(VT a, VT b) { \
        ET aa[N], bb[N]; UET cc[N]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u); \
        for (size_t i = 0u; i < (N); i++) { cc[i] = (aa[i] == bb[i]) ? (UET)~(UET)0u : (UET)0u; } \
        UT r; memcpy(&r, cc, 8u); return r; \
    } \
    static inline UT vcgt_##S(VT a, VT b) { \
        ET aa[N], bb[N]; UET cc[N]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u); \
        for (size_t i = 0u; i < (N); i++) { cc[i] = (aa[i] > bb[i]) ? (UET)~(UET)0u : (UET)0u; } \
        UT r; memcpy(&r, cc, 8u); return r; \
    } \
    static inline UT vcge_##S(VT a, VT b) { \
        ET aa[N], bb[N]; UET cc[N]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u); \
        for (size_t i = 0u; i < (N); i++) { cc[i] = (aa[i] >= bb[i]) ? (UET)~(UET)0u : (UET)0u; } \
        UT r; memcpy(&r, cc, 8u); return r; \
    } \
    static inline UT vclt_##S(VT a, VT b) { \
        ET aa[N], bb[N]; UET cc[N]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u); \
        for (size_t i = 0u; i < (N); i++) { cc[i] = (aa[i] < bb[i]) ? (UET)~(UET)0u : (UET)0u; } \
        UT r; memcpy(&r, cc, 8u); return r; \
    } \
    static inline UT vcle_##S(VT a, VT b) { \
        ET aa[N], bb[N]; UET cc[N]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u); \
        for (size_t i = 0u; i < (N); i++) { cc[i] = (aa[i] <= bb[i]) ? (UET)~(UET)0u : (UET)0u; } \
        UT r; memcpy(&r, cc, 8u); return r; \
    } \
    static inline VT vmin_##S(VT a, VT b) { \
        ET aa[N], bb[N], cc[N]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u); \
        for (size_t i = 0u; i < (N); i++) { cc[i] = aa[i] < bb[i] ? aa[i] : bb[i]; } \
        VT r; memcpy(&r, cc, 8u); return r; \
    } \
    static inline VT vmax_##S(VT a, VT b) { \
        ET aa[N], bb[N], cc[N]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u); \
        for (size_t i = 0u; i < (N); i++) { cc[i] = aa[i] > bb[i] ? aa[i] : bb[i]; } \
        VT r; memcpy(&r, cc, 8u); return r; \
    }

_ZNEON_INT64_OPS(s8,  int8x8_t,   uint8x8_t,  int8_t,   uint8_t,  8u)
_ZNEON_INT64_OPS(u8,  uint8x8_t,  uint8x8_t,  uint8_t,  uint8_t,  8u)
_ZNEON_INT64_OPS(s16, int16x4_t,  uint16x4_t, int16_t,  uint16_t, 4u)
_ZNEON_INT64_OPS(u16, uint16x4_t, uint16x4_t, uint16_t, uint16_t, 4u)
_ZNEON_INT64_OPS(s32, int32x2_t,  uint32x2_t, int32_t,  uint32_t, 2u)
_ZNEON_INT64_OPS(u32, uint32x2_t, uint32x2_t, uint32_t, uint32_t, 2u)
_ZNEON_INT64_OPS(s64, int64x1_t,  uint64x1_t, int64_t,  uint64_t, 1u)
_ZNEON_INT64_OPS(u64, uint64x1_t, uint64x1_t, uint64_t, uint64_t, 1u)
#undef _ZNEON_INT64_OPS

/* -------------------------------------------------------------------------
 * 5. Split / Combine (Direct Hardware NEON) & Lane Get / Set
 * ------------------------------------------------------------------------- */
#define vget_low_s8(v)   __builtin_zeus_vgetlow((int8x16_t)(v))
#define vget_low_u8(v)   __builtin_zeus_vgetlow((uint8x16_t)(v))
#define vget_low_s16(v)  __builtin_zeus_vgetlow((int16x8_t)(v))
#define vget_low_u16(v)  __builtin_zeus_vgetlow((uint16x8_t)(v))
#define vget_low_s32(v)  __builtin_zeus_vgetlow((int32x4_t)(v))
#define vget_low_u32(v)  __builtin_zeus_vgetlow((uint32x4_t)(v))
#define vget_low_s64(v)  __builtin_zeus_vgetlow((int64x2_t)(v))
#define vget_low_u64(v)  __builtin_zeus_vgetlow((uint64x2_t)(v))
#define vget_low_f16(v)  __builtin_zeus_vgetlow((float16x8_t)(v))
#define vget_low_f32(v)  __builtin_zeus_vgetlow((float32x4_t)(v))
#define vget_low_f64(v)  __builtin_zeus_vgetlow((float64x2_t)(v))

#define vget_high_s8(v)  __builtin_zeus_vgethigh((int8x16_t)(v))
#define vget_high_u8(v)  __builtin_zeus_vgethigh((uint8x16_t)(v))
#define vget_high_s16(v) __builtin_zeus_vgethigh((int16x8_t)(v))
#define vget_high_u16(v) __builtin_zeus_vgethigh((uint16x8_t)(v))
#define vget_high_s32(v) __builtin_zeus_vgethigh((int32x4_t)(v))
#define vget_high_u32(v) __builtin_zeus_vgethigh((uint32x4_t)(v))
#define vget_high_s64(v) __builtin_zeus_vgethigh((int64x2_t)(v))
#define vget_high_u64(v) __builtin_zeus_vgethigh((uint64x2_t)(v))
#define vget_high_f16(v) __builtin_zeus_vgethigh((float16x8_t)(v))
#define vget_high_f32(v) __builtin_zeus_vgethigh((float32x4_t)(v))
#define vget_high_f64(v) __builtin_zeus_vgethigh((float64x2_t)(v))

#define vcombine_s8(lo, hi)  __builtin_zeus_vcombine((int8x8_t)(lo), (int8x8_t)(hi))
#define vcombine_u8(lo, hi)  __builtin_zeus_vcombine((uint8x8_t)(lo), (uint8x8_t)(hi))
#define vcombine_s16(lo, hi) __builtin_zeus_vcombine((int16x4_t)(lo), (int16x4_t)(hi))
#define vcombine_u16(lo, hi) __builtin_zeus_vcombine((uint16x4_t)(lo), (uint16x4_t)(hi))
#define vcombine_s32(lo, hi) __builtin_zeus_vcombine((int32x2_t)(lo), (int32x2_t)(hi))
#define vcombine_u32(lo, hi) __builtin_zeus_vcombine((uint32x2_t)(lo), (uint32x2_t)(hi))
#define vcombine_s64(lo, hi) __builtin_zeus_vcombine((int64x1_t)(lo), (int64x1_t)(hi))
#define vcombine_u64(lo, hi) __builtin_zeus_vcombine((uint64x1_t)(lo), (uint64x1_t)(hi))
#define vcombine_f16(lo, hi) __builtin_zeus_vcombine((float16x4_t)(lo), (float16x4_t)(hi))
#define vcombine_f32(lo, hi) __builtin_zeus_vcombine((float32x2_t)(lo), (float32x2_t)(hi))
#define vcombine_f64(lo, hi) __builtin_zeus_vcombine((float64x1_t)(lo), (float64x1_t)(hi))

/* Hardware single-instruction lane extract */
#define vget_lane_s8(v, n)   __builtin_zeus_vgetlane((int8x8_t)(v), (n))
#define vgetq_lane_s8(v, n)  __builtin_zeus_vgetlane((int8x16_t)(v), (n))
#define vget_lane_u8(v, n)   __builtin_zeus_vgetlane((uint8x8_t)(v), (n))
#define vgetq_lane_u8(v, n)  __builtin_zeus_vgetlane((uint8x16_t)(v), (n))
#define vget_lane_s16(v, n)  __builtin_zeus_vgetlane((int16x4_t)(v), (n))
#define vgetq_lane_s16(v, n) __builtin_zeus_vgetlane((int16x8_t)(v), (n))
#define vget_lane_u16(v, n)  __builtin_zeus_vgetlane((uint16x4_t)(v), (n))
#define vgetq_lane_u16(v, n) __builtin_zeus_vgetlane((uint16x8_t)(v), (n))
#define vget_lane_s32(v, n)  __builtin_zeus_vgetlane((int32x2_t)(v), (n))
#define vgetq_lane_s32(v, n) __builtin_zeus_vgetlane((int32x4_t)(v), (n))
#define vget_lane_u32(v, n)  __builtin_zeus_vgetlane((uint32x2_t)(v), (n))
#define vgetq_lane_u32(v, n) __builtin_zeus_vgetlane((uint32x4_t)(v), (n))
#define vget_lane_s64(v, n)  __builtin_zeus_vgetlane((int64x1_t)(v), (n))
#define vgetq_lane_s64(v, n) __builtin_zeus_vgetlane((int64x2_t)(v), (n))
#define vget_lane_u64(v, n)  __builtin_zeus_vgetlane((uint64x1_t)(v), (n))
#define vgetq_lane_u64(v, n) __builtin_zeus_vgetlane((uint64x2_t)(v), (n))
#define vget_lane_f16(v, n)  __builtin_zeus_vgetlane((float16x4_t)(v), (n))
#define vgetq_lane_f16(v, n) __builtin_zeus_vgetlane((float16x8_t)(v), (n))
#define vget_lane_f32(v, n)  __builtin_zeus_vgetlane((float32x2_t)(v), (n))
#define vgetq_lane_f32(v, n) __builtin_zeus_vgetlane((float32x4_t)(v), (n))
#define vget_lane_f64(v, n)  __builtin_zeus_vgetlane((float64x1_t)(v), (n))
#define vgetq_lane_f64(v, n) __builtin_zeus_vgetlane((float64x2_t)(v), (n))

#define _ZNEON_HALF_SET(S, QVT, DVT, ET, QN, DN) \
    static inline DVT vset_lane_##S(ET x, DVT v, int lane) { \
        ET a[DN]; memcpy(a, &v, 8u); a[lane] = x; DVT r; memcpy(&r, a, 8u); return r; \
    } \
    static inline QVT vsetq_lane_##S(ET x, QVT v, int lane) { \
        ET a[QN]; memcpy(a, &v, 16u); a[lane] = x; QVT r; memcpy(&r, a, 16u); return r; \
    }

_ZNEON_HALF_SET(s8,  int8x16_t,   int8x8_t,   int8_t,    16u, 8u)
_ZNEON_HALF_SET(u8,  uint8x16_t,  uint8x8_t,  uint8_t,   16u, 8u)
_ZNEON_HALF_SET(s16, int16x8_t,   int16x4_t,  int16_t,   8u,  4u)
_ZNEON_HALF_SET(u16, uint16x8_t,  uint16x4_t, uint16_t,  8u,  4u)
_ZNEON_HALF_SET(s32, int32x4_t,   int32x2_t,  int32_t,   4u,  2u)
_ZNEON_HALF_SET(u32, uint32x4_t,  uint32x2_t, uint32_t,  4u,  2u)
_ZNEON_HALF_SET(s64, int64x2_t,   int64x1_t,  int64_t,   2u,  1u)
_ZNEON_HALF_SET(u64, uint64x2_t,  uint64x1_t, uint64_t,  2u,  1u)
_ZNEON_HALF_SET(f16, float16x8_t, float16x4_t, float16_t, 8u, 4u)
_ZNEON_HALF_SET(f32, float32x4_t, float32x2_t, float,    4u,  2u)
_ZNEON_HALF_SET(f64, float64x2_t, float64x1_t, double,   2u,  1u)
#undef _ZNEON_HALF_SET

/* -------------------------------------------------------------------------
 * 6. Abs, Neg, Halving Add, Shifts (64-bit, Widening, Narrowing, Rounding)
 * ------------------------------------------------------------------------- */
static inline int8x8_t vabs_s8(int8x8_t a) {
    int8_t x[8]; memcpy(x, &a, 8u);
    for (int i = 0; i < 8; i++) { int v = x[i]; x[i] = (int8_t)(v < 0 ? -v : v); }
    int8x8_t r; memcpy(&r, x, 8u); return r;
}
static inline int16x4_t vabs_s16(int16x4_t a) {
    int16_t x[4]; memcpy(x, &a, 8u);
    for (int i = 0; i < 4; i++) { int v = x[i]; x[i] = (int16_t)(v < 0 ? -v : v); }
    int16x4_t r; memcpy(&r, x, 8u); return r;
}
static inline int32x2_t vabs_s32(int32x2_t a) {
    int32_t x[2]; memcpy(x, &a, 8u);
    for (int i = 0; i < 2; i++) { uint32_t u = (uint32_t)x[i]; x[i] = x[i] < 0 ? (int32_t)(0u - u) : x[i]; }
    int32x2_t r; memcpy(&r, x, 8u); return r;
}
static inline int8x16_t vabsq_s8(int8x16_t a) {
    int8_t x[16]; memcpy(x, &a, 16u);
    for (int i = 0; i < 16; i++) { int v = x[i]; x[i] = (int8_t)(v < 0 ? -v : v); }
    int8x16_t r; memcpy(&r, x, 16u); return r;
}
static inline int16x8_t vabsq_s16(int16x8_t a) {
    int16_t x[8]; memcpy(x, &a, 16u);
    for (int i = 0; i < 8; i++) { int v = x[i]; x[i] = (int16_t)(v < 0 ? -v : v); }
    int16x8_t r; memcpy(&r, x, 16u); return r;
}
static inline int32x4_t vabsq_s32(int32x4_t a) {
    int32_t x[4]; memcpy(x, &a, 16u);
    for (int i = 0; i < 4; i++) { uint32_t u = (uint32_t)x[i]; x[i] = x[i] < 0 ? (int32_t)(0u - u) : x[i]; }
    int32x4_t r; memcpy(&r, x, 16u); return r;
}
static inline float32x4_t vabsq_f32(float32x4_t a) {
    uint32x4_t m = vdupq_n_u32(0x7fffffffu);
    return vreinterpretq_f32_u32(vandq_u32(vreinterpretq_u32_f32(a), m));
}
static inline float64x2_t vabsq_f64(float64x2_t a) {
    uint64x2_t m = vdupq_n_u64(0x7fffffffffffffffULL);
    return vreinterpretq_f64_u64(vandq_u64(vreinterpretq_u64_f64(a), m));
}
static inline float32x4_t vnegq_f32(float32x4_t a) {
    uint32x4_t m = vdupq_n_u32(0x80000000u);
    return vreinterpretq_f32_u32(veorq_u32(vreinterpretq_u32_f32(a), m));
}
static inline float64x2_t vnegq_f64(float64x2_t a) {
    uint64x2_t m = vdupq_n_u64(0x8000000000000000ULL);
    return vreinterpretq_f64_u64(veorq_u64(vreinterpretq_u64_f64(a), m));
}

static inline uint8x8_t vhadd_u8(uint8x8_t a, uint8x8_t b) {
    uint8_t aa[8], bb[8], cc[8]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    for (int i = 0; i < 8; i++) { cc[i] = (uint8_t)(((unsigned)aa[i] + (unsigned)bb[i]) >> 1); }
    uint8x8_t r; memcpy(&r, cc, 8u); return r;
}
static inline uint8x16_t vhaddq_u8(uint8x16_t a, uint8x16_t b) {
    uint8_t aa[16], bb[16], cc[16]; memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    for (int i = 0; i < 16; i++) { cc[i] = (uint8_t)(((unsigned)aa[i] + (unsigned)bb[i]) >> 1); }
    uint8x16_t r; memcpy(&r, cc, 16u); return r;
}
static inline uint8x8_t vrhadd_u8(uint8x8_t a, uint8x8_t b) {
    uint8_t aa[8], bb[8], cc[8]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    for (int i = 0; i < 8; i++) { cc[i] = (uint8_t)(((unsigned)aa[i] + (unsigned)bb[i] + 1u) >> 1); }
    uint8x8_t r; memcpy(&r, cc, 8u); return r;
}
static inline uint8x16_t vrhaddq_u8(uint8x16_t a, uint8x16_t b) {
    uint8_t aa[16], bb[16], cc[16]; memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    for (int i = 0; i < 16; i++) { cc[i] = (uint8_t)(((unsigned)aa[i] + (unsigned)bb[i] + 1u) >> 1); }
    uint8x16_t r; memcpy(&r, cc, 16u); return r;
}

static inline uint8x8_t vext_u8(uint8x8_t a, uint8x8_t b, int n) {
    uint8_t buf[16], out[8]; memcpy(buf, &a, 8u); memcpy(buf + 8u, &b, 8u);
    int sh = n & 7;
    for (int i = 0; i < 8; i++) { out[i] = buf[sh + i]; }
    uint8x8_t r; memcpy(&r, out, 8u); return r;
}

static inline int16x4_t vshl_n_s16(int16x4_t a, int n) {
    uint16_t x[4]; memcpy(x, &a, 8u);
    for (int i = 0; i < 4; i++) { x[i] = (uint16_t)(x[i] << n); }
    int16x4_t r; memcpy(&r, x, 8u); return r;
}
static inline uint16x4_t vshl_n_u16(uint16x4_t a, int n) {
    uint16_t x[4]; memcpy(x, &a, 8u);
    for (int i = 0; i < 4; i++) { x[i] = (uint16_t)(x[i] << n); }
    uint16x4_t r; memcpy(&r, x, 8u); return r;
}
static inline uint8x8_t vshl_n_u8(uint8x8_t a, int n) {
    uint8_t x[8]; memcpy(x, &a, 8u);
    for (int i = 0; i < 8; i++) { x[i] = (uint8_t)(x[i] << n); }
    uint8x8_t r; memcpy(&r, x, 8u); return r;
}
static inline uint8x8_t vshr_n_u8(uint8x8_t a, int n) {
    uint8_t x[8]; memcpy(x, &a, 8u);
    for (int i = 0; i < 8; i++) { x[i] = (uint8_t)(x[i] >> n); }
    uint8x8_t r; memcpy(&r, x, 8u); return r;
}
static inline int16x4_t vshr_n_s16(int16x4_t a, int n) {
    int16_t x[4]; memcpy(x, &a, 8u);
    for (int i = 0; i < 4; i++) { x[i] = (int16_t)(x[i] >> n); }
    int16x4_t r; memcpy(&r, x, 8u); return r;
}
static inline uint16x4_t vshr_n_u16(uint16x4_t a, int n) {
    uint16_t x[4]; memcpy(x, &a, 8u);
    for (int i = 0; i < 4; i++) { x[i] = (uint16_t)(x[i] >> n); }
    uint16x4_t r; memcpy(&r, x, 8u); return r;
}

/* Widening / narrowing / shift-long / shift-narrow / saturating (Direct Hardware NEON) */
#define vmovl_u8(a)   __builtin_zeus_vushll((uint8x8_t)(a), 0)
#define vmovl_s8(a)   __builtin_zeus_vsshll((int8x8_t)(a), 0)
#define vmovl_u16(a)  __builtin_zeus_vushll((uint16x4_t)(a), 0)
#define vmovl_s16(a)  __builtin_zeus_vsshll((int16x4_t)(a), 0)
#define vmovl_u32(a)  __builtin_zeus_vushll((uint32x2_t)(a), 0)
#define vmovl_s32(a)  __builtin_zeus_vsshll((int32x2_t)(a), 0)

#define vmovn_u16(a)  __builtin_zeus_vxtn((uint16x8_t)(a))
#define vmovn_s16(a)  __builtin_zeus_vxtn((int16x8_t)(a))
#define vmovn_u32(a)  __builtin_zeus_vxtn((uint32x4_t)(a))
#define vmovn_s32(a)  __builtin_zeus_vxtn((int32x4_t)(a))
#define vmovn_u64(a)  __builtin_zeus_vxtn((uint64x2_t)(a))
#define vmovn_s64(a)  __builtin_zeus_vxtn((int64x2_t)(a))

#define vqmovun_s16(a) __builtin_zeus_vsqxtun((int16x8_t)(a))
#define vqmovun_s32(a) __builtin_zeus_vsqxtun((int32x4_t)(a))
#define vqmovun_s64(a) __builtin_zeus_vsqxtun((int64x2_t)(a))
#define vqmovn_s16(a)  __builtin_zeus_vsqxtn((int16x8_t)(a))
#define vqmovn_s32(a)  __builtin_zeus_vsqxtn((int32x4_t)(a))
#define vqmovn_s64(a)  __builtin_zeus_vsqxtn((int64x2_t)(a))
#define vqmovn_u16(a)  __builtin_zeus_vuqxtn((uint16x8_t)(a))
#define vqmovn_u32(a)  __builtin_zeus_vuqxtn((uint32x4_t)(a))
#define vqmovn_u64(a)  __builtin_zeus_vuqxtn((uint64x2_t)(a))

#define vshrn_n_u16(a, n)    __builtin_zeus_vshrn((uint16x8_t)(a), (n))
#define vshrn_n_s16(a, n)    __builtin_zeus_vshrn((int16x8_t)(a), (n))
#define vshrn_n_u32(a, n)    __builtin_zeus_vshrn((uint32x4_t)(a), (n))
#define vshrn_n_s32(a, n)    __builtin_zeus_vshrn((int32x4_t)(a), (n))
#define vshrn_n_u64(a, n)    __builtin_zeus_vshrn((uint64x2_t)(a), (n))
#define vshrn_n_s64(a, n)    __builtin_zeus_vshrn((int64x2_t)(a), (n))
#define vqrshrun_n_s16(a, n) __builtin_zeus_vsqrshrun((int16x8_t)(a), (n))
#define vqrshrun_n_s32(a, n) __builtin_zeus_vsqrshrun((int32x4_t)(a), (n))
#define vqrshrun_n_s64(a, n) __builtin_zeus_vsqrshrun((int64x2_t)(a), (n))

#define vshll_n_s8(a, n)  __builtin_zeus_vsshll((int8x8_t)(a), (n))
#define vshll_n_u8(a, n)  __builtin_zeus_vushll((uint8x8_t)(a), (n))
#define vshll_n_s16(a, n) __builtin_zeus_vsshll((int16x4_t)(a), (n))
#define vshll_n_u16(a, n) __builtin_zeus_vushll((uint16x4_t)(a), (n))
#define vshll_n_s32(a, n) __builtin_zeus_vsshll((int32x2_t)(a), (n))
#define vshll_n_u32(a, n) __builtin_zeus_vushll((uint32x2_t)(a), (n))

/* Widening sub / mul / mla / rounding doubling mul high (used by zimg, stb_image & xxHash!) */
static inline uint16x8_t vsubl_u8(uint8x8_t a, uint8x8_t b) {
    uint8_t aa[8], bb[8]; uint16_t cc[8]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    for (int i = 0; i < 8; i++) { cc[i] = (uint16_t)((uint16_t)aa[i] - (uint16_t)bb[i]); }
    uint16x8_t r; memcpy(&r, cc, 16u); return r;
}
#define vmull_s8(a, b)  __builtin_zeus_vsmull((int8x8_t)(a), (int8x8_t)(b))
#define vmull_u8(a, b)  __builtin_zeus_vumull((uint8x8_t)(a), (uint8x8_t)(b))
#define vmull_s16(a, b) __builtin_zeus_vsmull((int16x4_t)(a), (int16x4_t)(b))
#define vmull_u16(a, b) __builtin_zeus_vumull((uint16x4_t)(a), (uint16x4_t)(b))
#define vmull_s32(a, b) __builtin_zeus_vsmull((int32x2_t)(a), (int32x2_t)(b))
#define vmull_u32(a, b) __builtin_zeus_vumull((uint32x2_t)(a), (uint32x2_t)(b))

#define vmlal_s8(acc, a, b)  __builtin_zeus_vsmlal((int16x8_t)(acc), (int8x8_t)(a), (int8x8_t)(b))
#define vmlal_u8(acc, a, b)  __builtin_zeus_vumlal((uint16x8_t)(acc), (uint8x8_t)(a), (uint8x8_t)(b))
#define vmlal_s16(acc, a, b) __builtin_zeus_vsmlal((int32x4_t)(acc), (int16x4_t)(a), (int16x4_t)(b))
#define vmlal_u16(acc, a, b) __builtin_zeus_vumlal((uint32x4_t)(acc), (uint16x4_t)(a), (uint16x4_t)(b))
#define vmlal_s32(acc, a, b) __builtin_zeus_vsmlal((int64x2_t)(acc), (int32x2_t)(a), (int32x2_t)(b))
#define vmlal_u32(acc, a, b) __builtin_zeus_vumlal((uint64x2_t)(acc), (uint32x2_t)(a), (uint32x2_t)(b))
#define vmlal_high_u32(acc, a, b) vmlal_u32((acc), vget_high_u32(a), vget_high_u32(b))
static inline int16x8_t vqdmulhq_s16(int16x8_t a, int16x8_t b) {
    int16_t aa[8], bb[8], cc[8]; memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    for (int i = 0; i < 8; i++) {
        int32_t prod = (int32_t)aa[i] * (int32_t)bb[i];
        if (aa[i] == -32768 && bb[i] == -32768) { cc[i] = 32767; }
        else { cc[i] = (int16_t)((prod * 2) >> 16); }
    }
    int16x8_t r; memcpy(&r, cc, 16u); return r;
}

/* -------------------------------------------------------------------------
 * 7. Zip / Unzip / Transpose / Interleaved Multi-Vector Loads & Stores
 * ------------------------------------------------------------------------- */
static inline uint32x2x2_t vzip_u32(uint32x2_t a, uint32x2_t b) {
    uint32_t aa[2], bb[2], r0[2], r1[2]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    r0[0] = aa[0]; r0[1] = bb[0]; r1[0] = aa[1]; r1[1] = bb[1];
    uint32x2x2_t r; memcpy(&r.val[0], r0, 8u); memcpy(&r.val[1], r1, 8u); return r;
}
static inline uint32x4x2_t vuzpq_u32(uint32x4_t a, uint32x4_t b) {
    uint32_t aa[4], bb[4], r0[4], r1[4]; memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    r0[0] = aa[0]; r0[1] = aa[2]; r0[2] = bb[0]; r0[3] = bb[2];
    r1[0] = aa[1]; r1[1] = aa[3]; r1[2] = bb[1]; r1[3] = bb[3];
    uint32x4x2_t r; memcpy(&r.val[0], r0, 16u); memcpy(&r.val[1], r1, 16u); return r;
}
static inline uint8x8x2_t vtrn_u8(uint8x8_t a, uint8x8_t b) {
    uint8_t aa[8], bb[8], r0[8], r1[8]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    for (int i = 0; i < 8; i += 2) {
        r0[i] = aa[i]; r0[i + 1] = bb[i];
        r1[i] = aa[i + 1]; r1[i + 1] = bb[i + 1];
    }
    uint8x8x2_t r; memcpy(&r.val[0], r0, 8u); memcpy(&r.val[1], r1, 8u); return r;
}
static inline uint16x4x2_t vtrn_u16(uint16x4_t a, uint16x4_t b) {
    uint16_t aa[4], bb[4], r0[4], r1[4]; memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    r0[0] = aa[0]; r0[1] = bb[0]; r0[2] = aa[2]; r0[3] = bb[2];
    r1[0] = aa[1]; r1[1] = bb[1]; r1[2] = aa[3]; r1[3] = bb[3];
    uint16x4x2_t r; memcpy(&r.val[0], r0, 8u); memcpy(&r.val[1], r1, 8u); return r;
}
static inline uint32x2x2_t vtrn_u32(uint32x2_t a, uint32x2_t b) {
    return vzip_u32(a, b);
}
static inline int16x8x2_t vtrnq_s16(int16x8_t a, int16x8_t b) {
    int16_t aa[8], bb[8], r0[8], r1[8]; memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    for (int i = 0; i < 8; i += 2) {
        r0[i] = aa[i]; r0[i + 1] = bb[i];
        r1[i] = aa[i + 1]; r1[i + 1] = bb[i + 1];
    }
    int16x8x2_t r; memcpy(&r.val[0], r0, 16u); memcpy(&r.val[1], r1, 16u); return r;
}
static inline int32x4x2_t vtrnq_s32(int32x4_t a, int32x4_t b) {
    int32_t aa[4], bb[4], r0[4], r1[4]; memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    r0[0] = aa[0]; r0[1] = bb[0]; r0[2] = aa[2]; r0[3] = bb[2];
    r1[0] = aa[1]; r1[1] = bb[1]; r1[2] = aa[3]; r1[3] = bb[3];
    int32x4x2_t r; memcpy(&r.val[0], r0, 16u); memcpy(&r.val[1], r1, 16u); return r;
}

static inline uint8x16x2_t vld2q_u8(const uint8_t *p) {
    uint8_t a[16], b[16];
    for (int i = 0; i < 16; i++) { a[i] = p[i * 2]; b[i] = p[i * 2 + 1]; }
    uint8x16x2_t r; memcpy(&r.val[0], a, 16u); memcpy(&r.val[1], b, 16u); return r;
}
static inline uint16x8x2_t vld2q_u16(const uint16_t *p) {
    uint16_t a[8], b[8];
    for (int i = 0; i < 8; i++) { a[i] = p[i * 2]; b[i] = p[i * 2 + 1]; }
    uint16x8x2_t r; memcpy(&r.val[0], a, 16u); memcpy(&r.val[1], b, 16u); return r;
}
static inline uint8x8_t vsli_n_u8(uint8x8_t a, uint8x8_t b, int n) {
    uint8_t aa[8], bb[8], cc[8];
    memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    uint8_t mask = (n >= 8) ? 0xffu : (uint8_t)((1u << n) - 1u);
    for (int i = 0; i < 8; i++) {
        uint8_t sh = (n >= 8) ? 0u : (uint8_t)((unsigned)bb[i] << n);
        cc[i] = (uint8_t)((aa[i] & mask) | sh);
    }
    uint8x8_t r; memcpy(&r, cc, 8u); return r;
}
static inline uint8x16_t vsliq_n_u8(uint8x16_t a, uint8x16_t b, int n) {
    uint8_t aa[16], bb[16], cc[16];
    memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    uint8_t mask = (n >= 8) ? 0xffu : (uint8_t)((1u << n) - 1u);
    for (int i = 0; i < 16; i++) {
        uint8_t sh = (n >= 8) ? 0u : (uint8_t)((unsigned)bb[i] << n);
        cc[i] = (uint8_t)((aa[i] & mask) | sh);
    }
    uint8x16_t r; memcpy(&r, cc, 16u); return r;
}
static inline uint8x8_t vsri_n_u8(uint8x8_t a, uint8x8_t b, int n) {
    uint8_t aa[8], bb[8], cc[8];
    memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    uint8_t mask = (n >= 8) ? 0xffu : (uint8_t)(0xffu << (8 - n));
    for (int i = 0; i < 8; i++) {
        uint8_t sh = (n >= 8) ? 0u : (uint8_t)((unsigned)bb[i] >> n);
        cc[i] = (uint8_t)((aa[i] & mask) | sh);
    }
    uint8x8_t r; memcpy(&r, cc, 8u); return r;
}
static inline uint8x16_t vsriq_n_u8(uint8x16_t a, uint8x16_t b, int n) {
    uint8_t aa[16], bb[16], cc[16];
    memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    uint8_t mask = (n >= 8) ? 0xffu : (uint8_t)(0xffu << (8 - n));
    for (int i = 0; i < 16; i++) {
        uint8_t sh = (n >= 8) ? 0u : (uint8_t)((unsigned)bb[i] >> n);
        cc[i] = (uint8_t)((aa[i] & mask) | sh);
    }
    uint8x16_t r; memcpy(&r, cc, 16u); return r;
}
static inline uint8x16x3_t vld3q_u8(const uint8_t *p) {
    uint8_t a[16], b[16], c[16];
    for (int i = 0; i < 16; i++) { a[i] = p[i * 3]; b[i] = p[i * 3 + 1]; c[i] = p[i * 3 + 2]; }
    uint8x16x3_t r;
    memcpy(&r.val[0], a, 16u); memcpy(&r.val[1], b, 16u); memcpy(&r.val[2], c, 16u);
    return r;
}
static inline uint8x16x4_t vld4q_u8(const uint8_t *p) {
    uint8_t a[16], b[16], c[16], d[16];
    for (int i = 0; i < 16; i++) {
        a[i] = p[i * 4]; b[i] = p[i * 4 + 1]; c[i] = p[i * 4 + 2]; d[i] = p[i * 4 + 3];
    }
    uint8x16x4_t r;
    memcpy(&r.val[0], a, 16u); memcpy(&r.val[1], b, 16u);
    memcpy(&r.val[2], c, 16u); memcpy(&r.val[3], d, 16u);
    return r;
}
static inline void vst2_u8(uint8_t *p, uint8x8x2_t v) {
    uint8_t a[8], b[8]; memcpy(a, &v.val[0], 8u); memcpy(b, &v.val[1], 8u);
    for (int i = 0; i < 8; i++) { p[i * 2] = a[i]; p[i * 2 + 1] = b[i]; }
}
static inline void vst2q_u8(uint8_t *p, uint8x16x2_t v) {
    uint8_t a[16], b[16]; memcpy(a, &v.val[0], 16u); memcpy(b, &v.val[1], 16u);
    for (int i = 0; i < 16; i++) { p[i * 2] = a[i]; p[i * 2 + 1] = b[i]; }
}
static inline void vst2q_u32(uint32_t *p, uint32x4x2_t v) {
    uint32_t a[4], b[4]; memcpy(a, &v.val[0], 16u); memcpy(b, &v.val[1], 16u);
    for (int i = 0; i < 4; i++) { p[i * 2] = a[i]; p[i * 2 + 1] = b[i]; }
}
static inline void vst3q_u8(uint8_t *p, uint8x16x3_t v) {
    uint8_t a[16], b[16], c[16];
    memcpy(a, &v.val[0], 16u); memcpy(b, &v.val[1], 16u); memcpy(c, &v.val[2], 16u);
    for (int i = 0; i < 16; i++) { p[i * 3] = a[i]; p[i * 3 + 1] = b[i]; p[i * 3 + 2] = c[i]; }
}
static inline void vst4_u8(uint8_t *p, uint8x8x4_t v) {
    uint8_t a[8], b[8], c[8], d[8];
    memcpy(a, &v.val[0], 8u); memcpy(b, &v.val[1], 8u);
    memcpy(c, &v.val[2], 8u); memcpy(d, &v.val[3], 8u);
    for (int i = 0; i < 8; i++) {
        p[i * 4] = a[i]; p[i * 4 + 1] = b[i]; p[i * 4 + 2] = c[i]; p[i * 4 + 3] = d[i];
    }
}
static inline void vst4q_u8(uint8_t *p, uint8x16x4_t v) {
    uint8_t a[16], b[16], c[16], d[16];
    memcpy(a, &v.val[0], 16u); memcpy(b, &v.val[1], 16u);
    memcpy(c, &v.val[2], 16u); memcpy(d, &v.val[3], 16u);
    for (int i = 0; i < 16; i++) {
        p[i * 4] = a[i]; p[i * 4 + 1] = b[i]; p[i * 4 + 2] = c[i]; p[i * 4 + 3] = d[i];
    }
}
static inline void vst3_u8(uint8_t *p, uint8x8x3_t v) {
    uint8_t a[8], b[8], c[8];
    memcpy(a, &v.val[0], 8u); memcpy(b, &v.val[1], 8u); memcpy(c, &v.val[2], 8u);
    for (int i = 0; i < 8; i++) { p[i * 3] = a[i]; p[i * 3 + 1] = b[i]; p[i * 3 + 2] = c[i]; }
}
static inline uint8x8x3_t vld3_dup_u8(const uint8_t *p) {
    uint8x8x3_t r;
    r.val[0] = vdup_n_u8(p[0]);
    r.val[1] = vdup_n_u8(p[1]);
    r.val[2] = vdup_n_u8(p[2]);
    return r;
}
static inline uint8x8x3_t vld3_lane_u8(const uint8_t *p, uint8x8x3_t v, int lane) {
    uint8_t a[8], b[8], c[8];
    memcpy(a, &v.val[0], 8u); memcpy(b, &v.val[1], 8u); memcpy(c, &v.val[2], 8u);
    a[lane & 7] = p[0]; b[lane & 7] = p[1]; c[lane & 7] = p[2];
    uint8x8x3_t r;
    memcpy(&r.val[0], a, 8u); memcpy(&r.val[1], b, 8u); memcpy(&r.val[2], c, 8u);
    return r;
}
static inline uint32x4_t vld1q_dup_u32(const uint32_t *p) {
    return vdupq_n_u32(*p);
}
static inline uint32x4_t vld1q_lane_u32(const uint32_t *p, uint32x4_t v, int lane) {
    uint32_t a[4]; memcpy(a, &v, 16u);
    a[lane & 3] = *p;
    uint32x4_t r; memcpy(&r, a, 16u); return r;
}
static inline void vst1_lane_u32(uint32_t *p, uint32x2_t v, int lane) {
    uint32_t a[2]; memcpy(a, &v, 8u);
    *p = a[lane & 1];
}
static inline uint32x2x4_t vld4_u32(const uint32_t *p) {
    uint32_t a[2], b[2], c[2], d[2];
    for (int i = 0; i < 2; i++) {
        a[i] = p[i * 4]; b[i] = p[i * 4 + 1]; c[i] = p[i * 4 + 2]; d[i] = p[i * 4 + 3];
    }
    uint32x2x4_t r;
    memcpy(&r.val[0], a, 8u); memcpy(&r.val[1], b, 8u);
    memcpy(&r.val[2], c, 8u); memcpy(&r.val[3], d, 8u);
    return r;
}
static inline void vst4_lane_u32(uint32_t *p, uint32x2x4_t v, int lane) {
    uint32_t a[2], b[2], c[2], d[2];
    memcpy(a, &v.val[0], 8u); memcpy(b, &v.val[1], 8u);
    memcpy(c, &v.val[2], 8u); memcpy(d, &v.val[3], 8u);
    int idx = lane & 1;
    p[0] = a[idx]; p[1] = b[idx]; p[2] = c[idx]; p[3] = d[idx];
}
static inline uint8x8_t vext_u8(uint8x8_t a, uint8x8_t b, int n) {
    uint8_t aa[8], bb[8], cc[8];
    memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    int sh = n & 7;
    for (int i = 0; i < 8; i++) {
        cc[i] = (i + sh < 8) ? aa[i + sh] : bb[i + sh - 8];
    }
    uint8x8_t r; memcpy(&r, cc, 8u); return r;
}
static inline uint16x8_t vaddl_u8(uint8x8_t a, uint8x8_t b) {
    uint8_t aa[8], bb[8]; uint16_t cc[8];
    memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    for (int i = 0; i < 8; i++) { cc[i] = (uint16_t)((uint16_t)aa[i] + (uint16_t)bb[i]); }
    uint16x8_t r; memcpy(&r, cc, 16u); return r;
}
static inline uint16x8_t vabdl_u8(uint8x8_t a, uint8x8_t b) {
    uint8_t aa[8], bb[8]; uint16_t cc[8];
    memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    for (int i = 0; i < 8; i++) {
        cc[i] = aa[i] >= bb[i] ? (uint16_t)(aa[i] - bb[i]) : (uint16_t)(bb[i] - aa[i]);
    }
    uint16x8_t r; memcpy(&r, cc, 16u); return r;
}
static inline uint16x8_t vabdq_u16(uint16x8_t a, uint16x8_t b) {
    uint16_t aa[8], bb[8], cc[8];
    memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    for (int i = 0; i < 8; i++) {
        cc[i] = aa[i] >= bb[i] ? (uint16_t)(aa[i] - bb[i]) : (uint16_t)(bb[i] - aa[i]);
    }
    uint16x8_t r; memcpy(&r, cc, 16u); return r;
}
static inline uint8x16_t vabdq_u8(uint8x16_t a, uint8x16_t b) {
    uint8_t aa[16], bb[16], cc[16];
    memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    for (int i = 0; i < 16; i++) {
        cc[i] = aa[i] >= bb[i] ? (uint8_t)(aa[i] - bb[i]) : (uint8_t)(bb[i] - aa[i]);
    }
    uint8x16_t r; memcpy(&r, cc, 16u); return r;
}

/* Additional ARM64 NEON intrinsics (stb_image_resize2, dr_flac/dr_mp3, cglm) */
static inline float32x2_t vrndm_f32(float32x2_t a) {
    float aa[2], cc[2];
    memcpy(aa, &a, 8u);
    for (int i = 0; i < 2; i++) {
        float x = aa[i];
        uint32_t u = 0u;
        memcpy(&u, &x, 4u);
        uint32_t abs_u = u & 0x7FFFFFFFu;
        if (abs_u == 0u || abs_u >= 0x4B000000u) {
            cc[i] = x;
        } else {
            int32_t ti = (int32_t)x;
            float tf = (float)ti;
            if (tf > x) { tf -= 1.0f; }
            cc[i] = tf;
        }
    }
    float32x2_t r; memcpy(&r, cc, 8u); return r;
}
static inline int32x2_t vpadd_s32(int32x2_t a, int32x2_t b) {
    uint32_t aa[2], bb[2], cc[2];
    memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    cc[0] = aa[0] + aa[1];
    cc[1] = bb[0] + bb[1];
    int32x2_t r; memcpy(&r, cc, 8u); return r;
}
static inline int32x4_t vrev64q_s32(int32x4_t a) {
    int32_t aa[4], cc[4];
    memcpy(aa, &a, 16u);
    cc[0] = aa[1]; cc[1] = aa[0]; cc[2] = aa[3]; cc[3] = aa[2];
    int32x4_t r; memcpy(&r, cc, 16u); return r;
}
static inline float32x4_t vrev64q_f32(float32x4_t a) {
    float aa[4], cc[4];
    memcpy(aa, &a, 16u);
    cc[0] = aa[1]; cc[1] = aa[0]; cc[2] = aa[3]; cc[3] = aa[2];
    float32x4_t r; memcpy(&r, cc, 16u); return r;
}
static inline uint32x4_t vshlq_u32(uint32x4_t a, int32x4_t b) {
    uint32_t aa[4], bb[4], cc[4];
    memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    for (int i = 0; i < 4; i++) {
        int s = (int)(int8_t)(bb[i] & 0xFFu);
        if (s >= 0) {
            cc[i] = (s >= 32) ? 0u : (aa[i] << s);
        } else {
            int rs = -s;
            cc[i] = (rs >= 32) ? 0u : (aa[i] >> rs);
        }
    }
    uint32x4_t r; memcpy(&r, cc, 16u); return r;
}
static inline int32x2_t vshl_s32(int32x2_t a, int32x2_t b) {
    int32_t aa[2], cc[2];
    uint32_t bb[2];
    memcpy(aa, &a, 8u); memcpy(bb, &b, 8u);
    for (int i = 0; i < 2; i++) {
        int s = (int)(int8_t)(bb[i] & 0xFFu);
        if (s >= 0) {
            cc[i] = (s >= 32) ? 0 : (int32_t)((uint32_t)aa[i] << s);
        } else {
            int rs = -s;
            if (rs >= 32) {
                cc[i] = (aa[i] < 0) ? -1 : 0;
            } else if (aa[i] < 0) {
                cc[i] = ~(int32_t)((~(uint32_t)aa[i]) >> rs);
            } else {
                cc[i] = (int32_t)((uint32_t)aa[i] >> rs);
            }
        }
    }
    int32x2_t r; memcpy(&r, cc, 8u); return r;
}
static inline uint32x4x2_t vzipq_u32(uint32x4_t a, uint32x4_t b) {
    uint32_t aa[4], bb[4], r0[4], r1[4];
    memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    r0[0] = aa[0]; r0[1] = bb[0]; r0[2] = aa[1]; r0[3] = bb[1];
    r1[0] = aa[2]; r1[1] = bb[2]; r1[2] = aa[3]; r1[3] = bb[3];
    uint32x4x2_t r;
    memcpy(&r.val[0], r0, 16u);
    memcpy(&r.val[1], r1, 16u);
    return r;
}
static inline float32x4_t vmulq_n_f32(float32x4_t a, float32_t b) {
    return vmulq_f32(a, vdupq_n_f32(b));
}
static inline float32x4_t vminq_f32(float32x4_t a, float32x4_t b) {
    float aa[4], bb[4], cc[4];
    memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    for (int i = 0; i < 4; i++) {
        float x = aa[i], y = bb[i];
        if (x != x || y != y) {
            cc[i] = x + y;
        } else if (x == y) {
            uint32_t ux = 0u, uy = 0u, uz = 0u;
            memcpy(&ux, &x, 4u); memcpy(&uy, &y, 4u);
            uz = ux | uy;
            memcpy(&cc[i], &uz, 4u);
        } else {
            cc[i] = (x < y) ? x : y;
        }
    }
    float32x4_t r; memcpy(&r, cc, 16u); return r;
}

/* ARMv8.2-A DotProd (sdot/udot) & extended NEON intrinsics */
#if defined(__ARM_FEATURE_DOTPROD)
#define vdotq_s32(r, a, b) __builtin_zeus_vsdot((int32x4_t)(r), (int8x16_t)(a), (int8x16_t)(b))
#define vdotq_u32(r, a, b) __builtin_zeus_vudot((uint32x4_t)(r), (uint8x16_t)(a), (uint8x16_t)(b))
#define vdot_s32(r, a, b)  __builtin_zeus_vsdot64((int32x2_t)(r), (int8x8_t)(a), (int8x8_t)(b))
#define vdot_u32(r, a, b)  __builtin_zeus_vudot64((uint32x2_t)(r), (uint8x8_t)(a), (uint8x8_t)(b))
#endif

/* G-NEON-1: vrndp_f32 (+ 128-bit vrndpq_f32/f64) */
#define vrndp_f32(a)  __builtin_zeus_vfrintp64((float32x2_t)(a))
#define vrndpq_f32(a) __builtin_zeus_vfrintpq((float32x4_t)(a))
#define vrndpq_f64(a) __builtin_zeus_vfrintpq((float64x2_t)(a))

/* G-NEON-2: vmaxq_f32 (+ vmaxq_f64) */
#define vmaxq_f32(a, b) __builtin_zeus_vfmaxq((float32x4_t)(a), (float32x4_t)(b))
#define vmaxq_f64(a, b) __builtin_zeus_vfmaxq((float64x2_t)(a), (float64x2_t)(b))

/* G-NEON-3: vcvtq_s32_f32 (+ vcvtq_u32_f32, vcvt_s32_f32, vcvt_u32_f32) */
#define vcvtq_s32_f32(a) __builtin_zeus_vfcvtzs((float32x4_t)(a))
#define vcvtq_u32_f32(a) __builtin_zeus_vfcvtzu((float32x4_t)(a))
static inline int32x2_t vcvt_s32_f32(float32x2_t a) {
    return vget_low_s32(vcvtq_s32_f32(vcombine_f32(a, a)));
}
static inline uint32x2_t vcvt_u32_f32(float32x2_t a) {
    return vget_low_u32(vcvtq_u32_f32(vcombine_f32(a, a)));
}

/* G-NEON-4: vshl_s64 (+ vshl_u64) — signed shift count in low 8 bits of b */
#define vshl_s64(a, b) __builtin_zeus_vsshl64((int64x1_t)(a), (int64x1_t)(b))
#define vshl_u64(a, b) __builtin_zeus_vushl64((uint64x1_t)(a), (int64x1_t)(b))

/* G-NEON-5: vqaddq_s32 (+ full 128-bit saturating add family) */
#define vqaddq_s8(a, b)  __builtin_zeus_vsqaddq((int8x16_t)(a), (int8x16_t)(b))
#define vqaddq_u8(a, b)  __builtin_zeus_vsqaddq((uint8x16_t)(a), (uint8x16_t)(b))
#define vqaddq_s16(a, b) __builtin_zeus_vsqaddq((int16x8_t)(a), (int16x8_t)(b))
#define vqaddq_u16(a, b) __builtin_zeus_vsqaddq((uint16x8_t)(a), (uint16x8_t)(b))
#define vqaddq_s32(a, b) __builtin_zeus_vsqaddq((int32x4_t)(a), (int32x4_t)(b))
#define vqaddq_u32(a, b) __builtin_zeus_vsqaddq((uint32x4_t)(a), (uint32x4_t)(b))
#define vqaddq_s64(a, b) __builtin_zeus_vsqaddq((int64x2_t)(a), (int64x2_t)(b))
#define vqaddq_u64(a, b) __builtin_zeus_vsqaddq((uint64x2_t)(a), (uint64x2_t)(b))

/* G-NEON-6: vsqrtq_f32 (+ vsqrtq_f64) */
#define vsqrtq_f32(a) __builtin_zeus_vfsqrtq((float32x4_t)(a))
#define vsqrtq_f64(a) __builtin_zeus_vfsqrtq((float64x2_t)(a))

/* G-NEON-7: SDL3 pure-C audio/video intrinsics */
static inline float32x4x2_t vzipq_f32(float32x4_t a, float32x4_t b) {
    float aa[4], bb[4], r0[4], r1[4];
    memcpy(aa, &a, 16u); memcpy(bb, &b, 16u);
    r0[0] = aa[0]; r0[1] = bb[0]; r0[2] = aa[1]; r0[3] = bb[1];
    r1[0] = aa[2]; r1[1] = bb[2]; r1[2] = aa[3]; r1[3] = bb[3];
    float32x4x2_t r;
    memcpy(&r.val[0], r0, 16u);
    memcpy(&r.val[1], r1, 16u);
    return r;
}
static inline void vst1_lane_f32(float32_t *p, float32x2_t v, int lane) {
    float a[2]; memcpy(a, &v, 8u);
    *p = a[lane & 1];
}
static inline void vst1q_lane_f32(float32_t *p, float32x4_t v, int lane) {
    float a[4]; memcpy(a, &v, 16u);
    *p = a[lane & 3];
}
static inline float32x2_t vcvt_n_f32_s32(int32x2_t a, int n) {
    int32_t aa[2]; float cc[2];
    memcpy(aa, &a, 8u);
    uint32_t sb = (uint32_t)(127 - n) << 23;
    float scale = 1.0f;
    memcpy(&scale, &sb, 4u);
    cc[0] = (float)aa[0] * scale;
    cc[1] = (float)aa[1] * scale;
    float32x2_t r; memcpy(&r, cc, 8u); return r;
}
static inline float32x4_t vcvtq_n_f32_s32(int32x4_t a, int n) {
    int32_t aa[4]; float cc[4];
    memcpy(aa, &a, 16u);
    uint32_t sb = (uint32_t)(127 - n) << 23;
    float scale = 1.0f;
    memcpy(&scale, &sb, 4u);
    for (int i = 0; i < 4; i++) { cc[i] = (float)aa[i] * scale; }
    float32x4_t r; memcpy(&r, cc, 16u); return r;
}
static inline float32x2_t vcvt_n_f32_u32(uint32x2_t a, int n) {
    uint32_t aa[2]; float cc[2];
    memcpy(aa, &a, 8u);
    uint32_t sb = (uint32_t)(127 - n) << 23;
    float scale = 1.0f;
    memcpy(&scale, &sb, 4u);
    cc[0] = (float)aa[0] * scale;
    cc[1] = (float)aa[1] * scale;
    float32x2_t r; memcpy(&r, cc, 8u); return r;
}
static inline float32x4_t vcvtq_n_f32_u32(uint32x4_t a, int n) {
    uint32_t aa[4]; float cc[4];
    memcpy(aa, &a, 16u);
    uint32_t sb = (uint32_t)(127 - n) << 23;
    float scale = 1.0f;
    memcpy(&scale, &sb, 4u);
    for (int i = 0; i < 4; i++) { cc[i] = (float)aa[i] * scale; }
    float32x4_t r; memcpy(&r, cc, 16u); return r;
}
static inline uint64x1_t vcreate_u64(uint64_t a) { uint64x1_t r; memcpy(&r, &a, 8u); return r; }
static inline int64x1_t  vcreate_s64(uint64_t a) { int64x1_t  r; memcpy(&r, &a, 8u); return r; }
static inline uint32x2_t vcreate_u32(uint64_t a) { uint32x2_t r; memcpy(&r, &a, 8u); return r; }
static inline int32x2_t  vcreate_s32(uint64_t a) { int32x2_t  r; memcpy(&r, &a, 8u); return r; }
static inline uint16x4_t vcreate_u16(uint64_t a) { uint16x4_t r; memcpy(&r, &a, 8u); return r; }
static inline int16x4_t  vcreate_s16(uint64_t a) { int16x4_t  r; memcpy(&r, &a, 8u); return r; }
static inline uint8x8_t  vcreate_u8(uint64_t a)  { uint8x8_t  r; memcpy(&r, &a, 8u); return r; }
static inline int8x8_t   vcreate_s8(uint64_t a)  { int8x8_t   r; memcpy(&r, &a, 8u); return r; }
static inline float32x2_t vcreate_f32(uint64_t a) { float32x2_t r; memcpy(&r, &a, 8u); return r; }

#define vrshrn_n_s16(a, n) __builtin_zeus_vrshrn((int16x8_t)(a), (n))
#define vrshrn_n_u16(a, n) __builtin_zeus_vrshrn((uint16x8_t)(a), (n))
#define vrshrn_n_s32(a, n) __builtin_zeus_vrshrn((int32x4_t)(a), (n))
#define vrshrn_n_u32(a, n) __builtin_zeus_vrshrn((uint32x4_t)(a), (n))
#define vrshrn_n_s64(a, n) __builtin_zeus_vrshrn((int64x2_t)(a), (n))
#define vrshrn_n_u64(a, n) __builtin_zeus_vrshrn((uint64x2_t)(a), (n))

#define vmlsl_u8(acc, a, b)    vsubq_u16((uint16x8_t)(acc), vmull_u8((a), (b)))
#define vmlsl_s8(acc, a, b)    vsubq_s16((int16x8_t)(acc), vmull_s8((a), (b)))
#define vmlsl_u16(acc, a, b)   vsubq_u32((uint32x4_t)(acc), vmull_u16((a), (b)))
#define vmlsl_s16(acc, a, b)   vsubq_s32((int32x4_t)(acc), vmull_s16((a), (b)))
#define vmlsl_u32(acc, a, b)   vsubq_u64((uint64x2_t)(acc), vmull_u32((a), (b)))
#define vmlsl_s32(acc, a, b)   vsubq_s64((int64x2_t)(acc), vmull_s32((a), (b)))
#define vmlsl_n_u16(acc, a, c) vsubq_u32((uint32x4_t)(acc), vmull_u16((a), vdup_n_u16(c)))
#define vmlsl_n_s16(acc, a, c) vsubq_s32((int32x4_t)(acc), vmull_s16((a), vdup_n_s16(c)))
#define vmlsl_n_u32(acc, a, c) vsubq_u64((uint64x2_t)(acc), vmull_u32((a), vdup_n_u32(c)))
#define vmlsl_n_s32(acc, a, c) vsubq_s64((int64x2_t)(acc), vmull_s32((a), vdup_n_s32(c)))

/* --- ARMv8.0 FP16 <-> FP32 Vector Conversions & ARMv8.2-A FP16 Vector Arithmetic --- */
#define vcvt_f32_f16(a)          __builtin_zeus_vfcvtl_f32_f16((float16x4_t)(a))
#define vcvt_high_f32_f16(a)     __builtin_zeus_vfcvtl2_f32_f16((float16x8_t)(a))
#define vcvt_f16_f32(a)          __builtin_zeus_vfcvtn_f16_f32((float32x4_t)(a))
#define vcvt_high_f16_f32(lo, hi) __builtin_zeus_vfcvtn2_f16_f32((float16x4_t)(lo), (float32x4_t)(hi))

#if defined(__ARM_FEATURE_FP16_VECTOR_ARITHMETIC)
#define vaddq_f16(a, b)      __builtin_zeus_vfadd_f16((float16x8_t)(a), (float16x8_t)(b))
#define vadd_f16(a, b)       __builtin_zeus_vfadd_f16((float16x4_t)(a), (float16x4_t)(b))
#define vsubq_f16(a, b)      __builtin_zeus_vfsub_f16((float16x8_t)(a), (float16x8_t)(b))
#define vsub_f16(a, b)       __builtin_zeus_vfsub_f16((float16x4_t)(a), (float16x4_t)(b))
#define vmulq_f16(a, b)      __builtin_zeus_vfmul_f16((float16x8_t)(a), (float16x8_t)(b))
#define vmul_f16(a, b)       __builtin_zeus_vfmul_f16((float16x4_t)(a), (float16x4_t)(b))
#define vmulq_n_f16(a, b)    vmulq_f16((a), vdupq_n_f16(b))
#define vmul_n_f16(a, b)     vmul_f16((a), vdup_n_f16(b))
#define vdivq_f16(a, b)      __builtin_zeus_vfdiv_f16((float16x8_t)(a), (float16x8_t)(b))
#define vdiv_f16(a, b)       __builtin_zeus_vfdiv_f16((float16x4_t)(a), (float16x4_t)(b))
#define vfmaq_f16(r, a, b)   __builtin_zeus_vfmla_f16((float16x8_t)(r), (float16x8_t)(a), (float16x8_t)(b))
#define vfma_f16(r, a, b)    __builtin_zeus_vfmla_f16((float16x4_t)(r), (float16x4_t)(a), (float16x4_t)(b))
#define vfmsq_f16(r, a, b)   __builtin_zeus_vfmls_f16((float16x8_t)(r), (float16x8_t)(a), (float16x8_t)(b))
#define vfms_f16(r, a, b)    __builtin_zeus_vfmls_f16((float16x4_t)(r), (float16x4_t)(a), (float16x4_t)(b))
#define vnegq_f16(a)         __builtin_zeus_vfneg_f16((float16x8_t)(a))
#define vneg_f16(a)          __builtin_zeus_vfneg_f16((float16x4_t)(a))
#define vabsq_f16(a)         __builtin_zeus_vfabs_f16((float16x8_t)(a))
#define vabs_f16(a)          __builtin_zeus_vfabs_f16((float16x4_t)(a))
#define vsqrtq_f16(a)        __builtin_zeus_vfsqrt_f16((float16x8_t)(a))
#define vsqrt_f16(a)         __builtin_zeus_vfsqrt_f16((float16x4_t)(a))
#define vmaxq_f16(a, b)      __builtin_zeus_vfmax_f16((float16x8_t)(a), (float16x8_t)(b))
#define vmax_f16(a, b)       __builtin_zeus_vfmax_f16((float16x4_t)(a), (float16x4_t)(b))
#define vminq_f16(a, b)      __builtin_zeus_vfmin_f16((float16x8_t)(a), (float16x8_t)(b))
#define vmin_f16(a, b)       __builtin_zeus_vfmin_f16((float16x4_t)(a), (float16x4_t)(b))
#endif

/* --- ARMv8 Crypto Extension (AES & SHA-256) --- */
#if defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_AES)
#define vaeseq_u8(data, key)  __builtin_zeus_vaese((uint8x16_t)(data), (uint8x16_t)(key))
#define vaesdq_u8(data, key)  __builtin_zeus_vaesd((uint8x16_t)(data), (uint8x16_t)(key))
#define vaesmcq_u8(data)      __builtin_zeus_vaesmc((uint8x16_t)(data))
#define vaesimcq_u8(data)     __builtin_zeus_vaesimc((uint8x16_t)(data))
#endif

#if defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_SHA2)
#define vsha256hq_u32(abcd, efgh, wk)   __builtin_zeus_vsha256h((uint32x4_t)(abcd), (uint32x4_t)(efgh), (uint32x4_t)(wk))
#define vsha256h2q_u32(efgh, abcd, wk)  __builtin_zeus_vsha256h2((uint32x4_t)(efgh), (uint32x4_t)(abcd), (uint32x4_t)(wk))
#define vsha256su0q_u32(w0_3, w4_7)     __builtin_zeus_vsha256su0((uint32x4_t)(w0_3), (uint32x4_t)(w4_7))
#define vsha256su1q_u32(w0_3, w8_11, w12_15) __builtin_zeus_vsha256su1((uint32x4_t)(w0_3), (uint32x4_t)(w8_11), (uint32x4_t)(w12_15))
#endif

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_BUILTIN_ARM_NEON_H */
