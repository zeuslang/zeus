/* Deterministic differential & hardware-codegen test for ZEUS <arm_neon.h>.
 * Compiles cleanly under strict ISO C11 -Wall -Wextra -Werror -Wpedantic
 * -Wshadow -Wconversion -Wsign-conversion -Wcast-qual AND -fsafe-c. */
#include <arm_neon.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if !defined(__ARM_NEON) || !defined(__ARM_ARCH)
#  error "Expected ARM64 NEON predefined macros"
#endif
#if defined(__ZEUS__) && !defined(__ARM_NEON__)
#  error "Expected ZEUS __ARM_NEON__ predefined macro"
#endif
#if defined(__APPLE__) && !defined(__ARM_FEATURE_DOTPROD)
#  error "Expected __ARM_FEATURE_DOTPROD predefined on arm64-darwin"
#endif
#if defined(__APPLE__) && !defined(__ARM_FEATURE_FP16_VECTOR_ARITHMETIC)
#  error "Expected __ARM_FEATURE_FP16_VECTOR_ARITHMETIC predefined on arm64-darwin"
#endif
#if defined(__ARM_FEATURE_FP16_VECTOR_ARITHMETIC)
_Static_assert(sizeof(__fp16) == 2u, "__fp16 must be 2 bytes");
_Static_assert(sizeof(float16_t) == 2u, "float16_t must be 2 bytes");
_Static_assert(sizeof(float16x4_t) == 8u, "float16x4_t must be 8 bytes");
_Static_assert(sizeof(float16x8_t) == 16u, "float16x8_t must be 16 bytes");
#endif

static uint32_t hash_bytes(const uint8_t *b, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0u; i < n; i++) {
        h ^= (uint32_t)b[i];
        h *= 16777619u;
    }
    return h;
}

/* Hot-path kernel 1: VT printable-ASCII 16-byte scanner (matches emptty vt_parser.c) */
__attribute__((noinline))
static size_t vt_scan_printable_neon(const uint8_t *buf, size_t len) {
    size_t i = 0u;
    uint8x16_t lo = vdupq_n_u8(0x20u);
    uint8x16_t hi = vdupq_n_u8(0x7eu);
    while (i + 16u <= len) {
        uint8x16_t v = vld1q_u8(buf + i);
        uint8x16_t ok = vandq_u8(vcgeq_u8(v, lo), vcleq_u8(v, hi));
        if (vminvq_u8(ok) == 0u) {
            break;
        }
        i += 16u;
    }
    while (i < len && buf[i] >= 0x20u && buf[i] <= 0x7eu) {
        i++;
    }
    return i;
}

/* Hot-path kernel 2: Table lookup + ext + bitselect + shifts */
__attribute__((noinline))
static void neon_tbl_ext_bsl_shift(const uint8_t *src, const uint8_t *idx, uint8_t *dst) {
    uint8x16_t a = vld1q_u8(src);
    uint8x16_t b = vld1q_u8(src + 16);
    uint8x16_t m = vld1q_u8(idx);
    uint8x16_t t = vqtbl1q_u8(a, m);
    uint8x16_t e = vextq_u8(a, b, 5);
    uint8x16_t mask = vcgtq_u8(t, e);
    uint8x16_t s = vbslq_u8(mask, vaddq_u8(t, e), vsubq_u8(e, t));
    uint8x16_t sh = vorrq_u8(vshlq_n_u8(s, 3), vshrq_n_u8(s, 5));
    vst1q_u8(dst, sh);
}

/* Hot-path kernel 3: Float32x4 + Float64x2 arithmetic & reductions */
__attribute__((noinline))
static double neon_fp_kernel(const float *fa, const float *fb, const double *da, const double *db) {
    float32x4_t va = vld1q_f32(fa);
    float32x4_t vb = vld1q_f32(fb);
    float32x4_t vc = vaddq_f32(vmulq_f32(va, vb), vdupq_n_f32(1.5f));
    float32x4_t vd = vdivq_f32(vc, vdupq_n_f32(2.0f));
    float s32 = vaddvq_f32(vd);

    float64x2_t wa = vld1q_f64(da);
    float64x2_t wb = vld1q_f64(db);
    float64x2_t wc = vsubq_f64(vmulq_f64(wa, wb), vdupq_n_f64(0.25));
    double s64 = vaddvq_f64(wc);
    return (double)s32 + s64;
}

/* Hot-path kernel 4: RGB24 -> RGBA32 interleave (matches emptty vt_gfx.c) */
__attribute__((noinline))
static void neon_rgb24_to_rgba32(const uint8_t *rgb, uint8_t *rgba, size_t pixels) {
    size_t i = 0u;
    uint8x16_t alpha = vdupq_n_u8(0xffu);
    while (i + 16u <= pixels) {
        uint8x16x3_t in = vld3q_u8(rgb + i * 3u);
        uint8x16x4_t out;
        out.val[0] = in.val[0];
        out.val[1] = in.val[1];
        out.val[2] = in.val[2];
        out.val[3] = alpha;
        vst4q_u8(rgba + i * 4u, out);
        i += 16u;
    }
    for (; i < pixels; i++) {
        rgba[i * 4u + 0u] = rgb[i * 3u + 0u];
        rgba[i * 4u + 1u] = rgb[i * 3u + 1u];
        rgba[i * 4u + 2u] = rgb[i * 3u + 2u];
        rgba[i * 4u + 3u] = 0xffu;
    }
}

/* Hot-path kernel 5: Widening, narrowing, 64-bit, mul-acc, reinterpret */
__attribute__((noinline))
static uint64_t neon_widen_narrow_mul(const uint8_t *a, const uint8_t *b) {
    uint8x8_t a8 = vld1_u8(a);
    uint8x8_t b8 = vld1_u8(b);
    uint8x8_t h = vhadd_u8(a8, b8);
    uint16x8_t w = vaddl_u8(h, vext_u8(a8, b8, 3));
    uint16x8_t d = vabdl_u8(a8, b8);
    uint16x8_t ad = vabdq_u16(w, d);
    uint8x8_t n8 = vmovn_u16(ad);
    uint8x16_t q8 = vcombine_u8(n8, h);
    uint32x4_t q32 = vreinterpretq_u32_u8(q8);
    uint64x2_t acc = vdupq_n_u64(0x123456789abcdef0ull);
    acc = vmlal_u32(acc, vget_low_u32(q32), vget_high_u32(q32));
    acc = vmlal_high_u32(acc, q32, vdupq_n_u32(0x9e3779b1u));
    return vaddvq_u64(acc);
}

/* Hot-path kernel 6: Campaign 22 ARMv8.2-A sdot / udot (128-bit & 64-bit) */
#if defined(__ARM_FEATURE_DOTPROD)
__attribute__((noinline))
static uint64_t neon_dotprod_kernel(const int8_t *sa, const int8_t *sb,
                                    const uint8_t *ua, const uint8_t *ub) {
    int32x4_t acc_s = vdupq_n_s32(17);
    uint32x4_t acc_u = vdupq_n_u32(23u);
    for (size_t k = 0u; k < 64u; k += 16u) {
        int8x16_t va = vld1q_s8(sa + k);
        int8x16_t vb = vld1q_s8(sb + k);
        acc_s = vdotq_s32(acc_s, va, vb);
        uint8x16_t vua = vld1q_u8(ua + k);
        uint8x16_t vub = vld1q_u8(ub + k);
        acc_u = vdotq_u32(acc_u, vua, vub);
    }
    /* Self-dot and 64-bit sdot/udot */
    int8x16_t vs0 = vld1q_s8(sa);
    acc_s = vdotq_s32(acc_s, vs0, vs0);
    int32x2_t d_s = vdot_s32(vdup_n_s32(-5), vld1_s8(sa), vld1_s8(sb));
    uint32x2_t d_u = vdot_u32(vdup_n_u32(9u), vld1_u8(ua), vld1_u8(ub));
    uint32_t s_sum = (uint32_t)vaddvq_s32(acc_s) ^ (uint32_t)vget_lane_s32(d_s, 0) ^
                     ((uint32_t)vget_lane_s32(d_s, 1) * 3u);
    uint32_t u_sum = vaddvq_u32(acc_u) ^ vget_lane_u32(d_u, 0) ^
                     (vget_lane_u32(d_u, 1) * 5u);
    return ((uint64_t)s_sum << 32) | (uint64_t)u_sum;
}
#endif

/* Hot-path kernel 7: extended ARM64 NEON intrinsics */
__attribute__((noinline))
static uint32_t neon_ext_c22_kernel(void) {
    uint8_t digest_buf[128];
    size_t dpos = 0u;

    /* G-NEON-1: vrndp_f32 */
    float r_in[4] = { -3.7f, -0.5f, 0.1f, 2.5f };
    float32x2_t rp0 = vrndp_f32(vld1_f32(r_in));
    float32x2_t rp1 = vrndp_f32(vld1_f32(r_in + 2));
    float rp_out[4];
    vst1_f32(rp_out, rp0);
    vst1_f32(rp_out + 2, rp1);
    memcpy(digest_buf + dpos, rp_out, 16u); dpos += 16u;

    /* G-NEON-2 & G-NEON-6: vmaxq_f32 & vsqrtq_f32 */
    float fa[4] = { -4.0f, 0.0f, 9.0f, 2.25f };
    float fb[4] = { 1.0f, 16.0f, 4.0f, 6.25f };
    float32x4_t fmx = vmaxq_f32(vld1q_f32(fa), vld1q_f32(fb));
    float32x4_t fsq = vsqrtq_f32(fmx);
    float fsq_out[4];
    vst1q_f32(fsq_out, fsq);
    memcpy(digest_buf + dpos, fsq_out, 16u); dpos += 16u;

    /* G-NEON-3: vcvtq_s32_f32 */
    float cv_in[4] = { -100.9f, -0.9f, 42.7f, 1e20f };
    int32x4_t cv_s = vcvtq_s32_f32(vld1q_f32(cv_in));
    int32_t cv_out[4];
    vst1q_s32(cv_out, cv_s);
    memcpy(digest_buf + dpos, cv_out, 16u); dpos += 16u;

    /* G-NEON-4: vshl_s64 (positive left shift, negative arithmetic right shift, >=64/-64) */
    int64_t sh_vals[4] = { -0x123456789abcLL, 0x0fedcba98765LL, -1LL, 1LL };
    int64_t sh_amts[4] = { 7, -11, -63, 62 };
    int64_t sh_out[4];
    for (int i = 0; i < 4; i++) {
        int64x1_t va = vcreate_s64((uint64_t)sh_vals[i]);
        int64x1_t vb = vcreate_s64((uint64_t)sh_amts[i]);
        sh_out[i] = vget_lane_s64(vshl_s64(va, vb), 0);
    }
    memcpy(digest_buf + dpos, sh_out, 32u); dpos += 32u;

    /* G-NEON-5: vqaddq_s32 (positive & negative saturation) */
    int32_t qa[4] = { 2147483640, -2147483640, 1000, -500 };
    int32_t qb[4] = { 100, -100, -250, 750 };
    int32x4_t qsum = vqaddq_s32(vld1q_s32(qa), vld1q_s32(qb));
    int32_t qout[4];
    vst1q_s32(qout, qsum);
    memcpy(digest_buf + dpos, qout, 16u); dpos += 16u;

    /* G-NEON-7: vzipq_f32, vst1_lane_f32, vcvt_n_f32_s32, vcreate_u64, vrshrn_n_s32, vmlsl_n_u16 */
    float32x4x2_t zp = vzipq_f32(vld1q_f32(fa), vld1q_f32(fb));
    float lane_tmp[2] = { 0.0f, 0.0f };
    vst1_lane_f32(&lane_tmp[0], vget_low_f32(zp.val[0]), 1);
    vst1_lane_f32(&lane_tmp[1], vget_high_f32(zp.val[1]), 0);
    memcpy(digest_buf + dpos, lane_tmp, 8u); dpos += 8u;

    int32_t fp_in[2] = { -1024, 32767 };
    float32x2_t fpn = vcvt_n_f32_s32(vld1_s32(fp_in), 5);
    float fpn_out[2];
    vst1_f32(fpn_out, fpn);
    memcpy(digest_buf + dpos, fpn_out, 8u); dpos += 8u;

    uint64x1_t cr = vcreate_u64(0x1122334455667788ULL);
    uint64_t cr_v = vget_lane_u64(cr, 0);
    memcpy(digest_buf + dpos, &cr_v, 8u); dpos += 8u;

    int32_t rsh_in[4] = { 100, -100, 16, -16 };
    int16x4_t rsh = vrshrn_n_s32(vld1q_s32(rsh_in), 5);
    int16_t rsh_out[4];
    vst1_s16(rsh_out, rsh);
    memcpy(digest_buf + dpos, rsh_out, 8u); dpos += 8u;

    uint32_t m_acc[4] = { 100000u, 200000u, 50u, 400000u };
    uint16_t m_b[4] = { 100u, 250u, 10u, 500u };
    uint32x4_t mlsl = vmlsl_n_u16(vld1q_u32(m_acc), vld1_u16(m_b), 77u);
    uint32_t h_mlsl = vaddvq_u32(mlsl);
    return hash_bytes(digest_buf, dpos) ^ h_mlsl;
}

/* vshll_n_{s,u}{8,16,32} at max shift (8/16/32 -> ARM64 SHLL) */
static uint64_t neon_vshll_max_shift_kernel(void) {
    uint8_t  u8[8]  = { 1u, 0xffu, 2u, 3u, 4u, 5u, 6u, 7u };
    uint16_t u16[4] = { 1u, 0xffffu, 2u, 3u };
    uint32_t u32[2] = { 1u, 0xffffffffu };
    int8_t   s8[8]  = { -1, 127, -128, 2, 3, 4, 5, 6 };
    int16_t  s16[4] = { -1, 32767, -32768, 2 };
    int32_t  s32[2] = { -1, 2147483647 };
    uint16_t ou16[8]; uint32_t ou32[4]; uint64_t ou64[2];
    int16_t  os16[8]; int32_t  os32[4]; int64_t  os64[2];
    vst1q_u16(ou16, vshll_n_u8(vld1_u8(u8), 8));
    vst1q_u32(ou32, vshll_n_u16(vld1_u16(u16), 16));
    vst1q_u64(ou64, vshll_n_u32(vld1_u32(u32), 32));
    vst1q_s16(os16, vshll_n_s8(vld1_s8(s8), 8));
    vst1q_s32(os32, vshll_n_s16(vld1_s16(s16), 16));
    vst1q_s64(os64, vshll_n_s32(vld1_s32(s32), 32));
    return (uint64_t)ou16[0] ^ ((uint64_t)ou16[1] << 3) ^
           ((uint64_t)ou32[0] << 7) ^ ((uint64_t)ou32[1] << 11) ^
           ou64[0] ^ (ou64[1] >> 1) ^
           (uint64_t)(uint16_t)os16[0] ^ ((uint64_t)(uint16_t)os16[2] << 5) ^
           ((uint64_t)(uint32_t)os32[0] << 9) ^ (uint64_t)os64[0];
}

/* ARMv8.2-A FP16 vector arithmetic, conversions, and mai_gguf-style F16 dot products */
#if defined(__ARM_FEATURE_FP16_VECTOR_ARITHMETIC)
__attribute__((noinline))
static uint32_t neon_fp16_ops_kernel(const float *src_a, const float *src_b, size_t n) {
    float16_t ha[32];
    float16_t hb[32];
    float16_t hout[32];
    uint8_t digest[128];
    size_t dpos = 0u;

    /* Convert F32 -> F16 via vcvt_f16_f32 + vcvt_high_f16_f32 + vst1q_f16 / vst1_f16 */
    for (size_t i = 0u; i + 8u <= n && i + 8u <= 32u; i += 8u) {
        float16x4_t lo_a = vcvt_f16_f32(vld1q_f32(src_a + i));
        float16x8_t q_a = vcvt_high_f16_f32(lo_a, vld1q_f32(src_a + i + 4u));
        vst1q_f16(ha + i, q_a);
        float16x4_t lo_b = vcvt_f16_f32(vld1q_f32(src_b + i));
        float16x4_t hi_b = vcvt_f16_f32(vld1q_f32(src_b + i + 4u));
        vst1_f16(hb + i, lo_b);
        vst1_f16(hb + i + 4u, hi_b);
    }

    /* 128-bit & 64-bit FP16 arithmetic: vdupq_n_f16, vaddq_f16, vsubq_f16, vmulq_f16, vfmaq_f16 */
    float16x8_t acc = vdupq_n_f16((float16_t)0.25f);
    float16x8_t scale = vdupq_n_f16((float16_t)1.5f);
    for (size_t i = 0u; i + 8u <= n && i + 8u <= 32u; i += 8u) {
        float16x8_t va = vld1q_f16(ha + i);
        float16x8_t vb = vld1q_f16(hb + i);
        float16x8_t sm = vaddq_f16(va, vb);
        float16x8_t df = vsubq_f16(va, vb);
        float16x8_t pr = vmulq_f16(sm, scale);
        acc = vfmaq_f16(acc, pr, df);
        vst1q_f16(hout + i, acc);
    }
    /* Exercise 4-lane FP16 ops + vget_low_f16 / vget_high_f16 + vcvt_high_f32_f16 */
    float16x4_t lo4 = vget_low_f16(acc);
    float16x4_t hi4 = vget_high_f16(acc);
    float16x4_t r4 = vfma_f16(vadd_f16(lo4, hi4), vmul_f16(lo4, hi4), vdup_n_f16((float16_t)0.5f));
    float32x4_t f_lo = vcvt_f32_f16(r4);
    float32x4_t f_hi = vcvt_high_f32_f16(acc);
    float fout[8];
    vst1q_f32(fout, f_lo);
    vst1q_f32(fout + 4, f_hi);
    memcpy(digest + dpos, fout, sizeof(fout)); dpos += sizeof(fout);
    memcpy(digest + dpos, hout, 64u); dpos += 64u;

    /* mai_gguf-style F16 x F16 and F16 x F32 dot-product loops + scalar simd_f16_to_f32 */
    uint16_t ua[32], ub[32];
    memcpy(ua, ha, sizeof(ua));
    memcpy(ub, hb, sizeof(ub));
    float32x4_t dacc0 = vdupq_n_f32(0.0f);
    float32x4_t dacc1 = vdupq_n_f32(0.0f);
    for (size_t i = 0u; i + 8u <= n && i + 8u <= 32u; i += 8u) {
        uint16x8_t va = vld1q_u16(ua + i);
        uint16x8_t vb = vld1q_u16(ub + i);
        float32x4_t fa0 = vcvt_f32_f16(vreinterpret_f16_u16(vget_low_u16(va)));
        float32x4_t fb0 = vcvt_f32_f16(vreinterpret_f16_u16(vget_low_u16(vb)));
        float32x4_t fa1 = vcvt_f32_f16(vreinterpret_f16_u16(vget_high_u16(va)));
        float32x4_t fb1 = vcvt_f32_f16(vreinterpret_f16_u16(vget_high_u16(vb)));
        dacc0 = vfmaq_f32(dacc0, fa0, fb0);
        dacc1 = vfmaq_f32(dacc1, fa1, fb1);
    }
    float32x4_t dsum = vaddq_f32(dacc0, dacc1);
    float dot_f16 = vgetq_lane_f32(dsum, 0) + vgetq_lane_f32(dsum, 1) +
                    vgetq_lane_f32(dsum, 2) + vgetq_lane_f32(dsum, 3);
    /* Scalar simd_f16_to_f32 idiom + direct (float)float16_t cast */
    uint16x4_t vsc = vdup_n_u16(ua[5]);
    float s0 = vgetq_lane_f32(vcvt_f32_f16(vreinterpret_f16_u16(vsc)), 0);
    float s1 = (float)ha[5];
    float summary[3] = { dot_f16, s0, s1 };
    memcpy(digest + dpos, summary, sizeof(summary)); dpos += sizeof(summary);
    return hash_bytes(digest, dpos);
}
#endif

int main(void) {
    /* 1. VT scanner */
    uint8_t text[64];
    for (size_t i = 0u; i < sizeof(text); i++) {
        text[i] = (uint8_t)('A' + (i % 26u));
    }
    text[51] = 0x1bu; /* ESC */
    size_t n_print = vt_scan_printable_neon(text, sizeof(text));
    printf("vt_scan=%zu\n", n_print);

    /* 2. TBL + EXT + BSL + shifts */
    uint8_t src[32], idx[16], dst[16];
    for (size_t i = 0u; i < 32u; i++) { src[i] = (uint8_t)(i * 7u + 11u); }
    for (size_t i = 0u; i < 16u; i++) { idx[i] = (uint8_t)((i * 5u + 3u) & 19u); } /* includes OOB >=16 -> 0 */
    neon_tbl_ext_bsl_shift(src, idx, dst);
    printf("tbl_ext_bsl=%08x\n", hash_bytes(dst, sizeof(dst)));

    /* 3. Signed/unsigned compare, min/max, reductions, bitwise */
    int16_t s16a[8] = { -100, 0, 50, -32768, 32767, 12, -1, 42 };
    int16_t s16b[8] = { -200, 0, 100, -1, 100, 12, -2, 41 };
    int16x8_t va16 = vld1q_s16(s16a);
    int16x8_t vb16 = vld1q_s16(s16b);
    int16x8_t vmin16 = vminq_s16(va16, vb16);
    int16x8_t vmax16 = vmaxq_s16(va16, vb16);
    uint16x8_t cmp16 = vceqq_s16(va16, vb16);
    int16x8_t sel16 = vbslq_s16(cmp16, vaddq_s16(vmin16, vmax16), vsubq_s16(vmax16, vmin16));
    int16x8_t shr16 = vshrq_n_s16(sel16, 2);
    int16_t out16[8];
    uint8_t out16_b[16];
    vst1q_s16(out16, shr16);
    memcpy(out16_b, out16, sizeof(out16_b));
    uint32_t h16 = hash_bytes(out16_b, sizeof(out16_b));
    unsigned sum_u16 = (unsigned)vaddvq_u16(vreinterpretq_u16_s16(shr16));
    printf("s16_ops=%08x sum_u16=%u\n", h16, sum_u16);

    int32_t s32a[4] = { -10, 20, -30000, 40000 };
    int32_t s32b[4] = { 5, -3, 7, 11 };
    int32x4_t va32 = vld1q_s32(s32a);
    int32x4_t vb32 = vld1q_s32(s32b);
    int32x4_t p32 = vmulq_s32(va32, vb32);
    int32x4_t m32 = vbicq_s32(vmvnq_s32(p32), veorq_s32(va32, vb32));
    int s32_sum = (int)vaddvq_s32(m32);
    unsigned u32_min = (unsigned)vminvq_u32(vreinterpretq_u32_s32(m32));
    unsigned u32_max = (unsigned)vmaxvq_u32(vreinterpretq_u32_s32(m32));
    printf("s32_sum=%d u32_min=%u u32_max=%u\n", s32_sum, u32_min, u32_max);

    /* 4. Float32x4 & Float64x2 */
    float fa[4] = { 1.25f, -2.5f, 3.75f, 4.0f };
    float fb[4] = { 2.0f, 3.0f, -1.5f, 0.5f };
    double da[2] = { 10.5, -3.25 };
    double db[2] = { 2.0, 4.0 };
    printf("fp=%.6f\n", neon_fp_kernel(fa, fb, da, db));

    /* 5. RGB24 -> RGBA32 */
    uint8_t rgb[36 * 3], rgba[36 * 4];
    for (size_t i = 0u; i < sizeof(rgb); i++) { rgb[i] = (uint8_t)((i * 13u + 5u) & 0xffu); }
    neon_rgb24_to_rgba32(rgb, rgba, 36u);
    printf("rgb24_rgba32=%08x\n", hash_bytes(rgba, sizeof(rgba)));

    /* 6. Widening/narrowing/64-bit/vmlal */
    printf("widen_mul=%016llx\n", (unsigned long long)neon_widen_narrow_mul(src, src + 8));

    /* 7. Campaign 22 ARMv8.2-A sdot/udot */
#if defined(__ARM_FEATURE_DOTPROD)
    int8_t dsa[64], dsb[64];
    uint8_t dua[64], dub[64];
    for (size_t i = 0u; i < 64u; i++) {
        dsa[i] = (int8_t)((int)(i * 17u) - 128);
        dsb[i] = (int8_t)((int)(127 - (int)(i * 9u)));
        dua[i] = (uint8_t)((i * 23u + 5u) & 0xffu);
        dub[i] = (uint8_t)((255u - i * 3u) & 0xffu);
    }
    printf("dotprod=%016llx\n", (unsigned long long)neon_dotprod_kernel(dsa, dsb, dua, dub));
#endif

    /* 8. G-NEON-1..7 intrinsics and vshll_n_* max shift */
    printf("ext_neon_c22=%08x\n", neon_ext_c22_kernel());
    printf("vshll_max=%016llx\n", (unsigned long long)neon_vshll_max_shift_kernel());

    /* 9. ARMv8.2-A FP16 conversions, vector arithmetic & F16 dot-product loop */
#if defined(__ARM_FEATURE_FP16_VECTOR_ARITHMETIC)
    float fp16_a[32], fp16_b[32];
    for (size_t i = 0u; i < 32u; i++) {
        fp16_a[i] = (float)((int)(i % 9u) - 4) * 0.25f;
        fp16_b[i] = (float)((int)((i * 3u) % 7u) - 3) * 0.5f;
    }
    printf("fp16_ops=%08x\n", neon_fp16_ops_kernel(fp16_a, fp16_b, 32u));
#endif

    return 0;
}
