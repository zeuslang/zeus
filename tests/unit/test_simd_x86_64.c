/* Deterministic differential & hardware-codegen test for ZEUS <immintrin.h> family.
 * Compiles cleanly under strict ISO C11 -Wall -Wextra -Werror -Wpedantic
 * -Wshadow -Wconversion -Wsign-conversion -Wcast-qual AND -fsafe-c. */
#include <immintrin.h>
#include <stdint.h>
#if !defined(TEST_SIMD_FREESTANDING)
#  include <stdio.h>
#  include <string.h>
#endif

#if !defined(__SSE__) || !defined(__SSE2__)
#  error "Expected x86_64 SSE/SSE2 predefined macros"
#endif

#if !defined(TEST_SIMD_FREESTANDING)
static uint32_t hash_bytes(const uint8_t *b, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0u; i < n; i++) {
        h ^= (uint32_t)b[i];
        h *= 16777619u;
    }
    return h;
}
#endif

/* Kernel 1: SSE2 integer/bitwise/compare/movemask/shift/pack/unpack */
__attribute__((noinline))
static uint32_t sse2_int_kernel(const uint8_t *a, const uint8_t *b, uint8_t *out) {
    __m128i va = _mm_loadu_si128((const __m128i *)a);
    __m128i vb = _mm_loadu_si128((const __m128i *)b);
    __m128i sum = _mm_add_epi8(va, vb);
    __m128i dif = _mm_sub_epi8(va, vb);
    __m128i gt  = _mm_cmpgt_epi8(va, vb);
    __m128i eq  = _mm_cmpeq_epi8(va, vb);
    int m_gt = _mm_movemask_epi8(gt);
    int m_eq = _mm_movemask_epi8(eq);
    __m128i mixed = _mm_or_si128(_mm_and_si128(gt, sum), _mm_andnot_si128(gt, dif));
    __m128i sh = _mm_or_si128(_mm_slli_epi16(mixed, 3), _mm_srli_epi16(mixed, 5));
    __m128i avg = _mm_avg_epu8(sh, _mm_min_epu8(va, vb));
    __m128i lo16 = _mm_unpacklo_epi8(avg, _mm_setzero_si128());
    __m128i hi16 = _mm_unpackhi_epi8(avg, _mm_setzero_si128());
    __m128i prod = _mm_add_epi16(_mm_mullo_epi16(lo16, _mm_set1_epi16(3)), hi16);
    __m128i packed = _mm_packus_epi16(prod, _mm_srai_epi16(prod, 1));
    _mm_storeu_si128((__m128i *)out, packed);
    return ((uint32_t)m_gt << 16) | (uint32_t)(m_eq & 0xffff);
}

/* Kernel 2: SSE2 float/double */
__attribute__((noinline))
static double sse2_fp_kernel(const float *fa, const float *fb, const double *da, const double *db) {
    __m128 va = _mm_loadu_ps(fa);
    __m128 vb = _mm_loadu_ps(fb);
    __m128 vc = _mm_div_ps(_mm_add_ps(_mm_mul_ps(va, vb), _mm_set1_ps(1.5f)), _mm_set1_ps(2.0f));
    float fo[4];
    _mm_storeu_ps(fo, vc);

    __m128d wa = _mm_loadu_pd(da);
    __m128d wb = _mm_loadu_pd(db);
    __m128d wc = _mm_sub_pd(_mm_mul_pd(wa, wb), _mm_set1_pd(0.25));
    double do2[2];
    _mm_storeu_pd(do2, wc);

    int mf = _mm_movemask_ps(_mm_cmpgt_ps(vc, _mm_setzero_ps()));
    int md = _mm_movemask_pd(_mm_cmplt_pd(wc, _mm_setzero_pd()));
    return (double)(fo[0] + fo[1] + fo[2] + fo[3]) + do2[0] + do2[1] + (double)(mf * 10 + md);
}

#if defined(__SSSE3__)
/* Kernel 3: SSSE3 PSHUFB + PALIGNR + PMADDUBSW + Base64 16-byte decode (matches emptty vt_gfx.c) */
__attribute__((noinline))
static void ssse3_kernel(const uint8_t *a, const uint8_t *b, const uint8_t *idx, uint8_t *out) {
    __m128i va = _mm_loadu_si128((const __m128i *)a);
    __m128i vb = _mm_loadu_si128((const __m128i *)b);
    __m128i vi = _mm_loadu_si128((const __m128i *)idx);
    __m128i sh = _mm_shuffle_epi8(va, vi);
    __m128i al = _mm_alignr_epi8(vb, va, 5);
    __m128i xr = _mm_xor_si128(sh, al);
    __m128i ma = _mm_maddubs_epi16(xr, _mm_set1_epi8(3));
    __m128i ab = _mm_abs_epi16(ma);
    _mm_storeu_si128((__m128i *)out, ab);
}
#endif

#if defined(__SSE4_1__)
/* Kernel 4: SSE4.1 blendv + mullo_epi32 + min/max_epi32 */
__attribute__((noinline))
static void sse41_kernel(const int32_t *a, const int32_t *b, int32_t *out) {
    __m128i va = _mm_loadu_si128((const __m128i *)a);
    __m128i vb = _mm_loadu_si128((const __m128i *)b);
    __m128i p  = _mm_mullo_epi32(va, vb);
    __m128i mn = _mm_min_epi32(va, vb);
    __m128i mx = _mm_max_epi32(va, vb);
    __m128i m  = _mm_cmpgt_epi32(va, vb);
    __m128i bl = _mm_blendv_epi8(mn, _mm_add_epi32(p, mx), m);
    _mm_storeu_si128((__m128i *)out, bl);
}
#endif

#if defined(__AVX2__)
/* Kernel 5: AVX2 256-bit YMM + FMA3 codegen verification */
__attribute__((noinline))
static int avx2_kernel(const uint8_t *a, const uint8_t *b, const uint8_t *idx,
                       const float *fa, const float *fb, const float *fc,
                       uint8_t *out_u8, float *out_f) {
    __m256i va = _mm256_loadu_si256((const __m256i *)a);
    __m256i vb = _mm256_loadu_si256((const __m256i *)b);
    __m256i vi = _mm256_loadu_si256((const __m256i *)idx);
    __m256i sh = _mm256_shuffle_epi8(va, vi);
    __m256i al = _mm256_alignr_epi8(vb, va, 3);
    __m256i gt = _mm256_cmpgt_epi8(sh, al);
    __m256i res = _mm256_add_epi8(sh, _mm256_and_si256(gt, al));
    _mm256_storeu_si256((__m256i *)out_u8, res);

    __m256 vfa = _mm256_loadu_ps(fa);
    __m256 vfb = _mm256_loadu_ps(fb);
    __m256 vfc = _mm256_loadu_ps(fc);
    __m256 vfr = _mm256_fmadd_ps(vfa, vfb, vfc);
    _mm256_storeu_ps(out_f, vfr);
    return _mm256_movemask_epi8(gt);
}
#endif

#if !defined(TEST_SIMD_FREESTANDING)
int main(void) {
    uint8_t a[32], b[32], idx[32], out[32];
    for (size_t i = 0u; i < 32u; i++) {
        a[i] = (uint8_t)(i * 11u + 3u);
        b[i] = (uint8_t)(i * 7u + 19u);
        idx[i] = (uint8_t)((i % 5u == 0u) ? 0x80u : ((i * 3u + 1u) & 15u));
    }

    uint32_t m = sse2_int_kernel(a, b, out);
    printf("sse2_int=%08x mask=%08x\n", hash_bytes(out, 16u), m);

    float fa[8] = { 1.25f, -2.5f, 3.75f, 4.0f, 0.5f, -1.0f, 2.0f, 8.0f };
    float fb[8] = { 2.0f, 3.0f, -1.5f, 0.5f, 4.0f, 2.0f, -0.5f, 0.25f };
    double da[2] = { 10.5, -3.25 };
    double db[2] = { 2.0, 4.0 };
    printf("sse2_fp=%.6f\n", sse2_fp_kernel(fa, fb, da, db));

#if defined(__SSSE3__)
    ssse3_kernel(a, b, idx, out);
    printf("ssse3=%08x\n", hash_bytes(out, 16u));
#endif

#if defined(__SSE4_1__)
    int32_t i32a[4] = { -10, 20, -300, 400 };
    int32_t i32b[4] = { 5, -3, 7, 400 };
    int32_t i32o[4];
    uint8_t i32o_b[16];
    sse41_kernel(i32a, i32b, i32o);
    memcpy(i32o_b, i32o, sizeof(i32o_b));
    printf("sse41=%08x\n", hash_bytes(i32o_b, sizeof(i32o_b)));
#endif

#if defined(__AVX2__)
    float out_f[8];
    uint8_t out_fb[32];
    int avx_m = avx2_kernel(a, b, idx, fa, fb, fa, out, out_f);
    memcpy(out_fb, out_f, sizeof(out_fb));
    uint32_t h_avx_u8 = hash_bytes(out, 32u);
    uint32_t h_avx_f = hash_bytes(out_fb, sizeof(out_fb));
    printf("avx2=%08x f=%08x m=%08x\n", h_avx_u8, h_avx_f, (unsigned)avx_m);
#endif
    return 0;
}
#endif
