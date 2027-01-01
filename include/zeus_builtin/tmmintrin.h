/* ZEUS bundled <tmmintrin.h> — SSSE3 intrinsics (PSHUFB, PALIGNR, PMADDUBSW, PABSB/W/D). */
#ifndef ZEUS_BUILTIN_TMMINTRIN_H
#define ZEUS_BUILTIN_TMMINTRIN_H

#include <pmmintrin.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Direct native IR_VSHUFFLE (mode=1 -> PSHUFB) & IR_VEXT (PALIGNR) */
#define _mm_shuffle_epi8(a, b) \
    __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vshuffle( \
        __builtin_zeus_vbitcast_v16u8((__m128i)(a)), \
        __builtin_zeus_vbitcast_v16u8((__m128i)(b)), 1))

#define _mm_alignr_epi8(a, b, n) \
    __builtin_zeus_vbitcast_v2i64(__builtin_zeus_vext( \
        __builtin_zeus_vbitcast_v16u8((__m128i)(b)), \
        __builtin_zeus_vbitcast_v16u8((__m128i)(a)), (n)))

static inline __m128i _mm_maddubs_epi16(__m128i a, __m128i b) {
    uint8_t x[16]; int8_t y[16]; int16_t z[8];
    memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 8; i++) {
        int32_t s = (int32_t)x[2 * i] * (int32_t)y[2 * i] +
                    (int32_t)x[2 * i + 1] * (int32_t)y[2 * i + 1];
        z[i] = s < -32768 ? (int16_t)-32768 : (s > 32767 ? (int16_t)32767 : (int16_t)s);
    }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_abs_epi8(__m128i a) {
    int8_t x[16]; uint8_t z[16]; memcpy(x, &a, 16u);
    for (int i = 0; i < 16; i++) { int v = x[i]; z[i] = (uint8_t)(v < 0 ? -v : v); }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_abs_epi16(__m128i a) {
    int16_t x[8]; uint16_t z[8]; memcpy(x, &a, 16u);
    for (int i = 0; i < 8; i++) { int32_t v = x[i]; z[i] = (uint16_t)(v < 0 ? -v : v); }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_abs_epi32(__m128i a) {
    int32_t x[4]; uint32_t z[4]; memcpy(x, &a, 16u);
    for (int i = 0; i < 4; i++) { uint32_t u = (uint32_t)x[i]; z[i] = x[i] < 0 ? (0u - u) : u; }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_hadd_epi16(__m128i a, __m128i b) {
    uint16_t x[8], y[8], z[8]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    for (int i = 0; i < 4; i++) {
        z[i]     = (uint16_t)(x[2 * i] + x[2 * i + 1]);
        z[i + 4] = (uint16_t)(y[2 * i] + y[2 * i + 1]);
    }
    __m128i r; memcpy(&r, z, 16u); return r;
}
static inline __m128i _mm_hadd_epi32(__m128i a, __m128i b) {
    uint32_t x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[0] + x[1]; z[1] = x[2] + x[3]; z[2] = y[0] + y[1]; z[3] = y[2] + y[3];
    __m128i r; memcpy(&r, z, 16u); return r;
}

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_BUILTIN_TMMINTRIN_H */
