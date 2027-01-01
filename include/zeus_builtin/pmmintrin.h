/* ZEUS bundled <pmmintrin.h> — SSE3 intrinsics. */
#ifndef ZEUS_BUILTIN_PMMINTRIN_H
#define ZEUS_BUILTIN_PMMINTRIN_H

#include <emmintrin.h>

#ifdef __cplusplus
extern "C" {
#endif

#define _mm_lddqu_si128(p) _mm_loadu_si128(p)

static inline __m128 _mm_hadd_ps(__m128 a, __m128 b) {
    float x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[0] + x[1]; z[1] = x[2] + x[3]; z[2] = y[0] + y[1]; z[3] = y[2] + y[3];
    __m128 r; memcpy(&r, z, 16u); return r;
}
static inline __m128 _mm_hsub_ps(__m128 a, __m128 b) {
    float x[4], y[4], z[4]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[0] - x[1]; z[1] = x[2] - x[3]; z[2] = y[0] - y[1]; z[3] = y[2] - y[3];
    __m128 r; memcpy(&r, z, 16u); return r;
}
static inline __m128d _mm_hadd_pd(__m128d a, __m128d b) {
    double x[2], y[2], z[2]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[0] + x[1]; z[1] = y[0] + y[1];
    __m128d r; memcpy(&r, z, 16u); return r;
}
static inline __m128d _mm_hsub_pd(__m128d a, __m128d b) {
    double x[2], y[2], z[2]; memcpy(x, &a, 16u); memcpy(y, &b, 16u);
    z[0] = x[0] - x[1]; z[1] = y[0] - y[1];
    __m128d r; memcpy(&r, z, 16u); return r;
}
static inline __m128 _mm_moveldup_ps(__m128 a) {
    float x[4], z[4]; memcpy(x, &a, 16u);
    z[0] = x[0]; z[1] = x[0]; z[2] = x[2]; z[3] = x[2];
    __m128 r; memcpy(&r, z, 16u); return r;
}
static inline __m128 _mm_movehdup_ps(__m128 a) {
    float x[4], z[4]; memcpy(x, &a, 16u);
    z[0] = x[1]; z[1] = x[1]; z[2] = x[3]; z[3] = x[3];
    __m128 r; memcpy(&r, z, 16u); return r;
}
static inline __m128d _mm_movedup_pd(__m128d a) {
    double x[2], z[2]; memcpy(x, &a, 16u);
    z[0] = x[0]; z[1] = x[0];
    __m128d r; memcpy(&r, z, 16u); return r;
}

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_BUILTIN_PMMINTRIN_H */
