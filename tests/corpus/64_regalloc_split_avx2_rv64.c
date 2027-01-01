#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* C9.3 Pattern 1: Loop-preheader split for call-poisoned FP + GP invariants */
static double cold_helper_d(double x) {
    return sin(x) * 0.75 + cos(x) * 0.25;
}

static int64_t cold_helper_i(int64_t a, int64_t b) {
    return (a * 1315423911LL) ^ (b + 0x9e3779b9LL);
}

static double (*volatile g_cold_d)(double) = cold_helper_d;
static int64_t (*volatile g_cold_i)(int64_t, int64_t) = cold_helper_i;

static double test_split_pattern1_fp(int outer_n, int inner_n, double *arr) {
    double total = 0.0;
    for (int o = 0; o < outer_n; o++) {
        double a = g_cold_d((double)(o + 1) * 0.13);
        double b = g_cold_d((double)(o + 1) * 0.29);
        double c = g_cold_d((double)(o + 1) * 0.41);
        double acc = 0.0;
        for (int i = 0; i < inner_n; i++) {
            double v = arr[i];
            acc += (v * a + b) * c - a * b;
            arr[i] = v * 0.99 + a * 0.01;
        }
        total += acc + a - b + c;
    }
    return total;
}

/* C9.3 Pattern 1 with >6 live GP values crossing call + inner call-free loop */
static int64_t test_split_pattern1_gp(int outer_n, int inner_n, const int32_t *src,
                                      int64_t k0, int64_t k1, int64_t k2,
                                      int64_t k3, int64_t k4, int64_t k5) {
    int64_t total = 0;
    for (int o = 0; o < outer_n; o++) {
        int64_t s = g_cold_i(k0 + o, k1 ^ o);
        int64_t acc = s;
        for (int i = 0; i < inner_n; i++) {
            int64_t v = (int64_t)src[i];
            acc += (v ^ k0) + (v * k2) - (k3 & 255) + (k4 ^ k5) + k1;
        }
        total ^= acc + k0 + k1 + k2 + k3 + k4 + k5;
    }
    return total;
}

/* C9.3 Pattern 2: Cold-call diamond inside hot loop (both GP & FP live across cold call) */
static double test_split_pattern2_diamond(int n, const double *xs, double scale,
                                          int64_t *out_gp) {
    double s0 = 1.0, s1 = -0.5, s2 = 0.25;
    int64_t g0 = 17, g1 = 31, g2 = 73, g3 = 127;
    for (int i = 0; i < n; i++) {
        double x = xs[i] * scale;
        s0 += x * s1 + 0.001;
        s1 = s1 * 0.995 + x * 0.005;
        s2 += s0 * 0.01 - s1 * 0.02;
        g0 += (int64_t)(i * 3 + 1) ^ g1;
        g1 = (g1 * 5 + g2) & 0x7fffffffLL;
        g2 ^= (g3 + i);
        g3 += (g0 & 15);
        if ((i & 31) == 31) {
            double adj = g_cold_d(s0 * 0.01 + s1);
            int64_t gadj = g_cold_i(g0, g1);
            s2 += adj;
            g3 ^= (gadj & 0xffffLL);
        }
    }
    *out_gp = g0 ^ (g1 << 1) ^ (g2 << 2) ^ (g3 << 3);
    return s0 + s1 + s2;
}

/* C9.1: 256-bit AVX2/FMA3 vectorization kernels (exact multiples + odd tails) */
static float vec_f32_fma(const float *a, const float *b, float *c, int n) {
    float sum = 0.0f;
    for (int i = 0; i < n; i++) {
        float v = a[i] * b[i] + c[i];
        c[i] = v;
        sum += v;
    }
    return sum;
}

static double vec_f64_dot_sub(const double *a, const double *b, int n) {
    double sum = 0.0;
    for (int i = 0; i < n; i++) {
        sum += a[i] * b[i] - a[i] * 0.25;
    }
    return sum;
}

static int32_t vec_i32_select_min(const int32_t *a, const int32_t *b, int32_t *out, int n) {
    int32_t acc = 0;
    for (int i = 0; i < n; i++) {
        int32_t m = (a[i] < b[i]) ? a[i] : b[i];
        int32_t r = m * 3 + b[i];
        out[i] = r;
        acc += r;
    }
    return acc;
}

static uint32_t vec_u8_i16_mix(const uint8_t *ua, const uint8_t *ub, uint8_t *uo,
                               const int16_t *sa, const int16_t *sb, int16_t *so, int n) {
    uint32_t chk = 0u;
    for (int i = 0; i < n; i++) {
        uo[i] = (uint8_t)(ua[i] + ub[i]);
    }
    for (int i = 0; i < n; i++) {
        so[i] = (int16_t)(sa[i] * sb[i] + 7);
    }
    for (int i = 0; i < n; i++) {
        chk = (chk * 31u) ^ (uint32_t)uo[i] ^ (uint32_t)(uint16_t)so[i];
    }
    return chk;
}

/* C9.2: RV64 -O2 ISel corners: stack-passed i32 sign-ext, lb/lh/lwu fusion, rotr, fnmsub, sret leaf */
typedef struct {
    int64_t x;
    int64_t y;
    int64_t z;
} Big3;

static Big3 rv64_sret_leaf_stack_i32(int32_t a0, int32_t a1, int32_t a2, int32_t a3,
                                     int32_t a4, int32_t a5, int32_t a6, int32_t a7,
                                     int32_t s8, int32_t s9) {
    Big3 r;
    /* Exercises sret in a0 + stack-passed negative int32_t s8/s9 sign extension */
    r.x = (int64_t)a0 + (int64_t)a1 + (int64_t)a2 + (int64_t)a3 + (int64_t)s8;
    r.y = (int64_t)a4 + (int64_t)a5 + (int64_t)a6 + (int64_t)a7 + (int64_t)s9;
    r.z = (int64_t)s8 * (int64_t)s9 - (int64_t)(a7 - a0);
    return r;
}

static uint64_t rv64_isel_corners(const int8_t *b8, const int16_t *b16, const uint32_t *b32,
                                  int n, double *out_fnmsub) {
    uint64_t acc = 0u;
    double d = 100.0;
    for (int i = 0; i < n; i++) {
        int64_t v8 = (int64_t)b8[i];   /* lb */
        int64_t v16 = (int64_t)b16[i]; /* lh */
        uint64_t v32 = (uint64_t)b32[i]; /* lwu */
        uint32_t r32 = (b32[i] >> 7) | (b32[i] << 25); /* rotr32 */
        uint64_t r64 = (v32 >> 13) | (v32 << 51);      /* rotr64 */
        acc += (uint64_t)(v8 * 17 + v16 * 3) ^ (uint64_t)r32 ^ r64;
        double x = (double)(i + 1) * 0.25;
        double y = (double)(i + 2) * 0.125;
        d = d - x * y; /* fnmsub */
        if (x != y && v8 < 0) {
            acc ^= 0x5a5a5a5aULL;
        }
    }
    *out_fnmsub = d;
    return acc;
}

int main(void) {
    double darr[100];
    int32_t iarr[64];
    for (int i = 0; i < 100; i++) {
        darr[i] = (double)(i - 50) * 0.125;
    }
    for (int i = 0; i < 64; i++) {
        iarr[i] = (i * 19 - 500);
    }

    double p1_fp = test_split_pattern1_fp(6, 64, darr);
    int64_t p1_gp = test_split_pattern1_gp(5, 64, iarr, 11, 23, 37, 53, 71, 97);
    int64_t p2_gp = 0;
    double p2_fp = test_split_pattern2_diamond(100, darr, 0.5, &p2_gp);

    float fa[71], fb[71], fc[71];
    double da[71], db[71];
    int32_t ia[71], ib[71], io[71];
    uint8_t ua[71], ub[71], uo[71];
    int16_t sa[71], sb[71], so[71];
    for (int i = 0; i < 71; i++) {
        fa[i] = (float)(i - 20) * 0.25f;
        fb[i] = (float)(i % 9 - 4) * 0.5f;
        fc[i] = (float)(i & 7) * 0.125f;
        da[i] = (double)(i - 30) * 0.2;
        db[i] = (double)(i % 11 - 5) * 0.3;
        ia[i] = i * 7 - 100;
        ib[i] = 150 - i * 5;
        ua[i] = (uint8_t)(i * 3 + 1);
        ub[i] = (uint8_t)(i * 5 + 7);
        sa[i] = (int16_t)(i * 13 - 200);
        sb[i] = (int16_t)(i % 7 - 3);
    }
    float vf32 = vec_f32_fma(fa, fb, fc, 71);
    double vf64 = vec_f64_dot_sub(da, db, 71);
    int32_t vi32 = vec_i32_select_min(ia, ib, io, 71);
    uint32_t vu8 = vec_u8_i16_mix(ua, ub, uo, sa, sb, so, 71);

    Big3 b3 = rv64_sret_leaf_stack_i32(1, -2, 3, -4, 5, -6, 7, -8, -1000, -2000);
    int8_t b8[16];
    int16_t b16[16];
    uint32_t b32[16];
    for (int i = 0; i < 16; i++) {
        b8[i] = (int8_t)(i * 17 - 120);
        b16[i] = (int16_t)(i * 3000 - 20000);
        b32[i] = 0x80000001u + (uint32_t)i * 0x1020304u;
    }
    double fnm = 0.0;
    uint64_t rv_acc = rv64_isel_corners(b8, b16, b32, 16, &fnm);

    printf("p1_fp=%.4f p1_gp=%lld\n", p1_fp, (long long)p1_gp);
    printf("p2_fp=%.4f p2_gp=%lld\n", p2_fp, (long long)p2_gp);
    printf("vec=%.3f %.4f %d %u\n", (double)vf32, vf64, vi32, vu8);
    printf("rv=%lld %lld %lld %llu %.4f\n",
           (long long)b3.x, (long long)b3.y, (long long)b3.z,
           (unsigned long long)rv_acc, fnm);
    return 0;
}
