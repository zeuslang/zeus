/* Alive2-Style Optimizer Soundness & IEEE-754 / Auto-Vec Edge-Case Suite (H3) */
#include <float.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t f64_bits(double d) {
    uint64_t u = 0u;
    memcpy(&u, &d, sizeof(u));
    return u;
}

static double bits_f64(uint64_t u) {
    double d = 0.0;
    memcpy(&d, &u, sizeof(d));
    return d;
}

static uint32_t f32_bits(float f) {
    uint32_t u = 0u;
    memcpy(&u, &f, sizeof(u));
    return u;
}

static float bits_f32(uint32_t u) {
    float f = 0.0f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

/* Prevent constant propagation from main into kernel inputs */
static volatile int g_sink_v = 1;
static int hide_i32(int x) { return g_sink_v ? x : 0; }
static int64_t hide_i64(int64_t x) { return g_sink_v ? x : 0; }
static uint32_t hide_u32(uint32_t x) { return g_sink_v ? x : 0u; }
static uint64_t hide_u64(uint64_t x) { return g_sink_v ? x : 0u; }
static double hide_f64(double x) { return g_sink_v ? x : 0.0; }
static float hide_f32(float x) { return g_sink_v ? x : 0.0f; }

/* ---------- 1. Integer Corners (div/rem/shift/rotate/bitops/aliasing/tailcall) ---------- */

static int32_t safe_div32(int32_t a, int32_t b) {
    if (b == 0 || (a == INT32_MIN && b == -1)) { return 777; }
    return a / b;
}

static int32_t safe_rem32(int32_t a, int32_t b) {
    if (b == 0 || (a == INT32_MIN && b == -1)) { return 888; }
    return a % b;
}

static int64_t safe_div64(int64_t a, int64_t b) {
    if (b == 0 || (a == INT64_MIN && b == -1)) { return 999; }
    return a / b;
}

static int64_t safe_rem64(int64_t a, int64_t b) {
    if (b == 0 || (a == INT64_MIN && b == -1)) { return 1111; }
    return a % b;
}

/* Tail-call aliasing trap: callee takes address of caller's local, so MUST NOT TCO! */
static int tco_leaf(int *p, int k) {
    *p += k;
    return *p * 3;
}

static int tco_must_not_optimize(int x) {
    int local = x + 5;
    return tco_leaf(&local, 7);
}

/* LICM/GVN aliasing trap: p and q may alias in loop! */
static int licm_alias_loop(int *p, int *q, int n) {
    int acc = 0;
    for (int i = 0; i < n; i++) {
        int before = *p;
        *q = before + i + 1;
        acc += *p; /* MUST reload *p if p == q! */
    }
    return acc;
}

static uint64_t test_integer_corners(void) {
    uint64_t h = UINT64_C(0x123456789abcdef0);

    /* Guarded INT_MIN / -1 and negative dividends/divisors */
    const int32_t divs32[] = { -16, -8, -7, -4, -2, -1, 0, 1, 2, 4, 7, 8, 16 };
    const int32_t vals32[] = { INT32_MIN, INT32_MIN + 1, -17, -8, -1, 0, 1, 8, 17, INT32_MAX };
    for (size_t i = 0u; i < sizeof(vals32) / sizeof(vals32[0]); i++) {
        int32_t a = hide_i32(vals32[i]);
        /* Power-of-2 constant divisions (tests strength-reduction rounding toward zero!) */
        h = (h * 131u) ^ (uint64_t)(uint32_t)(a / 2) ^ (uint64_t)(uint32_t)(a % 2);
        h = (h * 131u) ^ (uint64_t)(uint32_t)(a / 8) ^ (uint64_t)(uint32_t)(a % 8);
        h = (h * 131u) ^ (uint64_t)(uint32_t)(a / -4) ^ (uint64_t)(uint32_t)(a % -4);
        h = (h * 131u) ^ (uint64_t)(uint32_t)(a / 7) ^ (uint64_t)(uint32_t)(a % 7);
        for (size_t j = 0u; j < sizeof(divs32) / sizeof(divs32[0]); j++) {
            int32_t b = hide_i32(divs32[j]);
            h = (h * 31u) ^ (uint64_t)(uint32_t)safe_div32(a, b);
            h = (h * 31u) ^ (uint64_t)(uint32_t)safe_rem32(a, b);
        }
    }

    const int64_t vals64[] = { INT64_MIN, INT64_MIN + 1, -1025, -1, 0, 1, 1025, INT64_MAX };
    const int64_t divs64[] = { -8, -3, -1, 0, 1, 2, 3, 8, 1024 };
    for (size_t i = 0u; i < sizeof(vals64) / sizeof(vals64[0]); i++) {
        int64_t a = hide_i64(vals64[i]);
        h = (h * 131u) ^ (uint64_t)(a / 8) ^ (uint64_t)(a % 8);
        h = (h * 131u) ^ (uint64_t)(a / -2) ^ (uint64_t)(a % -2);
        for (size_t j = 0u; j < sizeof(divs64) / sizeof(divs64[0]); j++) {
            int64_t b = hide_i64(divs64[j]);
            h = (h * 31u) ^ (uint64_t)safe_div64(a, b);
            h = (h * 31u) ^ (uint64_t)safe_rem64(a, b);
        }
    }

    /* Shifts by 0, 1, 31, 63 + rotates */
    const unsigned sh32[] = { 0u, 1u, 15u, 31u };
    const uint32_t u32v[] = { 0u, 1u, 0x80000000u, 0xdeadbeefu, 0xffffffffu };
    for (size_t i = 0u; i < sizeof(u32v) / sizeof(u32v[0]); i++) {
        uint32_t u = hide_u32(u32v[i]);
        int32_t sv = (int32_t)u;
        for (size_t j = 0u; j < sizeof(sh32) / sizeof(sh32[0]); j++) {
            unsigned s = hide_u32(sh32[j]);
            h = (h * 37u) ^ (uint64_t)(u << s) ^ (uint64_t)(u >> s) ^ (uint64_t)(uint32_t)(sv >> s);
            unsigned rs = s & 31u;
            uint32_t rot = (rs == 0u) ? u : ((u << rs) | (u >> (32u - rs)));
            h = (h * 37u) ^ (uint64_t)rot;
        }
        /* Bit builtins on non-zero values (and popcount/bswap on 0 too) */
        h = (h * 41u) ^ (uint64_t)__builtin_popcount(u) ^ (uint64_t)__builtin_bswap32(u);
        if (u != 0u) {
            h = (h * 41u) ^ (uint64_t)__builtin_clz(u) ^ (uint64_t)__builtin_ctz(u);
        }
    }

    const unsigned sh64[] = { 0u, 1u, 31u, 32u, 63u };
    const uint64_t u64v[] = { 0ULL, 1ULL, UINT64_C(1) << 63, UINT64_C(0x0123456789abcdef), UINT64_MAX };
    for (size_t i = 0u; i < sizeof(u64v) / sizeof(u64v[0]); i++) {
        uint64_t u = hide_u64(u64v[i]);
        int64_t sv = (int64_t)u;
        for (size_t j = 0u; j < sizeof(sh64) / sizeof(sh64[0]); j++) {
            unsigned s = hide_u32(sh64[j]);
            h = (h * 43u) ^ (u << s) ^ (u >> s) ^ (uint64_t)(sv >> s);
        }
        h = (h * 43u) ^ (uint64_t)__builtin_popcountll(u) ^ __builtin_bswap64(u);
        if (u != 0ULL) {
            h = (h * 43u) ^ (uint64_t)__builtin_clzll(u) ^ (uint64_t)__builtin_ctzll(u);
        }
    }

    /* Aliasing & TCO traps */
    int shared = 10;
    int sep = 20;
    h = (h * 47u) ^ (uint64_t)(uint32_t)licm_alias_loop(&shared, &shared, 6);
    h = (h * 47u) ^ (uint64_t)(uint32_t)licm_alias_loop(&shared, &sep, 6);
    h = (h * 47u) ^ (uint64_t)(uint32_t)tco_must_not_optimize(hide_i32(13));
    return h;
}

/* ---------- 2. IEEE-754 Corners (-0.0, NaN, Inf, subnormals, int64/uint64 convs) ---------- */

/* Dekker TwoProd error-free transform (Veltkamp splitting):
 * Under strict ISO C11 (FP_CONTRACT OFF by default), `a_hi * b_hi - p` MUST NOT
 * contract across statements into an FMA (which breaks exact TwoProd error terms!). */
static double dekker_twoprod_err(double a, double b, double *out_p) {
    const double c_split = 134217729.0; /* 2^27 + 1 */
    double p = a * b;
    double ca = c_split * a;
    double a_hi = ca - (ca - a);
    double a_lo = a - a_hi;
    double cb = c_split * b;
    double b_hi = cb - (cb - b);
    double b_lo = b - b_hi;
    double err = ((a_hi * b_hi - p) + a_hi * b_lo + a_lo * b_hi) + a_lo * b_lo;
    *out_p = p;
    return err;
}

static double cross_stmt_mul_add(double a, double b, double c) {
    double p = a * b;
    return p + c;
}

/* 64 KiB stack-frame probe stress test (verifies >= 4 KiB stack probing preserves args & touches all pages) */
static uint64_t stack_probe_64k(uint64_t seed, int idx0, int idx1) {
    uint8_t buf[65536];
    for (int i = 0; i < 65536; i += 4096) {
        buf[i] = (uint8_t)((seed + (uint64_t)i) & 0xffu);
    }
    buf[idx0 & 65535] = (uint8_t)((seed >> 8) & 0xffu);
    buf[idx1 & 65535] = (uint8_t)((seed >> 16) & 0xffu);
    uint64_t acc = seed;
    for (int i = 0; i < 65536; i += 4096) {
        acc = (acc * 131u) ^ (uint64_t)buf[i];
    }
    acc = (acc * 131u) ^ (uint64_t)buf[idx0 & 65535];
    acc = (acc * 131u) ^ (uint64_t)buf[idx1 & 65535];
    return acc;
}

static uint64_t test_ieee754_corners(void) {
    uint64_t h = UINT64_C(0x55aa55aa55aa55aa);

    double pzero = hide_f64(0.0);
    double nzero = hide_f64(bits_f64(UINT64_C(0x8000000000000000)));
    double qnan  = hide_f64(bits_f64(UINT64_C(0x7ff8000000000000)));
    double pinf  = hide_f64(bits_f64(UINT64_C(0x7ff0000000000000)));
    double ninf  = hide_f64(bits_f64(UINT64_C(0xfff0000000000000)));
    double subn  = hide_f64(bits_f64(UINT64_C(0x0000000000000005)));

    /* Signed zero algebraic-identity traps!
     * -0.0 + 0.0 MUST be +0.0 (NOT folded to x!)
     * -0.0 - 0.0 MUST be -0.0
     * +0.0 * -1.0 MUST be -0.0
     * -5.0 * 0.0 MUST be -0.0 (NOT folded to +0.0!) */
    h = (h * 31u) ^ f64_bits(nzero + 0.0);
    h = (h * 31u) ^ f64_bits(nzero - 0.0);
    h = (h * 31u) ^ f64_bits(pzero + (-0.0));
    h = (h * 31u) ^ f64_bits(pzero - 0.0);
    h = (h * 31u) ^ f64_bits(pzero * -1.0);
    h = (h * 31u) ^ f64_bits(nzero * -1.0);
    h = (h * 31u) ^ f64_bits(hide_f64(-5.0) * 0.0);
    h = (h * 31u) ^ f64_bits(-nzero);
    h = (h * 31u) ^ f64_bits(-pzero);

    /* Float32 signed-zero & NaN traps */
    float fnz = hide_f32(bits_f32(0x80000000u));
    float fnan = hide_f32(bits_f32(0x7fc00000u));
    h = (h * 31u) ^ (uint64_t)f32_bits(fnz + 0.0f);
    h = (h * 31u) ^ (uint64_t)f32_bits(fnz - 0.0f);
    h = (h * 31u) ^ (uint64_t)f32_bits(hide_f32(-3.0f) * 0.0f);
    h = (h * 31u) ^ (uint64_t)((!(fnan < 1.0f)) * 2 + (fnan >= 1.0f));

    /* Quiet NaN comparison inversion traps!
     * !(qnan < 1.0) MUST be 1, while (qnan >= 1.0) MUST be 0!
     * (qnan == qnan) MUST be 0, (qnan != qnan) MUST be 1! */
    int cmp_bits = 0;
    cmp_bits |= (qnan == qnan) << 0;
    cmp_bits |= (qnan != qnan) << 1;
    cmp_bits |= (qnan < 1.0) << 2;
    cmp_bits |= (qnan <= 1.0) << 3;
    cmp_bits |= (qnan > 1.0) << 4;
    cmp_bits |= (qnan >= 1.0) << 5;
    cmp_bits |= (!(qnan < 1.0)) << 6;
    cmp_bits |= (!(qnan <= 1.0)) << 7;
    cmp_bits |= (!(qnan > 1.0)) << 8;
    cmp_bits |= (!(qnan >= 1.0)) << 9;
    cmp_bits |= (!(qnan == qnan)) << 10;
    cmp_bits |= (pzero == nzero) << 11;
    cmp_bits |= (pinf > 1e300) << 12;
    cmp_bits |= (ninf < -1e300) << 13;
    cmp_bits |= ((pinf * 0.0) != (pinf * 0.0)) << 14; /* Inf * 0.0 == NaN! */
    cmp_bits |= ((subn * 2.0) > subn) << 15;
    h = (h * 31u) ^ (uint64_t)(uint32_t)cmp_bits;

    /* Float/double <-> int64/uint64 boundary conversions */
    const uint64_t u64_edges[] = {
        0ULL, 1ULL, (UINT64_C(1) << 53), (UINT64_C(1) << 53) + 1ULL,
        (UINT64_C(1) << 62), (UINT64_C(1) << 63), UINT64_MAX - 1024ULL
    };
    for (size_t i = 0u; i < sizeof(u64_edges) / sizeof(u64_edges[0]); i++) {
        uint64_t u = hide_u64(u64_edges[i]);
        double d = (double)u;
        float f = (float)u;
        h = (h * 53u) ^ f64_bits(d) ^ (uint64_t)f32_bits(f);
        if (u <= UINT64_MAX - 2048ULL) {
            uint64_t back = (uint64_t)d;
            h = (h * 53u) ^ back;
        }
    }
    const int64_t i64_edges[] = {
        INT64_MIN, -(INT64_C(1) << 53), -1, 0, 1, (INT64_C(1) << 53), (INT64_C(1) << 62)
    };
    for (size_t i = 0u; i < sizeof(i64_edges) / sizeof(i64_edges[0]); i++) {
        int64_t sv = hide_i64(i64_edges[i]);
        double d = (double)sv;
        h = (h * 59u) ^ f64_bits(d);
        if (sv >= -(INT64_C(1) << 62) && sv <= (INT64_C(1) << 62)) {
            int64_t back = (int64_t)d;
            h = (h * 59u) ^ (uint64_t)back;
        }
    }
    /* Explicit 2^63 boundary: double -> uint64_t */
    double d_2_63 = hide_f64(9223372036854775808.0);
    h = (h * 61u) ^ (uint64_t)d_2_63;
    double d_neg_2_63 = hide_f64(-9223372036854775808.0);
    h = (h * 61u) ^ (uint64_t)(int64_t)d_neg_2_63;

    /* Dekker TwoProd error-free transform & strict C11 non-contraction */
    {
        double a = hide_f64(1.0 + 0x1p-52);
        double b = hide_f64(1.0 - 0x1p-52);
        double c = hide_f64(-1.0);
        double r_strict = cross_stmt_mul_add(a, b, c);
        h = (h * 67u) ^ f64_bits(r_strict);
        double p1 = 0.0, p2 = 0.0;
        double e1 = dekker_twoprod_err(a, b, &p1);
        double e2 = dekker_twoprod_err(hide_f64(3.141592653589793), hide_f64(2.718281828459045), &p2);
        h = (h * 67u) ^ f64_bits(p1) ^ f64_bits(e1);
        h = (h * 67u) ^ f64_bits(p2) ^ f64_bits(e2);
    }

    /* 64 KiB stack-frame probe check */
    h = (h * 71u) ^ stack_probe_64k(hide_u64(UINT64_C(0x13579bdf2468ace0)),
                                    hide_i32(17), hide_i32(65500));

    return h;
}

/* ---------- 3. Auto-Vectorizer (opt_vec.c) Alias/Overlap, Unaligned & Min/Max Torture ---------- */

static void vec_add_kernel(int32_t *dst, const int32_t *src, int n) {
    for (int i = 0; i < n; i++) {
        dst[i] = src[i] + 3;
    }
}

static void vec_copy_mul(int32_t *dst, const int32_t *a, const int32_t *b, int n) {
    for (int i = 0; i < n; i++) {
        dst[i] = a[i] * 2 + b[i];
    }
}

static int32_t vec_smin(const int32_t *a, int n) {
    int32_t m = INT32_MAX;
    for (int i = 0; i < n; i++) {
        if (a[i] < m) { m = a[i]; }
    }
    return m;
}

static int32_t vec_smax(const int32_t *a, int n) {
    int32_t m = INT32_MIN;
    for (int i = 0; i < n; i++) {
        if (a[i] > m) { m = a[i]; }
    }
    return m;
}

static uint32_t vec_umin(const uint32_t *a, int n) {
    uint32_t m = UINT32_MAX;
    for (int i = 0; i < n; i++) {
        if (a[i] < m) { m = a[i]; }
    }
    return m;
}

static uint32_t vec_umax(const uint32_t *a, int n) {
    uint32_t m = 0u;
    for (int i = 0; i < n; i++) {
        if (a[i] > m) { m = a[i]; }
    }
    return m;
}

static uint64_t test_autovec_torture(void) {
    uint64_t h = UINT64_C(0xfeedfacecafebeef);
    const int trips[] = { 0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 33 };
    const int overlaps[] = { -1, 0, 1, 2, 3, 4 };

    /* 3A. Overlap torture: dst = src + delta for delta in {-1, 0, 1, 2, 3, 4} */
    for (size_t ti = 0u; ti < sizeof(trips) / sizeof(trips[0]); ti++) {
        int n = trips[ti];
        for (size_t oi = 0u; oi < sizeof(overlaps) / sizeof(overlaps[0]); oi++) {
            int delta = overlaps[oi];
            int32_t buf[64];
            for (int i = 0; i < 64; i++) { buf[i] = i * 7 - 20; }
            int32_t *src = &buf[8];
            int32_t *dst = src + delta;
            vec_add_kernel(dst, src, n);
            for (int i = 0; i < 64; i++) {
                h = (h * 31u) ^ (uint64_t)(uint32_t)buf[i];
            }
        }
    }

    /* 3B. Unaligned offsets & 3-array overlap */
    for (size_t ti = 0u; ti < sizeof(trips) / sizeof(trips[0]); ti++) {
        int n = trips[ti];
        int32_t buf[80];
        for (int i = 0; i < 80; i++) { buf[i] = (i * 13) ^ 0x55; }
        vec_copy_mul(&buf[3], &buf[1], &buf[2], n);
        for (int i = 0; i < 80; i++) {
            h = (h * 37u) ^ (uint64_t)(uint32_t)buf[i];
        }
    }

    /* 3C. Signed & unsigned min/max reductions with INT_MIN/INT_MAX/0/UINT_MAX */
    int32_t sarr[33];
    uint32_t uarr[33];
    for (int i = 0; i < 33; i++) {
        sarr[i] = (i * 1000003) - 15000000;
        uarr[i] = (uint32_t)i * 123456789u + 17u;
    }
    sarr[5] = INT32_MIN;
    sarr[19] = INT32_MAX;
    uarr[7] = 0u;
    uarr[23] = UINT32_MAX;

    for (size_t ti = 0u; ti < sizeof(trips) / sizeof(trips[0]); ti++) {
        int n = trips[ti];
        h = (h * 41u) ^ (uint64_t)(uint32_t)vec_smin(sarr, n);
        h = (h * 41u) ^ (uint64_t)(uint32_t)vec_smax(sarr, n);
        h = (h * 41u) ^ (uint64_t)vec_umin(uarr, n);
        h = (h * 41u) ^ (uint64_t)vec_umax(uarr, n);
    }

    return h;
}

int main(void) {
    uint64_t h1 = test_integer_corners();
    uint64_t h2 = test_ieee754_corners();
    uint64_t h3 = test_autovec_torture();
    printf("opt_sound: 0x%016llx 0x%016llx 0x%016llx\n",
           (unsigned long long)h1, (unsigned long long)h2, (unsigned long long)h3);
    return 0;
}
