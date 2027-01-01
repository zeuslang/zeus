/* Campaign 20 Differential Test:
 * - Constant-length memcmp == 0 / != 0 inline lowering & .rodata folding (len 0..16)
 * - By-value struct parameter inlining (<= 16B reg & 17..64B indirect, RO & mutated copies)
 * - Local-alloca SROA through inlined helper
 * - ARM64 LSE & LL/SC atomics across 1/2/4/8-byte widths and all memory orders
 * - Hardware FP rounding (floor/ceil/trunc/round + f) & branchless FP select (FCSEL)
 * - Bitwise ISel (NEG, SBFX, EXTR, EON, ORN, UBFX-ASHR)
 * - Small constant-trip (trip=4/8) rotated & header-tested local-array unroll + SROA + cross-PHI
 * - ARM64 64-bit / widening / narrowing NEON intrinsics
 */
#include <math.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __ARM_NEON
#include <arm_neon.h>
#endif

/* --- 1. Constant-length memcmp equality + ordering preservation --- */
static int classify_kw(const char *s, size_t n) {
    if (n == 2 && memcmp(s, "if", 2) == 0) { return 1; }
    if (n == 3 && memcmp(s, "for", 3) == 0) { return 2; }
    if (n == 4 && memcmp(s, "else", 4) == 0) { return 3; }
    if (n == 5 && memcmp(s, "while", 5) == 0) { return 4; }
    if (n == 6 && memcmp(s, "return", 6) == 0) { return 5; }
    if (n == 7 && memcmp(s, "default", 7) == 0) { return 6; }
    if (n == 8 && memcmp(s, "unsigned", 8) == 0) { return 7; }
    if (n == 11 && memcmp(s, "_Alignas_ok", 11) == 0) { return 8; }
    if (n == 16 && memcmp(s, "0123456789abcdef", 16) == 0) { return 9; }
    return 0;
}

static int test_memcmp_suite(void) {
    int sum = 0;
    const char *words[] = {
        "if", "in", "for", "foo", "else", "elss", "while", "whilx",
        "return", "returx", "default", "defaulx", "unsigned", "unsignex",
        "_Alignas_ok", "_Alignas_no", "0123456789abcdef", "0123456789abcdeg"
    };
    for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
        sum = sum * 13 + classify_kw(words[i], strlen(words[i]));
    }
    /* Dynamic buffer equality across lengths 1..16 */
    uint8_t a[16], b[16];
    for (int i = 0; i < 16; i++) { a[i] = (uint8_t)(i * 17 + 3); b[i] = a[i]; }
    int eq_mask = 0;
    if (memcmp(a, b, 1) == 0) { eq_mask |= 1 << 0; }
    if (memcmp(a, b, 3) == 0) { eq_mask |= 1 << 1; }
    if (memcmp(a, b, 5) == 0) { eq_mask |= 1 << 2; }
    if (memcmp(a, b, 7) == 0) { eq_mask |= 1 << 3; }
    if (memcmp(a, b, 9) == 0) { eq_mask |= 1 << 4; }
    if (memcmp(a, b, 12) == 0) { eq_mask |= 1 << 5; }
    if (memcmp(a, b, 15) == 0) { eq_mask |= 1 << 6; }
    if (memcmp(a, b, 16) == 0) { eq_mask |= 1 << 7; }
    b[15] ^= 1u;
    if (memcmp(a, b, 16) != 0) { eq_mask |= 1 << 8; }
    if (memcmp(a, b, 15) == 0) { eq_mask |= 1 << 9; }
    /* Signed ordering check (must NOT be miscompiled as equality!) */
    const uint8_t lo[4] = { 0x01, 0x00, 0x00, 0x00 };
    const uint8_t hi[4] = { 0x02, 0x00, 0x00, 0x00 };
    if (memcmp(lo, hi, 4) < 0) { eq_mask |= 1 << 10; }
    if (memcmp(hi, lo, 4) > 0) { eq_mask |= 1 << 11; }
    return sum ^ eq_mask;
}

/* --- 2. By-value struct parameter inlining (<=16B & 17..64B, mutated copy) --- */
typedef struct Pt { uint32_t row; uint32_t col; } Pt;
typedef struct Big40 { uint64_t v[5]; } Big40;

static Pt pt_add_mutate(Pt a, Pt b) {
    a.row += b.row;
    a.col = (b.row == 0u) ? (a.col + b.col) : b.col;
    return a;
}

static uint64_t big40_sum_mutate(Big40 x, uint64_t k) {
    x.v[0] ^= k;
    x.v[4] += x.v[0];
    return x.v[0] + x.v[1] + x.v[2] + x.v[3] + x.v[4];
}

static int lookup_helper(int key, int *out_slot) {
    int tmp[2] = { key * 3, key ^ 0x55 };
    *out_slot = tmp[0] + tmp[1];
    return (key & 1) ? 1 : 0;
}

static uint64_t test_struct_inline(int n) {
    Pt p = { 3u, 7u };
    Pt d = { 0u, 5u };
    Pt r1 = pt_add_mutate(p, d);
    /* Verify caller's p was NOT mutated by inlined callee! */
    uint64_t acc = (uint64_t)p.row * 100u + (uint64_t)p.col +
                   (uint64_t)r1.row * 1000u + (uint64_t)r1.col;
    Big40 b = { { 10u, 20u, 30u, 40u, 50u } };
    uint64_t s = big40_sum_mutate(b, (uint64_t)n);
    /* Verify caller's b was NOT mutated! */
    acc += s + b.v[0] * 17u + b.v[4] * 31u;
    int slot = 0;
    if (lookup_helper(n, &slot)) { acc += (uint64_t)(unsigned int)slot; }
    return acc;
}

/* --- 3. LSE & LL/SC Atomics across 1/2/4/8B and memory orders --- */
static uint64_t test_atomics_lse(void) {
    _Atomic uint8_t  a8  = 0x30u;
    _Atomic uint16_t a16 = 0x1000u;
    _Atomic uint32_t a32 = 100u;
    _Atomic uint64_t a64 = 0x100000000ULL;

    uint64_t acc = 0u;
    /* Unused return value -> exercises LSE STADD / STADDL */
    atomic_fetch_add_explicit(&a32, 7u, memory_order_relaxed);
    atomic_fetch_add_explicit(&a32, 3u, memory_order_release);
    /* Used return values across all RMW ops & widths */
    acc += atomic_fetch_add_explicit(&a8, 5u, memory_order_acq_rel);
    acc += atomic_fetch_sub_explicit(&a8, 2u, memory_order_seq_cst);
    acc += atomic_fetch_or_explicit(&a8, 0x80u, memory_order_relaxed);
    acc += atomic_fetch_and_explicit(&a8, 0x7fu, memory_order_acquire);
    acc += atomic_fetch_xor_explicit(&a8, 0x0fu, memory_order_acq_rel);
    acc += atomic_exchange_explicit(&a8, 0x5au, memory_order_seq_cst);

    acc += atomic_fetch_add_explicit(&a16, 0x234u, memory_order_relaxed);
    acc += atomic_fetch_sub_explicit(&a16, 0x100u, memory_order_acq_rel);

    acc += atomic_fetch_sub_explicit(&a32, 10u, memory_order_acq_rel);
    acc += atomic_fetch_or_explicit(&a32, 0x400u, memory_order_relaxed);
    acc += atomic_fetch_and_explicit(&a32, 0x4ffu, memory_order_seq_cst);
    acc += atomic_fetch_xor_explicit(&a32, 0x55u, memory_order_acquire);
    acc += atomic_exchange_explicit(&a32, 777u, memory_order_acq_rel);

    acc += atomic_fetch_add_explicit(&a64, 0x555ULL, memory_order_relaxed);
    acc += atomic_fetch_sub_explicit(&a64, 0x111ULL, memory_order_seq_cst);
    acc += atomic_fetch_and_explicit(&a64, 0xffffffff00000fffULL, memory_order_acq_rel);
    acc += atomic_fetch_or_explicit(&a64, 0x8000ULL, memory_order_release);
    acc += atomic_fetch_xor_explicit(&a64, 0x1234ULL, memory_order_acquire);

    /* CAS success & failure across 1/2/4/8B */
    uint8_t e8 = 0x5au;
    bool c1 = atomic_compare_exchange_strong_explicit(&a8, &e8, 0x99u,
                                                      memory_order_acq_rel, memory_order_acquire);
    uint8_t e8_fail = 0x11u;
    bool c2 = atomic_compare_exchange_strong_explicit(&a8, &e8_fail, 0x22u,
                                                      memory_order_seq_cst, memory_order_relaxed);
    uint32_t e32 = 777u;
    bool c3 = atomic_compare_exchange_strong_explicit(&a32, &e32, 888u,
                                                      memory_order_relaxed, memory_order_relaxed);
    uint64_t e64 = atomic_load(&a64);
    bool c4 = atomic_compare_exchange_strong_explicit(&a64, &e64, 0xfeedfaceULL,
                                                      memory_order_seq_cst, memory_order_acquire);
    acc += (uint64_t)c1 + (uint64_t)c2 * 2u + (uint64_t)c3 * 4u + (uint64_t)c4 * 8u +
           (uint64_t)e8_fail + atomic_load(&a8) + atomic_load(&a16) +
           atomic_load(&a32) + atomic_load(&a64);
    return acc;
}

/* --- 4. Hardware FP rounding (FRINTM/P/Z/A) + branchless FP select (FCSEL) --- */
static float fp_clampf(float x, float lo, float hi) {
    float t = (x < lo) ? lo : x;
    return (t > hi) ? hi : t;
}

static double fp_clampd(double x, double lo, double hi) {
    double t = (x < lo) ? lo : x;
    return (t > hi) ? hi : t;
}

static int test_fp_round_select(void) {
    static const float fs[] = { -2.5f, -1.5f, -0.5f, -0.1f, 0.0f, 0.1f, 0.5f, 1.5f, 2.5f, 3.7f };
    int acc = 0;
    for (size_t i = 0; i < sizeof(fs) / sizeof(fs[0]); i++) {
        float x = fs[i];
        float fl = floorf(x);
        float ce = ceilf(x);
        float tr = truncf(x);
        float rd = roundf(x);
        float cl = fp_clampf(x, -1.0f, 2.0f);
        acc = acc * 7 + (int)(fl * 2.0f) + (int)(ce * 3.0f) + (int)(tr * 5.0f) +
              (int)(rd * 11.0f) + (int)(cl * 10.0f);
        double dx = (double)x;
        double dfl = floor(dx), dce = ceil(dx), dtr = trunc(dx), drd = round(dx);
        double dcl = fp_clampd(dx, -1.25, 1.75);
        acc ^= (int)(dfl * 4.0 + dce * 4.0 + dtr * 4.0 + drd * 4.0 + dcl * 8.0);
    }
    return acc;
}

/* --- 5. Bitwise ISel (NEG, SBFX, EXTR, EON, ORN, UBFX-ASHR) + Unroll/SROA --- */
static inline uint32_t rotr16_u(uint32_t x, unsigned int n) {
    return ((x >> n) | (x << (16u - n))) & 0xffffu;
}

static uint64_t test_bitwise_and_unroll(uint64_t xh, uint64_t xl, int32_t sv) {
    /* GHASH-style SBFX + EXTR + NEG */
    uint64_t vh = 0x0123456789abcdefULL;
    uint64_t vl = 0xfedcba9876543210ULL;
    uint64_t zh = 0u, zl = 0u;
    for (unsigned int i = 0u; i < 8u; i++) {
        uint64_t bit = (xh >> (63u - i)) & 1ULL;
        uint64_t mask = 0ULL - bit;
        zh ^= vh & mask;
        zl ^= vl & mask;
        uint64_t rmask = 0ULL - (vl & 1ULL);
        vl = (vl >> 1) | (vh << 63);
        vh = (vh >> 1) ^ (0xe100000000000000ULL & rmask);
    }
    /* EON, ORN, SBFX with shift, 32-bit EXTR, UBFX over signed ASHR */
    uint64_t eon_v = zh ^ ~zl;
    uint64_t orn_v = vh | ~vl;
    uint64_t sbfx_k = 0ULL - ((xl >> 7) & 1ULL);
    uint32_t lo32 = (uint32_t)xl, hi32 = (uint32_t)(xl >> 32);
    uint32_t ex32 = (lo32 >> 5) | (hi32 << 27);
    int32_t ubfx_s = (sv >> 3) & 0x1f;

    /* Trip=8 local-array loop + SROA + cross-PHI swap recurrence */
    uint32_t q[8] = { 0x1234u, 0x5678u, 0x9abcu, 0xdef0u, 0x1111u, 0x2222u, 0x3333u, 0x4444u };
    uint32_t r1[8], r2[8], d[8];
    for (unsigned int b = 0u; b < 8u; b++) {
        r1[b] = rotr16_u(q[b], 4u);
        r2[b] = rotr16_u(q[b], 8u);
        d[b]  = q[b] ^ r1[b];
    }
    uint32_t mix = 0u;
    for (unsigned int b = 0u; b < 8u; b++) {
        mix ^= d[b] ^ r1[b] ^ r2[(b + 1u) & 7u];
    }
    /* Cross-PHI swap recurrence (trip = 4) */
    uint32_t pa = 11u, pb = 29u;
    for (unsigned int i = 0u; i < 4u; i++) {
        uint32_t na = pb + i;
        uint32_t nb = pa ^ (i * 3u);
        pa = na;
        pb = nb;
    }
    return eon_v ^ orn_v ^ sbfx_k ^ (uint64_t)ex32 ^ (uint64_t)(uint32_t)ubfx_s ^
           (uint64_t)mix ^ ((uint64_t)pa << 16) ^ (uint64_t)pb;
}

/* --- 6. ARM64 64-bit / widening / narrowing NEON intrinsics --- */
static uint32_t test_neon_widen_narrow(void) {
#ifdef __ARM_NEON
    int16_t a4[4] = { 100, -200, 300, -400 };
    int16_t b4[4] = { 10, 20, -30, 40 };
    int32x4_t acc = vdupq_n_s32(512);
    int16x4_t va = vld1_s16(a4);
    int16x4_t vb = vld1_s16(b4);
    acc = vmlal_s16(acc, va, vb);
    int32x4_t shifted = vshrq_n_s32(acc, 4);
    int16x4_t nar = vqmovn_s32(shifted);
    int16x8_t comb = vcombine_s16(nar, vdup_n_s16(77));
    uint8x8_t u8 = vqmovun_s16(comb);
    uint8_t out[8];
    vst1_u8(out, u8);
    uint32_t h = 0u;
    for (int i = 0; i < 8; i++) { h = h * 31u + (uint32_t)out[i]; }
    int16x4_t lo = vget_low_s16(comb);
    int16x4_t hi = vget_high_s16(comb);
    int16_t lo_out[4], hi_out[4];
    vst1_s16(lo_out, lo);
    vst1_s16(hi_out, hi);
    for (int i = 0; i < 4; i++) {
        h = h * 31u + (uint32_t)(uint16_t)lo_out[i] + (uint32_t)(uint16_t)hi_out[i];
    }
    return h;
#else
    return 0x12345678u;
#endif
}

int main(void) {
    int r1 = test_memcmp_suite();
    uint64_t r2 = test_struct_inline(19);
    uint64_t r3 = test_atomics_lse();
    int r4 = test_fp_round_select();
    uint64_t r5 = test_bitwise_and_unroll(0xdeadbeefcafebabeULL, 0x13579bdf2468ace0ULL, -12345);
    uint32_t r6 = test_neon_widen_narrow();
    printf("c20: %d %llu %llu %d %llu %u\n",
           r1, (unsigned long long)r2, (unsigned long long)r3,
           r4, (unsigned long long)r5, r6);
    return 0;
}
