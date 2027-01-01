/*
 * ZedPL Cross-Backend Edge-Case & ABI Parity Matrix
 *
 * Differential-tested across:
 *   clang -O2, zeus -O0, zeus -O2, zeus -O2 -fsafe-c,
 *   zeus -O2 -run (JIT), zeus -O2 -run-interp (VM), and zeus --target=wasm32 -O2 (wasmtime).
 */
#include <safec.h>
#include <limits.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Prevent constant folding from erasing runtime codegen tests */
static __unsafe volatile int g_sink_zero = 0;

/* ---- 1. Guarded INT_MIN / -1, INT_MIN % -1 & 4-quadrant div/mod ---- */
static int32_t safe_sdiv32(int32_t a, int32_t b) {
    if (b == 0) { return 0; }
    if (a == INT32_MIN && b == -1) { return INT32_MIN; }
    return a / b;
}

static int32_t safe_srem32(int32_t a, int32_t b) {
    if (b == 0) { return 0; }
    if (a == INT32_MIN && b == -1) { return 0; }
    return a % b;
}

static int64_t safe_sdiv64(int64_t a, int64_t b) {
    if (b == 0) { return 0; }
    if (a == INT64_MIN && b == -1) { return INT64_MIN; }
    return a / b;
}

static int64_t safe_srem64(int64_t a, int64_t b) {
    if (b == 0) { return 0; }
    if (a == INT64_MIN && b == -1) { return 0; }
    return a % b;
}

static void test_div_mod(void) {
    int32_t z = g_sink_zero;
    int32_t m32 = INT32_MIN + z;
    int32_t neg1 = -1 + z;
    int64_t m64 = INT64_MIN + (int64_t)z;
    int64_t neg1_64 = -1 + (int64_t)z;

    printf("div32:%d:%d:%d:%d:%d:%d\n",
           safe_sdiv32(m32, neg1), safe_srem32(m32, neg1),
           safe_sdiv32(-17 + z, 5 + z), safe_srem32(-17 + z, 5 + z),
           safe_sdiv32(17 + z, -5 + z), safe_srem32(-17 + z, -5 + z));
    printf("div64:%lld:%lld:%lld:%lld:%llu:%llu\n",
           (long long)safe_sdiv64(m64, neg1_64),
           (long long)safe_srem64(m64, neg1_64),
           (long long)safe_sdiv64(-1000000000003LL + (int64_t)z, 7 + (int64_t)z),
           (long long)safe_srem64(-1000000000003LL + (int64_t)z, -7 + (int64_t)z),
           (unsigned long long)((UINT64_MAX - (uint64_t)z) / (uint64_t)(3u + (uint32_t)z)),
           (unsigned long long)((UINT64_C(0x8000000000000001) + (uint64_t)z) % (uint64_t)(13u + (uint32_t)z)));
}

/* ---- 2. Signed & unsigned shift widths ---- */
static void test_shifts(void) {
    int32_t z = g_sink_zero;
    int32_t s32 = INT32_MIN + z;
    uint32_t u32 = 0x80000001u + (uint32_t)z;
    int64_t s64 = INT64_MIN + (int64_t)z;
    uint64_t u64 = UINT64_C(0x8000000000000001) + (uint64_t)z;
    int sh0 = z;
    int sh1 = 1 + z;
    int sh31 = 31 + z;
    int sh32 = 32 + z;
    int sh63 = 63 + z;

    int8_t sb = (int8_t)(-5 + z);
    uint8_t ub = (uint8_t)(0x81u + (uint32_t)z);

    printf("sh32:%d:%d:%u:%u:%u:%d:%u\n",
           s32 >> sh0, s32 >> sh31,
           u32 >> sh1, u32 >> sh31,
           u32 << sh31,
           (int)(sb >> sh1), (unsigned)((unsigned)ub << sh1));
    printf("sh64:%lld:%lld:%llu:%llu:%llu:%llu\n",
           (long long)(s64 >> sh0),
           (long long)(s64 >> sh63),
           (unsigned long long)(u64 >> sh1),
           (unsigned long long)(u64 >> sh32),
           (unsigned long long)(u64 >> sh63),
           (unsigned long long)((UINT64_C(1) << sh63) | (UINT64_C(1) << sh32)));
}

/* ---- 3. Bitfields & packed structs ---- */
struct BfMix {
    int s1 : 1;
    unsigned u3 : 3;
    int s5 : 5;
    unsigned u13 : 13;
    int64_t s33 : 33;
    uint64_t u11 : 11;
};

struct __attribute__((packed)) PackedRec {
    uint8_t tag;
    uint16_t u16;
    uint32_t u32;
    uint64_t u64;
    int8_t tail;
};

static void test_bitfields_and_packed(void) {
    struct BfMix bf;
    memset(&bf, 0, sizeof(bf));
    bf.s1 = -1;
    bf.u3 = 5u;
    bf.s5 = -13;
    bf.u13 = 0x1a5au;
    bf.s33 = -INT64_C(0x0fffffff5);
    bf.u11 = 0x555u;
    bf.u3++;
    bf.s5 += 3;

    struct PackedRec pr;
    pr.tag = 0xabu;
    pr.u16 = 0x1234u;
    pr.u32 = 0xdeadbeefu;
    pr.u64 = UINT64_C(0x0123456789abcdef);
    pr.tail = -42;

    printf("bf:%d:%u:%d:%u:%lld:%llu\n",
           (int)bf.s1, (unsigned)bf.u3, (int)bf.s5, (unsigned)bf.u13,
           (long long)bf.s33, (unsigned long long)bf.u11);
    printf("pack:%zu:%zu:%zu:%zu:%x:%x:%x:%llx:%d\n",
           sizeof(struct PackedRec),
           offsetof(struct PackedRec, u16),
           offsetof(struct PackedRec, u32),
           offsetof(struct PackedRec, u64),
           (unsigned)pr.tag, (unsigned)pr.u16, (unsigned)pr.u32,
           (unsigned long long)pr.u64, (int)pr.tail);
}

/* ---- 4. Large >16B structs + HFA structs passed & returned by value ---- */
typedef struct Big40 {
    int64_t a;
    int64_t b;
    int64_t c;
    int64_t d;
    int64_t e;
} Big40;

typedef struct Hfa4 {
    double x;
    double y;
    double z;
    double w;
} Hfa4;

static Big40 transform_big(Big40 in, int64_t delta) {
    /* Mutate by-value parameter copy to prove caller's copy is isolated */
    in.a += delta;
    in.b ^= (delta * 3);
    in.c -= delta;
    in.d += in.a + in.b;
    in.e = in.e * 2 + delta;
    return in;
}

static Hfa4 transform_hfa(Hfa4 v, double scale) {
    Hfa4 out;
    out.x = v.x * scale + 1.0;
    out.y = v.y * scale - 2.0;
    out.z = v.z * scale + 3.0;
    out.w = v.w * scale - 4.0;
    return out;
}

typedef struct Odd17 {
    uint8_t bytes[17];
} Odd17;

static Odd17 transform_odd17(Odd17 in, uint8_t xor_k) {
    for (int i = 0; i < 17; i++) {
        in.bytes[i] = (uint8_t)(in.bytes[i] ^ (uint8_t)(xor_k + (uint8_t)i));
    }
    return in;
}

static void test_structs_by_val(void) {
    Big40 orig = { 10, 20, 30, 40, 50 };
    Big40 r1 = transform_big(orig, 7 + g_sink_zero);
    Big40 r2 = transform_big(r1, -3 + g_sink_zero);
    Hfa4 h = { 1.5, -2.5, 3.25, 4.75 };
    Hfa4 hr = transform_hfa(h, 2.0);
    Odd17 o17;
    for (int i = 0; i < 17; i++) { o17.bytes[i] = (uint8_t)(i * 11 + 3); }
    Odd17 o17_r = transform_odd17(o17, (uint8_t)(0x5au + g_sink_zero));
    uint32_t o17_sum = 0u;
    for (int i = 0; i < 17; i++) { o17_sum = o17_sum * 31u + o17_r.bytes[i]; }

    printf("big_orig:%lld:%lld:%lld:%lld:%lld\n",
           (long long)orig.a, (long long)orig.b, (long long)orig.c,
           (long long)orig.d, (long long)orig.e);
    printf("big_res:%lld:%lld:%lld:%lld:%lld:%u:%u\n",
           (long long)r2.a, (long long)r2.b, (long long)r2.c,
           (long long)r2.d, (long long)r2.e,
           (unsigned)o17.bytes[16], (unsigned)o17_sum);
    printf("hfa:%.2f:%.2f:%.2f:%.2f\n", hr.x, hr.y, hr.z, hr.w);
}

/* ---- 5. Deep variadic va_arg mixing ints, int64, doubles, ptrs, structs + va_copy ---- */
typedef struct Pair16 {
    int64_t lo;
    int64_t hi;
} Pair16;

__unsafe
static int64_t sum_varargs_mix(int count, ...) {
    va_list ap, ap2;
    va_start(ap, count);
    va_copy(ap2, ap);

    int64_t acc = 0;
    int i0 = va_arg(ap, int);
    double d0 = va_arg(ap, double);
    int64_t l0 = va_arg(ap, int64_t);
    int i1 = va_arg(ap, int);
    double d1 = va_arg(ap, double);
    Pair16 p0 = va_arg(ap, Pair16);
    int i2 = va_arg(ap, int);
    int i3 = va_arg(ap, int);
    int i4 = va_arg(ap, int);
    int i5 = va_arg(ap, int);
    double d2 = va_arg(ap, double);
    Big40 b0 = va_arg(ap, Big40);
    int64_t l1 = va_arg(ap, int64_t);

    /* Verify va_copy starts cleanly at first arg */
    int c0 = va_arg(ap2, int);
    double cd0 = va_arg(ap2, double);

    va_end(ap2);
    va_end(ap);

    acc = (int64_t)count + i0 + (int64_t)(d0 * 4.0) + l0 + i1 + (int64_t)(d1 * 4.0)
        + p0.lo + p0.hi + i2 + i3 + i4 + i5 + (int64_t)(d2 * 8.0)
        + b0.a + b0.b + b0.c + b0.d + b0.e + l1 + c0 + (int64_t)(cd0 * 4.0);
    return acc;
}

static void test_varargs(void) {
    Pair16 p = { 1000, 2000 };
    Big40 b = { 11, 22, 33, 44, 55 };
    int64_t r = sum_varargs_mix(13, 1, 2.5, (int64_t)300, 4, -1.25, p,
                                5, 6, 7, 8, 3.125, b, (int64_t)9000);
    printf("va:%lld\n", (long long)r);
}

/* ---- 6. >64 KiB stack frame (page probing) + nested 16 KiB frame ---- */
static uint64_t nested_16k(uint64_t seed) {
    uint8_t buf[16384];
    for (size_t i = 0u; i < sizeof(buf); i += 512u) {
        buf[i] = (uint8_t)((seed + i) & 0xffu);
    }
    buf[sizeof(buf) - 1u] = (uint8_t)(seed ^ 0x5au);
    uint64_t h = 0u;
    for (size_t i = 0u; i < sizeof(buf); i += 512u) {
        h = (h * 33u) ^ buf[i];
    }
    return h ^ buf[sizeof(buf) - 1u];
}

static uint64_t big_stack_72k(uint64_t seed) {
    uint8_t buf[73728]; /* 72 KiB > 64 KiB */
    for (size_t i = 0u; i < sizeof(buf); i += 4096u) {
        buf[i] = (uint8_t)((seed + (i >> 12) * 17u) & 0xffu);
    }
    buf[0] = (uint8_t)(seed & 0xffu);
    buf[sizeof(buf) - 1u] = (uint8_t)((seed + 99u) & 0xffu);
    uint64_t sub = nested_16k(seed + buf[4096]);
    uint64_t acc = sub;
    for (size_t i = 0u; i < sizeof(buf); i += 4096u) {
        acc = (acc * 131u) ^ buf[i];
    }
    return acc ^ buf[0] ^ buf[sizeof(buf) - 1u];
}

static void test_big_stack(void) {
    uint64_t r = big_stack_72k(42u + (uint64_t)g_sink_zero);
    printf("stack72k:%llu\n", (unsigned long long)r);
}

/* ---- 7. IEEE-754 NaN, signed zero, Inf, float<->int64 conversions ---- */
static uint64_t f64_bits(double x) {
    uint64_t u = 0u;
    memcpy(&u, &x, sizeof(u));
    return u;
}

static uint32_t f32_bits(float x) {
    uint32_t u = 0u;
    memcpy(&u, &x, sizeof(u));
    return u;
}

static double f64_from_bits(uint64_t u) {
    double x = 0.0;
    memcpy(&x, &u, sizeof(x));
    return x;
}

static void test_ieee754(void) {
    double z = (double)g_sink_zero;
    double pz = 0.0 + z;
    double nz = -0.0 - z;
    double nan_v = pz / pz;
    double pinf = 1.0 / pz;
    double ninf = 1.0 / nz;
    float fnan = (float)pz / (float)pz;
    float fnz = -0.0f - (float)z;

    double nz_plus_pz = nz + pz;
    double nz_mul_one = nz * (1.0 + z);
    double neg_nz = -nz;
    double subnorm = f64_from_bits(UINT64_C(1)) * (2.0 + z);

    double big_u = 11529215046068469760.0 + z; /* 10 * 2^60 > INT64_MAX */
    uint64_t u_from_d = (uint64_t)big_u;
    int64_t s_from_d = (int64_t)(-4503599627370495.0 + z);
    double d_from_u = (double)(UINT64_C(0xf000000000000000) + (uint64_t)g_sink_zero);
    double d_from_s = (double)(-INT64_C(0x10000000000000) + (int64_t)g_sink_zero);

    printf("ieee_z:%d:%d:%llx:%llx:%llx:%llx:%llx:%llx:%x\n",
           (pz == nz) ? 1 : 0,
           (ninf < 0.0 && pinf > 0.0) ? 1 : 0,
           (unsigned long long)f64_bits(pz),
           (unsigned long long)f64_bits(nz),
           (unsigned long long)f64_bits(nz_plus_pz),
           (unsigned long long)f64_bits(nz_mul_one),
           (unsigned long long)f64_bits(neg_nz),
           (unsigned long long)f64_bits(subnorm),
           (unsigned)f32_bits(fnz));
    printf("ieee_nan:%d:%d:%d:%d:%d:%d:%d:%d\n",
           (nan_v == nan_v) ? 1 : 0,
           (nan_v != nan_v) ? 1 : 0,
           (nan_v < 0.0) ? 1 : 0,
           (nan_v <= 0.0) ? 1 : 0,
           (nan_v > 0.0) ? 1 : 0,
           (nan_v >= 0.0) ? 1 : 0,
           (fnan == fnan) ? 1 : 0,
           (fnan != fnan) ? 1 : 0);
    printf("ieee_cvt:%llu:%lld:%.0f:%.0f\n",
           (unsigned long long)u_from_d,
           (long long)s_from_d,
           d_from_u, d_from_s);
}

/* ---- 8. Alias / strict-aliasing & union/byte-alias edge cases ---- */
static int add_aliased(int *__single a, int *__single b) {
    *a += 5;
    *b += 10;
    return *a + *b;
}

static int add_disjoint(int *__single restrict a, int *__single restrict b) {
    *a += 3;
    *b += 4;
    return *a + *b;
}

union UAlias {
    uint32_t u;
    uint8_t b[4];
};

static uint32_t byte_alias_mutate(uint32_t init) {
    uint32_t v = init;
    unsigned char *p = (unsigned char *)&v;
    p[1] ^= 0x55u;
    p[2] = (unsigned char)(p[2] + 1u);
    return v;
}

__unsafe
static uint32_t union_alias_mutate(uint32_t init) {
    union UAlias ua;
    ua.u = init;
    ua.b[0] = (uint8_t)(ua.b[0] + 0x10u);
    return ua.u;
}

static void test_aliasing(void) {
    int x = 7 + g_sink_zero;
    int r_same = add_aliased(&x, &x);
    int y1 = 10 + g_sink_zero, y2 = 20 + g_sink_zero;
    int r_disj = add_disjoint(&y1, &y2);
    uint32_t bm = byte_alias_mutate(0x11223344u + (uint32_t)g_sink_zero);
    uint32_t um = union_alias_mutate(0x04030201u + (uint32_t)g_sink_zero);
    printf("alias:%d:%d:%d:%x:%x\n", r_same, x, r_disj, (unsigned)bm, (unsigned)um);
}

/* ---- 9. setjmp / longjmp volatile preservation ---- */
__unsafe
static void do_longjmp_nested(jmp_buf *env, int code) {
    longjmp(*env, code);
}

__unsafe
static int test_setjmp_volatile(void) {
    jmp_buf env;
    volatile int state = 10;
    volatile int steps = 0;
    int rc = setjmp(env);
    if (rc == 0) {
        state += 15;
        steps = 1;
        do_longjmp_nested(&env, 0); /* Must return 1 per ISO C11 7.13.2.1 */
    } else if (rc == 1) {
        state += 20;
        steps = 2;
        do_longjmp_nested(&env, 42);
    }
    return state * 100 + steps * 10 + rc;
}

int main(void) {
    test_div_mod();
    test_shifts();
    test_bitfields_and_packed();
    test_structs_by_val();
    test_varargs();
    test_big_stack();
    test_ieee754();
    test_aliasing();
    printf("sj:%d\n", test_setjmp_volatile());
    return 0;
}
