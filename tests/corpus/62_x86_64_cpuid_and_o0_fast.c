#include <stdint.h>
#include <stdio.h>

/* Regression test for Campaign 7.3:
 * 1. x86_64 inline __asm__("cpuid") with rbx clobber/output preservation.
 * 2. static inline helper referenced by address at -O0.
 * 3. Streaming -O0 integer/comparison/call codegen coverage across backends. */

static inline int inline_mul_add(int a, int b) {
    return a * 7 + b * 3;
}

typedef int (*BinOpFn)(int, int);

static int call_via_ptr(BinOpFn fn, int x, int y) {
    return fn(x, y);
}

static int fast_sum8(int a, int b, int c, int d, int e, int f, int g, int h) {
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8;
}

static uint64_t fast_arith_u64(uint64_t a, uint64_t b) {
    uint64_t r = a + b;
    r = (r ^ (a * 3u)) + (b ? (a / b) : 0u) + (b ? (a % b) : 0u);
    r += (a << 3) + (b >> 2);
    return r;
}

static int fast_casts_cmp(uint32_t u, int32_t s) {
    uint64_t u64 = (uint64_t)u;
    int64_t s64 = (int64_t)s;
    int r = 0;
    if (u > 0x7fffffffu) r += 1;
    if (u64 > 0x7fffffffULL) r += 2;
    if (s < 0) r += 4;
    if (s64 < 0) r += 8;
    if ((uint32_t)s > 100u) r += 16;
    if ((int32_t)u < 0) r += 32;
    if (u >= 0x80000000u) r += 64;
    if (u != 0u && s != 0) r += 128;
    return r + (int)(u64 >> 28) + (int)(s64 >> 4);
}

#if defined(__x86_64__) && !defined(ZEUS_SKIP_CPUID)
static uint32_t probe_cpuid_valid(void) {
    uint32_t eax = 0u, ebx = 0u, ecx = 0u, edx = 0u;
    __asm__("cpuid"
            : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
            : "a"(0u), "c"(0u));
    /* Leaf 0 always returns max leaf >= 1 and a non-zero 12-byte vendor ID. */
    uint32_t ok = (eax >= 1u && ebx != 0u && ecx != 0u && edx != 0u) ? 1u : 0u;
    uint32_t f1_a = 0u, f1_b = 0u, f1_c = 0u, f1_d = 0u;
    __asm__("cpuid"
            : "=a"(f1_a), "=b"(f1_b), "=c"(f1_c), "=d"(f1_d)
            : "a"(1u), "c"(0u));
    /* SSE2 (bit 26 of edx) is architecturally guaranteed on all x86_64 CPUs. */
    ok += ((f1_d & (1u << 26)) != 0u) ? 2u : 0u;
    return ok;
}
#endif

int main(void) {
    volatile BinOpFn fp = inline_mul_add;
    int r1 = call_via_ptr(fp, 5, 9);
    int r2 = fast_sum8(1, 2, 3, 4, 5, 6, 7, 8);
    uint64_t r3 = fast_arith_u64(0x123456789abcdef0ULL, 0x13579bdfULL);
    int r4 = fast_casts_cmp(0xdeadbeefu, -42);
    uint32_t r5 = 3u;
#if defined(__x86_64__) && !defined(ZEUS_SKIP_CPUID)
    r5 = probe_cpuid_valid();
#endif
    printf("c73:%d,%d,%llu,%d,%u\n", r1, r2, (unsigned long long)r3, r4, r5);
    return 0;
}
