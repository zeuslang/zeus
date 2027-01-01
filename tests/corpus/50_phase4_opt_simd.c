#include <stdint.h>
#include <stdio.h>

/* 1. 16-bit and 8-bit auto-vectorized loops */
static void vec_i16_ops(int16_t *dst, const int16_t *a, const int16_t *b, int n, int16_t k) {
    for (int i = 0; i < n; i++) {
        dst[i] = (int16_t)((a[i] + b[i]) * k - (a[i] ^ b[i]));
    }
}

static void vec_u8_ops(uint8_t *dst, const uint8_t *a, const uint8_t *b, int n, uint8_t mask) {
    for (int i = 0; i < n; i++) {
        dst[i] = (uint8_t)(((a[i] + b[i]) ^ mask) - (a[i] & b[i]));
    }
}

/* 2. Bitwise & signed/unsigned min/max SIMD reductions */
static int32_t red_and(const int32_t *a, int n, int32_t init) {
    int32_t acc = init;
    for (int i = 0; i < n; i++) { acc &= a[i]; }
    return acc;
}

static int32_t red_or(const int32_t *a, int n, int32_t init) {
    int32_t acc = init;
    for (int i = 0; i < n; i++) { acc |= a[i]; }
    return acc;
}

static int32_t red_xor(const int32_t *a, int n, int32_t init) {
    int32_t acc = init;
    for (int i = 0; i < n; i++) { acc ^= a[i]; }
    return acc;
}

static int32_t red_smin(const int32_t *a, int n, int32_t init) {
    int32_t m = init;
    for (int i = 0; i < n; i++) {
        if (a[i] < m) m = a[i];
    }
    return m;
}

static int32_t red_smax(const int32_t *a, int n, int32_t init) {
    int32_t m = init;
    for (int i = 0; i < n; i++) {
        m = (m > a[i]) ? m : a[i];
    }
    return m;
}

static uint32_t red_umin(const uint32_t *a, int n, uint32_t init) {
    uint32_t m = init;
    for (int i = 0; i < n; i++) {
        if (a[i] < m) m = a[i];
    }
    return m;
}

static uint32_t red_umax(const uint32_t *a, int n, uint32_t init) {
    uint32_t m = init;
    for (int i = 0; i < n; i++) {
        if (a[i] > m) m = a[i];
    }
    return m;
}

/* 3. Clustered hybrid sparse switch (2 dense clusters + negative + sparse outliers) */
static int hybrid_switch(int x) {
    switch (x) {
        case -1000: return 11;
        case 10: return 101;
        case 11: return 102;
        case 12: return 103;
        case 13: return 104;
        case 14: return 105;
        case 15: return 106;
        case 17: return 107;
        case 500: return 55;
        case 2000: return 201;
        case 2001: return 202;
        case 2002: return 203;
        case 2003: return 204;
        case 2004: return 205;
        case 2006: return 206;
        case 999999: return 99;
        default: return -1;
    }
}

/* 4. Tiny recursive functions (1-level recursive self-inlining) */
static int fib_rec(int n) {
    if (n <= 1) return n;
    return fib_rec(n - 1) + fib_rec(n - 2);
}

static int trib_rec(int n) {
    if (n <= 1) return n;
    if (n == 2) return 1;
    return trib_rec(n - 1) + trib_rec(n - 2) + trib_rec(n - 3);
}

/* 5. __builtin_expect cold-block outlining + hot loop live-range preservation */
static volatile int g_cold_sink = 0;
static int cold_handler(int a, int b, int c) {
    g_cold_sink += a + b * 3 + c * 7;
    return a ^ b ^ c;
}

static int hot_loop_cold_branch(const int *arr, int n, int p1, int p2, int p3, int p4) {
    int acc = 0;
    for (int i = 0; i < n; i++) {
        int v = arr[i];
        if (__builtin_expect(v == -999999, 0)) {
            acc += cold_handler(v, p1 + p2, p3 + p4);
        }
        acc = (acc * 3 + v + p1 - p2 + p3 ^ p4);
    }
    return acc;
}

int main(void) {
    int16_t a16[70], b16[70], d16[70];
    uint8_t a8[70], b8[70], d8[70];
    int32_t s32[70];
    uint32_t u32[70];

    for (int i = 0; i < 70; i++) {
        a16[i] = (int16_t)(i * 137 - 4000);
        b16[i] = (int16_t)(i * 53 + 1234);
        a8[i] = (uint8_t)(i * 17 + 5);
        b8[i] = (uint8_t)(i * 29 + 91);
        s32[i] = (i % 7 == 0) ? (-1000000 - i * 17) : (i * 193 - 5000);
        u32[i] = (uint32_t)(i * 123456789u + 0x70000000u);
    }
    s32[37] = (int32_t)0x80000001u;
    s32[51] = 0x7ffffffeu;
    u32[19] = 0xfffffffeu;
    u32[43] = 7u;

    int lens[6] = { 0, 1, 7, 8, 17, 65 };
    int32_t chk16 = 0, chk8 = 0;
    for (int li = 0; li < 6; li++) {
        int n = lens[li];
        vec_i16_ops(d16, a16, b16, n, 7);
        vec_u8_ops(d8, a8, b8, n, 0x5au);
        for (int i = 0; i < n; i++) {
            chk16 = chk16 * 31 + d16[i];
            chk8 = chk8 * 31 + d8[i];
        }
        printf("n=%d and=%x or=%x xor=%x smin=%d smax=%d umin=%u umax=%u\n",
               n,
               (unsigned)red_and(s32, n, -1),
               (unsigned)red_or(s32, n, 0),
               (unsigned)red_xor(s32, n, 0x12345678),
               red_smin(s32, n, 0),
               red_smax(s32, n, -5000000),
               red_umin(u32, n, 0xffffffffu),
               red_umax(u32, n, 0u));
    }

    int sw_sum = 0;
    int sw_probes[12] = { -1000, 9, 10, 13, 16, 17, 500, 2000, 2005, 2006, 999999, 42 };
    for (int i = 0; i < 12; i++) {
        sw_sum = sw_sum * 17 + hybrid_switch(sw_probes[i]);
    }

    s32[22] = -999999;
    int hot = hot_loop_cold_branch(s32, 65, 3, 5, 7, 11);

    printf("chk16=%d chk8=%d sw=%d fib=%d trib=%d hot=%d sink=%d\n",
           chk16, chk8, sw_sum, fib_rec(20), trib_rec(16), hot, g_cold_sink);
    return 0;
}
