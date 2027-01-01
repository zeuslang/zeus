/* Corpus test 19: Real-world codebase regressions (BearSSL goto-into-loop, Zstd qualified opaque tags) */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* 1. Zstd regression: const-qualified pointer to forward-declared incomplete struct,
 * completed later in the same translation unit. */
typedef struct OpaqueRec_s OpaqueRec;
static const OpaqueRec *get_opaque_rec(int idx);

struct OpaqueRec_s {
    int id;
    int weight;
    const char *tag;
};

static const OpaqueRec g_recs[3] = {
    { 10, 100, "alpha" },
    { 20, 250, "beta" },
    { 30, 400, "gamma" }
};

static const OpaqueRec *get_opaque_rec(int idx) {
    return &g_recs[idx];
}

/* 2. BearSSL X.509 T0 VM regression: goto jumping directly into an infinite for(;;) loop */
static int vm_goto_for(const int *ops, int n) {
    int acc = 0;
    int i = 0;
    goto dispatch;
    for (;;) {
        int op;
    dispatch:
        if (i >= n) {
            goto done;
        }
        op = ops[i++];
        if (op == 1) {
            acc += ops[i++];
        } else if (op == 2) {
            acc *= ops[i++];
        } else if (op == 3) {
            continue;
        } else {
            break;
        }
    }
done:
    return acc;
}

/* 3. goto jumping into a while loop & Duff's device switch jumping into a do-while loop */
static int goto_into_while(int n) {
    int sum = 0;
    int i = 1;
    goto inside;
    while (i <= n) {
        sum += 100; /* skipped on first iteration, executed on subsequent iterations */
    inside:
        sum += i;
        i++;
    }
    return sum;
}

static int duffs_copy_sum(const int *src, int count) {
    int dst[32];
    int *to = dst;
    const int *from = src;
    int n = (count + 3) / 4;
    switch (count % 4) {
        case 0: do { *to++ = *from++;
        case 3:      *to++ = *from++;
        case 2:      *to++ = *from++;
        case 1:      *to++ = *from++;
                } while (--n > 0);
    }
    int s = 0;
    for (int i = 0; i < count; i++) {
        s += dst[i];
    }
    return s;
}

/* 4. SQLite readSuperJournal regression: multi-term || chain assigning rc (pass_jump_thread) */
static int jt_step(int x, int fail_at, int *out) {
    *out = x * 3 + 1;
    return (x == fail_at) ? (100 + x) : 0;
}

static int jt_short_circuit_chain(int fail_at, int limit) {
    int rc = 0;
    int a = 0, b = 0, c = 0, d = 0;
    if (0 != (rc = jt_step(1, fail_at, &a)) ||
        a < 2 ||
        0 != (rc = jt_step(2, fail_at, &b)) ||
        b >= limit ||
        0 != (rc = jt_step(3, fail_at, &c)) ||
        c == 0 ||
        0 != (rc = jt_step(4, fail_at, &d))) {
        return rc;
    }
    return a + b + c + d;
}

/* 5. Tail-call switch dispatch + extended-register pointer indexing + leaf frame */
static int tc_add(const int *arr, int i, int j) { return arr[i] + arr[j]; }
static int tc_sub(const int *arr, int i, int j) { return arr[i] - arr[j]; }
static int tc_mul(const int *arr, int i, int j) { return arr[i] * arr[j]; }

static int tc_dispatch(const int *base, int idx1, int idx2, int op) {
    const int *p1 = base + idx1;
    const int *p2 = base + idx2;
    switch (op) {
        case 0: return tc_add(p1, 0, (int)(p2 - p1));
        case 1: return tc_sub(p1, 0, (int)(p2 - p1));
        case 2: return tc_mul(p1, 0, (int)(p2 - p1));
        default: return -1;
    }
}

/* 6. Little-endian & big-endian 2/4/8-byte load coalescing + store-barrier safety */
static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint32_t)p[0] << 8) | (uint32_t)p[1]);
}
static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t read_be64(const uint8_t *p) {
    uint64_t hi = read_be32(p);
    uint64_t lo = read_be32(p + 4);
    return (hi << 32) | lo;
}
static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}
static uint32_t read_be32_with_intervening_store(uint8_t *p) {
    uint32_t a = (uint32_t)p[0] << 24;
    uint32_t b = (uint32_t)p[1] << 16;
    p[2] = 0xee; /* intervening store MUST block coalescing across epoch */
    uint32_t c = (uint32_t)p[2] << 8;
    uint32_t d = (uint32_t)p[3];
    return a | b | c | d;
}

/* M5.35: 8-way && pointer-increment match loop (zlib longest_match diamond jump-thread + sink) */
static int match_8way(const uint8_t *a, const uint8_t *b, int max_len) {
    const uint8_t *scan = a;
    const uint8_t *match = b;
    const uint8_t *strend = a + max_len;
    do {
    } while (*++scan == *++match && *++scan == *++match &&
             *++scan == *++match && *++scan == *++match &&
             *++scan == *++match && *++scan == *++match &&
             *++scan == *++match && *++scan == *++match &&
             scan < strend);
    return (int)(scan - a);
}

/* M5.35: Duplicate fallthrough CMP elision + const-on-LHS + [0..255] TBZ + narrow trunc-store */
static int cmp3_and_varint(const uint8_t *p, int64_t x, int64_t y, uint8_t *out8, uint16_t *out16) {
    int r = 0;
    if (x < y) { r = -1; }
    else if (x > y) { r = 1; }
    else { r = 0; }
    uint8_t c = *p;
    if (0x80 > c) { r += 10; }
    if (c >= 0x80) { r += 20; }
    if (c <= 0x7f) { r += 30; }
    if (c > 0x7f) { r += 40; }
    uint32_t wide = (uint32_t)(x * 0x10203u + 0xab55u);
    *out8 = (uint8_t)wide;
    *out16 = (uint16_t)wide;
    return r;
}

/* 7. M5.43: 32/64-bit magic-multiplier UDIV/UREM, shrink-wrapped loop early-return, SUBS+CSEL */
static uint64_t test_magic_udiv_urem(void) {
    static const uint32_t v32[] = {
        0u, 1u, 2u, 3u, 6u, 7u, 9u, 10u, 65520u, 65521u, 65522u,
        0x7fffffffu, 0x80000000u, 0xfffffffeu, 0xffffffffu
    };
    static const uint64_t v64[] = {
        0ULL, 1ULL, 2ULL, 3ULL, 65520ULL, 65521ULL, 65522ULL, 131042ULL,
        0x7fffffffffffffffULL, 0x8000000000000000ULL,
        0xfffffffffffffffeULL, 0xffffffffffffffffULL
    };
    uint64_t acc = 0ULL;
    for (size_t i = 0; i < sizeof(v32) / sizeof(v32[0]); i++) {
        volatile uint32_t x = v32[i];
        uint32_t u = x;
        acc = acc * 131ULL + (u / 3u) + (u % 3u) + (u / 7u) + (u % 7u) +
              (u / 10u) + (u % 10u) + (u / 65521u) + (u % 65521u) +
              (u / 0xfffffffeu) + (u % 0xfffffffeu);
    }
    for (size_t i = 0; i < sizeof(v64) / sizeof(v64[0]); i++) {
        volatile uint64_t x = v64[i];
        uint64_t u = x;
        acc = acc * 131ULL + (u / 3ULL) + (u % 3ULL) + (u / 7ULL) + (u % 7ULL) +
              (u / 10ULL) + (u % 10ULL) + (u / 65521ULL) + (u % 65521ULL) +
              (u / 0xfffffffffffffffeULL) + (u % 0xfffffffffffffffeULL);
    }
    return acc;
}

static int g_sink_sum;
static void shrink_loop_early(int *arr, unsigned lo, unsigned up) {
    while (lo < up) {
        g_sink_sum += arr[lo];
        if (up - lo > 4u) {
            unsigned mid = (lo + up) >> 1;
            shrink_loop_early(arr, lo, mid);
            lo = mid + 1u;
        } else {
            lo++;
        }
    }
}

static uint32_t sat_sub_u16_hash(uint16_t *tab, size_t n, uint16_t wsize) {
    uint32_t acc = 0u;
    for (size_t i = n; i > 0; i--) {
        uint16_t m = tab[i - 1];
        uint16_t r = (m >= wsize) ? (uint16_t)(m - wsize) : 0u;
        tab[i - 1] = r;
        acc = acc * 33u + r;
    }
    return acc;
}

static uint32_t test_slide_hash_neon(void) {
    static const unsigned lens[] = { 1u, 7u, 15u, 16u, 17u, 31u, 32u, 33u, 64u, 65u };
    static const unsigned wsizes[] = { 0u, 1u, 32768u, 65535u, 70000u };
    uint16_t buf[80];
    uint32_t acc = 0u;
    for (size_t wi = 0; wi < sizeof(wsizes) / sizeof(wsizes[0]); wi++) {
        unsigned wsize = wsizes[wi];
        for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
            unsigned n = lens[li];
            for (unsigned i = 0; i < 80u; i++) {
                buf[i] = (uint16_t)((i * 1009u + wi * 31337u) & 0xffffu);
            }
            uint16_t *p = &buf[n];
            unsigned k = n;
            do {
                unsigned m = *--p;
                *p = (uint16_t)(m >= wsize ? m - wsize : 0u);
            } while (--k);
            for (unsigned i = 0; i < 80u; i++) {
                acc = acc * 131u + buf[i];
            }
        }
    }
    return acc;
}

/* 8. M5.44: Inlined constant-size memset / memcpy / memmove (including overlap & return ptr) */
static uint32_t test_mem_builtins(void) {
    uint8_t a[160], b[160];
    for (int i = 0; i < 160; i++) { a[i] = (uint8_t)(i * 13 + 5); b[i] = (uint8_t)(255 - i); }
    uint32_t acc = 0u;
    void *r1 = memset(a + 3, 0, 128);
    void *r2 = memset(b + 5, 0x5a, 37);
    void *r3 = memcpy(a + 7, b + 5, 37);
    if (r1 == a + 3 && r2 == b + 5 && r3 == a + 7) { acc += 1000u; }
    /* Overlapping memmove forward & backward for sizes 1..16 */
    uint8_t ov[32];
    for (int i = 0; i < 32; i++) { ov[i] = (uint8_t)(i + 1); }
    memmove(ov + 3, ov + 1, 15);
    memmove(ov + 2, ov + 5, 13);
    memmove(ov + 6, ov + 4, 16);
    memmove(ov + 4, ov + 7, 16);
    for (int i = 0; i < 160; i++) { acc = acc * 31u + a[i] + b[i]; }
    for (int i = 0; i < 32; i++) { acc = acc * 31u + ov[i]; }
    return acc;
}

/* 9. M5.53: ARM64 FMADD / FMSUB + exact 2.0*x -> x+x strength reduction */
static double test_fmadd_fmsub(double a, double b, double c, float fa, float fb, float fc) {
    double r1 = 2.0 * a + c;
    double r2 = a * b + c;
    double r3 = c - a * b;
    float f1 = 2.0f * fa + fc;
    float f2 = fa * fb + fc;
    float f3 = fc - fa * fb;
    return r1 + r2 + r3 + (double)(f1 + f2 + f3);
}

int main(void) {
    const OpaqueRec *r = get_opaque_rec(0);
    const OpaqueRec *r2 = r + 2;
    int zstd_sum = r->id + r2->weight + (int)sizeof(*r);

    static const int prog[] = { 1, 7, 2, 3, 3, 1, 5, 99, 1, 999 };
    int vm_res = vm_goto_for(prog, (int)(sizeof(prog) / sizeof(prog[0])));
    int w_res = goto_into_while(5);

    int vals[11] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
    int duff_res = duffs_copy_sum(vals, 11);

    int jt_sum = 0;
    for (int f = 0; f <= 5; f++) {
        jt_sum = jt_sum * 13 + jt_short_circuit_chain(f, 50);
    }
    jt_sum += jt_short_circuit_chain(99, 5);

    int tc_sum = tc_dispatch(vals, 2, 7, 0) + tc_dispatch(vals, 9, 3, 1) +
                 tc_dispatch(vals, 4, 5, 2) + tc_dispatch(vals, 0, 0, 9);

    uint8_t buf[10] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x11, 0x22 };
    uint64_t end_h = (uint64_t)read_be16(buf + 1) ^ read_be32(buf + 1) ^
                     read_be64(buf + 1) ^ read_le32(buf + 1) ^ read_le64(buf + 1);
    uint32_t barrier_v = read_be32_with_intervening_store(buf + 1);

    uint8_t m1[32], m2[32];
    for (int i = 0; i < 32; i++) { m1[i] = (uint8_t)(i * 7 + 3); m2[i] = m1[i]; }
    int m_sum = 0;
    for (int pos = 1; pos <= 20; pos++) {
        m2[pos] ^= 1u;
        m_sum = m_sum * 31 + match_8way(m1, m2, 24);
        m2[pos] ^= 1u;
    }
    m_sum += match_8way(m1, m2, 24);

    uint8_t vbytes[4] = { 0x00, 0x7f, 0x80, 0xff };
    int cmp_sum = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t o8 = 0;
        uint16_t o16 = 0;
        int cr = cmp3_and_varint(&vbytes[i], (int64_t)i - 1, 1, &o8, &o16);
        cmp_sum = cmp_sum * 17 + cr + (int)o8 + (int)o16;
    }

    uint64_t mdiv = test_magic_udiv_urem();
    g_sink_sum = 0;
    shrink_loop_early(vals, 5u, 5u);
    shrink_loop_early(vals, 0u, 11u);
    uint16_t htab[8] = { 0u, 100u, 32767u, 32768u, 32769u, 65535u, 12345u, 40000u };
    uint32_t sat = sat_sub_u16_hash(htab, 8u, 32768u);

    uint32_t memh = test_mem_builtins();
    uint32_t neon_h = test_slide_hash_neon();
    double fma_r = test_fmadd_fmsub(1.5, 2.25, 4.0, 0.5f, 3.0f, 8.0f);

    printf("zstd=%d vm=%d while=%d duff=%d jt=%d tc=%d end=%llu bar=%u m8=%d cmp=%d mdiv=%llu sh=%d sat=%u mem=%u neon=%u fma=%.4f\n",
           zstd_sum, vm_res, w_res, duff_res, jt_sum, tc_sum,
           (unsigned long long)end_h, barrier_v, m_sum, cmp_sum,
           (unsigned long long)mdiv, g_sink_sum, sat, memh, neon_h, fma_r);
    return 0;
}
