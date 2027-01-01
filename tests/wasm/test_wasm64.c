#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

#if defined(__wasm64__)
_Static_assert(sizeof(void *) == 8u, "wasm64 pointer must be 8 bytes");
_Static_assert(sizeof(long) == 8u, "wasm64 long must be 8 bytes");
_Static_assert(sizeof(size_t) == 8u, "wasm64 size_t must be 8 bytes");
_Static_assert(sizeof(ptrdiff_t) == 8u, "wasm64 ptrdiff_t must be 8 bytes");
#ifndef __LP64__
#error wasm64 must define __LP64__
#endif
extern size_t __builtin_wasm_memory_size(int mem_idx);
extern size_t __builtin_wasm_memory_grow(int mem_idx, size_t delta);
extern void __builtin_wasm_memory_copy(void *dst, const void *src, size_t len);
extern void __builtin_wasm_memory_fill(void *dst, int val, size_t len);
#endif

typedef int64_t (*OpFn)(int64_t, int64_t);
static int64_t op_add(int64_t a, int64_t b) { return a + b; }
static int64_t op_mul(int64_t a, int64_t b) { return a * b; }
static int64_t op_xor(int64_t a, int64_t b) { return a ^ b; }

/* Global vtable with 64-bit function-table-index relocations (table64) */
static OpFn g_ops[3] = { op_add, op_mul, op_xor };

typedef struct Vec3 {
    double x, y, z;
} Vec3;

static Vec3 vec3_add(Vec3 a, Vec3 b) {
    Vec3 r = { a.x + b.x, a.y + b.y, a.z + b.z };
    return r;
}

static int64_t va_mix(int n, ...) {
    va_list ap;
    va_start(ap, n);
    int64_t acc = 0;
    for (int i = 0; i < n; i++) {
        if ((i % 3) == 0) {
            acc += (int64_t)va_arg(ap, int);
        } else if ((i % 3) == 1) {
            const char *s = va_arg(ap, const char *);
            acc += (int64_t)strlen(s);
        } else {
            acc += (int64_t)va_arg(ap, double);
        }
    }
    va_end(ap);
    return acc;
}

static Vec3 va_struct_and_i128(int tag, ...) {
    va_list ap;
    va_start(ap, tag);
    Vec3 s = va_arg(ap, Vec3);
    __int128 big = va_arg(ap, __int128);
    va_end(ap);
    s.x += (double)(int64_t)(big & 0xff);
    s.y += (double)(int64_t)((big >> 64) & 0xff);
    return s;
}

static int test_setjmp_and_computed_goto(int which) {
    jmp_buf jb;
    static void *tbl[2];
    tbl[0] = &&lbl_zero;
    tbl[1] = &&lbl_one;
    volatile int acc = 0;
    if (setjmp(jb) == 0) {
        acc = 10;
        longjmp(jb, 1);
    }
    goto *tbl[which & 1];
lbl_zero:
    return acc + 1;
lbl_one:
    return acc + 2;
}

static jmp_buf g_jb;
static void do_jump(int v) { longjmp(g_jb, v); }

static uint64_t simd_dot(const int32_t *a, const int32_t *b, int n) {
    int64_t s = 0;
    for (int i = 0; i < n; i++) {
        s += (int64_t)a[i] * (int64_t)b[i];
    }
    return (uint64_t)s;
}

int main(void) {
    /* 1. LP64 sizes */
    int lp64_ok = (sizeof(void *) == 8u && sizeof(long) == 8u && sizeof(size_t) == 8u);

    /* 2. table64 indirect calls (global vtable + local fn ptr) */
    int64_t t64 = g_ops[0](10, 20) + g_ops[1](6, 7) + g_ops[2](0xff, 0x0f);
    OpFn local_fn = op_mul;
    t64 += local_fn(11, 13);

    /* 3. Struct pass/return + varargs with 64-bit pointers */
    Vec3 v = vec3_add((Vec3){1.5, 2.5, 3.5}, (Vec3){0.5, 1.5, 2.5});
    int64_t va = va_mix(6, 100, "wasm64", 12.0, 200, "memory64", 34.0);

    /* 4. Heap allocation > 4 MiB (6 MiB) + realloc + checksum */
    size_t big_sz = 6u * 1024u * 1024u;
    uint8_t *big = (uint8_t *)malloc(big_sz);
    if (!big) { printf("FAIL malloc\n"); return 1; }
    for (size_t i = 0u; i < big_sz; i += 4096u) {
        big[i] = (uint8_t)((i >> 12) & 0xffu);
    }
    uint64_t cksum = 0u;
    for (size_t i = 0u; i < big_sz; i += 4096u) {
        cksum += big[i];
    }
    free(big);

    /* 5. WASM64 memory.size / memory.grow / memory.copy / memory.fill */
    int mem_ops_ok = 1;
#if defined(__wasm64__)
    size_t p0 = __builtin_wasm_memory_size(0);
    size_t prev = __builtin_wasm_memory_grow(0, 2u);
    size_t p1 = __builtin_wasm_memory_size(0);
    uint8_t buf_a[64], buf_b[64];
    __builtin_wasm_memory_fill(buf_a, 0x5a, sizeof(buf_a));
    __builtin_wasm_memory_copy(buf_b, buf_a, sizeof(buf_b));
    for (size_t i = 0u; i < sizeof(buf_b); i++) {
        if (buf_b[i] != 0x5au) { mem_ops_ok = 0; }
    }
    if (prev != p0 || p1 != p0 + 2u) { mem_ops_ok = 0; }
#endif

    /* 6. __int128 arithmetic */
    unsigned __int128 u128 = ((unsigned __int128)0x123456789abcdef0ULL << 64) | 0xfedcba9876543210ULL;
    u128 = (u128 * 3u) + 7u;
    uint64_t i128_hi = (uint64_t)(u128 >> 64);
    uint64_t i128_lo = (uint64_t)u128;

    /* 7. setjmp / longjmp */
    volatile int sj_state = 10;
    int jr = setjmp(g_jb);
    if (jr == 0) {
        sj_state = 77;
        do_jump(42);
    }

    /* 8. Auto-vectorized SIMD128 dot product */
    int32_t va_arr[64], vb_arr[64];
    for (int i = 0; i < 64; i++) { va_arr[i] = i + 1; vb_arr[i] = 64 - i; }
    uint64_t dot = simd_dot(va_arr, vb_arr, 64);

    /* 9. H4 hardening: va_arg(struct + __int128), malloc overflow/align16/coalesce, setjmp+computed-goto */
    __int128 va_big = ((__int128)5 << 64) | (__int128)7;
    Vec3 vs = va_struct_and_i128(1, v, va_big);
    int h4_va_ok = (vs.x == 9.0 && vs.y == 9.0 && vs.z == 6.0);

    volatile size_t huge1 = (size_t)-1;
    volatile size_t huge2 = (size_t)-15;
    void *volatile r_huge1 = malloc(huge1);
    void *volatile r_huge2 = malloc(huge2);
    int h4_alloc_ok = (r_huge1 == (void *)0 && r_huge2 == (void *)0);
    void *m1 = malloc(1u * 1024u * 1024u);
    void *m2 = malloc(1u * 1024u * 1024u);
    void *m3 = malloc(1u * 1024u * 1024u);
    if (!m1 || !m2 || !m3 ||
        (((uintptr_t)m1 & 15u) != 0u) ||
        (((uintptr_t)m2 & 15u) != 0u) ||
        (((uintptr_t)m3 & 15u) != 0u)) {
        h4_alloc_ok = 0;
    }
    free(m1); free(m2); free(m3);
    void *p_coalesced = malloc(2500u * 1024u);
    if (!p_coalesced || (((uintptr_t)p_coalesced & 15u) != 0u)) { h4_alloc_ok = 0; }
    free(p_coalesced);

    int h4_sjcg_ok = (test_setjmp_and_computed_goto(0) == 11 &&
                      test_setjmp_and_computed_goto(1) == 12);

    printf("wasm64: lp64=%d t64=%lld vec=%.1f,%.1f,%.1f va=%lld ck=%llu mem=%d i128=%llx:%llx sj=%d,%d dot=%llu h4=%d,%d,%d\n",
           lp64_ok, (long long)t64, v.x, v.y, v.z, (long long)va,
           (unsigned long long)cksum, mem_ops_ok,
           (unsigned long long)i128_hi, (unsigned long long)i128_lo,
           jr, sj_state, (unsigned long long)dot,
           h4_va_ok, h4_alloc_ok, h4_sjcg_ok);
    return (lp64_ok && mem_ops_ok && jr == 42 && sj_state == 77 &&
            h4_va_ok && h4_alloc_ok && h4_sjcg_ok) ? 0 : 2;
}
