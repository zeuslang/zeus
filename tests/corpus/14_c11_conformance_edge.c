/* ISO C11 conformance edge-case torture test:
 * - Compound assignment evaluation order (C11 6.5.16.2 + 6.5.2.2p10)
 * - Wide & Unicode string/character literals with UTF-8 codepoints (C11 6.4.4.4, 6.4.5)
 * - Multi-level chained designated initializers & current-object carry-over (C11 6.7.9p17-22)
 * - Selection & iteration statement block scopes + block-scope func shadowing (C11 6.8.4p3, 6.8.5p5)
 * - _Generic + ternary composite pointer types, qualifier merging, and cast unqualification (C11 6.5.1.1, 6.5.4, 6.5.15)
 */
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 1. Compound assignment RHS side effect (GCC PR c/58943) */
static unsigned int g_bits[1] = {2u};
static unsigned int mutate_bits(void) {
    g_bits[0] |= 128u;
    return 1u;
}

/* 2. Multi-level chained designated initializers (global & local) */
struct Pair {
    int a, b;
};
struct Outer {
    struct Pair x[3];
};

static struct Outer g_chain1[] = {[1].x[0].b = 5, 6, 7};
static struct Outer g_chain2[] = {[0].x[2].b = 10, 11};
static struct Outer g_chain3[] = {[1].x[0].b = 5, 6, [0].x[1].a = 1, 2, 3};

static int sum_outer(const struct Outer *o, int n) {
    int acc = 0;
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < 3; j++) {
            acc = acc * 31 + o[i].x[j].a * 7 + o[i].x[j].b;
        }
    }
    return acc;
}

/* 3. Scoping rules (selection/iteration block scope + block-scope func decl shadowing) */
enum { k_in = 0 };
int helper_f(int x);
int helper_f(int x) { return x * 3; }

static int test_scopes(void) {
    int ok = 1;
    if (k_in != 0) ok = 0;
    if (sizeof(enum { k_in = 1 })) {
        if (k_in != 1) ok = 0;
    }
    if (k_in != 0) ok = 0;

    switch (sizeof(enum { k_in = 2 })) {
        default:
            if (k_in != 2) ok = 0;
            break;
    }
    if (k_in != 0) ok = 0;

    while (sizeof(enum { k_in = 3 })) {
        if (k_in != 3) ok = 0;
        break;
    }
    if (k_in != 0) ok = 0;

    {
        int helper_f = 44;
        if (helper_f != 44) ok = 0;
        {
            int helper_f(int);
            if (helper_f(7) != 21) ok = 0;
        }
        if (helper_f != 44) ok = 0;
    }
    return ok;
}

/* 4. Wide & Unicode literals */
static int test_wide(void) {
    __WCHAR_TYPE__ wx[] = L"\u00c4";
    __WCHAR_TYPE__ wy = L'\u00c4';
    int ok = 1;
    if (sizeof(wx) / sizeof(__WCHAR_TYPE__) != 2u) ok = 0;
    if (wx[0] != wy || wx[0] != 0xc4 || wx[1] != 0) ok = 0;
    /* Wide string literal expression layout (little-endian: 'a', 0, 0, 0, ...) */
    if (strlen((const char *)&L"abcdef"[0]) != 1u) ok = 0;
    if (sizeof(L"abcdef") != 7u * sizeof(__WCHAR_TYPE__)) ok = 0;
    return ok;
}

/* 5. _Generic + ternary composite types + cast top-level qualifier stripping */
static int test_generic_ternary(void) {
    int ok = 1;
    int i = 0;
    const int ci = 5;
    int a1 = _Generic(ci, int: 1, default: 0);
    int a2 = _Generic(0 ? (long volatile *)0 : (long const *)0,
                      long const volatile *: 1, default: 0);
    int a3 = _Generic(0 ? (long *)0 : (void *)0, long *: 1, default: 0);
    int a4 = _Generic(0 ? (int volatile *)0 : (void const *)1,
                      void const volatile *: 1, default: 0);
    int a5 = _Generic(1 ? (void *)(i * 0LL) : &i, void *: 1, default: 0);
    int a6 = _Generic(0 ? (int (*)[4])0 : (int (*)[])0, int (*)[4]: 1, default: 0);
    int a7 = _Generic(0 ? (int (*)[])0 : (int (*)[4])0, int (*)[4]: 1, default: 0);
    int a8 = _Generic((const float)1.5f, float: 1, default: 0);
    if (!(a1 && a2 && a3 && a4 && a5 && a6 && a7 && a8)) ok = 0;
    return ok;
}

/* 6. C11 _Alignas(16/32) on struct/global/local, _Pragma("pack(...)"), _Static_assert in struct */
struct AlignedStruct {
    char c;
    _Alignas(16) int x;
    _Static_assert(sizeof(int) == 4, "int is 4");
};
_Alignas(32) static int g_al32 = 77;
_Pragma("pack(push, 1)")
struct PragmaPacked { char c; int i; };
_Pragma("pack(pop)")
struct PragmaNormal { char c; int i; };

/* 7. C11 volatile + setjmp/longjmp, _Bool & bitfield promotions, 64-bit switch, Duff's device */
struct BfProm {
    int s : 3;
    unsigned u : 3;
    int : 0;
    unsigned w : 32;
};
static jmp_buf g_jb;
static void do_lj(int v) { longjmp(g_jb, v); }
static int sw64(long long v) {
    switch (v) {
        case 1LL: return 1;
        case (1LL << 40) + 1LL: return 2;
        case -1LL: return 3;
        default: return 0;
    }
}
static int test_c11_runtime_edge(void) {
    char pad = 1;
    _Alignas(16) int la16 = 11;
    _Alignas(32) int la32 = 22;
    int al_ok = (((uintptr_t)&g_al32 % 32u) == 0u) &&
                (((uintptr_t)&la16 % 16u) == 0u) &&
                (((uintptr_t)&la32 % 32u) == 0u) &&
                (offsetof(struct AlignedStruct, x) == 16u) &&
                (sizeof(struct AlignedStruct) == 32u) &&
                (sizeof(struct PragmaPacked) == 5u) &&
                (sizeof(struct PragmaNormal) == 8u) &&
                (pad == 1 && la16 == 11 && la32 == 22 && g_al32 == 77);

    volatile int vx = 1;
    int jr = setjmp(g_jb);
    if (jr == 0) {
        vx = 99;
        do_lj(7);
    }
    int sj_ok = (jr == 7 && vx == 99);

    double d_half = 0.5, d_nzero = -0.0;
    _Bool b1 = d_half, b2 = d_nzero, bi = 1, bd = 0;
    bi++;
    bd--;
    struct BfProm bf = {-3, 5, 1};
    int bp1 = (bf.u - 6) < 0;
    int bp2 = (bf.w - 2) < 0;
    bf.u += 5;
    int bf_ok = (b1 == 1 && b2 == 0 && bi == 1 && bd == 1 && bp1 == 1 && bp2 == 0 &&
                 bf.u == 2 && bf.s == -3);

    int sw_ok = (sw64(1LL) == 1 && sw64((1LL << 40) + 1LL) == 2 &&
                 sw64(-1LL) == 3 && sw64(99LL) == 0);

    int cnt = 7, acc = 0, n = (cnt + 3) / 4;
    switch (cnt % 4) {
        case 0: do { acc += 1;
        case 3:      acc += 1;
        case 2:      acc += 1;
        case 1:      acc += 1;
                } while (--n > 0);
    }
    double nanv = 0.0 / 0.0;
    int fp_ok = (!(nanv == nanv) && (nanv != nanv) && !(nanv < 1.0) && (0.0 == -0.0));
    return al_ok * 1 + sj_ok * 2 + bf_ok * 4 + sw_ok * 8 + (acc == 7) * 16 + fp_ok * 32;
}

int main(void) {
    g_bits[0] |= mutate_bits();

    struct Outer l_chain1[] = {[1].x[0].b = 5, 6, 7};
    struct Outer l_chain2[] = {[0].x[2].b = 10, 11};
    struct Outer l_chain3[] = {[1].x[0].b = 5, 6, [0].x[1].a = 1, 2, 3};
    int m[2][2][2] = {[1][0][1] = 1, 2, 3};
    struct {
        int a;
        struct { int b, c; } s;
        int d;
    } t = {.s.c = 4, 5};

    int msum = m[0][0][0] * 1 + m[0][0][1] * 2 + m[0][1][0] * 4 + m[0][1][1] * 8 +
               m[1][0][0] * 16 + m[1][0][1] * 32 + m[1][1][0] * 64 + m[1][1][1] * 128;

    printf("bits=%u g=%d,%d,%d l=%d,%d,%d n=%zu,%zu m=%d t=%d,%d,%d,%d sc=%d w=%d gt=%d rt=%d\n",
           g_bits[0],
           sum_outer(g_chain1, 2), sum_outer(g_chain2, 2), sum_outer(g_chain3, 2),
           sum_outer(l_chain1, 2), sum_outer(l_chain2, 2), sum_outer(l_chain3, 2),
           sizeof(g_chain1) / sizeof(g_chain1[0]),
           sizeof(g_chain2) / sizeof(g_chain2[0]),
           msum, t.a, t.s.b, t.s.c, t.d,
           test_scopes(), test_wide(), test_generic_ternary(), test_c11_runtime_edge());
    return 0;
}
