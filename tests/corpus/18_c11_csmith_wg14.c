/* Corpus test 18: Csmith + WG14 C11 + SlimCC conformance edge cases */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* 1. Parenthesized function declarators (C11 6.7.6) */
static int (paren_add)(int a, int b) {
    return a + b;
}

static int ((paren_mul2))(int x) {
    return x * 2;
}

static int helper_sub(int b) {
    return b - 7;
}

static int (*ret_fp_fn(int sel))(int) {
    return sel ? paren_mul2 : helper_sub;
}

/* 2. __has_include definedness + macro-expanded argument */
#ifndef __has_include
#error "__has_include must be defined"
#endif

#define HI_A HI_B
#define HI_B HI_C(stdio.h)
#define HI_C(x) <x>

#if !__has_include(<stdio.h>) || !__has_include(HI_A)
#error "__has_include failed"
#endif

/* 3. defined() produced by macro expansion inside #if */
#define M_YES 1
#define CHECK_DEFS (defined(M_YES) && !defined(M_NOPE))
#if !CHECK_DEFS
#error "macro-expanded defined() in #if failed"
#endif

/* 4. C11 6.10.3.3 Example 4: # ## # produces literal ## without pasting */
#define H(x) #x
#define STR(x) H(x)
#define HASH_HASH # ## #
#define JOIN_HH(a, b) STR(a HASH_HASH b)

/* 5. C11 6.10.3.2p2 stringification whitespace normalization across newlines & empty macros */
#define EMPTY_O
#define EMPTY()
#define F5(a, b, c, d, e) (a, b, c, d, e)

/* 6. C11 6.6 / 6.7.2.1 constant expressions & struct _Static_assert */
struct Layout {
    struct {
        char c1;
        char c2;
    } arr[8];
    _Static_assert(sizeof(int) >= 4, "int width");
    _Bool flag : 1;
};

_Static_assert((int)3.7 == 3, "float cast ICE");
_Static_assert((!3.0) == 0 && (!0.0) == 1, "float lognot ICE");
_Static_assert((0.0 ? 11 : 22) == 22 && (1.5 ? 11 : 22) == 11, "float ternary ICE");
_Static_assert((intptr_t)&((struct Layout *)0)->arr[5].c2 == 11, "offsetof-style ICE");

int main(void) {
    int r1 = paren_add(19, 23);
    int r2 = paren_mul2(15);
    int r3 = ret_fp_fn(1)(9) + ret_fp_fn(0)(20);

    int ok_hh = (strcmp(JOIN_HH(x, y), "x ## y") == 0);
    int ok_sp1 = (strcmp(STR(+EMPTY()(
)), "+( )") == 0);
    int ok_sp2 = (strcmp(STR(+EMPTY()
()), "+ ()") == 0);
    int ok_sp3 = (strcmp(STR(+EMPTY(
)()), "+()") == 0);
    int ok_sp4 = (strcmp(STR(+
EMPTY()()), "+ ()") == 0);
    int ok_sp5 = (strcmp(STR(F5(A,,EMPTY_O,EMPTY(),Z)), "(A, , , , Z)") == 0);

    struct Layout lay;
    memset(&lay, 0, sizeof(lay));
    lay.flag = 1;
    lay.arr[5].c2 = 77;
    int r4 = lay.flag + lay.arr[5].c2;

    /* 7. C11 6.7.9p13: const-qualified struct expression in brace-elided subobject init */
    struct SubS { int x; int y; };
    struct WrapU { int a; struct SubS s; int b; };
    struct SubS sub_val = { 13, 29 };
    const struct SubS *csub = &sub_val;
    struct WrapU wu = { 7, *csub, 11 };
    int r5 = wu.a + wu.s.x + wu.s.y + wu.b;

    printf("r1=%d r2=%d r3=%d r4=%d r5=%d ok=%d%d%d%d%d%d\n",
           r1, r2, r3, r4, r5, ok_hh, ok_sp1, ok_sp2, ok_sp3, ok_sp4, ok_sp5);
    return 0;
}
