#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

/* 1. Nested file-scope compound literals (gcc-torture 20050929-1) */
typedef struct Inner { int x; int y; } Inner;
typedef struct Outer { Inner *a; Inner *b; } Outer;
Outer g_outer = { &(Inner){ 10, 20 }, &(Inner){ 30, 40 } };

/* 2. Global binary float constant expressions (gcc-torture float-floor) */
double g_fexpr = 1024.0 - 1.0 / 32768.0 + (2.5 * 4.0);

/* 3. Unnamed bitfields skipped in struct init (gcc-torture struct-ini-2) */
struct BfPad {
    int a : 4;
    int : 4;
    int b : 4;
    int c : 4;
};
struct BfPad g_bfpad = { 2, 3, 4 };

/* 4. Static flexible array member initialization (gcc-torture 20010924-1) */
struct FlexStr {
    char tag;
    char data[];
};
static struct FlexStr g_flex_str = { 'o', "wx" };
static struct FlexStr g_flex_arr = { '9', { 'e', 'b' } };

/* 5. Bitfield ++/-- and _Bool bitfield (gcc-torture 20040629-1 & 20030714-1) */
struct BfOps {
    unsigned int i : 6;
    unsigned int j : 11;
    unsigned int k : 15;
    _Bool b0 : 1;
    _Bool b1 : 1;
    _Bool b2 : 1;
    _Bool b3 : 1;
    _Bool b4 : 1;
};

static int test_bf_ops(void) {
    struct BfOps s = { 62u, 2046u, 32766u, 0, 1, 0, 1, 0 };
    unsigned int pre_i = ++s.i;
    unsigned int post_i = s.i++;
    unsigned int wrap_i = s.i;
    unsigned int dec_j = --s.j;
    unsigned int post_k = s.k--;
    _Bool old_b4 = s.b4;
    s.b4 = 1;
    _Bool new_b4 = s.b4;
    _Bool old_b1 = s.b1;
    ++s.b1; /* C11: _Bool(1) + 1 -> _Bool(1) */
    _Bool inc_b1 = s.b1;
    printf("bfops: %u %u %u %u %u %d %d %d %d\n",
           pre_i, post_i, wrap_i, dec_j, post_k,
           (int)old_b4, (int)new_b4, (int)old_b1, (int)inc_b1);
    return (pre_i == 63u && post_i == 63u && wrap_i == 0u &&
            dec_j == 2045u && post_k == 32766u &&
            old_b4 == 0 && new_b4 == 1 && old_b1 == 1 && inc_b1 == 1) ? 0 : 1;
}

/* 6. Bitfield integer promotions (gcc-torture bf-sign-2 & bitfld-1) */
struct BfPromo {
    signed int i : 7;
    unsigned int u : 7;
    unsigned long u31 : 31;
    unsigned long u32 : 32;
    unsigned long long ull3 : 3;
    unsigned long long ull35 : 35;
};

static int test_bf_promo(void) {
    struct BfPromo p = { -13, 61u, 0u, 0u, 0u, 0u };
    int s_mod = -13 % 61;
    unsigned int u_mod = (unsigned int)(-13) % 61u;
    int r1 = (p.i % p.u == s_mod);
    int r2 = ((int)(p.i % (unsigned int)p.u == u_mod));
    int r3 = ((p.u31 - 2) < 0);
    int r4 = ((p.u32 - 2) > 0);
    int r5 = ((p.ull3 - 2) < 0);
    int r6 = ((p.ull35 - 2) > 0);
    printf("bfpromo: %d %d %d %d %d %d\n", r1, r2, r3, r4, r5, r6);
    return (r1 && r2 && r3 && r4 && r5 && r6) ? 0 : 1;
}

/* 7. Switch controlling expr integer promotion (gcc-torture 20011223-1) */
static int test_switch_promo(signed char c) {
    switch (c) {
        case 255: return -100;
        case -1: return 42;
        default: return 0;
    }
}

/* 8. Narrow compound assignment promotion (gcc-torture 20030128-1) */
static int test_narrow_compound(void) {
    unsigned char x = 50u;
    short y = -5;
    x /= y;
    signed char sc = -16;
    sc >>= 2;
    printf("compound: %u %d\n", (unsigned int)x, (int)sc);
    return (x == (unsigned char)(50 / -5) && sc == -4) ? 0 : 1;
}

/* 9. Goto into unreachable if/else branch (gcc-torture pr17078-1) */
static int test_goto_if(int flag) {
    int v = 99;
    if (flag) {
        goto target;
    }
    goto target;
    if (0) {
    target:
        v = 7;
    } else {
        v = 13;
    }
    return v;
}

int main(void) {
    int err = 0;
    printf("clit: %d %d %d %d\n",
           g_outer.a->x, g_outer.a->y, g_outer.b->x, g_outer.b->y);
    if (g_outer.a->x != 10 || g_outer.a->y != 20 ||
        g_outer.b->x != 30 || g_outer.b->y != 40) { err |= 1; }

    printf("fexpr: %.6f\n", g_fexpr);
    if (g_fexpr < 1033.9999 || g_fexpr > 1034.0) { err |= 2; }

    printf("bfpad: %d %d %d\n", g_bfpad.a, g_bfpad.b, g_bfpad.c);
    if (g_bfpad.a != 2 || g_bfpad.b != 3 || g_bfpad.c != 4) { err |= 4; }

    printf("flex: %c %c%c %c %c%c\n",
           g_flex_str.tag, g_flex_str.data[0], g_flex_str.data[1],
           g_flex_arr.tag, g_flex_arr.data[0], g_flex_arr.data[1]);
    if (g_flex_str.tag != 'o' || g_flex_str.data[0] != 'w' || g_flex_str.data[1] != 'x' ||
        g_flex_arr.tag != '9' || g_flex_arr.data[0] != 'e' || g_flex_arr.data[1] != 'b') {
        err |= 8;
    }

    err |= test_bf_ops() << 4;
    err |= test_bf_promo() << 5;

    int sw = test_switch_promo((signed char)-1);
    printf("sw: %d\n", sw);
    if (sw != 42) { err |= 64; }

    err |= test_narrow_compound() << 7;

    int gt = test_goto_if(0);
    printf("goto_if: %d\n", gt);
    if (gt != 7) { err |= 256; }

    return err;
}
