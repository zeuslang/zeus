/* ISO C11 N1570 & Preprocessor Edge-Case Torture Suite (H2) */
#include <setjmp.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int SELF_REC = 7;
static int MUT_A = 11;

/* 1. CPP Hide-set rescanning across ##, Boost.PP deferred expansion, empty __VA_ARGS__,
 *    nested _Pragma, #line, stringification of escapes, and 64-bit #if math */
#define CAT_RAW(a, b) a##b
#define CAT(a, b) CAT_RAW(a, b)
#define EMPTY()
#define DEFER(id) id EMPTY()
#define EXPAND1(...) __VA_ARGS__
#define EXPAND2(...) EXPAND1(EXPAND1(__VA_ARGS__))
#define FOO_VAL 123
#define MAKE_FOO() CAT(FOO_, VAL)
#define SELF_REC SELF_REC + 10
#define MUT_A MUT_B
#define MUT_B MUT_A

#define STR_RAW(x) #x
#define STR(x) STR_RAW(x)

#define VA_COUNT_IMPL(_1, _2, _3, _4, N, ...) N
#define VA_COUNT(...) VA_COUNT_IMPL(__VA_ARGS__, 4, 3, 2, 1, 0)
#define WRAP_VA(head, ...) ((head) + (0 __VA_ARGS__))

#define EMIT_PRAGMA_HELPER(x) _Pragma(#x)
#define USE_NESTED_PRAGMA() EMIT_PRAGMA_HELPER(GCC diagnostic push) EMIT_PRAGMA_HELPER(GCC diagnostic pop)

/* 64-bit #if signed/unsigned edge math */
#if (-1 < 1U)
#error "unsigned conversion in #if failed: -1 < 1U must be false"
#endif
#if (0xFFFFFFFFFFFFFFFFULL != ~0ULL)
#error "64-bit unsigned bitwise not failed in #if"
#endif
#if ((1 ? 10 : (1 / 0)) != 10)
#error "ternary short-circuit failed in #if"
#endif
#if ((0 && (1 / 0)) || !(1 || (1 / 0)))
#error "logical short-circuit failed in #if"
#endif
#if ((1LL << 62) <= 0)
#error "64-bit signed shift failed in #if"
#endif
#if ((9223372036854775807LL - 9223372036854775806LL) != 1)
#error "INT64_MAX arithmetic failed in #if"
#endif

static int test_cpp_torture(void) {
    USE_NESTED_PRAGMA();
    /* Hide-set self-recursion & mutual recursion: SELF_REC -> SELF_REC + 10, MUT_A -> MUT_B -> MUT_A */
    int self_acc = (SELF_REC) + (MUT_A);
    int v_defer = EXPAND2(DEFER(MAKE_FOO)());
    int v_va1 = WRAP_VA(10, + 20 + 30);
    int v_va0 = WRAP_VA(10);
    int v_cnt = VA_COUNT(a, b, c);
    const char *s_esc = STR("a\"b\\c"   d);
    const char *s_chr = STR('x' + '\'');

    int line_chk = 0;
#line 9000 "virtual_torture.c"
    int l1 = __LINE__;
    const char *f1 = __FILE__;
#line 76 "52_c11_torture_cpp_semantics.c"
    line_chk = (l1 == 9000 && strcmp(f1, "virtual_torture.c") == 0) ? 1 : 0;

    return v_defer + v_va1 + v_va0 + v_cnt + (int)strlen(s_esc) + (int)strlen(s_chr) + line_chk + self_acc;
}

/* 2. Bitfields spanning storage-unit boundaries (signed/unsigned/bool/zero-width) */
typedef struct BfSpan {
    unsigned u5 : 5;
    signed s7 : 7;
    _Bool b1 : 1;
    unsigned u25 : 25;   /* crosses 32-bit storage unit boundary! */
    int : 0;             /* zero-width bitfield forces next storage unit */
    signed s1 : 1;       /* 1-bit signed: values 0 or -1 */
    signed s17 : 17;
    unsigned u15 : 15;   /* 1 + 17 + 15 = 33 -> crosses boundary */
    int64_t s40 : 40;
} BfSpan;

static int64_t test_bitfields(void) {
    BfSpan bf;
    memset(&bf, 0, sizeof(bf));
    bf.u5 = 29u;
    bf.s7 = -45;
    bf.b1 = 2; /* _Bool bitfield normalizes non-zero -> 1 */
    bf.u25 = 0x1abcdefu;
    bf.s1 = -1;
    bf.s17 = -50000;
    bf.u15 = 30000u;
    bf.s40 = -(int64_t)12345678901LL;
    return (int64_t)bf.u5 + (int64_t)bf.s7 + (int64_t)bf.b1 + (int64_t)bf.u25 +
           (int64_t)bf.s1 + (int64_t)bf.s17 + (int64_t)bf.u15 + bf.s40;
}

/* 3. Flexible array members + anonymous nested structs/unions */
typedef struct AnonNested {
    int kind;
    union {
        struct {
            int x;
            struct {
                int y;
                int z;
            };
        };
        struct {
            int64_t wide;
        };
    };
} AnonNested;

typedef struct FamPacket {
    uint32_t hdr;
    uint32_t len;
    int32_t payload[];
} FamPacket;

static int64_t test_anon_and_fam(void) {
    AnonNested a = { .kind = 3, .x = 10, .y = 20, .z = 30 };
    AnonNested b = { .kind = 4, .wide = 10000000000LL };
    size_t fam_off = offsetof(FamPacket, payload);
    FamPacket *pkt = (FamPacket *)malloc(fam_off + 6u * sizeof(int32_t));
    if (!pkt) { return -1; }
    pkt->hdr = 0x55u;
    pkt->len = 6u;
    int64_t sum = 0;
    for (uint32_t i = 0u; i < pkt->len; i++) {
        pkt->payload[i] = (int32_t)(i * i + 3u);
        sum += pkt->payload[i];
    }
    free(pkt);
    return (int64_t)(a.kind + a.x + a.y + a.z) + b.wide + sum + (int64_t)fam_off;
}

/* 4. Designated initializer overrides + side-effect count verification
 * (Note: C11 6.7.9p23 makes cross-element evaluation order indeterminately sequenced,
 * so accumulate commutatively to assert each live initializer evaluates exactly once.) */
static int g_side = 0;
static int bump(int v) {
    g_side += (1 << v);
    return v * 7;
}

static int test_desig_override(void) {
    g_side = 0;
    int arr[4] = {
        [0] = 999,
        [2] = bump(2),
        [0] = bump(3),
        [3] = bump(4)
    };
    return arr[0] + arr[1] * 10 + arr[2] * 100 + arr[3] * 1000 + g_side;
}

/* 5. Compound literal storage duration inside loops/scopes */
static int test_compound_lit_loops(void) {
    int acc = 0;
    for (int i = 0; i < 5; i++) {
        int *p = (int[3]){ i, i + 10, i + 20 };
        p[1] += i;
        acc += p[0] + p[1] + p[2];
    }
    /* Nested block compound literals */
    int *q = NULL;
    {
        int *r = &(int){ 99 };
        *r += 1;
        q = r;
        acc += *q;
    }
    return acc;
}

/* 6. setjmp / longjmp with volatile locals */
static jmp_buf g_jb;

static void do_jump(int val) {
    longjmp(g_jb, val);
}

static int test_setjmp_volatile(void) {
    volatile int step = 0;
    volatile int sum = 1;
    int r = setjmp(g_jb);
    if (r == 0) {
        step = 1;
        sum += 10;
        do_jump(2);
    } else if (r == 2) {
        step += 2;
        sum += 100;
        do_jump(3);
    }
    return (int)step * 1000 + (int)sum + r;
}

/* 7. _Generic with const/volatile, array-decay, function-decay */
static int sample_fn(int x) { return x + 1; }

static int test_generic_decay(void) {
    const int ci = 5;
    volatile double vd = 2.0;
    int arr[4] = {1, 2, 3, 4};
    const char str[4] = "abc";

    int g1 = _Generic(ci, int: 10, const int: 99, default: 0);
    int g2 = _Generic(vd, double: 20, default: 0);
    int g3 = _Generic(arr, int *: 30, default: 0);
    int g4 = _Generic(str, const char *: 40, char *: 99, default: 0);
    int g5 = _Generic(sample_fn, int (*)(int): 50, default: 0);
    return g1 + g2 + g3 + g4 + g5;
}

/* 8. Integer promotions on unsigned short, signed char, _Bool */
static int test_int_promotions(void) {
    unsigned short us1 = 1u;
    unsigned short us2 = 2u;
    signed char sc = -5;
    unsigned char uc = 250u;
    _Bool b1 = true;
    _Bool b0 = false;

    /* C11 6.3.1.1p2: unsigned short promotes to signed int (32-bit), so 1 - 2 == -1 < 0! */
    int p1 = ((us1 - us2) < 0) ? 100 : -100;
    int p2 = (sc < uc) ? 20 : -20; /* both promote to signed int: -5 < 250 is TRUE */
    int p3 = ((~uc) < 0) ? 3 : -3; /* uc promotes to signed int 250; ~250 == -251 < 0! */
    int p4 = ((b0 - b1) < 0) ? 40 : -40; /* _Bool promotes to signed int: 0 - 1 == -1 < 0! */
    int p5 = ((int)(-1) < 1u) ? -50 : 50; /* usual arith conv: -1 -> UINT_MAX > 1u -> FALSE */
    return p1 + p2 + p3 + p4 + p5;
}

int main(void) {
    int r1 = test_cpp_torture();
    int64_t r2 = test_bitfields();
    int64_t r3 = test_anon_and_fam();
    int r4 = test_desig_override();
    int r5 = test_compound_lit_loops();
    int r6 = test_setjmp_volatile();
    int r7 = test_generic_decay();
    int r8 = test_int_promotions();
    printf("c11_torture: %d %lld %lld %d %d %d %d %d\n",
           r1, (long long)r2, (long long)r3, r4, r5, r6, r7, r8);
    return 0;
}
