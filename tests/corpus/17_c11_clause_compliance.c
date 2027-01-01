#include <stdio.h>
#include <stddef.h>
#include <stdint.h>

/* C11 6.2: tentative definitions, array completion, benign duplicate typedef */
typedef int C11Int;
typedef int C11Int;

int g_tent;
int g_tent = 42;
int g_tent;

static int s_tent;
static int s_tent = 7;
static int s_tent;

int g_arr[];
int g_arr[5] = { 1, 2, 3, 4, 5 };

static int s_hidden = 77;
static int read_hidden(void) {
    extern int s_hidden;
    return s_hidden;
}

/* C11 6.7.2.1: flexible array member, _Bool bitfield, signed 1-bit bitfield, 3-level anon record */
struct Flex { int n; char data[]; };
struct BF {
    _Bool b : 1;
    signed int s : 1;
    unsigned int u : 3;
    unsigned int : 0;
    unsigned int v : 3;
};
struct DeepAnon {
    struct {
        union {
            struct { int x; int y; };
            long long z;
        };
    };
};

/* C11 6.7.9: union designator, exact-fit non-NUL char array, brace elision */
union UInit { int a; double b; };
static union UInit g_u = { .b = 3.5 };
static char g_s3[3] = "abc";
static char g_s5[5] = "ab";
static int g_m[2][3] = { 1, 2, 3, 4, 5, 6 };
static int g_m2[2][3] = { { 1 }, 2 };
static int g_a[5] = { [2] = 10, 20, 30 };

/* C11 6.7.6.3: static/qualified array parameters, function-param decay, func returning ptr-to-array */
static int sum_static(int a[static 4]) { return a[0] + a[3]; }
static int sum_qual(int a[const restrict 4]) { return a[1] + a[2]; }
static int apply_fn(int fn(int), int x) { return fn(x); }
static int dbl_fn(int x) { return x * 2; }
static int g_row[3] = { 7, 8, 9 };
static int (*get_row(void))[3] { return &g_row; }

/* C11 6.8: Duff's device, 64-bit switch cases, case inside if(0) */
static int duff(int n) {
    int sum = 0;
    int k = (n + 3) / 4;
    switch (n % 4) {
        case 0: do { sum += 1;
        case 3:      sum += 1;
        case 2:      sum += 1;
        case 1:      sum += 1;
                } while (--k > 0);
    }
    return sum;
}

static int sw64(long long v) {
    switch (v) {
        case 1LL: return 10;
        case 0x100000001LL: return 20;
        case 0x200000001LL: return 30;
        default: return -1;
    }
}

static int sw_in_if0(int x) {
    int r = 0;
    switch (x) {
        if (0) {
            case 5: r = 55; break;
        }
        default: r = 99; break;
    }
    return r;
}

/* C11 6.10: Prosser hide-set recursion, empty placemarker paste, stringification, #if uintmax */
#define HIDE_A HIDE_B
#define HIDE_B HIDE_A
#define STR(x) #x
#define PASTE(a, b) a ## b
#if -1 < 0U
#error "C11 6.10.1p4: -1 < 0U must be false in #if"
#endif
#if 'A' != 65
#error "C11 6.10.1: char literal in #if"
#endif
#define SAME_MACRO 123
#define SAME_MACRO 123

#ifdef __func__
#error "__func__ must not be a macro"
#endif

static void print_func_name(void) {
    printf("fn=%s(%zu)\n", __func__, sizeof(__func__));
}

int main(void) {
    /* C11 6.5.1.1: _Generic lvalue conversion, decay, qualifier distinction, unevaluated */
    const int ci = 5;
    volatile int vi = 6;
    int arr[4] = { 1, 2, 3, 4 };
    const int *cp = &ci;
    int *p = arr;
    char c = 0; signed char sc = 0; unsigned char uc = 0;
    int side = 0;
    printf("gen=%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n",
           _Generic(ci, int: 1, default: 0),
           _Generic(vi, int: 1, default: 0),
           _Generic(arr, int *: 1, default: 0),
           _Generic(dbl_fn, int (*)(int): 1, default: 0),
           _Generic(cp, const int *: 1, int *: 2, default: 0),
           _Generic(p, const int *: 1, int *: 2, default: 0),
           _Generic(c, char: 1, signed char: 2, unsigned char: 3, default: 0),
           _Generic(sc, char: 1, signed char: 2, unsigned char: 3, default: 0),
           _Generic(uc, char: 1, signed char: 2, unsigned char: 3, default: 0),
           _Generic(1.0, default: 9, int: 1),
           _Generic((_Bool)1, _Bool: 1, int: 2, default: 0),
           _Generic(side++, int: 42, default: 0),
           side);

    /* C11 6.7.3: const pointer vs pointer to const */
    const int *pc = arr;
    pc++;
    int * const qp = arr;
    *qp = 99;
    printf("cptr=%d,%d\n", *pc, arr[0]);

    /* C11 6.2 & 6.7.2.1 */
    struct BF bf = { 0 };
    bf.b = 2;
    bf.s = 1;
    bf.u = 5;
    bf.v = 6;
    struct DeepAnon da = { .x = 11, .y = 22 };
    printf("rec=%d,%d,%zu,%d,%zu,%zu,%zu,%d,%d,%u,%u,%d,%d\n",
           g_tent, s_tent, sizeof(g_arr), read_hidden(),
           sizeof(struct Flex), offsetof(struct Flex, data), sizeof(struct BF),
           (int)bf.b, (int)bf.s, bf.u, bf.v, da.x, da.y);

    /* C11 6.7.9: initializers & loop compound-literal re-init */
    union UInit lu = { .b = 2.25 };
    char ls3[3] = "xyz";
    char ls5[5] = "xy";
    int lm[2][3] = { 1, 2, 3, 4, 5, 6 };
    int lm2[2][3] = { { 1 }, 2 };
    int la[5] = { [2] = 10, 20, 30 };
    int cl_sum = 0;
    for (int i = 0; i < 3; i++) {
        int *clp = (int[]){ 10, 20 };
        cl_sum += clp[0];
        clp[0] = 999;
    }
    printf("init=%.1f,%.2f,%zu,%c%c%c,%d,%d,%d,%d,%c,%d,%d,%d,%d\n",
           g_u.b, lu.b, sizeof(g_s3), g_s3[0], g_s3[1], g_s3[2],
           g_s5[2], g_m[1][2], g_m2[1][0], g_a[3],
           ls3[2], ls5[2], lm[1][2], lm2[1][0], la[4] + cl_sum);

    /* C11 6.3.1.2: _Bool from float/neg-zero/NaN, unevaluated sizeof */
    volatile double d1 = 0.5, d2 = -0.0, dz = 0.0;
    volatile double dnan = dz / dz;
    _Bool b1 = d1, b2 = d2, b3 = dnan;
    int ux = 10;
    size_t sz1 = sizeof(ux++);
    size_t sz2 = sizeof(struct InlineTag { int a; int b; });
    printf("bool=%d,%d,%d,%d,%zu,%zu\n", (int)b1, (int)b2, (int)b3, ux, sz1, sz2);

    /* C11 6.7.6.3, 6.4.5, 6.4.3 (UCN identifier) */
    int a4[4] = { 1, 2, 3, 4 };
    int (*rp)[3] = get_row();
    int caf\u00e9 = 42;
    const char *ms1 = u8"hel" "lo";
    const char *ms2 = "wor" u8"ld";
    print_func_name();
    printf("decl=%d,%d,%d,%d,%d,%s,%s\n",
           sum_static(a4), sum_qual(a4), apply_fn(dbl_fn, 21), (*rp)[2], caf\u00e9, ms1, ms2);

    /* C11 6.8: Duff's device, 64-bit switch, for-scope shadow */
    int acc = 0;
    for (int i = 0; i < 3; i++) {
        int i = 100;
        acc += i;
    }
    printf("stmt=%d,%d,%d,%d,%d,%d\n",
           duff(11), sw64(1LL), sw64(0x100000001LL), sw64(0x200000001LL), sw_in_if0(5), acc);

    /* C11 6.10: CPP */
    int HIDE_A = 5;
    int foo = 10, bar = 20;
    int PASTE(f, oo2) = 30;
    printf("cpp=%d,%d,%d,%d,[%s],[%s]\n",
           HIDE_A, foo2, PASTE(, foo), PASTE(bar, ),
           STR(  hello   /* comment */  world  ), STR("a\nb"));
    return 0;
}
