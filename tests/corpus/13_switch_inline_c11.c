#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* 1. C11 float32 literal + const-fold rounding & static float comparisons */
static float g_fsum = 12.34f + 56.78f;
static int g_fe1 = -1.0 == 0.0;
static int g_fe2 = -1.0 != 0.0;
static int g_fe3 = -1.0 < 0.0;
static int g_fe4 = -1.0 >= 0.0;
static int g_fe5 = -1.0 <= 0.0;
static int g_fe6 = -1.0 > 0.0;

/* 2. C11 array parameter qualifiers (6.7.6.3p7) */
static int check_param_quals(int ca[const 2], int va[volatile 2], int ra[restrict 2]) {
    _Static_assert(_Generic(&ca, int *const *: 1, default: 0), "const array param");
    _Static_assert(_Generic(&va, int *volatile *: 1, default: 0), "volatile array param");
    _Static_assert(_Generic(&ra, int *restrict *: 1, default: 0), "restrict array param");
    return ca[0] + va[1] + ra[0];
}

/* 3. Multi-block static inlineable helper with multiple early returns */
static int32_t mb_inline_helper(int32_t x, int32_t y) {
    if (x < 0) {
        return y - x;
    }
    if (y == 0) {
        return x ^ 0x55;
    }
    return (x & 1) ? (x + y * 3) : (x - y);
}

/* 4. Dense jump-table switch with negative base & fallthrough */
static int32_t dense_neg_switch(int32_t k) {
    int32_t acc = 0;
    switch (k) {
        case -3: acc += 10; /* fallthrough */
        case -2: acc += 20; break;
        case -1: acc += 30; break;
        case 0:  acc += 40; break;
        case 1:  acc += 50; break;
        case 2:  acc += 60; break;
        case 3:  acc += 70; break;
        case 4:  acc += 80; break;
        default: acc = -99; break;
    }
    return acc;
}

/* 5. Sparse BST switch across wide signed/negative range */
static int32_t sparse_bst_switch(int32_t k) {
    switch (k) {
        case -100000: return 1;
        case -42:     return 2;
        case 0:       return 3;
        case 17:      return 4;
        case 512:     return 5;
        case 65536:   return 6;
        case 1000000: return 7;
        default:      return 0;
    }
}

/* 6. Indexed FP array load/store */
static double fp_indexed_sum(const double *a, const float *b, int n) {
    double s = 0.0;
    for (int i = 0; i < n; i++) {
        s += a[i] + (double)b[i];
    }
    return s;
}

int main(void) {
    /* Float32 precision & static float cmp */
    float af = 12.34f + 56.78f;
    printf("f32: %.6f %.6f cmp=%d%d%d%d%d%d\n",
           (double)af, (double)g_fsum,
           g_fe1, g_fe2, g_fe3, g_fe4, g_fe5, g_fe6);

    /* C11 universal character names */
    const char ucn[] = "\u010dau, sv\u011bte";
    const char utf8[] = "\xc4\x8d" "au, sv\xc4\x9b" "te";
    int ucn_ok = (sizeof(ucn) == sizeof(utf8) && memcmp(ucn, utf8, sizeof(ucn)) == 0);
    printf("ucn: %d len=%zu\n", ucn_ok, sizeof(ucn));

    /* Parameter qualifiers */
    int a[2] = { 10, 20 };
    int b[2] = { 30, 40 };
    printf("pqual: %d\n", check_param_quals(a, a, b));

    /* Multi-block inlining */
    int32_t mb_sum = 0;
    for (int32_t x = -3; x <= 4; x++) {
        mb_sum += mb_inline_helper(x, x & 1);
    }
    printf("mbinline: %d\n", mb_sum);

    /* Dense jump-table switch & sparse BST switch */
    int32_t dsum = 0;
    for (int32_t k = -5; k <= 6; k++) {
        dsum = dsum * 3 + dense_neg_switch(k);
    }
    int32_t ssum = 0;
    int32_t probes[9] = { -100000, -999, -42, 0, 17, 512, 65536, 1000000, 42 };
    for (int i = 0; i < 9; i++) {
        ssum = ssum * 10 + sparse_bst_switch(probes[i]);
    }
    printf("sw: dense=%d sparse=%d\n", dsum, ssum);

    /* Indexed FP array loads */
    double da[8];
    float fb[8];
    for (int i = 0; i < 8; i++) {
        da[i] = (double)i * 1.5;
        fb[i] = (float)i * 0.25f;
    }
    printf("fpidx: %.3f\n", fp_indexed_sum(da, fb, 8));
    return 0;
}
