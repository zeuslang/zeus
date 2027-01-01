#include <stdarg.h>
#include <stdio.h>

typedef struct LdPair {
    long double a;
    long double b;
} LdPair;

static long double ld_arith(long double x, long double y) {
    long double s = x + y;
    long double d = x - y;
    long double p = s * d;
    long double q = p / (y + 1.0L);
    return -q;
}

static LdPair ld_pair_add(LdPair p, long double c) {
    LdPair r;
    r.a = p.a + c;
    r.b = p.b * c;
    return r;
}

static long double ld_sum_va(int n, ...) {
    va_list ap;
    va_start(ap, n);
    long double acc = 0.0L;
    for (int i = 0; i < n; i++) {
        acc += va_arg(ap, long double);
    }
    va_end(ap);
    return acc;
}

int main(void) {
    long double a = 12.5L;
    long double b = 3.5L;
    long double r = ld_arith(a, b);
    int cmp = (a > b) + (b < a) * 2 + (a == 12.5L) * 4 + (a != b) * 8 + (a >= 12.5L) * 16 + (b <= 3.5L) * 32;
    long double inc = 5.0L;
    long double pre = ++inc;
    long double post = inc++;
    int iv = (int)(r * 10.0L);
    long long lv = (long long)(a * 100.0L);
    double dv = (double)r;
    float fv = (float)a;
    long double from_i = (long double)(-42);
    long double from_u = (long double)(100ULL);
    LdPair p = { 2.5L, 4.0L };
    LdPair pr = ld_pair_add(p, 3.0L);
    long double vsum = ld_sum_va(5, 1.0L, 2.5L, 3.5L, 4.0L, 5.25L);
    int cond = (0.0L ? 1 : 0) + (a ? 2 : 0) + (!0.0L ? 4 : 0) + (!a ? 8 : 0);
    printf("sz=%zu r=%.4Lf dv=%.4f fv=%.2f cmp=%d iv=%d lv=%lld pre=%.1Lf post=%.1Lf inc=%.1Lf fi=%.1Lf fu=%.1Lf pair=%.1Lf,%.1Lf va=%.2Lf cond=%d\n",
           sizeof(long double), r, dv, fv, cmp, iv, lv, pre, post, inc,
           from_i, from_u, pr.a, pr.b, vsum, cond);
    return 0;
}
