#include <stdint.h>

extern int printf(const char *fmt, ...);

static double poly(double x) {
    return x * x * 1.5 - x * 2.25 + 3.5;
}

int main(void) {
    float f = 3.25f;
    double d = (double)f + poly(4.0);
    float back = (float)(d / 2.0);
    double neg = -d;

    int32_t si = (int32_t)(-42.75);
    uint32_t ui = (uint32_t)(3000000000.0);
    int64_t s64 = (int64_t)(-1e12);
    uint64_t u64 = (uint64_t)(1.2e19);

    double from_s64 = (double)s64;
    double from_u64 = (double)UINT64_C(10000000000000000000);

    double zero = 0.0;
    double nan_v = zero / zero;
    int nan_cmp = (nan_v == nan_v) * 1 + (nan_v != nan_v) * 2 +
                  (nan_v < 1.0) * 4 + (nan_v <= 1.0) * 8 +
                  (nan_v > 1.0) * 16 + (nan_v >= 1.0) * 32;

    printf("d=%.4f back=%.4f neg=%.4f\n", d, (double)back, neg);
    printf("conv=%d %u %lld %llu\n", si, ui, (long long)s64, (unsigned long long)(u64 / 1000000000ULL));
    printf("i2f=%.1f %.1f nan_cmp=%d\n", from_s64, from_u64 / 1e18, nan_cmp);
    return 0;
}
