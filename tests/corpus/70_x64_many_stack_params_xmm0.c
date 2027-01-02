#include <stdio.h>

/* Regression test: >32 stack-incoming scalar arguments mixed with register FP args (XMM0..XMM7)
 * must not clobber incoming XMM0 during x86_64 prologue parameter lowering. */
static double sum_many_args(
    double d0, double d1, double d2, double d3, double d4, double d5, double d6, double d7,
    int i0, int i1, int i2, int i3, int i4, int i5,
    double s0, double s1, double s2, double s3, double s4, double s5, double s6, double s7,
    double s8, double s9, double s10, double s11, double s12, double s13, double s14, double s15,
    double s16, double s17, double s18, double s19, double s20, double s21, double s22, double s23,
    double s24, double s25, double s26, double s27, double s28, double s29, double s30, double s31,
    double s32, double s33, double s34, double s35,
    int k0, int k1, int k2, int k3) {
    double reg_f = d0 * 1000.0 + d1 + d2 + d3 + d4 + d5 + d6 + d7;
    int reg_i = i0 + i1 + i2 + i3 + i4 + i5 + k0 + k1 + k2 + k3;
    double stk_f =
        s0 + s1 + s2 + s3 + s4 + s5 + s6 + s7 +
        s8 + s9 + s10 + s11 + s12 + s13 + s14 + s15 +
        s16 + s17 + s18 + s19 + s20 + s21 + s22 + s23 +
        s24 + s25 + s26 + s27 + s28 + s29 + s30 + s31 +
        s32 + s33 + s34 + s35;
    return reg_f + stk_f + (double)reg_i;
}

int main(void) {
    double r = sum_many_args(
        1.5, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0,
        1, 2, 3, 4, 5, 6,
        1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0,
        9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0, 16.0,
        17.0, 18.0, 19.0, 20.0, 21.0, 22.0, 23.0, 24.0,
        25.0, 26.0, 27.0, 28.0, 29.0, 30.0, 31.0, 32.0,
        33.0, 34.0, 35.0, 36.0,
        10, 20, 30, 40);
    printf("many_args=%.1f\n", r);
    return (r == 2322.0) ? 0 : 1;
}
