#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>

/* 1. Forward-declared qualified & aligned struct typedefs + completion */
static int test_typedef_struct_completion(void) {
    typedef struct S s0;
    typedef const struct S s1;
    typedef volatile struct S s2;
    typedef __attribute__((aligned(64))) struct S a0;

    _Static_assert(__builtin_types_compatible_p(s0, s1), "s0 ~ s1 pre");
    _Static_assert(__builtin_types_compatible_p(s0, s2), "s0 ~ s2 pre");
    _Static_assert(__builtin_types_compatible_p(s1, s2), "s1 ~ s2 pre");
    _Static_assert(__builtin_types_compatible_p(s0, a0), "s0 ~ a0 pre");

    struct S { int x; };

    _Static_assert(__builtin_types_compatible_p(s0, s1), "s0 ~ s1 post");
    _Static_assert(__builtin_types_compatible_p(s0, a0), "s0 ~ a0 post");
    _Static_assert(sizeof(s0) == 4 && sizeof(s1) == 4 && sizeof(a0) == 4, "sizeof post");
    _Static_assert(_Alignof(s0) == 4 && _Alignof(a0) == 64, "alignof post");

    typedef struct { char buf[100]; } __attribute__((aligned(16))) AlignedStruct;
    _Static_assert(_Alignof(AlignedStruct) == 16, "post-brace align");
    _Static_assert(sizeof(AlignedStruct) == 112, "post-brace size rounded");
    return (int)(sizeof(AlignedStruct) + _Alignof(a0));
}

/* 2. C11 6.10.3.4 blue-paint & macro rescanning + _Pragma(STRINGIFY(...)) */
#define P2_STR1(x) #x
#define P2_STR(x) P2_STR1(x)
#define P2_PRAGMA_WRAP(x) _Pragma(P2_STR1(GCC diagnostic ignored "-Wunused")) typedef int x;
P2_PRAGMA_WRAP(p2_pragma_ok_t)

#define P2_Z
#define P2_DEF_OP defined
#if !P2_DEF_OP P2_Z
#error P2_DEF_OP P2_Z failed
#endif
#if !P2_DEF_OP (P2_Z)
#error P2_DEF_OP (P2_Z) failed
#endif

static int p2_e_fn(int x) { return x * 17; }

static int test_macro_rescan_and_va_opt(void) {
    int sum = 0;
#define p2_e_fn(x) x
#define P2_T() p2_e_fn(X)
#define P2_PRNS ()
#define P2_LPRN (
#define P2_E2(arg) arg
    int X = 3;
    sum += p2_e_fn(p2_e_fn)(X);               /* 51 */
    sum += p2_e_fn(P2_T());                   /* 3 */
    sum += p2_e_fn(P2_T P2_PRNS);             /* 51 */
    sum += p2_e_fn(P2_E2)(p2_e_fn)(X);        /* 3 */
    sum += p2_e_fn(P2_E2 P2_LPRN)p2_e_fn)(X); /* 3 */
    sum += p2_e_fn(P2_E2 P2_LPRN p2_e_fn))(X);/* 51 */
    sum += p2_e_fn(P2_E2 (p2_e_fn))(X);       /* 51 */
#undef p2_e_fn

#define P2_EXP(...) P2_EXP2(P2_EXP2(__VA_ARGS__))
#define P2_EXP2(...) P2_EXP1(P2_EXP1(__VA_ARGS__))
#define P2_EXP1(...) __VA_ARGS__
#define P2_FOREACH(m, ...) __VA_OPT__(P2_EXP(P2_FE_H(m, __VA_ARGS__)))
#define P2_FE_H(m, a1, ...) m(a1); __VA_OPT__(P2_FE_A P2_PRNS (m, __VA_ARGS__))
#define P2_FE_A() P2_FE_H
#define P2_ACC(v) acc = acc * 10 + (v)
    int acc = 0;
    P2_FOREACH(P2_ACC, 1, 2, 3, 4)
    return sum + acc;
}

/* 3. Standard IEEE-754 predefined macros & float classification builtins */
static int test_fp_builtins_and_macros(void) {
    typedef __INT_LEAST8_TYPE__ my_i8_t;
    _Static_assert(sizeof(my_i8_t) == 1, "INT_LEAST8");
    _Static_assert(__DBL_MANT_DIG__ == 53, "DBL_MANT_DIG");
    _Static_assert(__DBL_MIN_EXP__ == -1021, "DBL_MIN_EXP");

    double fmin_half = __FLT_MIN__ / 2.0;
    double pinf = __builtin_inf();
    double ninf = -__builtin_inf();
    double qnan = __builtin_nan("");
    long double linf = __builtin_infl();
    long double lcs = __builtin_copysignl(3.5L, -1.0L);

    int ok = 0;
    if (fmin_half > 0.0 && fmin_half < (double)__FLT_MIN__) ok |= 1 << 0;
    if (__builtin_isnan(qnan) && !__builtin_isnan(1.0) && !__builtin_isnan(pinf)) ok |= 1 << 1;
    if (__builtin_isinf(pinf) && __builtin_isinf(ninf) && !__builtin_isinf(qnan) && !__builtin_isinf(1.0)) ok |= 1 << 2;
    if (__builtin_isfinite(1.0) && !__builtin_isfinite(pinf) && !__builtin_isfinite(qnan)) ok |= 1 << 3;
    if (__builtin_isunordered(qnan, 1.0) && __builtin_isunordered(1.0, qnan) && !__builtin_isunordered(1.0, 2.0)) ok |= 1 << 4;
    if (__builtin_isgreater(2.0, 1.0) && !__builtin_isgreater(1.0, 2.0) && !__builtin_isgreater(qnan, 1.0)) ok |= 1 << 5;
    if (__builtin_isless(1.0, 2.0) && !__builtin_isless(qnan, 2.0)) ok |= 1 << 6;
    if (__builtin_islessequal(2.0, 2.0) && !__builtin_islessequal(qnan, 2.0)) ok |= 1 << 7;
    if (__builtin_isgreaterequal(2.0, 2.0) && !__builtin_isgreaterequal(2.0, qnan)) ok |= 1 << 8;
    if (__builtin_islessgreater(1.0, 2.0) && !__builtin_islessgreater(2.0, 2.0) && !__builtin_islessgreater(qnan, 2.0)) ok |= 1 << 9;
    if (linf > 1e100L && lcs == -3.5L) ok |= 1 << 10;

    int x = 10;
    __builtin_prefetch(&x, 0, 0);
    if (__alignof__(x) == _Alignof(int)) ok |= 1 << 11;
    return ok;
}

int main(void) {
    p2_pragma_ok_t v = 7;
    int r1 = test_typedef_struct_completion();
    int r2 = test_macro_rescan_and_va_opt();
    int r3 = test_fp_builtins_and_macros();
    printf("p2:%d:%d:%d:%d\n", v, r1, r2, r3);
    return 0;
}
