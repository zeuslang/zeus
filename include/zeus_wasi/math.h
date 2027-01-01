#ifndef ZEUS_WASI_MATH_H
#define ZEUS_WASI_MATH_H

#define HUGE_VAL (1.0 / 0.0)
#define INFINITY (1.0 / 0.0)
#define NAN (0.0 / 0.0)

double fabs(double x);
float fabsf(float x);
double floor(double x);
double ceil(double x);
double sqrt(double x);
double pow(double base, double exp);
double fmod(double x, double y);
double sin(double x);
double cos(double x);
double tan(double x);
double asin(double x);
double acos(double x);
double atan(double x);
double atan2(double y, double x);
double exp(double x);
double log(double x);
double log2(double x);
double log10(double x);
double ldexp(double x, int exp);
double frexp(double x, int *exp);
double trunc(double x);
double round(double x);
double copysign(double x, double y);
double sinh(double x);
double cosh(double x);
double tanh(double x);
float sqrtf(float x);
float sinf(float x);
float cosf(float x);
float tanf(float x);
float floorf(float x);
float ceilf(float x);
float powf(float base, float exp);
float expf(float x);
float logf(float x);
float atan2f(float y, float x);
float truncf(float x);
float roundf(float x);
float copysignf(float x, float y);
float fmodf(float x, float y);

#define FP_NAN       0
#define FP_INFINITE  1
#define FP_ZERO      2
#define FP_SUBNORMAL 3
#define FP_NORMAL    4

int __wasi_isnan(double x);
int __wasi_isinf(double x);
int __wasi_signbit(double x);
int __wasi_fpclassify(double x);
#define isnan(x) __wasi_isnan((double)(x))
#define isinf(x) __wasi_isinf((double)(x))
#define isfinite(x) (!isnan(x) && !isinf(x))
#define signbit(x) __wasi_signbit((double)(x))
#define fpclassify(x) __wasi_fpclassify((double)(x))

#endif
