#ifndef ZEUS_BUILTIN_MATH_H
#define ZEUS_BUILTIN_MATH_H

#include_next <math.h>

/* Work around upstream llvm-mingw <math.h> !__GNUC__ branch declaring
 * `extern const double __QNANF` (type mismatch vs 4-byte float + non-constant)
 * and non-constant `INFINITY` / `HUGE_VALF` / `HUGE_VALL`. */
#if defined(_WIN32) && defined(__ZEUS__)
#undef INFINITY
#define INFINITY __builtin_inff()
#undef NAN
#define NAN __builtin_nanf("")
#undef HUGE_VALF
#define HUGE_VALF __builtin_inff()
#undef HUGE_VALL
#define HUGE_VALL ((long double)__builtin_inf())
#endif

#endif /* ZEUS_BUILTIN_MATH_H */
