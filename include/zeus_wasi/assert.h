#ifndef ZEUS_WASI_ASSERT_H
#define ZEUS_WASI_ASSERT_H

#ifdef NDEBUG
#define assert(expr) ((void)0)
#else
extern _Noreturn void __wasi_assert_fail(const char *expr, const char *file, int line);
#define assert(expr) ((expr) ? (void)0 : __wasi_assert_fail(#expr, __FILE__, __LINE__))
#endif

#endif
