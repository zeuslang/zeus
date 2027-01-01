#ifndef ZEUS_BUILTIN_THREADS_H
#define ZEUS_BUILTIN_THREADS_H

/* Minimal ISO C11 <threads.h> providing thread_local (C11 7.26).
 * Full C11 thread primitives remain opted out via __STDC_NO_THREADS__=1. */
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202311L
#ifndef thread_local
#define thread_local _Thread_local
#endif
#endif

#endif /* ZEUS_BUILTIN_THREADS_H */
