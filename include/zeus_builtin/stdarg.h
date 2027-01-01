#ifndef __GNUC_VA_LIST
#define __GNUC_VA_LIST
typedef __builtin_va_list __gnuc_va_list;
#endif

#ifdef __need___va_list
#undef __need___va_list
#else
#ifndef _ZEUS_STDARG_H
#define _ZEUS_STDARG_H

#ifndef _VA_LIST_T
#define _VA_LIST_T
typedef __builtin_va_list va_list;
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
#define va_start(ap, ...) __builtin_va_start((ap))
#define __STDC_VERSION_STDARG_H__ 202311L
#else
#define va_start(ap, last) __builtin_va_start((ap), (last))
#endif
#define va_arg(ap, type) __builtin_va_arg((ap), type)
#define va_end(ap) __builtin_va_end((ap))
#define va_copy(dest, src) __builtin_va_copy((dest), (src))

#endif /* _ZEUS_STDARG_H */
#endif /* __need___va_list */
