#ifndef _ZEUS_STDDEF_H
#define _ZEUS_STDDEF_H

#if !defined(_SIZE_T_DEFINED) && !defined(__DEFINED_size_t)
#define _SIZE_T_DEFINED
#define __DEFINED_size_t 1
#if __SIZEOF_POINTER__ == 8
#if __SIZEOF_LONG__ == 8
typedef unsigned long size_t;
#else
typedef unsigned long long size_t;
#endif
#else
typedef unsigned int size_t;
#endif
#endif

#if !defined(_PTRDIFF_T_DEFINED) && !defined(__DEFINED_ptrdiff_t)
#define _PTRDIFF_T_DEFINED
#define __DEFINED_ptrdiff_t 1
#if __SIZEOF_POINTER__ == 8
#if __SIZEOF_LONG__ == 8
typedef long ptrdiff_t;
#else
typedef long long ptrdiff_t;
#endif
#else
typedef int ptrdiff_t;
#endif
#endif

#if !defined(_WCHAR_T_DEFINED) && !defined(__DEFINED_wchar_t)
#define _WCHAR_T_DEFINED
#define __DEFINED_wchar_t 1
#if defined(__WCHAR_TYPE__)
typedef __WCHAR_TYPE__ wchar_t;
#elif defined(_WIN32)
typedef unsigned short wchar_t;
#elif defined(__aarch64__) && defined(__linux__)
typedef unsigned int wchar_t;
#else
typedef int wchar_t;
#endif
#endif

#if !defined(_MAX_ALIGN_T_DEFINED) && !defined(__DEFINED_max_align_t)
#define _MAX_ALIGN_T_DEFINED
#define __DEFINED_max_align_t 1
typedef struct {
    long long __zeus_max_align_ll;
    long double __zeus_max_align_ld;
} max_align_t;
#endif

#ifndef NULL
#define NULL ((void *)0)
#endif
#ifndef offsetof
#define offsetof(type, member) __builtin_offsetof(type, member)
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
#ifndef _NULLPTR_T_DEFINED
#define _NULLPTR_T_DEFINED
typedef typeof(nullptr) nullptr_t;
#endif
#define __STDC_VERSION_STDDEF_H__ 202311L
#endif

#endif /* _ZEUS_STDDEF_H */
