#ifndef _ZEUS_STDINT_H
#define _ZEUS_STDINT_H

typedef signed char int8_t;
typedef unsigned char uint8_t;
typedef short int16_t;
typedef unsigned short uint16_t;
typedef int int32_t;
typedef unsigned int uint32_t;

#if __SIZEOF_LONG__ == 8 && !defined(__APPLE__)
typedef long int64_t;
typedef unsigned long uint64_t;
#define INT64_C(c) c##L
#define UINT64_C(c) c##UL
#else
typedef long long int64_t;
typedef unsigned long long uint64_t;
#define INT64_C(c) c##LL
#define UINT64_C(c) c##ULL
#endif

typedef int8_t int_least8_t;
typedef uint8_t uint_least8_t;
typedef int16_t int_least16_t;
typedef uint16_t uint_least16_t;
typedef int32_t int_least32_t;
typedef uint32_t uint_least32_t;
typedef int64_t int_least64_t;
typedef uint64_t uint_least64_t;

typedef int8_t int_fast8_t;
typedef uint8_t uint_fast8_t;
typedef int16_t int_fast16_t;
typedef uint16_t uint_fast16_t;
typedef int32_t int_fast32_t;
typedef uint32_t uint_fast32_t;
typedef int64_t int_fast64_t;
typedef uint64_t uint_fast64_t;

#if __SIZEOF_POINTER__ == 8
#ifndef _INTPTR_T_DEFINED
#define _INTPTR_T_DEFINED
#if __SIZEOF_LONG__ == 8
typedef long intptr_t;
#else
typedef long long intptr_t;
#endif
#endif
#ifndef _UINTPTR_T_DEFINED
#define _UINTPTR_T_DEFINED
#if __SIZEOF_LONG__ == 8
typedef unsigned long uintptr_t;
#else
typedef unsigned long long uintptr_t;
#endif
#endif
#define INTPTR_MIN (-INT64_C(9223372036854775807) - 1)
#define INTPTR_MAX INT64_C(9223372036854775807)
#define UINTPTR_MAX UINT64_C(18446744073709551615)
#ifndef SIZE_MAX
#define SIZE_MAX UINTPTR_MAX
#endif
#ifndef PTRDIFF_MIN
#define PTRDIFF_MIN INTPTR_MIN
#endif
#ifndef PTRDIFF_MAX
#define PTRDIFF_MAX INTPTR_MAX
#endif
#else
#ifndef _INTPTR_T_DEFINED
#define _INTPTR_T_DEFINED
typedef int32_t intptr_t;
#endif
#ifndef _UINTPTR_T_DEFINED
#define _UINTPTR_T_DEFINED
typedef uint32_t uintptr_t;
#endif
#define INTPTR_MIN (-2147483647 - 1)
#define INTPTR_MAX 2147483647
#define UINTPTR_MAX 4294967295U
#ifndef SIZE_MAX
#define SIZE_MAX UINTPTR_MAX
#endif
#ifndef PTRDIFF_MIN
#define PTRDIFF_MIN INTPTR_MIN
#endif
#ifndef PTRDIFF_MAX
#define PTRDIFF_MAX INTPTR_MAX
#endif
#endif

typedef int64_t intmax_t;
typedef uint64_t uintmax_t;

#define INT8_MIN (-128)
#define INT8_MAX 127
#define UINT8_MAX 255
#define INT16_MIN (-32768)
#define INT16_MAX 32767
#define UINT16_MAX 65535
#define INT32_MIN (-2147483647 - 1)
#define INT32_MAX 2147483647
#define UINT32_MAX 4294967295U
#define INT64_MIN (-INT64_C(9223372036854775807) - 1)
#define INT64_MAX INT64_C(9223372036854775807)
#define UINT64_MAX UINT64_C(18446744073709551615)

#define INTMAX_MIN INT64_MIN
#define INTMAX_MAX INT64_MAX
#define UINTMAX_MAX UINT64_MAX

#ifndef WCHAR_MIN
#ifdef __WCHAR_MIN__
#define WCHAR_MIN __WCHAR_MIN__
#elif defined(_WIN32)
#define WCHAR_MIN 0
#elif defined(__aarch64__) && defined(__linux__)
#define WCHAR_MIN 0U
#else
#define WCHAR_MIN (-2147483647 - 1)
#endif
#endif
#ifndef WCHAR_MAX
#ifdef __WCHAR_MAX__
#define WCHAR_MAX __WCHAR_MAX__
#elif defined(_WIN32)
#define WCHAR_MAX 65535
#elif defined(__aarch64__) && defined(__linux__)
#define WCHAR_MAX 4294967295U
#else
#define WCHAR_MAX 2147483647
#endif
#endif

#define INT8_C(c) c
#define UINT8_C(c) c
#define INT16_C(c) c
#define UINT16_C(c) c
#define INT32_C(c) c
#define UINT32_C(c) c##U
#define INTMAX_C(c) INT64_C(c)
#define UINTMAX_C(c) UINT64_C(c)

#endif /* _ZEUS_STDINT_H */
