#ifndef _ZEUS_BUILTIN_UCHAR_H
#define _ZEUS_BUILTIN_UCHAR_H

#include <stddef.h>
#include <stdint.h>
#if __has_include(<wchar.h>)
#include <wchar.h>
#else
typedef union {
    char __zeus_mbstate[128];
    long long __zeus_mbstate_align;
} mbstate_t;
#endif

typedef uint_least16_t char16_t;
typedef uint_least32_t char32_t;

size_t mbrtoc16(char16_t *restrict pc16, const char *restrict s, size_t n, mbstate_t *restrict ps);
size_t c16rtomb(char *restrict s, char16_t c16, mbstate_t *restrict ps);
size_t mbrtoc32(char32_t *restrict pc32, const char *restrict s, size_t n, mbstate_t *restrict ps);
size_t c32rtomb(char *restrict s, char32_t c32, mbstate_t *restrict ps);

#endif /* _ZEUS_BUILTIN_UCHAR_H */
