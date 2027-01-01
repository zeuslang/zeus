/* ZEUS bundled <nmmintrin.h> — SSE4.2 intrinsics. */
#ifndef ZEUS_BUILTIN_NMMINTRIN_H
#define ZEUS_BUILTIN_NMMINTRIN_H

#include <smmintrin.h>

#ifdef __cplusplus
extern "C" {
#endif

#define _mm_cmpgt_epi64(a, b) __builtin_zeus_vcmp((__m128i)(a), (__m128i)(b), 4)

static inline int _mm_popcnt_u32(unsigned int a) {
    return __builtin_popcount(a);
}
static inline long long _mm_popcnt_u64(unsigned long long a) {
    return (long long)__builtin_popcountll(a);
}

static inline unsigned int _mm_crc32_u8(unsigned int crc, unsigned char v) {
    uint32_t c = crc ^ (uint32_t)v;
    for (int i = 0; i < 8; i++) {
        c = (c & 1u) != 0u ? ((c >> 1) ^ 0x82f63b78u) : (c >> 1);
    }
    return c;
}
static inline unsigned int _mm_crc32_u16(unsigned int crc, unsigned short v) {
    crc = _mm_crc32_u8(crc, (unsigned char)(v & 0xffu));
    return _mm_crc32_u8(crc, (unsigned char)((v >> 8) & 0xffu));
}
static inline unsigned int _mm_crc32_u32(unsigned int crc, unsigned int v) {
    crc = _mm_crc32_u16(crc, (unsigned short)(v & 0xffffu));
    return _mm_crc32_u16(crc, (unsigned short)((v >> 16) & 0xffffu));
}
static inline unsigned long long _mm_crc32_u64(unsigned long long crc, unsigned long long v) {
    unsigned int lo = _mm_crc32_u32((unsigned int)crc, (unsigned int)v);
    return (unsigned long long)_mm_crc32_u32(lo, (unsigned int)(v >> 32));
}

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_BUILTIN_NMMINTRIN_H */
