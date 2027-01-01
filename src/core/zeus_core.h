#ifndef ZEUS_CORE_H
#define ZEUS_CORE_H

#include <limits.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__clang__) || defined(__GNUC__)
#define ZEUS_PRINTF_LIKE(fmt_idx, arg_idx) __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#define ZEUS_PRINTF_LIKE(fmt_idx, arg_idx)
#endif

/* Hard security and untrusted-input resource limits */
#define ZEUS_MAX_INCLUDE_DEPTH 200u
#define ZEUS_MAX_MACRO_DEPTH 256u
#define ZEUS_MAX_MACRO_TOKENS (4u * 1024u * 1024u)
#define ZEUS_MAX_PARSE_DEPTH 512u
#define ZEUS_MAX_TYPE_DEPTH 256u
#define ZEUS_MAX_DIAG_ERRORS 64u

#define ZEUS_ARRAY_LEN(arr) (sizeof(arr) / sizeof((arr)[0]))

/* Internal compiler invariant assertion (never triggered by untrusted user input) */
#define ZEUS_ASSERT(cond)                                                                      \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            fprintf(stderr, "zeus internal error: assertion failed (%s) at %s:%d\n",           \
                    #cond, __FILE__, __LINE__);                                               \
            abort();                                                                          \
        }                                                                                     \
    } while (0)

#define ZEUS_UNREACHABLE()                                                                     \
    do {                                                                                      \
        fprintf(stderr, "zeus internal error: unreachable code reached at %s:%d\n",            \
                __FILE__, __LINE__);                                                          \
        abort();                                                                              \
    } while (0)

/* Overflow-checked unsigned integer helpers */
static inline bool zeus_add_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (b > UINT64_MAX - a) {
        return false;
    }
    *out = a + b;
    return true;
}

static inline bool zeus_sub_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (b > a) {
        return false;
    }
    *out = a - b;
    return true;
}

static inline bool zeus_mul_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a != 0 && b > UINT64_MAX / a) {
        return false;
    }
    *out = a * b;
    return true;
}

static inline bool zeus_is_pow2_u64(uint64_t x) {
    return x != 0 && (x & (x - 1u)) == 0;
}

static inline bool zeus_align_up_u64(uint64_t val, uint64_t align, uint64_t *out) {
    if (!zeus_is_pow2_u64(align)) {
        return false;
    }
    uint64_t mask = align - 1u;
    if (val > UINT64_MAX - mask) {
        return false;
    }
    *out = (val + mask) & ~mask;
    return true;
}

static inline bool zeus_add_size(size_t a, size_t b, size_t *out) {
    if (b > SIZE_MAX - a) {
        return false;
    }
    *out = a + b;
    return true;
}

static inline bool zeus_mul_size(size_t a, size_t b, size_t *out) {
    if (a != 0 && b > SIZE_MAX / a) {
        return false;
    }
    *out = a * b;
    return true;
}

static inline void *zeus_realloc_array(void *ptr, size_t count, size_t elem_size) {
    size_t bytes = 0u;
    if (!zeus_mul_size(count, elem_size, &bytes)) {
        return NULL;
    }
    return realloc(ptr, bytes);
}

static inline bool zeus_is_pow2_size(size_t x) {
    return x != 0 && (x & (x - 1u)) == 0;
}

static inline bool zeus_align_up_size(size_t val, size_t align, size_t *out) {
    if (!zeus_is_pow2_size(align)) {
        return false;
    }
    size_t mask = align - 1u;
    if (val > SIZE_MAX - mask) {
        return false;
    }
    *out = (val + mask) & ~mask;
    return true;
}

/* Strict-aliasing-safe and unaligned-safe little-endian helpers */
static inline void zeus_write_le16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline void zeus_write_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
    dst[2] = (uint8_t)((v >> 16) & 0xffu);
    dst[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline void zeus_write_le64(uint8_t *dst, uint64_t v) {
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
    dst[2] = (uint8_t)((v >> 16) & 0xffu);
    dst[3] = (uint8_t)((v >> 24) & 0xffu);
    dst[4] = (uint8_t)((v >> 32) & 0xffu);
    dst[5] = (uint8_t)((v >> 40) & 0xffu);
    dst[6] = (uint8_t)((v >> 48) & 0xffu);
    dst[7] = (uint8_t)((v >> 56) & 0xffu);
}

static inline uint16_t zeus_read_le16(const uint8_t *src) {
    return (uint16_t)((uint16_t)src[0] | ((uint16_t)src[1] << 8));
}

static inline uint32_t zeus_read_le32(const uint8_t *src) {
    return (uint32_t)src[0] | ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
}

static inline uint64_t zeus_read_le64(const uint8_t *src) {
    return (uint64_t)src[0] | ((uint64_t)src[1] << 8) |
           ((uint64_t)src[2] << 16) | ((uint64_t)src[3] << 24) |
           ((uint64_t)src[4] << 32) | ((uint64_t)src[5] << 40) |
           ((uint64_t)src[6] << 48) | ((uint64_t)src[7] << 56);
}

/* Strict-aliasing-safe float <-> integer bitcasts */
static inline uint32_t zeus_f32_to_u32(float v) {
    uint32_t bits = 0;
    _Static_assert(sizeof(float) == sizeof(uint32_t), "IEEE-754 32-bit float required");
    memcpy(&bits, &v, sizeof(bits));
    return bits;
}

static inline float zeus_u32_to_f32(uint32_t bits) {
    float v = 0.0f;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

static inline uint64_t zeus_f64_to_u64(double v) {
    uint64_t bits = 0;
    _Static_assert(sizeof(double) == sizeof(uint64_t), "IEEE-754 64-bit double required");
    memcpy(&bits, &v, sizeof(bits));
    return bits;
}

static inline double zeus_u64_to_f64(uint64_t bits) {
    double v = 0.0;
    memcpy(&v, &bits, sizeof(v));
    return v;
}

/* Exact IEEE-754 binary16 <-> binary32 conversions (round-to-nearest-even, zero UB) */
static inline uint16_t zeus_f32_to_f16_bits(float f) {
    uint32_t bits = zeus_f32_to_u32(f);
    uint32_t sign = (bits >> 16) & 0x8000u;
    uint32_t exp = (bits >> 23) & 0xffu;
    uint32_t mant = bits & 0x007fffffu;
    if (exp == 0xffu) {
        if (mant == 0u) {
            return (uint16_t)(sign | 0x7c00u);
        }
        uint32_t qmant = (mant >> 13) | 0x0200u;
        return (uint16_t)(sign | 0x7c00u | (qmant & 0x03ffu));
    }
    int32_t new_exp = (int32_t)exp - 127 + 15;
    if (new_exp >= 31) {
        return (uint16_t)(sign | 0x7c00u);
    }
    if (new_exp <= 0) {
        if (new_exp < -10) {
            return (uint16_t)sign;
        }
        uint32_t m = mant | 0x00800000u;
        uint32_t shift = (uint32_t)(14 - new_exp);
        uint32_t half = UINT32_C(1) << (shift - 1u);
        uint32_t rem_mask = (UINT32_C(1) << shift) - 1u;
        uint32_t rem = m & rem_mask;
        uint32_t out_m = m >> shift;
        if (rem > half || (rem == half && (out_m & 1u) != 0u)) {
            out_m++;
        }
        return (uint16_t)(sign | out_m);
    }
    uint32_t rem = mant & 0x1fffu;
    uint32_t out_m = mant >> 13;
    if (rem > 0x1000u || (rem == 0x1000u && (out_m & 1u) != 0u)) {
        out_m++;
        if (out_m == 0x0400u) {
            out_m = 0u;
            new_exp++;
            if (new_exp >= 31) {
                return (uint16_t)(sign | 0x7c00u);
            }
        }
    }
    return (uint16_t)(sign | ((uint32_t)new_exp << 10) | out_m);
}

static inline float zeus_f16_bits_to_f32(uint16_t h) {
    uint32_t sign = ((uint32_t)h & 0x8000u) << 16;
    uint32_t exp = ((uint32_t)h >> 10) & 0x1fu;
    uint32_t mant = (uint32_t)h & 0x03ffu;
    uint32_t bits = 0u;
    if (exp == 0u) {
        if (mant == 0u) {
            bits = sign;
        } else {
            uint32_t e = 127u - 14u;
            while ((mant & 0x0400u) == 0u) {
                mant <<= 1;
                e--;
            }
            mant &= 0x03ffu;
            bits = sign | (e << 23) | (mant << 13);
        }
    } else if (exp == 31u) {
        bits = sign | 0x7f800000u | (mant != 0u ? ((mant << 13) | 0x00400000u) : 0u);
    } else {
        bits = sign | ((exp + (127u - 15u)) << 23) | (mant << 13);
    }
    return zeus_u32_to_f32(bits);
}

typedef enum ZeusReadFileStatus {
    ZEUS_READ_FILE_OK          = 0,
    ZEUS_READ_FILE_NOT_FOUND   = 1,
    ZEUS_READ_FILE_NOT_REGULAR = 2,
    ZEUS_READ_FILE_TOO_LARGE   = 3,
    ZEUS_READ_FILE_IO_ERR      = 4
} ZeusReadFileStatus;

ZeusReadFileStatus zeus_read_regular_file_limited(const char *path, bool has_limit,
                                                uint64_t limit_bytes, size_t max_budget,
                                                bool probe_only, uint8_t **out_data,
                                                size_t *out_len);

#endif /* ZEUS_CORE_H */
