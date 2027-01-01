#ifndef ZEUS_BUILTIN_ARM_ACLE_H
#define ZEUS_BUILTIN_ARM_ACLE_H

/* ZEUS bundled <arm_acle.h> — ARM C Language Extensions (ACLE) for AArch64.
 * Provides hardware CRC32/CRC32C, bit/byte reversal, CLZ/CLS, rotates, and
 * memory barrier / hint intrinsics backed by native ARM64 instructions. */

#if !defined(__aarch64__) && !defined(__arm64__)
#error "<arm_acle.h> requires an AArch64/ARM64 target"
#endif

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Hardware CRC32 & CRC32C (IEEE 802.3 / Castagnoli) --- */
#if defined(__ARM_FEATURE_CRC32)
static inline uint32_t __crc32b(uint32_t a, uint8_t b) {
    return __builtin_arm_crc32b(a, (uint32_t)b);
}
static inline uint32_t __crc32h(uint32_t a, uint16_t b) {
    return __builtin_arm_crc32h(a, (uint32_t)b);
}
static inline uint32_t __crc32w(uint32_t a, uint32_t b) {
    return __builtin_arm_crc32w(a, b);
}
static inline uint32_t __crc32d(uint32_t a, uint64_t b) {
    return __builtin_arm_crc32d(a, b);
}
static inline uint32_t __crc32cb(uint32_t a, uint8_t b) {
    return __builtin_arm_crc32cb(a, (uint32_t)b);
}
static inline uint32_t __crc32ch(uint32_t a, uint16_t b) {
    return __builtin_arm_crc32ch(a, (uint32_t)b);
}
static inline uint32_t __crc32cw(uint32_t a, uint32_t b) {
    return __builtin_arm_crc32cw(a, b);
}
static inline uint32_t __crc32cd(uint32_t a, uint64_t b) {
    return __builtin_arm_crc32cd(a, b);
}
#endif

/* --- Byte reversal --- */
static inline uint32_t __rev(uint32_t v) {
    return __builtin_bswap32(v);
}
static inline unsigned long __revl(unsigned long v) {
    return (sizeof(unsigned long) == 8u)
               ? (unsigned long)__builtin_bswap64((uint64_t)v)
               : (unsigned long)__builtin_bswap32((uint32_t)v);
}
static inline uint64_t __revll(uint64_t v) {
    return __builtin_bswap64(v);
}
static inline uint32_t __rev16(uint32_t v) {
    return ((v & 0x00ff00ffu) << 8) | ((v & 0xff00ff00u) >> 8);
}
static inline unsigned long __rev16l(unsigned long v) {
    if (sizeof(unsigned long) == 8u) {
        uint64_t x = (uint64_t)v;
        return (unsigned long)(((x & UINT64_C(0x00ff00ff00ff00ff)) << 8) |
                               ((x & UINT64_C(0xff00ff00ff00ff00)) >> 8));
    }
    return (unsigned long)__rev16((uint32_t)v);
}
static inline uint64_t __rev16ll(uint64_t v) {
    return ((v & UINT64_C(0x00ff00ff00ff00ff)) << 8) |
           ((v & UINT64_C(0xff00ff00ff00ff00)) >> 8);
}
static inline int16_t __revsh(int16_t v) {
    return (int16_t)__builtin_bswap16((uint16_t)v);
}

/* --- Bit reversal --- */
static inline uint32_t __rbit(uint32_t v) {
    return __builtin_bitreverse32(v);
}
static inline unsigned long __rbitl(unsigned long v) {
    return (sizeof(unsigned long) == 8u)
               ? (unsigned long)__builtin_bitreverse64((uint64_t)v)
               : (unsigned long)__builtin_bitreverse32((uint32_t)v);
}
static inline uint64_t __rbitll(uint64_t v) {
    return __builtin_bitreverse64(v);
}

/* --- Count leading zeros / sign bits --- */
static inline unsigned int __clz(uint32_t v) {
    return v == 0u ? 32u : (unsigned int)__builtin_clz(v);
}
static inline unsigned int __clzl(unsigned long v) {
    if (sizeof(unsigned long) == 8u) {
        return v == 0ul ? 64u : (unsigned int)__builtin_clzll((unsigned long long)v);
    }
    return v == 0ul ? 32u : (unsigned int)__builtin_clz((unsigned int)v);
}
static inline unsigned int __clzll(uint64_t v) {
    return v == 0u ? 64u : (unsigned int)__builtin_clzll((unsigned long long)v);
}
static inline unsigned int __cls(uint32_t v) {
    uint32_t x = v ^ (uint32_t)((int32_t)v >> 31);
    return x == 0u ? 31u : (unsigned int)__builtin_clz(x) - 1u;
}
static inline unsigned int __clsl(unsigned long v) {
    if (sizeof(unsigned long) == 8u) {
        uint64_t x = (uint64_t)v ^ (uint64_t)((int64_t)v >> 63);
        return x == 0u ? 63u : (unsigned int)__builtin_clzll((unsigned long long)x) - 1u;
    }
    return __cls((uint32_t)v);
}
static inline unsigned int __clsll(uint64_t v) {
    uint64_t x = v ^ (uint64_t)((int64_t)v >> 63);
    return x == 0u ? 63u : (unsigned int)__builtin_clzll((unsigned long long)x) - 1u;
}

/* --- Rotate right --- */
static inline uint32_t __ror(uint32_t v, uint32_t n) {
    uint32_t r = n & 31u;
    return r == 0u ? v : ((v >> r) | (v << (32u - r)));
}
static inline unsigned long __rorl(unsigned long v, uint32_t n) {
    if (sizeof(unsigned long) == 8u) {
        uint32_t r = n & 63u;
        uint64_t x = (uint64_t)v;
        return (unsigned long)(r == 0u ? x : ((x >> r) | (x << (64u - r))));
    }
    return (unsigned long)__ror((uint32_t)v, n);
}
static inline uint64_t __rorll(uint64_t v, uint32_t n) {
    uint32_t r = n & 63u;
    return r == 0u ? v : ((v >> r) | (v << (64u - r)));
}

/* --- Barriers & Hints --- */
static inline void __nop(void) { __asm__ __volatile__("nop"); }
static inline void __yield(void) { __asm__ __volatile__("yield"); }
static inline void __wfe(void) { __asm__ __volatile__("wfe"); }
static inline void __wfi(void) { __asm__ __volatile__("wfi"); }
static inline void __sev(void) { __asm__ __volatile__("sev"); }
static inline void __sevl(void) { __asm__ __volatile__("sevl"); }
static inline void __dmb(unsigned int opt) {
    (void)opt;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}
static inline void __dsb(unsigned int opt) {
    (void)opt;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}
static inline void __isb(unsigned int opt) {
    (void)opt;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_BUILTIN_ARM_ACLE_H */
