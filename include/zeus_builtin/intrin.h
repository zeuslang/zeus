/* ZEUS bundled <intrin.h> — MSVC/Windows atomic, bit-scan, rotate, bswap & barrier intrinsics.
 * Strict ISO C11 implementation lowering directly to ZEUS native IR intrinsics. */
#ifndef ZEUS_BUILTIN_INTRIN_H
#define ZEUS_BUILTIN_INTRIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Compiler & hardware memory barriers */
static inline void _ReadBarrier(void) { __atomic_signal_fence(__ATOMIC_SEQ_CST); }
static inline void _WriteBarrier(void) { __atomic_signal_fence(__ATOMIC_SEQ_CST); }
static inline void _ReadWriteBarrier(void) { __atomic_signal_fence(__ATOMIC_SEQ_CST); }

#ifndef _ZEUS_MM_PAUSE_DEFINED
#define _ZEUS_MM_PAUSE_DEFINED
static inline void _mm_pause(void) {
#if defined(__aarch64__) || defined(_M_ARM64)
    __asm__ __volatile__("yield" ::: "memory");
#elif defined(__x86_64__) || defined(_M_AMD64) || defined(_M_X64)
    __asm__ __volatile__("pause" ::: "memory");
#else
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
#endif
}
#endif

/* Byte-swap intrinsics */
static inline unsigned short _byteswap_ushort(unsigned short v) {
    return __builtin_bswap16(v);
}
static inline unsigned long _byteswap_ulong(unsigned long v) {
    return (unsigned long)__builtin_bswap32((uint32_t)v);
}
static inline unsigned long long _byteswap_uint64(unsigned long long v) {
    return (unsigned long long)__builtin_bswap64((uint64_t)v);
}

/* Bit-rotate intrinsics */
static inline unsigned char _rotl8(unsigned char v, unsigned char shift) {
    return __builtin_rotateleft8(v, shift);
}
static inline unsigned short _rotl16(unsigned short v, unsigned char shift) {
    return __builtin_rotateleft16(v, (unsigned short)shift);
}
static inline unsigned int _rotl(unsigned int v, int shift) {
    return __builtin_rotateleft32(v, (unsigned int)shift);
}
static inline unsigned long _lrotl(unsigned long v, int shift) {
    return sizeof(unsigned long) == 8u
               ? (unsigned long)__builtin_rotateleft64((uint64_t)v, (uint64_t)(unsigned int)shift)
               : (unsigned long)__builtin_rotateleft32((uint32_t)v, (unsigned int)shift);
}
static inline unsigned long long _rotl64(unsigned long long v, int shift) {
    return (unsigned long long)__builtin_rotateleft64((uint64_t)v, (uint64_t)(unsigned int)shift);
}
static inline unsigned char _rotr8(unsigned char v, unsigned char shift) {
    return __builtin_rotateright8(v, shift);
}
static inline unsigned short _rotr16(unsigned short v, unsigned char shift) {
    return __builtin_rotateright16(v, (unsigned short)shift);
}
static inline unsigned int _rotr(unsigned int v, int shift) {
    return __builtin_rotateright32(v, (unsigned int)shift);
}
static inline unsigned long _lrotr(unsigned long v, int shift) {
    return sizeof(unsigned long) == 8u
               ? (unsigned long)__builtin_rotateright64((uint64_t)v, (uint64_t)(unsigned int)shift)
               : (unsigned long)__builtin_rotateright32((uint32_t)v, (unsigned int)shift);
}
static inline unsigned long long _rotr64(unsigned long long v, int shift) {
    return (unsigned long long)__builtin_rotateright64((uint64_t)v, (uint64_t)(unsigned int)shift);
}

/* Population count & leading-zero count */
static inline unsigned short __popcnt16(unsigned short v) {
    return (unsigned short)__builtin_popcount((unsigned int)v);
}
static inline unsigned int __popcnt(unsigned int v) {
    return (unsigned int)__builtin_popcount(v);
}
static inline unsigned long long __popcnt64(unsigned long long v) {
    return (unsigned long long)__builtin_popcountll(v);
}
static inline unsigned short __lzcnt16(unsigned short v) {
    return v == 0u ? (unsigned short)16u : (unsigned short)(__builtin_clz((unsigned int)v) - 16);
}
static inline unsigned int __lzcnt(unsigned int v) {
    return v == 0u ? 32u : (unsigned int)__builtin_clz(v);
}
static inline unsigned long long __lzcnt64(unsigned long long v) {
    return v == 0ull ? 64ull : (unsigned long long)__builtin_clzll(v);
}

/* Bit-scan intrinsics */
static inline unsigned char _BitScanForward(unsigned long *index, unsigned long mask) {
    uint32_t m32 = (uint32_t)mask;
    if (m32 == 0u) { return 0u; }
    *index = (unsigned long)__builtin_ctz(m32);
    return 1u;
}
static inline unsigned char _BitScanForward64(unsigned long *index, unsigned long long mask) {
    if (mask == 0ull) { return 0u; }
    *index = (unsigned long)__builtin_ctzll(mask);
    return 1u;
}
static inline unsigned char _BitScanReverse(unsigned long *index, unsigned long mask) {
    uint32_t m32 = (uint32_t)mask;
    if (m32 == 0u) { return 0u; }
    *index = (unsigned long)(31 - __builtin_clz(m32));
    return 1u;
}
static inline unsigned char _BitScanReverse64(unsigned long *index, unsigned long long mask) {
    if (mask == 0ull) { return 0u; }
    *index = (unsigned long)(63 - __builtin_clzll(mask));
    return 1u;
}

/* Interlocked atomic intrinsics (SEQ_CST + Acquire/Release/NoFence variants) */
static inline long _InterlockedIncrement(long volatile *addend) {
    return __atomic_add_fetch(addend, 1L, __ATOMIC_SEQ_CST);
}
static inline long _InterlockedIncrement_acq(long volatile *addend) {
    return __atomic_add_fetch(addend, 1L, __ATOMIC_ACQUIRE);
}
static inline long _InterlockedIncrement_rel(long volatile *addend) {
    return __atomic_add_fetch(addend, 1L, __ATOMIC_RELEASE);
}
static inline long _InterlockedIncrement_nf(long volatile *addend) {
    return __atomic_add_fetch(addend, 1L, __ATOMIC_RELAXED);
}
static inline short _InterlockedIncrement16(short volatile *addend) {
    return __atomic_add_fetch(addend, (short)1, __ATOMIC_SEQ_CST);
}
static inline long long _InterlockedIncrement64(long long volatile *addend) {
    return __atomic_add_fetch(addend, 1LL, __ATOMIC_SEQ_CST);
}

static inline long _InterlockedDecrement(long volatile *addend) {
    return __atomic_sub_fetch(addend, 1L, __ATOMIC_SEQ_CST);
}
static inline long _InterlockedDecrement_acq(long volatile *addend) {
    return __atomic_sub_fetch(addend, 1L, __ATOMIC_ACQUIRE);
}
static inline long _InterlockedDecrement_rel(long volatile *addend) {
    return __atomic_sub_fetch(addend, 1L, __ATOMIC_RELEASE);
}
static inline long _InterlockedDecrement_nf(long volatile *addend) {
    return __atomic_sub_fetch(addend, 1L, __ATOMIC_RELAXED);
}
static inline short _InterlockedDecrement16(short volatile *addend) {
    return __atomic_sub_fetch(addend, (short)1, __ATOMIC_SEQ_CST);
}
static inline long long _InterlockedDecrement64(long long volatile *addend) {
    return __atomic_sub_fetch(addend, 1LL, __ATOMIC_SEQ_CST);
}

static inline char _InterlockedExchange8(char volatile *target, char value) {
    return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST);
}
static inline short _InterlockedExchange16(short volatile *target, short value) {
    return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST);
}
static inline long _InterlockedExchange(long volatile *target, long value) {
    return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST);
}
static inline long _InterlockedExchange_acq(long volatile *target, long value) {
    return __atomic_exchange_n(target, value, __ATOMIC_ACQUIRE);
}
static inline long _InterlockedExchange_rel(long volatile *target, long value) {
    return __atomic_exchange_n(target, value, __ATOMIC_RELEASE);
}
static inline long _InterlockedExchange_nf(long volatile *target, long value) {
    return __atomic_exchange_n(target, value, __ATOMIC_RELAXED);
}
static inline long long _InterlockedExchange64(long long volatile *target, long long value) {
    return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST);
}
static inline void *_InterlockedExchangePointer(void *volatile *target, void *value) {
    return __atomic_exchange_n(target, value, __ATOMIC_SEQ_CST);
}

static inline char _InterlockedExchangeAdd8(char volatile *addend, char value) {
    return __atomic_fetch_add(addend, value, __ATOMIC_SEQ_CST);
}
static inline short _InterlockedExchangeAdd16(short volatile *addend, short value) {
    return __atomic_fetch_add(addend, value, __ATOMIC_SEQ_CST);
}
static inline long _InterlockedExchangeAdd(long volatile *addend, long value) {
    return __atomic_fetch_add(addend, value, __ATOMIC_SEQ_CST);
}
static inline long long _InterlockedExchangeAdd64(long long volatile *addend, long long value) {
    return __atomic_fetch_add(addend, value, __ATOMIC_SEQ_CST);
}
static inline long _InterlockedAdd(long volatile *addend, long value) {
    return __atomic_add_fetch(addend, value, __ATOMIC_SEQ_CST);
}
static inline long long _InterlockedAdd64(long long volatile *addend, long long value) {
    return __atomic_add_fetch(addend, value, __ATOMIC_SEQ_CST);
}

static inline char _InterlockedAnd8(char volatile *value, char mask) {
    return __atomic_fetch_and(value, mask, __ATOMIC_SEQ_CST);
}
static inline short _InterlockedAnd16(short volatile *value, short mask) {
    return __atomic_fetch_and(value, mask, __ATOMIC_SEQ_CST);
}
static inline long _InterlockedAnd(long volatile *value, long mask) {
    return __atomic_fetch_and(value, mask, __ATOMIC_SEQ_CST);
}
static inline long long _InterlockedAnd64(long long volatile *value, long long mask) {
    return __atomic_fetch_and(value, mask, __ATOMIC_SEQ_CST);
}

static inline char _InterlockedOr8(char volatile *value, char mask) {
    return __atomic_fetch_or(value, mask, __ATOMIC_SEQ_CST);
}
static inline short _InterlockedOr16(short volatile *value, short mask) {
    return __atomic_fetch_or(value, mask, __ATOMIC_SEQ_CST);
}
static inline long _InterlockedOr(long volatile *value, long mask) {
    return __atomic_fetch_or(value, mask, __ATOMIC_SEQ_CST);
}
static inline long long _InterlockedOr64(long long volatile *value, long long mask) {
    return __atomic_fetch_or(value, mask, __ATOMIC_SEQ_CST);
}

static inline char _InterlockedXor8(char volatile *value, char mask) {
    return __atomic_fetch_xor(value, mask, __ATOMIC_SEQ_CST);
}
static inline short _InterlockedXor16(short volatile *value, short mask) {
    return __atomic_fetch_xor(value, mask, __ATOMIC_SEQ_CST);
}
static inline long _InterlockedXor(long volatile *value, long mask) {
    return __atomic_fetch_xor(value, mask, __ATOMIC_SEQ_CST);
}
static inline long long _InterlockedXor64(long long volatile *value, long long mask) {
    return __atomic_fetch_xor(value, mask, __ATOMIC_SEQ_CST);
}

static inline char _InterlockedCompareExchange8(char volatile *dest, char exch, char comp) {
    char expected = comp;
    (void)__atomic_compare_exchange_n(dest, &expected, exch, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}
static inline short _InterlockedCompareExchange16(short volatile *dest, short exch, short comp) {
    short expected = comp;
    (void)__atomic_compare_exchange_n(dest, &expected, exch, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}
static inline long _InterlockedCompareExchange(long volatile *dest, long exch, long comp) {
    long expected = comp;
    (void)__atomic_compare_exchange_n(dest, &expected, exch, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}
static inline long _InterlockedCompareExchange_acq(long volatile *dest, long exch, long comp) {
    long expected = comp;
    (void)__atomic_compare_exchange_n(dest, &expected, exch, 0, __ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE);
    return expected;
}
static inline long _InterlockedCompareExchange_rel(long volatile *dest, long exch, long comp) {
    long expected = comp;
    (void)__atomic_compare_exchange_n(dest, &expected, exch, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    return expected;
}
static inline long _InterlockedCompareExchange_nf(long volatile *dest, long exch, long comp) {
    long expected = comp;
    (void)__atomic_compare_exchange_n(dest, &expected, exch, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
    return expected;
}
static inline long long _InterlockedCompareExchange64(long long volatile *dest, long long exch, long long comp) {
    long long expected = comp;
    (void)__atomic_compare_exchange_n(dest, &expected, exch, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}
static inline void *_InterlockedCompareExchangePointer(void *volatile *dest, void *exch, void *comp) {
    void *expected = comp;
    (void)__atomic_compare_exchange_n(dest, &expected, exch, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}
static inline unsigned char _InterlockedCompareExchange128(
    long long volatile *dest, long long exch_high, long long exch_low, long long *comparand_result) {
    unsigned __int128 exp =
        ((unsigned __int128)(uint64_t)comparand_result[1] << 64) |
        (unsigned __int128)(uint64_t)comparand_result[0];
    unsigned __int128 des =
        ((unsigned __int128)(uint64_t)exch_high << 64) |
        (unsigned __int128)(uint64_t)exch_low;
    _Bool ok = __atomic_compare_exchange_n(
        (unsigned __int128 volatile *)dest, &exp, des, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    comparand_result[0] = (long long)(uint64_t)exp;
    comparand_result[1] = (long long)(uint64_t)(exp >> 64);
    return ok ? 1u : 0u;
}

/* x86_64 Windows WinNT string-store and GS-segment helpers (for non-ZEUS compilers) */
#if !defined(__ZEUS__) && (defined(__x86_64__) || defined(_M_AMD64) || defined(_M_X64))
static inline void __stosb(unsigned char *dst, unsigned char val, size_t count) {
    volatile unsigned char *p = dst;
    for (size_t i = 0u; i < count; i++) { p[i] = val; }
}
static inline void __stosw(unsigned short *dst, unsigned short val, size_t count) {
    volatile unsigned short *p = dst;
    for (size_t i = 0u; i < count; i++) { p[i] = val; }
}
static inline void __stosd(unsigned long *dst, unsigned long val, size_t count) {
    volatile unsigned long *p = dst;
    for (size_t i = 0u; i < count; i++) { p[i] = val; }
}
static inline void __stosq(unsigned long long *dst, unsigned long long val, size_t count) {
    volatile unsigned long long *p = dst;
    for (size_t i = 0u; i < count; i++) { p[i] = val; }
}
#if defined(__GNUC__) || defined(__clang__)
static inline unsigned char __readgsbyte(unsigned long offset) {
    unsigned char ret;
    __asm__ __volatile__("movb %%gs:(%1), %0" : "=q"(ret) : "r"((unsigned long long)offset));
    return ret;
}
static inline unsigned short __readgsword(unsigned long offset) {
    unsigned short ret;
    __asm__ __volatile__("movw %%gs:(%1), %0" : "=r"(ret) : "r"((unsigned long long)offset));
    return ret;
}
static inline unsigned long __readgsdword(unsigned long offset) {
    unsigned int ret;
    __asm__ __volatile__("movl %%gs:(%1), %0" : "=r"(ret) : "r"((unsigned long long)offset));
    return (unsigned long)ret;
}
static inline unsigned long long __readgsqword(unsigned long offset) {
    unsigned long long ret;
    __asm__ __volatile__("movq %%gs:(%1), %0" : "=r"(ret) : "r"((unsigned long long)offset));
    return ret;
}
#endif
#endif

#ifdef __cplusplus
}
#endif

#endif /* ZEUS_BUILTIN_INTRIN_H */
