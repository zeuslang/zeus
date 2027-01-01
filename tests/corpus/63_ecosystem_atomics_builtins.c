#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Predefined atomic macros & feature probes */
#ifndef __ATOMIC_RELAXED
#error "__ATOMIC_RELAXED missing"
#endif
#ifndef __ATOMIC_CONSUME
#error "__ATOMIC_CONSUME missing"
#endif
#ifndef __ATOMIC_ACQUIRE
#error "__ATOMIC_ACQUIRE missing"
#endif
#ifndef __ATOMIC_RELEASE
#error "__ATOMIC_RELEASE missing"
#endif
#ifndef __ATOMIC_ACQ_REL
#error "__ATOMIC_ACQ_REL missing"
#endif
#ifndef __ATOMIC_SEQ_CST
#error "__ATOMIC_SEQ_CST missing"
#endif
#if !defined(__GCC_ATOMIC_INT_LOCK_FREE) || __GCC_ATOMIC_INT_LOCK_FREE < 2
#error "__GCC_ATOMIC_INT_LOCK_FREE missing"
#endif
#if !defined(__GCC_ATOMIC_POINTER_LOCK_FREE) || __GCC_ATOMIC_POINTER_LOCK_FREE < 2
#error "__GCC_ATOMIC_POINTER_LOCK_FREE missing"
#endif

#if !defined(__has_builtin) || !__has_builtin(__builtin_add_overflow) || \
    !__has_builtin(__atomic_add_fetch) || !__has_builtin(__builtin_bswap32)
#error "__has_builtin probe failed"
#endif
#if !defined(__has_attribute) || !__has_attribute(noinline) || !__has_attribute(__unused__)
#error "__has_attribute probe failed"
#endif
#if defined(__has_feature)
#if !__has_feature(c_atomic) || !__has_feature(c_static_assert)
#error "__has_feature probe failed"
#endif
#elif defined(__ZEUS__) || defined(__clang__)
#error "__has_feature missing"
#endif
#if defined(__has_extension)
#if !__has_extension(c_generic_selections)
#error "__has_extension probe failed"
#endif
#elif defined(__ZEUS__) || defined(__clang__)
#error "__has_extension missing"
#endif

/* Compile-time constant evaluation of overflow_p, bitreverse, rotate, parity, clrsb, ffs */
#if __has_builtin(__builtin_add_overflow_p)
_Static_assert(!__builtin_add_overflow_p(100, 200, (int)0), "100+200 fits int");
_Static_assert(__builtin_add_overflow_p(INT_MAX, 1, (int)0), "INT_MAX+1 overflows int");
_Static_assert(__builtin_sub_overflow_p(0u, 1u, (unsigned)0u), "0u-1u overflows unsigned");
_Static_assert(__builtin_mul_overflow_p(100000, 100000, (int)0), "1e10 overflows int");
_Static_assert(!__builtin_mul_overflow_p(100000, 100000, (long long)0), "1e10 fits ll");
#endif
#if __has_builtin(__builtin_rotateleft32)
_Static_assert(__builtin_rotateleft32(0x12345678u, 8u) == 0x34567812u, "rotl32 const");
_Static_assert(__builtin_rotateright32(0x12345678u, 8u) == 0x78123456u, "rotr32 const");
_Static_assert(__builtin_rotateleft8(0x81u, 1u) == 0x03u, "rotl8 const");
_Static_assert(__builtin_rotateright16(0x0001u, 1u) == 0x8000u, "rotr16 const");
#endif
#if __has_builtin(__builtin_bitreverse8)
_Static_assert(__builtin_bitreverse8(0xB4u) == 0x2Du, "bitrev8 const");
_Static_assert(__builtin_bitreverse16(0x1234u) == 0x2C48u, "bitrev16 const");
#endif

static int test_atomics(void) {
    int sum = 0;

    /* Pointer-arg forms: __atomic_load / store / exchange / compare_exchange */
    uint32_t x = 10u, y = 25u, out = 0u, exp = 25u, des = 99u;
    __atomic_store(&x, &y, __ATOMIC_RELEASE);
    __atomic_load(&x, &out, __ATOMIC_ACQUIRE);
    sum += (out == 25u) ? 1 : 0;

    uint32_t new_v = 40u, old_v = 0u;
    __atomic_exchange(&x, &new_v, &old_v, __ATOMIC_ACQ_REL);
    sum += (old_v == 25u && x == 40u) ? 2 : 0;

    /* Failed CAS updates exp */
    bool ok1 = __atomic_compare_exchange(&x, &exp, &des, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
    sum += (!ok1 && exp == 40u) ? 4 : 0;

    /* Successful CAS stores des */
    bool ok2 = __atomic_compare_exchange(&x, &exp, &des, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
    sum += (ok2 && x == 99u) ? 8 : 0;

    /* __atomic_<op>_fetch (returns NEW value) & fetch_nand / nand_fetch */
    uint32_t a = 10u;
    uint32_t r1 = __atomic_add_fetch(&a, 5u, __ATOMIC_SEQ_CST);
    uint32_t r2 = __atomic_sub_fetch(&a, 3u, __ATOMIC_SEQ_CST);
    uint32_t r3 = __atomic_or_fetch(&a, 0x30u, __ATOMIC_SEQ_CST);
    uint32_t r4 = __atomic_and_fetch(&a, 0x3Cu, __ATOMIC_SEQ_CST);
    uint32_t r5 = __atomic_xor_fetch(&a, 0x0Fu, __ATOMIC_SEQ_CST);
    sum += (r1 == 15u && r2 == 12u && r3 == 0x3Cu && r4 == 0x3Cu && r5 == 0x33u) ? 16 : 0;

    uint32_t n = 0x0F0F0F0Fu;
    uint32_t n_old = __atomic_fetch_nand(&n, 0x00FF00FFu, __ATOMIC_SEQ_CST);
    uint32_t n_exp = ~(0x0F0F0F0Fu & 0x00FF00FFu);
    uint32_t n_new = __atomic_nand_fetch(&n, 0xFFFFFFFFu, __ATOMIC_SEQ_CST);
    sum += (n_old == 0x0F0F0F0Fu && n == ~n_exp && n_new == ~n_exp) ? 32 : 0;

    /* Legacy __sync_* including nand */
    uint32_t s = 0xAAu;
    uint32_t s_old = __sync_fetch_and_nand(&s, 0x0Fu);
    uint32_t s_exp = ~(0xAAu & 0x0Fu);
    uint32_t s_new = __sync_nand_and_fetch(&s, 0xFFFFFFFFu);
    sum += (s_old == 0xAAu && s == ~s_exp && s_new == ~s_exp) ? 64 : 0;

    /* __atomic_always_lock_free */
    sum += (__atomic_always_lock_free(sizeof(uint32_t), NULL) &&
            __atomic_always_lock_free(sizeof(uint64_t), NULL)) ? 128 : 0;

    return sum;
}

static int test_overflow_and_bits(volatile uint32_t v32, volatile uint64_t v64) {
    int score = 0;

    /* Typed overflow builtins */
    int si = 0;
    unsigned ui = 0u;
    long long sll = 0;
    bool ov1 = __builtin_sadd_overflow(INT_MAX, 1, &si);
    bool ov2 = __builtin_uadd_overflow(10u, 20u, &ui);
    bool ov3 = __builtin_smulll_overflow(1000000LL, 2000000LL, &sll);
    score += (ov1 && !ov2 && ui == 30u && !ov3 && sll == 2000000000000LL) ? 1 : 0;

#if __has_builtin(__builtin_add_overflow_p)
    bool ovp1 = __builtin_add_overflow_p((int)v32, INT_MAX, (int)0);
    bool ovp2 = __builtin_sub_overflow_p(v32, v32, (unsigned)0u);
    score += (ovp1 && !ovp2) ? 2 : 0;
#else
    score += 2;
#endif

    /* Rotate, bitreverse, parity, clrsb */
#if defined(__ZEUS__) || __has_builtin(__builtin_rotateleft32)
    uint8_t rot8 = __builtin_rotateleft8((uint8_t)0x81u, 2u);
    uint16_t rot16 = __builtin_rotateright16((uint16_t)0x1234u, 4u);
    uint32_t rot32 = __builtin_rotateleft32(v32, 4u);
    uint64_t rot64 = __builtin_rotateright64(v64, 8u);
    score += (rot8 == 0x06u && rot16 == 0x4123u &&
              rot32 == 0x23456781u && rot64 == 0xEF0123456789ABCDULL) ? 4 : 0;
#else
    score += 4;
#endif

#if defined(__ZEUS__) || __has_builtin(__builtin_bitreverse32)
    uint8_t br8 = __builtin_bitreverse8((uint8_t)0xB4u);
    uint32_t br32 = __builtin_bitreverse32(0x12345678u);
    uint64_t br64 = __builtin_bitreverse64(0x0123456789ABCDEFULL);
    score += (br8 == 0x2Du && br32 == 0x1E6A2C48u && br64 == 0xF7B3D591E6A2C480ULL) ? 8 : 0;
#else
    score += 8;
#endif

    int par1 = __builtin_parity(0x07u);
    int par2 = __builtin_parityll(0x0F0F0F0FULL);
    int clrsb1 = __builtin_clrsb(0);
    int clrsb2 = __builtin_clrsb(-1);
    int clrsb3 = __builtin_clrsb(0x00100000);
    score += (par1 == 1 && par2 == 0 && clrsb1 == 31 && clrsb2 == 31 && clrsb3 == 10) ? 16 : 0;

#if __has_builtin(__builtin_clzg)
    int z1 = __builtin_clzg((uint16_t)0x0010u, 99);
    int z2 = __builtin_clzg((uint32_t)0u, 42);
    int z3 = __builtin_ctzg((uint16_t)0x0010u, 88);
    int z4 = __builtin_ctzg((uint64_t)0ULL, 77);
    score += (z1 == 11 && z2 == 42 && z3 == 4 && z4 == 77) ? 32 : 0;
#else
    score += 32;
#endif

    return score;
}

static int test_hints_and_fortify(int x) {
    int score = 0;

    long e1 = __builtin_expect_with_probability(x > 0, 1, 0.9);
#if defined(__ZEUS__) || __has_builtin(__builtin_unpredictable)
    long e2 = __builtin_unpredictable(x + 3);
#else
    long e2 = (long)(x + 3);
#endif
#if defined(__ZEUS__) || __has_builtin(__builtin_assume)
    __builtin_assume(x > 0);
#endif
    char buf[32];
    void *ap = __builtin_assume_aligned(buf, 8);
    score += (e1 == 1 && e2 == x + 3 && ap == (void *)buf) ? 1 : 0;

    /* __builtin_object_size */
    size_t bos0 = __builtin_object_size(buf, 0);
    size_t bos_off = __builtin_object_size(buf + 10, 0);
    char *volatile dyn_p = buf;
    size_t bos_unk0 = __builtin_object_size(dyn_p, 0);
    size_t bos_unk2 = __builtin_object_size(dyn_p, 2);
    score += (bos0 == 32u && bos_off == 22u && bos_unk0 == (size_t)-1 && bos_unk2 == 0u) ? 2 : 0;

    /* __builtin_choose_expr & __builtin_types_compatible_p */
    int ch = __builtin_choose_expr(__builtin_types_compatible_p(int, signed int), 77, 0);
    score += (ch == 77) ? 4 : 0;

    /* _FORTIFY_SOURCE __builtin___*_chk shims */
    char dst[32];
    __builtin___memset_chk(dst, 0, sizeof(dst), __builtin_object_size(dst, 0));
    __builtin___memcpy_chk(dst, "hello", 6u, __builtin_object_size(dst, 0));
    __builtin___strcat_chk(dst, " ", __builtin_object_size(dst, 0));
    __builtin___strncat_chk(dst, "world!", 5u, __builtin_object_size(dst, 0));
    score += (strcmp(dst, "hello world") == 0) ? 8 : 0;

    char fmt_buf[32];
    int sn = __builtin___snprintf_chk(fmt_buf, sizeof(fmt_buf), 0,
                                      __builtin_object_size(fmt_buf, 0), "n=%d", 42);
    score += (sn == 4 && strcmp(fmt_buf, "n=42") == 0) ? 16 : 0;

    return score;
}

int main(void) {
    int a = test_atomics();
    int b = test_overflow_and_bits(0x12345678u, 0x0123456789ABCDEFULL);
    int c = test_hints_and_fortify(5);
    printf("c852:%d,%d,%d\n", a, b, c);
    return (a == 255 && b == 63 && c == 31) ? 0 : 1;
}
