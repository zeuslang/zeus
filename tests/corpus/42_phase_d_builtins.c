#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

/* Test __builtin_constant_p in ICE contexts */
_Static_assert(__builtin_constant_p(1 + 2 * 3) == 1, "const int");
_Static_assert(__builtin_constant_p("hello") == 1, "const str");
static int g_const_arr[__builtin_constant_p(42) ? 4 : 1] = {10, 20, 30, 40};

static int test_cas(void) {
    int fails = 0;

    /* 8-bit CAS */
    uint8_t u8 = 0x5Au;
    uint8_t exp8 = 0x5Au;
    if (!__atomic_compare_exchange_n(&u8, &exp8, 0xA5u, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) fails++;
    if (u8 != 0xA5u || exp8 != 0x5Au) fails++;
    exp8 = 0x11u;
    if (__atomic_compare_exchange_n(&u8, &exp8, 0x22u, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) fails++;
    if (u8 != 0xA5u || exp8 != 0xA5u) fails++;

    /* 16-bit CAS */
    uint16_t u16 = 0x1234u;
    uint16_t old16 = __sync_val_compare_and_swap(&u16, 0x1234u, 0x5678u);
    if (old16 != 0x1234u || u16 != 0x5678u) fails++;
    old16 = __sync_val_compare_and_swap(&u16, 0x9999u, 0xAAAAu);
    if (old16 != 0x5678u || u16 != 0x5678u) fails++;

    /* 32-bit CAS */
    int32_t i32 = -42;
    if (!__sync_bool_compare_and_swap(&i32, -42, 100)) fails++;
    if (i32 != 100) fails++;
    if (__sync_bool_compare_and_swap(&i32, -42, 200)) fails++;
    if (i32 != 100) fails++;

    /* 64-bit CAS */
    uint64_t u64 = 0x1122334455667788ULL;
    uint64_t exp64 = 0x1122334455667788ULL;
    if (!__atomic_compare_exchange_n(&u64, &exp64, 0xFFEEDDCCBBAA9988ULL, 1, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) fails++;
    if (u64 != 0xFFEEDDCCBBAA9988ULL) fails++;
    exp64 = 0x0ULL;
    if (__atomic_compare_exchange_n(&u64, &exp64, 0x1ULL, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) fails++;
    if (exp64 != 0xFFEEDDCCBBAA9988ULL || u64 != 0xFFEEDDCCBBAA9988ULL) fails++;

    /* Pointer CAS */
    int a = 1, b = 2;
    int *p = &a;
    int *oldp = __sync_val_compare_and_swap(&p, &a, &b);
    if (oldp != &a || p != &b) fails++;
    if (__sync_bool_compare_and_swap(&p, &a, &a)) fails++;
    if (p != &b) fails++;

    return fails;
}

static int test_overflow(void) {
    int fails = 0;

    /* Signed 32-bit add/sub/mul */
    int32_t r32 = 0;
    if (__builtin_add_overflow(100, 200, &r32) || r32 != 300) fails++;
    if (!__builtin_add_overflow(INT32_MAX, 1, &r32) || r32 != INT32_MIN) fails++;
    if (!__builtin_add_overflow(INT32_MIN, -1, &r32) || r32 != INT32_MAX) fails++;
    if (!__builtin_sub_overflow(INT32_MIN, 1, &r32) || r32 != INT32_MAX) fails++;
    if (__builtin_sub_overflow(10, 20, &r32) || r32 != -10) fails++;
    if (!__builtin_mul_overflow(100000, 100000, &r32)) fails++;
    if (__builtin_mul_overflow(-30000, 30000, &r32) || r32 != -900000000) fails++;

    /* Signed 64-bit boundary cases */
    int64_t r64 = 0;
    if (!__builtin_add_overflow(INT64_MAX, (int64_t)1, &r64) || r64 != INT64_MIN) fails++;
    if (!__builtin_sub_overflow(INT64_MIN, (int64_t)1, &r64) || r64 != INT64_MAX) fails++;
    if (!__builtin_mul_overflow(INT64_MIN, (int64_t)-1, &r64) || r64 != INT64_MIN) fails++;
    if (!__builtin_mul_overflow(INT64_MIN, INT64_MIN, &r64) || r64 != 0) fails++;
    if (__builtin_mul_overflow((int64_t)-1, (int64_t)-1, &r64) || r64 != 1) fails++;
    if (__builtin_mul_overflow((int64_t)1000000000LL, (int64_t)1000000000LL, &r64) ||
        r64 != 1000000000000000000LL) fails++;

    /* Unsigned 64-bit & mixed signed/unsigned */
    uint64_t u64 = 0;
    if (!__builtin_add_overflow(UINT64_MAX, (uint64_t)1, &u64) || u64 != 0) fails++;
    if (!__builtin_sub_overflow((uint64_t)0, (uint64_t)1, &u64) || u64 != UINT64_MAX) fails++;
    if (!__builtin_mul_overflow(UINT64_MAX, UINT64_MAX, &u64) || u64 != 1) fails++;
    if (__builtin_mul_overflow(INT64_MIN, (int64_t)-1, &u64) || u64 != (uint64_t)INT64_MAX + 1ULL) fails++;
    if (!__builtin_mul_overflow((int64_t)-1, UINT64_MAX, &u64) || u64 != 1) fails++;
    if (__builtin_mul_overflow((int64_t)-1, (uint64_t)0, &u64) || u64 != 0) fails++;

    /* Narrow 8-bit & 16-bit & _Bool destinations */
    int8_t s8 = 0;
    if (__builtin_add_overflow(100, 27, &s8) || s8 != 127) fails++;
    if (!__builtin_add_overflow(100, 28, &s8) || s8 != -128) fails++;
    if (!__builtin_sub_overflow(-100, 29, &s8) || s8 != 127) fails++;
    uint8_t u8 = 0;
    if (__builtin_add_overflow(200, 55, &u8) || u8 != 255) fails++;
    if (!__builtin_add_overflow(200, 56, &u8) || u8 != 0) fails++;
    if (!__builtin_add_overflow(-1, 0, &u8) || u8 != 255) fails++;
#if defined(__clang__) || defined(__ZEUS__)
    bool b = false;
    if (__builtin_add_overflow(0, 1, &b) || !b) fails++;
    if (!__builtin_add_overflow(1, 1, &b) || b) fails++;
#endif

    return fails;
}

int main(void) {
    volatile int x = 7;
    int cp0 = __builtin_constant_p(10 + 20);
    int cp1 = __builtin_constant_p(x);
    int cp2 = __builtin_constant_p(x++);
    int cas_f = test_cas();
    int ov_f = test_overflow();
    printf("cp=%d,%d,%d x=%d arr=%d cas=%d ov=%d\n",
           cp0, cp1, cp2, x, g_const_arr[3], cas_f, ov_f);
    return (cas_f + ov_f) ? 1 : 0;
}
