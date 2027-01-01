#include <stdio.h>
#include <stdint.h>
#if defined(__ZEUS__) || __has_include(<uchar.h>)
#include <uchar.h>
#else
typedef uint_least16_t char16_t;
typedef uint_least32_t char32_t;
#endif

_Static_assert(sizeof(char16_t) == 2, "char16_t must be 2 bytes");
_Static_assert(sizeof(char32_t) == 4, "char32_t must be 4 bytes");

static int test_clz32(unsigned int x) { return __builtin_clz(x); }
static int test_clz64(unsigned long long x) { return __builtin_clzll(x); }
static int test_ctz32(unsigned int x) { return __builtin_ctz(x); }
static int test_ctz64(unsigned long long x) { return __builtin_ctzll(x); }
static int test_pop32(unsigned int x) { return __builtin_popcount(x); }
static int test_pop64(unsigned long long x) { return __builtin_popcountll(x); }
static uint16_t test_bswap16(uint16_t x) { return __builtin_bswap16(x); }
static uint32_t test_bswap32(uint32_t x) { return __builtin_bswap32(x); }
static uint64_t test_bswap64(uint64_t x) { return __builtin_bswap64(x); }

static int test_unreachable_switch(int k) {
    switch (k & 3) {
        case 0: return 10;
        case 1: return 20;
        case 2: return 30;
        case 3: return 40;
    }
    __builtin_unreachable();
}

static uintptr_t get_fp(void) {
    return (uintptr_t)__builtin_frame_address(0);
}

int main(void) {
    volatile unsigned int u32s[] = {
        1u, 2u, 0x80000000u, 0xffffffffu, 0x00104000u, 0x12345678u, 0x00000080u
    };
    volatile unsigned long long u64s[] = {
        1ULL, 2ULL, 0x8000000000000000ULL, 0xffffffffffffffffULL,
        0x0000001000400000ULL, 0x0123456789abcdefULL
    };

    for (int i = 0; i < 7; i++) {
        unsigned int v = u32s[i];
        printf("u32[%d]: clz=%d ctz=%d pop=%d b16=%04x b32=%08x\n",
               i, test_clz32(v), test_ctz32(v), test_pop32(v),
               (unsigned)test_bswap16((uint16_t)v), test_bswap32(v));
    }
    for (int i = 0; i < 6; i++) {
        unsigned long long v = u64s[i];
        printf("u64[%d]: clz=%d ctz=%d pop=%d b64=%016llx\n",
               i, test_clz64(v), test_ctz64(v), test_pop64(v),
               (unsigned long long)test_bswap64(v));
    }

    /* Constant-folded builtins */
    printf("cf: %d %d %d %d %d %d %04x %08x %016llx\n",
           __builtin_clz(0x000f0000u),
           __builtin_clzll(0x0000000100000000ULL),
           __builtin_ctz(0x00100000u),
           __builtin_ctzll(0x0001000000000000ULL),
           __builtin_popcount(0x5555aaaaU),
           __builtin_popcountll(0xf0f0f0f00f0f0f0fULL),
           (unsigned)__builtin_bswap16(0x1234u),
           __builtin_bswap32(0x12345678u),
           (unsigned long long)__builtin_bswap64(0x0123456789abcdefULL));

    /* __builtin_expect + __builtin_unreachable */
    int sum = 0;
    for (int i = 0; i < 8; i++) {
        if (__builtin_expect(i < 6, 1)) {
            sum += test_unreachable_switch(i);
        }
    }
    printf("sw=%d\n", sum);

    /* __builtin_frame_address(0) returns a non-NULL aligned stack frame pointer */
    uintptr_t fp1 = get_fp();
    int local_anchor = 123;
    uintptr_t sp_approx = (uintptr_t)&local_anchor;
    uintptr_t diff = fp1 > sp_approx ? (fp1 - sp_approx) : (sp_approx - fp1);
    printf("fp_ok=%d\n", (fp1 != 0 && (fp1 & 7u) == 0 && diff < 65536u) ? 1 : 0);

    /* C11 <uchar.h> char16_t / char32_t string literals */
    const char16_t s16[] = u"Hi\u00e9";
    const char32_t s32[] = U"Hi\U0001F600";
    printf("u16=%u,%u,%u,%u u32=%u,%u,%u,%u\n",
           (unsigned)s16[0], (unsigned)s16[1], (unsigned)s16[2], (unsigned)s16[3],
           (unsigned)s32[0], (unsigned)s32[1], (unsigned)s32[2], (unsigned)s32[3]);

    return 0;
}
