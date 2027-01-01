#include <stdint.h>
#include <stddef.h>

extern int printf(const char *fmt, ...);

int main(void) {
    int8_t s8 = -42;
    uint8_t u8 = 200;
    int16_t s16 = -12345;
    uint16_t u16 = 50000;
    int32_t s32 = -1000000;
    uint32_t u32 = 3000000000U;
    int64_t s64 = -INT64_C(5000000000000);
    uint64_t u64 = UINT64_C(15000000000000000000);

    printf("s8=%d u8=%u s16=%d u16=%u\n", (int)s8, (unsigned)u8, (int)s16, (unsigned)u16);
    printf("s32=%d u32=%u\n", s32, u32);
    printf("s64=%lld u64=%llu\n", (long long)s64, (unsigned long long)u64);
    printf("div=%lld mod=%lld udiv=%llu umod=%llu\n",
           (long long)(s64 / 777), (long long)(s64 % 777),
           (unsigned long long)(u64 / 12345ULL), (unsigned long long)(u64 % 12345ULL));
    printf("cmp=%d,%d,%d,%d\n",
           s8 < 0, (int)u8 > 100, s64 < 0, u64 > UINT64_C(1000000000000));
    return 0;
}
