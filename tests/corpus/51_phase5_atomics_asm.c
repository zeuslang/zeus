#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef struct Pair16 {
    uint64_t lo;
    uint64_t hi;
} Pair16;

typedef struct Big32 {
    uint64_t a;
    uint64_t b;
    uint64_t c;
    uint64_t d;
} Big32;

typedef struct Odd12 {
    uint32_t x;
    uint32_t y;
    uint32_t z;
} Odd12;

static _Atomic(Pair16) g_p16;
static _Atomic(Big32) g_big;
static _Atomic(Odd12) g_odd;

static int test_asm_barriers(int *p, int n) {
    int sum = 0;
    for (int i = 0; i < n; i++) {
        p[i] = i * 3 + 1;
        __asm__ volatile("" ::: "memory");
        sum += p[i];
    }
#if defined(__x86_64__)
    __asm__ volatile("pause" ::: "memory");
#elif defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
    return sum;
}

int main(void) {
    /* 1. 16-byte lock-free atomic struct ops (ARM64 LDAXP/STLXP, x86_64 LOCK CMPXCHG16B) */
    Pair16 init16 = { 0x1122334455667788ULL, 0x99aabbccddeeff00ULL };
    atomic_init(&g_p16, init16);
    Pair16 v16 = atomic_load(&g_p16);
    Pair16 exp16 = init16;
    Pair16 des16 = { 0xdeadbeefcafebabeULL, 0x0123456789abcdefULL };
    bool cas16_ok1 = atomic_compare_exchange_strong(&g_p16, &exp16, des16);
    /* Second CAS with stale expected must fail and refresh exp16 to des16 */
    Pair16 exp16_fail = { 1ULL, 2ULL };
    Pair16 des16_fail = { 3ULL, 4ULL };
    bool cas16_ok2 = atomic_compare_exchange_strong(&g_p16, &exp16_fail, des16_fail);
    Pair16 xchg_in = { 0x5555555555555555ULL, 0xaaaaaaaaaaaaaaaaULL };
    Pair16 xchg_old = atomic_exchange(&g_p16, xchg_in);
    Pair16 v16_direct = g_p16;
    Pair16 st16 = { 42ULL, 99ULL };
    g_p16 = st16;
    Pair16 v16_final = atomic_load(&g_p16);

    printf("p16: init=%llx:%llx cas1=%d cas2=%d fail=%llx:%llx xold=%llx:%llx dir=%llx:%llx fin=%llu:%llu\n",
           (unsigned long long)v16.lo, (unsigned long long)v16.hi,
           (int)cas16_ok1, (int)cas16_ok2,
           (unsigned long long)exp16_fail.lo, (unsigned long long)exp16_fail.hi,
           (unsigned long long)xchg_old.lo, (unsigned long long)xchg_old.hi,
           (unsigned long long)v16_direct.lo, (unsigned long long)v16_direct.hi,
           (unsigned long long)v16_final.lo, (unsigned long long)v16_final.hi);

    /* 2. 32-byte (>16B) striped-spinlock atomic struct ops */
    Big32 b0 = { 10ULL, 20ULL, 30ULL, 40ULL };
    atomic_store(&g_big, b0);
    Big32 b1 = atomic_load(&g_big);
    Big32 bexp = b0;
    Big32 bdes = { 100ULL, 200ULL, 300ULL, 400ULL };
    bool bcas1 = atomic_compare_exchange_strong(&g_big, &bexp, bdes);
    Big32 bexp2 = { 100ULL, 200ULL, 999ULL, 400ULL };
    Big32 bdes2 = { 1ULL, 2ULL, 3ULL, 4ULL };
    bool bcas2 = atomic_compare_exchange_strong(&g_big, &bexp2, bdes2);
    Big32 bx_in = { 7ULL, 8ULL, 9ULL, 10ULL };
    Big32 bx_old = atomic_exchange(&g_big, bx_in);
    Big32 bfin = g_big;

    printf("big32: lf=%d b1=%llu,%llu,%llu,%llu cas1=%d cas2=%d exp2=%llu,%llu xold=%llu,%llu fin=%llu,%llu,%llu,%llu\n",
           (int)atomic_is_lock_free(&g_big),
           (unsigned long long)b1.a, (unsigned long long)b1.b,
           (unsigned long long)b1.c, (unsigned long long)b1.d,
           (int)bcas1, (int)bcas2,
           (unsigned long long)bexp2.c, (unsigned long long)bexp2.d,
           (unsigned long long)bx_old.a, (unsigned long long)bx_old.d,
           (unsigned long long)bfin.a, (unsigned long long)bfin.b,
           (unsigned long long)bfin.c, (unsigned long long)bfin.d);

    /* 3. Non-power-of-two 12-byte atomic struct ops */
    Odd12 o0 = { 11u, 22u, 33u };
    g_odd = o0;
    Odd12 oexp = o0;
    Odd12 odes = { 44u, 55u, 66u };
    bool ocas = atomic_compare_exchange_strong(&g_odd, &oexp, odes);
    Odd12 ofin = atomic_load(&g_odd);
    printf("odd12: cas=%d fin=%u,%u,%u\n",
           (int)ocas, ofin.x, ofin.y, ofin.z);

    /* 4. Barrier inline assembly */
    int buf[8];
    int bsum = test_asm_barriers(buf, 8);
    printf("asm_barrier=%d\n", bsum);
    return 0;
}
