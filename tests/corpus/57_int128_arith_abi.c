#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>

typedef unsigned __int128 u128;
typedef __int128 s128;

/* Compile-time 128-bit constant expressions & global initializers */
static const u128 g_u128_a = (((u128)0x0123456789abcdefULL) << 64) | 0xfedcba9876543210ULL;
static const s128 g_s128_neg = -(((s128)1 << 100) + 12345);
static const u128 g_u128_prod = (u128)0xffffffffffffffffULL * (u128)0xffffffffffffffffULL;
static const u128 g_u128_div = ((((u128)1 << 127) | ((u128)1 << 64) | 99ULL) / ((u128)1 << 64));

_Static_assert(sizeof(__int128) == 16, "sizeof(__int128)");
_Static_assert(sizeof(unsigned __int128) == 16, "sizeof(unsigned __int128)");
_Static_assert(sizeof(__int128_t) == 16, "sizeof(__int128_t)");
_Static_assert(sizeof(__uint128_t) == 16, "sizeof(__uint128_t)");
_Static_assert(_Alignof(__int128) == 16, "alignof(__int128)");
_Static_assert((((u128)1 << 100) >> 100) == 1, "const shift 100");
_Static_assert(((((u128)1 << 127) - 1) + 1) == ((u128)1 << 127), "const carry across 64");
_Static_assert(((s128)-1) < ((s128)0), "const signed cmp");
_Static_assert(((u128)-1) > ((u128)0), "const unsigned cmp");
_Static_assert((uint64_t)((((u128)0x1122334455667788ULL << 64) | 0x99aabbccddeeff00ULL) >> 64) == 0x1122334455667788ULL, "const hi");

static void print_u128(const char *tag, u128 v) {
    uint64_t hi = (uint64_t)(v >> 64);
    uint64_t lo = (uint64_t)v;
    printf("%s=%016llx_%016llx\n", tag, (unsigned long long)hi, (unsigned long long)lo);
}

/* Struct containing __int128 fields */
typedef struct I128Pair {
    int32_t tag;
    s128 a;
    u128 b;
} I128Pair;

static u128 make_u128(uint64_t hi, uint64_t lo) {
    return ((u128)hi << 64) | (u128)lo;
}

static s128 pass_and_ret_s128(int prefix, s128 x, int mid, s128 y) {
    return x * (s128)prefix + y - (s128)mid;
}

static u128 pass_and_ret_u128(u128 a, u128 b, u128 c) {
    return (a ^ b) + c;
}

static I128Pair make_pair(int32_t tag, s128 a, u128 b) {
    I128Pair p;
    p.tag = tag;
    p.a = a;
    p.b = b;
    return p;
}

int main(void) {
    print_u128("g_a", g_u128_a);
    print_u128("g_neg", (u128)g_s128_neg);
    print_u128("g_prod", g_u128_prod);
    print_u128("g_div", g_u128_div);

    /* Add / Sub with carry & borrow across bit 64 */
    u128 a = make_u128(0x0000000000000005ULL, 0xfffffffffffffff0ULL);
    u128 b = make_u128(0x0000000000000007ULL, 0x0000000000000025ULL);
    print_u128("add", a + b);
    print_u128("sub1", b - a);
    print_u128("sub2", a - b);

    /* 128-bit multiplication (64x64->128 and full 128x128->128) */
    u128 m1 = (u128)0xffffffffffffffffULL * (u128)0xffffffffffffffffULL;
    u128 m2 = make_u128(0x123456789abcdef0ULL, 0xfedcba9876543211ULL) *
              make_u128(0x0000000000000003ULL, 0x0102030405060709ULL);
    s128 sm = (s128)(-1000000000000LL) * (s128)1000000000000LL;
    print_u128("mul1", m1);
    print_u128("mul2", m2);
    print_u128("smul", (u128)sm);

    /* Unsigned & signed division / modulo (including high-bit divisors >= 2^127) */
    u128 d_num = make_u128(0xfedcba9876543210ULL, 0x1122334455667788ULL);
    u128 d_den1 = make_u128(0x0000000000000013ULL, 0x9988776655443321ULL);
    u128 d_den2 = make_u128(0x8000000000000000ULL, 0x0000000000000001ULL);
    u128 d_den3 = (u128)1000000007ULL;
    print_u128("udiv1", d_num / d_den1);
    print_u128("umod1", d_num % d_den1);
    print_u128("udiv2", d_num / d_den2);
    print_u128("umod2", d_num % d_den2);
    print_u128("udiv3", d_num / d_den3);
    print_u128("umod3", d_num % d_den3);
    print_u128("udiv_fast", (u128)987654321012345ULL / (u128)1234567ULL);
    print_u128("umod_fast", (u128)987654321012345ULL % (u128)1234567ULL);
    /* Verify q*d + r == n */
    u128 chk1 = (d_num / d_den1) * d_den1 + (d_num % d_den1);
    u128 chk2 = (d_num / d_den2) * d_den2 + (d_num % d_den2);
    printf("div_chk=%d,%d\n", chk1 == d_num ? 1 : 0, chk2 == d_num ? 1 : 0);

    s128 sn = -((s128)make_u128(0x0000000012345678ULL, 0x9abcdef012345679ULL));
    s128 sd = (s128)make_u128(0x0000000000000007ULL, 0x1111111111111111ULL);
    print_u128("sdiv_np", (u128)(sn / sd));
    print_u128("smod_np", (u128)(sn % sd));
    print_u128("sdiv_nn", (u128)(sn / (-sd)));
    print_u128("smod_nn", (u128)(sn % (-sd)));
    print_u128("sdiv_pn", (u128)((-sn) / (-sd)));
    print_u128("smod_pn", (u128)((-sn) % (-sd)));

    /* Variable and constant shifts across 0, 1, 63, 64, 65, 127 */
    u128 shv = make_u128(0x8123456789abcdefULL, 0xfedcba9876543211ULL);
    s128 sshv = (s128)shv;
    int shifts[6] = { 0, 1, 63, 64, 65, 127 };
    for (int i = 0; i < 6; i++) {
        int s = shifts[i];
        u128 l = shv << s;
        u128 ru = shv >> s;
        s128 rs = sshv >> s;
        printf("sh[%d]=%016llx_%016llx|%016llx_%016llx|%016llx_%016llx\n", s,
               (unsigned long long)(uint64_t)(l >> 64), (unsigned long long)(uint64_t)l,
               (unsigned long long)(uint64_t)(ru >> 64), (unsigned long long)(uint64_t)ru,
               (unsigned long long)(uint64_t)((u128)rs >> 64), (unsigned long long)(uint64_t)(u128)rs);
    }

    /* Bitwise, unary, pre/post inc/dec, compound assignment */
    u128 bw = make_u128(0x0f0f0f0f0f0f0f0fULL, 0xf0f0f0f0f0f0f0f0ULL);
    print_u128("bitnot", ~bw);
    print_u128("neg", (u128)(-(s128)bw));
    print_u128("neg0", (u128)(-(s128)0));
    print_u128("and", bw & a);
    print_u128("or", bw | a);
    print_u128("xor", bw ^ a);

    u128 cnt = make_u128(0x1ULL, 0xffffffffffffffffULL);
    u128 post_i = cnt++;
    u128 pre_i = ++cnt;
    u128 post_d = cnt--;
    u128 pre_d = --cnt;
    print_u128("post_i", post_i);
    print_u128("pre_i", pre_i);
    print_u128("post_d", post_d);
    print_u128("pre_d", pre_d);

    u128 ca = make_u128(1ULL, 0xfffffffffffffffeULL);
    ca += 5;
    ca *= 3;
    ca -= 10;
    ca <<= 4;
    ca >>= 2;
    ca ^= make_u128(0xaaULL, 0x55ULL);
    print_u128("compound", ca);

    /* Comparisons & boolean/logical ops */
    s128 neg1 = -1;
    s128 pos1 = 1;
    s128 big_pos = (s128)make_u128(0x7fffffffffffffffULL, 0xffffffffffffffffULL);
    s128 big_neg = (s128)make_u128(0x8000000000000000ULL, 0x0000000000000000ULL);
    u128 umax = make_u128(0xffffffffffffffffULL, 0xffffffffffffffffULL);
    u128 hi_only = make_u128(1ULL, 0ULL);
    printf("cmp=%d,%d,%d,%d,%d,%d,%d,%d\n",
           neg1 < pos1, big_neg < big_pos, big_pos > neg1,
           umax > (u128)1, (u128)neg1 > (u128)pos1,
           hi_only != 0, !hi_only, (bool)hi_only ? 1 : 0);

    /* Casts: narrow ints, floats, doubles */
    s128 from_i8 = (int8_t)-42;
    u128 from_u32 = (uint32_t)0xdeadbeefU;
    double d_from_u = (double)make_u128(0x0000000100000000ULL, 0ULL); /* 2^96 */
    double d_from_s = (double)(-(s128)make_u128(0x0000000100000000ULL, 0ULL)); /* -2^96 */
    u128 u_from_d = (u128)d_from_u;
    s128 s_from_d = (s128)d_from_s;
    s128 s_from_small_d = (s128)(-123456.75);
    u128 u_from_small_d = (u128)(42.9);
    print_u128("from_i8", (u128)from_i8);
    print_u128("from_u32", from_u32);
    print_u128("u_from_d", u_from_d);
    print_u128("s_from_d", (u128)s_from_d);
    print_u128("s_small_d", (u128)s_from_small_d);
    print_u128("u_small_d", u_from_small_d);
    printf("d_ok=%d,%d\n", d_from_u > 7.9e28 && d_from_u < 8.0e28,
           d_from_s < -7.9e28 && d_from_s > -8.0e28);

    /* Function passing, returning, struct fields, ternary, switch */
    s128 r1 = pass_and_ret_s128(7, make_u128(0x10ULL, 0x20ULL), 5, -((s128)make_u128(0x3ULL, 0x4ULL)));
    u128 r2 = pass_and_ret_u128(a, b, ca);
    I128Pair p = make_pair(99, r1, r2);
    print_u128("r1", (u128)p.a);
    print_u128("r2", p.b);
    u128 t_res = (hi_only ? a : b);
    print_u128("tern", t_res);

    int sw_hits = 0;
    s128 sw_vals[3] = { (s128)2, (s128)(-1), (s128)make_u128(1ULL, 2ULL) };
    for (int i = 0; i < 3; i++) {
        switch (sw_vals[i]) {
            case 2: sw_hits += 1; break;
            case -1: sw_hits += 10; break;
            default: sw_hits += 100; break;
        }
    }
    printf("sw=%d tag=%d\n", sw_hits, p.tag);
    return 0;
}
