#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 1. Duff's device + switch fallthrough */
static uint32_t duff_sum(const uint32_t *src, size_t count) {
    uint32_t sum = 0u;
    if (count == 0u) { return 0u; }
    size_t n = (count + 3u) / 4u;
    switch (count % 4u) {
        case 0u: do { sum += *src++;
        case 3u:      sum += *src++;
        case 2u:      sum += *src++;
        case 1u:      sum += *src++;
                 } while (--n > 0u);
    }
    return sum;
}

/* 2. qsort callback (real libc -> ZEUS function pointer callback!) */
static int cmp_i32_desc(const void *a, const void *b) {
    int32_t va = *(const int32_t *)a;
    int32_t vb = *(const int32_t *)b;
    return (vb > va) - (vb < va);
}

/* 3. Multi-dimensional array + pointer-to-array */
static int sum_matrix(int (*rows)[4], int nrows) {
    int total = 0;
    for (int r = 0; r < nrows; r++) {
        for (int c = 0; c < 4; c++) {
            total += rows[r][c] * (r + 1) - c;
        }
    }
    return total;
}

/* 4. Integer promotions, bitfields, anonymous structs/unions, _Generic, _Alignas */
typedef struct {
    int32_t s5 : 5;
    uint32_t u7 : 7;
    int32_t s4 : 4;
    union {
        struct { uint16_t lo; uint16_t hi; };
        uint32_t full;
    };
} PackedRec;

_Static_assert(sizeof(PackedRec) == 8u, "PackedRec size");
_Static_assert(_Alignof(PackedRec) == 4u, "PackedRec align");

typedef struct {
    _Alignas(16) uint8_t tag;
    uint64_t payload;
} Aligned16;

_Static_assert(_Alignof(Aligned16) == 16u, "Aligned16 align");
_Static_assert(offsetof(Aligned16, payload) == 8u, "Aligned16 offset");

#define TYPE_TAG(x) _Generic((x), int: 1, unsigned: 2, long long: 3, double: 4, default: 9)

/* 5. Float <-> 64-bit signed & unsigned conversions + IEEE-754 edge cases */
static void test_float_conv(void) {
    uint64_t big_u = 0x9000000000000000ULL;
    double d_from_u = (double)big_u;
    uint64_t back_u = (uint64_t)d_from_u;

    int64_t neg_s = -123456789012345LL;
    double d_from_s = (double)neg_s;
    int64_t back_s = (int64_t)d_from_s;

    double nan_v = 0.0 / 0.0;
    int nan_eq = (nan_v == nan_v);
    int nan_ne = (nan_v != nan_v);
    int nan_lt = (nan_v < 1.0);
    int nan_le = (nan_v <= 1.0);
    int nan_gt = (nan_v > 1.0);
    int nan_ge = (nan_v >= 1.0);
    printf("fp: u=%llx s=%lld nan=%d%d%d%d%d%d\n",
           (unsigned long long)back_u, (long long)back_s,
           nan_eq, nan_ne, nan_lt, nan_le, nan_gt, nan_ge);
}

/* 6. Function pointer dispatch table */
typedef int (*BinOp)(int, int);
static int op_add(int a, int b) { return a + b; }
static int op_sub(int a, int b) { return a - b; }
static int op_mul(int a, int b) { return a * b; }
static int op_xor(int a, int b) { return a ^ b; }

/* 7. #pragma pack(push/pop) layout */
#pragma pack(push, 1)
typedef struct {
    uint8_t a;
    uint32_t b;
    uint64_t c;
} Pack1;
#pragma pack(push, 4)
typedef struct {
    uint8_t a;
    uint64_t b;
} Pack4;
#pragma pack(pop)
typedef struct {
    uint8_t a;
    uint32_t b;
} Pack1Again;
#pragma pack(pop)
typedef struct {
    uint8_t a;
    uint64_t b;
} UnpackedAfterPop;

_Static_assert(sizeof(Pack1) == 13u, "Pack1 size");
_Static_assert(offsetof(Pack1, b) == 1u, "Pack1 offset b");
_Static_assert(offsetof(Pack1, c) == 5u, "Pack1 offset c");
_Static_assert(sizeof(Pack4) == 12u, "Pack4 size");
_Static_assert(offsetof(Pack4, b) == 4u, "Pack4 offset b");
_Static_assert(sizeof(Pack1Again) == 5u, "Pack1Again size");
_Static_assert(sizeof(UnpackedAfterPop) == 16u, "UnpackedAfterPop size");
_Static_assert(offsetof(UnpackedAfterPop, b) == 8u, "UnpackedAfterPop offset b");

/* 8. Forward-declared incomplete array completed by definition */
extern const int g_fwd_arr[];
const int g_fwd_arr[] = {10, 20, 30, 40};

/* 9. Address-taken parameters (exercises simultaneous IR_ARG prologue live ranges) */
static void mutate_four(int *a, int *b, long *c, int *d) {
    *a += 10;
    *b += 20;
    *c += 30;
    *d += 40;
}

static long test_addr_taken_params(int a, int b, long c, int d) {
    mutate_four(&a, &b, &c, &d);
    return (long)a * 1000L + (long)b * 100L + c * 10L + (long)d;
}

/* 10. Spilled parallel PHI copy chain (t = c; c = next) & swap (x <-> y) under high register pressure */
static int test_spilled_phi_copies(const char *s) {
    int p0 = 1, p1 = 2, p2 = 3, p3 = 4, p4 = 5, p5 = 6, p6 = 7, p7 = 8;
    int q0 = 9, q1 = 10, q2 = 11, q3 = 12, q4 = 13, q5 = 14;
    int t = s[0];
    int c = s[1];
    int x = 100;
    int y = 200;
    int idx = 1;
    int hash = 0;
    while (c != 0) {
        hash = hash * 31 + t * 7 + x - y + p0 + p1 + p2 + p3 + p4 + p5 + p6 + p7
               + q0 + q1 + q2 + q3 + q4 + q5;
        p0 ^= idx; p1 += 1; p2 ^= t; p3 += c; p4 ^= x; p5 += y; p6 ^= p0; p7 += p1;
        q0 ^= p2; q1 += p3; q2 ^= p4; q3 += p5; q4 ^= p6; q5 += p7;
        /* Parallel chain: t <- c, c <- next; parallel cycle: x <-> y */
        int tmp = x;
        x = y;
        y = tmp;
        t = c;
        idx++;
        c = s[idx];
    }
    return hash + t * 13 + x + y * 3 + p0 + p7 + q0 + q5;
}

/* 11. __func__, sizeof(__func__), sizeof("lit"), and C11 6.2.1p7 self-sized initializer */
static void test_func_and_scope(void) {
    int *box = (int *)malloc(sizeof(*box));
    *box = 4242;
    printf("func=%s sz=%zu lit=%zu box=%d fwd=%d\n",
           __func__, sizeof(__func__), sizeof("hello"), *box,
           g_fwd_arr[0] + g_fwd_arr[3]);
    free(box);
}

/* 12. Forward-declared const struct tag completion (SQLite pattern) */
struct FwdHolder {
    const struct FwdOps *ops;
};
struct FwdOps {
    int (*fn)(int);
};
static int fwd_double(int x) { return x * 2; }
static const struct FwdOps g_fwd_ops = {fwd_double};

/* 13. Static compound literal + ((void*)&((char*)0)[X]) + brace elision */
typedef struct { int a; int b; } Pair2;
static Pair2 *g_clit_ptr = &(Pair2){11, 22};
static void *g_int_ptr_tbl[3] = {
    ((void *)&((char *)0)[0]),
    ((void *)&((char *)0)[1]),
    ((void *)&((char *)0)[7])
};
typedef struct { long c[3]; int tag; } FlatRow;
static const FlatRow g_flat_rows[] = { 10, 20, 30, 1, 40, 50, 60, 2 };

/* 14. C11 6.5.15p6 ternary `cond ? 0 : ptr`, goto-into-block, float += double,
 *     tail-recursion elimination, and small constant-trip unrolled loop */
static void *maybe_ptr(int flag, void *p) {
    return flag <= 0 ? 0 : p;
}

static long rec_fib_acc(long n) {
    if (n <= 1) { return n; }
    return rec_fib_acc(n - 1) + rec_fib_acc(n - 2);
}

static uint32_t unroll_crc_byte(uint32_t crc, uint8_t byte) {
    crc ^= (uint32_t)byte;
    for (int b = 0; b < 8; b++) {
        crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
    }
    return crc;
}

static int test_goto_into_block(int x) {
    goto enter_inner;
    {
        int local_v;
    enter_inner:
        local_v = x * 3 + 7;
        return local_v;
    }
}

int main(void) {
    /* Duff */
    uint32_t arr[11] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    printf("duff: %u %u %u %u\n",
           duff_sum(arr, 1u), duff_sum(arr, 4u), duff_sum(arr, 7u), duff_sum(arr, 11u));

    /* qsort callback */
    int32_t qs[8] = {42, -7, 100, 0, 19, -99, 5, 19};
    qsort(qs, 8u, sizeof(qs[0]), cmp_i32_desc);
    printf("qsort:");
    for (int i = 0; i < 8; i++) { printf(" %d", qs[i]); }
    printf("\n");

    /* Matrix */
    int mat[3][4] = {{1, 2, 3, 4}, {5, 6, 7, 8}, {9, 10, 11, 12}};
    printf("mat=%d\n", sum_matrix(mat, 3));

    /* Integer promotions */
    uint8_t u8 = 200u;
    int8_t s8 = -50;
    int promo = (u8 + s8) * ((uint16_t)65535u > 0 ? 2 : 3);
    int64_t div_s = -1000000000007LL / 97LL;
    int64_t mod_s = -1000000000007LL % 97LL;
    uint64_t div_u = 0xf000000000000005ULL / 13ULL;
    uint64_t mod_u = 0xf000000000000005ULL % 13ULL;
    printf("promo=%d divs=%lld mods=%lld divu=%llu modu=%llu\n",
           promo, (long long)div_s, (long long)mod_s,
           (unsigned long long)div_u, (unsigned long long)mod_u);

    /* Bitfields + designated init + compound literal */
    PackedRec pr = {.s5 = -13, .u7 = 99u, .s4 = -6, .lo = 0x1234u, .hi = 0xabcdu};
    PackedRec pr2 = (PackedRec){.s5 = 15, .u7 = 127u, .s4 = 7, .full = 0xdeadbeefu};
    printf("bf: %d %u %d %x | %d %u %d %x %x\n",
           pr.s5, pr.u7, pr.s4, pr.full,
           pr2.s5, pr2.u7, pr2.s4, pr2.lo, pr2.hi);

    /* _Generic */
    int gi = 0; unsigned gu = 0u; long long gll = 0; double gd = 0.0; char gc = 0;
    printf("generic: %d %d %d %d %d\n",
           TYPE_TAG(gi), TYPE_TAG(gu), TYPE_TAG(gll), TYPE_TAG(gd), TYPE_TAG(gc));

    /* Float conversions */
    test_float_conv();

    /* Function pointer dispatch */
    static const BinOp ops[4] = {op_add, op_sub, op_mul, op_xor};
    int acc = 17;
    for (int i = 0; i < 12; i++) {
        acc = ops[i & 3](acc, i * 5 - 3);
    }
    printf("fnptr=%d\n", acc);

    /* Address-taken params, spilled PHI copies, __func__, #pragma pack */
    printf("params=%ld\n", test_addr_taken_params(1, 2, 3, 4));
    printf("phi=%d\n", test_spilled_phi_copies("0x7fffffff_928_1234"));
    test_func_and_scope();

    /* SQLite / c-testsuite / O2 regression suite */
    struct FwdHolder fh = {&g_fwd_ops};
    int dummy_target = 99;
    void *mp = maybe_ptr(1, &dummy_target);
    float fa = 12.34f;
    fa += 56.78;
    printf("reg: fwd=%d clit=%d,%d ptr=%ld flat=%ld,%d tern=%d fp=%.6f goto=%d fib=%ld crc=%08x\n",
           fh.ops->fn(21), g_clit_ptr->a, g_clit_ptr->b,
           (long)((char *)g_int_ptr_tbl[2] - (char *)g_int_ptr_tbl[0]),
           g_flat_rows[1].c[2], g_flat_rows[1].tag,
           *(int *)mp, (double)fa, test_goto_into_block(10),
           rec_fib_acc(15), unroll_crc_byte(0xffffffffu, 0x5au));
    return 0;
}
