#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* Regression #1 (QuickJS): 16-byte struct return inside a function with dynamic alloca().
 * Previously ARM64 arm64_abi.c stored ABI_STRUCT_REGS call results into [SP + scratch16_off]
 * instead of [fp_base + scratch16_off], clobbering local_buf[0] after alloca()! */
typedef union {
    int32_t i32;
    double f64;
    void *ptr;
} ValU;

typedef struct {
    ValU u;
    int64_t tag;
} BoxVal;

static BoxVal mk_box(int32_t v, int64_t tag) {
    BoxVal b;
    b.u.i32 = v;
    b.tag = tag;
    return b;
}

/* Regression #2 (QuickJS): identity cast on struct/union type `(BoxVal)v`. */
static BoxVal dup_box(const BoxVal v) {
    return (BoxVal)v;
}

static int64_t test_alloca_struct_ret(int n, int32_t a, int32_t b) {
    BoxVal *buf = (BoxVal *)__builtin_alloca((size_t)n * sizeof(BoxVal));
    BoxVal *sp = buf;
    *sp++ = dup_box(mk_box(a, 101));
    *sp++ = mk_box(b, 202);
    BoxVal op1 = sp[-2];
    BoxVal op2 = sp[-1];
    return (int64_t)op1.u.i32 * 1000 + (int64_t)op2.u.i32 + op1.tag + op2.tag;
}

/* Regression #3 (libuv): '$' allowed in C identifiers (e.g. Darwin close$NOCANCEL). */
static int helper$with$dollar(int x) {
    int local$val = x * 3 + 1;
    return local$val;
}

/* Regression #4 (libuv): static const int N used as fixed local array dimension. */
static int test_static_const_array_dim(int seed) {
    static const int N = 12;
    int arr[N];
    int sum = 0;
    for (int i = 0; i < N; i++) {
        arr[i] = seed + i * 2;
        sum += arr[i];
    }
    return sum + (int)(sizeof(arr) / sizeof(arr[0]));
}

/* Regression #5 (zstd): ARM64/x86 prefetch inline asm hint accepted cleanly. */
static int test_prefetch_hint(const int *p) {
#if defined(__aarch64__) && !defined(_MSC_VER)
    __asm__ __volatile__("prfm pldl1keep, %0" : : "Q"(*p));
    __asm__ __volatile__("prfm pldl2keep, %0" : : "Q"(*p));
#endif
    return *p;
}

int main(void) {
    int64_t r1 = test_alloca_struct_ret(2, 41, 10);
    int64_t r2 = test_alloca_struct_ret(4, 7, 99);
    int r3 = helper$with$dollar(13);
    int r4 = test_static_const_array_dim(5);
    int val = 77;
    int r5 = test_prefetch_hint(&val);
    printf("r1=%lld r2=%lld r3=%d r4=%d r5=%d\n",
           (long long)r1, (long long)r2, r3, r4, r5);
    return (r1 == 41313 && r2 == 7402 && r3 == 40 && r4 == 204 && r5 == 77) ? 0 : 1;
}
