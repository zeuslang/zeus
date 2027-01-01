#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __wasm__
/* Host import provided by test harness (Node.js & wasmtime) */
extern void print_i64(int64_t v);
#else
#include <stdio.h>
static void print_i64(int64_t v) { printf("%lld\n", (long long)v); }
#endif

/* 1. Globals, .rodata strings, .bss, and pointer initializers */
static const char g_msg[] = "ZEUS_WASM32_OK!";
int g_arr[6] = { 10, 20, 30, 40, 50, 60 };
int *g_ptr = &g_arr[3];
int g_bss[8];

/* 2. Function pointers (call_indirect table) */
typedef int (*BinOp)(int, int);
static int op_add(int a, int b) { return a + b; }
static int op_mul(int a, int b) { return a * b; }
static int op_sub(int a, int b) { return a - b; }
BinOp g_ops[3] = { op_add, op_mul, op_sub };

/* 3. Structs, unions, bitfields, pass/return by value */
typedef struct Vec3 {
    double x, y, z;
} Vec3;

static Vec3 vec_add(Vec3 a, Vec3 b) {
    Vec3 r;
    r.x = a.x + b.x;
    r.y = a.y + b.y;
    r.z = a.z + b.z;
    return r;
}

typedef struct Bits {
    unsigned a : 5;
    int b : 6;
    unsigned c : 10;
} Bits;

/* 4. Recursion + loops + switch fallthrough + Duff's device + goto */
static int fib(int n) {
    if (n <= 1) { return n; }
    return fib(n - 1) + fib(n - 2);
}

static int duff_sum(const int *src, int n) {
    int sum = 0;
    int loops = (n + 3) / 4;
    switch (n & 3) {
        case 0: do { sum += *src++;
        case 3:      sum += *src++;
        case 2:      sum += *src++;
        case 1:      sum += *src++;
                } while (--loops > 0);
    }
    return sum;
}

static int goto_torture(int x) {
    int acc = 0;
    if (x > 5) { goto mid; }
start:
    acc += x * 3;
    if (acc > 40) { goto done; }
mid:
    x += 2;
    acc += x;
    if (x < 12) { goto start; }
done:
    return acc;
}

/* 5. Variadic functions on WASM32 */
static int64_t va_mix(int n, ...) {
    va_list ap, cp;
    va_start(ap, n);
    va_copy(cp, ap);
    int64_t total = 0;
    for (int i = 0; i < n; i++) {
        int a = va_arg(ap, int);
        double d = va_arg(ap, double);
        total += (int64_t)a + (int64_t)(d * 10.0);
    }
    int first_again = va_arg(cp, int);
    va_end(cp);
    va_end(ap);
    return total + first_again;
}

/* 6. Quicksort with function-pointer comparator */
static void my_sort(int *a, int n, int (*cmp)(int, int)) {
    for (int i = 1; i < n; i++) {
        int key = a[i];
        int j = i - 1;
        while (j >= 0 && cmp(a[j], key) > 0) {
            a[j + 1] = a[j];
            j--;
        }
        a[j + 1] = key;
    }
}

static int cmp_desc(int a, int b) { return b - a; }

/* 7. Bit ops & IEEE-754 float/double */
static uint64_t hash_mix(uint64_t x) {
    uint32_t lo = (uint32_t)x;
    uint32_t b32 = __builtin_bswap32(lo);
    int pc = __builtin_popcount(lo) + __builtin_clz(lo | 1u) + __builtin_ctz(lo | 1u);
    uint64_t b64 = __builtin_bswap64(x);
    return (b64 ^ ((uint64_t)b32 << 13)) + (uint64_t)pc;
}

int run_all(void) {
    /* 1. Globals & strings */
    int64_t ssum = 0;
    for (size_t i = 0; g_msg[i] != '\0'; i++) {
        ssum = ssum * 31 + (unsigned char)g_msg[i];
    }
    g_bss[5] = *g_ptr + g_arr[1];
    print_i64(ssum);
    print_i64(g_bss[5]);

    /* 2. Function pointers */
    int fp_res = g_ops[0](10, 5) + g_ops[1](6, 7) + g_ops[2](100, 33);
    print_i64(fp_res);

    /* 3. Aggregates & bitfields */
    Vec3 v1 = { 1.5, 2.25, -3.5 };
    Vec3 v2 = { 4.5, -0.25, 10.5 };
    Vec3 v3 = vec_add(v1, v2);
    print_i64((int64_t)(v3.x * 100.0 + v3.y * 10.0 + v3.z));

    Bits bf;
    bf.a = 29u;
    bf.b = -13;
    bf.c = 777u;
    print_i64((int64_t)bf.a * 10000 + (int64_t)bf.b * 100 + (int64_t)bf.c);

    /* 4. Control flow */
    print_i64(fib(16));
    print_i64(duff_sum(g_arr, 6));
    print_i64(goto_torture(3) * 1000 + goto_torture(8));

    /* 5. Varargs */
    print_i64(va_mix(3, 10, 1.5, 20, 2.5, 30, 3.5));

    /* 6. Sorting via indirect call */
    int nums[7] = { 3, 99, -5, 42, 0, 17, 42 };
    my_sort(nums, 7, cmp_desc);
    int64_t sort_hash = 0;
    for (int i = 0; i < 7; i++) { sort_hash = sort_hash * 131 + nums[i]; }
    print_i64(sort_hash);

    /* 7. 64-bit arithmetic, signed/unsigned division, bit builtins */
    int64_t sdiv = -100000000000LL / 7LL;
    uint64_t udiv = 18000000000000000000ULL / 13ULL;
    print_i64(sdiv);
    print_i64((int64_t)(udiv & 0x7fffffffffffffffULL));
    print_i64((int64_t)(hash_mix(0x123456789abcdef0ULL) & 0x7fffffffffffffffULL));

    /* 8. Narrow signed/unsigned wrap */
    volatile signed char sc = -100;
    volatile unsigned char uc = 200u;
    volatile short sh = -12345;
    print_i64((int64_t)(sc / 3) * 100000 + (int64_t)(uc / 3u) * 1000 + (int64_t)(sh >> 3));

    return 42;
}

int main(void) {
    int rc = run_all();
    print_i64(rc);
    return 0;
}
