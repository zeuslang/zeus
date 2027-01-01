#include "core/diag.h"
#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;

#define TEST_ASSERT(cond)                                                                     \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            exit(1);                                                                          \
        }                                                                                     \
    } while (0)

#define RUN_TEST(fn)                                                                          \
    do {                                                                                      \
        fn();                                                                                 \
        g_tests_run++;                                                                        \
    } while (0)

static void print_diag_cb(const ZeusDiag *diag, void *userdata) {
    (void)userdata;
    zeus_diag_print(diag, stderr);
}

static void *compile_and_lookup(ZeusContext **out_ctx, const char *src, const char *sym_name) {
    ZeusContext *ctx = zeus_new();
    TEST_ASSERT(ctx != NULL);
    zeus_set_diag_cb(ctx, print_diag_cb, NULL);
    ZeusStatus st = zeus_compile_string(ctx, "jit_test.c", src, strlen(src));
    TEST_ASSERT(st == ZEUS_OK);
    st = zeus_jit_finalize(ctx);
    TEST_ASSERT(st == ZEUS_OK);
    void *sym = zeus_jit_get_symbol(ctx, sym_name);
    TEST_ASSERT(sym != NULL);
    *out_ctx = ctx;
    return sym;
}

static void test_jit_arithmetic_and_bitwise(void) {
    const char *src =
        "int arith(int a, int b) {\n"
        "  int sum = a + b * 3 - (a / 2);\n"
        "  int rem = (-17) % 5;\n"
        "  int bits = ((a & 0xff) | 0x10) ^ (b << 2);\n"
        "  return sum + rem + (bits >> 1) + (~0) + (!0) + (!5);\n"
        "}\n"
        "unsigned int udiv_test(unsigned int x, unsigned int y) {\n"
        "  return (x / y) + (x % y);\n"
        "}\n";

    ZeusContext *ctx = NULL;
    void *p_arith = compile_and_lookup(&ctx, src, "arith");
    void *p_udiv = zeus_jit_get_symbol(ctx, "udiv_test");
    TEST_ASSERT(p_udiv != NULL);

    typedef int (*ArithFn)(int, int);
    typedef unsigned int (*UdivFn)(unsigned int, unsigned int);
    ArithFn arith_fn = NULL;
    UdivFn udiv_fn = NULL;
    uintptr_t a1 = (uintptr_t)p_arith;
    uintptr_t a2 = (uintptr_t)p_udiv;
    memcpy(&arith_fn, &a1, sizeof(arith_fn));
    memcpy(&udiv_fn, &a2, sizeof(udiv_fn));

    int a = 23, b = 7;
    int expected = (a + b * 3 - (a / 2)) + ((-17) % 5) +
                   ((((a & 0xff) | 0x10) ^ (b << 2)) >> 1) + (~0) + (!0) + (!5);
    TEST_ASSERT(arith_fn(a, b) == expected);

    unsigned int ux = 0xffffffffu, uy = 10u;
    TEST_ASSERT(udiv_fn(ux, uy) == (ux / uy) + (ux % uy));

    zeus_free(ctx);
}

static void test_jit_control_flow_and_short_circuit(void) {
    const char *src =
        "int loops_and_sc(int n) {\n"
        "  int acc = 0;\n"
        "  for (int i = 0; i < n; i++) {\n"
        "    if (i == 3) continue;\n"
        "    if (i == 8) break;\n"
        "    acc += i;\n"
        "  }\n"
        "  int w = 0;\n"
        "  while (w < 4) { w++; acc += w; }\n"
        "  int d = 0;\n"
        "  do { d++; } while (d < 3);\n"
        "  int side = 0;\n"
        "  if (0 && (++side)) { acc += 1000; }\n"
        "  if (1 || (++side)) { acc += 1; }\n"
        "  int t = (side == 0) ? 10 : -999;\n"
        "  return acc + d + t;\n"
        "}\n";

    ZeusContext *ctx = NULL;
    void *p = compile_and_lookup(&ctx, src, "loops_and_sc");
    typedef int (*Fn)(int);
    Fn fn = NULL;
    uintptr_t addr = (uintptr_t)p;
    memcpy(&fn, &addr, sizeof(fn));

    /* for: 0+1+2+4+5+6+7 = 25; while: +1+2+3+4 = 35; if(1||..): +1 = 36; d=3, t=10 => 49 */
    TEST_ASSERT(fn(20) == 49);
    zeus_free(ctx);
}

static void test_jit_recursion_and_10_args(void) {
    const char *src =
        "int fib(int n) {\n"
        "  if (n <= 1) return n;\n"
        "  return fib(n - 1) + fib(n - 2);\n"
        "}\n"
        "int sum10(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j) {\n"
        "  return a + b + c + d + e + f + g + h + i + j;\n"
        "}\n"
        "int call_sum10(int base) {\n"
        "  return sum10(base+1, base+2, base+3, base+4, base+5,\n"
        "               base+6, base+7, base+8, base+9, base+10);\n"
        "}\n";

    ZeusContext *ctx = NULL;
    void *p_fib = compile_and_lookup(&ctx, src, "fib");
    void *p_call10 = zeus_jit_get_symbol(ctx, "call_sum10");
    TEST_ASSERT(p_call10 != NULL);

    typedef int (*Fn1)(int);
    Fn1 fib_fn = NULL, call10_fn = NULL;
    uintptr_t a1 = (uintptr_t)p_fib;
    uintptr_t a2 = (uintptr_t)p_call10;
    memcpy(&fib_fn, &a1, sizeof(fib_fn));
    memcpy(&call10_fn, &a2, sizeof(call10_fn));

    TEST_ASSERT(fib_fn(0) == 0);
    TEST_ASSERT(fib_fn(1) == 1);
    TEST_ASSERT(fib_fn(10) == 55);
    TEST_ASSERT(fib_fn(25) == 75025);
    TEST_ASSERT(call10_fn(0) == 55);
    TEST_ASSERT(call10_fn(10) == 155);

    zeus_free(ctx);
}

static void test_jit_pointers_and_arrays(void) {
    const char *src =
        "long sum_and_mutate(int *arr, int n) {\n"
        "  long total = 0;\n"
        "  int *p = arr;\n"
        "  for (int i = 0; i < n; i++) {\n"
        "    total += *p;\n"
        "    (*p) *= 2;\n"
        "    p++;\n"
        "  }\n"
        "  long span = p - arr;\n"
        "  return total + span + (long)sizeof(int) + (long)sizeof(void *);\n"
        "}\n";

    ZeusContext *ctx = NULL;
    void *p = compile_and_lookup(&ctx, src, "sum_and_mutate");
    typedef long (*Fn)(int *, int);
    Fn fn = NULL;
    uintptr_t addr = (uintptr_t)p;
    memcpy(&fn, &addr, sizeof(fn));

    int data[5] = {10, 20, 30, 40, 50};
    long res = fn(data, 5);
    /* total=150, span=5, sizeof(int)=4, sizeof(void*)=8 => 167 */
    TEST_ASSERT(res == 167L);
    TEST_ASSERT(data[0] == 20 && data[4] == 100);

    zeus_free(ctx);
}

static int g_host_accum = 0;

static int host_callback(int x, int y) {
    g_host_accum += x * y;
    return g_host_accum;
}

static void test_jit_host_callback_and_libc_varargs(void) {
    const char *src =
        "extern int host_cb(int x, int y);\n"
        "extern int snprintf(char *buf, unsigned long cap, const char *fmt, ...);\n"
        "extern unsigned long strlen(const char *s);\n"
        "int run_demo(char *out_buf, unsigned long cap, int n) {\n"
        "  int v = host_cb(n, 7);\n"
        "  snprintf(out_buf, cap, \"v=%d msg=%s hex=%x\", v, \"hello_zeus\", 0x2a);\n"
        "  return (int)strlen(out_buf);\n"
        "}\n";

    g_host_accum = 100;
    ZeusContext *ctx = zeus_new();
    TEST_ASSERT(ctx != NULL);
    zeus_set_diag_cb(ctx, print_diag_cb, NULL);

    uintptr_t cb_addr = 0u;
    int (*cb_ptr)(int, int) = host_callback;
    memcpy(&cb_addr, &cb_ptr, sizeof(cb_addr));
    TEST_ASSERT(zeus_add_symbol(ctx, "host_cb", (void *)cb_addr) == ZEUS_OK);

    TEST_ASSERT(zeus_compile_string(ctx, "host_demo.c", src, strlen(src)) == ZEUS_OK);
    TEST_ASSERT(zeus_jit_finalize(ctx) == ZEUS_OK);

    void *p = zeus_jit_get_symbol(ctx, "run_demo");
    TEST_ASSERT(p != NULL);
    typedef int (*DemoFn)(char *, unsigned long, int);
    DemoFn fn = NULL;
    uintptr_t fn_addr = (uintptr_t)p;
    memcpy(&fn, &fn_addr, sizeof(fn));

    char buf[128];
    memset(buf, 0, sizeof(buf));
    int len = fn(buf, sizeof(buf), 6);
    /* 100 + 6*7 = 142 */
    TEST_ASSERT(g_host_accum == 142);
    TEST_ASSERT(strcmp(buf, "v=142 msg=hello_zeus hex=2a") == 0);
    TEST_ASSERT(len == (int)strlen("v=142 msg=hello_zeus hex=2a"));

    zeus_free(ctx);
}

static void test_jit_error_recovery_and_isolation(void) {
    /* Context 1: syntax error must fail cleanly without aborting */
    ZeusContext *bad = zeus_new();
    TEST_ASSERT(bad != NULL);
    const char *bad_src = "int broken( { return ;;; }";
    TEST_ASSERT(zeus_compile_string(bad, "bad.c", bad_src, strlen(bad_src)) == ZEUS_ERR_COMPILE);
    TEST_ASSERT(zeus_error_count(bad) > 0u);
    zeus_free(bad);

    /* Context 2: undefined symbol must fail cleanly at JIT finalize */
    ZeusContext *undef = zeus_new();
    TEST_ASSERT(undef != NULL);
    const char *undef_src =
        "extern int definitely_nonexistent_zeus_sym_xyz(void);\n"
        "int f(void) { return definitely_nonexistent_zeus_sym_xyz(); }\n";
    TEST_ASSERT(zeus_compile_string(undef, "undef.c", undef_src, strlen(undef_src)) == ZEUS_OK);
    TEST_ASSERT(zeus_jit_finalize(undef) == ZEUS_ERR_JIT);
    TEST_ASSERT(zeus_error_count(undef) > 0u);
    zeus_free(undef);

    /* Two live independent JIT contexts coexisting cleanly */
    ZeusContext *c1 = NULL;
    ZeusContext *c2 = NULL;
    void *p1 = compile_and_lookup(&c1, "int f(int x) { return x + 10; }", "f");
    void *p2 = compile_and_lookup(&c2, "int f(int x) { return x * 10; }", "f");
    typedef int (*Fn)(int);
    Fn f1 = NULL, f2 = NULL;
    uintptr_t a1 = (uintptr_t)p1, a2 = (uintptr_t)p2;
    memcpy(&f1, &a1, sizeof(f1));
    memcpy(&f2, &a2, sizeof(f2));
    TEST_ASSERT(f1(5) == 15);
    TEST_ASSERT(f2(5) == 50);
    zeus_free(c1);
    /* Context 2 still executes cleanly after context 1 is unmapped */
    TEST_ASSERT(f2(7) == 70);
    zeus_free(c2);
}

int main(void) {
    RUN_TEST(test_jit_arithmetic_and_bitwise);
    RUN_TEST(test_jit_control_flow_and_short_circuit);
    RUN_TEST(test_jit_recursion_and_10_args);
    RUN_TEST(test_jit_pointers_and_arrays);
    RUN_TEST(test_jit_host_callback_and_libc_varargs);
    RUN_TEST(test_jit_error_recovery_and_isolation);

    printf("test_jit_m1: %d/%d JIT tests passed!\n", g_tests_run, g_tests_run);
    return 0;
}
