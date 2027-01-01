#if defined(__APPLE__) || defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#endif

#include "zeus.h"
#ifdef BENCH_HAS_LIBTCC
#include "libtcc.h"
#endif

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static double now_us(void) {
#if defined(__APPLE__) || defined(__linux__)
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
#else
    return 0.0;
#endif
}

static const char *k_small_src =
    "int compute(int n) {\n"
    "    int s = 0;\n"
    "    for (int i = 1; i <= n; i++) s += i * i;\n"
    "    return s;\n"
    "}\n";

static const char *k_med_src =
    "static int mix(int a, int b) { return (a * 31) ^ (b + 17); }\n"
    "int fib(int n) { return n <= 1 ? n : fib(n - 1) + fib(n - 2); }\n"
    "int bench_fn(int n) {\n"
    "    int arr[32];\n"
    "    for (int i = 0; i < 32; i++) arr[i] = mix(i, n);\n"
    "    int acc = 0;\n"
    "    for (int i = 0; i < 32; i++) acc += arr[i];\n"
    "    return acc + fib(12);\n"
    "}\n";

static void bench_one(const char *label, const char *src, const char *fn_name,
                      ZeusOptLevel opt, int iters) {
    size_t slen = strlen(src);
    /* Warmup */
    for (int w = 0; w < 5; w++) {
        ZeusContext *ctx = zeus_new();
        (void)zeus_set_opt_level(ctx, opt);
        (void)zeus_compile_string(ctx, "jit.c", src, slen);
        (void)zeus_jit_finalize(ctx);
        zeus_free(ctx);
    }

    double t0 = now_us();
    int check_sum = 0;
    for (int i = 0; i < iters; i++) {
        ZeusContext *ctx = zeus_new();
        (void)zeus_set_opt_level(ctx, opt);
        if (zeus_compile_string(ctx, "jit.c", src, slen) != ZEUS_OK ||
            zeus_jit_finalize(ctx) != ZEUS_OK) {
            fprintf(stderr, "JIT bench compile failed on %s\n", label);
            zeus_free(ctx);
            return;
        }
        void *sym = zeus_jit_get_symbol(ctx, fn_name);
        typedef int (*Fn)(int);
        Fn fn = NULL;
        uintptr_t addr = (uintptr_t)sym;
        memcpy(&fn, &addr, sizeof(fn));
        check_sum += fn(20);
        zeus_free(ctx);
    }
    double avg_us = (now_us() - t0) / (double)iters;
    printf("  %-26s : %7.1f us/call (%.3f ms) [check=%d]\n",
           label, avg_us, avg_us / 1000.0, check_sum);
}

#ifdef BENCH_HAS_LIBTCC
static void bench_one_tcc(const char *label, const char *src, const char *fn_name,
                          const char *tcc_lib_dir, int iters) {
    /* Warmup */
    for (int w = 0; w < 5; w++) {
        TCCState *s = tcc_new();
        if (tcc_lib_dir != NULL) { tcc_set_lib_path(s, tcc_lib_dir); }
        (void)tcc_set_output_type(s, TCC_OUTPUT_MEMORY);
        (void)tcc_compile_string(s, src);
        (void)tcc_relocate(s);
        tcc_delete(s);
    }

    double t0 = now_us();
    int check_sum = 0;
    for (int i = 0; i < iters; i++) {
        TCCState *s = tcc_new();
        if (tcc_lib_dir != NULL) { tcc_set_lib_path(s, tcc_lib_dir); }
        if (tcc_set_output_type(s, TCC_OUTPUT_MEMORY) < 0 ||
            tcc_compile_string(s, src) < 0 ||
            tcc_relocate(s) < 0) {
            fprintf(stderr, "mtcc/libtcc JIT bench failed on %s\n", label);
            tcc_delete(s);
            return;
        }
        void *sym = tcc_get_symbol(s, fn_name);
        typedef int (*Fn)(int);
        Fn fn = NULL;
        uintptr_t addr = (uintptr_t)sym;
        memcpy(&fn, &addr, sizeof(fn));
        check_sum += fn(20);
        tcc_delete(s);
    }
    double avg_us = (now_us() - t0) / (double)iters;
    printf("  %-26s : %7.1f us/call (%.3f ms) [check=%d]\n",
           label, avg_us, avg_us / 1000.0, check_sum);
}
#endif

static void bench_one_interp(const char *label, const char *src, const char *fn_name,
                             ZeusOptLevel opt, int iters) {
    size_t slen = strlen(src);
    for (int w = 0; w < 5; w++) {
        ZeusContext *ctx = zeus_new();
        (void)zeus_set_opt_level(ctx, opt);
        (void)zeus_add_string(ctx, "interp.c", src, slen);
        (void)zeus_interp_finalize(ctx);
        zeus_free(ctx);
    }

    double t0 = now_us();
    int check_sum = 0;
    for (int i = 0; i < iters; i++) {
        ZeusContext *ctx = zeus_new();
        (void)zeus_set_opt_level(ctx, opt);
        if (zeus_add_string(ctx, "interp.c", src, slen) != ZEUS_OK ||
            zeus_interp_finalize(ctx) != ZEUS_OK) {
            fprintf(stderr, "Interp bench compile failed on %s\n", label);
            zeus_free(ctx);
            return;
        }
        ZeusVal a = zeus_val_i64(20);
        ZeusVal r = zeus_val_void();
        if (zeus_interp_call(ctx, fn_name, &a, 1u, &r) == ZEUS_OK) {
            check_sum += (int)r.i64;
        }
        zeus_free(ctx);
    }
    double avg_us = (now_us() - t0) / (double)iters;
    printf("  %-26s : %7.1f us/call (%.3f ms) [check=%d]\n",
           label, avg_us, avg_us / 1000.0, check_sum);
}

static void bench_interp_throughput(void) {
    const char *src =
        "long long sum_loop(long long n) {\n"
        "    long long s = 0;\n"
        "    for (long long i = 1; i <= n; i++) s += (i * 3) ^ (i >> 1);\n"
        "    return s;\n"
        "}\n";
    ZeusContext *ctx = zeus_new();
    (void)zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    if (zeus_add_string(ctx, "tp.c", src, strlen(src)) != ZEUS_OK ||
        zeus_interp_finalize(ctx) != ZEUS_OK) {
        zeus_free(ctx);
        return;
    }
    ZeusVal a = zeus_val_i64(500000);
    ZeusVal r = zeus_val_void();
    /* Warmup */
    (void)zeus_interp_call(ctx, "sum_loop", &a, 1u, &r);
    uint64_t s0 = zeus_interp_get_steps_executed(ctx);
    double t0 = now_us();
    (void)zeus_interp_call(ctx, "sum_loop", &a, 1u, &r);
    double dt_s = (now_us() - t0) / 1e6;
    uint64_t steps = zeus_interp_get_steps_executed(ctx) - s0;
    double msteps = (dt_s > 0.0) ? ((double)steps / 1e6 / dt_s) : 0.0;
    printf("  %-26s : %7.2f ms  (%6.1f M bytecode ops/s, steps=%llu, sum=%lld)\n",
           "sum_loop(500k) -O2", dt_s * 1000.0, msteps,
           (unsigned long long)steps, (long long)r.i64);
    zeus_free(ctx);
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    printf("=== In-Process JIT Compile+Link+Run+Free Latency (us, lower is better) ===\n");
    bench_one("small_loop (zeus -O0)", k_small_src, "compute", ZEUS_OPT_O0, 200);
    bench_one("small_loop (zeus -O2)", k_small_src, "compute", ZEUS_OPT_O2, 200);
#ifdef BENCH_HAS_LIBTCC
    const char *tcc_dir = (argc > 1) ? argv[1] : NULL;
    bench_one_tcc("small_loop (mtcc/libtcc)", k_small_src, "compute", tcc_dir, 200);
#endif
    bench_one("med_kernel (zeus -O0)", k_med_src, "bench_fn", ZEUS_OPT_O0, 200);
    bench_one("med_kernel (zeus -O2)", k_med_src, "bench_fn", ZEUS_OPT_O2, 200);
#ifdef BENCH_HAS_LIBTCC
    bench_one_tcc("med_kernel (mtcc/libtcc)", k_med_src, "bench_fn", tcc_dir, 200);
#endif
    printf("\n=== iOS-Safe Bytecode Interpreter (zeus_interp, Zero MAP_JIT) Latency & Throughput ===\n");
    bench_one_interp("small_loop (interp -O0)", k_small_src, "compute", ZEUS_OPT_O0, 200);
    bench_one_interp("small_loop (interp -O2)", k_small_src, "compute", ZEUS_OPT_O2, 200);
    bench_one_interp("med_kernel (interp -O0)", k_med_src, "bench_fn", ZEUS_OPT_O0, 200);
    bench_one_interp("med_kernel (interp -O2)", k_med_src, "bench_fn", ZEUS_OPT_O2, 200);
    bench_interp_throughput();
    return 0;
}
