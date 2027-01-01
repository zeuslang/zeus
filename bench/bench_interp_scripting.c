/*
 * bench/bench_interp_scripting.c — Lua-Style Sandboxed Scripting Benchmark for zeus_interp
 *
 * Measures:
 *   1. Cold compile + finalize + run + free (plain C and Safe C + ZEUS_SANDBOX_STRICT)
 *   2. Warm bare scalar call add(a, b) (ns/call)
 *   3. Warm zero-marshalling policy hook on_permission(const Req *) (ns/call)
 *   4. 10M-iteration numeric & byte-scanning loop (ms & M ops/sec)
 *   5. Live memory footprint of 10 simultaneous sandboxed plugin ZeusContexts (KiB)
 */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#elif defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#endif

#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__APPLE__)
#include <mach/mach.h>
#elif defined(__linux__)
#include <unistd.h>
#endif

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static size_t current_rss_bytes(void) {
#if defined(__APPLE__)
    struct mach_task_basic_info info;
    mach_msg_type_number_t cnt = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                  (task_info_t)&info, &cnt) == KERN_SUCCESS) {
        return (size_t)info.resident_size;
    }
    return 0u;
#elif defined(__linux__)
    FILE *fp = fopen("/proc/self/statm", "r");
    if (fp != NULL) {
        unsigned long sz = 0, res = 0;
        int got = fscanf(fp, "%lu %lu", &sz, &res);
        fclose(fp);
        if (got == 2) {
            return (size_t)res * (size_t)sysconf(_SC_PAGESIZE);
        }
    }
    return 0u;
#else
    return 0u;
#endif
}

typedef struct BenchPermReq {
    const char *tool;
    const char *command;
    int32_t risk;
    int32_t is_write;
} BenchPermReq;

static ZeusStatus bench_str_has(ZeusContext *ctx, void *ud,
                               const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    (void)ud;
    const char *h = NULL, *n = NULL;
    size_t hl = 0u, nl = 0u;
    if (argc < 2u ||
        !zeus_interp_read_cstr(ctx, args[0].ptr, 1024u, &h, &hl) ||
        !zeus_interp_read_cstr(ctx, args[1].ptr, 128u, &n, &nl)) {
        *out_ret = zeus_val_i64(0);
        return ZEUS_OK;
    }
    *out_ret = zeus_val_i64(strstr(h, n) != NULL ? 1 : 0);
    return ZEUS_OK;
}

static void bench_cold(const char *label, bool safec, ZeusOptLevel opt, int iters) {
    const char *src =
        "int add_loop(int n) {\n"
        "    int s = 0;\n"
        "    for (int i = 1; i <= n; i++) s += i;\n"
        "    return s;\n"
        "}\n";
    size_t len = strlen(src);
    int64_t check = 0;
    double t0 = now_ns();
    for (int i = 0; i < iters; i++) {
        ZeusContext *ctx = zeus_new();
        (void)zeus_set_opt_level(ctx, opt);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        if (safec) {
            zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_FORBID_UNSAFE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        }
        zeus_interp_set_stack_limit(ctx, 16u * 1024u);
        zeus_interp_set_reg_limit(ctx, 1024u);
        zeus_interp_set_call_depth_limit(ctx, 32u);
        zeus_interp_set_step_limit(ctx, 10000u);
        (void)zeus_add_string(ctx, "cold.c", src, len);
        if (zeus_interp_finalize(ctx) != ZEUS_OK) {
            char eb[512];
            zeus_format_diags(ctx, eb, sizeof(eb));
            fprintf(stderr, "FAIL %s: %s\n", label, eb);
            exit(1);
        }
        ZeusVal a = zeus_val_i64(10), rv = zeus_val_void();
        (void)zeus_interp_call(ctx, "add_loop", &a, 1u, &rv);
        check += rv.i64;
        zeus_free(ctx);
    }
    double us = (now_ns() - t0) / 1000.0 / (double)iters;
    printf("  %-42s : %7.2f us/iter  [check=%lld]\n", label, us, (long long)check);
}

int main(void) {
    printf("=== ZEUS Interpreter Scripting Benchmark (Lua 5.5 Drop-In Workload) ===\n");

    /* 1. Cold compile + finalize + run + free */
    bench_cold("1a. Cold plain C (-O0, STRICT)", false, ZEUS_OPT_O0, 500);
    bench_cold("1b. Cold plain C (-O2, STRICT)", false, ZEUS_OPT_O2, 500);
    bench_cold("1c. Cold Safe C  (-O0, STRICT)", true,  ZEUS_OPT_O0, 300);
    bench_cold("1d. Cold Safe C  (-O2, STRICT)", true,  ZEUS_OPT_O2, 300);

    /* 2. Warm bare scalar call add(a, b) */
    {
        const char *src = "long long add(long long a, long long b) { return a + b; }\n";
        ZeusContext *ctx = zeus_new();
        (void)zeus_set_opt_level(ctx, ZEUS_OPT_O2);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        zeus_interp_set_stack_limit(ctx, 16u * 1024u);
        zeus_interp_set_reg_limit(ctx, 1024u);
        (void)zeus_add_string(ctx, "add.c", src, strlen(src));
        if (zeus_interp_finalize(ctx) != ZEUS_OK) { return 1; }
        ZeusInterpFn fn = zeus_interp_get_fn(ctx, "add");
        ZeusVal args[2] = { zeus_val_i64(20), zeus_val_i64(22) };
        ZeusVal rv = zeus_val_void();
        for (int i = 0; i < 1000; i++) { (void)zeus_interp_call_fn(ctx, fn, args, 2u, &rv); }
        const int N = 500000;
        int64_t acc = 0;
        double t0 = now_ns();
        for (int i = 0; i < N; i++) {
            (void)zeus_interp_call_fn(ctx, fn, args, 2u, &rv);
            acc += rv.i64;
        }
        double ns = (now_ns() - t0) / (double)N;
        printf("  %-42s : %7.2f ns/call  [check=%lld]\n",
               "2. Warm bare scalar call add(a, b)", ns, (long long)acc);
        zeus_free(ctx);
    }

    /* 3. Warm zero-marshalling policy hook on_permission(const Req *) */
    {
        const char *api_h =
            "#include <stdint.h>\n"
            "typedef struct BenchPermReq {\n"
            "    const char *tool;\n"
            "    const char *command;\n"
            "    int32_t risk;\n"
            "    int32_t is_write;\n"
            "} BenchPermReq;\n"
            "extern int bench_str_has(const char *hay, const char *ndl);\n";
        const char *src =
            "#include <bench_api.h>\n"
            "int on_permission(const BenchPermReq *req) {\n"
            "    if (req->risk >= 8) return 2;\n"
            "    if (!req->is_write && req->risk <= 2) return 1;\n"
            "    if (bench_str_has(req->command, \"rm -rf\")) return 2;\n"
            "    return 0;\n"
            "}\n";
        ZeusContext *ctx = zeus_new();
        (void)zeus_set_opt_level(ctx, ZEUS_OPT_O2);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_FORBID_UNSAFE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_interp_set_stack_limit(ctx, 64u * 1024u);
        zeus_interp_set_reg_limit(ctx, 4096u);
        zeus_interp_set_call_depth_limit(ctx, 64u);
        (void)zeus_add_virtual_header(ctx, "bench_api.h", api_h, strlen(api_h));
        (void)zeus_interp_add_host_fn(ctx, "bench_str_has", bench_str_has, NULL);
        (void)zeus_add_string(ctx, "perm.c", src, strlen(src));
        if (zeus_interp_finalize(ctx) != ZEUS_OK) { return 1; }

        const char *t_bash = "Bash";
        const char *c_ok = "git status";
        BenchPermReq req = { t_bash, c_ok, 1, 0 };
        (void)zeus_interp_allow_host_region(ctx, t_bash, strlen(t_bash) + 1u, false);
        (void)zeus_interp_allow_host_region(ctx, c_ok, strlen(c_ok) + 1u, false);
        (void)zeus_interp_allow_host_region(ctx, &req, sizeof(req), false);

        ZeusInterpFn fn = zeus_interp_get_fn(ctx, "on_permission");
        ZeusVal a = zeus_val_ptr(&req), rv = zeus_val_void();
        for (int i = 0; i < 1000; i++) { (void)zeus_interp_call_fn(ctx, fn, &a, 1u, &rv); }
        const int N = 500000;
        int64_t acc = 0;
        double t0 = now_ns();
        for (int i = 0; i < N; i++) {
            (void)zeus_interp_call_fn(ctx, fn, &a, 1u, &rv);
            acc += rv.i64;
        }
        double ns = (now_ns() - t0) / (double)N;
        printf("  %-42s : %7.2f ns/call  [check=%lld]\n",
               "3. Warm Safe C policy hook (const Req *)", ns, (long long)acc);
        zeus_free(ctx);
    }

    /* 4. 10M-iteration numeric & byte-scanning loop */
    {
        const char *src =
            "#include <stdint.h>\n"
            "int64_t num_10m(void) {\n"
            "    int64_t s = 0;\n"
            "    for (int64_t i = 1; i <= 10000000; i++) {\n"
            "        s = (s + i) ^ (i >> 1);\n"
            "    }\n"
            "    return s;\n"
            "}\n"
            "int64_t scan_bytes(const unsigned char *buf, int64_t len, int64_t reps) {\n"
            "    int64_t cnt = 0;\n"
            "    for (int64_t r = 0; r < reps; r++) {\n"
            "        for (int64_t i = 0; i < len; i++) {\n"
            "            if (buf[i] == '{' || buf[i] == '}') cnt++;\n"
            "        }\n"
            "    }\n"
            "    return cnt;\n"
            "}\n";
        ZeusContext *ctx = zeus_new();
        (void)zeus_set_opt_level(ctx, ZEUS_OPT_O2);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        zeus_interp_set_stack_limit(ctx, 64u * 1024u);
        zeus_interp_set_reg_limit(ctx, 4096u);
        (void)zeus_add_string(ctx, "loop.c", src, strlen(src));
        if (zeus_interp_finalize(ctx) != ZEUS_OK) { return 1; }

        ZeusInterpFn fn_num = zeus_interp_get_fn(ctx, "num_10m");
        ZeusInterpFn fn_scan = zeus_interp_get_fn(ctx, "scan_bytes");
        ZeusVal rv = zeus_val_void();
        double best_num = 1e18;
        uint64_t steps_num = 0u;
        for (int r = 0; r < 3; r++) {
            zeus_interp_reset_steps(ctx);
            double t0 = now_ns();
            (void)zeus_interp_call_fn(ctx, fn_num, NULL, 0u, &rv);
            double ms = (now_ns() - t0) / 1e6;
            if (ms < best_num) {
                best_num = ms;
                steps_num = zeus_interp_get_steps_executed(ctx);
            }
        }
        double mops = ((double)steps_num / (best_num / 1000.0)) / 1e6;
        printf("  %-42s : %7.2f ms  (%.1f M bytecode ops/s, sum=%lld)\n",
               "4a. 10M numeric loop (-O2)", best_num, mops, (long long)rv.i64);

        static unsigned char scan_buf[4096];
        for (size_t i = 0u; i < sizeof(scan_buf); i++) {
            scan_buf[i] = (i % 17u == 0u) ? '{' : ((i % 29u == 0u) ? '}' : 'a');
        }
        ZeusVal sargs[3] = { zeus_val_ptr(scan_buf), zeus_val_i64(4096), zeus_val_i64(2500) };
        double best_scan = 1e18;
        uint64_t steps_scan = 0u;
        for (int r = 0; r < 3; r++) {
            zeus_interp_reset_steps(ctx);
            double t0 = now_ns();
            (void)zeus_interp_call_fn(ctx, fn_scan, sargs, 3u, &rv);
            double ms = (now_ns() - t0) / 1e6;
            if (ms < best_scan) {
                best_scan = ms;
                steps_scan = zeus_interp_get_steps_executed(ctx);
            }
        }
        double smops = ((double)steps_scan / (best_scan / 1000.0)) / 1e6;
        printf("  %-42s : %7.2f ms  (%.1f M bytecode ops/s, hits=%lld)\n",
               "4b. 10.2M byte-scan loop (-O2)", best_scan, smops, (long long)rv.i64);
        zeus_free(ctx);
    }

    /* 5. Memory footprint of 10 live sandboxed plugin ZeusContexts */
    {
        const char *psrc =
            "#include <stdint.h>\n"
            "int64_t hook(int64_t x) {\n"
            "    int64_t s = 0;\n"
            "    for (int64_t i = 0; i < 32; i++) s += (x ^ i);\n"
            "    return s;\n"
            "}\n";
        size_t rss_before = current_rss_bytes();
        ZeusContext *ctxs[10];
        for (int i = 0; i < 10; i++) {
            ctxs[i] = zeus_new();
            (void)zeus_set_opt_level(ctxs[i], ZEUS_OPT_O2);
            zeus_set_sandbox(ctxs[i], ZEUS_SANDBOX_STRICT);
            zeus_set_safe_c(ctxs[i], ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_FORBID_UNSAFE, ZEUS_SAFEC_BOUNDS_RUNTIME);
            zeus_interp_set_stack_limit(ctxs[i], 64u * 1024u);
            zeus_interp_set_reg_limit(ctxs[i], 4096u);
            zeus_interp_set_call_depth_limit(ctxs[i], 64u);
            zeus_interp_set_step_limit(ctxs[i], 50000u);
            (void)zeus_add_string(ctxs[i], "p.c", psrc, strlen(psrc));
            if (zeus_interp_finalize(ctxs[i]) != ZEUS_OK) { return 1; }
            ZeusVal a = zeus_val_i64(i), rv = zeus_val_void();
            (void)zeus_interp_call(ctxs[i], "hook", &a, 1u, &rv);
        }
        size_t rss_after = current_rss_bytes();
        double delta_kib = (rss_after > rss_before)
                               ? (double)(rss_after - rss_before) / 1024.0
                               : 0.0;
        printf("  %-42s : %7.1f KiB total (~%.1f KiB / context)\n",
               "5. 10 live sandboxed Safe C contexts RSS", delta_kib, delta_kib / 10.0);
        for (int i = 0; i < 10; i++) { zeus_free(ctxs[i]); }
    }

    return 0;
}
