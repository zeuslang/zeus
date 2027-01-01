#include "zeus.h"

#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));      \
            g_failures++;                                                          \
            return;                                                                \
        }                                                                          \
    } while (0)

static ZeusStatus host_yield_i64(ZeusContext *ctx, void *ud,
                                const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    (void)ud;
    (void)out_ret;
    ZeusVal yv = (argc >= 1u) ? args[0] : zeus_val_i64(0);
    return zeus_interp_yield(ctx, &yv);
}

static ZeusStatus host_yield_f64(ZeusContext *ctx, void *ud,
                                const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    (void)ud;
    (void)out_ret;
    ZeusVal yv = (argc >= 1u) ? args[0] : zeus_val_f64(0.0);
    return zeus_interp_yield(ctx, &yv);
}

static ZeusStatus host_yield_ptr_check(ZeusContext *ctx, void *ud,
                                      const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    int *valid_ok = (int *)ud;
    (void)out_ret;
    if (argc >= 2u && args[0].kind == ZEUS_VAL_PTR) {
        size_t sz = (size_t)args[1].i64;
        if (zeus_interp_ptr_valid(ctx, args[0].ptr, sz, true)) {
            if (valid_ok != NULL) { *valid_ok = 1; }
        }
    }
    ZeusVal yv = (argc >= 1u) ? args[0] : zeus_val_ptr(NULL);
    return zeus_interp_yield(ctx, &yv);
}

static void test_basic_yield_and_roundtrip(void) {
    const char *src =
        "#include <stdint.h>\n"
        "int64_t yield_i64(int64_t v);\n"
        "double yield_f64(double v);\n"
        "int64_t worker(int64_t start) {\n"
        "    int64_t a = yield_i64(start + 1);\n"
        "    double d = yield_f64((double)a * 0.5);\n"
        "    int64_t b = yield_i64((int64_t)(d * 10.0));\n"
        "    return start + a + b;\n"
        "}\n"
        "int64_t call_outside_coro(void) {\n"
        "    return yield_i64(99);\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new");
    CHECK(zeus_interp_add_host_fn(ctx, "yield_i64", host_yield_i64, NULL) == ZEUS_OK, "add host fn");
    CHECK(zeus_interp_add_host_fn(ctx, "yield_f64", host_yield_f64, NULL) == ZEUS_OK, "add host fn f64");
    CHECK(zeus_add_string(ctx, "coro1.c", src, strlen(src)) == ZEUS_OK, "add_string");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize");

    /* Yielding outside a coroutine must fail cleanly with ZEUS_ERR_INVALID_ARG */
    ZeusVal dummy = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "call_outside_coro", NULL, 0u, &dummy) == ZEUS_ERR_INVALID_ARG,
          "yield outside coro returns INVALID_ARG");
    CHECK(zeus_interp_yield(ctx, NULL) == ZEUS_ERR_INVALID_ARG, "direct yield outside coro");

    ZeusVal init_arg = zeus_val_i64(10);
    ZeusInterpCoro *c = zeus_interp_coro_new(ctx, "worker", &init_arg, 1u);
    CHECK(c != NULL, "coro_new");
    CHECK(zeus_interp_coro_state(c) == ZEUS_CORO_READY, "initial state READY");

    ZeusVal out = zeus_val_void();
    CHECK(zeus_interp_coro_resume(c, NULL, &out) == ZEUS_ERR_YIELDED, "1st resume yields");
    CHECK(zeus_interp_coro_state(c) == ZEUS_CORO_SUSPENDED, "state SUSPENDED");
    CHECK(out.kind == ZEUS_VAL_I64 && out.i64 == 11, "1st yield value == 11");

    ZeusVal r1 = zeus_val_i64(20);
    CHECK(zeus_interp_coro_resume(c, &r1, &out) == ZEUS_ERR_YIELDED, "2nd resume yields");
    CHECK(out.kind == ZEUS_VAL_F64 && fabs(out.f64 - 10.0) < 1e-9, "2nd yield value == 10.0");

    ZeusVal r2 = zeus_val_f64(3.5);
    CHECK(zeus_interp_coro_resume(c, &r2, &out) == ZEUS_ERR_YIELDED, "3rd resume yields");
    CHECK(out.kind == ZEUS_VAL_I64 && out.i64 == 35, "3rd yield value == 35");

    ZeusVal r3 = zeus_val_i64(100);
    CHECK(zeus_interp_coro_resume(c, &r3, &out) == ZEUS_OK, "4th resume finishes");
    CHECK(zeus_interp_coro_state(c) == ZEUS_CORO_DONE, "state DONE");
    CHECK(out.kind == ZEUS_VAL_I64 && out.i64 == 130, "final return == 10 + 20 + 100");

    /* Resuming a finished coroutine must return INVALID_ARG */
    CHECK(zeus_interp_coro_resume(c, NULL, &out) == ZEUS_ERR_INVALID_ARG, "resume DONE fails");

    zeus_interp_coro_free(c);
    zeus_free(ctx);
}

static void test_nested_recursion_and_shadow_stack(void) {
    const char *src =
        "#include <stdint.h>\n"
        "int64_t yield_i64(int64_t v);\n"
        "void *yield_ptr(void *p, int64_t sz);\n"
        "struct FrameData {\n"
        "    int64_t depth;\n"
        "    int64_t tag;\n"
        "    int64_t vals[4];\n"
        "};\n"
        "static int64_t recurse(int64_t n, int64_t seed) {\n"
        "    struct FrameData fd;\n"
        "    fd.depth = n;\n"
        "    fd.tag = seed * 100 + n;\n"
        "    fd.vals[0] = n;\n"
        "    fd.vals[1] = n * 2;\n"
        "    fd.vals[2] = n * 3;\n"
        "    fd.vals[3] = n * 4;\n"
        "    if (n == 0) {\n"
        "        void *p = yield_ptr(&fd, (int64_t)sizeof(fd));\n"
        "        struct FrameData *q = (struct FrameData *)p;\n"
        "        return q->tag + q->vals[3];\n"
        "    }\n"
        "    int64_t sub = recurse(n - 1, seed);\n"
        "    int64_t y = yield_i64(fd.tag);\n"
        "    return sub + y + fd.vals[0] + fd.vals[1] + fd.vals[2] + fd.vals[3];\n"
        "}\n"
        "int64_t entry(int64_t depth, int64_t seed) {\n"
        "    return recurse(depth, seed);\n"
        "}\n";

    int ptr_valid_ok = 0;
    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new");
    CHECK(zeus_interp_add_host_fn(ctx, "yield_i64", host_yield_i64, NULL) == ZEUS_OK, "add host fn");
    CHECK(zeus_interp_add_host_fn(ctx, "yield_ptr", host_yield_ptr_check, &ptr_valid_ok) == ZEUS_OK,
          "add host fn ptr");
    CHECK(zeus_add_string(ctx, "coro_rec.c", src, strlen(src)) == ZEUS_OK, "add_string");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize");

    ZeusVal args[2] = { zeus_val_i64(5), zeus_val_i64(7) };
    ZeusInterpCoro *c = zeus_interp_coro_new(ctx, "entry", args, 2u);
    CHECK(c != NULL, "coro_new");

    /* First yield is at depth 0 with pointer to FrameData on coroutine shadow stack */
    ZeusVal out = zeus_val_void();
    CHECK(zeus_interp_coro_resume(c, NULL, &out) == ZEUS_ERR_YIELDED, "yield at depth 0");
    CHECK(ptr_valid_ok == 1, "shadow stack pointer validated by zeus_interp_ptr_valid");
    CHECK(out.kind == ZEUS_VAL_PTR && out.ptr != NULL, "yielded struct ptr");

    /* Pass pointer right back as resume_val; then receive yields from depths 1..5 */
    ZeusVal rptr = out;
    int64_t expected_sum = 700; /* depth 0: tag=700, vals[3]=0 */
    for (int64_t d = 1; d <= 5; d++) {
        ZeusVal rnum = zeus_val_i64((d - 1) * 10);
        ZeusVal *in = (d == 1) ? &rptr : &rnum;
        CHECK(zeus_interp_coro_resume(c, in, &out) == ZEUS_ERR_YIELDED, "unwinding yield");
        CHECK(out.kind == ZEUS_VAL_I64 && out.i64 == 700 + d, "frame local fd.tag preserved");
        if (d > 1) {
            expected_sum += (d - 1) * 10 + (d - 1) * 10; /* prev yield return + vals[0..3]=10*(d-1) */
        }
    }
    ZeusVal last_r = zeus_val_i64(50);
    expected_sum += 50 + 5 * 10;
    CHECK(zeus_interp_coro_resume(c, &last_r, &out) == ZEUS_OK, "finish after recursion");
    CHECK(out.i64 == expected_sum, "recursive sum matches exact expected value");

    zeus_interp_coro_free(c);
    zeus_free(ctx);
}

static void test_eight_interleaved_coroutines(void) {
    const char *src =
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "void *calloc(size_t nmemb, size_t size);\n"
        "void free(void *ptr);\n"
        "int64_t yield_i64(int64_t v);\n"
        "static int64_t g_shared_total = 0;\n"
        "static int64_t *g_ring = 0;\n"
        "void init_shared(int64_t n) {\n"
        "    g_shared_total = 0;\n"
        "    g_ring = (int64_t *)calloc((size_t)n, sizeof(int64_t));\n"
        "}\n"
        "void cleanup_shared(void) {\n"
        "    free(g_ring);\n"
        "    g_ring = 0;\n"
        "}\n"
        "int64_t get_shared_total(void) { return g_shared_total; }\n"
        "int64_t get_ring(int64_t i) { return g_ring[i]; }\n"
        "int64_t task_fn(int64_t id, int64_t rounds) {\n"
        "    int64_t local_acc = 0;\n"
        "    int64_t local_buf[4] = { id, id + 1, id + 2, id + 3 };\n"
        "    for (int64_t r = 0; r < rounds; r++) {\n"
        "        int64_t token = yield_i64(id * 100 + r);\n"
        "        local_acc += token + local_buf[r & 3];\n"
        "        g_shared_total += token;\n"
        "        g_ring[id] += token;\n"
        "    }\n"
        "    return local_acc;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new");
    CHECK(zeus_interp_add_host_fn(ctx, "yield_i64", host_yield_i64, NULL) == ZEUS_OK, "add host fn");
    CHECK(zeus_add_string(ctx, "coro8.c", src, strlen(src)) == ZEUS_OK, "add_string");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize");

    ZeusVal n8 = zeus_val_i64(8);
    CHECK(zeus_interp_call(ctx, "init_shared", &n8, 1u, NULL) == ZEUS_OK, "init_shared");

    ZeusInterpCoro *coros[8];
    int64_t results[8];
    int64_t expected_total = 0;
    for (int i = 0; i < 8; i++) {
        ZeusVal a[2] = { zeus_val_i64(i), zeus_val_i64(5) };
        coros[i] = zeus_interp_coro_new(ctx, "task_fn", a, 2u);
        CHECK(coros[i] != NULL, "coro_new 8");
        results[i] = 0;
    }

    /* Round-robin scheduler across all 8 coroutines */
    for (int round = 0; round < 5; round++) {
        for (int i = 0; i < 8; i++) {
            ZeusVal in = zeus_val_i64(round == 0 ? 0 : (int64_t)(i + 1) * round);
            ZeusVal out = zeus_val_void();
            ZeusStatus st = zeus_interp_coro_resume(coros[i], round == 0 ? NULL : &in, &out);
            CHECK(st == ZEUS_ERR_YIELDED, "round-robin yield");
            CHECK(out.i64 == (int64_t)i * 100 + round, "yield id*100 + round");
            if (round > 0) {
                expected_total += (int64_t)(i + 1) * round;
            }
        }
    }
    /* Final resume to complete all 8 coroutines */
    for (int i = 0; i < 8; i++) {
        ZeusVal in = zeus_val_i64((int64_t)(i + 1) * 5);
        ZeusVal out = zeus_val_void();
        ZeusStatus st = zeus_interp_coro_resume(coros[i], &in, &out);
        CHECK(st == ZEUS_OK, "final round-robin finish");
        CHECK(zeus_interp_coro_state(coros[i]) == ZEUS_CORO_DONE, "DONE");
        results[i] = out.i64;
        expected_total += (int64_t)(i + 1) * 5;
        zeus_interp_coro_free(coros[i]);
    }

    ZeusVal tot = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "get_shared_total", NULL, 0u, &tot) == ZEUS_OK, "get_shared_total");
    CHECK(tot.i64 == expected_total, "shared global total matches");

    for (int i = 0; i < 8; i++) {
        ZeusVal idx = zeus_val_i64(i);
        ZeusVal rv = zeus_val_void();
        CHECK(zeus_interp_call(ctx, "get_ring", &idx, 1u, &rv) == ZEUS_OK, "get_ring");
        int64_t exp_ring = (int64_t)(i + 1) * (1 + 2 + 3 + 4 + 5);
        CHECK(rv.i64 == exp_ring, "shared heap ring[i] matches");
        /* local_buf[r&3] for r=0..4 is i + (i+1) + (i+2) + (i+3) + i = 5*i + 6 */
        CHECK(results[i] == exp_ring + 5 * (int64_t)i + 6, "coro local_acc matches");
    }

    CHECK(zeus_interp_call(ctx, "cleanup_shared", NULL, 0u, NULL) == ZEUS_OK, "cleanup_shared");
    zeus_free(ctx);
}

static void test_safec_and_ubsan_traps_in_coro(void) {
    /* 1. Safe C out-of-bounds trap inside a coroutine */
    const char *sc_src =
        "#include <stdint.h>\n"
        "int64_t yield_i64(int64_t v);\n"
        "int64_t bad_oob(int idx) {\n"
        "    int arr[4] = {10, 20, 30, 40};\n"
        "    (void)yield_i64(arr[0]);\n"
        "    return arr[idx];\n"
        "}\n"
        "int64_t healthy(void) {\n"
        "    int64_t x = yield_i64(7);\n"
        "    return x + 1;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new safec");
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    CHECK(zeus_interp_add_host_fn(ctx, "yield_i64", host_yield_i64, NULL) == ZEUS_OK, "add host fn");
    CHECK(zeus_add_string(ctx, "coro_sc.c", sc_src, strlen(sc_src)) == ZEUS_OK, "add_string sc");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize sc");

    ZeusVal oob_arg = zeus_val_i64(99);
    ZeusInterpCoro *c_bad = zeus_interp_coro_new(ctx, "bad_oob", &oob_arg, 1u);
    ZeusInterpCoro *c_ok = zeus_interp_coro_new(ctx, "healthy", NULL, 0u);
    CHECK(c_bad != NULL && c_ok != NULL, "coro_new sc");

    ZeusVal out = zeus_val_void();
    CHECK(zeus_interp_coro_resume(c_bad, NULL, &out) == ZEUS_ERR_YIELDED, "c_bad yields first");
    CHECK(out.i64 == 10, "c_bad yielded 10");
    CHECK(zeus_interp_coro_resume(c_ok, NULL, &out) == ZEUS_ERR_YIELDED, "c_ok yields 7");
    CHECK(out.i64 == 7, "c_ok yielded 7");

    CHECK(zeus_interp_coro_resume(c_bad, NULL, &out) == ZEUS_ERR_TRAP, "c_bad traps on OOB");
    CHECK(zeus_interp_coro_state(c_bad) == ZEUS_CORO_FAULTED, "c_bad FAULTED");
    CHECK(zeus_interp_coro_resume(c_bad, NULL, &out) == ZEUS_ERR_INVALID_ARG, "faulted coro cannot resume");

    /* Sibling coroutine on the same context must remain completely healthy */
    ZeusVal r41 = zeus_val_i64(41);
    CHECK(zeus_interp_coro_resume(c_ok, &r41, &out) == ZEUS_OK, "c_ok completes cleanly");
    CHECK(out.i64 == 42, "c_ok returned 42");

    zeus_interp_coro_free(c_bad);
    zeus_interp_coro_free(c_ok);
    zeus_free(ctx);

    /* 2. Built-in UBSan signed overflow trap inside a coroutine */
    const char *ub_src =
        "#include <stdint.h>\n"
        "int64_t yield_i64(int64_t v);\n"
        "int bad_ovf(int a, int b) {\n"
        "    (void)yield_i64(a);\n"
        "    return a + b;\n"
        "}\n";

    ZeusContext *uctx = zeus_new();
    CHECK(uctx != NULL, "zeus_new ubsan");
    zeus_set_ubsan(uctx, ZEUS_UBSAN_ALL);
    zeus_set_sandbox(uctx, ZEUS_SANDBOX_NO_IO);
    CHECK(zeus_interp_add_host_fn(uctx, "yield_i64", host_yield_i64, NULL) == ZEUS_OK, "add host fn ub");
    CHECK(zeus_add_string(uctx, "coro_ub.c", ub_src, strlen(ub_src)) == ZEUS_OK, "add_string ub");
    CHECK(zeus_interp_finalize(uctx) == ZEUS_OK, "finalize ub");

    ZeusVal uargs[2] = { zeus_val_i64(2147483647), zeus_val_i64(1) };
    ZeusInterpCoro *cu = zeus_interp_coro_new(uctx, "bad_ovf", uargs, 2u);
    CHECK(cu != NULL, "coro_new ub");
    CHECK(zeus_interp_coro_resume(cu, NULL, &out) == ZEUS_ERR_YIELDED, "ub coro yields first");
    CHECK(zeus_interp_coro_resume(cu, NULL, &out) == ZEUS_ERR_TRAP, "ub coro traps on signed overflow");
    CHECK(zeus_interp_coro_state(cu) == ZEUS_CORO_FAULTED, "ub coro FAULTED");
    zeus_interp_coro_free(cu);
    zeus_free(uctx);
}

static void test_step_limit_timeslicing_and_early_free(void) {
    const char *src =
        "#include <stdint.h>\n"
        "int64_t yield_i64(int64_t v);\n"
        "int64_t sum_loop(int64_t n) {\n"
        "    int64_t s = 0;\n"
        "    for (int64_t i = 1; i <= n; i++) {\n"
        "        s += i;\n"
        "    }\n"
        "    return s;\n"
        "}\n"
        "int64_t deep_suspend(int64_t n) {\n"
        "    int64_t buf[8];\n"
        "    buf[0] = n;\n"
        "    if (n <= 0) { return yield_i64(12345); }\n"
        "    return buf[0] + deep_suspend(n - 1);\n"
        "}\n"
        "int64_t inf_rec(int64_t n) {\n"
        "    return 1 + inf_rec(n + 1);\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new step");
    CHECK(zeus_interp_add_host_fn(ctx, "yield_i64", host_yield_i64, NULL) == ZEUS_OK, "add host fn");
    CHECK(zeus_add_string(ctx, "coro_step.c", src, strlen(src)) == ZEUS_OK, "add_string");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize");

    /* Step-limit interruption + resume to exact completion */
    zeus_interp_set_step_limit(ctx, 200u);
    ZeusVal n1000 = zeus_val_i64(1000);
    ZeusInterpCoro *cs = zeus_interp_coro_new(ctx, "sum_loop", &n1000, 1u);
    CHECK(cs != NULL, "coro_new step");

    int slices = 0;
    ZeusVal out = zeus_val_void();
    ZeusStatus st = ZEUS_ERR_LIMIT;
    while (st == ZEUS_ERR_LIMIT && slices < 10000) {
        zeus_interp_reset_steps(ctx);
        st = zeus_interp_coro_resume(cs, NULL, &out);
        if (st == ZEUS_ERR_LIMIT) {
            CHECK(zeus_interp_coro_state(cs) == ZEUS_CORO_SUSPENDED, "step-paused is SUSPENDED");
            slices++;
        }
    }
    CHECK(st == ZEUS_OK, "step-sliced coro completed");
    CHECK(slices >= 2, "actually interrupted across multiple slices");
    CHECK(out.i64 == 500500, "exact sum 1..1000 == 500500 after step-limit slices");
    zeus_interp_coro_free(cs);

    /* Call-depth overflow faults cleanly */
    zeus_interp_set_step_limit(ctx, 0u);
    zeus_interp_set_call_depth_limit(ctx, 32u);
    ZeusVal zero = zeus_val_i64(0);
    ZeusInterpCoro *cd = zeus_interp_coro_new(ctx, "inf_rec", &zero, 1u);
    CHECK(cd != NULL, "coro_new depth");
    CHECK(zeus_interp_coro_resume(cd, NULL, &out) == ZEUS_ERR_LIMIT, "depth overflow returns LIMIT");
    CHECK(zeus_interp_coro_state(cd) == ZEUS_CORO_FAULTED, "depth overflow is FAULTED");
    zeus_interp_coro_free(cd);

    /* Early free of suspended coroutine with deep nested frames (ASan leak check) */
    zeus_interp_set_call_depth_limit(ctx, 256u);
    ZeusVal d15 = zeus_val_i64(15);
    ZeusInterpCoro *ce = zeus_interp_coro_new(ctx, "deep_suspend", &d15, 1u);
    CHECK(ce != NULL, "coro_new early");
    CHECK(zeus_interp_coro_resume(ce, NULL, &out) == ZEUS_ERR_YIELDED, "deep_suspend yields");
    CHECK(out.i64 == 12345, "deep_suspend yielded 12345");
    CHECK(zeus_interp_coro_state(ce) == ZEUS_CORO_SUSPENDED, "SUSPENDED before early free");
    zeus_interp_coro_free(ce);

    zeus_free(ctx);
}

typedef struct ThreadArg {
    int tid;
    int ok;
} ThreadArg;

static void *thread_coro_worker(void *p) {
    ThreadArg *ta = (ThreadArg *)p;
    ta->ok = 0;

    const char *src =
        "#include <stdint.h>\n"
        "int64_t yield_i64(int64_t v);\n"
        "int64_t work(int64_t base, int64_t n) {\n"
        "    int64_t acc = base;\n"
        "    for (int64_t i = 0; i < n; i++) {\n"
        "        acc += yield_i64(acc + i);\n"
        "    }\n"
        "    return acc;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return NULL; }
    if (zeus_interp_add_host_fn(ctx, "yield_i64", host_yield_i64, NULL) != ZEUS_OK ||
        zeus_add_string(ctx, "tcoro.c", src, strlen(src)) != ZEUS_OK ||
        zeus_interp_finalize(ctx) != ZEUS_OK) {
        zeus_free(ctx);
        return NULL;
    }

    ZeusInterpCoro *c[4];
    for (int k = 0; k < 4; k++) {
        ZeusVal a[2] = { zeus_val_i64((int64_t)ta->tid * 100 + k), zeus_val_i64(10) };
        c[k] = zeus_interp_coro_new(ctx, "work", a, 2u);
        if (c[k] == NULL) { zeus_free(ctx); return NULL; }
    }

    bool all_ok = true;
    for (int step = 0; step < 10 && all_ok; step++) {
        for (int k = 0; k < 4; k++) {
            ZeusVal in = zeus_val_i64(step);
            ZeusVal out = zeus_val_void();
            ZeusStatus st = zeus_interp_coro_resume(c[k], step == 0 ? NULL : &in, &out);
            if (st != ZEUS_ERR_YIELDED) { all_ok = false; break; }
        }
    }
    for (int k = 0; k < 4; k++) {
        if (all_ok) {
            ZeusVal in = zeus_val_i64(10);
            ZeusVal out = zeus_val_void();
            if (zeus_interp_coro_resume(c[k], &in, &out) != ZEUS_OK) { all_ok = false; }
            int64_t exp = (int64_t)ta->tid * 100 + k + 55; /* sum 1..10 = 55 */
            if (out.i64 != exp) { all_ok = false; }
        }
        zeus_interp_coro_free(c[k]);
    }

    zeus_free(ctx);
    ta->ok = all_ok ? 1 : 0;
    return NULL;
}

static void test_tsan_4_threads(void) {
    pthread_t th[4];
    ThreadArg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].tid = i + 1;
        args[i].ok = 0;
        CHECK(pthread_create(&th[i], NULL, thread_coro_worker, &args[i]) == 0, "pthread_create");
    }
    for (int i = 0; i < 4; i++) {
        CHECK(pthread_join(th[i], NULL) == 0, "pthread_join");
        CHECK(args[i].ok == 1, "thread coro worker passed");
    }
}

static void test_qi_host_region_revoke_per_coro_budget_and_pure_mem(void) {
    /* 1. Per-region revocation + zeus_interp_coro_new_fn + per-coroutine step budget */
    const char *src =
        "#include <stdint.h>\n"
        "int64_t yield_i64(int64_t v);\n"
        "int64_t spin(int64_t n) {\n"
        "    int64_t s = 0;\n"
        "    for (int64_t i = 1; i <= n; i++) { s += i; }\n"
        "    return s;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new qi");
    CHECK(zeus_interp_add_host_fn(ctx, "yield_i64", host_yield_i64, NULL) == ZEUS_OK, "add host fn");
    CHECK(zeus_add_string(ctx, "qi.c", src, strlen(src)) == ZEUS_OK, "add_string qi");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize qi");

    /* Per-region revocation: allow A and B, revoke only A -> B remains valid! */
    char buf_a[32] = {0};
    char buf_b[32] = {0};
    CHECK(zeus_interp_allow_host_region(ctx, buf_a, sizeof(buf_a), true) == ZEUS_OK, "allow A");
    CHECK(zeus_interp_allow_host_region(ctx, buf_b, sizeof(buf_b), false) == ZEUS_OK, "allow B");
    CHECK(zeus_interp_ptr_valid(ctx, buf_a, sizeof(buf_a), true), "A valid");
    CHECK(zeus_interp_ptr_valid(ctx, buf_b, sizeof(buf_b), false), "B valid");
    CHECK(zeus_interp_revoke_host_region(ctx, buf_a), "revoke A returns true");
    CHECK(!zeus_interp_revoke_host_region(ctx, buf_a), "double revoke A returns false");
    CHECK(!zeus_interp_ptr_valid(ctx, buf_a, sizeof(buf_a), false), "A revoked");
    CHECK(zeus_interp_ptr_valid(ctx, buf_b, sizeof(buf_b), false), "B still valid after A revoked");

    /* zeus_interp_coro_new_fn + per-coro isolated step budget */
    ZeusInterpFn spin_fn = zeus_interp_get_fn(ctx, "spin");
    CHECK(spin_fn != ZEUS_INTERP_FN_INVALID, "get_fn spin");
    ZeusVal a1 = zeus_val_i64(500);
    ZeusVal a2 = zeus_val_i64(50);
    ZeusInterpCoro *c1 = zeus_interp_coro_new_fn(ctx, spin_fn, &a1, 1u);
    ZeusInterpCoro *c2 = zeus_interp_coro_new_fn(ctx, spin_fn, &a2, 1u);
    CHECK(c1 != NULL && c2 != NULL, "coro_new_fn");
    zeus_interp_coro_set_step_limit(c1, 120u);
    zeus_interp_coro_set_step_limit(c2, 100000u);
    CHECK(zeus_interp_coro_get_step_limit(c1) == 120u, "get_step_limit c1");

    /* c1 hits its own tight step limit, while c2 finishes immediately with its own budget! */
    ZeusVal o1 = zeus_val_void(), o2 = zeus_val_void();
    CHECK(zeus_interp_coro_resume(c1, NULL, &o1) == ZEUS_ERR_LIMIT, "c1 hits own step limit");
    CHECK(zeus_interp_coro_get_steps_executed(c1) > 120u, "c1 steps tracked");
    CHECK(zeus_interp_coro_resume(c2, NULL, &o2) == ZEUS_OK && o2.i64 == 1275, "c2 unaffected by c1 limit");
    CHECK(zeus_interp_get_steps_executed(ctx) == 0u, "ctx step counter untouched by per-coro budgets");

    /* Finish c1 by resetting c1's own step counter */
    ZeusStatus st = ZEUS_ERR_LIMIT;
    while (st == ZEUS_ERR_LIMIT) {
        zeus_interp_coro_reset_steps(c1);
        st = zeus_interp_coro_resume(c1, NULL, &o1);
    }
    CHECK(st == ZEUS_OK && o1.i64 == 125250, "c1 finished via per-coro reset_steps");
    zeus_interp_coro_free(c1);
    zeus_interp_coro_free(c2);
    zeus_free(ctx);

    /* 2. ZEUS_SANDBOX_STRICT | ZEUS_SANDBOX_PURE_MEM: bounds-checked mem/str/heap allowed, forged ptrs & printf blocked */
    const char *pm_src =
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "void *malloc(size_t n);\n"
        "void free(void *p);\n"
        "void *memcpy(void *d, const void *s, size_t n);\n"
        "size_t strlen(const char *s);\n"
        "int printf(const char *fmt, ...);\n"
        "int64_t ok_mem(void) {\n"
        "    char *b = (char *)malloc(16);\n"
        "    if (!b) return -1;\n"
        "    memcpy(b, \"hello\", 6);\n"
        "    int64_t n = (int64_t)strlen(b);\n"
        "    free(b);\n"
        "    return n;\n"
        "}\n"
        "int64_t bad_oob_memcpy(void) {\n"
        "    char a[4] = {1,2,3,4};\n"
        "    char *forged = (char *)(uintptr_t)0x12345678u;\n"
        "    memcpy(a, forged, 4);\n"
        "    return 0;\n"
        "}\n"
        "int64_t bad_printf(void) {\n"
        "    return printf(\"blocked\\n\");\n"
        "}\n";

    ZeusContext *pctx = zeus_new();
    CHECK(pctx != NULL, "zeus_new pure_mem");
    zeus_set_sandbox(pctx, ZEUS_SANDBOX_STRICT | ZEUS_SANDBOX_PURE_MEM);
    zeus_interp_set_heap_limit(pctx, 4096u);
    CHECK(zeus_add_string(pctx, "pm.c", pm_src, strlen(pm_src)) == ZEUS_OK, "add_string pm");
    CHECK(zeus_interp_finalize(pctx) == ZEUS_OK, "finalize pm");

    ZeusVal rv = zeus_val_void();
    CHECK(zeus_interp_call(pctx, "ok_mem", NULL, 0u, &rv) == ZEUS_OK && rv.i64 == 5,
          "PURE_MEM allows valid malloc/memcpy/strlen/free");
    CHECK(zeus_interp_call(pctx, "bad_oob_memcpy", NULL, 0u, &rv) == ZEUS_ERR_TRAP,
          "PURE_MEM traps forged pointer in memcpy");
    CHECK(zeus_interp_call(pctx, "bad_printf", NULL, 0u, &rv) == ZEUS_ERR_TRAP,
          "PURE_MEM still blocks printf under STRICT");
    zeus_free(pctx);
}

typedef struct SelfFreeUd {
    ZeusInterpCoro **slot;
} SelfFreeUd;

static ZeusStatus cb_free_running_coro(ZeusContext *ctx, void *ud,
                                      const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    (void)ctx; (void)args; (void)argc;
    SelfFreeUd *sf = (SelfFreeUd *)ud;
    if (sf != NULL && sf->slot != NULL && *sf->slot != NULL) {
        zeus_interp_coro_free(*sf->slot);
        *sf->slot = NULL;
    }
    if (out_ret != NULL) { *out_ret = zeus_val_i64(1); }
    return ZEUS_OK;
}

static void test_h1_coro_hardening(void) {
    /* 1. Host callback freeing currently running coroutine -> clean trap, zero UAF */
    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "h1 coro ctx");
    ZeusInterpCoro *live_coro = NULL;
    SelfFreeUd sf = { &live_coro };
    CHECK(zeus_interp_add_host_fn(ctx, "kill_me", cb_free_running_coro, &sf) == ZEUS_OK, "add kill_me");
    const char *src =
        "#include <stdint.h>\n"
        "extern int kill_me(void);\n"
        "extern int setjmp(void *);\n"
        "extern void longjmp(void *, int);\n"
        "extern int64_t yield_v(int64_t);\n"
        "typedef struct { int64_t a, b, c; } Big;\n"
        "Big agg_entry(void) { Big x = {1, 2, 3}; return x; }\n"
        "int doomed(void) { int r = kill_me(); return r + 42; }\n"
        "static uint64_t g_jb[8];\n"
        "int coro_set(void) {\n"
        "    if (setjmp(g_jb) != 0) return 99;\n"
        "    (void)yield_v(1);\n"
        "    return 2;\n"
        "}\n"
        "int coro_hijack(void) {\n"
        "    longjmp(g_jb, 1);\n"
        "    return 0;\n"
        "}\n";
    CHECK(zeus_interp_add_host_fn(ctx, "yield_v", host_yield_i64, NULL) == ZEUS_OK, "add yield_v");
    CHECK(zeus_add_string(ctx, "h1_coro.c", src, strlen(src)) == ZEUS_OK, "add h1_coro");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize h1_coro");

    /* Aggregate-returning coroutine entry rejected cleanly */
    CHECK(zeus_interp_coro_new(ctx, "agg_entry", NULL, 0u) == NULL, "agg_entry rejected");

    /* Self-free inside running host callback: deferred free, zero UAF */
    live_coro = zeus_interp_coro_new(ctx, "doomed", NULL, 0u);
    CHECK(live_coro != NULL, "doomed coro created");
    ZeusVal out = zeus_val_void();
    ZeusStatus st = zeus_interp_coro_resume(live_coro, NULL, &out);
    CHECK(st == ZEUS_ERR_TRAP && live_coro == NULL, "self-free trapped cleanly with zero UAF");

    /* Cross-coroutine longjmp trapped cleanly */
    ZeusInterpCoro *ca = zeus_interp_coro_new(ctx, "coro_set", NULL, 0u);
    ZeusInterpCoro *cb = zeus_interp_coro_new(ctx, "coro_hijack", NULL, 0u);
    CHECK(ca != NULL && cb != NULL, "cross-coro setjmp pair");
    CHECK(zeus_interp_coro_resume(ca, NULL, &out) == ZEUS_ERR_YIELDED, "ca yielded after setjmp");
    CHECK(zeus_interp_coro_resume(cb, NULL, &out) == ZEUS_ERR_TRAP, "cb cross-coro longjmp trapped");
    CHECK(zeus_interp_coro_resume(ca, &out, &out) == ZEUS_OK && out.i64 == 2, "ca still healthy");
    zeus_interp_coro_free(ca);
    zeus_interp_coro_free(cb);
    zeus_free(ctx);
}

int main(void) {
    test_basic_yield_and_roundtrip();
    test_nested_recursion_and_shadow_stack();
    test_eight_interleaved_coroutines();
    test_safec_and_ubsan_traps_in_coro();
    test_step_limit_timeslicing_and_early_free();
    test_tsan_4_threads();
    test_qi_host_region_revoke_per_coro_budget_and_pure_mem();
    test_h1_coro_hardening();

    if (g_failures > 0) {
        fprintf(stderr, "test_interp_coro: %d FAILED\n", g_failures);
        return 1;
    }
    printf("test_interp_coro: ALL PASSED\n");
    return 0;
}
