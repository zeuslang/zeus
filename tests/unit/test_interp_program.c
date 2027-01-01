#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#elif defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#endif

#include "zeus.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL (%s:%d): %s\n", __FILE__, __LINE__, (msg));      \
            g_fails++;                                                             \
        }                                                                          \
    } while (0)

/* -------------------------------------------------------------------------
 * 1. ZeusContext ergonomic FFI helpers (add_host_fns, mark/pop, allow_slice,
 *    write_bytes, write_cstr) + PURE_MEM snprintf/vsnprintf/strnlen + header
 * ------------------------------------------------------------------------- */

typedef struct CtxHostState {
    int calls;
    char last_msg[64];
} CtxHostState;

static ZeusStatus ctx_host_mul(ZeusContext *ctx, void *ud,
                               const ZeusVal *args, size_t argc, ZeusVal *out) {
    (void)ctx;
    CtxHostState *st = (CtxHostState *)ud;
    if (argc != 2u) { return ZEUS_ERR_INVALID_ARG; }
    st->calls++;
    *out = zeus_val_i64(args[0].i64 * args[1].i64);
    return ZEUS_OK;
}

static ZeusStatus ctx_host_fill_reply(ZeusContext *ctx, void *ud,
                                      const ZeusVal *args, size_t argc, ZeusVal *out) {
    CtxHostState *st = (CtxHostState *)ud;
    if (argc != 3u) { return ZEUS_ERR_INVALID_ARG; }
    const char *in_str = NULL;
    size_t in_len = 0u;
    if (!zeus_interp_read_cstr(ctx, args[0].ptr, 64u, &in_str, &in_len)) {
        return ZEUS_ERR_TRAP;
    }
    size_t copy_n = in_len < sizeof(st->last_msg) - 1u ? in_len : sizeof(st->last_msg) - 1u;
    memcpy(st->last_msg, in_str, copy_n);
    st->last_msg[copy_n] = '\0';

    char reply[80];
    (void)snprintf(reply, sizeof(reply), "echo:%s", st->last_msg);
    size_t written = 0u;
    bool fit = zeus_interp_write_cstr(ctx, args[1].ptr, (size_t)args[2].u64, reply, &written);
    *out = zeus_val_i64(fit ? (int64_t)written : -((int64_t)written));
    return ZEUS_OK;
}

static void test_ctx_ffi_ergonomics_and_pure_mem(void) {
    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new");
    zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT | ZEUS_SANDBOX_PURE_MEM);

    CtxHostState hst;
    memset(&hst, 0, sizeof(hst));
    ZeusInterpHostFnDesc table[2] = {
        { "host_mul", ctx_host_mul, &hst },
        { "host_fill_reply", ctx_host_fill_reply, &hst }
    };
    CHECK(zeus_interp_add_host_fns(ctx, table, 2u) == ZEUS_OK, "add_host_fns");

    const char *src =
        "#include <zeus_pure_mem.h>\n"
        "extern long long host_mul(long long a, long long b);\n"
        "extern long long host_fill_reply(const char *in, char *out, size_t cap);\n"
        "static int fmt_helper(char *dst, size_t cap, const char *fmt, ...) {\n"
        "    va_list ap;\n"
        "    va_start(ap, fmt);\n"
        "    int r = vsnprintf(dst, cap, fmt, ap);\n"
        "    va_end(ap);\n"
        "    return r;\n"
        "}\n"
        "long long run_test(const char *host_in, char *host_out, size_t host_cap) {\n"
        "    int need = snprintf(NULL, 0u, \"k=%d\", 1234);\n"
        "    char local[32];\n"
        "    int n1 = snprintf(local, sizeof(local), \"hi:%s\", host_in);\n"
        "    size_t sl = strnlen(local, sizeof(local));\n"
        "    size_t sl_cap = strnlen(local, 4u);\n"
        "    char vbuf[32];\n"
        "    int n2 = fmt_helper(vbuf, sizeof(vbuf), \"%s:%lld\", local, host_mul(6, 7));\n"
        "    long long wr = host_fill_reply(vbuf, host_out, host_cap);\n"
        "    return (long long)need * 10000 + (long long)n1 * 1000 + (long long)sl * 100 + "
        "           (long long)sl_cap * 10 + (long long)(n2 > 0 && wr > 0 ? 1 : 0);\n"
        "}\n"
        "size_t bad_strnlen_oob(const char *p, size_t maxn) {\n"
        "    return strnlen(p, maxn);\n"
        "}\n"
        "int bad_snprintf_oob(char *p, size_t cap) {\n"
        "    return snprintf(p, cap, \"boom\");\n"
        "}\n";

    ZeusStatus st = zeus_add_string(ctx, "pure_mem_test.c", src, strlen(src));
    CHECK(st == ZEUS_OK, "add pure_mem_test.c under STRICT|PURE_MEM");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize pure_mem_test.c");

    /* Scoped mark / pop + allow_slice */
    size_t mark0 = zeus_interp_host_region_mark(ctx);
    CHECK(mark0 == 0u, "initial mark == 0");

    const char *in_txt = "zeus";
    char out_buf[64];
    memset(out_buf, 0, sizeof(out_buf));
    ZeusInterpSlice in_sl = { (void *)(uintptr_t)in_txt, strlen(in_txt) + 1u };
    ZeusInterpSlice out_sl = { out_buf, sizeof(out_buf) };
    ZeusInterpSlice empty_sl = { NULL, 0u };
    CHECK(zeus_interp_allow_slice(ctx, empty_sl, false) == ZEUS_OK, "empty slice allowed");
    CHECK(zeus_interp_allow_slice(ctx, in_sl, false) == ZEUS_OK, "allow in_sl");
    CHECK(zeus_interp_allow_slice(ctx, out_sl, true) == ZEUS_OK, "allow out_sl");
    CHECK(zeus_interp_host_region_mark(ctx) == 2u, "mark after 2 slices == 2");

    /* Verify write_bytes and write_cstr bounds & truncation behavior */
    char raw_data[4] = { 'A', 'B', 'C', '\0' };
    CHECK(zeus_interp_write_bytes(ctx, out_buf, raw_data, 4u), "write_bytes valid");
    CHECK(strcmp(out_buf, "ABC") == 0, "write_bytes content");
    CHECK(!zeus_interp_write_bytes(ctx, (void *)(uintptr_t)in_txt, raw_data, 4u),
          "write_bytes rejects read-only region");
    size_t trunc_n = 0u;
    CHECK(!zeus_interp_write_cstr(ctx, out_buf, 4u, "abcdef", &trunc_n),
          "write_cstr returns false on truncation");
    CHECK(trunc_n == 3u && strcmp(out_buf, "abc") == 0, "write_cstr safely NUL-terminated");
    CHECK(!zeus_interp_write_cstr(ctx, out_buf, 128u, "too_big_cap", &trunc_n),
          "write_cstr rejects cap exceeding region len");

    ZeusVal args[3] = {
        zeus_val_ptr((void *)(uintptr_t)in_txt),
        zeus_val_ptr(out_buf),
        zeus_val_u64(sizeof(out_buf))
    };
    ZeusVal rv = zeus_val_void();
    st = zeus_interp_call(ctx, "run_test", args, 3u, &rv);
    CHECK(st == ZEUS_OK, "call run_test");
    /* need=6 ("k=1234"), n1=7 ("hi:zeus"), sl=7, sl_cap=4, ok=1 -> 67741 */
    CHECK(rv.i64 == 67741, "run_test result == 67741");
    CHECK(strcmp(out_buf, "echo:hi:zeus:42") == 0, "host_fill_reply echoed formatted string");
    CHECK(hst.calls == 1, "host_mul called once");

    /* Verify OOB traps for strnlen (non-NUL 4-byte region scanned with maxn=16) and snprintf */
    size_t mark1 = zeus_interp_host_region_mark(ctx);
    char non_nul[4] = { 'x', 'y', 'z', 'w' };
    CHECK(zeus_interp_allow_host_region(ctx, non_nul, sizeof(non_nul), true) == ZEUS_OK,
          "allow non_nul");
    ZeusVal oob_args[2] = { zeus_val_ptr(non_nul), zeus_val_u64(16u) };
    CHECK(zeus_interp_call(ctx, "bad_strnlen_oob", oob_args, 2u, &rv) == ZEUS_ERR_TRAP,
          "strnlen past non-NUL region traps");
    ZeusVal ok_sn_args[2] = { zeus_val_ptr(non_nul), zeus_val_u64(4u) };
    CHECK(zeus_interp_call(ctx, "bad_strnlen_oob", ok_sn_args, 2u, &rv) == ZEUS_OK &&
          rv.u64 == 4u, "strnlen exact region bound succeeds");
    CHECK(zeus_interp_call(ctx, "bad_snprintf_oob", oob_args, 2u, &rv) == ZEUS_ERR_TRAP,
          "snprintf cap past writable region traps");

    /* Pop scoped regions & verify they are immediately revoked */
    zeus_interp_host_region_pop(ctx, mark1);
    CHECK(!zeus_interp_ptr_valid(ctx, non_nul, 1u, false), "non_nul revoked by pop(mark1)");
    CHECK(zeus_interp_ptr_valid(ctx, out_buf, sizeof(out_buf), true), "out_buf still valid");
    zeus_interp_host_region_pop(ctx, mark0);
    CHECK(!zeus_interp_ptr_valid(ctx, out_buf, 1u, true), "out_buf revoked by pop(mark0)");

    zeus_free(ctx);
}

/* -------------------------------------------------------------------------
 * 2. Immutable ZeusVmProgram + 8-thread concurrent ZeusVmInstance stress test
 *    (shared read-only program, private .data/.tls/heap/host-fns/regions/reset)
 * ------------------------------------------------------------------------- */

typedef struct WorkerState {
    const ZeusVmProgram *prog;
    ZeusInterpFn fn_run;
    int tid;
    int fails;
} WorkerState;

static ZeusStatus vm_host_tag(ZeusVmInstance *inst, void *ud,
                              const ZeusVal *args, size_t argc, ZeusVal *out) {
    WorkerState *ws = (WorkerState *)ud;
    if (argc != 3u) { return ZEUS_ERR_INVALID_ARG; }
    if (zeus_vm_instance_get_userdata(inst) != (void *)ws) {
        ws->fails++;
        return ZEUS_ERR_TRAP;
    }
    const char *prefix = NULL;
    size_t plen = 0u;
    if (!zeus_vm_instance_read_cstr(inst, args[0].ptr, 64u, &prefix, &plen)) {
        ws->fails++;
        return ZEUS_ERR_TRAP;
    }
    char tmp[64];
    (void)snprintf(tmp, sizeof(tmp), "%s#%d", prefix, ws->tid);
    size_t wr = 0u;
    if (!zeus_vm_instance_write_cstr(inst, args[1].ptr, (size_t)args[2].u64, tmp, &wr)) {
        ws->fails++;
        return ZEUS_ERR_TRAP;
    }
    *out = zeus_val_i64((int64_t)ws->tid * 100 + (int64_t)wr);
    return ZEUS_OK;
}

static void *worker_thread_main(void *arg) {
    WorkerState *ws = (WorkerState *)arg;
    ZeusVmInstance *inst = zeus_vm_instance_new(ws->prog);
    if (inst == NULL) {
        ws->fails++;
        return NULL;
    }
    zeus_vm_instance_set_sandbox(inst, ZEUS_SANDBOX_STRICT | ZEUS_SANDBOX_PURE_MEM);
    zeus_vm_instance_set_userdata(inst, ws);
    zeus_vm_instance_set_step_limit(inst, 200000u);
    zeus_vm_instance_set_heap_limit(inst, 64u * 1024u);

    ZeusVmHostFnDesc htab[1] = {
        { "host_tag", vm_host_tag, ws }
    };
    if (zeus_vm_instance_add_host_fns(inst, htab, 1u) != ZEUS_OK) {
        ws->fails++;
        zeus_vm_instance_free(inst);
        return NULL;
    }

    char out_buf[64];
    for (int iter = 0; iter < 120; iter++) {
        if (iter % 15 == 0) {
            /* Reset instance restores initial .data (g_acc = 100) and frees tracked heap */
            if (zeus_vm_instance_reset(inst) != ZEUS_OK) {
                ws->fails++;
                break;
            }
            if (zeus_vm_instance_get_heap_used(inst) != 0u) {
                ws->fails++;
                break;
            }
        }
        zeus_vm_instance_reset_steps(inst);
        size_t mark = zeus_vm_instance_host_region_mark(inst);
        ZeusInterpSlice sl = { out_buf, sizeof(out_buf) };
        if (zeus_vm_instance_allow_slice(inst, sl, true) != ZEUS_OK) {
            ws->fails++;
            break;
        }
        ZeusVal args[3] = {
            zeus_val_i64((int64_t)(ws->tid + 1)),
            zeus_val_ptr(out_buf),
            zeus_val_u64(sizeof(out_buf))
        };
        ZeusVal rv = zeus_val_void();
        ZeusStatus st = zeus_vm_instance_call_fn(inst, ws->fn_run, args, 3u, &rv);
        zeus_vm_instance_host_region_pop(inst, mark);
        if (st != ZEUS_OK) {
            ws->fails++;
            break;
        }
        int step_in_epoch = (iter % 15) + 1;
        int64_t expected_acc = 100 + (int64_t)step_in_epoch * (int64_t)(ws->tid + 1);
        char expected_str[64];
        (void)snprintf(expected_str, sizeof(expected_str), "worker#%d", ws->tid);
        int64_t expected_tag = (int64_t)ws->tid * 100 + (int64_t)strlen(expected_str);
        int64_t expected_ret = expected_acc * 1000 + expected_tag;
        if (rv.i64 != expected_ret || strcmp(out_buf, expected_str) != 0) {
            fprintf(stderr, "thread %d iter %d mismatch: got (%lld, '%s') expected (%lld, '%s')\n",
                    ws->tid, iter, (long long)rv.i64, out_buf,
                    (long long)expected_ret, expected_str);
            ws->fails++;
            break;
        }
    }

    zeus_vm_instance_free(inst);
    return NULL;
}

static void test_vm_program_concurrent_and_zbc(void) {
    const char *src =
        "#include <zeus_pure_mem.h>\n"
        "extern long long host_tag(const char *prefix, char *out, size_t cap);\n"
        "static int g_acc = 100;\n"
        "static int *g_acc_ptr = &g_acc;\n"
        "static const char *const k_prefix = \"worker\";\n"
        "long long work(long long delta, char *out, size_t cap) {\n"
        "    *g_acc_ptr += (int)delta;\n"
        "    int *heap_p = (int *)malloc(sizeof(int) * 4u);\n"
        "    if (heap_p == NULL) { return -1; }\n"
        "    heap_p[0] = g_acc;\n"
        "    long long tag = host_tag(k_prefix, out, cap);\n"
        "    int cur = heap_p[0];\n"
        "    free(heap_p);\n"
        "    return (long long)cur * 1000 + tag;\n"
        "}\n";

    /* 1. Compile once into ZeusContext, freeze into ZeusVmProgram, free ZeusContext immediately! */
    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new for prog");
    zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT | ZEUS_SANDBOX_PURE_MEM);
    CHECK(zeus_add_string(ctx, "worker_prog.c", src, strlen(src)) == ZEUS_OK,
          "add worker_prog.c");
    ZeusVmProgram *prog_from_ctx = zeus_vm_program_from_ctx(ctx);
    CHECK(prog_from_ctx != NULL, "zeus_vm_program_from_ctx");
    zeus_free(ctx); /* Destroy compiler context BEFORE any execution! */

    /* 2. Round-trip through .zbc bytes -> independent ZeusVmProgram */
    uint8_t *zbc_buf = NULL;
    size_t zbc_len = 0u;
    CHECK(zeus_vm_program_save_zbc(prog_from_ctx, &zbc_buf, &zbc_len) == ZEUS_OK &&
          zbc_buf != NULL && zbc_len > 0u, "zeus_vm_program_save_zbc");
    zeus_vm_program_free(prog_from_ctx);

    ZeusStatus l_st = ZEUS_OK;
    ZeusVmProgram *prog = zeus_vm_program_load_zbc(zbc_buf, zbc_len, &l_st);
    zeus_free_buffer(zbc_buf);
    CHECK(prog != NULL && l_st == ZEUS_OK, "zeus_vm_program_load_zbc");

    ZeusInterpFn fn_work = zeus_vm_program_get_fn(prog, "work");
    CHECK(fn_work != ZEUS_INTERP_FN_INVALID, "zeus_vm_program_get_fn('work')");
    CHECK(zeus_vm_program_fn_count(prog) >= 1u, "fn_count >= 1");
    CHECK(zeus_vm_program_fn_name(prog, (uint32_t)fn_work) != NULL &&
          strcmp(zeus_vm_program_fn_name(prog, (uint32_t)fn_work), "work") == 0,
          "fn_name matches");

    /* 3. Launch 8 threads sharing 1 immutable ZeusVmProgram concurrently! */
    enum { NTHREADS = 8 };
    pthread_t tids[NTHREADS];
    WorkerState states[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) {
        states[i].prog = prog;
        states[i].fn_run = fn_work;
        states[i].tid = i;
        states[i].fails = 0;
        CHECK(pthread_create(&tids[i], NULL, worker_thread_main, &states[i]) == 0,
              "pthread_create");
    }
    for (int i = 0; i < NTHREADS; i++) {
        CHECK(pthread_join(tids[i], NULL) == 0, "pthread_join");
        CHECK(states[i].fails == 0, "worker thread zero failures");
    }

    zeus_vm_program_free(prog);
}

static void test_vm_instance_diags_and_safec_traps(void) {
    const char *src =
        "#include <stdint.h>\n"
        "int read_idx(int idx) {\n"
        "    int arr[4] = { 10, 20, 30, 40 };\n"
        "    return arr[idx];\n"
        "}\n"
        "int div_by(int a, int b) {\n"
        "    return a / b;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "trap test zeus_new");
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    CHECK(zeus_add_string(ctx, "plugin_trap.c", src, strlen(src)) == ZEUS_OK,
          "compile Safe C plugin for trap location test");

    ZeusVmProgram *prog_direct = zeus_vm_program_from_ctx(ctx);
    zeus_free(ctx);
    CHECK(prog_direct != NULL, "zeus_vm_program_from_ctx (Safe C)");

    /* Save and reload via .zbc to verify trap file:line + reason survive serialization */
    uint8_t *zbc_buf = NULL;
    size_t zbc_len = 0u;
    CHECK(zeus_vm_program_save_zbc(prog_direct, &zbc_buf, &zbc_len) == ZEUS_OK &&
          zbc_buf != NULL && zbc_len > 0u, "save Safe C .zbc");
    ZeusStatus lst = ZEUS_OK;
    ZeusVmProgram *prog_zbc = zeus_vm_program_load_zbc(zbc_buf, zbc_len, &lst);
    zeus_free_buffer(zbc_buf);
    CHECK(prog_zbc != NULL && lst == ZEUS_OK, "load Safe C .zbc");

    ZeusVmProgram *progs[2] = { prog_direct, prog_zbc };
    for (int pi = 0; pi < 2; pi++) {
        ZeusVmInstance *inst = zeus_vm_instance_new(progs[pi]);
        CHECK(inst != NULL, "zeus_vm_instance_new (trap test)");
        CHECK(zeus_vm_instance_diag_count(inst) == 0u, "initial diag_count == 0");

        /* Valid call: no diags */
        ZeusVal arg_ok = {0}, ret = {0};
        arg_ok.kind = ZEUS_VAL_I64;
        arg_ok.i64 = 2;
        CHECK(zeus_vm_instance_call(inst, "read_idx", &arg_ok, 1u, &ret) == ZEUS_OK &&
              ret.i64 == 30, "in-bounds read_idx(2) == 30");
        CHECK(zeus_vm_instance_diag_count(inst) == 0u, "diag_count still 0 after valid call");

        /* Out-of-bounds Safe C trap: exact file:line + reason in instance diags */
        ZeusVal arg_oob = {0};
        arg_oob.kind = ZEUS_VAL_I64;
        arg_oob.i64 = 9;
        CHECK(zeus_vm_instance_call(inst, "read_idx", &arg_oob, 1u, &ret) == ZEUS_ERR_TRAP,
              "read_idx(9) traps cleanly with ZEUS_ERR_TRAP");
        CHECK(zeus_vm_instance_diag_count(inst) >= 1u, "diag_count >= 1 after OOB trap");

        char dbuf[512];
        size_t need = zeus_vm_instance_format_diags(inst, dbuf, sizeof(dbuf));
        CHECK(need > 0u && strstr(dbuf, "plugin_trap.c:4:") != NULL &&
              strstr(dbuf, "out-of-bounds") != NULL,
              "OOB trap diagnostic reports plugin_trap.c:4 + out-of-bounds reason");

        /* Structured diagnostic API: zeus_vm_instance_diag_get + format_diags_json */
        const ZeusDiag *d0 = zeus_vm_instance_diag_get(inst, 0u);
        CHECK(d0 != NULL && d0->severity == ZEUS_DIAG_ERROR &&
              d0->loc.filename != NULL && strcmp(d0->loc.filename, "plugin_trap.c") == 0 &&
              d0->loc.line == 4u && d0->message != NULL &&
              strstr(d0->message, "out-of-bounds") != NULL,
              "zeus_vm_instance_diag_get returns exact structured trap diag");
        CHECK(zeus_vm_instance_diag_get(inst, 99u) == NULL, "diag_get OOB returns NULL");

        char jbuf[512];
        size_t jneed = zeus_vm_instance_format_diags_json(inst, jbuf, sizeof(jbuf));
        CHECK(jneed > 0u && jneed < sizeof(jbuf) &&
              strstr(jbuf, "\"file\":\"plugin_trap.c\"") != NULL &&
              strstr(jbuf, "\"line\":4,") != NULL &&
              strstr(jbuf, "\"severity\":\"error\"") != NULL &&
              strstr(jbuf, "out-of-bounds") != NULL,
              "zeus_vm_instance_format_diags_json produces structured JSON");

        zeus_vm_instance_clear_diags(inst);
        CHECK(zeus_vm_instance_diag_count(inst) == 0u, "diag_count == 0 after clear_diags");
        jneed = zeus_vm_instance_format_diags_json(inst, jbuf, sizeof(jbuf));
        CHECK(jneed == 2u && strcmp(jbuf, "[]") == 0, "empty format_diags_json == []");

        /* Division by zero Safe C trap: exact file:line + reason */
        ZeusVal dargs[2];
        memset(dargs, 0, sizeof(dargs));
        dargs[0].kind = ZEUS_VAL_I64; dargs[0].i64 = 42;
        dargs[1].kind = ZEUS_VAL_I64; dargs[1].i64 = 0;
        CHECK(zeus_vm_instance_call(inst, "div_by", dargs, 2u, &ret) == ZEUS_ERR_TRAP,
              "div_by(42, 0) traps cleanly");
        CHECK(zeus_vm_instance_diag_count(inst) >= 1u, "diag_count >= 1 after div-by-zero");
        need = zeus_vm_instance_format_diags(inst, dbuf, sizeof(dbuf));
        CHECK(need > 0u && strstr(dbuf, "plugin_trap.c:7:") != NULL &&
              strstr(dbuf, "division by zero") != NULL,
              "div-by-zero diagnostic reports plugin_trap.c:7 + division by zero");

        /* Reset clears diagnostics too */
        CHECK(zeus_vm_instance_reset(inst) == ZEUS_OK, "zeus_vm_instance_reset");
        CHECK(zeus_vm_instance_diag_count(inst) == 0u, "diag_count == 0 after reset");
        zeus_vm_instance_free(inst);
    }

    zeus_vm_program_free(prog_direct);
    zeus_vm_program_free(prog_zbc);
}

static ZeusStatus shared_host_add_cb(ZeusVmInstance *inst, void *userdata,
                                     const ZeusVal *args, size_t arg_count, ZeusVal *out_ret) {
    (void)inst;
    int64_t bias = userdata != NULL ? *(const int64_t *)userdata : 0;
    int64_t a = (arg_count >= 1u) ? args[0].i64 : 0;
    int64_t b = (arg_count >= 2u) ? args[1].i64 : 0;
    out_ret->kind = ZEUS_VAL_I64;
    out_ret->i64 = a + b + bias;
    return ZEUS_OK;
}

static ZeusStatus shared_host_yield_cb(ZeusVmInstance *inst, void *userdata,
                                       const ZeusVal *args, size_t arg_count, ZeusVal *out_ret) {
    (void)userdata;
    ZeusVal yv = {0};
    yv.kind = ZEUS_VAL_I64;
    yv.i64 = (arg_count >= 1u) ? args[0].i64 : 0;
    *out_ret = yv;
    return zeus_vm_instance_yield(inst, &yv);
}

typedef struct CoroWorkerState {
    const ZeusVmProgram *prog;
    int tid;
    int fails;
} CoroWorkerState;

static void *coro_worker_main(void *arg) {
    CoroWorkerState *ws = (CoroWorkerState *)arg;
    ZeusVmInstance *inst = zeus_vm_instance_new(ws->prog);
    if (inst == NULL) { ws->fails++; return NULL; }
    zeus_vm_instance_set_sandbox(inst, ZEUS_SANDBOX_STRICT | ZEUS_SANDBOX_PURE_MEM);

    /* Zero per-instance host-fn registration! Uses shared O(1) ZeusVmProgram host table! */
    ZeusVal init_a = {0};
    init_a.kind = ZEUS_VAL_I64;
    init_a.i64 = (int64_t)(ws->tid + 1) * 10;
    ZeusInterpCoro *c = zeus_vm_instance_coro_new(inst, "agent_step", &init_a, 1u);
    if (c == NULL) { ws->fails++; zeus_vm_instance_free(inst); return NULL; }

    ZeusVal out = {0};
    if (zeus_interp_coro_resume(c, NULL, &out) != ZEUS_ERR_YIELDED ||
        zeus_interp_coro_state(c) != ZEUS_CORO_SUSPENDED ||
        out.i64 != init_a.i64 + 100) {
        ws->fails++;
    }

    /* Snapshot suspended coroutine from inst -> restore onto a brand-new inst2! */
    uint8_t *snap = NULL;
    size_t snap_len = 0u;
    if (zeus_vm_instance_coro_snapshot(inst, c, &snap, &snap_len) != ZEUS_OK ||
        snap == NULL || snap_len == 0u) {
        ws->fails++;
    }
    zeus_interp_coro_free(c);
    zeus_vm_instance_free(inst);

    if (snap != NULL) {
        ZeusVmInstance *inst2 = zeus_vm_instance_new(ws->prog);
        if (inst2 == NULL) {
            ws->fails++;
        } else {
            zeus_vm_instance_set_sandbox(inst2, ZEUS_SANDBOX_STRICT | ZEUS_SANDBOX_PURE_MEM);
            ZeusInterpCoro *c2 = NULL;
            if (zeus_vm_instance_coro_restore(inst2, snap, snap_len, &c2) != ZEUS_OK ||
                c2 == NULL || zeus_interp_coro_state(c2) != ZEUS_CORO_SUSPENDED) {
                ws->fails++;
            } else {
                ZeusVal rval = {0};
                rval.kind = ZEUS_VAL_I64;
                rval.i64 = 7;
                ZeusVal fin = {0};
                if (zeus_interp_coro_resume(c2, &rval, &fin) != ZEUS_OK ||
                    zeus_interp_coro_state(c2) != ZEUS_CORO_DONE ||
                    fin.i64 != init_a.i64 + 100 + 7 + 5) {
                    ws->fails++;
                }
                zeus_interp_coro_free(c2);
            }
            zeus_vm_instance_free(inst2);
        }
        zeus_free_buffer(snap);
    }
    return NULL;
}

static void test_shared_prog_host_table_and_coros(void) {
    const char *src =
        "extern long long host_add(long long a, long long b);\n"
        "extern long long host_yield(long long v);\n"
        "static long long g_state = 5;\n"
        "long long agent_step(long long base) {\n"
        "    long long acc = host_add(base, 0);\n"
        "    long long resumed = host_yield(acc);\n"
        "    return acc + resumed + g_state;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "shared host table zeus_new");
    zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    CHECK(zeus_add_string(ctx, "coro_prog.c", src, strlen(src)) == ZEUS_OK,
          "compile coro_prog.c");
    ZeusVmProgram *prog = zeus_vm_program_from_ctx(ctx);
    zeus_free(ctx);
    CHECK(prog != NULL, "zeus_vm_program_from_ctx (coro)");

    /* Register 64 dummy + 2 real shared host functions ONCE on ZeusVmProgram (O(1) hash!) */
    static const int64_t k_bias = 100;
    char names[64][32];
    ZeusVmHostFnDesc descs[66];
    for (int i = 0; i < 64; i++) {
        (void)snprintf(names[i], sizeof(names[i]), "myte_dummy_host_fn_%02d", i);
        descs[i].name = names[i];
        descs[i].fn = shared_host_add_cb;
        descs[i].userdata = NULL;
    }
    descs[64].name = "host_add";
    descs[64].fn = shared_host_add_cb;
    descs[64].userdata = (void *)(uintptr_t)&k_bias;
    descs[65].name = "host_yield";
    descs[65].fn = shared_host_yield_cb;
    descs[65].userdata = NULL;
    CHECK(zeus_vm_program_add_host_fns(prog, descs, 66u) == ZEUS_OK,
          "zeus_vm_program_add_host_fns(66 entries)");

    /* Verify per-instance override beats program-level host fn */
    static const int64_t k_override_bias = 500;
    ZeusVmInstance *ov_inst = zeus_vm_instance_new(prog);
    CHECK(ov_inst != NULL, "override inst new");
    CHECK(zeus_vm_instance_add_host_fn(ov_inst, "host_add", shared_host_add_cb,
                                       (void *)(uintptr_t)&k_override_bias) == ZEUS_OK,
          "instance host_add override");
    ZeusVal ov_a = {0}, ov_y = {0};
    ov_a.kind = ZEUS_VAL_I64; ov_a.i64 = 1;
    ZeusInterpCoro *ov_c = zeus_vm_instance_coro_new(ov_inst, "agent_step", &ov_a, 1u);
    CHECK(ov_c != NULL, "override coro new");
    CHECK(zeus_interp_coro_resume(ov_c, NULL, &ov_y) == ZEUS_ERR_YIELDED && ov_y.i64 == 501,
          "per-instance host_add override took precedence (501)");
    zeus_interp_coro_free(ov_c);
    zeus_vm_instance_free(ov_inst);

    /* Launch 4 concurrent threads running yielding coroutines + snapshot/restore on shared prog */
    enum { NCORO_T = 4 };
    pthread_t tids[NCORO_T];
    CoroWorkerState cws[NCORO_T];
    for (int i = 0; i < NCORO_T; i++) {
        cws[i].prog = prog;
        cws[i].tid = i;
        cws[i].fails = 0;
        CHECK(pthread_create(&tids[i], NULL, coro_worker_main, &cws[i]) == 0,
              "pthread_create coro worker");
    }
    for (int i = 0; i < NCORO_T; i++) {
        CHECK(pthread_join(tids[i], NULL) == 0, "pthread_join coro worker");
        CHECK(cws[i].fails == 0, "coro worker zero failures");
    }

    zeus_vm_program_free(prog);
}

static void test_direct_in_memory_vm_program_freeze(void) {
    const char *src =
        "static int g_acc = 10;\n"
        "static _Thread_local int t_bias = 5;\n"
        "static const char *const g_msg = \"direct-freeze-ok\";\n"
        "static int *const g_ro_to_data = &g_acc;\n"
        "static int op_add(int a, int b) { return a + b; }\n"
        "static int op_mul(int a, int b) { return a * b; }\n"
        "typedef int (*OpFn)(int, int);\n"
        "static OpFn g_ops[2] = { op_add, op_mul };\n"
        "int run_case(int kind, int x) {\n"
        "    int base = *g_ro_to_data + t_bias;\n"
        "    *g_ro_to_data += x;\n"
        "    t_bias += 1;\n"
        "    switch (kind) {\n"
        "        case 0: return g_ops[0](base, x) + (int)g_msg[0];\n"
        "        case 1: return g_ops[1](base, x) + (int)g_msg[7];\n"
        "        default: return base;\n"
        "    }\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "direct freeze ctx");
    zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    CHECK(zeus_add_string(ctx, "direct_freeze.c", src, strlen(src)) == ZEUS_OK,
          "add direct_freeze.c");
    ZeusVmProgram *prog = zeus_vm_program_from_ctx(ctx);
    /* Immediately destroy compiler context to prove prog owns 100% of its memory */
    zeus_free(ctx);
    CHECK(prog != NULL, "direct zeus_vm_program_from_ctx succeeded");

    ZeusVmInstance *i1 = zeus_vm_instance_new(prog);
    ZeusVmInstance *i2 = zeus_vm_instance_new(prog);
    CHECK(i1 != NULL && i2 != NULL, "two instances from direct-frozen prog");

    ZeusVal args[2] = {0};
    args[0].kind = ZEUS_VAL_I64; args[0].i64 = 0;
    args[1].kind = ZEUS_VAL_I64; args[1].i64 = 7;
    ZeusVal r1 = {0}, r2 = {0}, r3 = {0};
    CHECK(zeus_vm_instance_call(i1, "run_case", args, 2u, &r1) == ZEUS_OK, "i1 call 1");
    CHECK(r1.i64 == (10 + 5 + 7 + (int)'d'), "i1 call 1 result matches");
    /* Second call on i1 sees mutated g_acc (17) and t_bias (6) */
    args[0].i64 = 1; args[1].i64 = 3;
    CHECK(zeus_vm_instance_call(i1, "run_case", args, 2u, &r2) == ZEUS_OK, "i1 call 2");
    CHECK(r2.i64 == ((17 + 6) * 3 + (int)'f'), "i1 call 2 result matches");
    /* Fresh i2 still starts from clean initial g_acc (10) and t_bias (5) */
    args[0].i64 = 0; args[1].i64 = 7;
    CHECK(zeus_vm_instance_call(i2, "run_case", args, 2u, &r3) == ZEUS_OK, "i2 call 1");
    CHECK(r3.i64 == r1.i64, "i2 isolated from i1 mutations");

    /* Also verify direct-frozen program still round-trips through .zbc identically */
    uint8_t *zbc = NULL;
    size_t zbc_len = 0u;
    CHECK(zeus_vm_program_save_zbc(prog, &zbc, &zbc_len) == ZEUS_OK && zbc_len > 0u,
          "save_zbc from direct-frozen prog");
    ZeusStatus zst = ZEUS_OK;
    ZeusVmProgram *zprog = zeus_vm_program_load_zbc(zbc, zbc_len, &zst);
    zeus_free_buffer(zbc);
    CHECK(zprog != NULL && zst == ZEUS_OK, "load_zbc round-trip of direct-frozen prog");
    ZeusVmInstance *i3 = zeus_vm_instance_new(zprog);
    ZeusVal r4 = {0};
    CHECK(i3 != NULL && zeus_vm_instance_call(i3, "run_case", args, 2u, &r4) == ZEUS_OK &&
          r4.i64 == r1.i64, "zbc round-trip matches direct-frozen result");

    zeus_vm_instance_free(i3);
    zeus_vm_program_free(zprog);
    zeus_vm_instance_free(i2);
    zeus_vm_instance_free(i1);
    zeus_vm_program_free(prog);
}

typedef struct VmTraceRec {
    ZeusVmTraceEvent ev;
    uint32_t depth;
    uint64_t steps;
    char name[32];
} VmTraceRec;

typedef struct VmTraceBuf {
    VmTraceRec items[64];
    uint32_t count;
    int balance;
} VmTraceBuf;

static void vm_trace_recorder(ZeusVmInstance *inst, ZeusVmTraceEvent ev,
                              uint32_t func_idx, const char *func_name,
                              uint32_t depth, uint64_t steps_executed,
                              void *userdata) {
    (void)inst;
    (void)func_idx;
    VmTraceBuf *tb = (VmTraceBuf *)userdata;
    if (tb->count < 64u) {
        VmTraceRec *r = &tb->items[tb->count++];
        r->ev = ev;
        r->depth = depth;
        r->steps = steps_executed;
        (void)snprintf(r->name, sizeof(r->name), "%s", func_name != NULL ? func_name : "");
    }
    tb->balance += (ev == ZEUS_VM_TRACE_ENTER) ? 1 : -1;
}

static void test_vm_trace_cb(void) {
    const char *src =
        "__attribute__((noinline)) static int leaf(int n) { return n * 2 + 1; }\n"
        "__attribute__((noinline)) static int mid(int n) { return leaf(n) + leaf(n + 1); }\n"
        "int entry(int n) { return mid(n); }\n"
        "int trap_fn(int *p) { return *p; }\n"
        "int call_trap(void) { return trap_fn((int *)0); }\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "trace ctx");
    zeus_set_opt_level(ctx, ZEUS_OPT_O1);
    CHECK(zeus_add_string(ctx, "trace_test.c", src, strlen(src)) == ZEUS_OK, "add trace_test.c");
    ZeusVmProgram *prog = zeus_vm_program_from_ctx(ctx);
    zeus_free(ctx);
    CHECK(prog != NULL, "freeze trace prog");

    ZeusVmInstance *inst = zeus_vm_instance_new(prog);
    CHECK(inst != NULL, "trace inst");

    /* 1. Active trace callback records balanced nested enter/exit events */
    VmTraceBuf tb;
    memset(&tb, 0, sizeof(tb));
    zeus_vm_instance_set_trace_cb(inst, vm_trace_recorder, &tb);
    ZeusVal arg = zeus_val_i64(4);
    ZeusVal ret = {0};
    CHECK(zeus_vm_instance_call(inst, "entry", &arg, 1u, &ret) == ZEUS_OK, "call traced entry");
    CHECK(ret.i64 == 20, "traced entry result == 20");
    CHECK(tb.balance == 0, "trace enter/exit balanced");
    CHECK(tb.count == 8u, "expected 8 trace events (4 enters + 4 exits)");
    if (tb.count == 8u) {
        CHECK(tb.items[0].ev == ZEUS_VM_TRACE_ENTER && strcmp(tb.items[0].name, "entry") == 0 && tb.items[0].depth == 1u, "ev0 enter entry");
        CHECK(tb.items[1].ev == ZEUS_VM_TRACE_ENTER && strcmp(tb.items[1].name, "mid") == 0 && tb.items[1].depth == 2u, "ev1 enter mid");
        CHECK(tb.items[2].ev == ZEUS_VM_TRACE_ENTER && strcmp(tb.items[2].name, "leaf") == 0 && tb.items[2].depth == 3u, "ev2 enter leaf#1");
        CHECK(tb.items[3].ev == ZEUS_VM_TRACE_EXIT && strcmp(tb.items[3].name, "leaf") == 0 && tb.items[3].depth == 3u, "ev3 exit leaf#1");
        CHECK(tb.items[4].ev == ZEUS_VM_TRACE_ENTER && strcmp(tb.items[4].name, "leaf") == 0 && tb.items[4].depth == 3u, "ev4 enter leaf#2");
        CHECK(tb.items[5].ev == ZEUS_VM_TRACE_EXIT && strcmp(tb.items[5].name, "leaf") == 0 && tb.items[5].depth == 3u, "ev5 exit leaf#2");
        CHECK(tb.items[6].ev == ZEUS_VM_TRACE_EXIT && strcmp(tb.items[6].name, "mid") == 0 && tb.items[6].depth == 2u, "ev6 exit mid");
        CHECK(tb.items[7].ev == ZEUS_VM_TRACE_EXIT && strcmp(tb.items[7].name, "entry") == 0 && tb.items[7].depth == 1u, "ev7 exit entry");
        CHECK(tb.items[7].steps >= tb.items[0].steps, "monotonic step counter across trace events");
    }

    /* 2. Trap unwind still emits balanced exits */
    memset(&tb, 0, sizeof(tb));
    zeus_vm_instance_set_sandbox(inst, ZEUS_SANDBOX_PURE_MEM);
    CHECK(zeus_vm_instance_call(inst, "call_trap", NULL, 0u, &ret) == ZEUS_ERR_TRAP, "call_trap traps");
    CHECK(tb.balance == 0 && tb.count == 4u, "trap unwind emits balanced exits for call_trap + trap_fn");

    /* 3. Disabling trace callback (NULL) produces 0 events and identical results */
    memset(&tb, 0, sizeof(tb));
    zeus_vm_instance_set_sandbox(inst, ZEUS_SANDBOX_NONE);
    zeus_vm_instance_set_trace_cb(inst, NULL, NULL);
    CHECK(zeus_vm_instance_call(inst, "entry", &arg, 1u, &ret) == ZEUS_OK && ret.i64 == 20,
          "untraced call matches traced result");
    CHECK(tb.count == 0u, "zero events emitted when trace_cb == NULL");

    zeus_vm_instance_free(inst);
    zeus_vm_program_free(prog);
}

int main(void) {
    test_ctx_ffi_ergonomics_and_pure_mem();
    test_vm_program_concurrent_and_zbc();
    test_vm_instance_diags_and_safec_traps();
    test_shared_prog_host_table_and_coros();
    test_direct_in_memory_vm_program_freeze();
    test_vm_trace_cb();
    if (g_fails != 0) {
        fprintf(stderr, "test_interp_program: %d FAILURE(S)\n", g_fails);
        return 1;
    }
    printf("test_interp_program: ALL SUITES PASSED (pure_mem + FFI ergonomics + shared O(1) host table + structured diags + 8-thread prog + concurrent coros/snapshots + trace_cb)\n");
    return 0;
}
