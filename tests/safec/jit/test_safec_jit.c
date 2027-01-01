#include "zeus.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct DiagCapture {
    int errors;
    int saw_sc_code;
    char last_msg[512];
} DiagCapture;

static void capture_diag(const ZeusDiag *d, void *userdata) {
    DiagCapture *c = (DiagCapture *)userdata;
    if (d == NULL || c == NULL) { return; }
    if (d->severity == ZEUS_DIAG_ERROR) {
        c->errors++;
        if (d->message != NULL) {
            if (strstr(d->message, "[SC") != NULL) {
                c->saw_sc_code = 1;
            }
            (void)snprintf(c->last_msg, sizeof(c->last_msg), "%s", d->message);
        }
    }
}

static int test_reject_unsafe(void) {
    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return 1; }
    DiagCapture cap;
    memset(&cap, 0, sizeof(cap));
    zeus_set_diag_cb(ctx, capture_diag, &cap);
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);

    const char *bad_src =
        "int bad(int *_Nullable p) { return *p; }\n";
    ZeusStatus st = zeus_compile_string(ctx, "bad_jit.c", bad_src, strlen(bad_src));
    zeus_free(ctx);

    if (st == ZEUS_OK || cap.errors == 0 || !cap.saw_sc_code) {
        fprintf(stderr, "FAIL: test_reject_unsafe (st=%d errors=%d saw_sc=%d msg=%s)\n",
                (int)st, cap.errors, cap.saw_sc_code, cap.last_msg);
        return 1;
    }
    return 0;
}

static int test_jit_exec_proven(void) {
    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return 1; }
    DiagCapture cap;
    memset(&cap, 0, sizeof(cap));
    zeus_set_diag_cb(ctx, capture_diag, &cap);
    (void)zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_PROVEN);

    const char *src =
        "__bounds_proven\n"
        "int dot_jit(const int *__counted_by(n) a, const int *__counted_by(n) b, int n) {\n"
        "    int s = 0;\n"
        "    for (int i = 0; i < n; i++) { s += a[i] * b[i]; }\n"
        "    return s;\n"
        "}\n"
        "int run_test(void) {\n"
        "    int a[4] = {1, 2, 3, 4};\n"
        "    int b[4] = {10, 20, 30, 40};\n"
        "    return dot_jit(a, b, 4);\n"
        "}\n";

    ZeusStatus st = zeus_compile_string(ctx, "good_jit.c", src, strlen(src));
    if (st != ZEUS_OK) {
        fprintf(stderr, "FAIL: test_jit_exec_proven compile error: %s\n", cap.last_msg);
        zeus_free(ctx);
        return 1;
    }

    if (zeus_jit_finalize(ctx) != ZEUS_OK) {
        fprintf(stderr, "FAIL: test_jit_exec_proven finalize failed\n");
        zeus_free(ctx);
        return 1;
    }

    typedef int (*RunFn)(void);
    void *sym = zeus_jit_get_symbol(ctx, "run_test");
    if (sym == NULL) {
        fprintf(stderr, "FAIL: test_jit_exec_proven missing symbol\n");
        zeus_free(ctx);
        return 1;
    }
    RunFn fn;
    memcpy(&fn, &sym, sizeof(fn));
    int r = fn();
    zeus_free(ctx);

    if (r != 300) {
        fprintf(stderr, "FAIL: test_jit_exec_proven got %d expected 300\n", r);
        return 1;
    }
    return 0;
}

typedef struct WorkerArg {
    int tid;
    int failed;
} WorkerArg;

static void *concurrent_worker(void *arg) {
    WorkerArg *wa = (WorkerArg *)arg;
    for (int iter = 0; iter < 8; iter++) {
        ZeusContext *ctx = zeus_new();
        if (ctx == NULL) { wa->failed = 1; return NULL; }
        DiagCapture cap;
        memset(&cap, 0, sizeof(cap));
        zeus_set_diag_cb(ctx, capture_diag, &cap);
        (void)zeus_set_opt_level(ctx, (iter & 1) ? ZEUS_OPT_O2 : ZEUS_OPT_O0);
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);

        char src[512];
        int k = wa->tid * 100 + iter + 1;
        (void)snprintf(src, sizeof(src),
                       "int compute(int x) {\n"
                       "    int arr[4] = {%d, 2, 3, 4};\n"
                       "    int s = x;\n"
                       "    for (int i = 0; i < 4; i++) { s += arr[i]; }\n"
                       "    return s;\n"
                       "}\n",
                       k);

        ZeusStatus st = zeus_compile_string(ctx, "mt_jit.c", src, strlen(src));
        if (st != ZEUS_OK) {
            fprintf(stderr, "FAIL: worker %d iter %d compile: %s\n", wa->tid, iter, cap.last_msg);
            zeus_free(ctx);
            wa->failed = 1;
            return NULL;
        }
        if (zeus_jit_finalize(ctx) != ZEUS_OK) {
            zeus_free(ctx);
            wa->failed = 1;
            return NULL;
        }
        typedef int (*CompFn)(int);
        void *sym = zeus_jit_get_symbol(ctx, "compute");
        if (sym == NULL) {
            zeus_free(ctx);
            wa->failed = 1;
            return NULL;
        }
        CompFn fn;
        memcpy(&fn, &sym, sizeof(fn));
        int got = fn(10);
        int want = 10 + k + 2 + 3 + 4;
        zeus_free(ctx);
        if (got != want) {
            fprintf(stderr, "FAIL: worker %d iter %d got %d want %d\n", wa->tid, iter, got, want);
            wa->failed = 1;
            return NULL;
        }
    }
    return NULL;
}

static int test_multicontext_concurrent(void) {
    pthread_t threads[4];
    WorkerArg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].tid = i;
        args[i].failed = 0;
        if (pthread_create(&threads[i], NULL, concurrent_worker, &args[i]) != 0) {
            return 1;
        }
    }
    int fail = 0;
    for (int i = 0; i < 4; i++) {
        (void)pthread_join(threads[i], NULL);
        if (args[i].failed) { fail = 1; }
    }
    return fail;
}

int main(void) {
    if (test_reject_unsafe() != 0) { return 1; }
    if (test_jit_exec_proven() != 0) { return 1; }
    if (test_multicontext_concurrent() != 0) { return 1; }
    printf("test_safec_jit: ALL 3 SUITES PASSED (reject + proven JIT + 4x8 concurrent contexts)\n");
    return 0;
}
