#include "zeus.h"
#include "core/zeus_core.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__) || defined(__linux__)
#include <pthread.h>
#endif

static int host_scale(int x, int factor) {
    return x * factor + 13;
}

static void test_multi_tu_jit(ZeusOptLevel opt) {
    const char *tu1 =
        "static int secret = 100;\n"
        "static int local_mix(int v) { return v + secret; }\n"
        "int g_shared = 5;\n"
        "extern int host_scale(int x, int factor);\n"
        "int mod_compute(int x) {\n"
        "    g_shared += x;\n"
        "    return host_scale(local_mix(x), 3);\n"
        "}\n";

    const char *tu2 =
        "/* Deliberately identical static symbol names to verify TU isolation! */\n"
        "static int secret = 7;\n"
        "static int local_mix(int v) { return v * secret; }\n"
        "extern int g_shared;\n"
        "extern int mod_compute(int x);\n"
        "int mod_combine(int a, int b) {\n"
        "    int r1 = mod_compute(a);\n"
        "    int r2 = local_mix(b);\n"
        "    return r1 + r2 + g_shared;\n"
        "}\n";

    const char *tu3 =
        "extern int mod_combine(int a, int b);\n"
        "int entry(int a, int b) {\n"
        "    return mod_combine(a, b) + 1;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    ZEUS_ASSERT(ctx != NULL);
    ZEUS_ASSERT(zeus_set_opt_level(ctx, opt) == ZEUS_OK);
    uintptr_t cb_addr = (uintptr_t)(void (*)(void))host_scale;
    void *cb_ptr = NULL;
    memcpy(&cb_ptr, &cb_addr, sizeof(cb_ptr));
    ZEUS_ASSERT(zeus_add_symbol(ctx, "host_scale", cb_ptr) == ZEUS_OK);

    ZEUS_ASSERT(zeus_add_string(ctx, "tu1.c", tu1, strlen(tu1)) == ZEUS_OK);
    ZEUS_ASSERT(zeus_add_string(ctx, "tu2.c", tu2, strlen(tu2)) == ZEUS_OK);
    ZEUS_ASSERT(zeus_add_string(ctx, "tu3.c", tu3, strlen(tu3)) == ZEUS_OK);
    ZEUS_ASSERT(zeus_jit_finalize(ctx) == ZEUS_OK);

    void *sym = zeus_jit_get_symbol(ctx, "entry");
    ZEUS_ASSERT(sym != NULL);
    typedef int (*EntryFn)(int, int);
    EntryFn fn = NULL;
    uintptr_t fa = (uintptr_t)sym;
    memcpy(&fn, &fa, sizeof(fn));

    /* Call 1: a=10, b=4 -> g_shared=15, r1=(10+100)*3+13=343, r2=28, total=343+28+15+1=387 */
    int res1 = fn(10, 4);
    ZEUS_ASSERT(res1 == 387);
    /* Call 2: a=2, b=3 -> g_shared=17, r1=(2+100)*3+13=319, r2=21, total=319+21+17+1=358 */
    int res2 = fn(2, 3);
    ZEUS_ASSERT(res2 == 358);

    zeus_free(ctx);
}

#if defined(__APPLE__) || defined(__linux__)
typedef struct ThreadArg {
    int tid;
    int iters;
    int passed;
} ThreadArg;

static int host_thread_op(int tid, int v) {
    return tid * 1000 + v * 7;
}

static void *mt_jit_worker(void *arg) {
    ThreadArg *ta = (ThreadArg *)arg;
    const ZeusOptLevel opts[3] = { ZEUS_OPT_O0, ZEUS_OPT_O1, ZEUS_OPT_O2 };
    uintptr_t cb_addr = (uintptr_t)(void (*)(void))host_thread_op;
    void *cb_ptr = NULL;
    memcpy(&cb_ptr, &cb_addr, sizeof(cb_ptr));

    for (int it = 0; it < ta->iters; it++) {
        char tu_a[512];
        char tu_b[512];
        (void)snprintf(tu_a, sizeof(tu_a),
                       "static int k = %d;\n"
                       "extern int host_thread_op(int tid, int v);\n"
                       "int helper(int x) {\n"
                       "    int s = 0;\n"
                       "    for (int i = 0; i < x; i++) { s += i + k; }\n"
                       "    return host_thread_op(%d, s);\n"
                       "}\n",
                       ta->tid + it + 1, ta->tid);
        (void)snprintf(tu_b, sizeof(tu_b),
                       "extern int helper(int x);\n"
                       "int run(int n) { return helper(n) ^ %d; }\n",
                       (ta->tid * 31 + it) & 0xff);

        ZeusContext *ctx = zeus_new();
        ZEUS_ASSERT(ctx != NULL);
        ZEUS_ASSERT(zeus_set_opt_level(ctx, opts[it % 3]) == ZEUS_OK);
        ZEUS_ASSERT(zeus_add_symbol(ctx, "host_thread_op", cb_ptr) == ZEUS_OK);
        ZEUS_ASSERT(zeus_add_string(ctx, "worker_a.c", tu_a, strlen(tu_a)) == ZEUS_OK);
        ZEUS_ASSERT(zeus_add_string(ctx, "worker_b.c", tu_b, strlen(tu_b)) == ZEUS_OK);
        ZEUS_ASSERT(zeus_jit_finalize(ctx) == ZEUS_OK);

        void *sym = zeus_jit_get_symbol(ctx, "run");
        ZEUS_ASSERT(sym != NULL);
        typedef int (*RunFn)(int);
        RunFn fn = NULL;
        uintptr_t fa = (uintptr_t)sym;
        memcpy(&fn, &fa, sizeof(fn));

        int n = 10 + (it % 5);
        int k = ta->tid + it + 1;
        int expected_s = 0;
        for (int i = 0; i < n; i++) { expected_s += i + k; }
        int expected = host_thread_op(ta->tid, expected_s) ^ ((ta->tid * 31 + it) & 0xff);
        int got = fn(n);
        ZEUS_ASSERT(got == expected);
        zeus_free(ctx);
        ta->passed++;
    }
    return NULL;
}

static void test_mt_concurrent_jit(void) {
    enum { NTHREADS = 8, ITERS = 10 };
    pthread_t th[NTHREADS];
    ThreadArg args[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) {
        args[i].tid = i;
        args[i].iters = ITERS;
        args[i].passed = 0;
        ZEUS_ASSERT(pthread_create(&th[i], NULL, mt_jit_worker, &args[i]) == 0);
    }
    int total = 0;
    for (int i = 0; i < NTHREADS; i++) {
        ZEUS_ASSERT(pthread_join(th[i], NULL) == 0);
        ZEUS_ASSERT(args[i].passed == ITERS);
        total += args[i].passed;
    }
    printf("test_jit_multi_mt: 8-thread concurrent multi-TU JIT stress (%d compiles+runs) PASS!\n",
           total);
}
#endif

int main(void) {
    test_multi_tu_jit(ZEUS_OPT_O0);
    test_multi_tu_jit(ZEUS_OPT_O1);
    test_multi_tu_jit(ZEUS_OPT_O2);
    printf("test_jit_multi_mt: 3-TU in-memory JIT linking (-O0/-O1/-O2) PASS!\n");
#if defined(__APPLE__) || defined(__linux__)
    test_mt_concurrent_jit();
#endif
    return 0;
}
