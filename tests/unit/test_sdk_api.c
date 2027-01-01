#include "zeus.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);              \
            return 1;                                                                    \
        }                                                                                \
    } while (0)

static ZeusStatus cb_mul(ZeusContext *ctx, void *ud, const ZeusVal *args, size_t n, ZeusVal *ret) {
    (void)ctx;
    int64_t k = *(const int64_t *)ud;
    if (n != 1u) { return ZEUS_ERR_INVALID_ARG; }
    *ret = zeus_val_i64(args[0].i64 * k);
    return ZEUS_OK;
}

static void *concurrent_worker(void *arg) {
    int id = *(const int *)arg;
    const char *src = "int f(int x) { return x * x + 7; }\n";
    for (int i = 0; i < 10; i++) {
        ZeusContext *c = zeus_new();
        if (c == NULL) { return (void *)1; }
        (void)zeus_set_opt_level(c, (i & 1) ? ZEUS_OPT_O2 : ZEUS_OPT_O0);
        if ((i & 1) == 0) {
            if (zeus_compile_string(c, "w.c", src, strlen(src)) != ZEUS_OK ||
                zeus_jit_finalize(c) != ZEUS_OK) {
                zeus_free(c);
                return (void *)2;
            }
            void *sym = zeus_jit_get_symbol(c, "f");
            typedef int (*Fn)(int);
            Fn fn = NULL;
            uintptr_t a = (uintptr_t)sym;
            memcpy(&fn, &a, sizeof(fn));
            if (fn(id) != id * id + 7) { zeus_free(c); return (void *)3; }
        } else {
            if (zeus_add_string(c, "w.c", src, strlen(src)) != ZEUS_OK ||
                zeus_interp_finalize(c) != ZEUS_OK) {
                zeus_free(c);
                return (void *)4;
            }
            ZeusVal in = zeus_val_i64(id);
            ZeusVal out = zeus_val_void();
            if (zeus_interp_call(c, "f", &in, 1u, &out) != ZEUS_OK ||
                out.i64 != (int64_t)id * id + 7) {
                zeus_free(c);
                return (void *)5;
            }
        }
        zeus_free(c);
    }
    return NULL;
}

int main(void) {
    /* 1. Version & target surface */
    CHECK(ZEUS_VERSION_MAJOR == 0);
    CHECK(ZEUS_VERSION_MINOR >= 1);
    CHECK(strcmp(zeus_version(), ZEUS_VERSION_STRING) == 0);
    CHECK(zeus_target_name(ZEUS_TARGET_ARM64_DARWIN) != NULL);
    CHECK(zeus_target_name(ZEUS_TARGET_WASM32) != NULL);

    /* 2. Null-arg defensive checks */
    CHECK(zeus_compile_string(NULL, "a.c", "", 0u) == ZEUS_ERR_INVALID_ARG);
    CHECK(zeus_jit_finalize(NULL) == ZEUS_ERR_INVALID_ARG);
    CHECK(zeus_interp_finalize(NULL) == ZEUS_ERR_INVALID_ARG);
    CHECK(zeus_interp_call(NULL, "f", NULL, 0u, NULL) == ZEUS_ERR_INVALID_ARG);
    zeus_free(NULL);

    /* 3. Error recovery (syntax error -> clean diagnostic -> compile valid code in same context) */
    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL);
    const char *bad = "int broken( { return ;;\n";
    CHECK(zeus_compile_string(ctx, "bad.c", bad, strlen(bad)) == ZEUS_ERR_COMPILE);
    CHECK(zeus_error_count(ctx) >= 1u);
    CHECK(zeus_diag_count(ctx) >= 1u);
    CHECK(zeus_diag_get(ctx, 0u) != NULL);

    const char *good =
        "extern long long host_mul(long long x);\n"
        "long long entry(long long x) { return host_mul(x) + 1; }\n";
    int64_t factor = 9;
    CHECK(zeus_interp_add_host_fn(ctx, "host_mul", cb_mul, &factor) == ZEUS_OK);
    CHECK(zeus_add_string(ctx, "good.c", good, strlen(good)) == ZEUS_OK);
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK);
    ZeusVal a = zeus_val_i64(5);
    ZeusVal r = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "entry", &a, 1u, &r) == ZEUS_OK);
    CHECK(r.i64 == 46);
    zeus_free(ctx);

    /* 4. Multi-threaded concurrent JIT + Interpreter contexts */
    pthread_t th[4];
    int ids[4] = {2, 3, 4, 5};
    for (int i = 0; i < 4; i++) {
        CHECK(pthread_create(&th[i], NULL, concurrent_worker, &ids[i]) == 0);
    }
    for (int i = 0; i < 4; i++) {
        void *res = NULL;
        CHECK(pthread_join(th[i], &res) == 0);
        CHECK(res == NULL);
    }

    printf("test_sdk_api: ALL PASSED (version=%s, error recovery, JIT+interp, 4-thread concurrent)\n",
           zeus_version());
    return 0;
}
