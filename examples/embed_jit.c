/*
 * examples/embed_jit.c — Sub-15 us Hot-Kernel C11 JIT with Host Callbacks & Safe C
 *
 * Build against the SDK:
 *   cc -std=c11 -O2 -Ibuild/sdk/include build/sdk/examples/embed_jit.c \
 *      build/sdk/lib/libzeus.a -lm -o embed_jit
 */
#include "zeus.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct HostStats {
    int64_t calls;
    int64_t bias;
} HostStats;

static int64_t host_apply_bias(HostStats *st, int64_t x) {
    st->calls++;
    return x + st->bias;
}

static void on_diag(const ZeusDiag *d, void *userdata) {
    int *count = (int *)userdata;
    if (count != NULL) { (*count)++; }
    if (d->severity >= ZEUS_DIAG_ERROR) {
        fprintf(stderr, "  [zeus %s:%u] %s\n",
                d->loc.filename != NULL ? d->loc.filename : "<mem>",
                d->loc.line, d->message != NULL ? d->message : "");
    }
}

int main(void) {
    /* 1. Compile & execute a hot C11 kernel via in-process W^X JIT with host callback */
    const char *kernel_src =
        "#include <stdint.h>\n"
        "extern int64_t host_apply_bias(void *st, int64_t x);\n"
        "int64_t score_items(void *st, const int32_t *items, int n) {\n"
        "    int64_t sum = 0;\n"
        "    for (int i = 0; i < n; i++) {\n"
        "        sum += host_apply_bias(st, (int64_t)items[i] * 3);\n"
        "    }\n"
        "    return sum;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return 1; }

    int diag_cnt = 0;
    zeus_set_diag_cb(ctx, on_diag, &diag_cnt);
    (void)zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    uintptr_t cb_addr = 0u;
    int64_t (*cb_fn)(HostStats *, int64_t) = host_apply_bias;
    memcpy(&cb_addr, &cb_fn, sizeof(cb_addr));
    (void)zeus_add_symbol(ctx, "host_apply_bias", (void *)cb_addr);

    if (zeus_compile_string(ctx, "kernel.c", kernel_src, strlen(kernel_src)) != ZEUS_OK ||
        zeus_jit_finalize(ctx) != ZEUS_OK) {
        fprintf(stderr, "JIT compilation failed\n");
        zeus_free(ctx);
        return 1;
    }

    typedef int64_t (*ScoreFn)(HostStats *, const int32_t *, int);
    void *sym = zeus_jit_get_symbol(ctx, "score_items");
    if (sym == NULL) {
        zeus_free(ctx);
        return 1;
    }
    ScoreFn score_fn = NULL;
    uintptr_t fn_addr = (uintptr_t)sym;
    memcpy(&score_fn, &fn_addr, sizeof(score_fn));

    HostStats stats = {0, 10};
    int32_t items[4] = {1, 2, 3, 4};
    int64_t total = score_fn(&stats, items, 4);
    printf("embed_jit: score=%lld host_calls=%lld\n",
           (long long)total, (long long)stats.calls);
    zeus_free(ctx);
    if (total != 70 || stats.calls != 4) { return 1; }

    /* 2. Demonstrate clean Safe C static rejection without aborting host */
    const char *bad_safec =
        "int bad(void) {\n"
        "    int *p = 0;\n"
        "    return *p;\n"
        "}\n";
    ZeusContext *sctx = zeus_new();
    int sc_diags = 0;
    zeus_set_diag_cb(sctx, on_diag, &sc_diags);
    zeus_set_safe_c(sctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_PROVEN);
    ZeusStatus st = zeus_compile_string(sctx, "bad_safec.c", bad_safec, strlen(bad_safec));
    printf("embed_jit: Safe C rejected null deref cleanly (status=%d errors=%zu)\n",
           (int)st, zeus_error_count(sctx));
    zeus_free(sctx);
    if (st == ZEUS_OK || sc_diags == 0) { return 1; }

    return 0;
}
