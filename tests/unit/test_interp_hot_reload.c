#include "zeus.h"

#include <math.h>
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

static bool has_diag_substring(const ZeusContext *ctx, ZeusDiagSeverity sev, const char *needle) {
    size_t n = zeus_diag_count(ctx);
    for (size_t i = 0u; i < n; i++) {
        const ZeusDiag *d = zeus_diag_get(ctx, i);
        if (d != NULL && d->severity == sev && d->message != NULL &&
            strstr(d->message, needle) != NULL) {
            return true;
        }
    }
    return false;
}

static ZeusStatus host_yield_i64(ZeusContext *ctx, void *ud,
                                const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    (void)ud;
    (void)out_ret;
    ZeusVal yv = (argc >= 1u) ? args[0] : zeus_val_i64(0);
    return zeus_interp_yield(ctx, &yv);
}

static void test_atomic_rollback_on_errors(void) {
    const char *v1 =
        "_Thread_local int counter = 10;\n"
        "int bump(int d) { counter += d; return counter; }\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new");
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    CHECK(zeus_add_string(ctx, "app.c", v1, strlen(v1)) == ZEUS_OK, "add v1");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize v1");

    ZeusVal d5 = zeus_val_i64(5);
    ZeusVal rv = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "bump", &d5, 1u, &rv) == ZEUS_OK && rv.i64 == 15, "v1 bump -> 15");

    /* 1. Syntax error in reload -> must fail atomically and preserve counter == 15 */
    const char *bad_syn = "_Thread_local int counter = 0; int bump(int d) { return counter + ; }\n";
    CHECK(zeus_interp_hot_reload_string(ctx, "app.c", bad_syn, strlen(bad_syn)) == ZEUS_ERR_COMPILE,
          "syntax error reload returns ZEUS_ERR_COMPILE");
    CHECK(zeus_interp_call(ctx, "bump", &d5, 1u, &rv) == ZEUS_OK && rv.i64 == 20,
          "v1 state intact after syntax error (20)");

    /* 2. Safe C violation (uninitialized local / unsync global) -> atomic rollback */
    const char *bad_sc =
        "_Thread_local int counter = 0;\n"
        "int bump(int d) { int x; return x + d; }\n";
    CHECK(zeus_interp_hot_reload_string(ctx, "app.c", bad_sc, strlen(bad_sc)) == ZEUS_ERR_COMPILE,
          "Safe C error reload returns ZEUS_ERR_COMPILE");
    CHECK(zeus_interp_call(ctx, "bump", &d5, 1u, &rv) == ZEUS_OK && rv.i64 == 25,
          "v1 state intact after Safe C error (25)");

    /* 3. Valid hot-reload changes behavior while preserving counter == 25 */
    zeus_clear_diags(ctx);
    CHECK(zeus_diag_count(ctx) == 0u && zeus_error_count(ctx) == 0u, "zeus_clear_diags clears stale errors");
    const char *v2 =
        "_Thread_local int counter = 999;\n"
        "int bump(int d) { counter += d * 10; return counter; }\n";
    CHECK(zeus_interp_hot_reload_string(ctx, "app.c", v2, strlen(v2)) == ZEUS_OK, "v2 reload OK");
    CHECK(zeus_error_count(ctx) == 0u, "fresh reload has 0 errors");
    CHECK(zeus_interp_call(ctx, "bump", &d5, 1u, &rv) == ZEUS_OK && rv.i64 == 75,
          "v2 preserved counter=25 and added 50 -> 75");

    zeus_free(ctx);
}

static void test_scalar_widening_heap_and_rodata_ptrs(void) {
    const char *v1 =
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "void *malloc(size_t n);\n"
        "void free(void *p);\n"
        "int g_count = 0;\n"
        "float g_ratio = 1.5f;\n"
        "int64_t *g_heap = 0;\n"
        "const char *g_label = \"initial\";\n"
        "int (*g_cb)(int) = 0;\n"
        "int helper(int x) { return x + 1; }\n"
        "void setup(void) {\n"
        "    g_count = 42;\n"
        "    g_ratio = 2.25f;\n"
        "    g_heap = (int64_t *)malloc(3 * sizeof(int64_t));\n"
        "    g_heap[0] = 100; g_heap[1] = 200; g_heap[2] = 300;\n"
        "    g_label = \"old_literal_only_in_v1\";\n"
        "    g_cb = helper;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new");
    CHECK(zeus_add_string(ctx, "m.c", v1, strlen(v1)) == ZEUS_OK, "add v1");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize v1");
    CHECK(zeus_interp_call(ctx, "setup", NULL, 0u, NULL) == ZEUS_OK, "setup");

    /* v2: widen int->int64_t, float->double, keep heap ptr, keep rodata str, update helper()! */
    const char *v2 =
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "void free(void *p);\n"
        "int64_t g_count = 0;\n"
        "double g_ratio = 0.0;\n"
        "int64_t *g_heap = 0;\n"
        "const char *g_label = \"new_default\";\n"
        "int (*g_cb)(int) = 0;\n"
        "int helper(int x) { return x * 10; }\n"
        "int64_t check_all(void) {\n"
        "    if (g_count != 42) return -1;\n"
        "    if (g_ratio < 2.24 || g_ratio > 2.26) return -2;\n"
        "    if (!g_heap || g_heap[0] != 100 || g_heap[1] != 200 || g_heap[2] != 300) return -3;\n"
        "    if (!g_label || g_label[0] != 'o' || g_label[4] != 'l') return -4;\n"
        "    if (!g_cb || g_cb(5) != 50) return -5;\n"
        "    free(g_heap);\n"
        "    g_heap = 0;\n"
        "    return 1;\n"
        "}\n";

    CHECK(zeus_interp_hot_reload_string(ctx, "m.c", v2, strlen(v2)) == ZEUS_OK, "reload v2");
    CHECK(has_diag_substring(ctx, ZEUS_DIAG_NOTE, "converted 'g_count'"), "widening note g_count");
    CHECK(has_diag_substring(ctx, ZEUS_DIAG_NOTE, "converted 'g_ratio'"), "widening note g_ratio");

    ZeusVal rv = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "check_all", NULL, 0u, &rv) == ZEUS_OK && rv.i64 == 1,
          "widened scalars + live heap + retained rodata + remapped fn ptr all intact");

    zeus_free(ctx);
}

static void test_struct_array_and_incompatible_migration(void) {
    const char *v1 =
        "#include <stdint.h>\n"
        "struct Player {\n"
        "    int hp;\n"
        "    int mana;\n"
        "    int legacy_xp;\n"
        "    float speed;\n"
        "};\n"
        "struct Player g_hero = { 0, 0, 0, 0.0f };\n"
        "int g_scores[4] = { 0, 0, 0, 0 };\n"
        "int g_shrink[5] = { 0, 0, 0, 0, 0 };\n"
        "int g_morphed = 777;\n"
        "void init_v1(void) {\n"
        "    g_hero.hp = 120;\n"
        "    g_hero.mana = 55;\n"
        "    g_hero.legacy_xp = 999;\n"
        "    g_hero.speed = 4.5f;\n"
        "    g_scores[0] = 10; g_scores[1] = 20; g_scores[2] = 30; g_scores[3] = 40;\n"
        "    g_shrink[0] = 1; g_shrink[1] = 2; g_shrink[2] = 3; g_shrink[3] = 4; g_shrink[4] = 5;\n"
        "    g_morphed = 888;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new");
    CHECK(zeus_add_string(ctx, "game.c", v1, strlen(v1)) == ZEUS_OK, "add v1");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize v1");
    CHECK(zeus_interp_call(ctx, "init_v1", NULL, 0u, NULL) == ZEUS_OK, "init_v1");

    /* v2: reorder fields, widen speed float->double, add shield (default 25), remove legacy_xp,
     * grow g_scores[4]->[6], shrink g_shrink[5]->[3], incompatible g_morphed int->struct Box! */
    const char *v2 =
        "#include <stdint.h>\n"
        "struct Player {\n"
        "    double speed;\n"
        "    int shield;\n"
        "    int mana;\n"
        "    int64_t hp;\n"
        "};\n"
        "struct Box { int a; int b; };\n"
        "struct Player g_hero = { 0.0, 25, 0, 0 };\n"
        "int g_scores[6] = { 0, 0, 0, 0, 99, 100 };\n"
        "int g_shrink[3] = { 0, 0, 0 };\n"
        "struct Box g_morphed = { 11, 22 };\n"
        "int64_t verify_v2(void) {\n"
        "    if (g_hero.hp != 120) return -1;\n"
        "    if (g_hero.mana != 55) return -2;\n"
        "    if (g_hero.shield != 25) return -3;\n"
        "    if (g_hero.speed < 4.49 || g_hero.speed > 4.51) return -4;\n"
        "    if (g_scores[0] != 10 || g_scores[3] != 40 || g_scores[4] != 99 || g_scores[5] != 100) return -5;\n"
        "    if (g_shrink[0] != 1 || g_shrink[1] != 2 || g_shrink[2] != 3) return -6;\n"
        "    if (g_morphed.a != 11 || g_morphed.b != 22) return -7;\n"
        "    return 1;\n"
        "}\n";

    CHECK(zeus_interp_hot_reload_string(ctx, "game.c", v2, strlen(v2)) == ZEUS_OK, "reload v2");
    CHECK(has_diag_substring(ctx, ZEUS_DIAG_WARNING, "dropped removed field 'g_hero.legacy_xp'"),
          "warning emitted for removed struct field");
    CHECK(has_diag_substring(ctx, ZEUS_DIAG_WARNING, "shrunk"),
          "warning emitted for shrunk array");
    CHECK(has_diag_substring(ctx, ZEUS_DIAG_WARNING, "incompatible type change for 'g_morphed'"),
          "warning emitted for incompatible global type");

    ZeusVal rv = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "verify_v2", NULL, 0u, &rv) == ZEUS_OK && rv.i64 == 1,
          "struct reorder/add/remove + array resize + incompatible reset verified");

    zeus_free(ctx);
}

static void test_refuse_reload_with_suspended_coro(void) {
    const char *v1 =
        "#include <stdint.h>\n"
        "int64_t yield_i64(int64_t v);\n"
        "int g_x = 10;\n"
        "int64_t coro_fn(void) {\n"
        "    int64_t a = yield_i64(g_x);\n"
        "    return g_x + a;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new");
    CHECK(zeus_interp_add_host_fn(ctx, "yield_i64", host_yield_i64, NULL) == ZEUS_OK, "add host fn");
    CHECK(zeus_add_string(ctx, "c.c", v1, strlen(v1)) == ZEUS_OK, "add v1");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize");

    ZeusInterpCoro *c = zeus_interp_coro_new(ctx, "coro_fn", NULL, 0u);
    CHECK(c != NULL, "coro_new");
    ZeusVal out = zeus_val_void();
    CHECK(zeus_interp_coro_resume(c, NULL, &out) == ZEUS_ERR_YIELDED && out.i64 == 10, "coro yielded 10");

    /* Must refuse hot-reload cleanly while coroutine is SUSPENDED */
    const char *v2 = "int g_x = 0; int get_x(void) { return g_x + 100; }\n";
    CHECK(zeus_interp_hot_reload_string(ctx, "c.c", v2, strlen(v2)) == ZEUS_ERR_INVALID_ARG,
          "hot-reload refused while coroutine suspended");

    /* Suspended coroutine must finish cleanly afterwards */
    ZeusVal r5 = zeus_val_i64(5);
    CHECK(zeus_interp_coro_resume(c, &r5, &out) == ZEUS_OK && out.i64 == 15,
          "suspended coro finished cleanly with 15");
    zeus_interp_coro_free(c);

    /* Now that no coroutines are RUNNING/SUSPENDED, hot-reload succeeds! */
    CHECK(zeus_interp_hot_reload_string(ctx, "c.c", v2, strlen(v2)) == ZEUS_OK,
          "hot-reload succeeds after coro completes");
    CHECK(zeus_interp_call(ctx, "get_x", NULL, 0u, &out) == ZEUS_OK && out.i64 == 110,
          "g_x migrated to v2 after coro done");

    zeus_free(ctx);
}

static void test_100_cycle_reload_soak_and_file_reload(void) {
    const char *v0 =
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "void *malloc(size_t n);\n"
        "void free(void *p);\n"
        "struct State { int64_t ticks; int64_t *buf; const char *tag; };\n"
        "struct State g_st = { 0, 0, \"v0\" };\n"
        "void init_st(void) {\n"
        "    g_st.buf = (int64_t *)malloc(sizeof(int64_t));\n"
        "    g_st.buf[0] = 7;\n"
        "}\n"
        "int64_t tick(void) { g_st.ticks += 1; g_st.buf[0] += 1; return g_st.ticks; }\n"
        "void cleanup_st(void) { free(g_st.buf); g_st.buf = 0; }\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "zeus_new soak");
    CHECK(zeus_add_string(ctx, "soak.c", v0, strlen(v0)) == ZEUS_OK, "add v0");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "finalize soak");
    CHECK(zeus_interp_call(ctx, "init_st", NULL, 0u, NULL) == ZEUS_OK, "init_st");

    char src_buf[512];
    for (int iter = 1; iter <= 100; iter++) {
        int n = snprintf(src_buf, sizeof(src_buf),
                         "#include <stddef.h>\n"
                         "#include <stdint.h>\n"
                         "void free(void *p);\n"
                         "struct State { int64_t ticks; int64_t *buf; const char *tag; };\n"
                         "struct State g_st = { 0, 0, \"v%d\" };\n"
                         "int64_t tick(void) { g_st.ticks += 1; g_st.buf[0] += 1; return g_st.ticks; }\n"
                         "int64_t get_buf(void) { return g_st.buf[0]; }\n"
                         "void cleanup_st(void) { free(g_st.buf); g_st.buf = 0; }\n",
                         iter);
        CHECK(n > 0 && (size_t)n < sizeof(src_buf), "snprintf soak");
        CHECK(zeus_interp_hot_reload_string(ctx, "soak.c", src_buf, (size_t)n) == ZEUS_OK,
              "soak reload cycle");
        ZeusVal rv = zeus_val_void();
        CHECK(zeus_interp_call(ctx, "tick", NULL, 0u, &rv) == ZEUS_OK && rv.i64 == (int64_t)iter,
              "soak tick preserved");
    }

    ZeusVal bval = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "get_buf", NULL, 0u, &bval) == ZEUS_OK && bval.i64 == 107,
          "live heap value survived 100 hot-reloads (7 + 100 == 107)");

    /* Also test zeus_interp_hot_reload_file (portable path across POSIX & Windows) */
    const char *tmp_path = "zeus_test_hot_reload_unit.c";
    FILE *fp = fopen(tmp_path, "wb");
    CHECK(fp != NULL, "fopen tmp");
    fputs("#include <stddef.h>\n#include <stdint.h>\nvoid free(void *p);\n"
          "struct State { int64_t ticks; int64_t *buf; const char *tag; };\n"
          "struct State g_st = { 0, 0, \"file\" };\n"
          "int64_t total(void) { return g_st.ticks + g_st.buf[0]; }\n"
          "void cleanup_st(void) { free(g_st.buf); g_st.buf = 0; }\n", fp);
    fclose(fp);

    CHECK(zeus_interp_hot_reload_file(ctx, tmp_path) == ZEUS_OK, "hot_reload_file OK");
    ZeusVal tot = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "total", NULL, 0u, &tot) == ZEUS_OK && tot.i64 == 207,
          "hot_reload_file preserved ticks=100 + buf[0]=107 == 207");
    CHECK(zeus_interp_call(ctx, "cleanup_st", NULL, 0u, NULL) == ZEUS_OK, "cleanup_st");
    (void)remove(tmp_path);

    zeus_free(ctx);
}

static void test_h1_hot_reload_hardening(void) {
    const char *v1 =
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdbool.h>\n"
        "void *malloc(size_t);\n"
        "void free(void *);\n"
        "static int k_removed[2] = { 1, 2 };\n"
        "const int g_cfg = 100;\n"
        "int cb_fn(int x) { return x + 1; }\n"
        "union Val { const char *s; int (*fn)(int); int64_t raw; };\n"
        "struct Rec { int x; int y; };\n"
        "struct Entity { const char *name; int (*cb)(int); };\n"
        "struct AnonU { int tag; union { int i; double d; }; };\n"
        "struct Bf { int flag; };\n"
        "union Val g_u = { 0 };\n"
        "const char *g_bin_ro = 0;\n"
        "int *g_gone_p = 0;\n"
        "struct Rec g_rec = { 11, 22 };\n"
        "int *g_rec_yp = 0;\n"
        "struct Entity *g_ent = 0;\n"
        "struct AnonU g_au = { 1, { .i = 77 } };\n"
        "struct Bf g_bf = { 2 };\n"
        "int init(void) {\n"
        "    g_u.s = \"union_str\";\n"
        "    g_bin_ro = \"A\\0B\\0C\";\n"
        "    g_gone_p = k_removed;\n"
        "    g_rec_yp = &g_rec.y;\n"
        "    g_ent = (struct Entity *)malloc(sizeof(struct Entity));\n"
        "    g_ent->name = \"heap_str\";\n"
        "    g_ent->cb = cb_fn;\n"
        "    return g_cfg;\n"
        "}\n";

    const char *v2 =
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdbool.h>\n"
        "int strcmp(const char *, const char *);\n"
        "void free(void *);\n"
        "const int g_cfg = 250;\n"
        "int cb_fn(int x) { return x + 10; }\n"
        "union Val { const char *s; int (*fn)(int); int64_t raw; };\n"
        "struct Rec { int pad0; int y; int x; };\n"
        "struct Entity { const char *name; int (*cb)(int); };\n"
        "struct AnonU { int tag; union { int i; double d; }; };\n"
        "struct Bf { bool flag : 1; };\n"
        "union Val g_u = { 0 };\n"
        "const char *g_bin_ro = 0;\n"
        "int *g_gone_p = 0;\n"
        "struct Rec g_rec = { 0, 0, 0 };\n"
        "int *g_rec_yp = 0;\n"
        "struct Entity *g_ent = 0;\n"
        "struct AnonU g_au = { 0, { .i = 0 } };\n"
        "struct Bf g_bf = { 0 };\n"
        "int verify(void) {\n"
        "    int err = 0;\n"
        "    if (g_cfg != 250) err |= 1;\n"
        "    if (g_u.s == 0 || strcmp(g_u.s, \"union_str\") != 0) err |= 2;\n"
        "    if (g_bin_ro == 0 || g_bin_ro[0] != 'A' || g_bin_ro[2] != 'B' || g_bin_ro[4] != 'C') err |= 4;\n"
        "    if (g_gone_p != 0) err |= 256;\n"
        "    if (g_rec_yp != &g_rec.y || *g_rec_yp != 22) err |= 8;\n"
        "    if (g_ent == 0 || g_ent->name == 0 || strcmp(g_ent->name, \"heap_str\") != 0) err |= 16;\n"
        "    if (g_ent == 0 || g_ent->cb == 0 || g_ent->cb(5) != 15) err |= 32;\n"
        "    if (g_au.tag != 1 || g_au.i != 77) err |= 64;\n"
        "    if (g_bf.flag != 1) err |= 128;\n"
        "    free(g_ent);\n"
        "    g_ent = 0;\n"
        "    return err;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL, "h1 mig ctx");
    CHECK(zeus_add_string(ctx, "h1_mig.c", v1, strlen(v1)) == ZEUS_OK, "add h1 v1");
    CHECK(zeus_interp_finalize(ctx) == ZEUS_OK, "fin h1 v1");
    ZeusVal rv = zeus_val_void();
    CHECK(zeus_interp_call(ctx, "init", NULL, 0u, &rv) == ZEUS_OK && rv.i64 == 100, "h1 init");
    CHECK(zeus_interp_hot_reload_string(ctx, "h1_mig.c", v2, strlen(v2)) == ZEUS_OK, "h1 reload v2");
    CHECK(zeus_interp_call(ctx, "verify", NULL, 0u, &rv) == ZEUS_OK, "h1 verify call");
    if (rv.i64 != 0) { fprintf(stderr, "h1 verify err mask=0x%llx\n", (unsigned long long)rv.i64); }
    CHECK(rv.i64 == 0,
          "h1 union/heap/non-string-rodata/const/interior-ptr/anon-union/bool-bf migration");
    zeus_free(ctx);
}

int main(void) {
    test_atomic_rollback_on_errors();
    test_scalar_widening_heap_and_rodata_ptrs();
    test_struct_array_and_incompatible_migration();
    test_refuse_reload_with_suspended_coro();
    test_100_cycle_reload_soak_and_file_reload();
    test_h1_hot_reload_hardening();

    if (g_failures > 0) {
        fprintf(stderr, "test_interp_hot_reload: %d FAILED\n", g_failures);
        return 1;
    }
    printf("test_interp_hot_reload: ALL PASSED\n");
    return 0;
}
