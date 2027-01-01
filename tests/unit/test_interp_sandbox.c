#include "zeus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT(cond)                                                                          \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            exit(1);                                                                          \
        }                                                                                     \
    } while (0)

/* =========================================================================
 * M0: Preprocessor Sandbox, Virtual Headers & Embedded Builtin Headers
 * ========================================================================= */

static void test_m0_sandbox_includes_and_virtual_headers(void) {
    /* 1. Host filesystem includes MUST fail cleanly under ZEUS_SANDBOX_NO_FS_INCLUDES */
    static const char *const blocked_cases[] = {
        "#include \"/etc/passwd\"\nint f(void) { return 0; }\n",
        "#include \"../Makefile\"\nint f(void) { return 0; }\n",
        "#include <stdio.h>\nint f(void) { return 0; }\n",
        "#include_next <stdint.h>\nint f(void) { return 0; }\n"
    };
    for (size_t i = 0u; i < sizeof(blocked_cases) / sizeof(blocked_cases[0]); i++) {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        ASSERT(zeus_add_include_path(ctx, "/etc") == ZEUS_OK);
        ASSERT(zeus_add_system_include_path(ctx, "/usr/include") == ZEUS_OK);
        ASSERT(zeus_add_string(ctx, "evil.c", blocked_cases[i], strlen(blocked_cases[i])) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_ERR_COMPILE);
        ASSERT(zeus_error_count(ctx) > 0u);
        zeus_free(ctx);
    }

    /* 2. __has_include must return 0 for host files, 1 for embedded builtins & virtual headers */
    {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        const char *vh = "#ifndef VYBE_PLUGIN_H\n#define VYBE_PLUGIN_H\n"
                         "#define VYBE_API_VER 7\n"
                         "static inline int vybe_mul2(int x) { return x * 2; }\n"
                         "#endif\n";
        ASSERT(zeus_add_virtual_header(ctx, "vybe_plugin.h", vh, strlen(vh)) == ZEUS_OK);

        const char *src =
            "#include <stdint.h>\n"
            "#include <stddef.h>\n"
            "#include <stdbool.h>\n"
            "#include <limits.h>\n"
            "#include <inttypes.h>\n"
            "#include <stdalign.h>\n"
            "#include <float.h>\n"
            "#include <vybe_plugin.h>\n"
            "#include \"vybe_plugin.h\"\n"
            "int64_t check_env(void) {\n"
            "    int64_t score = 0;\n"
            "#if __has_include(\"/etc/passwd\")\n"
            "    score -= 1000;\n"
            "#endif\n"
            "#if __has_include(\"../Makefile\")\n"
            "    score -= 1000;\n"
            "#endif\n"
            "#if __has_include(<stdint.h>)\n"
            "    score += 10;\n"
            "#endif\n"
            "#if __has_include(<vybe_plugin.h>)\n"
            "    score += 20;\n"
            "#endif\n"
            "#if __has_include(\"vybe_plugin.h\")\n"
            "    score += 30;\n"
            "#endif\n"
            "    bool ok = (INT32_MAX == 2147483647 && CHAR_BIT == 8);\n"
            "    return score + (ok ? vybe_mul2(VYBE_API_VER) : 0);\n"
            "}\n";
        ASSERT(zeus_add_string(ctx, "plugin.c", src, strlen(src)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_OK);
        ZeusVal rv = zeus_val_void();
        ASSERT(zeus_interp_call(ctx, "check_env", NULL, 0u, &rv) == ZEUS_OK);
        ASSERT(rv.i64 == 74); /* 10 + 20 + 30 + 14 */

        /* Hot-replace virtual header and verify clear */
        const char *vh2 = "#define VYBE_API_VER 99\n";
        ASSERT(zeus_add_virtual_header(ctx, "vybe_plugin.h", vh2, strlen(vh2)) == ZEUS_OK);
        const char *src2 = "#include <vybe_plugin.h>\nint getv(void) { return VYBE_API_VER; }\n";
        ASSERT(zeus_add_string(ctx, "p2.c", src2, strlen(src2)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_OK);
        ASSERT(zeus_interp_call(ctx, "getv", NULL, 0u, &rv) == ZEUS_OK);
        ASSERT(rv.i64 == 99);

        zeus_clear_virtual_headers(ctx);
        ASSERT(zeus_add_string(ctx, "p3.c", src2, strlen(src2)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_ERR_COMPILE);
        zeus_free(ctx);
    }

    /* 3. Embedded <builtin>/safec.h preserves ZEUS_FILE_BUILTIN_SAFEC ([SC0090] #undef guard) */
    {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_FORBID_UNSAFE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        const char *bad_undef = "#undef _Nonnull\nint f(void) { return 1; }\n";
        ASSERT(zeus_add_string(ctx, "undef_safec.c", bad_undef, strlen(bad_undef)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_ERR_COMPILE);
        bool saw_sc0090 = false;
        for (size_t i = 0u; i < zeus_diag_count(ctx); i++) {
            const ZeusDiag *d = zeus_diag_get(ctx, i);
            if (d != NULL && d->message != NULL && strstr(d->message, "SC0090") != NULL) {
                saw_sc0090 = true;
            }
        }
        ASSERT(saw_sc0090);
        zeus_free(ctx);
    }
}

/* =========================================================================
 * M1: Lightweight Configurable VM Limits, Step Reset & Trap/Limit Recovery
 * ========================================================================= */

static void test_m1_limits_footprint_and_recovery(void) {
    /* 1. 20 simultaneous lightweight plugin contexts (64 KiB stack + 4K regs + 64 depth) */
    ZeusContext *ctxs[20];
    const char *src =
        "#include <stdint.h>\n"
        "int64_t hook(int64_t x) {\n"
        "    int64_t s = 0;\n"
        "    for (int64_t i = 1; i <= 20; i++) s += x * i;\n"
        "    return s;\n"
        "}\n";
    for (int i = 0; i < 20; i++) {
        ctxs[i] = zeus_new();
        ASSERT(ctxs[i] != NULL);
        zeus_set_opt_level(ctxs[i], ZEUS_OPT_O2);
        zeus_set_sandbox(ctxs[i], ZEUS_SANDBOX_STRICT);
        zeus_interp_set_stack_limit(ctxs[i], 64u * 1024u);
        zeus_interp_set_reg_limit(ctxs[i], 4096u);
        zeus_interp_set_call_depth_limit(ctxs[i], 64u);
        zeus_interp_set_step_limit(ctxs[i], 50000u);
        ASSERT(zeus_interp_get_stack_limit(ctxs[i]) == 64u * 1024u);
        ASSERT(zeus_interp_get_reg_limit(ctxs[i]) == 4096u);
        ASSERT(zeus_interp_get_call_depth_limit(ctxs[i]) == 64u);
        ASSERT(zeus_add_string(ctxs[i], "plug.c", src, strlen(src)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctxs[i]) == ZEUS_OK);
        ZeusVal a = zeus_val_i64(i + 1);
        ZeusVal rv = zeus_val_void();
        ASSERT(zeus_interp_call(ctxs[i], "hook", &a, 1u, &rv) == ZEUS_OK);
        ASSERT(rv.i64 == (int64_t)(i + 1) * 210);
    }
    for (int i = 0; i < 20; i++) {
        zeus_free(ctxs[i]);
    }

    /* 2. Deep recursion hits ZEUS_ERR_LIMIT cleanly, and VM recovers for subsequent calls! */
    {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        zeus_set_opt_level(ctx, ZEUS_OPT_O2);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        zeus_interp_set_stack_limit(ctx, 32u * 1024u);
        zeus_interp_set_reg_limit(ctx, 4096u);
        zeus_interp_set_call_depth_limit(ctx, 24u);
        zeus_interp_set_step_limit(ctx, 10000u);

        const char *rsrc =
            "__attribute__((noinline)) int rec(int n) {\n"
            "    if (n <= 0) return 1;\n"
            "    return 1 + rec(n - 1);\n"
            "}\n"
            "int spin(void) {\n"
            "    int x = 0;\n"
            "    while (1) { x++; }\n"
            "    return x;\n"
            "}\n"
            "int null_boom(int *p) { return *p; }\n"
            "int ok_add(int a, int b) { return a + b; }\n";
        ASSERT(zeus_add_string(ctx, "rec.c", rsrc, strlen(rsrc)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_OK);

        ZeusInterpFn fn_rec = zeus_interp_get_fn(ctx, "rec");
        ZeusInterpFn fn_spin = zeus_interp_get_fn(ctx, "spin");
        ZeusInterpFn fn_null = zeus_interp_get_fn(ctx, "null_boom");
        ZeusInterpFn fn_ok = zeus_interp_get_fn(ctx, "ok_add");
        ASSERT(fn_rec >= 0 && fn_spin >= 0 && fn_null >= 0 && fn_ok >= 0);

        /* Safe depth succeeds */
        ZeusVal a10 = zeus_val_i64(10), rv = zeus_val_void();
        ASSERT(zeus_interp_call_fn(ctx, fn_rec, &a10, 1u, &rv) == ZEUS_OK);
        ASSERT(rv.i64 == 11);

        /* Excessive depth hits ZEUS_ERR_LIMIT */
        ZeusVal a100 = zeus_val_i64(100);
        ASSERT(zeus_interp_call_fn(ctx, fn_rec, &a100, 1u, &rv) == ZEUS_ERR_LIMIT);

        /* Infinite loop hits ZEUS_ERR_LIMIT */
        zeus_interp_reset_steps(ctx);
        ASSERT(zeus_interp_call_fn(ctx, fn_spin, NULL, 0u, &rv) == ZEUS_ERR_LIMIT);
        ASSERT(zeus_interp_get_steps_executed(ctx) > 10000u);

        /* Reset step budget -> valid call works immediately */
        zeus_interp_reset_steps(ctx);
        ASSERT(zeus_interp_get_steps_executed(ctx) == 0u);
        ZeusVal pair[2] = { zeus_val_i64(19), zeus_val_i64(23) };
        ASSERT(zeus_interp_call_fn(ctx, fn_ok, pair, 2u, &rv) == ZEUS_OK);
        ASSERT(rv.i64 == 42);

        /* NULL dereference traps cleanly under sandbox -> VM still usable after! */
        ZeusVal nullp = zeus_val_ptr(NULL);
        ASSERT(zeus_interp_call_fn(ctx, fn_null, &nullp, 1u, &rv) == ZEUS_ERR_TRAP);

        /* 1000 repeated calls with per-call step reset */
        for (int i = 0; i < 1000; i++) {
            zeus_interp_reset_steps(ctx);
            ZeusVal p[2] = { zeus_val_i64(i), zeus_val_i64(5) };
            ASSERT(zeus_interp_call_fn(ctx, fn_ok, p, 2u, &rv) == ZEUS_OK);
            ASSERT(rv.i64 == i + 5);
        }
        zeus_free(ctx);
    }

    /* 3. Guest heap tracking + zero leaks on trap/limit abort */
    {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_FS_INCLUDES);
        zeus_interp_set_heap_limit(ctx, 4096u);
        zeus_interp_set_step_limit(ctx, 50000u);
        const char *hsrc =
            "extern void *malloc(unsigned long n);\n"
            "extern void *calloc(unsigned long c, unsigned long n);\n"
            "extern void *realloc(void *p, unsigned long n);\n"
            "extern void free(void *p);\n"
            "int alloc_and_trap(void) {\n"
            "    char *a = (char *)malloc(512);\n"
            "    if (!a) return -1;\n"
            "    a = (char *)realloc(a, 1024);\n"
            "    if (!a) return -2;\n"
            "    char *b = (char *)calloc(2, 512);\n"
            "    if (!b) return -3;\n"
            "    /* Exceed 4096 heap limit -> must return NULL */\n"
            "    void *too_big = malloc(8192);\n"
            "    if (too_big != 0) return -4;\n"
            "    free(b);\n"
            "    /* Leak `a` then deref NULL -> zeus_free must still free `a` with 0 leaks! */\n"
            "    volatile int *np = 0;\n"
            "    return *np;\n"
            "}\n"
            "int forged_free(void) {\n"
            "    int x = 1;\n"
            "    free(&x);\n"
            "    return 0;\n"
            "}\n";
        ASSERT(zeus_add_string(ctx, "heap.c", hsrc, strlen(hsrc)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_OK);
        ZeusVal rv = zeus_val_void();
        ASSERT(zeus_interp_call(ctx, "alloc_and_trap", NULL, 0u, &rv) == ZEUS_ERR_TRAP);
        ASSERT(zeus_interp_get_heap_used(ctx) == 1024u);
        ASSERT(zeus_interp_call(ctx, "forged_free", NULL, 0u, &rv) == ZEUS_ERR_TRAP);
        zeus_free(ctx); /* ASan/LSan verifies 0 leaks of `a` */
    }
}

/* =========================================================================
 * M2: Pointer Validation Helpers & Vybe-Style Safe C Plugin Ergonomics
 * ========================================================================= */

typedef struct VybeHostState {
    char last_reply[128];
    int log_count;
    int rejected_bad_ptr;
} VybeHostState;

typedef struct VybePermReq {
    const char *tool;
    const char *command;
    int risk_score;
} VybePermReq;

static ZeusStatus host_str_eq(ZeusContext *ctx, void *ud,
                             const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    VybeHostState *hs = (VybeHostState *)ud;
    const char *a = NULL, *b = NULL;
    size_t alen = 0u, blen = 0u;
    if (argc < 2u ||
        !zeus_interp_read_cstr(ctx, args[0].ptr, 1024u, &a, &alen) ||
        !zeus_interp_read_cstr(ctx, args[1].ptr, 1024u, &b, &blen)) {
        hs->rejected_bad_ptr++;
        *out_ret = zeus_val_i64(0);
        return ZEUS_OK;
    }
    *out_ret = zeus_val_i64((alen == blen && memcmp(a, b, alen) == 0) ? 1 : 0);
    return ZEUS_OK;
}

static ZeusStatus host_str_contains(ZeusContext *ctx, void *ud,
                                   const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    VybeHostState *hs = (VybeHostState *)ud;
    const char *hay = NULL, *ndl = NULL;
    size_t hlen = 0u, nlen = 0u;
    if (argc < 2u ||
        !zeus_interp_read_cstr(ctx, args[0].ptr, 4096u, &hay, &hlen) ||
        !zeus_interp_read_cstr(ctx, args[1].ptr, 256u, &ndl, &nlen)) {
        hs->rejected_bad_ptr++;
        *out_ret = zeus_val_i64(0);
        return ZEUS_OK;
    }
    *out_ret = zeus_val_i64(strstr(hay, ndl) != NULL ? 1 : 0);
    return ZEUS_OK;
}

static ZeusStatus host_reply(ZeusContext *ctx, void *ud,
                            const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    VybeHostState *hs = (VybeHostState *)ud;
    const char *msg = NULL;
    size_t mlen = 0u;
    if (argc < 1u || !zeus_interp_read_cstr(ctx, args[0].ptr, sizeof(hs->last_reply) - 1u, &msg, &mlen)) {
        hs->rejected_bad_ptr++;
        return ZEUS_ERR_TRAP;
    }
    memcpy(hs->last_reply, msg, mlen + 1u);
    hs->log_count++;
    *out_ret = zeus_val_i64((int64_t)mlen);
    return ZEUS_OK;
}

static ZeusStatus host_check_ptr_api(ZeusContext *ctx, void *ud,
                                    const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    (void)ud;
    ASSERT(argc == 4u);
    const void *stk_p = args[0].ptr;
    const void *ro_p = args[1].ptr;
    const void *unterm_p = args[2].ptr;
    const void *forged_p = args[3].ptr;

    /* Stack buffer is valid RW; overflow len rejected */
    ASSERT(zeus_interp_ptr_valid(ctx, stk_p, 8u, false));
    ASSERT(zeus_interp_ptr_valid(ctx, stk_p, 8u, true));
    ASSERT(!zeus_interp_ptr_valid(ctx, stk_p, (size_t)-1, false));

    /* .rodata string literal is valid R, NOT W */
    ASSERT(zeus_interp_ptr_valid(ctx, ro_p, 5u, false));
    ASSERT(!zeus_interp_ptr_valid(ctx, ro_p, 5u, true));
    const char *s = NULL;
    size_t slen = 0u;
    ASSERT(zeus_interp_read_cstr(ctx, ro_p, 16u, &s, &slen) && slen == 5u && strcmp(s, "hello") == 0);
    ASSERT(!zeus_interp_read_cstr(ctx, ro_p, 3u, &s, &slen)); /* exceeds max_len=3 */

    /* Unterminated host region rejected cleanly by read_cstr */
    ASSERT(zeus_interp_ptr_valid(ctx, unterm_p, 4u, false));
    ASSERT(!zeus_interp_ptr_valid(ctx, unterm_p, 4u, true));
    ASSERT(!zeus_interp_read_cstr(ctx, unterm_p, 64u, &s, &slen));

    /* Forged pointer & NULL rejected cleanly */
    ASSERT(!zeus_interp_ptr_valid(ctx, forged_p, 1u, false));
    ASSERT(!zeus_interp_ptr_valid(ctx, NULL, 1u, false));
    ASSERT(!zeus_interp_read_cstr(ctx, forged_p, 64u, &s, &slen));

    *out_ret = zeus_val_i64(1);
    return ZEUS_OK;
}

static void test_m2_ptr_validation_and_safec_plugin(void) {
    /* 1. Direct pointer-validation unit checks */
    {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        ASSERT(zeus_interp_add_host_fn(ctx, "check_ptrs", host_check_ptr_api, NULL) == ZEUS_OK);
        const char unterm[4] = { 'A', 'B', 'C', 'D' };
        ASSERT(zeus_interp_allow_host_region(ctx, unterm, sizeof(unterm), false) == ZEUS_OK);

        const char *src =
            "extern int check_ptrs(void *stk, const char *ro, const void *unterm, void *forged);\n"
            "int run(const void *unterm) {\n"
            "    char buf[16];\n"
            "    buf[0] = 'x';\n"
            "    return check_ptrs(buf, \"hello\", unterm, (void *)0xdeadbeefULL);\n"
            "}\n";
        ASSERT(zeus_add_string(ctx, "pv.c", src, strlen(src)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_OK);
        ZeusVal a = zeus_val_ptr((void *)(uintptr_t)unterm);
        ZeusVal rv = zeus_val_void();
        ASSERT(zeus_interp_call(ctx, "run", &a, 1u, &rv) == ZEUS_OK);
        ASSERT(rv.i64 == 1);
        zeus_interp_clear_host_regions(ctx);
        ASSERT(!zeus_interp_ptr_valid(ctx, unterm, sizeof(unterm), false));
        zeus_free(ctx);
    }

    /* 2. Realistic Vybe-style Safe C plugin under ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_FORBID_UNSAFE + ZEUS_SANDBOX_STRICT */
    {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        zeus_set_opt_level(ctx, ZEUS_OPT_O2);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_FORBID_UNSAFE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_interp_set_stack_limit(ctx, 64u * 1024u);
        zeus_interp_set_reg_limit(ctx, 4096u);
        zeus_interp_set_call_depth_limit(ctx, 64u);
        zeus_interp_set_step_limit(ctx, 50000u);

        const char *plugin_api_h =
            "#ifndef VYBE_PLUGIN_API_H\n"
            "#define VYBE_PLUGIN_API_H\n"
            "#include <stdint.h>\n"
            "#include <stddef.h>\n"
            "enum { VERDICT_ASK = 0, VERDICT_ALLOW = 1, VERDICT_DENY = 2 };\n"
            "typedef struct VybePermReq {\n"
            "    const char * _Nullable tool;\n"
            "    const char * _Nullable command;\n"
            "    int risk_score;\n"
            "} VybePermReq;\n"
            "extern int vybe_str_eq(const char * _Nullable a, const char * _Nullable b);\n"
            "extern int vybe_str_contains(const char * _Nullable hay, const char * _Nullable ndl);\n"
            "extern int vybe_reply(const char * _Nonnull msg);\n"
            "#endif\n";
        ASSERT(zeus_add_virtual_header(ctx, "vybe_plugin_api.h",
                                      plugin_api_h, strlen(plugin_api_h)) == ZEUS_OK);

        VybeHostState hs;
        memset(&hs, 0, sizeof(hs));
        ASSERT(zeus_interp_add_host_fn(ctx, "vybe_str_eq", host_str_eq, &hs) == ZEUS_OK);
        ASSERT(zeus_interp_add_host_fn(ctx, "vybe_str_contains", host_str_contains, &hs) == ZEUS_OK);
        ASSERT(zeus_interp_add_host_fn(ctx, "vybe_reply", host_reply, &hs) == ZEUS_OK);

        const char *plugin_src =
            "#include <vybe_plugin_api.h>\n"
            "static const int k_weights[4] = { 1, 2, 4, 8 };\n"
            "static int score_cmd(int risk) {\n"
            "    int s = 0;\n"
            "    for (int i = 0; i < 4; i++) {\n"
            "        s += k_weights[i];\n"
            "    }\n"
            "    switch (risk) {\n"
            "        case 0: return s;\n"
            "        case 1: return s + 10;\n"
            "        default: return s + 100;\n"
            "    }\n"
            "}\n"
            "int on_permission(const VybePermReq * _Nonnull req) {\n"
            "    if (vybe_str_eq(req->tool, \"Bash\")) {\n"
            "        if (vybe_str_contains(req->command, \"rm -rf\")) {\n"
            "            char reply[32];\n"
            "            reply[0] = 'D'; reply[1] = 'E'; reply[2] = 'N'; reply[3] = 'Y'; reply[4] = '\\0';\n"
            "            (void)vybe_reply(reply);\n"
            "            return VERDICT_DENY;\n"
            "        }\n"
            "        if (score_cmd(req->risk_score) < 20) {\n"
            "            return VERDICT_ALLOW;\n"
            "        }\n"
            "    }\n"
            "    return VERDICT_ASK;\n"
            "}\n";
        ASSERT(zeus_add_string(ctx, "policy.c", plugin_src, strlen(plugin_src)) == ZEUS_OK);
        ZeusStatus fst = zeus_interp_finalize(ctx);
        if (fst != ZEUS_OK) {
            for (size_t i = 0u; i < zeus_diag_count(ctx); i++) {
                zeus_print_diag(ctx, zeus_diag_get(ctx, i), stderr);
            }
        }
        ASSERT(fst == ZEUS_OK);

        const char *t_bash = "Bash";
        const char *c_bad = "sudo rm -rf /";
        const char *c_good = "ls -la";
        VybePermReq req_bad = { t_bash, c_bad, 2 };
        VybePermReq req_good = { t_bash, c_good, 0 };

        ASSERT(zeus_interp_allow_host_region(ctx, t_bash, strlen(t_bash) + 1u, false) == ZEUS_OK);
        ASSERT(zeus_interp_allow_host_region(ctx, c_bad, strlen(c_bad) + 1u, false) == ZEUS_OK);
        ASSERT(zeus_interp_allow_host_region(ctx, c_good, strlen(c_good) + 1u, false) == ZEUS_OK);
        ASSERT(zeus_interp_allow_host_region(ctx, &req_bad, sizeof(req_bad), false) == ZEUS_OK);
        ASSERT(zeus_interp_allow_host_region(ctx, &req_good, sizeof(req_good), false) == ZEUS_OK);

        ZeusInterpFn fn = zeus_interp_get_fn(ctx, "on_permission");
        ASSERT(fn >= 0);

        ZeusVal a_bad = zeus_val_ptr(&req_bad);
        ZeusVal rv = zeus_val_void();
        ASSERT(zeus_interp_call_fn(ctx, fn, &a_bad, 1u, &rv) == ZEUS_OK);
        ASSERT(rv.i64 == 2); /* VERDICT_DENY */
        ASSERT(strcmp(hs.last_reply, "DENY") == 0 && hs.log_count == 1 && hs.rejected_bad_ptr == 0);

        zeus_interp_reset_steps(ctx);
        ZeusVal a_good = zeus_val_ptr(&req_good);
        ASSERT(zeus_interp_call_fn(ctx, fn, &a_good, 1u, &rv) == ZEUS_OK);
        ASSERT(rv.i64 == 1); /* VERDICT_ALLOW */

        zeus_free(ctx);
    }
}

/* =========================================================================
 * M4: Diagnostic String Formatting & One-Liner Expression Eval
 * ========================================================================= */

static void test_m4_format_diags_and_eval_i64(void) {
    /* 1. zeus_format_diags bounded buffer + truncation length */
    {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        const char *bad = "int f(void) { return missing_ident; }\n";
        ASSERT(zeus_add_string(ctx, "bad_diag.c", bad, strlen(bad)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_ERR_COMPILE);

        char full[512];
        size_t need = zeus_format_diags(ctx, full, sizeof(full));
        ASSERT(need > 0u && need < sizeof(full));
        ASSERT(strstr(full, "bad_diag.c:") != NULL);
        ASSERT(strstr(full, "error:") != NULL);
        ASSERT(strstr(full, "missing_ident") != NULL);

        /* Truncated buffer stays NUL-terminated and returns full required length */
        char tiny[16];
        size_t need2 = zeus_format_diags(ctx, tiny, sizeof(tiny));
        ASSERT(need2 == need);
        ASSERT(tiny[sizeof(tiny) - 1u] == '\0');
        ASSERT(strlen(tiny) == sizeof(tiny) - 1u);
        zeus_free(ctx);
    }

    /* 2. zeus_interp_eval_i64 under ZEUS_SANDBOX_STRICT + Safe C */
    {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        zeus_set_opt_level(ctx, ZEUS_OPT_O2);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT);
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE | ZEUS_SAFEC_FORBID_UNSAFE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_interp_set_stack_limit(ctx, 16u * 1024u);
        zeus_interp_set_reg_limit(ctx, 1024u);
        zeus_interp_set_step_limit(ctx, 10000u);

        int64_t v = 0;
        ASSERT(zeus_interp_eval_i64(ctx, "2 + 2 * 20", &v) == ZEUS_OK);
        ASSERT(v == 42);
        ASSERT(zeus_interp_eval_i64(ctx, "(1LL << 10) - 24", &v) == ZEUS_OK);
        ASSERT(v == 1000);
        ASSERT(zeus_interp_eval_i64(ctx, "1 / 0", &v) != ZEUS_OK);
        zeus_free(ctx);
    }
}

static ZeusStatus h1_reentrant_reload_cb(ZeusContext *ctx, void *ud,
                                        const ZeusVal *args, size_t argc, ZeusVal *out_ret) {
    (void)args; (void)argc;
    int *res = (int *)ud;
    const char *v2 = "int f(void) { return 99; }\n";
    ZeusStatus st1 = zeus_interp_hot_reload_string(ctx, "v2.c", v2, strlen(v2));
    ZeusStatus st2 = zeus_interp_finalize(ctx);
    if (res != NULL) { *res = (st1 == ZEUS_ERR_INVALID_ARG && st2 == ZEUS_ERR_INVALID_ARG) ? 1 : 0; }
    if (out_ret != NULL) { *out_ret = zeus_val_i64(7); }
    return ZEUS_OK;
}

static void test_h1_adversarial_hardening(void) {
    /* 1. Forged setjmp/longjmp blocked under STRICT + VM ptr_valid traps forged ptr & revoked host region */
    {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_STRICT | ZEUS_SANDBOX_PURE_MEM);
        zeus_interp_set_heap_limit(ctx, 4096u);
        int host_buf[4] = { 10, 20, 30, 40 };
        ASSERT(zeus_interp_allow_host_region(ctx, host_buf, sizeof(host_buf), false) == ZEUS_OK);
        /* Duplicate base with different size & writable updates single entry so revoke removes ALL */
        ASSERT(zeus_interp_allow_host_region(ctx, host_buf, sizeof(host_buf) / 2u, true) == ZEUS_OK);
        ASSERT(zeus_interp_revoke_host_region(ctx, host_buf) == true);
        ASSERT(zeus_interp_revoke_host_region(ctx, host_buf) == false);

        const char *src =
            "#include <stdarg.h>\n"
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "extern void longjmp(void *, int);\n"
            "extern void *malloc(size_t);\n"
            "extern void *memcpy(void *, const void *, size_t);\n"
            "extern int strncmp(const char *, const char *, size_t);\n"
            "extern int abs(int);\n"
            "extern long long llabs(long long);\n"
            "extern void qsort(void *, size_t, size_t, int (*)(const void *, const void *));\n"
            "extern void __zeus_ubsan_fail(const char *, unsigned, const char *);\n"
            "int forged_longjmp(void) {\n"
            "    uint64_t jb[6] = { 0x4D43435F4A4D5031ULL, 0, 999999, 999999, 0, 0 };\n"
            "    longjmp(jb, 1);\n"
            "    return 0;\n"
            "}\n"
            "int forged_load(void) {\n"
            "    volatile int *p = (volatile int *)(uintptr_t)0x12345678u;\n"
            "    return *p;\n"
            "}\n"
            "int read_revoked(int *p) { return p[0]; }\n"
            "int va_overrun(int n, ...) {\n"
            "    va_list ap;\n"
            "    va_start(ap, n);\n"
            "    int s = 0;\n"
            "    for (int i = 0; i < 10; i++) s += va_arg(ap, int);\n"
            "    va_end(ap);\n"
            "    return s;\n"
            "}\n"
            "int malloc_zero_spam(void) {\n"
            "    int cnt = 0;\n"
            "    for (int i = 0; i < 500; i++) { if (malloc(0) != 0) cnt++; }\n"
            "    return cnt;\n"
            "}\n"
            "int ub_safe_ops(void) {\n"
            "    char b[8] = \"abcdefg\";\n"
            "    memcpy(b + 1, b, 5);\n"
            "    int z = strncmp(0, 0, 0);\n"
            "    int a = abs(-2147483647 - 1);\n"
            "    long long la = llabs(-9223372036854775807LL - 1LL);\n"
            "    double nan_v = 0.0 / 0.0;\n"
            "    int fi = (int)nan_v;\n"
            "    unsigned long long fu = (unsigned long long)1e30;\n"
            "    return (z == 0 && a < 0 && la < 0 && fi == 0 && fu > 0) ? 1 : 0;\n"
            "}\n"
            "int bad_ubsan_spoof(void) { __zeus_ubsan_fail(\"x\", 1, \"y\"); return 0; }\n";
        ASSERT(zeus_add_string(ctx, "h1_sec.c", src, strlen(src)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_OK);

        ZeusVal rv = zeus_val_void();
        ASSERT(zeus_interp_call(ctx, "forged_longjmp", NULL, 0u, &rv) == ZEUS_ERR_TRAP);
        ASSERT(zeus_interp_call(ctx, "forged_load", NULL, 0u, &rv) == ZEUS_ERR_TRAP);
        ZeusVal hp = zeus_val_ptr(host_buf);
        ASSERT(zeus_interp_call(ctx, "read_revoked", &hp, 1u, &rv) == ZEUS_ERR_TRAP);
        ZeusVal one = zeus_val_i64(1);
        ASSERT(zeus_interp_call(ctx, "va_overrun", &one, 1u, &rv) == ZEUS_ERR_TRAP);
        ASSERT(zeus_interp_call(ctx, "malloc_zero_spam", NULL, 0u, &rv) == ZEUS_OK);
        ASSERT(rv.i64 > 0 && rv.i64 <= 128); /* capped by 4096 / 32 */
        ASSERT(zeus_interp_call(ctx, "ub_safe_ops", NULL, 0u, &rv) == ZEUS_OK && rv.i64 == 1);
        ASSERT(zeus_interp_call(ctx, "bad_ubsan_spoof", NULL, 0u, &rv) == ZEUS_ERR_TRAP);
        zeus_free(ctx);
    }

    /* 2. qsort forged native comparator trapped, and host callback hot_reload/finalize rejected */
    {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        int cb_ok = 0;
        ASSERT(zeus_interp_add_host_fn(ctx, "host_try_reload", h1_reentrant_reload_cb, &cb_ok) == ZEUS_OK);
        const char *src =
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "extern void qsort(void *, size_t, size_t, int (*)(const void *, const void *));\n"
            "extern int host_try_reload(void);\n"
            "int call_cb(void) { return host_try_reload(); }\n"
            "int bad_qsort(void) {\n"
            "    int a[2] = { 2, 1 };\n"
            "    int (*bad)(const void *, const void *) = (int (*)(const void *, const void *))(uintptr_t)0x1234;\n"
            "    qsort(a, 2, sizeof(int), bad);\n"
            "    return a[0];\n"
            "}\n";
        ASSERT(zeus_add_string(ctx, "h1_cb.c", src, strlen(src)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_OK);
        ZeusVal rv = zeus_val_void();
        ASSERT(zeus_interp_call(ctx, "call_cb", NULL, 0u, &rv) == ZEUS_OK && rv.i64 == 7 && cb_ok == 1);
        ASSERT(zeus_interp_call(ctx, "bad_qsort", NULL, 0u, &rv) == ZEUS_ERR_TRAP);
        zeus_free(ctx);
    }

    /* 3. Giant .bss exceeds heap_limit and is rejected cleanly */
    {
        ZeusContext *ctx = zeus_new();
        ASSERT(ctx != NULL);
        zeus_interp_set_heap_limit(ctx, 64u * 1024u);
        const char *big = "static char huge[256 * 1024]; int f(void) { return huge[0]; }\n";
        ASSERT(zeus_add_string(ctx, "big.c", big, strlen(big)) == ZEUS_OK);
        ASSERT(zeus_interp_finalize(ctx) == ZEUS_ERR_COMPILE);
        zeus_free(ctx);
    }
}

int main(void) {
    test_m0_sandbox_includes_and_virtual_headers();
    test_m1_limits_footprint_and_recovery();
    test_m2_ptr_validation_and_safec_plugin();
    test_m4_format_diags_and_eval_i64();
    test_h1_adversarial_hardening();
    printf("test_interp_sandbox: ALL M0/M1/M2/M4 + H1 SANDBOX, LIMIT, PTR-VALID, SAFE-C & EVAL TESTS PASSED!\n");
    return 0;
}
