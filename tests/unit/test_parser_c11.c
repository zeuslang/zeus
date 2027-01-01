#include "core/arena.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/zeus_core.h"
#include "core/target.h"
#include "frontend/cpp.h"
#include "frontend/lexer.h"
#include "frontend/parser.h"
#include "ir/ir.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;

#define TEST_ASSERT(cond)                                                                     \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            exit(1);                                                                          \
        }                                                                                     \
    } while (0)

#define RUN_TEST(fn)                                                                          \
    do {                                                                                      \
        fn();                                                                                 \
        g_tests_run++;                                                                        \
    } while (0)

static bool parse_source(const char *src, ZeusTargetKind target_kind, bool expect_ok) {
    ZeusArena arena;
    ZeusInterner intern;
    ZeusDiagList diags;
    zeus_arena_init(&arena, 65536u);
    zeus_interner_init(&intern, &arena);
    zeus_diag_init(&diags, &arena);

    const ZeusTarget *target = zeus_target_get(target_kind);
    ZeusTokenList toks;
    bool ok = zeus_preprocess("c11.c", src, strlen(src), target, NULL,
                             &arena, &intern, &diags, &toks);
    if (ok) {
        ZeusProgram prog;
        ok = zeus_parse(&toks, target, &arena, &intern, &diags, &prog);
        if (ok && expect_ok) {
            ZeusIrModule mod;
            ok = zeus_ir_build(&prog, target, &arena, &intern, &diags, &mod);
            if (ok) {
                ok = zeus_ir_verify(&mod, &diags);
            }
            zeus_ir_module_free(&mod);
        }
    }
    if (expect_ok && !ok) {
        for (size_t i = 0u; i < diags.count; i++) {
            zeus_diag_print(&diags.items[i], stderr);
        }
    }

    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
    return ok;
}

static void test_c11_structs_unions_bitfields_and_static_assert(void) {
    const char *src =
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdalign.h>\n"
        "\n"
        "typedef int MyInt;\n"
        "typedef int MyInt; /* C11 benign duplicate typedef */\n"
        "\n"
        "enum Color { RED = 1, GREEN = 5, BLUE, };\n"
        "_Static_assert(BLUE == 6, \"enum increment\");\n"
        "\n"
        "struct Packed {\n"
        "    uint8_t tag;\n"
        "    union {\n"
        "        struct { int32_t x; int32_t y; };\n"
        "        int64_t raw;\n"
        "    };\n"
        "    unsigned a : 3;\n"
        "    unsigned b : 5;\n"
        "    int c : 4;\n"
        "    _Static_assert(sizeof(int32_t) == 4, \"struct-scope static_assert\");\n"
        "};\n"
        "\n"
        "_Static_assert(offsetof(struct Packed, x) == 8, \"anon struct offset x\");\n"
        "_Static_assert(offsetof(struct Packed, y) == 12, \"anon struct offset y\");\n"
        "_Static_assert(offsetof(struct Packed, raw) == 8, \"anon union offset raw\");\n"
        "_Static_assert(alignof(struct Packed) == 8, \"struct align\");\n"
        "_Static_assert(sizeof(struct Packed) == 24, \"struct size\");\n"
        "\n"
        "int (*fn_table[4])(int, int);\n"
        "int global_arr[] = { [2] = 10, 20 };\n"
        "_Static_assert(sizeof(global_arr) == 4 * sizeof(int), \"incomplete array len\");\n"
        "char greeting[] = \"hello\";\n"
        "_Static_assert(sizeof(greeting) == 6, \"string array len\");\n"
        "\n"
        "int test_fn(int k) {\n"
        "    MyInt MyInt_shadow = 1;\n"
        "    int g = _Generic(k, int: 11, long: 22, default: 33);\n"
        "    struct Packed p = { .tag = 1, .x = 7, .y = 9, .a = 5, .b = 12 };\n"
        "    struct Packed q = (struct Packed){ .raw = 123 };\n"
        "    int r = p.x + p.y + (int)p.a + (int)p.b + (int)q.raw + g + MyInt_shadow;\n"
        "    switch (k) {\n"
        "        case RED: r += 1;\n"
        "        case GREEN: r += 2; break;\n"
        "        default: goto done;\n"
        "    }\n"
        "done:\n"
        "    return r;\n"
        "}\n";

    TEST_ASSERT(parse_source(src, ZEUS_TARGET_ARM64_DARWIN, true));
}

static void test_c11_negative_diagnostics(void) {
    /* Failing _Static_assert */
    TEST_ASSERT(!parse_source("_Static_assert(1 == 2, \"must fail\");", ZEUS_TARGET_ARM64_DARWIN, false));

    /* Undeclared goto label */
    TEST_ASSERT(!parse_source("int f(void) { goto nowhere; return 0; }", ZEUS_TARGET_ARM64_DARWIN, false));

    /* Duplicate switch case */
    TEST_ASSERT(!parse_source("int f(int x) { switch (x) { case 1: break; case 1: break; } return 0; }",
                              ZEUS_TARGET_ARM64_DARWIN, false));

    /* Conflicting typedef redeclaration */
    TEST_ASSERT(!parse_source("typedef int T; typedef long T;", ZEUS_TARGET_ARM64_DARWIN, false));
}

static void test_c11_inline_linkage_and_threads_h(void) {
    ZeusArena arena;
    zeus_arena_init(&arena, 64u * 1024u);
    ZeusInterner interner;
    zeus_interner_init(&interner, &arena);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    const ZeusTarget *target = zeus_target_get(ZEUS_TARGET_ARM64_LINUX);

    const char *src =
        "#include <threads.h>\n"
        "thread_local int g_tls_var = 7;\n"
        "int ext_decl_then_inline(int x);\n"
        "inline int ext_decl_then_inline(int x) { return x + 1; }\n"
        "inline int inline_then_ext_decl(int x) { return x + 2; }\n"
        "extern inline int inline_then_ext_decl(int x);\n"
        "inline int pure_inline_only(int x) { return x + 3; }\n"
        "extern inline __attribute__((gnu_inline)) int gnu_hdr_inline(int x) { return x + 4; }\n"
        "static inline int static_inline_then_decl(int x) { return x + 5; }\n"
        "int static_inline_then_decl(int x);\n";

    ZeusCppOptions opt;
    memset(&opt, 0, sizeof(opt));
    const char *inc_dirs[1] = { ZEUS_BUILTIN_INCLUDE_DIR };
    opt.include_paths = inc_dirs;
    opt.include_path_count = 1u;

    ZeusTokenList toks;
    TEST_ASSERT(zeus_preprocess("inline_c11.c", src, strlen(src), target, &opt,
                               &arena, &interner, &diags, &toks));
    ZeusProgram prog;
    TEST_ASSERT(zeus_parse(&toks, target, &arena, &interner, &diags, &prog));

    bool saw_a = false, saw_b = false, saw_c = false, saw_d = false, saw_e = false;
    for (const ZeusFunc *f = prog.funcs; f != NULL; f = f->next) {
        if (strcmp(f->name.ptr, "ext_decl_then_inline") == 0) {
            TEST_ASSERT(f->is_defined && !f->is_static);
            saw_a = true;
        } else if (strcmp(f->name.ptr, "inline_then_ext_decl") == 0) {
            TEST_ASSERT(f->is_defined && !f->is_static);
            saw_b = true;
        } else if (strcmp(f->name.ptr, "pure_inline_only") == 0) {
            TEST_ASSERT(f->is_defined && f->is_static);
            saw_c = true;
        } else if (strcmp(f->name.ptr, "gnu_hdr_inline") == 0) {
            TEST_ASSERT(f->is_defined && f->is_static);
            saw_d = true;
        } else if (strcmp(f->name.ptr, "static_inline_then_decl") == 0) {
            TEST_ASSERT(f->is_defined && f->is_static);
            saw_e = true;
        }
    }
    TEST_ASSERT(saw_a && saw_b && saw_c && saw_d && saw_e);

    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&interner);
    zeus_arena_free(&arena);
}

static void test_c11_flex_array_desig_init_and_warnings(void) {
    ZeusArena arena;
    zeus_arena_init(&arena, 64u * 1024u);
    ZeusInterner interner;
    zeus_interner_init(&interner, &arena);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    diags.warn_flags = ZEUS_WARN_RETURN_TYPE | ZEUS_WARN_SIGN_COMPARE | ZEUS_WARN_ERROR;
    const ZeusTarget *target = zeus_target_get(ZEUS_TARGET_ARM64_DARWIN);

    const char *src =
        "struct FlexObj { int tag; const void *slots[]; };\n"
        "extern const int g_a, g_b;\n"
        "const struct FlexObj obj_one = { .tag = 1, .slots = { &g_a } };\n"
        "const struct FlexObj obj_four = { .tag = 4, .slots = { &g_a, &g_b, &g_a, &g_b } };\n"
        "static __attribute__((noreturn)) void die_prefix(void) { for (;;) {} }\n"
        "static void die_suffix(void) __attribute__((noreturn));\n"
        "static void die_suffix(void) { for (;;) {} }\n"
        "int check_all(unsigned u, int s) {\n"
        "    int arr[16];\n"
        "    (void)sizeof(char[1 - 2 * !(&g_a != &g_b)]);\n"
        "    (void)sizeof(char[1 - 2 * !(&g_a == &g_a)]);\n"
        "    if (u >= (1 << 8) || u == ((1 << 11) - 1)) { die_prefix(); }\n"
        "    if (s == (sizeof(arr) / sizeof(*arr))) { return 1; }\n"
        "    die_suffix();\n"
        "}\n";

    ZeusTokenList toks;
    TEST_ASSERT(zeus_preprocess("flex_warn.c", src, strlen(src), target, NULL,
                               &arena, &interner, &diags, &toks));
    ZeusProgram prog;
    TEST_ASSERT(zeus_parse(&toks, target, &arena, &interner, &diags, &prog));
    TEST_ASSERT(diags.error_count == 0u);

    /* Verify obj_four retained all 4 flexible-array slot items (not truncated to 1 by obj_one!) */
    bool saw_four = false;
    for (const ZeusGlobal *g = prog.globals; g != NULL; g = g->next) {
        if (strcmp(g->name.ptr, "obj_four") == 0) {
            TEST_ASSERT(g->init != NULL && g->init->kind == INIT_LIST);
            for (const ZeusInitItem *it = g->init->items; it != NULL; it = it->next) {
                if (it->field != NULL && strcmp(it->field->name.ptr, "slots") == 0) {
                    TEST_ASSERT(it->value != NULL && it->value->kind == INIT_LIST);
                    TEST_ASSERT(it->value->item_count == 4u);
                    saw_four = true;
                }
            }
        }
    }
    TEST_ASSERT(saw_four);

    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&interner);
    zeus_arena_free(&arena);
}

static void test_c23_n2508_label_before_decl(void) {
    ZeusArena arena;
    zeus_arena_init(&arena, 64u * 1024u);
    ZeusInterner interner;
    zeus_interner_init(&interner, &arena);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    const ZeusTarget *target = zeus_target_get(ZEUS_TARGET_ARM64_DARWIN);

    const char *src =
        "#include <stdint.h>\n"
        "int64_t f(uint64_t x) {\n"
        "    if (x == 0u) { goto done; }\n"
        "    x += 1u;\n"
        "done:\n"
        "    int8_t s8 = (int8_t)x;\n"
        "    switch (s8) {\n"
        "        case 0:\n"
        "            int a = 1, b = 2;\n"
        "            s8 = (int8_t)(a + b);\n"
        "            break;\n"
        "        default:\n"
        "            int c = 3;\n"
        "            s8 = (int8_t)c;\n"
        "            break;\n"
        "    }\n"
        "    if (s8 == 0) { goto finish; }\n"
        "    return (int64_t)s8;\n"
        "finish:\n"
        "}\n";

    ZeusTokenList toks;
    TEST_ASSERT(zeus_preprocess("n2508.c", src, strlen(src), target, NULL,
                               &arena, &interner, &diags, &toks));
    ZeusProgram prog;
    TEST_ASSERT(zeus_parse(&toks, target, &arena, &interner, &diags, &prog));
    TEST_ASSERT(diags.error_count == 0u);

    /* Outside a compound statement, a declaration after a label must produce a clear diagnostic */
    ZeusDiagList bad_diags;
    zeus_diag_init(&bad_diags, &arena);
    const char *bad_src =
        "int g(int x) {\n"
        "    if (x) lbl: int y = 1;\n"
        "    return 0;\n"
        "}\n";
    ZeusTokenList bad_toks;
    TEST_ASSERT(zeus_preprocess("n2508_bad.c", bad_src, strlen(bad_src), target, NULL,
                               &arena, &interner, &bad_diags, &bad_toks));
    ZeusProgram bad_prog;
    (void)zeus_parse(&bad_toks, target, &arena, &interner, &bad_diags, &bad_prog);
    TEST_ASSERT(bad_diags.error_count > 0u);

    zeus_token_list_free(&bad_toks);
    zeus_diag_free(&bad_diags);
    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&interner);
    zeus_arena_free(&arena);
}

static bool parse_m3_snippet(const char *fname, const char *src, size_t *out_errs) {
    ZeusArena arena;
    zeus_arena_init(&arena, 64u * 1024u);
    ZeusInterner interner;
    zeus_interner_init(&interner, &arena);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    const ZeusTarget *target = zeus_target_get(ZEUS_TARGET_ARM64_DARWIN);
    ZeusTokenList toks;
    bool ok = zeus_preprocess(fname, src, strlen(src), target, NULL,
                              &arena, &interner, &diags, &toks);
    if (ok) {
        ZeusProgram prog;
        ok = zeus_parse(&toks, target, &arena, &interner, &diags, &prog);
        zeus_token_list_free(&toks);
    }
    *out_errs = diags.error_count;
    zeus_diag_free(&diags);
    zeus_interner_free(&interner);
    zeus_arena_free(&arena);
    return ok && *out_errs == 0u;
}

static void test_campaign16_m3_moredeps_gaps(void) {
    size_t errs = 0u;
    /* 1. GCC __attribute__((__transparent_union__)) (trailing typedef, pre-body, post-body) */
    const char *tu_src =
        "struct my_sema;\n"
        "typedef struct my_sema *my_sema_t;\n"
        "typedef union {\n"
        "    void *_raw;\n"
        "    my_sema_t _sema;\n"
        "} my_obj_t __attribute__((__transparent_union__));\n"
        "typedef union __attribute__((transparent_union)) { int i; long l; } num_u;\n"
        "typedef union { const char *s; void *p; } __attribute__((transparent_union)) str_u;\n"
        "extern void my_release(my_obj_t obj);\n"
        "extern int take_num(num_u n);\n"
        "extern int take_str(str_u s);\n"
        "int test_tu(my_sema_t s, void *vp, const char *cs) {\n"
        "    my_release(s);\n"
        "    my_release(vp);\n"
        "    my_release((void *)0);\n"
        "    my_release(0);\n"
        "    return take_num(42) + take_num(7L) + take_str(cs) + take_str(vp);\n"
        "}\n";
    TEST_ASSERT(parse_m3_snippet("m3_tu.c", tu_src, &errs));

    /* Negative: incompatible arg type to transparent_union still produces an error */
    const char *tu_bad =
        "struct A { int x; };\n"
        "typedef union { void *p; int *ip; } tu_t __attribute__((__transparent_union__));\n"
        "extern void take_tu(tu_t u);\n"
        "void bad(struct A a) { take_tu(a); }\n";
    TEST_ASSERT(!parse_m3_snippet("m3_tu_bad.c", tu_bad, &errs));
    TEST_ASSERT(errs > 0u);

    /* 2. Apple SDK Clang Blocks opaque-pointer declarators Ret (^Name)(Params) */
    const char *blk_src =
        "typedef void (^my_block_t)(void);\n"
        "typedef int (^ _Nullable my_cb_t)(int a, const char *b);\n"
        "typedef void (^const my_const_blk_t)(void *);\n"
        "extern void register_handler(my_block_t handler);\n"
        "extern void register_anon(void (^)(int));\n"
        "extern void register_ptr(void (^*pp)(void));\n"
        "int check_blk(my_block_t h, my_cb_t cb) {\n"
        "    register_handler(h);\n"
        "    register_anon((void *)0);\n"
        "    return (h != (void *)0) + (cb != (void *)0) + (int)sizeof(my_block_t);\n"
        "}\n";
    TEST_ASSERT(parse_m3_snippet("m3_blocks.c", blk_src, &errs));

    /* 3. _Alignas on typedef struct _Alignas(N) name { ... } + __AARCH64EL__=1 */
    const char *al_src =
        "#ifndef __AARCH64EL__\n"
        "#error __AARCH64EL__ must be predefined on ARM64\n"
        "#endif\n"
        "#if __AARCH64EL__ != 1\n"
        "#error __AARCH64EL__ must be 1\n"
        "#endif\n"
        "typedef struct _Alignas(16) mi_page_s { int x; } mi_page_t;\n"
        "struct _Alignas(32) mi_seg_s { char c; };\n"
        "typedef struct { short s; } _Alignas(16) post_al_t;\n"
        "_Static_assert(_Alignof(mi_page_t) == 16, \"mi_page_t align\");\n"
        "_Static_assert(sizeof(mi_page_t) == 16, \"mi_page_t size\");\n"
        "_Static_assert(_Alignof(struct mi_seg_s) == 32, \"mi_seg_s align\");\n"
        "_Static_assert(sizeof(struct mi_seg_s) == 32, \"mi_seg_s size\");\n"
        "_Static_assert(_Alignof(post_al_t) == 16, \"post_al_t align\");\n"
        "_Static_assert(sizeof(post_al_t) == 16, \"post_al_t size\");\n"
        "int ok_al(void) { return (int)sizeof(mi_page_t); }\n";
    TEST_ASSERT(parse_m3_snippet("m3_alignas.c", al_src, &errs));
}

static size_t count_diags_matching(const ZeusDiagList *diags, const char *needle,
                                   ZeusDiagSeverity sev) {
    size_t n = 0u;
    for (size_t i = 0u; i < diags->count; i++) {
        if (diags->items[i].severity == sev && diags->items[i].message != NULL &&
            strstr(diags->items[i].message, needle) != NULL) {
            n++;
        }
    }
    return n;
}

static void test_duplicated_branches_and_must_use(void) {
    const ZeusTarget *target = zeus_target_get(ZEUS_TARGET_ARM64_DARWIN);

    /* 1. -Wduplicated-branches positive detections */
    {
        ZeusArena arena;
        zeus_arena_init(&arena, 64u * 1024u);
        ZeusInterner interner;
        zeus_interner_init(&interner, &arena);
        ZeusDiagList diags;
        zeus_diag_init(&diags, &arena);
        diags.warn_flags = ZEUS_WARN_EXTRA;

        const char *src =
            "#define ZGIT_OK 0\n"
            "int dup_tests(int c, int d, int x) {\n"
            "    int r = c ? ZGIT_OK : ZGIT_OK;\n"
            "    if (c) { r = x + 1; } else { r = x + 1; }\n"
            "    if (c) return r; else { return r; }\n"
            "    if (c) { int t = x; r += t; } else { int t = x; r += t; }\n"
            "    if (c) { r = 1; } else if (d) { r = 2; } else { r = 2; }\n"
            "    return d ? (x + 2) : (x + 2);\n"
            "}\n";
        ZeusTokenList toks;
        TEST_ASSERT(zeus_preprocess("dup_pos.c", src, strlen(src), target, NULL,
                                   &arena, &interner, &diags, &toks));
        ZeusProgram prog;
        TEST_ASSERT(zeus_parse(&toks, target, &arena, &interner, &diags, &prog));
        TEST_ASSERT(diags.error_count == 0u);
        TEST_ASSERT(count_diags_matching(&diags, "-Wduplicated-branches", ZEUS_DIAG_WARNING) == 6u);
        zeus_token_list_free(&toks);
        zeus_diag_free(&diags);
        zeus_interner_free(&interner);
        zeus_arena_free(&arena);
    }

    /* 2. -Wduplicated-branches zero false positives on macros, noops, distinct types/signs */
    {
        ZeusArena arena;
        zeus_arena_init(&arena, 64u * 1024u);
        ZeusInterner interner;
        zeus_interner_init(&interner, &arena);
        ZeusDiagList diags;
        zeus_diag_init(&diags, &arena);
        diags.warn_flags = ZEUS_WARN_EXTRA | ZEUS_WARN_ERROR;

        const char *src =
            "#define SEL(cond, a, b) ((cond) ? (a) : (b))\n"
            "#define OK_A 0\n"
            "#define OK_B 0\n"
            "#define ASSERT_NOP(e) ((void)0)\n"
            "#define DO_NOP(e) do { (void)(e); } while (0)\n"
            "enum { E_ARM64_U = 0, E_X86_U = 0 };\n"
            "int dup_clean(int c, int a, int b) {\n"
            "    if (c) ; else ;\n"
            "    if (c) {} else {}\n"
            "    if (c) ASSERT_NOP(a); else ASSERT_NOP(b);\n"
            "    if (c) DO_NOP(a); else DO_NOP(b);\n"
            "    int r = SEL(c, 5, 5);\n"
            "    r += c ? OK_A : OK_B;\n"
            "    r += c ? OK_A : 0;\n"
            "    r += c ? E_ARM64_U : E_X86_U;\n"
            "    r += (int)(c ? sizeof(int) : sizeof(float));\n"
            "    long lv = c ? 0 : 0L;\n"
            "    double dv = c ? +0.0 : -0.0;\n"
            "    r += c ? (a + b) : (b + a);\n"
            "    if (c) { r += 1; } else { r += 2; }\n"
            "    return r + (int)lv + (dv > 0.0 ? 1 : 0);\n"
            "}\n";
        ZeusTokenList toks;
        TEST_ASSERT(zeus_preprocess("dup_clean.c", src, strlen(src), target, NULL,
                                   &arena, &interner, &diags, &toks));
        ZeusProgram prog;
        TEST_ASSERT(zeus_parse(&toks, target, &arena, &interner, &diags, &prog));
        TEST_ASSERT(diags.error_count == 0u);
        TEST_ASSERT(diags.count == 0u);
        zeus_token_list_free(&toks);
        zeus_diag_free(&diags);
        zeus_interner_free(&interner);
        zeus_arena_free(&arena);
    }

    /* 3. _Must_use / __attribute__((warn_unused_result)) default-on enforcement & (void) silencing */
    {
        ZeusArena arena;
        zeus_arena_init(&arena, 64u * 1024u);
        ZeusInterner interner;
        zeus_interner_init(&interner, &arena);
        ZeusDiagList diags;
        zeus_diag_init(&diags, &arena);
        /* Note: warn_flags == 0 (default-on warning even without -Wall!) */

        ZeusCppOptions opt;
        memset(&opt, 0, sizeof(opt));
        const char *inc_dirs[1] = { ZEUS_BUILTIN_INCLUDE_DIR };
        opt.include_paths = inc_dirs;
        opt.include_path_count = 1u;

        const char *src =
            "#include <safec.h>\n"
            "_Must_use static int check_status(int x) { return x; }\n"
            "static int attr_status(int x) __attribute__((warn_unused_result));\n"
            "static int attr_status(int x) { return x + 1; }\n"
            "int use_and_discard(int c) {\n"
            "    int ok = check_status(1);\n"
            "    (void)check_status(2);\n"
            "    (void)attr_status(3);\n"
            "    check_status(4);\n"
            "    attr_status(5);\n"
            "    (check_status(6), ok);\n"
            "    c ? check_status(7) : attr_status(8);\n"
            "    for (int i = 0; i < 1; check_status(i++)) {}\n"
            "    return ok + attr_status(c);\n"
            "}\n";
        ZeusTokenList toks;
        TEST_ASSERT(zeus_preprocess("must_use.c", src, strlen(src), target, &opt,
                                   &arena, &interner, &diags, &toks));
        ZeusProgram prog;
        TEST_ASSERT(zeus_parse(&toks, target, &arena, &interner, &diags, &prog));
        TEST_ASSERT(diags.error_count == 0u);
        TEST_ASSERT(count_diags_matching(&diags, "-Wunused-result", ZEUS_DIAG_WARNING) == 6u);
        zeus_token_list_free(&toks);
        zeus_diag_free(&diags);
        zeus_interner_free(&interner);
        zeus_arena_free(&arena);
    }

    /* 4. -Wno-unused-result and -Wno-duplicated-branches suppression */
    {
        ZeusContext *ctx = zeus_new();
        TEST_ASSERT(ctx != NULL);
        TEST_ASSERT(zeus_parse_warn_flag(ctx, "-Wextra"));
        TEST_ASSERT(zeus_parse_warn_flag(ctx, "-Wno-duplicated-branches"));
        TEST_ASSERT(zeus_parse_warn_flag(ctx, "-Wno-unused-result"));
        TEST_ASSERT(zeus_parse_warn_flag(ctx, "-Werror"));
        const char *src =
            "__attribute__((warn_unused_result)) static int f(int x) { return x; }\n"
            "int g(int c) { f(1); return c ? 42 : 42; }\n";
        TEST_ASSERT(zeus_compile_string(ctx, "suppressed.c", src, strlen(src)) == ZEUS_OK);
        TEST_ASSERT(zeus_diag_count(ctx) == 0u);
        zeus_free(ctx);
    }
}

static void test_c11_string_literal_addr_lvalue(void) {
    /* ISO C11 §6.5.1p4 / §6.5.3.2: string literals are array lvalues (char[N]). */
    ZeusContext *ctx = zeus_new();
    TEST_ASSERT(ctx != NULL);
    const char *src =
        "#define VER \"0.9.28rc\"\n"
        "_Static_assert(sizeof(&\"hello\") == sizeof(void *), \"ptr size\");\n"
        "_Static_assert(sizeof(*&\"hello\") == 6, \"deref addr str size\");\n"
        "_Static_assert(sizeof((&\"hello\")[0]) == 6, \"subscript addr str size\");\n"
        "_Static_assert(sizeof(*&L\"ab\") == 3 * sizeof(__WCHAR_TYPE__), \"wide str size\");\n"
        "static char (*gp)[6] = &\"hello\";\n"
        "static const char *gs = *& VER + 4;\n"
        "int main(void) {\n"
        "    char (*p)[6] = &\"hello\";\n"
        "    const char *v = *& VER + 4;\n"
        "    const char *s0 = (&\"hello\")[0];\n"
        "    if ((*p)[0] != 'h' || (*p)[4] != 'o' || (*p)[5] != '\\0') return 1;\n"
        "    if ((*gp)[1] != 'e') return 2;\n"
        "    if (v[0] != '2' || v[1] != '8' || v[2] != 'r' || v[3] != 'c') return 3;\n"
        "    if (gs[0] != '2' || gs[1] != '8') return 4;\n"
        "    if (s0[0] != 'h' || (&\"hello\")[0][4] != 'o') return 5;\n"
        "    return 0;\n"
        "}\n";
    TEST_ASSERT(zeus_compile_string(ctx, "str_addr.c", src, strlen(src)) == ZEUS_OK);
    TEST_ASSERT(zeus_diag_count(ctx) == 0u);
    TEST_ASSERT(zeus_jit_finalize(ctx) == ZEUS_OK);
    void *sym = zeus_jit_get_symbol(ctx, "main");
    TEST_ASSERT(sym != NULL);
    int (*main_fn)(void) = NULL;
    memcpy(&main_fn, &sym, sizeof(main_fn));
    TEST_ASSERT(main_fn() == 0);
    zeus_free(ctx);

    /* String literals remain non-modifiable (cannot assign or increment). */
    {
        ZeusContext *nctx = zeus_new();
        TEST_ASSERT(nctx != NULL);
        const char *bad1 = "void f(void) { char *p = 0; \"hello\" = p; }\n";
        TEST_ASSERT(zeus_compile_string(nctx, "str_bad1.c", bad1, strlen(bad1)) != ZEUS_OK);
        zeus_free(nctx);
    }
    {
        ZeusContext *nctx = zeus_new();
        TEST_ASSERT(nctx != NULL);
        const char *bad2 = "void f(void) { ++\"hello\"; }\n";
        TEST_ASSERT(zeus_compile_string(nctx, "str_bad2.c", bad2, strlen(bad2)) != ZEUS_OK);
        zeus_free(nctx);
    }
}

int main(void) {
    RUN_TEST(test_c11_structs_unions_bitfields_and_static_assert);
    RUN_TEST(test_c11_negative_diagnostics);
    RUN_TEST(test_c11_inline_linkage_and_threads_h);
    RUN_TEST(test_c11_flex_array_desig_init_and_warnings);
    RUN_TEST(test_c23_n2508_label_before_decl);
    RUN_TEST(test_campaign16_m3_moredeps_gaps);
    RUN_TEST(test_duplicated_branches_and_must_use);
    RUN_TEST(test_c11_string_literal_addr_lvalue);

    printf("test_parser_c11: %d/%d tests passed.\n", g_tests_run, g_tests_run);
    return 0;
}
