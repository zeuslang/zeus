#include "core/arena.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/zeus_core.h"
#include "core/target.h"
#include "frontend/cpp.h"
#include "frontend/lexer.h"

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

static void test_cpp_hideset_and_operators(void) {
    ZeusArena arena;
    ZeusInterner intern;
    ZeusDiagList diags;
    zeus_arena_init(&arena, 16384u);
    zeus_interner_init(&intern, &arena);
    zeus_diag_init(&diags, &arena);

    const char *src =
        "#define SELF SELF + 1\n"
        "#define A B\n"
        "#define B A\n"
        "#define ADD(x, y) ((x) + (y))\n"
        "#define STR(x) #x\n"
        "#define CAT2(a, b) a##b\n"
        "#define CAT(a, b) CAT2(a, b)\n"
        "#define TAG 42\n"
        "SELF;\n"
        "A;\n"
        "ADD(ADD(1, 2), 3);\n"
        "STR(hello   world);\n"
        "CAT(var_, TAG);\n";

    ZeusTokenList toks;
    TEST_ASSERT(zeus_preprocess("cpp.c", src, strlen(src),
                               zeus_target_get(ZEUS_TARGET_ARM64_DARWIN), NULL,
                               &arena, &intern, &diags, &toks));
    TEST_ASSERT(diags.error_count == 0u);

    /* SELF + 1 ; */
    TEST_ASSERT(toks.data[0].kind == TOK_IDENT && strcmp(toks.data[0].text.ptr, "SELF") == 0);
    TEST_ASSERT(toks.data[1].kind == TOK_PLUS);
    TEST_ASSERT(toks.data[2].kind == TOK_INT_LIT && toks.data[2].int_val == 1u);
    TEST_ASSERT(toks.data[3].kind == TOK_SEMI);

    /* A ; (mutual recursion stopped cleanly) */
    TEST_ASSERT(toks.data[4].kind == TOK_IDENT && strcmp(toks.data[4].text.ptr, "A") == 0);
    TEST_ASSERT(toks.data[5].kind == TOK_SEMI);

    /* Find STR(...) result and CAT(var_, TAG) result */
    bool found_str = false;
    bool found_cat = false;
    for (size_t i = 0u; i < toks.count; i++) {
        if (toks.data[i].kind == TOK_STR_LIT && strcmp(toks.data[i].text.ptr, "hello world") == 0) {
            found_str = true;
        }
        if (toks.data[i].kind == TOK_IDENT && strcmp(toks.data[i].text.ptr, "var_42") == 0) {
            found_cat = true;
        }
    }
    TEST_ASSERT(found_str);
    TEST_ASSERT(found_cat);

    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
}

static void test_cpp_conditionals_and_targets(void) {
    const char *src =
        "#if defined(__STDC_VERSION__) && __STDC_VERSION__ == 201112L && __STDC_NO_VLA__ == 1\n"
        "  #if __SIZEOF_LONG__ == 8 && __SIZEOF_POINTER__ == 8\n"
        "    100\n"
        "  #elif __SIZEOF_LONG__ == 4 && __SIZEOF_POINTER__ == 8\n"
        "    200\n"
        "  #elif __SIZEOF_LONG__ == 4 && __SIZEOF_POINTER__ == 4\n"
        "    300\n"
        "  #else\n"
        "    999\n"
        "  #endif\n"
        "#else\n"
        "  0\n"
        "#endif\n";

    struct {
        ZeusTargetKind kind;
        uint64_t expect;
    } cases[] = {
        {ZEUS_TARGET_ARM64_DARWIN, 100u},
        {ZEUS_TARGET_ARM64_WINDOWS, 200u},
        {ZEUS_TARGET_WASM32, 300u},
    };

    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(cases); i++) {
        ZeusArena arena;
        ZeusInterner intern;
        ZeusDiagList diags;
        zeus_arena_init(&arena, 16384u);
        zeus_interner_init(&intern, &arena);
        zeus_diag_init(&diags, &arena);

        ZeusTokenList toks;
        TEST_ASSERT(zeus_preprocess("t.c", src, strlen(src),
                                   zeus_target_get(cases[i].kind), NULL,
                                   &arena, &intern, &diags, &toks));
        TEST_ASSERT(toks.count >= 2u);
        TEST_ASSERT(toks.data[0].kind == TOK_INT_LIT && toks.data[0].int_val == cases[i].expect);

        zeus_token_list_free(&toks);
        zeus_diag_free(&diags);
        zeus_interner_free(&intern);
        zeus_arena_free(&arena);
    }
}

static void test_cpp_builtin_headers_and_pragma_once(void) {
    ZeusArena arena;
    ZeusInterner intern;
    ZeusDiagList diags;
    zeus_arena_init(&arena, 65536u);
    zeus_interner_init(&intern, &arena);
    zeus_diag_init(&diags, &arena);

    /* Create a tiny temp header testing #pragma once */
    const char *hdr_path = "/tmp/zeus_test_once_hdr.h";
    FILE *fp = fopen(hdr_path, "wb");
    TEST_ASSERT(fp != NULL);
    fputs("#pragma once\nint only_once;\n", fp);
    fclose(fp);

    const char *inc_dirs[] = {"/tmp"};
    ZeusCppOptions opts = {
        .include_paths = inc_dirs,
        .include_path_count = 1u,
        .user_include_count = 1u
    };

    const char *src =
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdalign.h>\n"
        "#include <limits.h>\n"
        "#include <inttypes.h>\n"
        "#include \"zeus_test_once_hdr.h\"\n"
        "#include \"zeus_test_once_hdr.h\"\n"
        "int ok = INT32_MAX;\n";

    ZeusTokenList toks;
    TEST_ASSERT(zeus_preprocess("inc.c", src, strlen(src),
                               zeus_target_get(ZEUS_TARGET_ARM64_DARWIN), &opts,
                               &arena, &intern, &diags, &toks));
    TEST_ASSERT(diags.error_count == 0u);

    int once_hits = 0;
    for (size_t i = 0u; i < toks.count; i++) {
        if (toks.data[i].kind == TOK_IDENT && strcmp(toks.data[i].text.ptr, "only_once") == 0) {
            once_hits++;
        }
    }
    TEST_ASSERT(once_hits == 1);

    (void)remove(hdr_path);
    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
}

static void test_cpp_macro_bomb_cap(void) {
    ZeusArena arena;
    ZeusInterner intern;
    ZeusDiagList diags;
    zeus_arena_init(&arena, 65536u);
    zeus_interner_init(&intern, &arena);
    zeus_diag_init(&diags, &arena);

    /* Exponential macro expansion bomb: 2^23 tokens -> must hit ZEUS_MAX_MACRO_TOKENS cleanly */
    const char *bomb =
        "#define M0 1 1\n"
        "#define M1 M0 M0\n"
        "#define M2 M1 M1\n"
        "#define M3 M2 M2\n"
        "#define M4 M3 M3\n"
        "#define M5 M4 M4\n"
        "#define M6 M5 M5\n"
        "#define M7 M6 M6\n"
        "#define M8 M7 M7\n"
        "#define M9 M8 M8\n"
        "#define M10 M9 M9\n"
        "#define M11 M10 M10\n"
        "#define M12 M11 M11\n"
        "#define M13 M12 M12\n"
        "#define M14 M13 M13\n"
        "#define M15 M14 M14\n"
        "#define M16 M15 M15\n"
        "#define M17 M16 M16\n"
        "#define M18 M17 M17\n"
        "#define M19 M18 M18\n"
        "#define M20 M19 M19\n"
        "#define M21 M20 M20\n"
        "#define M22 M21 M21\n"
        "M22\n";

    ZeusTokenList toks;
    TEST_ASSERT(!zeus_preprocess("bomb.c", bomb, strlen(bomb),
                                zeus_target_get(ZEUS_TARGET_ARM64_DARWIN), NULL,
                                &arena, &intern, &diags, &toks));
    TEST_ASSERT(diags.error_count > 0u);

    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
}

static void test_cpp_n1570_torture_edges(void) {
    ZeusArena arena;
    ZeusInterner intern;
    ZeusDiagList diags;
    zeus_arena_init(&arena, 65536u);
    zeus_interner_init(&intern, &arena);
    zeus_diag_init(&diags, &arena);

    const char *src =
        "#define RAW_CAT(a, b) a##b\n"
        "#define CAT(a, b) RAW_CAT(a, b)\n"
        "#define EMPTY()\n"
        "#define DEFER(id) id EMPTY()\n"
        "#define EXPAND(...) __VA_ARGS__\n"
        "#define TARGET_OK 777\n"
        "#define MK() CAT(TARGET_, OK)\n"
        "#define STR(x) #x\n"
        "#define VA_WRAP(a, ...) a __VA_ARGS__\n"
        "#define PRAG_H(x) _Pragma(#x)\n"
        "#define DO_PRAG() PRAG_H(pack(push, 1)) PRAG_H(pack(pop))\n"
        "#if (-1 < 1U) || (~0ULL != 0xFFFFFFFFFFFFFFFFULL) || ((0 && (1/0)) ? 1 : 0)\n"
        "  BAD_IF\n"
        "#else\n"
        "  GOOD_IF\n"
        "#endif\n"
        "DO_PRAG()\n"
        "EXPAND(DEFER(MK)());\n"
        "VA_WRAP(11);\n"
        "VA_WRAP(12, + 13);\n"
        "STR(\"q\\\"b\\\\c\"   z);\n"
        "#line 4321 \"remapped_file.c\"\n"
        "__LINE__ __FILE__;\n";

    ZeusTokenList toks;
    TEST_ASSERT(zeus_preprocess("edges.c", src, strlen(src),
                               zeus_target_get(ZEUS_TARGET_ARM64_DARWIN), NULL,
                               &arena, &intern, &diags, &toks));
    TEST_ASSERT(diags.error_count == 0u);

    bool saw_good_if = false;
    bool saw_777 = false;
    bool saw_esc_str = false;
    bool saw_line_4321 = false;
    bool saw_file_remap = false;
    bool saw_remapped_loc = false;
    for (size_t i = 0u; i < toks.count; i++) {
        const ZeusToken *t = &toks.data[i];
        if (t->kind == TOK_IDENT && strcmp(t->text.ptr, "GOOD_IF") == 0) { saw_good_if = true; }
        if (t->kind == TOK_IDENT && strcmp(t->text.ptr, "BAD_IF") == 0) { TEST_ASSERT(false); }
        if (t->kind == TOK_INT_LIT && t->int_val == 777u) { saw_777 = true; }
        if (t->kind == TOK_STR_LIT && strstr(t->text.ptr, "q\\\"b") != NULL) { saw_esc_str = true; }
        if (t->kind == TOK_INT_LIT && t->int_val == 4321u) {
            saw_line_4321 = true;
            if (t->file_id < toks.file_count &&
                strcmp(toks.files[t->file_id], "remapped_file.c") == 0 &&
                (t->line_col >> 10) == 4321u) {
                saw_remapped_loc = true;
            }
        }
        if (t->kind == TOK_STR_LIT && strcmp(t->text.ptr, "remapped_file.c") == 0) {
            saw_file_remap = true;
        }
    }
    TEST_ASSERT(saw_good_if);
    TEST_ASSERT(saw_777);
    TEST_ASSERT(saw_esc_str);
    TEST_ASSERT(saw_line_4321);
    TEST_ASSERT(saw_file_remap);
    TEST_ASSERT(saw_remapped_loc);

    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
}

static void test_cpp_has_builtin_and_emit_spacing(void) {
    ZeusArena arena;
    zeus_arena_init(&arena, 16u * 1024u);
    ZeusInterner intern;
    zeus_interner_init(&intern, &arena);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);

    const char *src =
        "#if !defined(__has_builtin)\n"
        "  BAD_HB_DEF\n"
        "#endif\n"
        "#if __has_builtin(__builtin_popcount) && !__has_builtin(__builtin_nonexistent_xyz)\n"
        "  GOOD_HB\n"
        "#else\n"
        "  BAD_HB\n"
        "#endif\n"
        "#define V (1)\n"
        "QCFG(BYTES_IN_LEN, V)\n";

    ZeusTokenList toks;
    TEST_ASSERT(zeus_preprocess("hb.c", src, strlen(src),
                               zeus_target_get(ZEUS_TARGET_ARM64_DARWIN), NULL,
                               &arena, &intern, &diags, &toks));
    TEST_ASSERT(diags.error_count == 0u);

    bool saw_good = false;
    for (size_t i = 0u; i < toks.count; i++) {
        const ZeusToken *t = &toks.data[i];
        if (t->kind == TOK_IDENT && strcmp(t->text.ptr, "GOOD_HB") == 0) { saw_good = true; }
        if (t->kind == TOK_IDENT &&
            (strcmp(t->text.ptr, "BAD_HB_DEF") == 0 || strcmp(t->text.ptr, "BAD_HB") == 0)) {
            TEST_ASSERT(false);
        }
    }
    TEST_ASSERT(saw_good);

    FILE *tmp = tmpfile();
    TEST_ASSERT(tmp != NULL);
    TEST_ASSERT(zeus_tokens_emit_preprocessed(&toks, tmp));
    rewind(tmp);
    char outbuf[512];
    size_t nread = fread(outbuf, 1u, sizeof(outbuf) - 1u, tmp);
    outbuf[nread] = '\0';
    fclose(tmp);
    TEST_ASSERT(strstr(outbuf, "QCFG(BYTES_IN_LEN, (1))") != NULL);

    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
}

/* Regression: streaming 256 KiB file chunk hot-scanner must never split tokens straddling
 * the soft stop boundary (256 KiB - 4096 = 258048). */
static void test_cpp_stream_chunk_boundary_no_token_split(void) {
    /* Place an identifier and integer literal directly across byte offset 258048 */
    const size_t boundary = 256u * 1024u - 4096u;
    FILE *fp = tmpfile();
    TEST_ASSERT(fp != NULL);
    /* Write lines of spaces/statements up to boundary - 8 so `.external_lex_state = 193193`
     * straddles byte offset 258048 right in the middle of the identifier! */
    const char *prefix = "static const int tbl[] = {\n";
    size_t written = fwrite(prefix, 1u, strlen(prefix), fp);
    TEST_ASSERT(written == strlen(prefix));
    while (written + 64u < boundary - 8u) {
        static const char pad[65] =
            "                                                               \n";
        size_t n = fwrite(pad, 1u, 64u, fp);
        TEST_ASSERT(n == 64u);
        written += n;
    }
    while (written < boundary - 8u) {
        TEST_ASSERT(fputc(' ', fp) == ' ');
        written++;
    }
    const char *straddle = "external_lex_state + 193193,\n";
    written += fwrite(straddle, 1u, strlen(straddle), fp);
    /* Pad past 270 KiB so the file is genuinely multi-chunk (>256 KiB) */
    while (written < 270u * 1024u) {
        static const char tail_pad[65] =
            "0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,                \n";
        size_t n = fwrite(tail_pad, 1u, 64u, fp);
        TEST_ASSERT(n == 64u);
        written += n;
    }
    const char *suffix = "0 };\n";
    written += fwrite(suffix, 1u, strlen(suffix), fp);
    TEST_ASSERT(fflush(fp) == 0);
    rewind(fp);

    ZeusArena arena;
    zeus_arena_init(&arena, 64u * 1024u);
    ZeusInterner intern;
    zeus_interner_init(&intern, &arena);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    ZeusTokenList toks;
    memset(&toks, 0, sizeof(toks));

    ZeusCppStream *st = zeus_cpp_stream_new_file("chunk_split.c", fp, written,
                                                 zeus_target_get(ZEUS_TARGET_ARM64_DARWIN), NULL,
                                                 &arena, &intern, &diags, &toks);
    TEST_ASSERT(st != NULL);
    bool saw_ident = false;
    bool saw_num = false;
    while (zeus_cpp_stream_next_chunk(st, &toks, 32768u)) {
        if (toks.count == 0u || (toks.count == 1u && toks.data[0].kind == TOK_EOF)) {
            break;
        }
        for (size_t i = 0u; i < toks.count; i++) {
            const ZeusToken *t = &toks.data[i];
            if (t->kind == TOK_IDENT) {
                if (strcmp(t->text.ptr, "external_lex_state") == 0) { saw_ident = true; }
                TEST_ASSERT(strcmp(t->text.ptr, "externa") != 0);
                TEST_ASSERT(strcmp(t->text.ptr, "l_lex_state") != 0);
            } else if (t->kind == TOK_INT_LIT && t->int_val == 193193u) {
                saw_num = true;
            }
        }
    }
    TEST_ASSERT(!zeus_cpp_stream_had_error(st));
    TEST_ASSERT(diags.error_count == 0u);
    TEST_ASSERT(saw_ident);
    TEST_ASSERT(saw_num);

    zeus_cpp_stream_free(st);
    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
    fclose(fp);
}

static void test_cpp_variadic_fast_path_va_args(void) {
    /* Regression: variadic macros with <=6-token bodies containing __VA_ARGS__
     * or __VA_OPT__ must NEVER be misclassified as zero-param const-body fast macros
     * (even after an earlier call with quoted args warms fast_state). */
    const char *src =
        "#define TypeError(...) py_exception(tp_TypeError, __VA_ARGS__)\n"
        "#define NamedLog(args...) emit_log(0, args)\n"
        "#define OptCall(...) f(1 __VA_OPT__(,) __VA_ARGS__)\n"
        "int f1(const char *fmt, int a, int b) {\n"
        "    TypeError(\"%s %d\", a, b);\n"
        "    TypeError(fmt, a, b, (int)(a - b));\n"
        "    NamedLog(\"hi\", a);\n"
        "    NamedLog(fmt, a, b);\n"
        "    OptCall();\n"
        "    OptCall(a, b);\n"
        "    return 0;\n"
        "}\n";

    ZeusArena arena;
    zeus_arena_init(&arena, 64u * 1024u);
    ZeusInterner intern;
    zeus_interner_init(&intern, &arena);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    ZeusTokenList toks;
    memset(&toks, 0, sizeof(toks));

    TEST_ASSERT(zeus_preprocess("va_fast.c", src, strlen(src),
                                zeus_target_get(ZEUS_TARGET_ARM64_DARWIN), NULL,
                                &arena, &intern, &diags, &toks));
    TEST_ASSERT(diags.error_count == 0u);

    bool saw_fmt_arg = false;
    bool saw_emit_log_fmt = false;
    int py_exc_count = 0;
    for (size_t i = 0u; i < toks.count; i++) {
        const ZeusToken *t = &toks.data[i];
        if (t->kind == TOK_IDENT && t->text.ptr != NULL) {
            TEST_ASSERT(strcmp(t->text.ptr, "__VA_ARGS__") != 0);
            TEST_ASSERT(strcmp(t->text.ptr, "__VA_OPT__") != 0);
            if (strcmp(t->text.ptr, "py_exception") == 0) {
                py_exc_count++;
                /* Look ahead for tp_TypeError , fmt */
                if (i + 4u < toks.count &&
                    toks.data[i + 4u].kind == TOK_IDENT &&
                    toks.data[i + 4u].text.ptr != NULL &&
                    strcmp(toks.data[i + 4u].text.ptr, "fmt") == 0) {
                    saw_fmt_arg = true;
                }
            } else if (strcmp(t->text.ptr, "emit_log") == 0) {
                if (i + 4u < toks.count &&
                    toks.data[i + 4u].kind == TOK_IDENT &&
                    toks.data[i + 4u].text.ptr != NULL &&
                    strcmp(toks.data[i + 4u].text.ptr, "fmt") == 0) {
                    saw_emit_log_fmt = true;
                }
            }
        }
    }
    TEST_ASSERT(py_exc_count == 2);
    TEST_ASSERT(saw_fmt_arg);
    TEST_ASSERT(saw_emit_log_fmt);

    zeus_token_list_free(&toks);
    zeus_diag_free(&diags);
    zeus_interner_free(&intern);
    zeus_arena_free(&arena);
}

int main(void) {
    RUN_TEST(test_cpp_hideset_and_operators);
    RUN_TEST(test_cpp_conditionals_and_targets);
    RUN_TEST(test_cpp_builtin_headers_and_pragma_once);
    RUN_TEST(test_cpp_macro_bomb_cap);
    RUN_TEST(test_cpp_n1570_torture_edges);
    RUN_TEST(test_cpp_has_builtin_and_emit_spacing);
    RUN_TEST(test_cpp_stream_chunk_boundary_no_token_split);
    RUN_TEST(test_cpp_variadic_fast_path_va_args);

    printf("test_cpp: %d/%d tests passed.\n", g_tests_run, g_tests_run);
    return 0;
}
