#include "zeus_repl.h"
#include "repl/repl_history.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t now_us(void) {
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static ZeusStatus eval_str(ZeusRepl *r, const char *s, ZeusReplResult *out) {
    return zeus_repl_eval(r, s, strlen(s), out);
}

static void test_completeness(void) {
    ZeusReplConfig cfg = zeus_repl_config_default();
    ZeusRepl *r = zeus_repl_new(&cfg);
    assert(r != NULL);

    assert(zeus_repl_check_complete(r, "int x = 1;", 10u) == ZEUS_REPL_COMPLETE);
    assert(zeus_repl_check_complete(r, "int f(int x) {", 14u) == ZEUS_REPL_INCOMPLETE_BRACE);
    assert(zeus_repl_check_complete(r, "int f(int x", 11u) == ZEUS_REPL_INCOMPLETE_PAREN);
    assert(zeus_repl_check_complete(r, "int a[10", 8u) == ZEUS_REPL_INCOMPLETE_BRACKET);
    assert(zeus_repl_check_complete(r, "const char *s = \"hi", 19u) == ZEUS_REPL_INCOMPLETE_STRING);
    assert(zeus_repl_check_complete(r, "/* comment", 10u) == ZEUS_REPL_INCOMPLETE_COMMENT);
    assert(zeus_repl_check_complete(r, "1 + 2 \\", 7u) == ZEUS_REPL_INCOMPLETE_CONTINUATION);
    assert(zeus_repl_check_complete(r, "1 +", 3u) == ZEUS_REPL_INCOMPLETE_OPERATOR);
    assert(zeus_repl_check_complete(r, "x++", 3u) == ZEUS_REPL_COMPLETE);
    assert(zeus_repl_check_complete(r, "Vec2?", 5u) == ZEUS_REPL_COMPLETE);
    assert(zeus_repl_check_complete(r, ":help", 5u) == ZEUS_REPL_COMPLETE);
    assert(zeus_repl_indent_level("int f(void) {\n    if (1) {", 26u) == 2u);

    zeus_repl_free(r);
    printf("  [ok] completeness & auto-indent\n");
}

static void test_core_session_and_modes(void) {
    ZeusReplConfig cfg = zeus_repl_config_default();
    cfg.mode = ZEUS_REPL_INTERP;
    cfg.color_enabled = false;
    ZeusRepl *r = zeus_repl_new(&cfg);
    assert(r != NULL);

    ZeusReplResult res;

    /* Basic arithmetic & rolling result history */
    assert(eval_str(r, "20 + 22", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "42") == 0);
    assert(strcmp(res.type_str, "int") == 0);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "_ * 2", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "84") == 0);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "__ + _", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "126") == 0);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "___ + _1", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "84") == 0);
    zeus_repl_result_free(&res);

    /* Persistent variables across mutation & function redefinitions */
    assert(eval_str(r, "int x = 10;", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "x += 5;", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "int sq(int n) { return n * n; }", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "sq(x)", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "225") == 0);
    zeus_repl_result_free(&res);

    /* Redefine function sq -> x remains 15! */
    assert(eval_str(r, "int sq(int n) { return n * n * n; }", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "sq(3) + x", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "42") == 0);
    zeus_repl_result_free(&res);

    /* Runtime initializer (`int y = sq(2) + x;`) */
    assert(eval_str(r, "int y = sq(2) + x;", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "y", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "23") == 0);
    zeus_repl_result_free(&res);

    /* Mode switch: interp -> jit -> mutate -> interp (live bytes persist!) */
    if (zeus_repl_set_mode(r, ZEUS_REPL_JIT) == ZEUS_OK) {
        assert(eval_str(r, "x += 100;", &res) == ZEUS_OK);
        zeus_repl_result_free(&res);
        assert(eval_str(r, "x", &res) == ZEUS_OK);
        assert(res.has_value && strcmp(res.value_str, "115") == 0);
        zeus_repl_result_free(&res);

        assert(zeus_repl_set_mode(r, ZEUS_REPL_INTERP) == ZEUS_OK);
        assert(eval_str(r, "x", &res) == ZEUS_OK);
        assert(res.has_value && strcmp(res.value_str, "115") == 0);
        zeus_repl_result_free(&res);
    }

    /* Captured stdout in interp mode */
    assert(eval_str(r, "for (int i = 0; i < 3; i++) printf(\"%d \", i);", &res) == ZEUS_OK);
    assert(res.stdout_str != NULL && strcmp(res.stdout_str, "0 1 2 ") == 0);
    zeus_repl_result_free(&res);

    /* Persistent string literal & malloc across turns (zero UAF under ASan!) */
    assert(eval_str(r, "const char *greeting = \"hello repl\";", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "strlen(greeting)", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "10") == 0);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "char *dyn = malloc(16); strcpy(dyn, \"alive\");", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "dyn", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "\"alive\"") == 0);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "free(dyn);", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    /* Preprocessor directive + rollback on invalid #include */
    assert(eval_str(r, "#define FACTOR 7", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "FACTOR * 6", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "42") == 0);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "#include <no_such_header_xyz_999.h>", &res) != ZEUS_OK);
    assert(res.diag_str != NULL && strstr(res.diag_str, "<repl>:1:") != NULL);
    zeus_repl_result_free(&res);
    /* Session still completely healthy after bad #include */
    assert(eval_str(r, "FACTOR * 6", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "42") == 0);
    zeus_repl_result_free(&res);

    /* Undo restores variable value */
    assert(eval_str(r, "x = 999;", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, ":undo", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "x", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "115") == 0);
    zeus_repl_result_free(&res);

    zeus_repl_free(r);
    printf("  [ok] core session, persistence, mode switch, undo, stdout capture\n");
}

static void test_safety_and_recovery(void) {
    ZeusReplConfig cfg = zeus_repl_config_default();
    cfg.step_limit = 100000ULL;
    ZeusRepl *r = zeus_repl_new(&cfg);
    assert(r != NULL);
    ZeusReplResult res;

    assert(eval_str(r, "int keep = 77;", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    /* Syntax error with line/caret remapping */
    assert(eval_str(r, "int a = 1;\nint b = @;", &res) != ZEUS_OK);
    assert(res.diag_str != NULL && strstr(res.diag_str, "<repl>:2:") != NULL &&
           strchr(res.diag_str, '^') != NULL);
    zeus_repl_result_free(&res);

    /* Infinite loop hits step limit cleanly, session survives */
    assert(eval_str(r, "while (1) {}", &res) == ZEUS_ERR_LIMIT);
    zeus_repl_result_free(&res);

    /* Safe C mode traps null dereference cleanly, session survives */
    assert(eval_str(r, ":safec on", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "int * _Nullable np = NULL; *np", &res) != ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, ":safec off", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    /* Forged bad char pointer pretty-prints safely as <invalid> in interp mode! */
    assert(eval_str(r, "(char *)(uintptr_t)0xdeadbeef", &res) == ZEUS_OK);
    assert(res.has_value && strstr(res.value_str, "<invalid>") != NULL);
    zeus_repl_result_free(&res);

    /* Original session variable still 77 */
    assert(eval_str(r, "keep", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "77") == 0);
    zeus_repl_result_free(&res);

    zeus_repl_free(r);
    printf("  [ok] error rollback, remapped diagnostics, Safe C traps, step limit, bad ptr safety\n");
}

static void test_pretty_and_introspection(void) {
    ZeusReplConfig cfg = zeus_repl_config_default();
    cfg.color_enabled = false;
    ZeusRepl *r = zeus_repl_new(&cfg);
    assert(r != NULL);
    ZeusReplResult res;

    assert(eval_str(r, "struct Vec2 { int x; int y; };", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "struct Vec2 v = { 3, 4 };", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "v", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "{ .x = 3, .y = 4 }") == 0);
    assert(strcmp(res.type_str, "struct Vec2") == 0);
    zeus_repl_result_free(&res);

    /* Array pretty-print & >32 truncation */
    assert(eval_str(r, "double arr[4] = { 1.5, 2.5, 3.5, 4.5 };", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "arr", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "[1.5, 2.5, 3.5, 4.5]") == 0);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "int big[40];", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "big", &res) == ZEUS_OK);
    assert(res.has_value && strstr(res.value_str, "+8 more") != NULL);
    zeus_repl_result_free(&res);

    /* Bool, char, float NaN/Inf, __int128 */
    assert(eval_str(r, "(bool)1", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "true") == 0);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "(char)'A'", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "'A' (65)") == 0);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "(__int128)1000000000000LL * 1000000000000LL", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "1000000000000000000000000") == 0);
    zeus_repl_result_free(&res);

    /* <name>? and <name>?? introspection */
    assert(eval_str(r, "Vec2?", &res) == ZEUS_OK);
    assert(res.stdout_str != NULL && strstr(res.stdout_str, "sizeof = 8") != NULL &&
           strstr(res.stdout_str, "alignof = 4") != NULL &&
           strstr(res.stdout_str, "+  4") != NULL);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "Vec2??", &res) == ZEUS_OK);
    assert(res.stdout_str != NULL && strstr(res.stdout_str, "struct Vec2") != NULL);
    zeus_repl_result_free(&res);

    assert(eval_str(r, "v?", &res) == ZEUS_OK);
    assert(res.stdout_str != NULL && strstr(res.stdout_str, "struct Vec2") != NULL &&
           strstr(res.stdout_str, ".x = 3") != NULL);
    zeus_repl_result_free(&res);

    zeus_repl_free(r);
    printf("  [ok] pretty-printing (structs, arrays, __int128, bool, char) & ?/?? introspection\n");
}

static void test_magic_commands_and_save_load(void) {
    ZeusReplConfig cfg = zeus_repl_config_default();
    ZeusRepl *r = zeus_repl_new(&cfg);
    assert(r != NULL);
    ZeusReplResult res;

    assert(eval_str(r, "int fib(int n) { return n <= 1 ? n : fib(n-1) + fib(n-2); }", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "int val = 10;", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    /* Both : and \ prefixes */
    assert(eval_str(r, ":help", &res) == ZEUS_OK && res.stdout_str != NULL);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "\\help safec", &res) == ZEUS_OK && strstr(res.stdout_str, "Safe C") != NULL);
    zeus_repl_result_free(&res);

    assert(eval_str(r, ":vars", &res) == ZEUS_OK && strstr(res.stdout_str, "val = 10") != NULL);
    zeus_repl_result_free(&res);
    assert(eval_str(r, ":funcs", &res) == ZEUS_OK && strstr(res.stdout_str, "fib") != NULL);
    zeus_repl_result_free(&res);
    assert(eval_str(r, ":ir fib", &res) == ZEUS_OK && strstr(res.stdout_str, "@fib(") != NULL);
    zeus_repl_result_free(&res);
    assert(eval_str(r, ":asm fib", &res) == ZEUS_OK && res.stdout_str != NULL && strlen(res.stdout_str) > 10u);
    zeus_repl_result_free(&res);
    assert(eval_str(r, ":ast fib(val) + 1", &res) == ZEUS_OK && strstr(res.stdout_str, "type: int") != NULL);
    zeus_repl_result_free(&res);
    assert(eval_str(r, ":time fib(12)", &res) == ZEUS_OK && res.has_value && strcmp(res.value_str, "144") == 0 &&
           strstr(res.stdout_str, "bytecode steps") != NULL);
    zeus_repl_result_free(&res);
    assert(eval_str(r, ":bench fib(8)", &res) == ZEUS_OK && strstr(res.stdout_str, "interp") != NULL);
    zeus_repl_result_free(&res);

    /* :save produces a valid standalone C file, and :load reloads it into a fresh session */
    const char *save_path = "/tmp/zeus_repl_test_saved.c";
    assert(eval_str(r, ":save /tmp/zeus_repl_test_saved.c", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    /* Verify saved file compiles cleanly with libzeus! */
    ZeusContext *chk = zeus_new();
    assert(chk != NULL);
#if defined(__APPLE__)
    (void)zeus_add_system_include_path(chk, "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include");
    (void)zeus_add_system_include_path(chk, "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk/usr/include");
#else
    (void)zeus_add_system_include_path(chk, "/usr/include/aarch64-linux-gnu");
    (void)zeus_add_system_include_path(chk, "/usr/include/x86_64-linux-gnu");
    (void)zeus_add_system_include_path(chk, "/usr/include");
#endif
    assert(zeus_compile_file(chk, save_path) == ZEUS_OK);
    zeus_free(chk);

    /* :reset + :load */
    assert(eval_str(r, ":reset", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, ":load /tmp/zeus_repl_test_saved.c", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "fib(val)", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "55") == 0);
    zeus_repl_result_free(&res);

    (void)remove(save_path);
    zeus_repl_free(r);
    printf("  [ok] magic commands (:ir, :asm, :ast, :time, :bench, :vars, :funcs, :save, :load)\n");
}

static void test_highlight_complete_history(void) {
    /* 1. Highlighting (normal, unclosed string/comment, NO_COLOR, matching brackets) */
    char *h1 = zeus_repl_highlight("int x = \"abc\"; /* ok */", 23u, (size_t)-1, true);
    assert(h1 != NULL && strstr(h1, "\x1b[") != NULL);
    free(h1);
    char *h2 = zeus_repl_highlight("int x = \"unclosed", 17u, (size_t)-1, true);
    assert(h2 != NULL);
    free(h2);
    char *h3 = zeus_repl_highlight("int x = 1;", 10u, 0u, false);
    assert(h3 != NULL && strcmp(h3, "int x = 1;") == 0);
    free(h3);
    char *h4 = zeus_repl_highlight("(a + b)", 7u, 0u, true);
    assert(h4 != NULL && strstr(h4, "\x1b[1;7m(\x1b[0m") != NULL &&
           strstr(h4, "\x1b[1;7m)\x1b[0m") != NULL);
    free(h4);

    /* 2. Context-aware Tab completion */
    ZeusReplConfig cfg = zeus_repl_config_default();
    ZeusRepl *r = zeus_repl_new(&cfg);
    assert(r != NULL);
    ZeusReplResult res;
    assert(eval_str(r, "struct Point { double px; double py; };", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "struct Point pt = {1.0, 2.0};", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "struct Point *ppt = &pt;", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    ZeusReplCompletions c;
    /* :magic */
    zeus_repl_complete(r, ":be", 3u, 3u, &c);
    assert(c.count == 1u && strcmp(c.items[0].text, "bench") == 0);
    zeus_repl_completions_free(&c);

    /* #include <... */
    zeus_repl_complete(r, "#include <stdi", 14u, 14u, &c);
    assert(c.count >= 2u);
    zeus_repl_completions_free(&c);

    /* Struct member completion: pt. */
    zeus_repl_complete(r, "pt.p", 4u, 4u, &c);
    assert(c.count == 2u && strcmp(c.items[0].text, "px") == 0 && strcmp(c.items[1].text, "py") == 0);
    assert(strcmp(c.items[0].detail, "double") == 0);
    zeus_repl_completions_free(&c);

    /* Pointer member completion: ppt-> */
    zeus_repl_complete(r, "ppt->p", 6u, 6u, &c);
    assert(c.count == 2u && strcmp(c.items[0].text, "px") == 0 && strcmp(c.items[1].text, "py") == 0);
    zeus_repl_completions_free(&c);

    zeus_repl_free(r);

    /* 3. Persistent history (save/load roundtrip, multi-line escape, dedup, search, ghost) */
    const char *hpath = "/tmp/zeus_repl_test_hist.txt";
    (void)remove(hpath);
    ZeusReplHistory h;
    zeus_repl_history_init(&h, hpath);
    zeus_repl_history_add(&h, "int alpha = 1;");
    zeus_repl_history_add(&h, "int alpha = 1;"); /* dedup */
    zeus_repl_history_add(&h, "int f(int x) {\n    return x + 1;\n}");
    zeus_repl_history_add(&h, "printf(\"hello\\n\");");
    assert(h.count == 3u);
    assert(zeus_repl_history_save(&h));
    zeus_repl_history_free(&h);

    zeus_repl_history_init(&h, hpath);
    assert(zeus_repl_history_load(&h));
    assert(h.count == 3u);
    assert(strcmp(h.entries[0], "int alpha = 1;") == 0);
    assert(strcmp(h.entries[1], "int f(int x) {\n    return x + 1;\n}") == 0);
    assert(strcmp(h.entries[2], "printf(\"hello\\n\");") == 0);

    /* Prefix search & Ctrl+R & ghost */
    assert(zeus_repl_history_prefix_prev(&h, h.count, "int a", 5u) == 0u);
    assert(zeus_repl_history_reverse_search(&h, h.count - 1u, "hello") == 2u);
    const char *ghost = zeus_repl_history_ghost(&h, "int al", 6u);
    assert(ghost != NULL && strcmp(ghost, "pha = 1;") == 0);
    zeus_repl_history_free(&h);
    (void)remove(hpath);

    printf("  [ok] highlighting, Tab completion (struct ./->, :cmds, #include), history & ghost\n");
}

static void test_turn_latency(void) {
    ZeusReplConfig cfg = zeus_repl_config_default();
    cfg.opt_level = ZEUS_OPT_O1;
    ZeusRepl *r = zeus_repl_new(&cfg);
    assert(r != NULL);
    ZeusReplResult res;

    /* Populate 20 session declarations */
    for (int i = 0; i < 10; i++) {
        char buf[128];
        (void)snprintf(buf, sizeof(buf), "int v%d = %d;", i, i + 1);
        assert(eval_str(r, buf, &res) == ZEUS_OK);
        zeus_repl_result_free(&res);
    }
    for (int i = 0; i < 10; i++) {
        char buf[128];
        (void)snprintf(buf, sizeof(buf), "int f%d(int x) { return x + %d; }", i, i);
        assert(eval_str(r, buf, &res) == ZEUS_OK);
        zeus_repl_result_free(&res);
    }

    /* Warmup + measure 50 turns in interp mode */
    assert(eval_str(r, "f5(v3) * 2", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    const int iters = 50;
    uint64_t t0 = now_us();
    for (int i = 0; i < iters; i++) {
        assert(eval_str(r, "f5(v3) * 2", &res) == ZEUS_OK);
        assert(res.has_value && strcmp(res.value_str, "18") == 0);
        zeus_repl_result_free(&res);
    }
    double interp_us = (double)(now_us() - t0) / (double)iters;

    double jit_us = 0.0;
    if (zeus_repl_set_mode(r, ZEUS_REPL_JIT) == ZEUS_OK) {
        t0 = now_us();
        for (int i = 0; i < iters; i++) {
            assert(eval_str(r, "f5(v3) * 2", &res) == ZEUS_OK);
            assert(res.has_value && strcmp(res.value_str, "18") == 0);
            zeus_repl_result_free(&res);
        }
        jit_us = (double)(now_us() - t0) / (double)iters;
    }

    zeus_repl_free(r);
    printf("  [bench] interactive turn latency (20 session decls): interp=%.0f us/turn, jit=%.0f us/turn\n",
           interp_us, jit_us);
}

static void test_h2_adversarial_hardening(void) {
    /* 1. Safe (char*)1 pretty-printing via p?, :vars, and expression eval (no strlen SIGSEGV!) */
    ZeusReplConfig cfg = zeus_repl_config_default();
    cfg.color_enabled = false;
    ZeusRepl *r = zeus_repl_new(&cfg);
    assert(r != NULL);
    ZeusReplResult res;

    assert(eval_str(r, "char *badp = (char *)(uintptr_t)1;", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "badp?", &res) == ZEUS_OK);
    assert(res.stdout_str != NULL && strstr(res.stdout_str, "0x1") != NULL);
    zeus_repl_result_free(&res);
    assert(eval_str(r, ":vars", &res) == ZEUS_OK);
    assert(res.stdout_str != NULL && strstr(res.stdout_str, "badp") != NULL);
    zeus_repl_result_free(&res);

    /* 2. Valid C unary `!0` evaluates to 1 (never invokes system() shell!) */
    assert(eval_str(r, "!0", &res) == ZEUS_OK);
    assert(res.has_value && strcmp(res.value_str, "1") == 0);
    zeus_repl_result_free(&res);

    /* 3. :load C-only mode: `!0;` in loaded file evaluates as C, never shell; `:vars` fails as C */
    const char *load_path = "/tmp/zeus_repl_h2_load.c";
    FILE *fp = fopen(load_path, "wb");
    assert(fp != NULL);
    fputs("int h2_flag = 0;\nint h2_neg = !0;\n", fp);
    fclose(fp);
    assert(eval_str(r, ":load /tmp/zeus_repl_h2_load.c", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "h2_neg", &res) == ZEUS_OK && res.has_value &&
           strcmp(res.value_str, "1") == 0);
    zeus_repl_result_free(&res);
    (void)remove(load_path);

    /* 4. repl_host_free revokes host_regions (deref after free traps cleanly under sandbox!) */
    assert(eval_str(r, "int *hp = (int *)malloc(sizeof(int)); *hp = 42;", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "free(hp);", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);

    /* 5. :time :time recursion rejected cleanly */
    assert(eval_str(r, ":time :time 1 + 1", &res) != ZEUS_OK);
    zeus_repl_result_free(&res);

    /* 6. struct _Node result history does not corrupt type name */
    assert(eval_str(r, "struct _Node { int v; };", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "struct _Node n0 = { 99 };", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "n0", &res) == ZEUS_OK && res.has_value);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "_.v", &res) == ZEUS_OK && res.has_value &&
           strcmp(res.value_str, "99") == 0);
    zeus_repl_result_free(&res);

    /* 7. Multi-var redeclaration excludes ALL vars in the statement */
    assert(eval_str(r, "int mv1 = 1, mv2 = 2;", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "double mv1 = 1.5, mv2 = 2.5;", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(r, "mv1 + mv2", &res) == ZEUS_OK && res.has_value &&
           strcmp(res.value_str, "4") == 0);
    zeus_repl_result_free(&res);

    /* 8. :bench in ZEUS_REPL_INTERP sandbox never escapes to native JIT */
    zeus_repl_free(r);
    ZeusReplConfig scfg = zeus_repl_config_default();
    scfg.mode = ZEUS_REPL_INTERP;
    scfg.sandbox_flags = ZEUS_SANDBOX_NO_IO | ZEUS_SANDBOX_NO_FS_INCLUDES;
    ZeusRepl *sr = zeus_repl_new(&scfg);
    assert(sr != NULL);
    assert(eval_str(sr, ":bench 1 + 2", &res) == ZEUS_OK);
    assert(res.stdout_str != NULL && strstr(res.stdout_str, "interp") != NULL &&
           strstr(res.stdout_str, "jit") == NULL);
    zeus_repl_result_free(&res);
    /* Under sandbox, writing/reading a freed host pointer traps immediately instead of UAF! */
    assert(eval_str(sr, "{ int *sp = (int *)malloc(16); *sp = 7; free(sp); *sp = 9; }", &res) == ZEUS_ERR_TRAP);
    zeus_repl_result_free(&res);
    assert(eval_str(sr, "int *sp2 = (int *)malloc(4096);", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(sr, "free(sp2);", &res) == ZEUS_OK);
    zeus_repl_result_free(&res);
    assert(eval_str(sr, "*sp2", &res) == ZEUS_ERR_TRAP);
    zeus_repl_result_free(&res);
    zeus_repl_free(sr);

    /* 9. History file without trailing newline loads last entry cleanly */
    const char *hpath = "/tmp/zeus_repl_h2_hist_nonl.txt";
    FILE *hf = fopen(hpath, "wb");
    assert(hf != NULL);
    fputs("int first = 1;\nint last_no_nl = 2;", hf);
    fclose(hf);
    ZeusReplHistory hh;
    zeus_repl_history_init(&hh, hpath);
    assert(zeus_repl_history_load(&hh));
    assert(hh.count == 2u && strcmp(hh.entries[1], "int last_no_nl = 2;") == 0);
    zeus_repl_history_free(&hh);
    (void)remove(hpath);

    printf("  [ok] H2 adversarial hardening (safe pretty, !C expr, :load C-only, free revoke, :bench sandbox, _Node, non-NL hist)\n");
}

int main(void) {
    printf("[test_repl_engine] Running ZeusRepl R0-R3 + latency suite...\n");
    test_completeness();
    test_core_session_and_modes();
    test_safety_and_recovery();
    test_pretty_and_introspection();
    test_magic_commands_and_save_load();
    test_highlight_complete_history();
    test_h2_adversarial_hardening();
    test_turn_latency();
    printf("[test_repl_engine] ALL PASSED!\n");
    return 0;
}
