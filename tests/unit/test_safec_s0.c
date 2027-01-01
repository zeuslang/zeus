#include "zeus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static int g_failures = 0;

#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            fprintf(stderr, "FAIL (%s:%d): %s\n", __FILE__, __LINE__, msg);\
            g_failures++;                                                  \
        }                                                                  \
    } while (0)

static bool has_diag_substr(const ZeusContext *ctx, const char *sub) {
    size_t n = zeus_diag_count(ctx);
    for (size_t i = 0u; i < n; i++) {
        const ZeusDiag *d = zeus_diag_get(ctx, i);
        if (d != NULL && d->message != NULL && strstr(d->message, sub) != NULL) {
            return true;
        }
    }
    return false;
}

static void write_tmp_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL, "failed to open temp file for writing");
    if (fp != NULL) {
        (void)fwrite(content, 1u, strlen(content), fp);
        fclose(fp);
    }
}

static void test_syntax_only_bounds_required(void) {
    ZeusContext *ctx = zeus_new();
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_DEFAULT);
    zeus_set_syntax_only(ctx, true);
    const char *src = "int main(void) { return 0; }\n";
    ZeusStatus st = zeus_compile_string(ctx, "t1.c", src, strlen(src));
    CHECK(st != ZEUS_OK, "syntax-only without explicit bounds mode must fail");
    CHECK(has_diag_substr(ctx, "SC0093"), "expected SC0093 for missing bounds mode");
    zeus_free(ctx);
}

static void test_protected_macros(void) {
    const char *cases[] = {
        "#define _Owned\nint main(void) { return 0; }\n",
        "#undef _Owned\nint main(void) { return 0; }\n",
        "#define __SAFE_C__ 0\nint main(void) { return 0; }\n",
        "#undef __unsafe\nint main(void) { return 0; }\n"
    };
    for (size_t i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ZeusContext *ctx = zeus_new();
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_set_syntax_only(ctx, true);
        ZeusStatus st = zeus_compile_string(ctx, "prot.c", cases[i], strlen(cases[i]));
        CHECK(st != ZEUS_OK, "protected macro redef/undef must fail");
        CHECK(has_diag_substr(ctx, "SC0090"), "expected SC0090 for protected macro");
        zeus_free(ctx);
    }

    /* CLI -D override of protected macro must also fail */
    ZeusContext *ctx = zeus_new();
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    zeus_set_syntax_only(ctx, true);
    (void)zeus_define_macro(ctx, "_Owned", "");
    const char *src = "int main(void) { return 0; }\n";
    ZeusStatus st = zeus_compile_string(ctx, "cli_prot.c", src, strlen(src));
    CHECK(st != ZEUS_OK, "-D_Owned= must fail under -fsafe-c");
    CHECK(has_diag_substr(ctx, "SC0090"), "expected SC0090 for CLI -D protected macro");
    zeus_free(ctx);
}

static void test_legacy_pragma_primary_rejected(void) {
    ZeusContext *ctx = zeus_new();
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    zeus_set_syntax_only(ctx, true);
    const char *src = "#pragma clang safe_c legacy\nint main(void) { return 0; }\n";
    ZeusStatus st = zeus_compile_string(ctx, "leg.c", src, strlen(src));
    CHECK(st != ZEUS_OK, "legacy pragma in primary source file must fail");
    CHECK(has_diag_substr(ctx, "SC0091"), "expected SC0091 for primary legacy pragma");
    zeus_free(ctx);
}

static void test_annotations_and_forward_refs(void) {
    ZeusContext *ctx = zeus_new();
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    zeus_set_syntax_only(ctx, true);
    const char *src =
        "#ifndef __SAFE_C__\n"
        "#error __SAFE_C__ must be defined\n"
        "#endif\n"
        "typedef unsigned long size_t;\n"
        "struct _View Slice {\n"
        "    const int *__counted_by(len) ptr;\n"
        "    size_t len;\n"
        "};\n"
        "struct _Private Secret {\n"
        "    int * _Owned _Nullable data;\n"
        "    size_t count;\n"
        "};\n"
        "struct _Capability(\"mutex\") MyLock { int v; };\n"
        "static struct MyLock g_lock;\n"
        "static int g_counter _Guarded_by(g_lock);\n"
        "enum Tag { T_INT = 1, T_DBL = 2 };\n"
        "struct Val {\n"
        "    enum Tag tag;\n"
        "    union _Tagged_union(tag) {\n"
        "        int i _When(T_INT);\n"
        "        double d _When(T_DBL);\n"
        "    } u;\n"
        "};\n"
        "__bounds_proven int sum(const int *__counted_by(n) arr, int n) _Pre(n >= 0) {\n"
        "    int s = 0;\n"
        "    for (int i = 0; i < n; i++) { s += arr[i]; }\n"
        "    return s;\n"
        "}\n"
        "int *_Owned _Nullable helper(int * _Owned _Nullable p) {\n"
        "    int * _Owned _Nullable q = _Take(p);\n"
        "    __unsafe { int x = 1; (void)x; }\n"
        "    return _Take(q);\n"
        "}\n";
    ZeusStatus st = zeus_compile_string(ctx, "ann.c", src, strlen(src));
    if (st != ZEUS_OK) {
        for (size_t i = 0u; i < zeus_diag_count(ctx); i++) {
            zeus_print_diag(ctx, zeus_diag_get(ctx, i), stderr);
        }
    }
    CHECK(st == ZEUS_OK, "full Safe C annotation & forward-ref program must parse cleanly");
    zeus_free(ctx);
}

static void test_include_next_and_types_restatement(void) {
    const char *dir1 = "/tmp/zeus_sc_s0_t1";
    const char *dir2 = "/tmp/zeus_sc_s0_t2";
    (void)mkdir(dir1, 0755);
    (void)mkdir(dir2, 0755);

    write_tmp_file("/tmp/zeus_sc_s0_t2/mylib.h",
                   "struct Buf { int *data; int len; };\n"
                   "int buf_get(struct Buf *b, int idx);\n");
    write_tmp_file("/tmp/zeus_sc_s0_t1/mylib.h",
                   "#pragma clang safe_c types\n"
                   "#include_next <mylib.h>\n"
                   "struct Buf { int *__counted_by(len) data; int len; };\n"
                   "int buf_get(struct Buf *b, int idx) _Pre(idx >= 0);\n");

    ZeusContext *ctx = zeus_new();
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    zeus_set_syntax_only(ctx, true);
    (void)zeus_add_safec_types_path(ctx, dir1);
    (void)zeus_add_system_include_path(ctx, dir2);
    const char *src = "#include <mylib.h>\nint use(struct Buf *b) { return buf_get(b, 0); }\n";
    ZeusStatus st = zeus_compile_string(ctx, "types_ok.c", src, strlen(src));
    if (st != ZEUS_OK) {
        for (size_t i = 0u; i < zeus_diag_count(ctx); i++) {
            zeus_print_diag(ctx, zeus_diag_get(ctx, i), stderr);
        }
    }
    CHECK(st == ZEUS_OK, "#include_next + valid types-file struct restatement must pass");
    zeus_free(ctx);

    /* Now test mismatched types-file struct restatement -> SC0092 */
    write_tmp_file("/tmp/zeus_sc_s0_t1/mylib_bad.h",
                   "#pragma clang safe_c types\n"
                   "#include_next <mylib.h>\n"
                   "struct Buf { int *wrong_name; int len; };\n");
    ZeusContext *ctx2 = zeus_new();
    zeus_set_safe_c(ctx2, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    zeus_set_syntax_only(ctx2, true);
    (void)zeus_add_safec_types_path(ctx2, dir1);
    (void)zeus_add_system_include_path(ctx2, dir2);
    const char *src2 = "#include <mylib_bad.h>\nint f(void) { return 0; }\n";
    ZeusStatus st2 = zeus_compile_string(ctx2, "types_bad.c", src2, strlen(src2));
    CHECK(st2 != ZEUS_OK, "mismatched types-file struct restatement must fail");
    CHECK(has_diag_substr(ctx2, "SC0092"), "expected SC0092 for bad struct restatement");
    zeus_free(ctx2);
}

static void test_builtin_safec_take_jit(void) {
    ZeusContext *ctx = zeus_new();
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    zeus_set_opt_level(ctx, ZEUS_OPT_O1);
    const char *src =
        "int *_Owned _Nullable move_take(int *_Owned _Nullable p, int *was_nulled) {\n"
        "    int *_Owned _Nullable q = _Take(p);\n"
        "    __unsafe { *was_nulled = (p == (int *)0) ? 1 : 0; }\n"
        "    return _Take(q);\n"
        "}\n";
    ZeusStatus st = zeus_compile_string(ctx, "take_jit.c", src, strlen(src));
    if (st != ZEUS_OK) {
        for (size_t i = 0u; i < zeus_diag_count(ctx); i++) {
            zeus_print_diag(ctx, zeus_diag_get(ctx, i), stderr);
        }
    }
    CHECK(st == ZEUS_OK, "JIT compile of _Take(p) must succeed");
    if (st == ZEUS_OK) {
        st = zeus_jit_finalize(ctx);
        CHECK(st == ZEUS_OK, "JIT finalize must succeed");
        void *sym = zeus_jit_get_symbol(ctx, "move_take");
        CHECK(sym != NULL, "move_take symbol must exist");
        if (sym != NULL) {
            typedef int *(*Fn)(int *, int *);
            Fn fn = NULL;
            uintptr_t addr = (uintptr_t)sym;
            memcpy(&fn, &addr, sizeof(fn));
            int x = 42;
            int was_nulled = 0;
            int *r = fn(&x, &was_nulled);
            CHECK(was_nulled == 1 && r == &x && *r == 42,
                  "_Take(p) must return old ptr and zero p");
        }
    }
    zeus_free(ctx);
}

static void test_mvmm_dogfood_regressions(void) {
    /* ZEUS-001: typedef-pointer nullability (pre-, post-, and pointer-to-nullable-typedef) */
    {
        ZeusContext *ctx = zeus_new();
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_set_syntax_only(ctx, true);
        const char *src =
            "typedef int *IntPtr;\n"
            "typedef void (*CbFn)(void *ctx, int v);\n"
            "struct S { CbFn _Nullable cb; IntPtr _Nullable p; };\n"
            "_Nullable IntPtr make_p(IntPtr _Nullable * _Nonnull out) { *out = (IntPtr)0; return (IntPtr)0; }\n"
            "int main(void) { struct S s = { 0, 0 }; IntPtr _Nullable p = 0; (void)make_p(&p); (void)s; return 0; }\n";
        ZeusStatus st = zeus_compile_string(ctx, "zeus001.c", src, strlen(src));
        CHECK(st == ZEUS_OK, "ZEUS-001: typedef-pointer nullability must parse & typecheck");
        zeus_free(ctx);
    }

    /* ZEUS-013: protected Safe C intrinsics cannot be erased by system/SDK macros */
    {
        const char *sysdir = "/tmp/zeus_sc_s0_z013";
        (void)mkdir(sysdir, 0755);
        write_tmp_file("/tmp/zeus_sc_s0_z013/fake_cdefs.h",
                       "#define __unsafe_forge_bidi_indexable(T, P, S) ((T)(P))\n"
                       "#define __unsafe_forge_single(T, P) ((T)(P))\n"
                       "#define __unsafe_forge_null_terminated(T, P) ((T)(P))\n"
                       "#define __null_terminated_to_indexable(P) (P)\n");
        ZeusContext *ctx = zeus_new();
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_set_syntax_only(ctx, true);
        (void)zeus_add_system_include_path(ctx, sysdir);
        const char *src =
            "#include <fake_cdefs.h>\n"
            "void f(char *p) { char *q = __unsafe_forge_bidi_indexable(char *, p, 16u); (void)q; }\n";
        ZeusStatus st = zeus_compile_string(ctx, "zeus013.c", src, strlen(src));
        CHECK(st != ZEUS_OK && has_diag_substr(ctx, "SC0109"),
              "ZEUS-013: system header macro erasure of __unsafe_forge_bidi_indexable must be ignored and trigger SC0109");
        zeus_free(ctx);
    }

    /* ZEUS-005: #pragma clang safe_c legacy calls require __unsafe and consume it cleanly */
    {
        const char *dir = "/tmp/zeus_sc_s0_z005";
        (void)mkdir(dir, 0755);
        write_tmp_file("/tmp/zeus_sc_s0_z005/leg_ffi.h",
                       "#pragma clang safe_c legacy\nint legacy_ext(int x);\n");

        ZeusContext *ctx_bad = zeus_new();
        zeus_set_safe_c(ctx_bad, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_set_syntax_only(ctx_bad, true);
        (void)zeus_add_include_path(ctx_bad, dir);
        const char *bad_src = "#include \"leg_ffi.h\"\nint f(void) { return legacy_ext(1); }\n";
        CHECK(zeus_compile_string(ctx_bad, "z005_bad.c", bad_src, strlen(bad_src)) != ZEUS_OK,
              "ZEUS-005: legacy header call outside __unsafe must fail");
        zeus_free(ctx_bad);

        ZeusContext *ctx_ok = zeus_new();
        zeus_set_safe_c(ctx_ok, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_set_syntax_only(ctx_ok, true);
        (void)zeus_add_include_path(ctx_ok, dir);
        const char *ok_src = "#include \"leg_ffi.h\"\nint f(void) { int r = 0; __unsafe { r = legacy_ext(1); } return r; }\n";
        CHECK(zeus_compile_string(ctx_ok, "z005_ok.c", ok_src, strlen(ok_src)) == ZEUS_OK,
              "ZEUS-005: legacy header call inside __unsafe must succeed");
        CHECK(!has_diag_substr(ctx_ok, "unused"),
              "ZEUS-005: legacy header call inside __unsafe must not emit -Wunused-unsafe");
        zeus_free(ctx_ok);
    }

    /* ZEUS-007 + ZEUS-009 + ZEUS-011 + ZEUS-004: proven bounds, literal counted_by,
     * nullable __null_terminated, size_t loop indexing, & out-param wide ptr */
    {
        const char *sysdir = "/tmp/zeus_sc_s0_z013";
        write_tmp_file("/tmp/zeus_sc_s0_z013/fake_stdlib.h",
                       "unsigned long long strtoull(const char *nptr, char **endptr, int base);\n");
        ZeusContext *ctx = zeus_new();
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_set_opt_level(ctx, ZEUS_OPT_O1);
        (void)zeus_add_system_include_path(ctx, sysdir);
        const char *src =
            "#include <stddef.h>\n"
            "#include <stdint.h>\n"
            "#include <stdbool.h>\n"
            "#include <fake_stdlib.h>\n"
            "__bounds_proven uint16_t lit_cnt(const uint8_t *__counted_by(2) p) {\n"
            "    return (uint16_t)p[0] | ((uint16_t)p[1] << 8u);\n"
            "}\n"
            "__bounds_proven uint8_t sum_size_t(const uint8_t *__counted_by(n) p, size_t n) {\n"
            "    if (n > (1ULL << 30)) return 0;\n"
            "    uint8_t acc = 0;\n"
            "    for (size_t i = 0; i < n; i++) { acc ^= p[i]; }\n"
            "    return acc;\n"
            "}\n"
            "static int opt_nt(const char *__null_terminated _Nullable msg) {\n"
            "    if (msg != NULL) return (int)msg[0];\n"
            "    return 7;\n"
            "}\n"
            "int run_all(void) {\n"
            "    uint8_t a[4] = { 1, 2, 4, 8 };\n"
            "    if (lit_cnt(a) != 0x0201u) return 1;\n"
            "    if (sum_size_t(a, 4u) != 15u) return 2;\n"
            "    if (opt_nt(NULL) != 7) return 3;\n"
            "    const char *s = \"99\";\n"
            "    char *_Nullable end = NULL;\n"
            "    unsigned long long v = strtoull(s, &end, 10);\n"
            "    if (end == NULL || *end != '\\0' || v != 99ULL) return 4;\n"
            "    return 0;\n"
            "}\n";
        ZeusStatus st = zeus_compile_string(ctx, "mvmm_jit.c", src, strlen(src));
        if (st != ZEUS_OK) {
            for (size_t i = 0u; i < zeus_diag_count(ctx); i++) {
                zeus_print_diag(ctx, zeus_diag_get(ctx, i), stderr);
            }
        }
        CHECK(st == ZEUS_OK, "ZEUS-004/007/009/011: compile must succeed");
        if (st == ZEUS_OK) {
            st = zeus_jit_finalize(ctx);
            CHECK(st == ZEUS_OK, "ZEUS-004/007/009/011: JIT finalize must succeed");
            void *sym = zeus_jit_get_symbol(ctx, "run_all");
            CHECK(sym != NULL, "run_all symbol must exist");
            if (sym != NULL) {
                typedef int (*Fn)(void);
                Fn fn = NULL;
                uintptr_t addr = (uintptr_t)sym;
                memcpy(&fn, &addr, sizeof(fn));
                CHECK(fn() == 0, "ZEUS-004/007/009/011: runtime JIT execution must return 0");
            }
        }
        zeus_free(ctx);
    }

    /* ZEUS-012: printf ternary string literals and fixed-size char[N] with %.*s */
    {
        ZeusContext *ctx = zeus_new();
        zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
        zeus_set_syntax_only(ctx, true);
        const char *src =
            "#include <stdbool.h>\n"
            "int printf(const char *fmt, ...);\n"
            "void f(bool flag) {\n"
            "    char buf[16] = \"hello\";\n"
            "    printf(\"%s\\n\", flag ? \"true\" : \"false\");\n"
            "    printf(\"%.*s\\n\", 16, buf);\n"
            "}\n";
        CHECK(zeus_compile_string(ctx, "zeus012.c", src, strlen(src)) == ZEUS_OK,
              "ZEUS-012: printf ternary string literals and %.*s char[N] must pass");
        zeus_free(ctx);
    }
}

#if !defined(_WIN32)
static void check_jit_sym_traps(ZeusContext *ctx, const char *sym_name, const char *desc) {
    void *sym = zeus_jit_get_symbol(ctx, sym_name);
    CHECK(sym != NULL, desc);
    if (sym == NULL) { return; }
    typedef int (*Fn)(void);
    Fn fn = NULL;
    uintptr_t addr = (uintptr_t)sym;
    memcpy(&fn, &addr, sizeof(fn));
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    CHECK(pid >= 0, "fork failed");
    if (pid == 0) {
        int r = fn();
        _exit(r & 0x7f);
    }
    int status = 0;
    (void)waitpid(pid, &status, 0);
    bool trapped = WIFSIGNALED(status) && (WTERMSIG(status) == SIGTRAP || WTERMSIG(status) == SIGILL);
    CHECK(trapped, desc);
}
#endif

static void test_local_narrowing_bounds_jit(void) {
    const char *sysdir = "/tmp/zeus_sc_s0_narrow";
    (void)mkdir(sysdir, 0755);
    write_tmp_file("/tmp/zeus_sc_s0_narrow/fake_string.h",
                   "#include <stddef.h>\n"
                   "void *memcpy(void *dst, const void *src, size_t n);\n");
    ZeusContext *ctx = zeus_new();
    zeus_set_safe_c(ctx, ZEUS_SAFEC_ENABLE, ZEUS_SAFEC_BOUNDS_RUNTIME);
    (void)zeus_add_include_path(ctx, "include/zeus_builtin");
    (void)zeus_add_system_include_path(ctx, sysdir);
    const char *src =
        "#include <safec.h>\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <fake_string.h>\n"
        "int valid_all(void) {\n"
        "    uint8_t a[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};\n"
        "    uint8_t b[16] = {10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25};\n"
        "    uint8_t src[8] = {1,2,3,4,5,6,7,8};\n"
        "    _Slice(uint8_t, s, a, 2u, 4u);\n"
        "    if (s[0] != 2u || s[3] != 5u) return 1;\n"
        "    uint8_t *__counted_by(4) p = a;\n"
        "    if (p[3] != 3u) return 2;\n"
        "    p = b + 2;\n"
        "    if (p[0] != 12u || p[3] != 15u) return 3;\n"
        "    void *__sized_by(4) q = a + 4;\n"
        "    memcpy(q, src, 4u);\n"
        "    if (a[7] != 4u) return 4;\n"
        "    uint8_t *end = b + 6;\n"
        "    uint8_t *__ended_by(end) r = b + 2;\n"
        "    if (r[0] != 12u || r[3] != 15u) return 5;\n"
        "    size_t k = 4u;\n"
        "    uint8_t *__counted_by_or_null(k) oc = NULL;\n"
        "    if (oc != NULL) return 6;\n"
        "    oc = b + 4;\n"
        "    if (oc == NULL || oc[3] != 17u) return 7;\n"
        "    void *__sized_by_or_null(4) os = NULL;\n"
        "    if (os != NULL) return 8;\n"
        "    size_t cnt = 4u;\n"
        "    uint8_t *__counted_by(cnt) cp = b;\n"
        "    _Set(cp, cnt, b + 1, 3u);\n"
        "    if (cp[0] != 11u || cp[2] != 13u) return 9;\n"
        "    size_t ocnt = 4u;\n"
        "    uint8_t *__counted_by_or_null(ocnt) ocp = b;\n"
        "    _Set(ocp, ocnt, NULL, 0u);\n"
        "    if (ocp != NULL || ocnt != 0u) return 10;\n"
        "    return 0;\n"
        "}\n"
        "int trap_slice_upper(void) {\n"
        "    uint8_t a[16] = {0};\n"
        "    volatile size_t i = 4u;\n"
        "    _Slice(uint8_t, s, a, 2u, 2u);\n"
        "    return (int)s[i];\n"
        "}\n"
        "int trap_slice_underflow(void) {\n"
        "    int a[16] = {0};\n"
        "    volatile ptrdiff_t i = -1;\n"
        "    _Slice(int, s, a, 2u, 2u);\n"
        "    return s[i];\n"
        "}\n"
        "int trap_slice_memcpy(void) {\n"
        "    uint8_t d[16] = {0};\n"
        "    uint8_t src[16] = {1};\n"
        "    volatile size_t k = 6u;\n"
        "    _Slice(uint8_t, s, d, 2u, 2u);\n"
        "    memcpy(s, src, k);\n"
        "    return (int)d[5];\n"
        "}\n"
        "int trap_counted_narrow(void) {\n"
        "    uint8_t a[16] = {0};\n"
        "    volatile size_t i = 4u;\n"
        "    uint8_t *__counted_by(4) p = a;\n"
        "    return (int)p[i];\n"
        "}\n"
        "int trap_sized_narrow(void) {\n"
        "    uint8_t a[16] = {0};\n"
        "    uint8_t src[16] = {1};\n"
        "    volatile size_t k = 8u;\n"
        "    void *__sized_by(4) q = a;\n"
        "    memcpy(q, src, k);\n"
        "    return (int)a[7];\n"
        "}\n"
        "int trap_ended_narrow(void) {\n"
        "    uint8_t a[16] = {0};\n"
        "    volatile size_t i = 4u;\n"
        "    uint8_t *end = a + 4;\n"
        "    uint8_t *__ended_by(end) r = a;\n"
        "    return (int)r[i];\n"
        "}\n"
        "int trap_init_oob(void) {\n"
        "    uint8_t a[4] = {0};\n"
        "    volatile size_t k = 8u;\n"
        "    uint8_t *__counted_by(k) p = a;\n"
        "    return (int)p[0];\n"
        "}\n"
        "int trap_reassign_narrow(void) {\n"
        "    uint8_t a[16] = {0};\n"
        "    uint8_t b[16] = {0};\n"
        "    volatile ptrdiff_t i = -1;\n"
        "    uint8_t *__counted_by(4) p = a;\n"
        "    p = b + 2;\n"
        "    return (int)p[i];\n"
        "}\n"
        "int trap_or_null_nonnull_oob(void) {\n"
        "    uint8_t a[16] = {0};\n"
        "    volatile size_t i = 5u;\n"
        "    uint8_t *__counted_by_or_null(4) p = NULL;\n"
        "    p = a;\n"
        "    return (int)p[i];\n"
        "}\n";
    ZeusStatus st = zeus_compile_string(ctx, "narrow_jit.c", src, strlen(src));
    if (st != ZEUS_OK) {
        for (size_t i = 0u; i < zeus_diag_count(ctx); i++) {
            zeus_print_diag(ctx, zeus_diag_get(ctx, i), stderr);
        }
    }
    CHECK(st == ZEUS_OK, "local narrowing bounds JIT compile must succeed");
    if (st == ZEUS_OK) {
        st = zeus_jit_finalize(ctx);
        CHECK(st == ZEUS_OK, "local narrowing bounds JIT finalize must succeed");
        void *sym = zeus_jit_get_symbol(ctx, "valid_all");
        CHECK(sym != NULL, "valid_all symbol must exist");
        if (sym != NULL) {
            typedef int (*Fn)(void);
            Fn fn = NULL;
            uintptr_t addr = (uintptr_t)sym;
            memcpy(&fn, &addr, sizeof(fn));
            CHECK(fn() == 0, "local narrowing valid_all must return 0");
        }
#if !defined(_WIN32)
        check_jit_sym_traps(ctx, "trap_slice_upper", "_Slice upper OOB must trap");
        check_jit_sym_traps(ctx, "trap_slice_underflow", "_Slice lower underflow must trap");
        check_jit_sym_traps(ctx, "trap_slice_memcpy", "_Slice memcpy OOB must trap");
        check_jit_sym_traps(ctx, "trap_counted_narrow", "local __counted_by narrowing OOB must trap");
        check_jit_sym_traps(ctx, "trap_sized_narrow", "local __sized_by narrowing memcpy OOB must trap");
        check_jit_sym_traps(ctx, "trap_ended_narrow", "local __ended_by narrowing OOB must trap");
        check_jit_sym_traps(ctx, "trap_init_oob", "local init exceeding RHS bounds must trap");
        check_jit_sym_traps(ctx, "trap_reassign_narrow", "local reassignment narrowing underflow must trap");
        check_jit_sym_traps(ctx, "trap_or_null_nonnull_oob", "local _or_null non-NULL OOB must trap");
#endif
    }
    zeus_free(ctx);
}

int main(void) {
    test_syntax_only_bounds_required();
    test_protected_macros();
    test_legacy_pragma_primary_rejected();
    test_annotations_and_forward_refs();
    test_include_next_and_types_restatement();
    test_builtin_safec_take_jit();
    test_mvmm_dogfood_regressions();
    test_local_narrowing_bounds_jit();
    if (g_failures > 0) {
        fprintf(stderr, "test_safec_s0: %d FAILED\n", g_failures);
        return 1;
    }
    printf("test_safec_s0: 8/8 tests passed.\n");
    return 0;
}
