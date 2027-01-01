#include "zeus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void assert_true(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        exit(1);
    }
}

int main(void) {
    /* 1. Default mode is strict C11: nullptr/bool/true/false/constexpr are plain identifiers */
    {
        ZeusContext *ctx = zeus_new();
        assert_true(zeus_get_std(ctx) == ZEUS_STD_C11, "default std is C11");
        const char *c11_src =
            "#if __STDC_VERSION__ != 201112L\n"
            "#error expected C11\n"
            "#endif\n"
            "int run(void) {\n"
            "    int nullptr = 10;\n"
            "    int constexpr = 20;\n"
            "    int bool = 3;\n"
            "    int true = 4;\n"
            "    int false = 5;\n"
            "    return nullptr + constexpr + bool + true + false;\n"
            "}\n";
        assert_true(zeus_compile_string(ctx, "c11_ident.c", c11_src, strlen(c11_src)) == ZEUS_OK,
                    "C11 keywords-as-identifiers compile cleanly");
        assert_true(zeus_interp_finalize(ctx) == ZEUS_OK, "C11 interp finalize");
        ZeusVal ret = zeus_val_void();
        assert_true(zeus_interp_call(ctx, "run", NULL, 0u, &ret) == ZEUS_OK && ret.i64 == 42,
                    "C11 ident run() == 42");
        zeus_free(ctx);
    }

    /* 2. Opt-in C23 mode on BOTH interp and JIT */
    {
        const char *c23_src =
            "#include <stdckdint.h>\n"
            "#include <stddef.h>\n"
            "static_assert(__STDC_VERSION__ == 202311L);\n"
            "constexpr int N = 0b1010'0000 / 16;\n"
            "enum Tiny : unsigned char { T_A = 1, T_B = 200 };\n"
            "static_assert(sizeof(enum Tiny) == 1);\n"
            "[[nodiscard]] int add_u(int x, int) { return x + N; }\n"
            "int run(void) {\n"
            "    auto a = 1'000;\n"
            "    typeof_unqual(a) b = {};\n"
            "    int *p = nullptr;\n"
            "    bool ov = ckd_add(&b, a, add_u(20, 999));\n"
            "    enum Tiny t = T_B;\n"
            "    return b + (int)t + (p == nullptr ? 1 : 0) + (ov ? 1000 : 0);\n"
            "}\n";
        ZeusContext *ctx = zeus_new();
        zeus_set_std(ctx, ZEUS_STD_C23);
        assert_true(zeus_get_std(ctx) == ZEUS_STD_C23, "std is C23");
        zeus_set_opt_level(ctx, ZEUS_OPT_O2);
        assert_true(zeus_compile_string(ctx, "c23_test.c", c23_src, strlen(c23_src)) == ZEUS_OK,
                    "C23 compile OK");
        assert_true(zeus_interp_finalize(ctx) == ZEUS_OK, "C23 interp finalize");
        ZeusVal ret = zeus_val_void();
        assert_true(zeus_interp_call(ctx, "run", NULL, 0u, &ret) == ZEUS_OK && ret.i64 == 1231,
                    "C23 interp run() == 1231");
        assert_true(zeus_jit_finalize(ctx) == ZEUS_OK, "C23 jit finalize");
        typedef int (*RunFn)(void);
        RunFn fn = (RunFn)(uintptr_t)zeus_jit_get_symbol(ctx, "run");
        assert_true(fn != NULL && fn() == 1231, "C23 jit run() == 1231");
        zeus_free(ctx);
    }

    /* 3. C23 #embed sandbox enforcement (ZEUS_SANDBOX_NO_FS_INCLUDES) */
    {
        ZeusContext *ctx = zeus_new();
        zeus_set_std(ctx, ZEUS_STD_C23);
        zeus_set_sandbox(ctx, ZEUS_SANDBOX_NO_FS_INCLUDES);
        const char *fs_src = "static const unsigned char b[] = {\n#embed \"/etc/hosts\"\n};\n";
        assert_true(zeus_compile_string(ctx, "sb_fail.c", fs_src, strlen(fs_src)) == ZEUS_ERR_COMPILE,
                    "sandbox blocks #embed from host filesystem");
        zeus_free(ctx);

        /* Virtual header #embed works even in sandbox mode */
        ZeusContext *vctx = zeus_new();
        zeus_set_std(vctx, ZEUS_STD_C23);
        zeus_set_sandbox(vctx, ZEUS_SANDBOX_NO_FS_INCLUDES);
        const char vdata[4] = {10, 20, 30, 40};
        assert_true(zeus_add_virtual_header(vctx, "blob.bin", vdata, 4u) == ZEUS_OK, "add virtual blob");
        const char *vsrc =
            "static const unsigned char d[] = {\n"
            "#embed \"blob.bin\" limit(3)\n"
            "};\n"
            "int sum(void) { return d[0] + d[1] + d[2]; }\n";
        assert_true(zeus_compile_string(vctx, "sb_ok.c", vsrc, strlen(vsrc)) == ZEUS_OK,
                    "sandbox allows virtual #embed");
        assert_true(zeus_interp_finalize(vctx) == ZEUS_OK, "virtual #embed interp finalize");
        ZeusVal ret = zeus_val_void();
        assert_true(zeus_interp_call(vctx, "sum", NULL, 0u, &ret) == ZEUS_OK && ret.i64 == 60,
                    "virtual #embed sum() == 60");
        zeus_free(vctx);
    }

    /* 4. Negative C23 diagnostics: int x = nullptr; & non-constant constexpr */
    {
        ZeusContext *ctx = zeus_new();
        zeus_set_std(ctx, ZEUS_STD_C23);
        const char *bad1 = "int f(void) { int x = nullptr; return x; }\n";
        assert_true(zeus_compile_string(ctx, "bad_np.c", bad1, strlen(bad1)) == ZEUS_ERR_COMPILE,
                    "int x = nullptr rejected");
        zeus_free(ctx);

        ZeusContext *ctx2 = zeus_new();
        zeus_set_std(ctx2, ZEUS_STD_C23);
        const char *bad2 = "int f(int a) { constexpr int x = a; return x; }\n";
        assert_true(zeus_compile_string(ctx2, "bad_ce.c", bad2, strlen(bad2)) == ZEUS_ERR_COMPILE,
                    "non-constant constexpr rejected");
        zeus_free(ctx2);
    }

    /* 5. H3 Adversarial C23 / #embed / lexer / enum / auto / constexpr / ckd_* hardening */
    {
        /* 5a. Header-free C23 (fast_lex_direct must NOT run in C23 mode!) */
        ZeusContext *c = zeus_new();
        zeus_set_std(c, ZEUS_STD_C23);
        const char *hdrfree =
            "int run(void) {\n"
            "    bool b = true;\n"
            "    int *p = nullptr;\n"
            "    int n = 1'000 + 0'77;\n"
            "    return b && p == nullptr ? n : 0;\n"
            "}\n";
        assert_true(zeus_compile_string(c, "hdrfree.c", hdrfree, strlen(hdrfree)) == ZEUS_OK,
                    "header-free C23 with bool/nullptr/digit-sep/octal 0'77 compiles");
        assert_true(zeus_interp_finalize(c) == ZEUS_OK, "hdrfree finalize");
        ZeusVal rv = zeus_val_void();
        assert_true(zeus_interp_call(c, "run", NULL, 0u, &rv) == ZEUS_OK && rv.i64 == 1063,
                    "hdrfree run() == 1063");
        zeus_free(c);

        /* 5b. Fixed underlying enum types: 64-bit unsigned preservation & promotion! */
        c = zeus_new();
        zeus_set_std(c, ZEUS_STD_C23);
        const char *e64 =
            "#include <stdint.h>\n"
            "enum Big : uint64_t { BIG_MAX = 0xFFFFFFFFFFFFFFFFULL, BIG_ONE = 1ULL };\n"
            "static_assert(sizeof(enum Big) == 8);\n"
            "static_assert(BIG_MAX > 0);\n"
            "int run(void) {\n"
            "    enum Big x = BIG_MAX;\n"
            "    return (x > 0 && (x >> 63) == 1ULL) ? 1 : 0;\n"
            "}\n";
        assert_true(zeus_compile_string(c, "enum64.c", e64, strlen(e64)) == ZEUS_OK,
                    "enum : uint64_t compiles");
        assert_true(zeus_interp_finalize(c) == ZEUS_OK, "enum64 finalize");
        rv = zeus_val_void();
        assert_true(zeus_interp_call(c, "run", NULL, 0u, &rv) == ZEUS_OK && rv.i64 == 1,
                    "enum : uint64_t preserves 64-bit unsignedness");
        zeus_free(c);

        /* 5c. auto: strips const, defers scope (`auto x = x;`), typeof_unqual strips array elem const,
         *     constexpr braced `{ 42 }`, nullptr_t p = 0, __has_embed, [[_Noreturn]]! */
        c = zeus_new();
        zeus_set_std(c, ZEUS_STD_C23);
        zeus_set_sandbox(c, ZEUS_SANDBOX_NO_FS_INCLUDES);
        const char vblob[3] = {7, 8, 9};
        assert_true(zeus_add_virtual_header(c, "v.bin", vblob, 3u) == ZEUS_OK, "add v.bin");
        assert_true(zeus_add_virtual_header(c, "e.bin", "", 0u) == ZEUS_OK, "add e.bin");
        const char *c23_edge =
            "#include <stddef.h>\n"
            "#if __has_embed(\"v.bin\") != __STDC_EMBED_FOUND__\n"
            "#error expected found\n"
            "#endif\n"
            "#if __has_embed(\"e.bin\") != __STDC_EMBED_EMPTY__\n"
            "#error expected empty\n"
            "#endif\n"
            "#if __has_embed(\"missing.bin\") != __STDC_EMBED_NOT_FOUND__\n"
            "#error expected not found\n"
            "#endif\n"
            "#if __has_embed(\"/etc/hosts\") != __STDC_EMBED_NOT_FOUND__\n"
            "#error expected sandbox block\n"
            "#endif\n"
            "#define EMB_LIM limit(18446744073709551615ULL)\n"
            "static const unsigned char vb[] = {\n"
            "#embed \"v.bin\" EMB_LIM\n"
            "};\n"
            "constexpr int CE_BRACED = { 42 };\n"
            "static_assert(CE_BRACED == 42);\n"
            "[[_Noreturn]] void halt_fn(void);\n"
            "int run(void) {\n"
            "    const int ci = 5;\n"
            "    auto mut_i = ci;\n"
            "    mut_i = 10;\n"
            "    int sh = 100;\n"
            "    { auto sh = sh + 1; if (sh != 101) return -1; }\n"
            "    const int carr[2] = { 1, 2 };\n"
            "    typeof_unqual(carr) uarr = { 3, 4 };\n"
            "    uarr[0] = 30;\n"
            "    nullptr_t np = 0;\n"
            "    return mut_i + uarr[0] + vb[0] + vb[1] + vb[2] + (np == nullptr ? 1 : 0);\n"
            "}\n";
        assert_true(zeus_compile_string(c, "c23_edge.c", c23_edge, strlen(c23_edge)) == ZEUS_OK,
                    "C23 edge features compile cleanly");
        assert_true(zeus_interp_finalize(c) == ZEUS_OK, "c23_edge finalize");
        rv = zeus_val_void();
        assert_true(zeus_interp_call(c, "run", NULL, 0u, &rv) == ZEUS_OK && rv.i64 == 65,
                    "c23_edge run() == 65");
        zeus_free(c);

        /* 5d. Negative conformance & security rejections (must error cleanly, NEVER crash!) */
        static const char *const k_must_fail[] = {
            /* Invalid __builtin_add_overflow / ckd_add -> no NULL-deref SIGSEGV! */
            "int f(void) { return __builtin_add_overflow(0, 1, 2); }\n",
            "int f(void) { const int r = 0; return __builtin_add_overflow(1, 2, &r); }\n",
            "int f(void) { int r = 0; return __builtin_add_overflow(1.5, 2, &r); }\n",
            /* Invalid nullptr operations & casts */
            "int f(void) { double d = (double)nullptr; return (int)d; }\n",
            "int f(void) { int i = (int)nullptr; return i; }\n",
            "int f(void) { return (int)(nullptr + nullptr); }\n",
            "int f(void) { return nullptr < nullptr; }\n",
            /* Invalid auto forms */
            "int f(void) { int x = 1; auto *p = &x; return *p; }\n",
            "int f(void) { auto a = 1, b = 2; return a + b; }\n",
            "typedef auto bad_td;\n",
            "int f(void) { return (int)sizeof(auto); }\n",
            "int f(auto x) { return x; }\n",
            "struct S { auto x; };\n",
            /* Invalid constexpr forms */
            "constexpr volatile int g = 1;\n",
            "extern constexpr int g = 1;\n",
            "constexpr int fn(void) { return 1; }\n",
            "constexpr signed char bad_narrow = 200;\n",
            /* Invalid C23 numeric literals */
            "int f(void) { return 0b102; }\n",
            "int f(void) { return 0x'1; }\n",
            "int f(void) { return 123'u; }\n",
            "double f(void) { return 1.'5; }\n",
            "double f(void) { return 1.5e'2; }\n",
            /* Enum underlying mismatch & overflow */
            "enum E : unsigned char { X = 300 };\n",
            "enum E2 : int; enum E2 : long { A = 1 };\n",
            /* Unknown / duplicate #embed params */
            "#embed \"v.bin\" bogus_param(1)\n",
            "#embed \"v.bin\" limit(1) limit(2)\n",
            /* Tier-2 const volatile must NOT fold as array dimension */
            "const volatile int n = 4; int arr[n];\n"
        };
        for (size_t i = 0u; i < sizeof(k_must_fail) / sizeof(k_must_fail[0]); i++) {
            ZeusContext *fc = zeus_new();
            zeus_set_std(fc, ZEUS_STD_C23);
            zeus_set_sandbox(fc, ZEUS_SANDBOX_NO_FS_INCLUDES);
            (void)zeus_add_virtual_header(fc, "v.bin", vblob, 3u);
            ZeusStatus fst = zeus_compile_string(fc, "neg.c", k_must_fail[i], strlen(k_must_fail[i]));
            if (fst == ZEUS_OK) {
                fprintf(stderr, "FAIL: expected compile error for case %zu:\n%s\n", i, k_must_fail[i]);
                zeus_free(fc);
                exit(1);
            }
            zeus_free(fc);
        }

        /* 5e. #embed token budget cap even in sandbox with virtual header! */
        {
            ZeusContext *bc = zeus_new();
            zeus_set_std(bc, ZEUS_STD_C23);
            zeus_set_sandbox(bc, ZEUS_SANDBOX_NO_FS_INCLUDES);
            /* 3 MiB virtual blob -> 6M tokens > ZEUS_MAX_MACRO_TOKENS (4M) -> must reject cleanly! */
            size_t big_sz = 3u * 1024u * 1024u;
            char *big = (char *)calloc(1u, big_sz);
            assert_true(big != NULL, "alloc 3MiB virtual blob");
            assert_true(zeus_add_virtual_header(bc, "huge.bin", big, big_sz) == ZEUS_OK, "add huge.bin");
            const char *bsrc = "static const unsigned char h[] = {\n#embed \"huge.bin\"\n};\n";
            assert_true(zeus_compile_string(bc, "huge_emb.c", bsrc, strlen(bsrc)) == ZEUS_ERR_COMPILE,
                        "#embed > token budget rejected cleanly");
            /* With limit(4) BEFORE cap check, the SAME 3 MiB blob succeeds! */
            ZeusContext *bc2 = zeus_new();
            zeus_set_std(bc2, ZEUS_STD_C23);
            zeus_set_sandbox(bc2, ZEUS_SANDBOX_NO_FS_INCLUDES);
            big[0] = 11; big[1] = 22; big[2] = 33; big[3] = 44;
            assert_true(zeus_add_virtual_header(bc2, "huge.bin", big, big_sz) == ZEUS_OK, "add huge.bin 2");
            const char *bsrc2 =
                "static const unsigned char h[] = {\n#embed \"huge.bin\" limit(4)\n};\n"
                "int sum(void) { return h[0] + h[1] + h[2] + h[3]; }\n";
            assert_true(zeus_compile_string(bc2, "huge_lim.c", bsrc2, strlen(bsrc2)) == ZEUS_OK,
                        "#embed huge blob with limit(4) succeeds");
            assert_true(zeus_interp_finalize(bc2) == ZEUS_OK, "huge_lim finalize");
            ZeusVal rv2 = zeus_val_void();
            assert_true(zeus_interp_call(bc2, "sum", NULL, 0u, &rv2) == ZEUS_OK && rv2.i64 == 110,
                        "#embed huge limit(4) sum == 110");
            zeus_free(bc2);
            zeus_free(bc);
            free(big);
        }
    }

    printf("test_c23_api_interp: ALL C23 API, JIT, INTERP & SANDBOX TESTS PASSED!\n");
    return 0;
}
