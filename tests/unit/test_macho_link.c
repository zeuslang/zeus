#include "zeus.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void assert_true(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL [test_macho_link]: %s\n", msg);
        exit(1);
    }
}

static void test_multi_tu_native_link(void) {
    const char *src_a =
        "extern int printf(const char *, ...);\n"
        "extern int g_shared;\n"
        "extern int *g_ptr;\n"
        "extern int helper(int x);\n"
        "static int local_val = 10;\n"
        "int main(void) {\n"
        "    int r = helper(local_val + g_shared + *g_ptr);\n"
        "    return r == 142 ? 0 : 1;\n"
        "}\n";

    const char *src_b =
        "int g_arr[4] = { 1, 2, 30, 4 };\n"
        "int g_shared = 2;\n"
        "int *g_ptr = &g_arr[2];\n"
        "static int local_val = 100;\n"
        "int helper(int x) { return x + local_val; }\n";

    ZeusContext *c1 = zeus_new();
    ZeusContext *c2 = zeus_new();
    ZeusContext *lk = zeus_new();
    assert_true(c1 != NULL && c2 != NULL && lk != NULL, "alloc contexts");
    assert_true(zeus_set_target(c1, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "target c1");
    assert_true(zeus_set_target(c2, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "target c2");
    assert_true(zeus_set_target(lk, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "target lk");
    assert_true(zeus_set_opt_level(c1, ZEUS_OPT_O2) == ZEUS_OK, "O2 c1");
    assert_true(zeus_set_opt_level(c2, ZEUS_OPT_O2) == ZEUS_OK, "O2 c2");

    assert_true(zeus_compile_string(c1, "a.c", src_a, strlen(src_a)) == ZEUS_OK, "compile a.c");
    assert_true(zeus_compile_string(c2, "b.c", src_b, strlen(src_b)) == ZEUS_OK, "compile b.c");
    assert_true(zeus_emit_object_file(c1, "/tmp/zeus_tl_a.o") == ZEUS_OK, "emit a.o");
    assert_true(zeus_emit_object_file(c2, "/tmp/zeus_tl_b.o") == ZEUS_OK, "emit b.o");

    const char *objs[2] = { "/tmp/zeus_tl_a.o", "/tmp/zeus_tl_b.o" };
    assert_true(zeus_link_executable(lk, "/tmp/zeus_tl_app", objs, 2u, NULL, 0u) == ZEUS_OK,
                "native multi-TU Mach-O link");

#if defined(__APPLE__) && defined(__aarch64__)
    int rc = system("/tmp/zeus_tl_app");
    assert_true(rc == 0, "execute natively linked multi-TU ARM64 binary");
#endif

    /* Negative test: duplicate symbol must return ZEUS_ERR_LINK cleanly without crashing */
    ZeusContext *dup = zeus_new();
    assert_true(dup != NULL, "alloc dup ctx");
    assert_true(zeus_set_target(dup, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "target dup");
    const char *dup_objs[2] = { "/tmp/zeus_tl_b.o", "/tmp/zeus_tl_b.o" };
    assert_true(zeus_link_executable(dup, "/tmp/zeus_tl_dup", dup_objs, 2u, NULL, 0u) == ZEUS_ERR_LINK,
                "duplicate symbol cleanly returns ZEUS_ERR_LINK");
    assert_true(zeus_error_count(dup) > 0u, "duplicate symbol emitted diagnostic");

    (void)remove("/tmp/zeus_tl_a.o");
    (void)remove("/tmp/zeus_tl_b.o");
    (void)remove("/tmp/zeus_tl_app");
    zeus_free(dup);
    zeus_free(lk);
    zeus_free(c2);
    zeus_free(c1);
}

static void test_weak_symbol_override(void) {
    const char *src_weak =
        "__attribute__((weak)) int weak_fn(int x) { return x + 1; }\n"
        "__attribute__((weak)) int weak_var = 10;\n"
        "int main(void) {\n"
        "    return (weak_fn(5) == 50 && weak_var == 77) ? 0 : 1;\n"
        "}\n";

    const char *src_strong =
        "int weak_fn(int x) { return x * 10; }\n"
        "int weak_var = 77;\n";

    ZeusContext *c1 = zeus_new();
    ZeusContext *c2 = zeus_new();
    ZeusContext *lk = zeus_new();
    assert_true(c1 != NULL && c2 != NULL && lk != NULL, "alloc weak contexts");
    assert_true(zeus_set_target(c1, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "weak target c1");
    assert_true(zeus_set_target(c2, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "weak target c2");
    assert_true(zeus_set_target(lk, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "weak target lk");
    assert_true(zeus_set_opt_level(c1, ZEUS_OPT_O2) == ZEUS_OK, "weak O2 c1");
    assert_true(zeus_set_opt_level(c2, ZEUS_OPT_O2) == ZEUS_OK, "weak O2 c2");

    assert_true(zeus_compile_string(c1, "w1.c", src_weak, strlen(src_weak)) == ZEUS_OK, "compile w1.c");
    assert_true(zeus_compile_string(c2, "w2.c", src_strong, strlen(src_strong)) == ZEUS_OK, "compile w2.c");
    assert_true(zeus_emit_object_file(c1, "/tmp/zeus_wk_1.o") == ZEUS_OK, "emit w1.o");
    assert_true(zeus_emit_object_file(c2, "/tmp/zeus_wk_2.o") == ZEUS_OK, "emit w2.o");

    const char *objs[2] = { "/tmp/zeus_wk_1.o", "/tmp/zeus_wk_2.o" };
    assert_true(zeus_link_executable(lk, "/tmp/zeus_wk_app", objs, 2u, NULL, 0u) == ZEUS_OK,
                "native weak override Mach-O link");

#if defined(__APPLE__) && defined(__aarch64__)
    int rc = system("/tmp/zeus_wk_app");
    assert_true(rc == 0, "execute weak-overridden ARM64 binary");
#endif

    (void)remove("/tmp/zeus_wk_1.o");
    (void)remove("/tmp/zeus_wk_2.o");
    (void)remove("/tmp/zeus_wk_app");
    zeus_free(lk);
    zeus_free(c2);
    zeus_free(c1);
}

#include "link/macho_link.h"

static void test_dylib_rpath_tbd_and_ar(void) {
    const char *lib_src =
        "int dylib_add(int a, int b) { return a + b + 10; }\n"
        "int dylib_val = 32;\n";
    const char *app_src =
        "extern int dylib_add(int a, int b);\n"
        "extern int dylib_val;\n"
        "int main(void) { return (dylib_add(10, 20) == 40 && dylib_val == 32) ? 0 : 1; }\n";

    ZeusContext *c1 = zeus_new();
    ZeusContext *c2 = zeus_new();
    assert_true(c1 != NULL && c2 != NULL, "alloc dylib contexts");
    assert_true(zeus_set_target(c1, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "target c1");
    assert_true(zeus_set_target(c2, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "target c2");
    assert_true(zeus_set_opt_level(c1, ZEUS_OPT_O2) == ZEUS_OK, "O2 c1");
    assert_true(zeus_set_opt_level(c2, ZEUS_OPT_O2) == ZEUS_OK, "O2 c2");
    assert_true(zeus_compile_string(c1, "lib.c", lib_src, strlen(lib_src)) == ZEUS_OK, "compile lib.c");
    assert_true(zeus_compile_string(c2, "app.c", app_src, strlen(app_src)) == ZEUS_OK, "compile app.c");
    assert_true(zeus_emit_object_file(c1, "/tmp/zeus_dy_lib.o") == ZEUS_OK, "emit lib.o");
    assert_true(zeus_emit_object_file(c2, "/tmp/zeus_dy_app.o") == ZEUS_OK, "emit app.o");

    /* 1. Build -dynamiclib with @rpath install_name */
    ZeusContext *dlk = zeus_new();
    assert_true(dlk != NULL, "alloc dlk");
    assert_true(zeus_set_target(dlk, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "dlk target");
    assert_true(zeus_set_install_name(dlk, "@rpath/libzeus_unit_dy.dylib") == ZEUS_OK, "install_name");
    const char *lib_in[1] = { "/tmp/zeus_dy_lib.o" };
    assert_true(zeus_link_output(dlk, "/tmp/libzeus_unit_dy.dylib", lib_in, 1u, NULL, 0u,
                                ZEUS_LINK_SHARED) == ZEUS_OK, "link dylib");
    zeus_free(dlk);

    /* 2. Link host exe against .dylib with LC_RPATH @loader_path */
    ZeusContext *alk = zeus_new();
    assert_true(alk != NULL, "alloc alk");
    assert_true(zeus_set_target(alk, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "alk target");
    assert_true(zeus_add_rpath(alk, "@loader_path") == ZEUS_OK, "add rpath");
    const char *app_in[1] = { "/tmp/zeus_dy_app.o" };
    const char *dys[1] = { "/tmp/libzeus_unit_dy.dylib" };
    assert_true(zeus_link_output(alk, "/tmp/zeus_dy_app", app_in, 1u, dys, 1u,
                                ZEUS_LINK_NONE) == ZEUS_OK, "link app vs dylib");
    zeus_free(alk);

#if defined(__APPLE__) && defined(__aarch64__)
    assert_true(system("/tmp/zeus_dy_app") == 0, "execute app linked against @rpath dylib");
#endif

    /* 3. Test .tbd v4 YAML and v5 JSON stub parsing */
    const char *tbd4 =
        "--- !tapi-tbd\n"
        "tbd-version: 4\n"
        "install-name: '/usr/lib/libSystem.B.dylib'\n"
        "...\n";
    const char *tbd5 =
        "{ \"tapi_tbd_version\": 5, \"main_library\": { \"install_names\": [ { \"name\": \"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation\" } ] } }\n";
    char name_out[256];
    assert_true(zeus_macho_parse_tbd((const uint8_t *)tbd4, strlen(tbd4), name_out, sizeof(name_out), NULL), "parse tbd v4");
    assert_true(strcmp(name_out, "/usr/lib/libSystem.B.dylib") == 0, "tbd v4 install-name");
    assert_true(zeus_macho_parse_tbd((const uint8_t *)tbd5, strlen(tbd5), name_out, sizeof(name_out), NULL), "parse tbd v5");
    assert_true(strcmp(name_out, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation") == 0,
                "tbd v5 install-name");

    /* 4. Test built-in BSD static archive creation and linking */
    ZeusContext *actx = zeus_new();
    assert_true(actx != NULL, "alloc actx");
    assert_true(zeus_set_target(actx, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "actx target");
    assert_true(zeus_create_archive(actx, "/tmp/libzeus_unit_st.a", lib_in, 1u) == ZEUS_OK, "create .a");
    const char *st_in[2] = { "/tmp/zeus_dy_app.o", "/tmp/libzeus_unit_st.a" };
    assert_true(zeus_link_executable(actx, "/tmp/zeus_st_app", st_in, 2u, NULL, 0u) == ZEUS_OK,
                "link against built-in .a");
    zeus_free(actx);
#if defined(__APPLE__) && defined(__aarch64__)
    assert_true(system("/tmp/zeus_st_app") == 0, "execute app linked against built-in .a");
#endif

    /* 5. Campaign 17 M1: multi-doc .tbd (reexported-libraries, weak-symbols, objc-classes)
     *    + optional CSSLOT_ENTITLEMENTS in ad-hoc LC_CODE_SIGNATURE */
    const char *multi_tbd =
        "--- !tapi-tbd\n"
        "tbd-version: 4\n"
        "targets: [ arm64-macos, x86_64-macos ]\n"
        "install-name: '/usr/lib/libUmbrellaTest.dylib'\n"
        "reexported-libraries:\n"
        "  - targets: [ arm64-macos, x86_64-macos ]\n"
        "    libraries: [ '/usr/lib/libSubTest.dylib' ]\n"
        "exports:\n"
        "  - targets: [ arm64-macos, x86_64-macos ]\n"
        "    symbols: [ _umbrella_fn ]\n"
        "    weak-symbols: [ _weak_helper_fn ]\n"
        "    objc-classes: [ ZTestObject ]\n"
        "--- !tapi-tbd\n"
        "tbd-version: 4\n"
        "targets: [ arm64-macos, x86_64-macos ]\n"
        "install-name: '/usr/lib/libSubTest.dylib'\n"
        "exports:\n"
        "  - targets: [ arm64-macos, x86_64-macos ]\n"
        "    symbols: [ _sub_exported_fn ]\n"
        "...\n";
    uint32_t multi_cnt = 0u;
    assert_true(zeus_macho_parse_tbd((const uint8_t *)multi_tbd, strlen(multi_tbd),
                                     name_out, sizeof(name_out), &multi_cnt),
                "parse multi-doc tbd v4");
    assert_true(strcmp(name_out, "/usr/lib/libUmbrellaTest.dylib") == 0,
                "multi-doc primary install-name");
    /* 1 regular + 1 weak + 2 objc (CLASS + METACLASS) + 1 sub doc regular = 5 */
    assert_true(multi_cnt == 5u, "multi-doc tbd counts regular + weak + objc-classes + subdoc");

    {
        const char *tbd_file = "/tmp/zeus_multi_test.tbd";
        FILE *tf = fopen(tbd_file, "wb");
        assert_true(tf != NULL, "create multi tbd file");
        (void)fwrite(multi_tbd, 1u, strlen(multi_tbd), tf);
        fclose(tf);

        const char *ent_xml =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\">\n"
            "<dict>\n"
            "  <key>com.apple.security.cs.allow-jit</key>\n"
            "  <true/>\n"
            "</dict>\n"
            "</plist>\n";

        const char *ent_src =
            "extern int weak_helper_fn(void);\n"
            "extern int sub_exported_fn(void);\n"
            "extern void *OBJC_CLASS_$_ZTestObject __asm(\"_OBJC_CLASS_$_ZTestObject\");\n"
            "int use_tbd(int x) { return x ? weak_helper_fn() + sub_exported_fn() : (OBJC_CLASS_$_ZTestObject != 0); }\n"
            "int main(void) { return 0; }\n";
        ZeusContext *ec = zeus_new();
        assert_true(ec != NULL, "alloc ent ctx");
        assert_true(zeus_set_target(ec, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "ent target");
        assert_true(zeus_compile_string(ec, "ent.c", ent_src, strlen(ent_src)) == ZEUS_OK, "compile ent.c");
        assert_true(zeus_set_entitlements(ec, ent_xml, strlen(ent_xml)) == ZEUS_OK, "set entitlements");
        const char *tbds[1] = { tbd_file };
        assert_true(zeus_link_output(ec, "/tmp/zeus_ent_tbd_bin", NULL, 0u, tbds, 1u, ZEUS_LINK_NONE) == ZEUS_OK,
                    "link against multi-doc tbd (weak + objc + subdoc) with CSSLOT_ENTITLEMENTS");
        zeus_free(ec);

        /* Also test standalone runnable Mach-O executable with CSSLOT_ENTITLEMENTS via real Apple codesign */
        const char *run_src = "int main(void) { return 0; }\n";
        ZeusContext *rc = zeus_new();
        assert_true(rc != NULL, "alloc run ent ctx");
        assert_true(zeus_set_target(rc, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "run ent target");
        assert_true(zeus_compile_string(rc, "run_ent.c", run_src, strlen(run_src)) == ZEUS_OK, "compile run_ent.c");
        assert_true(zeus_set_entitlements(rc, ent_xml, strlen(ent_xml)) == ZEUS_OK, "set run entitlements");
        assert_true(zeus_link_output(rc, "/tmp/zeus_ent_run_bin", NULL, 0u, NULL, 0u, ZEUS_LINK_NONE) == ZEUS_OK,
                    "link runnable Mach-O with CSSLOT_ENTITLEMENTS");
        zeus_free(rc);
#if defined(__APPLE__) && defined(__aarch64__)
        assert_true(system("/tmp/zeus_ent_run_bin") == 0, "execute Mach-O with CSSLOT_ENTITLEMENTS");
        assert_true(system("codesign -v --strict /tmp/zeus_ent_run_bin >/dev/null 2>&1") == 0,
                    "Apple codesign -v --strict validates CSSLOT_ENTITLEMENTS ad-hoc signature");
        assert_true(system("codesign -d --entitlements - /tmp/zeus_ent_run_bin 2>/dev/null | grep -q 'allow-jit'") == 0,
                    "Apple codesign extracts embedded com.apple.security.cs.allow-jit entitlement");
#endif
        (void)remove(tbd_file);
        (void)remove("/tmp/zeus_ent_tbd_bin");
        (void)remove("/tmp/zeus_ent_run_bin");
    }

    (void)remove("/tmp/zeus_dy_lib.o");
    (void)remove("/tmp/zeus_dy_app.o");
    (void)remove("/tmp/libzeus_unit_dy.dylib");
    (void)remove("/tmp/zeus_dy_app");
    (void)remove("/tmp/libzeus_unit_st.a");
    (void)remove("/tmp/zeus_st_app");
    zeus_free(c2);
    zeus_free(c1);
}

static void test_streaming_data_align_forward_const_struct(void) {
    /* Regression test for Campaign 22 M1 (curl _Curl_ssl_openssl __DATA alignment bug):
     * extern const struct Ops g_ops; declared while struct Ops is incomplete,
     * followed by completion + >=200 functions to trigger streaming emission, then
     * a 22-byte static const char[] in __DATA immediately before g_ops definition.
     * Both native Mach-O linking AND Apple ld64 must succeed with 8-byte aligned g_ops. */
    size_t cap = 16384u;
    char *src = (char *)malloc(cap);
    assert_true(src != NULL, "alloc streaming data align src");
    size_t pos = 0u;
    pos += (size_t)snprintf(src + pos, cap - pos,
                            "extern const struct Ops g_ops;\n"
                            "struct Ops { int id; int (*fn)(void); };\n"
                            "extern const struct Ops g_ops_arr[];\n");
    for (int i = 0; i < 240; i++) {
        pos += (size_t)snprintf(src + pos, cap - pos, "static void d%d(void) {}\n", i);
    }
    pos += (size_t)snprintf(
        src + pos, cap - pos,
        "static int f(void) {\n"
        "    static const char prefix[] = \"tls-server-end-point:\";\n"
        "    return (int)prefix[0];\n"
        "}\n"
        "const struct Ops g_ops = { 1, f };\n"
        "static const char pad2[] = \"abc\";\n"
        "const struct Ops g_ops_arr[2] = { { 2, f }, { 3, f } };\n"
        "int main(void) {\n"
        "    unsigned long a0 = (unsigned long)(const void *)&g_ops;\n"
        "    unsigned long a1 = (unsigned long)(const void *)&g_ops_arr[0];\n"
        "    if ((a0 & 7ul) != 0ul || (a1 & 7ul) != 0ul) return 10;\n"
        "    if (pad2[0] != 'a') return 11;\n"
        "    return (g_ops.id == 1 && g_ops.fn() == 't' && g_ops_arr[1].id == 3) ? 0 : 12;\n"
        "}\n");

    ZeusContext *ctx = zeus_new();
    ZeusContext *lk = zeus_new();
    assert_true(ctx != NULL && lk != NULL, "alloc streaming align contexts");
    assert_true(zeus_set_target(ctx, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "streaming align target");
    assert_true(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK, "streaming align O2");
    assert_true(zeus_compile_string(ctx, "stream_data_align.c", src, pos) == ZEUS_OK,
                "compile streaming forward-declared const struct");
    assert_true(zeus_emit_object_file(ctx, "/tmp/zeus_sda.o") == ZEUS_OK, "emit sda.o");

    assert_true(zeus_set_target(lk, ZEUS_TARGET_ARM64_DARWIN) == ZEUS_OK, "lk target");
    const char *objs[1] = { "/tmp/zeus_sda.o" };
    assert_true(zeus_link_executable(lk, "/tmp/zeus_sda_app", objs, 1u, NULL, 0u) == ZEUS_OK,
                "native Mach-O link of streaming forward-declared const struct");

#if defined(__APPLE__) && defined(__aarch64__)
    assert_true(system("/tmp/zeus_sda_app") == 0, "run native-linked streaming aligned binary");
    assert_true(system("clang /tmp/zeus_sda.o -o /tmp/zeus_sda_ld64 && /tmp/zeus_sda_ld64") == 0,
                "Apple ld64 links and runs streaming aligned object without pointer alignment error");
#endif

    (void)remove("/tmp/zeus_sda.o");
    (void)remove("/tmp/zeus_sda_app");
    (void)remove("/tmp/zeus_sda_ld64");
    zeus_free(lk);
    zeus_free(ctx);
    free(src);
}

int main(void) {
    test_multi_tu_native_link();
    test_weak_symbol_override();
    test_dylib_rpath_tbd_and_ar();
    test_streaming_data_align_forward_const_struct();
    printf("test_macho_link: ALL PASSED\n");
    return 0;
}
