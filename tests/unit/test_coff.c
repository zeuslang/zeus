#include "zeus.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint8_t *read_whole_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return NULL; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (buf == NULL) { fclose(f); return NULL; }
    if (sz > 0 && fread(buf, 1u, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static void assert_true(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL [test_coff]: %s\n", msg);
        exit(1);
    }
}

static void check_coff_target(ZeusTargetKind target, uint16_t expected_machine,
                              ZeusOptLevel opt, const char *out_path) {
    const char *src =
        "#if !defined(_WIN32) || !defined(_WIN64)\n"
        "#error missing Windows predefined macros\n"
        "#endif\n"
        "_Static_assert(sizeof(long) == 4, \"Win64 LLP64 long must be 4 bytes\");\n"
        "_Static_assert(sizeof(long long) == 8, \"Win64 long long must be 8 bytes\");\n"
        "_Static_assert(sizeof(void *) == 8, \"Win64 pointer must be 8 bytes\");\n"
        "struct MsBf1 { _Bool a : 1; int b : 5; };\n"
        "struct MsBf2 { char a; int : 0; char b; };\n"
        "_Static_assert(sizeof(struct MsBf1) == 8, \"MS-struct bitfield size\");\n"
        "_Static_assert(sizeof(struct MsBf2) == 2, \"MS-struct :0 after non-bf\");\n"
        "extern int ext_win_fn(int a, int b);\n"
        "static int s_val = 42;\n"
        "int g_bss[16];\n"
        "const char *g_msg = \"hello_coff64\";\n"
        "int *g_ptr = &g_bss[2];\n"
        "int big_frame_fn(int k) {\n"
        "    volatile char buf[8192];\n"
        "    buf[0] = (char)k;\n"
        "    buf[8191] = (char)(k + 1);\n"
        "    return (int)buf[0] + (int)buf[8191];\n"
        "}\n"
        "int main(void) {\n"
        "    return ext_win_fn(s_val, big_frame_fn(3)) + (int)g_msg[0] + *g_ptr;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    assert_true(ctx != NULL, "zeus_new");
    assert_true(zeus_set_target(ctx, target) == ZEUS_OK, "zeus_set_target");
    assert_true(zeus_set_opt_level(ctx, opt) == ZEUS_OK, "zeus_set_opt_level");
    zeus_set_dump_flags(ctx, ZEUS_VERIFY_IR);

    ZeusStatus st = zeus_compile_string(ctx, "test_win.c", src, strlen(src));
    if (st != ZEUS_OK) {
        size_t n = zeus_diag_count(ctx);
        for (size_t i = 0u; i < n; i++) {
            const ZeusDiag *d = zeus_diag_get(ctx, i);
            fprintf(stderr, "diag: %s:%u:%u: %s\n",
                    d->loc.filename ? d->loc.filename : "?", d->loc.line, d->loc.col, d->message);
        }
    }
    assert_true(st == ZEUS_OK, "compile Windows COFF64 TU");
    assert_true(zeus_emit_object_file(ctx, out_path) == ZEUS_OK, "zeus_emit_object_file COFF");

    size_t len = 0u;
    uint8_t *buf = read_whole_file(out_path, &len);
    assert_true(buf != NULL && len >= 20u, "read emitted COFF64 file");

    /* Validate COFF64 header (20 bytes) */
    uint16_t machine = rd16(buf + 0);
    uint16_t nsects = rd16(buf + 2);
    uint32_t symtab_off = rd32(buf + 8);
    uint32_t nsyms = rd32(buf + 12);
    uint16_t opt_hdr_sz = rd16(buf + 16);
    assert_true(machine == expected_machine, "COFF machine matches target");
    assert_true(nsects == 6u, "COFF has 6 sections (.text/.rdata/.data/.bss/.xdata/.pdata)");
    assert_true(opt_hdr_sz == 0u, "object file has SizeOfOptionalHeader == 0");
    assert_true(symtab_off >= 20u + (uint32_t)nsects * 40u, "symtab after section headers");
    assert_true((size_t)symtab_off + (size_t)nsyms * 18u + 4u <= len, "symtab + strtab in bounds");

    /* Check section names and relocation tables in bounds */
    bool seen_text = false, seen_rdata = false, seen_data = false, seen_bss = false;
    bool seen_xdata = false, seen_pdata = false;
    uint32_t total_relocs = 0u;
    for (uint16_t i = 0u; i < nsects; i++) {
        const uint8_t *sh = buf + 20u + (size_t)i * 40u;
        char name[9];
        memcpy(name, sh, 8u);
        name[8] = '\0';
        uint32_t raw_sz = rd32(sh + 16);
        uint32_t raw_off = rd32(sh + 20);
        uint32_t rel_off = rd32(sh + 24);
        uint16_t rel_cnt = rd16(sh + 32);
        if (strcmp(name, ".text") == 0) {
            seen_text = true;
            assert_true(raw_sz > 0u, ".text non-empty");
            assert_true((size_t)raw_off + (size_t)raw_sz <= len, ".text in bounds");
        } else if (strcmp(name, ".rdata") == 0) {
            seen_rdata = true;
        } else if (strcmp(name, ".data") == 0) {
            seen_data = true;
        } else if (strcmp(name, ".bss") == 0) {
            seen_bss = true;
            assert_true(raw_off == 0u, ".bss PointerToRawData == 0");
        } else if (strcmp(name, ".xdata") == 0) {
            seen_xdata = true;
            assert_true(raw_sz > 0u, ".xdata non-empty");
        } else if (strcmp(name, ".pdata") == 0) {
            seen_pdata = true;
            assert_true(raw_sz > 0u, ".pdata non-empty");
        }
        if (rel_cnt > 0u) {
            assert_true((size_t)rel_off + (size_t)rel_cnt * 10u <= len, "relocs in bounds");
            total_relocs += rel_cnt;
        }
    }
    assert_true(seen_text && seen_rdata && seen_data && seen_bss && seen_xdata && seen_pdata,
                "all 6 COFF sections present");
    assert_true(total_relocs >= 4u, "relocations emitted");

    /* Check symbols: main, ext_win_fn, and __chkstk on ARM64 Win64 */
    const uint8_t *strtab = buf + symtab_off + (size_t)nsyms * 18u;
    uint32_t strtab_sz = rd32(strtab);
    assert_true((size_t)(strtab - buf) + (size_t)strtab_sz <= len, "string table size in bounds");

    bool found_main = false, found_ext = false, found_chkstk = false;
    for (uint32_t i = 0u; i < nsyms; i++) {
        const uint8_t *se = buf + symtab_off + (size_t)i * 18u;
        char sname[128];
        if (rd32(se) == 0u) {
            uint32_t soff = rd32(se + 4);
            assert_true(soff < strtab_sz, "long symbol name offset in bounds");
            snprintf(sname, sizeof(sname), "%s", (const char *)(strtab + soff));
        } else {
            memcpy(sname, se, 8u);
            sname[8] = '\0';
        }
        if (strcmp(sname, "main") == 0) { found_main = true; }
        if (strcmp(sname, "ext_win_fn") == 0) { found_ext = true; }
        if (strcmp(sname, "__chkstk") == 0) { found_chkstk = true; }
        i += se[17]; /* skip aux symbols */
    }
    assert_true(found_main, "main symbol present (no leading underscore on COFF64)");
    assert_true(found_ext, "ext_win_fn symbol present");
    if (target == ZEUS_TARGET_ARM64_WINDOWS) {
        assert_true(found_chkstk, "ARM64 Windows emits __chkstk probe for >=4KiB stack frame");
    }

    free(buf);
    (void)remove(out_path);
    zeus_free(ctx);
}

static void check_coff_ctor_relocs(ZeusTargetKind target, const char *out_path) {
    /* Regression test: .CRT$XCU must emit exactly 1 ADDR64 reloc per constructor
     * pointing at the constructor symbol (NOT a duplicate sym-0 .text reloc). */
    const char *src =
        "static int g_init = 0;\n"
        "__attribute__((constructor)) static void init_fn(void) { g_init = 42; }\n"
        "int main(void) { return g_init; }\n";
    ZeusContext *ctx = zeus_new();
    assert_true(ctx != NULL, "zeus_new ctor");
    assert_true(zeus_set_target(ctx, target) == ZEUS_OK, "set_target ctor");
    assert_true(zeus_set_opt_level(ctx, ZEUS_OPT_O0) == ZEUS_OK, "set_opt ctor");
    assert_true(zeus_compile_string(ctx, "ctor_win.c", src, strlen(src)) == ZEUS_OK, "compile ctor");
    assert_true(zeus_emit_object_file(ctx, out_path) == ZEUS_OK, "emit ctor coff");

    size_t len = 0u;
    uint8_t *buf = read_whole_file(out_path, &len);
    assert_true(buf != NULL && len >= 20u, "read ctor coff");
    uint16_t nsects = rd16(buf + 2);
    uint32_t nsyms = rd32(buf + 12);
    bool seen_xcu = false;
    for (uint16_t i = 0u; i < nsects; i++) {
        const uint8_t *sh = buf + 20u + (size_t)i * 40u;
        char name[9];
        memcpy(name, sh, 8u);
        name[8] = '\0';
        if (strcmp(name, ".CRT$XCU") == 0) {
            seen_xcu = true;
            uint32_t raw_sz = rd32(sh + 16);
            uint32_t rel_off = rd32(sh + 24);
            uint16_t rel_cnt = rd16(sh + 32);
            assert_true(raw_sz == 8u, ".CRT$XCU size == 8 for 1 constructor");
            assert_true(rel_cnt == 1u, ".CRT$XCU has exactly 1 relocation (no duplicate sym-0 reloc)");
            assert_true((size_t)rel_off + 10u <= len, ".CRT$XCU reloc in bounds");
            uint32_t r_vaddr = rd32(buf + rel_off + 0);
            uint32_t r_sym = rd32(buf + rel_off + 4);
            assert_true(r_vaddr == 0u, ".CRT$XCU reloc vaddr == 0");
            assert_true(r_sym > 0u && r_sym < nsyms, ".CRT$XCU reloc points to valid non-zero symbol");
        }
    }
    assert_true(seen_xcu, ".CRT$XCU section present");
    free(buf);
    (void)remove(out_path);
    zeus_free(ctx);
}

static void check_coff_tls_and_multi_ctor(ZeusTargetKind target, const char *out_path) {
    const char *src =
        "_Thread_local int tls_a = 123;\n"
        "_Thread_local int tls_b;\n"
        "static int g_order = 0;\n"
        "__attribute__((constructor(250))) static void init_250(void) { g_order += 250; }\n"
        "__attribute__((constructor(110))) static void init_110(void) { g_order += 110; }\n"
        "__attribute__((weak)) int weak_fn(int x) { return x + 1; }\n"
        "int main(void) { return tls_a + tls_b + g_order + weak_fn(5); }\n";
    ZeusContext *ctx = zeus_new();
    assert_true(ctx != NULL, "zeus_new tls/ctor");
    assert_true(zeus_set_target(ctx, target) == ZEUS_OK, "set_target tls/ctor");
    assert_true(zeus_set_opt_level(ctx, ZEUS_OPT_O1) == ZEUS_OK, "set_opt tls/ctor");
    zeus_set_debug_info(ctx, true);
    assert_true(zeus_compile_string(ctx, "tls_ctor.c", src, strlen(src)) == ZEUS_OK, "compile tls/ctor");
    assert_true(zeus_emit_object_file(ctx, out_path) == ZEUS_OK, "emit tls/ctor coff");

    size_t len = 0u;
    uint8_t *buf = read_whole_file(out_path, &len);
    assert_true(buf != NULL && len >= 20u, "read tls/ctor coff");
    uint16_t nsects = rd16(buf + 2);
    bool seen_tls = false, seen_xcu = false;
    for (uint16_t i = 0u; i < nsects; i++) {
        const uint8_t *sh = buf + 20u + (size_t)i * 40u;
        char name[9];
        memcpy(name, sh, 8u);
        name[8] = '\0';
        if (strcmp(name, ".tls$") == 0) {
            seen_tls = true;
            assert_true(rd32(sh + 16) >= 8u, ".tls$ holds both .tdata and .tbss");
        } else if (strcmp(name, ".CRT$XCU") == 0) {
            seen_xcu = true;
            assert_true(rd32(sh + 16) == 16u, ".CRT$XCU size == 16 for 2 constructors");
            assert_true(rd16(sh + 32) == 2u, ".CRT$XCU has 2 relocations");
        }
    }
    assert_true(seen_tls, ".tls$ section emitted");
    assert_true(seen_xcu, ".CRT$XCU section emitted");
    free(buf);
    (void)remove(out_path);
    zeus_free(ctx);
}

static void check_coff_streaming_data_align(ZeusTargetKind target, const char *out_path) {
    size_t cap = 16384u;
    char *src = (char *)malloc(cap);
    assert_true(src != NULL, "alloc coff streaming align src");
    size_t pos = 0u;
    pos += (size_t)snprintf(src + pos, cap - pos,
                            "extern const struct Ops g_ops;\n"
                            "struct Ops { int id; void (*fn)(void); };\n");
    for (int i = 0; i < 240; i++) {
        pos += (size_t)snprintf(src + pos, cap - pos, "static void d%d(void) {}\n", i);
    }
    pos += (size_t)snprintf(
        src + pos, cap - pos,
        "static void f(void) {\n"
        "    static const char prefix[] = \"tls-server-end-point:\";\n"
        "    (void)prefix;\n"
        "}\n"
        "const struct Ops g_ops = { 1, f };\n"
        "int main(void) { g_ops.fn(); return g_ops.id - 1; }\n");

    ZeusContext *ctx = zeus_new();
    assert_true(ctx != NULL, "zeus_new coff align");
    assert_true(zeus_set_target(ctx, target) == ZEUS_OK, "set target coff align");
    assert_true(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK, "set O2 coff align");
    assert_true(zeus_compile_string(ctx, "coff_stream_align.c", src, pos) == ZEUS_OK,
                "compile coff streaming align");
    assert_true(zeus_emit_object_file(ctx, out_path) == ZEUS_OK, "emit coff streaming align");

    size_t len = 0u;
    uint8_t *buf = read_whole_file(out_path, &len);
    assert_true(buf != NULL && len >= 20u, "read coff streaming align");
    uint32_t symtab_off = rd32(buf + 8);
    uint32_t nsyms = rd32(buf + 12);
    uint64_t strtab_off = (uint64_t)symtab_off + (uint64_t)nsyms * 18u;
    bool found_g_ops = false;
    uint32_t g_ops_val = 1u;
    for (uint32_t i = 0u; i < nsyms; ) {
        const uint8_t *s = buf + symtab_off + (size_t)i * 18u;
        char name_buf[9];
        const char *name = name_buf;
        if (rd32(s) == 0u) {
            uint32_t soff = rd32(s + 4);
            name = (const char *)(buf + strtab_off + soff);
        } else {
            memcpy(name_buf, s, 8u);
            name_buf[8] = '\0';
        }
        if (strcmp(name, "g_ops") == 0) {
            found_g_ops = true;
            g_ops_val = rd32(s + 8);
            break;
        }
        i += 1u + (uint32_t)s[17];
    }
    assert_true(found_g_ops, "found g_ops in COFF symtab");
    assert_true((g_ops_val & 7u) == 0u, "g_ops value in COFF .data is 8-byte aligned");

    free(buf);
    (void)remove(out_path);
    zeus_free(ctx);
    free(src);
}

int main(void) {
    check_coff_target(ZEUS_TARGET_ARM64_WINDOWS, 0xaa64u, ZEUS_OPT_O0, "/tmp/zeus_test_arm64_win_o0.obj");
    check_coff_target(ZEUS_TARGET_ARM64_WINDOWS, 0xaa64u, ZEUS_OPT_O1, "/tmp/zeus_test_arm64_win_o1.obj");
    check_coff_target(ZEUS_TARGET_ARM64_WINDOWS, 0xaa64u, ZEUS_OPT_O2, "/tmp/zeus_test_arm64_win_o2.obj");
    check_coff_target(ZEUS_TARGET_X86_64_WINDOWS, 0x8664u, ZEUS_OPT_O2, "/tmp/zeus_test_x64_win_o2.obj");
    check_coff_ctor_relocs(ZEUS_TARGET_ARM64_WINDOWS, "/tmp/zeus_test_arm64_win_ctor.obj");
    check_coff_ctor_relocs(ZEUS_TARGET_X86_64_WINDOWS, "/tmp/zeus_test_x64_win_ctor.obj");
    check_coff_tls_and_multi_ctor(ZEUS_TARGET_ARM64_WINDOWS, "/tmp/zeus_test_arm64_win_tls.obj");
    check_coff_tls_and_multi_ctor(ZEUS_TARGET_X86_64_WINDOWS, "/tmp/zeus_test_x64_win_tls.obj");
    check_coff_streaming_data_align(ZEUS_TARGET_ARM64_WINDOWS, "/tmp/zeus_test_arm64_win_sda.obj");
    check_coff_streaming_data_align(ZEUS_TARGET_X86_64_WINDOWS, "/tmp/zeus_test_x64_win_sda.obj");
    printf("test_coff: ARM64 & x86_64 COFF64 object structure + relocs + __chkstk + .CRT$XCU + .tls$ PASSED!\n");
    return 0;
}
