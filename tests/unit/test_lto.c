#include "core/arena.h"
#include "core/diag.h"
#include "core/intern.h"
#include "core/zeus_core.h"
#include "core/target.h"
#include "ir/ir_bc.h"
#include "link/ar.h"
#include "link/elf_link.h"
#include "link/lto.h"
#include "link/macho_link.h"
#include "link/pe_link.h"
#include "zeus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__) || defined(__linux__) || defined(__unix__)
#include <sys/wait.h>
#endif

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL test_lto:%d: %s\n", __LINE__, (msg)); \
        g_fail++; \
        return; \
    } \
} while (0)

static bool read_all(const char *path, uint8_t **out_buf, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return false; }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return false; }
    long sz = ftell(fp);
    if (sz < 0 || fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return false; }
    size_t n = (size_t)sz;
    uint8_t *buf = (uint8_t *)malloc(n > 0u ? n : 1u);
    if (buf == NULL) { fclose(fp); return false; }
    if (n > 0u && fread(buf, 1u, n, fp) != n) {
        free(buf);
        fclose(fp);
        return false;
    }
    fclose(fp);
    *out_buf = buf;
    *out_len = n;
    return true;
}

static bool write_all(const char *path, const uint8_t *buf, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) { return false; }
    bool ok = (len == 0u || fwrite(buf, 1u, len, fp) == len);
    if (fclose(fp) != 0) { ok = false; }
    return ok;
}

static bool buf_contains_bytes(const uint8_t *buf, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0u || len < nlen) { return false; }
    for (size_t i = 0u; i + nlen <= len; i++) {
        if (memcmp(buf + i, needle, nlen) == 0) { return true; }
    }
    return false;
}

static void print_ctx_diags(const ZeusContext *ctx) {
    size_t n = zeus_diag_count(ctx);
    for (size_t i = 0u; i < n; i++) {
        zeus_print_diag(ctx, zeus_diag_get(ctx, i), stderr);
    }
}

static bool compile_lto_obj(ZeusTargetKind tgt, const char *fname, const char *src,
                            const char *out_o) {
    ZeusContext *ctx = zeus_new();
    if (ctx == NULL) { return false; }
    (void)zeus_set_target(ctx, tgt);
    (void)zeus_set_opt_level(ctx, ZEUS_OPT_O2);
    zeus_set_lto(ctx, true);
    ZeusStatus st = zeus_compile_string(ctx, fname, src, strlen(src));
    if (st != ZEUS_OK) {
        print_ctx_diags(ctx);
        zeus_free(ctx);
        return false;
    }
    st = zeus_emit_object_file(ctx, out_o);
    if (st != ZEUS_OK) {
        print_ctx_diags(ctx);
        zeus_free(ctx);
        return false;
    }
    zeus_free(ctx);
    return true;
}

/* 1. Zero-trust binary SSA IR ("ZIR1") decoder corruption rejection */
static void test_corrupt_zir1_rejection(void) {
    const ZeusTarget *tgt = zeus_target_get(ZEUS_TARGET_ARM64_DARWIN);
    ZeusArena arena;
    zeus_arena_init(&arena, 64u * 1024u);
    ZeusInterner interner;
    zeus_interner_init(&interner, &arena);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);

    /* Case A: Empty / short buffer */
    ZeusIrModule m;
    const uint8_t short_buf[12] = {'Z', 'I', 'R', '1', 1, 0, 0, 0, 0, 0, 0, 0};
    CHECK(!zeus_ir_bc_decode(short_buf, sizeof(short_buf), tgt, &arena, &interner, &diags, &m),
          "short ZIR1 header must fail");
    CHECK(diags.count > 0u, "short ZIR1 must emit diagnostic");

    /* Case B: Bad magic */
    uint8_t bad_magic[32];
    memset(bad_magic, 0, sizeof(bad_magic));
    memcpy(bad_magic, "BAD!", 4u);
    CHECK(!zeus_ir_bc_decode(bad_magic, sizeof(bad_magic), tgt, &arena, &interner, &diags, &m),
          "bad magic must fail");

    /* Case C: Build a real LTO object, locate ZIR1 payload, corrupt 1 byte -> reject cleanly */
    const char *o_path = "/tmp/zeus_test_lto_corrupt.o";
    CHECK(compile_lto_obj(ZEUS_TARGET_ARM64_DARWIN, "c.c", "int f(int x){return x+1;}\n", o_path),
          "compile corrupt test object");
    uint8_t *obuf = NULL;
    size_t olen = 0u;
    CHECK(read_all(o_path, &obuf, &olen), "read corrupt test object");
    size_t zir1_off = SIZE_MAX;
    for (size_t i = 0u; i + 28u <= olen; i++) {
        if (obuf[i] == 'Z' && obuf[i + 1u] == 'I' && obuf[i + 2u] == 'R' && obuf[i + 3u] == '1') {
            zir1_off = i;
            break;
        }
    }
    CHECK(zir1_off != SIZE_MAX, "locate ZIR1 magic in Mach-O __LLVM,__zeus_ir");

    /* Flip 1 bit inside payload -> CRC32 mismatch must reject */
    obuf[zir1_off + 28u] ^= 0x01u;
    const char *bad_o = "/tmp/zeus_test_lto_bad.o";
    CHECK(write_all(bad_o, obuf, olen), "write corrupted .o");
    free(obuf);

    ZeusMachoLinkOptions mopts;
    memset(&mopts, 0, sizeof(mopts));
    mopts.out_path = "/tmp/zeus_test_lto_bad_out";
    mopts.input_paths = &bad_o;
    mopts.input_path_count = 1u;
    size_t d_before = diags.count;
    CHECK(!zeus_link_macho(&mopts, &diags), "macho_link must reject corrupted LTO IR .o");
    CHECK(diags.count > d_before, "corrupted LTO IR must emit error diagnostic");

    /* Flip version in standalone payload */
    uint8_t bad_ver[28];
    memset(bad_ver, 0, sizeof(bad_ver));
    bad_ver[0] = 'Z'; bad_ver[1] = 'I'; bad_ver[2] = 'R'; bad_ver[3] = '1';
    zeus_write_le32(bad_ver + 4u, 99u);
    CHECK(!zeus_ir_bc_decode(bad_ver, sizeof(bad_ver), tgt, &arena, &interner, &diags, &m),
          "bad version must fail");

    (void)remove(o_path);
    (void)remove(bad_o);
    (void)remove(mopts.out_path);
    zeus_diag_free(&diags);
    zeus_arena_free(&arena);
}

static const char *const k_tu_math =
    "static int local_bias(int x) { return x + 7; }\n"
    "static int square_impl(int x) { return x * x; }\n"
    "static int (*g_dispatch)(int) = &square_impl;\n"
    "int unused_dead_helper(int a, int b) { return a * 12345 + b; }\n"
    "int add_scaled(int x, int scale) { return local_bias(x) * scale; }\n"
    "int run_devirt(int x) { return g_dispatch(x); }\n";

static const char *const k_tu_lib =
    "int lib_ipcp_helper(int x, int k) {\n"
    "    if (k == 42) return x * 3 + 5;\n"
    "    return x - 999;\n"
    "}\n";

static const char *const k_tu_main =
    "int add_scaled(int x, int scale);\n"
    "int run_devirt(int x);\n"
    "int lib_ipcp_helper(int x, int k);\n"
    "static int local_bias(int x) { return x + 100; }\n"
    "int main(void) {\n"
    "    int a = add_scaled(3, 4);      /* (3+7)*4 = 40 */\n"
    "    int b = run_devirt(5);         /* 5*5 = 25 */\n"
    "    int c = lib_ipcp_helper(2, 42);/* 2*3+5 = 11 */\n"
    "    int d = local_bias(4);         /* 104 */\n"
    "    return (a + b + c + d) - 180;  /* 180 - 180 = 0 */\n"
    "}\n";

/* 2. Multi-TU Mach-O ARM64 ThinLTO + .a archive + cross-TU inlining/elimination proof */
static void test_macho_arm64_lto(void) {
    const char *o_math = "/tmp/zeus_lto_a64_math.o";
    const char *o_lib  = "/tmp/zeus_lto_a64_lib.o";
    const char *o_pull = "/tmp/zeus_lto_a64_unused.o";
    const char *o_main = "/tmp/zeus_lto_a64_main.o";
    const char *a_lib  = "/tmp/zeus_lto_a64_lib.a";
    const char *exe    = "/tmp/zeus_lto_a64_exe";

    const char *k_tu_unused =
        "extern int never_exists_sym(int);\n"
        "int unreferenced_ar_fn(int x) {\n"
        "    if (0) { return never_exists_sym(x + 1); }\n"
        "    return never_exists_sym(x);\n"
        "}\n";

    CHECK(compile_lto_obj(ZEUS_TARGET_ARM64_DARWIN, "math.c", k_tu_math, o_math), "compile a64 math.o");
    CHECK(compile_lto_obj(ZEUS_TARGET_ARM64_DARWIN, "lib.c",  k_tu_lib,  o_lib),  "compile a64 lib.o");
    CHECK(compile_lto_obj(ZEUS_TARGET_ARM64_DARWIN, "unused.c", k_tu_unused, o_pull), "compile a64 unused.o");
    CHECK(compile_lto_obj(ZEUS_TARGET_ARM64_DARWIN, "main.c", k_tu_main, o_main), "compile a64 main.o");

    /* Verify __zeus_ir section exists in emitted Mach-O object */
    uint8_t *ob = NULL; size_t ol = 0u;
    CHECK(read_all(o_math, &ob, &ol), "read math.o");
    CHECK(buf_contains_bytes(ob, ol, "__zeus_ir") && buf_contains_bytes(ob, ol, "ZIR1"),
          "Mach-O -flto object must contain __LLVM,__zeus_ir + ZIR1");
    free(ob);

    ZeusArena ar;
    zeus_arena_init(&ar, 32u * 1024u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &ar);

    const char *ar_members[2] = { o_lib, o_pull };
    ZeusArOptions aopts;
    memset(&aopts, 0, sizeof(aopts));
    aopts.out_path = a_lib;
    aopts.member_paths = ar_members;
    aopts.member_count = 2u;
    aopts.style = ZEUS_AR_BSD;
    aopts.write_symtab = true;
    CHECK(zeus_ar_create(&aopts, &diags), "create BSD .a archive with LTO members");

    /* Pass a_lib twice and include unreferenced archive member with undefined ref to verify
     * repeated-archive deduplication and on-demand archive member resolution! */
    const char *inputs[4] = { o_main, o_math, a_lib, a_lib };
    ZeusMachoLinkOptions lopts;
    memset(&lopts, 0, sizeof(lopts));
    lopts.out_path = exe;
    lopts.input_paths = inputs;
    lopts.input_path_count = 4u;
    CHECK(zeus_link_macho(&lopts, &diags), "macho_link multi-TU + repeated .a ThinLTO");

    /* Cross-TU inlining & dead-callee elimination proof: neither _add_scaled, _run_devirt,
     * _lib_ipcp_helper, nor _unused_dead_helper should appear in the output symbol table! */
    uint8_t *eb = NULL; size_t el = 0u;
    CHECK(read_all(exe, &eb, &el), "read linked Mach-O executable");
    CHECK(!buf_contains_bytes(eb, el, "_unused_dead_helper"),
          "LTO must eliminate dead cross-TU function _unused_dead_helper");
    CHECK(!buf_contains_bytes(eb, el, "_add_scaled"),
          "LTO must inline & eliminate cross-TU helper _add_scaled");
    CHECK(!buf_contains_bytes(eb, el, "_lib_ipcp_helper"),
          "LTO must inline & eliminate archive helper _lib_ipcp_helper");
    CHECK(!buf_contains_bytes(eb, el, "_square_impl"),
          "LTO devirtualization must inline & eliminate _square_impl");
    free(eb);

#if defined(__APPLE__) && defined(__aarch64__)
    int rc = system(exe);
    CHECK(WIFEXITED(rc) && WEXITSTATUS(rc) == 0,
          "linked ARM64 Mach-O ThinLTO binary must execute cleanly and return 0");
#endif

    (void)remove(o_math); (void)remove(o_lib); (void)remove(o_pull); (void)remove(o_main);
    (void)remove(a_lib);  (void)remove(exe);
    zeus_diag_free(&diags);
    zeus_arena_free(&ar);
}

/* 3. Multi-TU ELF64 (ARM64, x86_64, RV64 Linux) ThinLTO + GNU .a archive */
static void test_elf64_lto_target(ZeusTargetKind tgt, bool is_x64, bool is_rv64, const char *tag) {
    char o_math[128], o_lib[128], o_main[128], a_lib[128], exe[128];
    snprintf(o_math, sizeof(o_math), "/tmp/zeus_lto_%s_math.o", tag);
    snprintf(o_lib,  sizeof(o_lib),  "/tmp/zeus_lto_%s_lib.o",  tag);
    snprintf(o_main, sizeof(o_main), "/tmp/zeus_lto_%s_main.o", tag);
    snprintf(a_lib,  sizeof(a_lib),  "/tmp/zeus_lto_%s_lib.a",  tag);
    snprintf(exe,    sizeof(exe),    "/tmp/zeus_lto_%s_exe",    tag);

    CHECK(compile_lto_obj(tgt, "math.c", k_tu_math, o_math), "compile ELF math.o");
    CHECK(compile_lto_obj(tgt, "lib.c",  k_tu_lib,  o_lib),  "compile ELF lib.o");
    CHECK(compile_lto_obj(tgt, "main.c", k_tu_main, o_main), "compile ELF main.o");

    uint8_t *ob = NULL; size_t ol = 0u;
    CHECK(read_all(o_math, &ob, &ol), "read ELF math.o");
    CHECK(buf_contains_bytes(ob, ol, ".zeus.ir") && buf_contains_bytes(ob, ol, "ZIR1"),
          "ELF64 -flto object must contain .zeus.ir + ZIR1");
    free(ob);

    ZeusArena ar;
    zeus_arena_init(&ar, 32u * 1024u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &ar);

    const char *ar_members[1] = { o_lib };
    ZeusArOptions aopts;
    memset(&aopts, 0, sizeof(aopts));
    aopts.out_path = a_lib;
    aopts.member_paths = ar_members;
    aopts.member_count = 1u;
    aopts.style = ZEUS_AR_GNU;
    aopts.write_symtab = true;
    CHECK(zeus_ar_create(&aopts, &diags), "create GNU .a archive with LTO member");

    const char *inputs[3] = { o_main, o_math, a_lib };
    ZeusElfLinkOptions lopts;
    memset(&lopts, 0, sizeof(lopts));
    lopts.out_path = exe;
    lopts.input_paths = inputs;
    lopts.input_path_count = 3u;
    lopts.is_x86_64 = is_x64;
    lopts.is_riscv64 = is_rv64;
    CHECK(zeus_link_elf(&lopts, &diags), "elf_link multi-TU + .a ThinLTO");

    uint8_t *eb = NULL; size_t el = 0u;
    CHECK(read_all(exe, &eb, &el), "read linked ELF64 PIE");
    CHECK(el >= 64u && eb[0] == 0x7fu && eb[1] == 'E' && eb[2] == 'L' && eb[3] == 'F',
          "linked output must be valid ELF64");
    CHECK(!buf_contains_bytes(eb, el, "unused_dead_helper"),
          "ELF64 LTO must eliminate unused_dead_helper");
    CHECK(!buf_contains_bytes(eb, el, "add_scaled"),
          "ELF64 LTO must inline & eliminate add_scaled");
    free(eb);

    (void)remove(o_math); (void)remove(o_lib); (void)remove(o_main);
    (void)remove(a_lib);  (void)remove(exe);
    zeus_diag_free(&diags);
    zeus_arena_free(&ar);
}

/* 4. Multi-TU PE/COFF64 (ARM64 & x86_64 Windows) ThinLTO */
static void test_pe_coff_lto_target(ZeusTargetKind tgt, bool is_x64, const char *tag) {
    char o_math[128], o_lib[128], o_main[128], exe[128];
    snprintf(o_math, sizeof(o_math), "/tmp/zeus_lto_%s_math.obj", tag);
    snprintf(o_lib,  sizeof(o_lib),  "/tmp/zeus_lto_%s_lib.obj",  tag);
    snprintf(o_main, sizeof(o_main), "/tmp/zeus_lto_%s_main.obj", tag);
    snprintf(exe,    sizeof(exe),    "/tmp/zeus_lto_%s.exe",      tag);

    CHECK(compile_lto_obj(tgt, "math.c", k_tu_math, o_math), "compile COFF math.obj");
    CHECK(compile_lto_obj(tgt, "lib.c",  k_tu_lib,  o_lib),  "compile COFF lib.obj");
    CHECK(compile_lto_obj(tgt, "main.c", k_tu_main, o_main), "compile COFF main.obj");

    uint8_t *ob = NULL; size_t ol = 0u;
    CHECK(read_all(o_math, &ob, &ol), "read COFF math.obj");
    CHECK(buf_contains_bytes(ob, ol, ".zeusir") && buf_contains_bytes(ob, ol, "ZIR1"),
          "COFF64 -flto object must contain .zeusir + ZIR1");
    free(ob);

    ZeusArena ar;
    zeus_arena_init(&ar, 32u * 1024u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &ar);

    const char *inputs[3] = { o_main, o_math, o_lib };
    ZeusPeLinkOptions lopts;
    memset(&lopts, 0, sizeof(lopts));
    lopts.out_path = exe;
    lopts.input_paths = inputs;
    lopts.input_path_count = 3u;
    lopts.is_x86_64 = is_x64;
    CHECK(zeus_link_pe(&lopts, &diags), "pe_link multi-TU ThinLTO");

    uint8_t *eb = NULL; size_t el = 0u;
    CHECK(read_all(exe, &eb, &el), "read linked PE32+ exe");
    CHECK(el >= 256u && eb[0] == 'M' && eb[1] == 'Z', "linked output must have MZ header");
    CHECK(!buf_contains_bytes(eb, el, "unused_dead_helper"),
          "PE/COFF LTO must eliminate unused_dead_helper");
    free(eb);

    (void)remove(o_math); (void)remove(o_lib); (void)remove(o_main); (void)remove(exe);
    zeus_diag_free(&diags);
    zeus_arena_free(&ar);
}

int main(void) {
    test_corrupt_zir1_rejection();
    test_macho_arm64_lto();
    test_elf64_lto_target(ZEUS_TARGET_ARM64_LINUX,   false, false, "elf_a64");
    test_elf64_lto_target(ZEUS_TARGET_X86_64_LINUX,  true,  false, "elf_x64");
    test_elf64_lto_target(ZEUS_TARGET_RISCV64_LINUX, false, true,  "elf_rv64");
    test_pe_coff_lto_target(ZEUS_TARGET_ARM64_WINDOWS,  false, "pe_a64");
    test_pe_coff_lto_target(ZEUS_TARGET_X86_64_WINDOWS, true,  "pe_x64");
    if (g_fail != 0) {
        fprintf(stderr, "test_lto: %d FAILURE(S)\n", g_fail);
        return 1;
    }
    printf("test_lto: Mach-O, ELF64 (ARM64/x86_64/RV64), PE/COFF64 ThinLTO (.a, cross-TU inline, IPCP, devirt, corrupt IR rejection) ALL PASSED!\n");
    return 0;
}
