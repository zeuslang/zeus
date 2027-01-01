#include "zeus.h"
#include "link/pe_link.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint8_t *read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return NULL; }
    (void)fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
    CHECK(buf != NULL);
    if (sz > 0) { CHECK(fread(buf, 1u, (size_t)sz, f) == (size_t)sz); }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static void compile_to_obj(ZeusTargetKind tgt, const char *src, const char *out_obj) {
    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL);
    CHECK(zeus_set_target(ctx, tgt) == ZEUS_OK);
    CHECK(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK);
    CHECK(zeus_compile_string(ctx, "test.c", src, strlen(src)) == ZEUS_OK);
    CHECK(zeus_emit_object_file(ctx, out_obj) == ZEUS_OK);
    zeus_free(ctx);
}

static void test_pe_exe(ZeusTargetKind tgt, uint16_t expect_machine, const char *tag) {
    char obj1[128], obj2[128], obj_dead[128], exe_p[128];
    (void)snprintf(obj1, sizeof(obj1), "/tmp/test_pe_%s_1.obj", tag);
    (void)snprintf(obj2, sizeof(obj2), "/tmp/test_pe_%s_2.obj", tag);
    (void)snprintf(obj_dead, sizeof(obj_dead), "/tmp/test_pe_%s_dead.obj", tag);
    (void)snprintf(exe_p, sizeof(exe_p), "/tmp/test_pe_%s.exe", tag);

    const char *src1 =
        "extern int printf(const char *fmt, ...);\n"
        "extern int helper(int x);\n"
        "int (*g_cb)(int) = helper;\n"
        "int main(void) { char big[8192]; big[0] = (char)g_cb(5); printf(\"%d\\n\", (int)big[0]); return 0; }\n";
    const char *src2 = "int helper(int x) { return x * 9 + 1; }\n";
    const char *src_dead = "extern void dead_missing(void); void dead_f(void) { dead_missing(); }\n";

    compile_to_obj(tgt, src1, obj1);
    compile_to_obj(tgt, src2, obj2);
    compile_to_obj(tgt, src_dead, obj_dead);

    const char *inputs[3] = { obj1, obj2, obj_dead };
    ZeusContext *lctx = zeus_new();
    CHECK(lctx != NULL);
    CHECK(zeus_set_target(lctx, tgt) == ZEUS_OK);
    CHECK(zeus_link_output(lctx, exe_p, inputs, 3u, NULL, 0u, ZEUS_LINK_GC_SECTIONS) == ZEUS_OK);
    zeus_free(lctx);

    size_t len = 0u;
    uint8_t *img = read_all(exe_p, &len);
    CHECK(img != NULL && len >= 512u);
    CHECK(img[0] == 'M' && img[1] == 'Z');
    uint32_t pe_off = rd32(img + 60);
    CHECK(pe_off == 128u && memcmp(img + pe_off, "PE\0\0", 4u) == 0);
    CHECK(rd16(img + pe_off + 4) == expect_machine);
    CHECK(rd16(img + pe_off + 6) == 6u);       /* 6 sections: .text .rdata .data .idata .pdata .reloc */
    CHECK(rd32(img + pe_off + 8) == 0u);       /* deterministic TimeDateStamp = 0 */
    CHECK(rd16(img + pe_off + 24) == 0x020bu); /* PE32+ Magic */
    CHECK(rd32(img + pe_off + 40) >= 0x1000u); /* AddressOfEntryPoint inside .text */
    CHECK(rd32(img + pe_off + 24 + 112 + 3u * 8u) >= 0x1000u); /* Exception Table (.pdata) RVA */
    CHECK(rd32(img + pe_off + 24 + 112 + 3u * 8u + 4u) >= 16u); /* Exception Table (.pdata) Size */
    free(img);

    (void)remove(obj1); (void)remove(obj2); (void)remove(obj_dead); (void)remove(exe_p);
}

static void test_pe_corrupt_input(void) {
    const char *bad = "/tmp/test_pe_bad.obj";
    FILE *f = fopen(bad, "wb");
    CHECK(f != NULL);
    uint8_t junk[16];
    memset(junk, 0x55, sizeof(junk));
    (void)fwrite(junk, 1u, sizeof(junk), f);
    fclose(f);

    const char *in[1] = { bad };
    ZeusContext *lctx = zeus_new();
    CHECK(lctx != NULL);
    CHECK(zeus_set_target(lctx, ZEUS_TARGET_ARM64_WINDOWS) == ZEUS_OK);
    CHECK(zeus_link_output(lctx, "/tmp/test_pe_bad.exe", in, 1u, NULL, 0u, ZEUS_LINK_NONE) != ZEUS_OK);
    CHECK(zeus_error_count(lctx) > 0u);
    zeus_free(lctx);
    (void)remove(bad);
}

static void test_pe_dll_and_implib(ZeusTargetKind tgt, uint16_t expect_machine, const char *tag) {
    char dll_obj[128], dll_p[128], lib_p[128], exe_obj[128], exe_p[128], exe2_p[128], ar_p[128];
    (void)snprintf(dll_obj, sizeof(dll_obj), "/tmp/test_pe_%s_dll.obj", tag);
    (void)snprintf(dll_p, sizeof(dll_p), "/tmp/test_pe_%s_mod.dll", tag);
    (void)snprintf(lib_p, sizeof(lib_p), "/tmp/test_pe_%s_mod.lib", tag);
    (void)snprintf(exe_obj, sizeof(exe_obj), "/tmp/test_pe_%s_use.obj", tag);
    (void)snprintf(exe_p, sizeof(exe_p), "/tmp/test_pe_%s_use.exe", tag);
    (void)snprintf(exe2_p, sizeof(exe2_p), "/tmp/test_pe_%s_use2.exe", tag);
    (void)snprintf(ar_p, sizeof(ar_p), "/tmp/test_pe_%s_st.a", tag);

    const char *dll_src =
        "int dll_mul(int a, int b) { return a * b + 3; }\n"
        "int dll_add(int a, int b) { return a + b; }\n";
    const char *exe_src =
        "extern int dll_mul(int a, int b);\n"
        "extern int dll_add(int a, int b);\n"
        "int main(void) { return dll_mul(6, 7) + dll_add(1, 2) - 48; }\n";

    compile_to_obj(tgt, dll_src, dll_obj);
    compile_to_obj(tgt, exe_src, exe_obj);

    /* 1. Build -shared .dll + companion .lib */
    const char *dll_in[1] = { dll_obj };
    ZeusContext *dctx = zeus_new();
    CHECK(dctx != NULL);
    CHECK(zeus_set_target(dctx, tgt) == ZEUS_OK);
    CHECK(zeus_set_out_implib(dctx, lib_p) == ZEUS_OK);
    CHECK(zeus_link_output(dctx, dll_p, dll_in, 1u, NULL, 0u, ZEUS_LINK_SHARED) == ZEUS_OK);
    zeus_free(dctx);

    size_t dlen = 0u;
    uint8_t *dimg = read_all(dll_p, &dlen);
    CHECK(dimg != NULL && dlen >= 512u);
    uint32_t pe_off = rd32(dimg + 60);
    CHECK(rd16(dimg + pe_off + 4) == expect_machine);
    CHECK((rd16(dimg + pe_off + 22) & 0x2000u) != 0u); /* IMAGE_FILE_DLL */
    /* DataDirectory[0] = IMAGE_DIRECTORY_ENTRY_EXPORT */
    CHECK(rd32(dimg + pe_off + 24 + 112) >= 0x1000u);
    CHECK(rd32(dimg + pe_off + 24 + 112 + 4u) >= 40u);
    free(dimg);

    /* Verify companion .lib has !<arch>\n header */
    size_t llen = 0u;
    uint8_t *limg = read_all(lib_p, &llen);
    CHECK(limg != NULL && llen > 68u && memcmp(limg, "!<arch>\n", 8u) == 0);
    free(limg);

    /* 2. Link host .exe against companion .lib (import library reader) */
    const char *exe_in[2] = { exe_obj, lib_p };
    ZeusContext *ectx = zeus_new();
    CHECK(ectx != NULL);
    CHECK(zeus_set_target(ectx, tgt) == ZEUS_OK);
    CHECK(zeus_link_output(ectx, exe_p, exe_in, 2u, NULL, 0u, ZEUS_LINK_NONE) == ZEUS_OK);
    zeus_free(ectx);

    size_t elen = 0u;
    uint8_t *eimg = read_all(exe_p, &elen);
    CHECK(eimg != NULL && elen >= 512u);
    /* Verify imported DLL name appears inside executable image */
    char expect_dll_name[64];
    (void)snprintf(expect_dll_name, sizeof(expect_dll_name), "test_pe_%s_mod.dll", tag);
    bool found_dll_str = false;
    size_t ndl = strlen(expect_dll_name);
    for (size_t k = 0u; k + ndl <= elen; k++) {
        if (memcmp(eimg + k, expect_dll_name, ndl) == 0) { found_dll_str = true; break; }
    }
    CHECK(found_dll_str);
    free(eimg);

    /* 3. Link host .exe directly against .dll (dynamic DLL export-table scanner!) */
    const char *exe_in2[1] = { exe_obj };
    const char *extra_dlls[1] = { dll_p };
    ZeusContext *ectx2 = zeus_new();
    CHECK(ectx2 != NULL);
    CHECK(zeus_set_target(ectx2, tgt) == ZEUS_OK);
    CHECK(zeus_link_output(ectx2, exe2_p, exe_in2, 1u, extra_dlls, 1u, ZEUS_LINK_NONE) == ZEUS_OK);
    zeus_free(ectx2);

    /* 4. Create static archive via built-in ar and link against it */
    ZeusContext *actx = zeus_new();
    CHECK(actx != NULL);
    CHECK(zeus_set_target(actx, tgt) == ZEUS_OK);
    CHECK(zeus_create_archive(actx, ar_p, dll_in, 1u) == ZEUS_OK);
    const char *ar_in[2] = { exe_obj, ar_p };
    CHECK(zeus_link_output(actx, exe_p, ar_in, 2u, NULL, 0u, ZEUS_LINK_NONE) == ZEUS_OK);
    zeus_free(actx);

    (void)remove(dll_obj); (void)remove(dll_p); (void)remove(lib_p);
    (void)remove(exe_obj); (void)remove(exe_p); (void)remove(exe2_p); (void)remove(ar_p);
}

static void test_pe_full_helpers_and_tls(ZeusTargetKind tgt, uint16_t expect_machine,
                                         const char *tag) {
    char exe_p[128];
    (void)snprintf(exe_p, sizeof(exe_p), "/tmp/test_pe_full_%s.exe", tag);

    const char *src =
        "#include <stdarg.h>\n"
        "typedef void FILE;\n"
        "extern int printf(const char *, ...);\n"
        "extern int fprintf(FILE *, const char *, ...);\n"
        "extern int vprintf(const char *, va_list);\n"
        "extern int vfprintf(FILE *, const char *, va_list);\n"
        "extern int snprintf(char *, unsigned long long, const char *, ...);\n"
        "extern int sprintf(char *, const char *, ...);\n"
        "extern int vsnprintf(char *, unsigned long long, const char *, va_list);\n"
        "extern int vsprintf(char *, const char *, va_list);\n"
        "extern int sscanf(const char *, const char *, ...);\n"
        "extern int vsscanf(const char *, const char *, va_list);\n"
        "extern int fscanf(FILE *, const char *, ...);\n"
        "extern int scanf(const char *, ...);\n"
        "extern int __mingw_printf(const char *, ...);\n"
        "extern int __mingw_snprintf(char *, unsigned long long, const char *, ...);\n"
        "extern double __mingw_strtod(const char *, char **);\n"
        "extern int _setjmpex(void *, void *);\n"
        "extern int open(const char *, int);\n"
        "extern int close(int);\n"
        "extern char *strdup(const char *);\n"
        "extern long _InterlockedCompareExchange(volatile long *, long, long);\n"
        "extern const double _HUGE;\n"
        "extern const float __INFF;\n"
        "extern const double *__imp__HUGE;\n"
        "_Thread_local int g_tls_init = 7;\n"
        "_Thread_local int g_tls_zero;\n"
        "static int g_order = 0;\n"
        "__attribute__((constructor(200))) static void c_late(void) { g_order = g_order * 10 + 2; }\n"
        "__attribute__((constructor(101))) static void c_early(void) { g_order = g_order * 10 + 1; }\n"
        "static int call_va(FILE *fp, char *buf, const char *fmt, ...) {\n"
        "    va_list ap;\n"
        "    va_start(ap, fmt);\n"
        "    int r = vprintf(fmt, ap) + vfprintf(fp, fmt, ap) +\n"
        "            vsnprintf(buf, 64, fmt, ap) + vsprintf(buf, fmt, ap) +\n"
        "            vsscanf(buf, fmt, ap);\n"
        "    va_end(ap);\n"
        "    return r;\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "    volatile char big[12288];\n"
        "    volatile long atom = 0;\n"
        "    big[0] = (char)argc;\n"
        "    big[12287] = (char)(argv != 0);\n"
        "    char buf[64];\n"
        "    int x = 0;\n"
        "    int r = printf(\"%d\", argc) + fprintf((FILE *)0, \"%d\", argc) +\n"
        "            snprintf(buf, sizeof(buf), \"%d\", argc) + sprintf(buf, \"%d\", argc) +\n"
        "            sscanf(buf, \"%d\", &x) + fscanf((FILE *)0, \"%d\", &x) + scanf(\"%d\", &x) +\n"
        "            __mingw_printf(\"%d\", argc) + __mingw_snprintf(buf, sizeof(buf), \"%d\", argc) +\n"
        "            (int)__mingw_strtod(\"1.5\", (char **)0) + _setjmpex(buf, (void *)0) +\n"
        "            open(\"x\", 0) + close(0) + (strdup(\"a\") != (char *)0) +\n"
        "            (int)_InterlockedCompareExchange(&atom, 1, 0) +\n"
        "            (_HUGE > 0.0) + (__INFF > 0.0f) + (*__imp__HUGE > 0.0) +\n"
        "            call_va((FILE *)0, buf, \"%d\", x);\n"
        "    return r + g_tls_init + g_tls_zero + g_order + (int)big[0] + (int)big[12287];\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL);
    CHECK(zeus_set_target(ctx, tgt) == ZEUS_OK);
    CHECK(zeus_set_opt_level(ctx, ZEUS_OPT_O1) == ZEUS_OK);
    CHECK(zeus_compile_string(ctx, "pe_full.c", src, strlen(src)) == ZEUS_OK);
    /* In-memory PE linking (exercises pe_ingest_in_mem + all synthesized UCRT helpers + TLS + ctors) */
    CHECK(zeus_link_output(ctx, exe_p, NULL, 0u, NULL, 0u, ZEUS_LINK_NONE) == ZEUS_OK);
    zeus_free(ctx);

    size_t elen = 0u;
    uint8_t *eimg = read_all(exe_p, &elen);
    CHECK(eimg != NULL && elen >= 1024u);
    uint32_t pe_off = rd32(eimg + 60);
    CHECK(rd16(eimg + pe_off + 4) == expect_machine);
    /* Verify DataDirectory[9] (IMAGE_DIRECTORY_ENTRY_TLS) is populated */
    CHECK(rd32(eimg + pe_off + 24 + 112 + 9u * 8u) >= 0x1000u);
    free(eimg);
    (void)remove(exe_p);
}

static void wr16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

/* Regression test for external Clang/MSVC ARM64 COFF objects (e.g. libmingwex.a getopt.o)
 * that encode non-zero inline byte addends inside ADRP/ADD/LDR/BL instructions for
 * IMAGE_REL_ARM64_PAGEBASE_REL21, PAGEOFFSET_12A, PAGEOFFSET_12L, and BRANCH26. */
static void test_pe_arm64_inline_addends(void) {
    const char *obj_p = "/tmp/test_pe_arm64_inline_addends.obj";
    const char *exe_p = "/tmp/test_pe_arm64_inline_addends.exe";

    /* Build a minimal valid ARM64 COFF object:
     *   Header (20B) + 2 Section Headers (.text, .rdata = 80B)
     *   .text  (20B): ADRP x0, .rdata+0xc5; ADD x0, x0, #0xc5; LDR w1, [x0, #0x40]; BL main+0x10; RET
     *   .rdata (256B): zeroed payload
     *   4 COFF Relocations on .text (40B)
     *   2 COFF Symbols: 0=".rdata" (STATIC sec 2), 1="main" (EXTERNAL sec 1) (36B)
     *   String table (4B: size=4) */
    uint8_t coff[20 + 80 + 20 + 256 + 40 + 36 + 4];
    memset(coff, 0, sizeof(coff));

    const uint32_t text_off = 100u;
    const uint32_t text_sz = 20u;
    const uint32_t rdata_off = text_off + text_sz;
    const uint32_t rdata_sz = 256u;
    const uint32_t rel_off = rdata_off + rdata_sz;
    const uint32_t sym_off = rel_off + 40u;

    /* COFF Header */
    wr16_le(coff + 0, 0xaa64u); /* IMAGE_FILE_MACHINE_ARM64 */
    wr16_le(coff + 2, 2u);      /* NumberOfSections */
    wr32_le(coff + 8, sym_off);
    wr32_le(coff + 12, 2u);     /* NumberOfSymbols */

    /* Section 1: .text */
    memcpy(coff + 20, ".text", 5u);
    wr32_le(coff + 20 + 16, text_sz);
    wr32_le(coff + 20 + 20, text_off);
    wr32_le(coff + 20 + 24, rel_off);
    wr16_le(coff + 20 + 32, 4u);
    wr32_le(coff + 20 + 36, 0x60000020u);

    /* Section 2: .rdata */
    memcpy(coff + 60, ".rdata", 6u);
    wr32_le(coff + 60 + 16, rdata_sz);
    wr32_le(coff + 60 + 20, rdata_off);
    wr32_le(coff + 60 + 36, 0x40000040u);

    /* .text machine words with Clang-style inline byte addends:
     * +0:  ADRP x0, byte_addend=0xc5 (immlo=1, immhi=0x31 -> 0xb0000620)
     * +4:  ADD  x0, x0, #0xc5 (imm12=0xc5 -> 0x91031400)
     * +8:  LDR  w1, [x0, #0x40] (sz=2, imm12=0x10 -> 0xb9404001)
     * +12: BL   +0x10 (imm26=4 -> 0x94000004)
     * +16: RET  (0xd65f03c0) */
    wr32_le(coff + text_off + 0, 0xb0000620u);
    wr32_le(coff + text_off + 4, 0x91031400u);
    wr32_le(coff + text_off + 8, 0xb9404001u);
    wr32_le(coff + text_off + 12, 0x94000004u);
    wr32_le(coff + text_off + 16, 0xd65f03c0u);

    /* 4 COFF relocations (10B each) */
    wr32_le(coff + rel_off + 0, 0u);   wr32_le(coff + rel_off + 4, 0u); wr16_le(coff + rel_off + 8, 0x0004u); /* PAGEBASE_21 */
    wr32_le(coff + rel_off + 10, 4u);  wr32_le(coff + rel_off + 14, 0u); wr16_le(coff + rel_off + 18, 0x0006u); /* PAGEOFF_12A */
    wr32_le(coff + rel_off + 20, 8u);  wr32_le(coff + rel_off + 24, 0u); wr16_le(coff + rel_off + 28, 0x0007u); /* PAGEOFF_12L */
    wr32_le(coff + rel_off + 30, 12u); wr32_le(coff + rel_off + 34, 1u); wr16_le(coff + rel_off + 38, 0x0003u); /* BRANCH26 */

    /* Symbol 0: .rdata (STATIC, sec 2, val 0) */
    memcpy(coff + sym_off + 0, ".rdata", 6u);
    wr16_le(coff + sym_off + 12, 2u);
    coff[sym_off + 16] = 3u;
    /* Symbol 1: main (EXTERNAL, sec 1, val 0) */
    memcpy(coff + sym_off + 18, "main", 4u);
    wr16_le(coff + sym_off + 18 + 12, 1u);
    coff[sym_off + 18 + 16] = 2u;

    /* String table size = 4 */
    wr32_le(coff + sym_off + 36, 4u);

    FILE *fp = fopen(obj_p, "wb");
    CHECK(fp != NULL);
    CHECK(fwrite(coff, 1u, sizeof(coff), fp) == sizeof(coff));
    CHECK(fclose(fp) == 0);

    const char *inputs[1] = { obj_p };
    ZeusContext *lctx = zeus_new();
    CHECK(lctx != NULL);
    CHECK(zeus_set_target(lctx, ZEUS_TARGET_ARM64_WINDOWS) == ZEUS_OK);
    CHECK(zeus_link_output(lctx, exe_p, inputs, 1u, NULL, 0u, ZEUS_LINK_NONE) == ZEUS_OK);
    zeus_free(lctx);

    size_t elen = 0u;
    uint8_t *eimg = read_all(exe_p, &elen);
    CHECK(eimg != NULL && elen >= 1024u);
    uint32_t pe_off = rd32(eimg + 60);
    uint16_t opt_sz = rd16(eimg + pe_off + 20);
    uint32_t sec0 = pe_off + 24u + (uint32_t)opt_sz;
    /* Section 0 = .text, Section 1 = .rdata */
    uint32_t text_rva = rd32(eimg + sec0 + 12);
    uint32_t text_raw = rd32(eimg + sec0 + 20);
    uint32_t rdata_rva = rd32(eimg + sec0 + 40 + 12);

    uint32_t w_adrp = rd32(eimg + text_raw + 0);
    uint32_t w_add  = rd32(eimg + text_raw + 4);
    uint32_t w_ldr  = rd32(eimg + text_raw + 8);
    uint32_t w_bl   = rd32(eimg + text_raw + 12);

    /* Verify ADD preserved +0xc5 inline addend */
    uint32_t got_add12 = (w_add >> 10) & 0xfffu;
    CHECK(got_add12 == ((rdata_rva + 0xc5u) & 0xfffu));
    /* Verify LDR preserved +0x40 (imm12 = 0x10) inline addend */
    uint32_t got_ldr12 = (w_ldr >> 10) & 0xfffu;
    CHECK(got_ldr12 == (((rdata_rva + 0x40u) & 0xfffu) >> 2));
    /* Verify ADRP targets page(rdata_rva + 0xc5) from page(text_rva) */
    uint32_t adrp_u = (((w_adrp >> 5) & 0x7ffffu) << 2) | ((w_adrp >> 29) & 3u);
    int32_t adrp_s = (adrp_u & 0x100000u) != 0u ? (int32_t)(adrp_u | 0xffe00000u) : (int32_t)adrp_u;
    CHECK((int64_t)adrp_s == ((int64_t)((rdata_rva + 0xc5u) & ~0xfffu) - (int64_t)(text_rva & ~0xfffu)) >> 12);
    /* Verify BL at +12 targeting main(+0)+0x10=+16 has delta = +4 bytes (imm26 = 1) */
    CHECK((w_bl & 0x03ffffffu) == 1u);

    free(eimg);
    (void)remove(obj_p);
    (void)remove(exe_p);
}

static void test_pe_weak_chkstk_override(ZeusTargetKind tgt, const char *tag) {
    char obj_main[128], obj_stub[128], exe_p[128];
    (void)snprintf(obj_main, sizeof(obj_main), "/tmp/test_pe_chk_main_%s.obj", tag);
    (void)snprintf(obj_stub, sizeof(obj_stub), "/tmp/test_pe_chk_stub_%s.obj", tag);
    (void)snprintf(exe_p, sizeof(exe_p), "/tmp/test_pe_chk_%s.exe", tag);

    /* Large 128 KiB frame triggers __chkstk call; weak no-op __chkstk stub mimics libzeus_rt.a.
     * pe_link MUST override the weak stub with its real native 4 KiB page-probing __chkstk. */
    const char *src_main =
        "static int big_frame(int x) {\n"
        "    volatile char buf[131072];\n"
        "    buf[0] = (char)x;\n"
        "    buf[65536] = (char)(x + 1);\n"
        "    buf[131071] = (char)(x + 2);\n"
        "    return (int)buf[0] + (int)buf[65536] + (int)buf[131071];\n"
        "}\n"
        "int main(void) { return big_frame(3); }\n";
    const char *src_stub =
        "__attribute__((weak)) void __chkstk(void) {}\n"
        "__attribute__((weak)) void __chkstk_ms(void) {}\n"
        "__attribute__((weak)) void ___chkstk_ms(void) {}\n";

    compile_to_obj(tgt, src_main, obj_main);
    compile_to_obj(tgt, src_stub, obj_stub);

    const char *inputs[2] = { obj_main, obj_stub };
    ZeusContext *lctx = zeus_new();
    CHECK(lctx != NULL);
    CHECK(zeus_set_target(lctx, tgt) == ZEUS_OK);
    CHECK(zeus_link_output(lctx, exe_p, inputs, 2u, NULL, 0u, ZEUS_LINK_NONE) == ZEUS_OK);
    zeus_free(lctx);

    size_t elen = 0u;
    uint8_t *eimg = read_all(exe_p, &elen);
    CHECK(eimg != NULL && elen >= 1024u);
    uint32_t pe_off = rd32(eimg + 60);
    uint16_t opt_sz = rd16(eimg + pe_off + 20);
    uint32_t sec0 = pe_off + 24u + (uint32_t)opt_sz;
    uint32_t text_vsz = rd32(eimg + sec0 + 8);
    uint32_t text_raw = rd32(eimg + sec0 + 20);
    CHECK(text_raw + text_vsz <= elen);

    if (tgt == ZEUS_TARGET_ARM64_WINDOWS) {
        /* Scan .text for our synthesized ARM64 probe sequence: sub x16, sp, x16, uxtx (0xcb3063f0)
         * followed by sub x17, x17, #4096 (0xd1400631) and ldr xzr, [x17] (0xf940023f). */
        bool found_probe = false;
        for (uint32_t off = 0u; off + 32u <= text_vsz; off += 4u) {
            if (rd32(eimg + text_raw + off) == 0xcb3063f0u &&
                rd32(eimg + text_raw + off + 20u) == 0xf940023fu) {
                found_probe = true;
                break;
            }
        }
        CHECK(found_probe);
        /* Also ensure every `mov x15, #0x200x; bl <target>` reaches the real probe, not a lone `ret` */
        bool found_chk_call = false;
        for (uint32_t off = 0u; off + 8u <= text_vsz; off += 4u) {
            uint32_t w0 = rd32(eimg + text_raw + off);
            uint32_t w1 = rd32(eimg + text_raw + off + 4u);
            if ((w0 & 0xffe0001fu) == 0xd280000fu && (w1 & 0xfc000000u) == 0x94000000u) {
                int32_t imm26 = (int32_t)(w1 & 0x03ffffffu);
                if ((imm26 & 0x02000000) != 0) { imm26 |= (int32_t)0xfc000000u; }
                int64_t tgt_off = (int64_t)(off + 4u) + (int64_t)imm26 * 4;
                CHECK(tgt_off >= 0 && (uint64_t)tgt_off + 8u <= (uint64_t)text_vsz);
                uint32_t target_w0 = rd32(eimg + text_raw + (uint32_t)tgt_off);
                uint32_t target_w1 = rd32(eimg + text_raw + (uint32_t)tgt_off + 4u);
                CHECK(target_w0 != 0xd65f03c0u); /* must NOT be weak stub `ret`! */
                CHECK(target_w1 == 0xcb3063f0u); /* sub x16, sp, x16, uxtx */
                found_chk_call = true;
            }
        }
        CHECK(found_chk_call);
    } else {
        /* x86_64: verify synthesized Win64 probe bytes (`sub rcx, 0x1000; test [rcx], rcx`) exist */
        static const uint8_t needle[10] = {
            0x48u, 0x81u, 0xe9u, 0x00u, 0x10u, 0x00u, 0x00u, 0x48u, 0x85u, 0x09u
        };
        bool found_probe = false;
        for (uint32_t off = 0u; off + sizeof(needle) <= text_vsz; off++) {
            if (memcmp(eimg + text_raw + off, needle, sizeof(needle)) == 0) {
                found_probe = true;
                break;
            }
        }
        CHECK(found_probe);
    }

    free(eimg);
    (void)remove(obj_main);
    (void)remove(obj_stub);
    (void)remove(exe_p);
}

int main(void) {
    test_pe_exe(ZEUS_TARGET_ARM64_WINDOWS, 0xaa64u, "arm64");
    test_pe_exe(ZEUS_TARGET_X86_64_WINDOWS, 0x8664u, "x86_64");
    test_pe_dll_and_implib(ZEUS_TARGET_ARM64_WINDOWS, 0xaa64u, "arm64");
    test_pe_dll_and_implib(ZEUS_TARGET_X86_64_WINDOWS, 0x8664u, "x86_64");
    test_pe_full_helpers_and_tls(ZEUS_TARGET_ARM64_WINDOWS, 0xaa64u, "arm64");
    test_pe_full_helpers_and_tls(ZEUS_TARGET_X86_64_WINDOWS, 0x8664u, "x86_64");
    test_pe_weak_chkstk_override(ZEUS_TARGET_ARM64_WINDOWS, "arm64");
    test_pe_weak_chkstk_override(ZEUS_TARGET_X86_64_WINDOWS, "x86_64");
    test_pe_arm64_inline_addends();
    test_pe_corrupt_input();
    printf("test_pe_link: ARM64 & x86_64 PE32+ EXE/DLL/.lib + export scanner + UCRT helpers + TLS + weak __chkstk override + inline addends + ar + --gc-sections PASSED!\n");
    return 0;
}
