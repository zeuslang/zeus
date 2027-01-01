#include "zeus.h"
#include "link/elf_link.h"
#include "link/ld_script.h"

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

static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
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

static void test_elf_pie_and_shared(ZeusTargetKind tgt, uint16_t expect_em, const char *tag) {
    char obj1[128], obj2[128], obj_dead[128], exe_p[128], so_p[128];
    (void)snprintf(obj1, sizeof(obj1), "/tmp/test_elf_%s_1.o", tag);
    (void)snprintf(obj2, sizeof(obj2), "/tmp/test_elf_%s_2.o", tag);
    (void)snprintf(obj_dead, sizeof(obj_dead), "/tmp/test_elf_%s_dead.o", tag);
    (void)snprintf(exe_p, sizeof(exe_p), "/tmp/test_elf_%s.pie", tag);
    (void)snprintf(so_p, sizeof(so_p), "/tmp/test_elf_%s.so", tag);

    const char *src1 =
        "extern int printf(const char *fmt, ...);\n"
        "extern int helper(int x);\n"
        "__attribute__((weak)) int overridable(void) { return 1; }\n"
        "int (*g_fn)(int) = helper;\n"
        "int main(void) { printf(\"%d %d\\n\", g_fn(10), overridable()); return 0; }\n";
    const char *src2 =
        "int helper(int x) { return x * 4 + 2; }\n"
        "int overridable(void) { return 99; }\n";
    const char *src_dead =
        "extern void nonexistent_sym(void);\n"
        "void unused_fn(void) { nonexistent_sym(); }\n";

    compile_to_obj(tgt, src1, obj1);
    compile_to_obj(tgt, src2, obj2);
    compile_to_obj(tgt, src_dead, obj_dead);

    /* Link PIE executable with --gc-sections (drops obj_dead!) */
    const char *inputs[3] = { obj1, obj2, obj_dead };
    const char *libs[1] = { "libm.so.6" };
    ZeusContext *lctx = zeus_new();
    CHECK(lctx != NULL);
    CHECK(zeus_set_target(lctx, tgt) == ZEUS_OK);
    CHECK(zeus_link_output(lctx, exe_p, inputs, 3u, libs, 1u, ZEUS_LINK_GC_SECTIONS) == ZEUS_OK);
    zeus_free(lctx);

    size_t len = 0u;
    uint8_t *img = read_all(exe_p, &len);
    CHECK(img != NULL && len >= 64u);
    CHECK(memcmp(img, "\x7f" "ELF", 4u) == 0);
    CHECK(img[4] == 2u && img[5] == 1u);
    CHECK(rd16(img + 16) == 3u); /* ET_DYN PIE */
    CHECK(rd16(img + 18) == expect_em);
    CHECK(rd16(img + 56) == 7u); /* 7 PHDRs: PHDR, INTERP, NOTE, 2xLOAD, DYNAMIC, GNU_STACK */
    CHECK(rd32(img + 24) != 0u); /* non-zero entry point _start */

    /* Campaign 17 M1: verify PT_NOTE (.note.ABI-tag) and _IO_stdin_used = 0x20001 in .dynsym/.rodata */
    {
        uint64_t phoff = rd64(img + 32);
        uint16_t phnum = rd16(img + 56);
        bool saw_pt_note = false;
        for (uint16_t i = 0u; i < phnum; i++) {
            const uint8_t *ph = img + phoff + (size_t)i * 56u;
            if (rd32(ph) == 4u /* PT_NOTE */) {
                uint64_t noff = rd64(ph + 8);
                uint64_t nsz = rd64(ph + 32);
                CHECK(nsz == 32u && noff + 32u <= len);
                CHECK(rd32(img + noff) == 4u && rd32(img + noff + 4) == 16u &&
                      rd32(img + noff + 8) == 1u && memcmp(img + noff + 12, "GNU\0", 4u) == 0 &&
                      rd32(img + noff + 16) == 0u);
                saw_pt_note = true;
            }
        }
        CHECK(saw_pt_note);

        uint64_t shoff = rd64(img + 40);
        uint16_t shnum = rd16(img + 60);
        uint16_t shstrndx = rd16(img + 62);
        uint64_t shstr_off = rd64(img + shoff + (size_t)shstrndx * 64u + 24u);
        uint64_t ds_off = 0u, ds_sz = 0u, str_off = 0u;
        bool saw_note_sec = false;
        for (uint16_t i = 0u; i < shnum; i++) {
            const uint8_t *sh = img + shoff + (size_t)i * 64u;
            const char *sn = (const char *)(img + shstr_off + rd32(sh));
            if (strcmp(sn, ".dynsym") == 0) { ds_off = rd64(sh + 24); ds_sz = rd64(sh + 32); }
            else if (strcmp(sn, ".dynstr") == 0) { str_off = rd64(sh + 24); }
            else if (strcmp(sn, ".note.ABI-tag") == 0 && rd32(sh + 4) == 7u /* SHT_NOTE */) {
                saw_note_sec = true;
            }
        }
        CHECK(saw_note_sec);
        bool saw_io_stdin = false;
        for (uint64_t p = 24u; p + 24u <= ds_sz; p += 24u) {
            const uint8_t *se = img + ds_off + p;
            const char *nm = (const char *)(img + str_off + rd32(se));
            if (strcmp(nm, "_IO_stdin_used") == 0) {
                uint64_t sval = rd64(se + 8u);
                uint64_t ssz = rd64(se + 16u);
                CHECK(ssz == 4u && sval + 4u <= len);
                CHECK(rd32(img + sval) == 0x00020001u);
                saw_io_stdin = true;
            }
        }
        CHECK(saw_io_stdin);
    }
    free(img);

    /* Link shared library .so */
    const char *so_in[1] = { obj2 };
    lctx = zeus_new();
    CHECK(lctx != NULL);
    CHECK(zeus_set_target(lctx, tgt) == ZEUS_OK);
    CHECK(zeus_link_output(lctx, so_p, so_in, 1u, NULL, 0u, ZEUS_LINK_SHARED) == ZEUS_OK);
    zeus_free(lctx);

    img = read_all(so_p, &len);
    CHECK(img != NULL && len >= 64u);
    CHECK(memcmp(img, "\x7f" "ELF", 4u) == 0);
    CHECK(rd16(img + 16) == 3u && rd16(img + 18) == expect_em);
    CHECK(rd16(img + 56) == 5u); /* no PT_INTERP for .so */
    free(img);

    (void)remove(obj1); (void)remove(obj2); (void)remove(obj_dead);
    (void)remove(exe_p); (void)remove(so_p);
}

static void test_elf_corrupt_input(void) {
    const char *bad = "/tmp/test_elf_bad.o";
    FILE *f = fopen(bad, "wb");
    CHECK(f != NULL);
    uint8_t junk[32];
    memset(junk, 0xaa, sizeof(junk));
    (void)fwrite(junk, 1u, sizeof(junk), f);
    fclose(f);

    const char *in[1] = { bad };
    ZeusContext *lctx = zeus_new();
    CHECK(lctx != NULL);
    CHECK(zeus_set_target(lctx, ZEUS_TARGET_ARM64_LINUX) == ZEUS_OK);
    CHECK(zeus_link_output(lctx, "/tmp/test_elf_bad.out", in, 1u, NULL, 0u, ZEUS_LINK_NONE) != ZEUS_OK);
    CHECK(zeus_error_count(lctx) > 0u);
    zeus_free(lctx);
    (void)remove(bad);
}

static void test_elf_shared_dynamic_tls(ZeusTargetKind tgt, bool is_x86_64, const char *tag) {
    char obj_p[128], so_p[128];
    (void)snprintf(obj_p, sizeof(obj_p), "/tmp/test_elf_tls_%s.o", tag);
    (void)snprintf(so_p, sizeof(so_p), "/tmp/test_elf_tls_%s.so", tag);

    const char *src =
        "_Thread_local int tls_init = 1234;\n"
        "_Thread_local long tls_zero;\n"
        "static _Thread_local int tls_priv = 77;\n"
        "int *tls_bump(int delta) {\n"
        "    static _Thread_local int block_cnt = 5;\n"
        "    tls_init += delta;\n"
        "    tls_zero += (long)delta;\n"
        "    tls_priv += delta;\n"
        "    block_cnt += tls_init + (int)tls_zero + tls_priv;\n"
        "    return &block_cnt;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    CHECK(ctx != NULL);
    CHECK(zeus_set_target(ctx, tgt) == ZEUS_OK);
    CHECK(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK);
    zeus_set_target_features(ctx, ZEUS_FEAT_PIC);
    CHECK(zeus_compile_string(ctx, "tls_so.c", src, strlen(src)) == ZEUS_OK);
    CHECK(zeus_emit_object_file(ctx, obj_p) == ZEUS_OK);
    zeus_free(ctx);

    const char *inputs[1] = { obj_p };
    ZeusContext *lctx = zeus_new();
    CHECK(lctx != NULL);
    CHECK(zeus_set_target(lctx, tgt) == ZEUS_OK);
    CHECK(zeus_link_output(lctx, so_p, inputs, 1u, NULL, 0u, ZEUS_LINK_SHARED) == ZEUS_OK);
    zeus_free(lctx);

    size_t len = 0u;
    uint8_t *img = read_all(so_p, &len);
    CHECK(img != NULL && len >= 64u);
    CHECK(memcmp(img, "\x7f" "ELF", 4u) == 0);
    CHECK(rd16(img + 16) == 3u); /* ET_DYN */

    /* Check PT_TLS program header */
    uint64_t phoff = rd64(img + 32);
    uint16_t phnum = rd16(img + 56);
    bool saw_pt_tls = false;
    for (uint16_t i = 0u; i < phnum; i++) {
        const uint8_t *ph = img + phoff + (size_t)i * 56u;
        uint32_t ptype = rd32(ph);
        if (ptype == 7u /* PT_TLS */) {
            saw_pt_tls = true;
            uint64_t p_filesz = rd64(ph + 32);
            uint64_t p_memsz = rd64(ph + 40);
            CHECK(p_filesz >= 12u); /* tls_init + tls_priv + block_cnt */
            CHECK(p_memsz > p_filesz); /* includes tls_zero in .tbss */
        }
    }
    CHECK(saw_pt_tls);

    /* Inspect .rela.dyn and .dynsym sections */
    uint64_t shoff = rd64(img + 40);
    uint16_t shnum = rd16(img + 60);
    uint16_t shstrndx = rd16(img + 62);
    const uint8_t *shstr_sh = img + shoff + (size_t)shstrndx * 64u;
    uint64_t shstr_off = rd64(shstr_sh + 24);

    uint64_t rela_off = 0u, rela_sz = 0u;
    uint64_t dsym_off = 0u, dsym_sz = 0u, dstr_off = 0u;
    uint64_t got_sz = 0u;
    for (uint16_t i = 0u; i < shnum; i++) {
        const uint8_t *sh = img + shoff + (size_t)i * 64u;
        const char *sn = (const char *)(img + shstr_off + rd32(sh));
        if (strcmp(sn, ".rela.dyn") == 0) { rela_off = rd64(sh + 24); rela_sz = rd64(sh + 32); }
        else if (strcmp(sn, ".dynsym") == 0) { dsym_off = rd64(sh + 24); dsym_sz = rd64(sh + 32); }
        else if (strcmp(sn, ".dynstr") == 0) { dstr_off = rd64(sh + 24); }
        else if (strcmp(sn, ".got") == 0) { got_sz = rd64(sh + 32); }
    }
    CHECK(rela_sz > 0u && got_sz >= 64u); /* at least 4 TLS vars x 16 bytes */

    uint32_t n_tlsdesc = 0u, n_dtpmod = 0u, n_dtpoff = 0u;
    bool is_rv64 = (tgt == ZEUS_TARGET_RISCV64_LINUX);
    for (uint64_t off = 0u; off < rela_sz; off += 24u) {
        uint64_t r_info = rd64(img + rela_off + off + 8u);
        uint32_t rtype = (uint32_t)(r_info & 0xffffffffu);
        if (is_rv64) {
            if (rtype == 7u /* R_RISCV_TLS_DTPMOD64 */) { n_dtpmod++; }
            if (rtype == 9u /* R_RISCV_TLS_DTPREL64 */) { n_dtpoff++; }
        } else if (!is_x86_64) {
            if (rtype == 1031u /* R_AARCH64_TLSDESC */) { n_tlsdesc++; }
        } else {
            if (rtype == 16u /* R_X86_64_DTPMOD64 */) { n_dtpmod++; }
            if (rtype == 17u /* R_X86_64_DTPOFF64 */) { n_dtpoff++; }
        }
    }
    if (is_rv64) {
        /* Exported globals (tls_init, tls_zero) emit DTPMOD64+DTPREL64;
         * local static _Thread_local (tls_priv, block_cnt) emit DTPMOD64 only with static (toff - 0x800) in GOT. */
        CHECK(n_dtpmod >= 4u && n_dtpoff == 2u);
    } else if (is_x86_64) {
        CHECK(n_dtpmod >= 4u && n_dtpoff >= 4u);
    } else {
        CHECK(n_tlsdesc >= 4u);
    }

    /* Verify STT_TLS exported symbols in .dynsym have PT_TLS offsets (< 4096), not vaddrs */
    bool saw_tls_init = false, saw_tls_zero = false;
    for (uint64_t off = 24u; off < dsym_sz; off += 24u) {
        const uint8_t *se = img + dsym_off + off;
        const char *sname = (const char *)(img + dstr_off + rd32(se));
        uint8_t stype = se[4] & 0xfu;
        uint64_t st_val = rd64(se + 8u);
        if (strcmp(sname, "tls_init") == 0) {
            CHECK(stype == 6u /* STT_TLS */);
            CHECK(st_val < 4096u);
            saw_tls_init = true;
        } else if (strcmp(sname, "tls_zero") == 0) {
            CHECK(stype == 6u /* STT_TLS */);
            CHECK(st_val < 4096u && st_val > 0u);
            saw_tls_zero = true;
        }
    }
    CHECK(saw_tls_init && saw_tls_zero);

    free(img);
    (void)remove(obj_p);
    (void)remove(so_p);
}

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu); p[1] = (uint8_t)((v >> 8) & 0xffu);
}
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu); p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu); p[3] = (uint8_t)((v >> 24) & 0xffu);
}
static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xffffffffu)); wr32(p + 4, (uint32_t)(v >> 32));
}

/* Build a minimal synthetic versioned .so exporting `ver_fn@MYLIB_1.0` with DT_SONAME,
 * SHT_GNU_VERSYM, and SHT_GNU_VERDEF so we can verify DT_VERNEED emission deterministically! */
static void write_synthetic_versioned_so(const char *path) {
    uint8_t img[4096];
    memset(img, 0, sizeof(img));
    /* ELF64 header */
    memcpy(img, "\x7f""ELF", 4u);
    img[4] = 2u; img[5] = 1u; img[6] = 1u;
    wr16(img + 16, 3u);   /* ET_DYN */
    wr16(img + 18, 183u); /* EM_AARCH64 */
    wr32(img + 20, 1u);
    wr64(img + 40, 1024u); /* e_shoff */
    wr16(img + 52, 64u);
    wr16(img + 58, 64u);   /* e_shentsize */
    wr16(img + 60, 6u);    /* e_shnum: 0=NULL, 1=.dynstr, 2=.dynsym, 3=.gnu.version, 4=.gnu.version_d, 5=.dynamic */

    /* .dynstr at 128: "\0libver.so.1\0MYLIB_1.0\0ver_fn\0" */
    uint8_t *dstr = img + 128;
    size_t off = 1u;
    uint32_t o_soname = (uint32_t)off; memcpy(dstr + off, "libver.so.1", 12u); off += 12u;
    uint32_t o_vname  = (uint32_t)off; memcpy(dstr + off, "MYLIB_1.0", 10u); off += 10u;
    uint32_t o_sym    = (uint32_t)off; memcpy(dstr + off, "ver_fn", 7u); off += 7u;
    size_t dstr_sz = off;

    /* .dynsym at 256: 2 entries (NULL + ver_fn defined GLOBAL FUNC) */
    uint8_t *dsym = img + 256 + 24;
    wr32(dsym + 0, o_sym);
    dsym[4] = (1u << 4) | 2u; /* STB_GLOBAL | STT_FUNC */
    wr16(dsym + 6, 1u);       /* defined (shndx != 0) */
    wr64(dsym + 8, 0x1000u);

    /* .gnu.version at 320: [0, 2] */
    wr16(img + 320, 0u);
    wr16(img + 322, 2u);

    /* .gnu.version_d at 384: Elf64_Verdef (20 bytes) + Elf64_Verdaux (8 bytes) */
    uint8_t *vd = img + 384;
    wr16(vd + 0, 1u);         /* vd_version */
    wr16(vd + 2, 0u);         /* vd_flags */
    wr16(vd + 4, 2u);         /* vd_ndx = 2 */
    wr16(vd + 6, 1u);         /* vd_cnt = 1 */
    wr32(vd + 8, 0x1234567u); /* vd_hash */
    wr32(vd + 12, 20u);       /* vd_aux */
    wr32(vd + 16, 0u);        /* vd_next */
    wr32(vd + 20, o_vname);   /* vda_name */
    wr32(vd + 24, 0u);        /* vda_next */

    /* .dynamic at 448: DT_SONAME + DT_NULL */
    uint8_t *dyn = img + 448;
    wr64(dyn + 0, 14u);       /* DT_SONAME */
    wr64(dyn + 8, o_soname);
    wr64(dyn + 16, 0u);       /* DT_NULL */

    /* Section headers at 1024 */
    uint8_t *sh = img + 1024;
    /* 1: .dynstr (SHT_STRTAB = 3) */
    wr32(sh + 64 * 1 + 4, 3u);  wr64(sh + 64 * 1 + 24, 128u); wr64(sh + 64 * 1 + 32, dstr_sz);
    /* 2: .dynsym (SHT_DYNSYM = 11, link=1, entsize=24) */
    wr32(sh + 64 * 2 + 4, 11u); wr64(sh + 64 * 2 + 24, 256u); wr64(sh + 64 * 2 + 32, 48u);
    wr32(sh + 64 * 2 + 40, 1u); wr64(sh + 64 * 2 + 56, 24u);
    /* 3: .gnu.version (SHT_GNU_VERSYM = 0x6fffffff, link=2) */
    wr32(sh + 64 * 3 + 4, 0x6fffffffu); wr64(sh + 64 * 3 + 24, 320u); wr64(sh + 64 * 3 + 32, 4u);
    wr32(sh + 64 * 3 + 40, 2u);
    /* 4: .gnu.version_d (SHT_GNU_VERDEF = 0x6ffffffdu, link=1) */
    wr32(sh + 64 * 4 + 4, 0x6ffffffdu); wr64(sh + 64 * 4 + 24, 384u); wr64(sh + 64 * 4 + 32, 28u);
    wr32(sh + 64 * 4 + 40, 1u);
    /* 5: .dynamic (SHT_DYNAMIC = 6, link=1) */
    wr32(sh + 64 * 5 + 4, 6u);  wr64(sh + 64 * 5 + 24, 448u); wr64(sh + 64 * 5 + 32, 32u);
    wr32(sh + 64 * 5 + 40, 1u);

    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL);
    CHECK(fwrite(img, 1u, 1024u + 6u * 64u, fp) == 1024u + 6u * 64u);
    fclose(fp);
}

static void test_elf_verneed_ifunc_and_ar(void) {
    const char *so_p = "/tmp/test_elf_syn_ver.so";
    const char *obj_p = "/tmp/test_elf_ver_use.o";
    const char *obj_helper = "/tmp/test_elf_ar_h.o";
    const char *ar_p = "/tmp/test_elf_ar_h.a";
    const char *exe_p = "/tmp/test_elf_ver_use.pie";
    const char *ifunc_obj = "/tmp/test_elf_ifunc.o";
    const char *ifunc_exe = "/tmp/test_elf_ifunc.pie";

    write_synthetic_versioned_so(so_p);
    compile_to_obj(ZEUS_TARGET_ARM64_LINUX,
                   "extern int ver_fn(int x);\nextern int ar_h(int x);\n"
                   "int main(void) { return ver_fn(ar_h(3)); }\n",
                   obj_p);
    compile_to_obj(ZEUS_TARGET_ARM64_LINUX,
                   "int ar_h(int x) { return x + 7; }\n",
                   obj_helper);

    /* Pack helper into GNU static archive via zeus_create_archive */
    ZeusContext *actx = zeus_new();
    CHECK(actx != NULL);
    CHECK(zeus_set_target(actx, ZEUS_TARGET_ARM64_LINUX) == ZEUS_OK);
    const char *ar_mems[1] = { obj_helper };
    CHECK(zeus_create_archive(actx, ar_p, ar_mems, 1u) == ZEUS_OK);
    const char *in_paths[3] = { obj_p, ar_p, so_p };
    CHECK(zeus_link_output(actx, exe_p, in_paths, 3u, NULL, 0u, ZEUS_LINK_NONE) == ZEUS_OK);
    zeus_free(actx);

    size_t len = 0u;
    uint8_t *img = read_all(exe_p, &len);
    CHECK(img != NULL && len >= 64u);
    uint64_t shoff = rd64(img + 40);
    uint16_t shnum = rd16(img + 60);
    uint16_t shstrndx = rd16(img + 62);
    uint64_t shstr_off = rd64(img + shoff + (size_t)shstrndx * 64u + 24u);
    bool saw_versym = false, saw_verneed = false, saw_dt_verneed = false;
    uint64_t dyn_off = 0u, dyn_sz = 0u;
    for (uint16_t i = 0u; i < shnum; i++) {
        const uint8_t *sh = img + shoff + (size_t)i * 64u;
        const char *sn = (const char *)(img + shstr_off + rd32(sh));
        if (strcmp(sn, ".gnu.version") == 0) { saw_versym = true; CHECK(rd32(sh + 4) == 0x6fffffffu); }
        else if (strcmp(sn, ".gnu.version_r") == 0) { saw_verneed = true; CHECK(rd32(sh + 4) == 0x6ffffffeu); }
        else if (strcmp(sn, ".dynamic") == 0) { dyn_off = rd64(sh + 24); dyn_sz = rd64(sh + 32); }
    }
    CHECK(saw_versym && saw_verneed && dyn_sz > 0u);
    for (uint64_t off = 0u; off + 16u <= dyn_sz; off += 16u) {
        uint64_t tag = rd64(img + dyn_off + off);
        if (tag == 0x6ffffffeu /* DT_VERNEED */) { saw_dt_verneed = true; }
    }
    CHECK(saw_dt_verneed);
    free(img);

    /* Test STT_GNU_IFUNC -> R_AARCH64_IRELATIVE (1032) emission (2 TUs so -O2 doesn't inline!) */
    const char *ifunc_main = "/tmp/test_elf_ifunc_main.o";
    compile_to_obj(ZEUS_TARGET_ARM64_LINUX,
                   "int my_ifunc(void) { return 42; }\n",
                   ifunc_obj);
    compile_to_obj(ZEUS_TARGET_ARM64_LINUX,
                   "extern int my_ifunc(void);\n"
                   "int main(void) { return my_ifunc(); }\n",
                   ifunc_main);
    /* Flip my_ifunc's st_info type from STT_FUNC(2) to STT_GNU_IFUNC(10) inside ifunc_obj */
    size_t olen = 0u;
    uint8_t *obuf = read_all(ifunc_obj, &olen);
    CHECK(obuf != NULL);
    uint64_t oshoff = rd64(obuf + 40);
    uint16_t oshnum = rd16(obuf + 60);
    bool patched_ifunc = false;
    for (uint16_t i = 0u; i < oshnum; i++) {
        uint8_t *sh = obuf + oshoff + (size_t)i * 64u;
        if (rd32(sh + 4) == 2u /* SHT_SYMTAB */) {
            uint64_t soff = rd64(sh + 24), ssz = rd64(sh + 32);
            uint32_t slink = rd32(sh + 40);
            uint64_t stroff = rd64(obuf + oshoff + (size_t)slink * 64u + 24u);
            for (uint64_t p = 24u; p + 24u <= ssz; p += 24u) {
                const char *sn = (const char *)(obuf + stroff + rd32(obuf + soff + p));
                if (strcmp(sn, "my_ifunc") == 0) {
                    obuf[soff + p + 4u] = (uint8_t)((obuf[soff + p + 4u] & 0xf0u) | 10u);
                    patched_ifunc = true;
                }
            }
        }
    }
    CHECK(patched_ifunc);
    FILE *ofp = fopen(ifunc_obj, "wb");
    CHECK(ofp != NULL && fwrite(obuf, 1u, olen, ofp) == olen);
    fclose(ofp);
    free(obuf);

    ZeusContext *ictx = zeus_new();
    CHECK(ictx != NULL);
    CHECK(zeus_set_target(ictx, ZEUS_TARGET_ARM64_LINUX) == ZEUS_OK);
    const char *if_in[2] = { ifunc_obj, ifunc_main };
    CHECK(zeus_link_output(ictx, ifunc_exe, if_in, 2u, NULL, 0u, ZEUS_LINK_NONE) == ZEUS_OK);
    zeus_free(ictx);
    (void)remove(ifunc_main);

    img = read_all(ifunc_exe, &len);
    CHECK(img != NULL);
    shoff = rd64(img + 40); shnum = rd16(img + 60); shstrndx = rd16(img + 62);
    shstr_off = rd64(img + shoff + (size_t)shstrndx * 64u + 24u);
    bool saw_irel = false;
    for (uint16_t i = 0u; i < shnum; i++) {
        const uint8_t *sh = img + shoff + (size_t)i * 64u;
        const char *sn = (const char *)(img + shstr_off + rd32(sh));
        if (strcmp(sn, ".rela.dyn") == 0) {
            uint64_t roff = rd64(sh + 24), rsz = rd64(sh + 32);
            for (uint64_t p = 0u; p + 24u <= rsz; p += 24u) {
                uint32_t rt = (uint32_t)(rd64(img + roff + p + 8u) & 0xffffffffu);
                if (rt == 1032u /* R_AARCH64_IRELATIVE */) { saw_irel = true; }
            }
        }
    }
    CHECK(saw_irel);
    free(img);

    (void)remove(so_p); (void)remove(obj_p); (void)remove(obj_helper);
    (void)remove(ar_p); (void)remove(exe_p); (void)remove(ifunc_obj); (void)remove(ifunc_exe);
}

static void test_elf_linker_script(void) {
    const char *dir = "/tmp";
    char so_p[128], obj_a[128], ar_p[128], script_p[128], main_o[128], exe_p[128];
    snprintf(so_p, sizeof(so_p), "%s/zeus_ldscript_lib.so", dir);
    snprintf(obj_a, sizeof(obj_a), "%s/zeus_ldscript_nonshared.o", dir);
    snprintf(ar_p, sizeof(ar_p), "%s/zeus_ldscript_nonshared.a", dir);
    snprintf(script_p, sizeof(script_p), "%s/zeus_ldscript_stub.so", dir);
    snprintf(main_o, sizeof(main_o), "%s/zeus_ldscript_main.o", dir);
    snprintf(exe_p, sizeof(exe_p), "%s/zeus_ldscript_exe", dir);

    /* Build a real .so and a static .a, then wrap both in a GNU ld GROUP()/AS_NEEDED() script */
    char so_src_o[128];
    snprintf(so_src_o, sizeof(so_src_o), "%s/zeus_ldscript_so_src.o", dir);
    compile_to_obj(ZEUS_TARGET_ARM64_LINUX, "int dyn_fn(int x) { return x + 10; }\n", so_src_o);
    ZeusContext *sctx = zeus_new();
    CHECK(sctx != NULL);
    CHECK(zeus_set_target(sctx, ZEUS_TARGET_ARM64_LINUX) == ZEUS_OK);
    CHECK(zeus_set_install_name(sctx, "libscripted.so.6") == ZEUS_OK);
    const char *so_in[1] = { so_src_o };
    CHECK(zeus_link_output(sctx, so_p, so_in, 1u, NULL, 0u, ZEUS_LINK_SHARED) == ZEUS_OK);
    zeus_free(sctx);
    (void)remove(so_src_o);

    compile_to_obj(ZEUS_TARGET_ARM64_LINUX, "int nonshared_fn(int x) { return x * 3; }\n", obj_a);
    ZeusContext *actx = zeus_new();
    CHECK(actx != NULL);
    CHECK(zeus_set_target(actx, ZEUS_TARGET_ARM64_LINUX) == ZEUS_OK);
    const char *ar_mems[1] = { obj_a };
    CHECK(zeus_create_archive(actx, ar_p, ar_mems, 1u) == ZEUS_OK);
    zeus_free(actx);

    FILE *sfp = fopen(script_p, "wb");
    CHECK(sfp != NULL);
    fprintf(sfp,
            "/* GNU ld script\n   Test GROUP + AS_NEEDED + INPUT */\n"
            "OUTPUT_FORMAT(elf64-littleaarch64)\n"
            "GROUP ( \"%s\" %s AS_NEEDED ( %s ) )\n",
            so_p, ar_p, so_p);
    fclose(sfp);

    compile_to_obj(ZEUS_TARGET_ARM64_LINUX,
                   "extern int dyn_fn(int);\n"
                   "extern int nonshared_fn(int);\n"
                   "int main(void) { return dyn_fn(1) + nonshared_fn(2); }\n",
                   main_o);

    ZeusContext *lctx = zeus_new();
    CHECK(lctx != NULL);
    CHECK(zeus_set_target(lctx, ZEUS_TARGET_ARM64_LINUX) == ZEUS_OK);
    const char *in_paths[2] = { main_o, script_p };
    CHECK(zeus_link_output(lctx, exe_p, in_paths, 2u, NULL, 0u, ZEUS_LINK_NONE) == ZEUS_OK);
    zeus_free(lctx);

    size_t elen = 0u;
    uint8_t *ebuf = read_all(exe_p, &elen);
    CHECK(ebuf != NULL && elen > 64u);
    CHECK(memcmp(ebuf, "\x7f" "ELF", 4u) == 0);
    /* Verify DT_NEEDED picked up zeus_ldscript_lib.so from inside GROUP(...) */
    bool found_soname = false;
    for (size_t i = 0u; i + 19u <= elen; i++) {
        if (memcmp(ebuf + i, "zeus_ldscript_lib.so", 20u) == 0) { found_soname = true; break; }
    }
    CHECK(found_soname);
    free(ebuf);

    (void)remove(so_p); (void)remove(obj_a); (void)remove(ar_p);
    (void)remove(script_p); (void)remove(main_o); (void)remove(exe_p);
}

static void test_elf_abilist_sizes_and_ldscript_unit(void) {
    /* 1. Direct unit test of ZeusLdScript parser (GROUP, INPUT, AS_NEEDED, SEARCH_DIR, -l, -l:) */
    const char *raw_script =
        "/* GNU ld script comment */\n"
        "# hash comment\n"
        "OUTPUT_FORMAT(elf64-littleaarch64)\n"
        "SEARCH_DIR(\"/usr/local/lib\")\n"
        "GROUP ( /lib/libc.so.6 AS_NEEDED ( -lm -l:libcustom.so.2 ) )\n"
        "INPUT ( \"/opt/foo.a\" )\n";
    ZeusLdScript sc;
    CHECK(zeus_ld_script_is_ascii((const uint8_t *)raw_script, strlen(raw_script)));
    CHECK(zeus_ld_script_parse((const uint8_t *)raw_script, strlen(raw_script), &sc));
    CHECK(sc.output_format != NULL && strcmp(sc.output_format, "elf64-littleaarch64") == 0);
    CHECK(sc.search_dir_count == 1u && strcmp(sc.search_dirs[0], "/usr/local/lib") == 0);
    CHECK(sc.entry_count == 4u);
    CHECK(strcmp(sc.entries[0].path, "/lib/libc.so.6") == 0 && !sc.entries[0].as_needed && sc.entries[0].from_group);
    CHECK(strcmp(sc.entries[1].path, "m") == 0 && sc.entries[1].is_lib && !sc.entries[1].is_exact && sc.entries[1].as_needed);
    CHECK(strcmp(sc.entries[2].path, "libcustom.so.2") == 0 && sc.entries[2].is_lib && sc.entries[2].is_exact && sc.entries[2].as_needed);
    CHECK(strcmp(sc.entries[3].path, "/opt/foo.a") == 0 && !sc.entries[3].as_needed && !sc.entries[3].from_group);
    zeus_ld_script_free(&sc);

    /* 2. Exact object symbol size (<VER> <SYM> D <SIZE>) in .abilist -> synthesized .so .dynsym */
    const char *abi_p = "/tmp/zeus_test_sized.abilist";
    const char *so_p  = "/tmp/zeus_test_sized.so";
    FILE *fp = fopen(abi_p, "wb");
    CHECK(fp != NULL);
    fprintf(fp,
            "# soname: libsized.so.1\n"
            "GLIBC_2.17 __libc_start_main F\n"
            "GLIBC_2.17 big_global D 160\n"
            "GLIBC_2.17 hex_global D 0x48\n"
            "GLIBC_2.17 default_global D\n");
    fclose(fp);

    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    CHECK(zeus_elf_synthesize_stub_so(abi_p, so_p, false, false, 2u, 28u, &diags));

    size_t len = 0u;
    uint8_t *buf = read_all(so_p, &len);
    CHECK(buf != NULL && len > 64u);
    uint64_t shoff = rd64(buf + 40);
    uint16_t shnum = rd16(buf + 60);
    uint64_t ds_off = 0u, ds_sz = 0u, str_off = 0u;
    for (uint16_t i = 0u; i < shnum; i++) {
        const uint8_t *sh = buf + shoff + (size_t)i * 64u;
        uint32_t st = rd32(sh + 4);
        if (st == 11u /* SHT_DYNSYM */) { ds_off = rd64(sh + 24); ds_sz = rd64(sh + 32); }
        else if (st == 3u && str_off == 0u) { str_off = rd64(sh + 24); }
    }
    uint64_t sz_big = 0u, sz_hex = 0u, sz_def = 0u;
    for (uint64_t p = 24u; p + 24u <= ds_sz; p += 24u) {
        const uint8_t *se = buf + ds_off + p;
        const char *nm = (const char *)(buf + str_off + rd32(se));
        uint64_t sz = rd64(se + 16u);
        if (strcmp(nm, "big_global") == 0) { sz_big = sz; }
        else if (strcmp(nm, "hex_global") == 0) { sz_hex = sz; }
        else if (strcmp(nm, "default_global") == 0) { sz_def = sz; }
    }
    CHECK(sz_big == 160u);
    CHECK(sz_hex == 0x48u);
    CHECK(sz_def == 8u);
    free(buf);
    zeus_diag_free(&diags);
    zeus_arena_free(&arena);
    (void)remove(abi_p);
    (void)remove(so_p);
}

static uint32_t test_sysv_hash(const char *s) {
    uint32_t h = 0u;
    for (; *s != '\0'; s++) {
        h = (h << 4) + (uint8_t)*s;
        uint32_t g = h & 0xf0000000u;
        if (g != 0u) { h ^= g >> 24; }
        h &= ~g;
    }
    return h;
}

/* Build a minimal non-PIC ET_REL .o referencing `environ` via non-GOT PC-relative reloc
 * (R_AARCH64_ADR_PREL_PG_HI21 + R_AARCH64_LDST64_ABS_LO12_NC on ARM64;
 *  R_X86_64_PC32 on x86_64) so the linker MUST synthesize R_*_COPY + canonical __environ alias! */
static void write_synthetic_nopic_environ_obj(const char *path, bool is_x86_64) {
    uint8_t img[4096];
    memset(img, 0, sizeof(img));
    /* ELF64 header */
    memcpy(img, "\x7f""ELF", 4u);
    img[4] = 2u; img[5] = 1u; img[6] = 1u;
    wr16(img + 16, 1u); /* ET_REL */
    wr16(img + 18, is_x86_64 ? 62u : 183u);
    wr32(img + 20, 1u);
    wr64(img + 40, 1024u); /* e_shoff */
    wr16(img + 52, 64u);
    wr16(img + 58, 64u);
    wr16(img + 60, 6u); /* 0=NULL, 1=.text, 2=.rela.text, 3=.symtab, 4=.strtab, 5=.shstrtab */
    wr16(img + 62, 5u);

    /* 1. .text at 128 */
    size_t text_sz = 0u;
    if (!is_x86_64) {
        /* adrp x0, environ; ldr x0, [x0, :lo12:environ]; ret */
        wr32(img + 128 + 0, 0x90000000u);
        wr32(img + 128 + 4, 0xf9400000u);
        wr32(img + 128 + 8, 0xd65f03c0u);
        text_sz = 12u;
    } else {
        /* movq environ(%rip), %rax (48 8b 05 00 00 00 00); ret (c3) */
        img[128 + 0] = 0x48u; img[128 + 1] = 0x8bu; img[128 + 2] = 0x05u;
        img[128 + 7] = 0xc3u;
        text_sz = 8u;
    }

    /* 2. .rela.text at 256 (symbol index 2 = environ) */
    size_t rela_sz = 0u;
    if (!is_x86_64) {
        /* R_AARCH64_ADR_PREL_PG_HI21 (275) at +0, R_AARCH64_LDST64_ABS_LO12_NC (286) at +4 */
        wr64(img + 256 + 0,  0u);
        wr64(img + 256 + 8,  ((uint64_t)2u << 32) | 275u);
        wr64(img + 256 + 16, 0u);
        wr64(img + 256 + 24, 4u);
        wr64(img + 256 + 32, ((uint64_t)2u << 32) | 286u);
        wr64(img + 256 + 40, 0u);
        rela_sz = 48u;
    } else {
        /* R_X86_64_PC32 (2) at +3, addend = -4 */
        wr64(img + 256 + 0,  3u);
        wr64(img + 256 + 8,  ((uint64_t)2u << 32) | 2u);
        wr64(img + 256 + 16, (uint64_t)(int64_t)-4);
        rela_sz = 24u;
    }

    /* 4. .strtab at 512: "\0main\0environ\0" */
    size_t str_off = 1u;
    uint32_t o_main = (uint32_t)str_off; memcpy(img + 512 + str_off, "main", 5u); str_off += 5u;
    uint32_t o_env  = (uint32_t)str_off; memcpy(img + 512 + str_off, "environ", 8u); str_off += 8u;

    /* 3. .symtab at 384: 0=UNDEF, 1=main (GLOBAL FUNC .text+0), 2=environ (GLOBAL UNDEF) */
    uint8_t *sym1 = img + 384 + 24;
    wr32(sym1 + 0, o_main);
    sym1[4] = (1u << 4) | 2u; /* STB_GLOBAL | STT_FUNC */
    wr16(sym1 + 6, 1u);       /* .text */
    wr64(sym1 + 8, 0u);
    wr64(sym1 + 16, text_sz);

    uint8_t *sym2 = img + 384 + 48;
    wr32(sym2 + 0, o_env);
    sym2[4] = (1u << 4) | 0u; /* STB_GLOBAL | STT_NOTYPE */
    wr16(sym2 + 6, 0u);       /* SHN_UNDEF */

    /* 5. .shstrtab at 640 */
    size_t shs = 1u;
    uint32_t sh_text = (uint32_t)shs; memcpy(img + 640 + shs, ".text", 6u); shs += 6u;
    uint32_t sh_rela = (uint32_t)shs; memcpy(img + 640 + shs, ".rela.text", 11u); shs += 11u;
    uint32_t sh_symt = (uint32_t)shs; memcpy(img + 640 + shs, ".symtab", 8u); shs += 8u;
    uint32_t sh_strt = (uint32_t)shs; memcpy(img + 640 + shs, ".strtab", 8u); shs += 8u;
    uint32_t sh_shst = (uint32_t)shs; memcpy(img + 640 + shs, ".shstrtab", 10u); shs += 10u;

    /* Section headers at 1024 */
    uint8_t *sh = img + 1024;
    /* 1: .text */
    wr32(sh + 64 * 1 + 0, sh_text); wr32(sh + 64 * 1 + 4, 1u);
    wr64(sh + 64 * 1 + 8, 6u); /* SHF_ALLOC | SHF_EXECINSTR */
    wr64(sh + 64 * 1 + 24, 128u); wr64(sh + 64 * 1 + 32, text_sz); wr64(sh + 64 * 1 + 48, 16u);
    /* 2: .rela.text (SHT_RELA = 4, link=3, info=1) */
    wr32(sh + 64 * 2 + 0, sh_rela); wr32(sh + 64 * 2 + 4, 4u);
    wr64(sh + 64 * 2 + 24, 256u); wr64(sh + 64 * 2 + 32, rela_sz);
    wr32(sh + 64 * 2 + 40, 3u); wr32(sh + 64 * 2 + 44, 1u);
    wr64(sh + 64 * 2 + 48, 8u); wr64(sh + 64 * 2 + 56, 24u);
    /* 3: .symtab (SHT_SYMTAB = 2, link=4, info=1) */
    wr32(sh + 64 * 3 + 0, sh_symt); wr32(sh + 64 * 3 + 4, 2u);
    wr64(sh + 64 * 3 + 24, 384u); wr64(sh + 64 * 3 + 32, 72u);
    wr32(sh + 64 * 3 + 40, 4u); wr32(sh + 64 * 3 + 44, 1u);
    wr64(sh + 64 * 3 + 48, 8u); wr64(sh + 64 * 3 + 56, 24u);
    /* 4: .strtab (SHT_STRTAB = 3) */
    wr32(sh + 64 * 4 + 0, sh_strt); wr32(sh + 64 * 4 + 4, 3u);
    wr64(sh + 64 * 4 + 24, 512u); wr64(sh + 64 * 4 + 32, str_off); wr64(sh + 64 * 4 + 48, 1u);
    /* 5: .shstrtab (SHT_STRTAB = 3) */
    wr32(sh + 64 * 5 + 0, sh_shst); wr32(sh + 64 * 5 + 4, 3u);
    wr64(sh + 64 * 5 + 24, 640u); wr64(sh + 64 * 5 + 32, shs); wr64(sh + 64 * 5 + 48, 1u);

    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL);
    CHECK(fwrite(img, 1u, 1024u + 6u * 64u, fp) == 1024u + 6u * 64u);
    fclose(fp);
}

/* Campaign 19 M3 (BUG-05): verify R_AARCH64_COPY / R_X86_64_COPY canonical __environ alias */
static void test_elf_copy_reloc_environ_aliases_one(ZeusTargetKind tgt, bool is_x86_64,
                                                    uint32_t expect_copy_rt, const char *tag) {
    char abi_p[128], so_p[128], obj_p[128], exe_p[128];
    (void)snprintf(abi_p, sizeof(abi_p), "/tmp/zeus_c19_env_%s.abilist", tag);
    (void)snprintf(so_p,  sizeof(so_p),  "/tmp/zeus_c19_env_%s_libc.so.6", tag);
    (void)snprintf(obj_p, sizeof(obj_p), "/tmp/zeus_c19_env_%s.o", tag);
    (void)snprintf(exe_p, sizeof(exe_p), "/tmp/zeus_c19_env_%s.pie", tag);

    const char *ver = is_x86_64 ? "GLIBC_2.2.5" : "GLIBC_2.17";
    FILE *fp = fopen(abi_p, "wb");
    CHECK(fp != NULL);
    fprintf(fp,
            "# soname: libc.so.6\n"
            "%s __libc_start_main F\n"
            "%s __environ D 8\n"
            "%s environ D 8\n"
            "%s _environ D 8\n",
            ver, ver, ver, ver);
    fclose(fp);

    ZeusArena arena;
    zeus_arena_init(&arena, 4096u);
    ZeusDiagList diags;
    zeus_diag_init(&diags, &arena);
    CHECK(zeus_elf_synthesize_stub_so(abi_p, so_p, is_x86_64, false, 2u, 28u, &diags));

    write_synthetic_nopic_environ_obj(obj_p, is_x86_64);

    ZeusContext *lctx = zeus_new();
    CHECK(lctx != NULL);
    CHECK(zeus_set_target(lctx, tgt) == ZEUS_OK);
    const char *in_paths[1] = { obj_p };
    const char *extra_libs[1] = { so_p };
    CHECK(zeus_link_output(lctx, exe_p, in_paths, 1u, extra_libs, 1u, ZEUS_LINK_NONE) == ZEUS_OK);
    zeus_free(lctx);

    size_t len = 0u;
    uint8_t *img = read_all(exe_p, &len);
    CHECK(img != NULL && len >= 64u);
    uint64_t shoff = rd64(img + 40);
    uint16_t shnum = rd16(img + 60);
    uint16_t shstrndx = rd16(img + 62);
    uint64_t shstr_off = rd64(img + shoff + (size_t)shstrndx * 64u + 24u);

    uint64_t ds_off = 0u, ds_sz = 0u, str_off = 0u, rela_off = 0u, rela_sz = 0u;
    uint64_t vs_off = 0u, hash_off = 0u;
    uint16_t bss_shndx = 0u;
    for (uint16_t i = 0u; i < shnum; i++) {
        const uint8_t *sh = img + shoff + (size_t)i * 64u;
        const char *sn = (const char *)(img + shstr_off + rd32(sh));
        if (strcmp(sn, ".dynsym") == 0) { ds_off = rd64(sh + 24); ds_sz = rd64(sh + 32); }
        else if (strcmp(sn, ".dynstr") == 0) { str_off = rd64(sh + 24); }
        else if (strcmp(sn, ".rela.dyn") == 0) { rela_off = rd64(sh + 24); rela_sz = rd64(sh + 32); }
        else if (strcmp(sn, ".gnu.version") == 0) { vs_off = rd64(sh + 24); }
        else if (strcmp(sn, ".hash") == 0) { hash_off = rd64(sh + 24); }
        else if (strcmp(sn, ".bss") == 0) { bss_shndx = i; }
    }
    CHECK(ds_sz > 24u && rela_sz > 0u && vs_off != 0u && hash_off != 0u && bss_shndx != 0u);

    uint32_t idx_canon = 0u, idx_env = 0u, idx_uenv = 0u;
    uint64_t val_canon = 0u, val_env = 0u, val_uenv = 0u;
    uint32_t n_syms = (uint32_t)(ds_sz / 24u);
    for (uint32_t s = 1u; s < n_syms; s++) {
        const uint8_t *se = img + ds_off + (uint64_t)s * 24u;
        const char *nm = (const char *)(img + str_off + rd32(se));
        uint8_t bind = se[4] >> 4;
        uint8_t stype = se[4] & 0xfu;
        uint16_t shndx = rd16(se + 6u);
        uint64_t sval = rd64(se + 8u);
        uint64_t ssz = rd64(se + 16u);
        uint16_t vs = rd16(img + vs_off + (uint64_t)s * 2u);
        if (strcmp(nm, "__environ") == 0) {
            CHECK(bind == 1u /* STB_GLOBAL */ && stype == 1u /* STT_OBJECT */);
            CHECK(shndx == bss_shndx && ssz == 8u && vs >= 2u);
            idx_canon = s; val_canon = sval;
        } else if (strcmp(nm, "environ") == 0) {
            CHECK(bind == 2u /* STB_WEAK */ && stype == 1u /* STT_OBJECT */);
            CHECK(shndx == bss_shndx && ssz == 8u && vs >= 2u);
            idx_env = s; val_env = sval;
        } else if (strcmp(nm, "_environ") == 0) {
            CHECK(bind == 2u /* STB_WEAK */ && stype == 1u /* STT_OBJECT */);
            CHECK(shndx == bss_shndx && ssz == 8u && vs >= 2u);
            idx_uenv = s; val_uenv = sval;
        }
    }
    CHECK(idx_canon != 0u && idx_env != 0u && idx_uenv != 0u);
    CHECK(val_canon != 0u && val_canon == val_env && val_canon == val_uenv);

    /* Verify SysV .hash lookup finds __environ, environ, and _environ */
    uint32_t nb = rd32(img + hash_off);
    uint32_t nc = rd32(img + hash_off + 4u);
    const char *must_hash[3] = { "__environ", "environ", "_environ" };
    for (size_t hi = 0u; hi < 3u; hi++) {
        uint32_t b = test_sysv_hash(must_hash[hi]) % nb;
        uint32_t cur = rd32(img + hash_off + 8u + (uint64_t)b * 4u);
        bool found_h = false;
        for (uint32_t steps = 0u; cur != 0u && cur < nc && steps < nc; steps++) {
            const uint8_t *se = img + ds_off + (uint64_t)cur * 24u;
            const char *nm = (const char *)(img + str_off + rd32(se));
            if (strcmp(nm, must_hash[hi]) == 0) { found_h = true; break; }
            cur = rd32(img + hash_off + 8u + ((uint64_t)nb + (uint64_t)cur) * 4u);
        }
        CHECK(found_h);
    }

    /* Verify exactly one R_*_COPY relocation at val_canon referencing canonical __environ */
    uint32_t copy_cnt = 0u;
    for (uint64_t off = 0u; off + 24u <= rela_sz; off += 24u) {
        uint64_t roff = rd64(img + rela_off + off);
        uint64_t rinfo = rd64(img + rela_off + off + 8u);
        uint32_t rt = (uint32_t)(rinfo & 0xffffffffu);
        uint32_t rsym = (uint32_t)(rinfo >> 32);
        if (rt == expect_copy_rt) {
            CHECK(roff == val_canon && rsym == idx_canon);
            copy_cnt++;
        }
    }
    CHECK(copy_cnt == 1u);

    free(img);
    zeus_diag_free(&diags);
    zeus_arena_free(&arena);
    (void)remove(abi_p); (void)remove(so_p); (void)remove(obj_p); (void)remove(exe_p);
}

int main(void) {
    test_elf_pie_and_shared(ZEUS_TARGET_ARM64_LINUX, 183u, "arm64");
    test_elf_pie_and_shared(ZEUS_TARGET_X86_64_LINUX, 62u, "x86_64");
    test_elf_pie_and_shared(ZEUS_TARGET_RISCV64_LINUX, 243u, "riscv64");
    test_elf_shared_dynamic_tls(ZEUS_TARGET_ARM64_LINUX, false, "arm64");
    test_elf_shared_dynamic_tls(ZEUS_TARGET_X86_64_LINUX, true, "x86_64");
    test_elf_shared_dynamic_tls(ZEUS_TARGET_RISCV64_LINUX, false, "riscv64");
    test_elf_verneed_ifunc_and_ar();
    test_elf_linker_script();
    test_elf_abilist_sizes_and_ldscript_unit();
    test_elf_copy_reloc_environ_aliases_one(ZEUS_TARGET_ARM64_LINUX, false, 1024u, "arm64");
    test_elf_copy_reloc_environ_aliases_one(ZEUS_TARGET_X86_64_LINUX, true, 5u, "x86_64");
    test_elf_corrupt_input();
    printf("test_elf_link: ARM64, x86_64 & RISCV64 ELF64 PIE + .so + Dynamic TLS + DT_VERNEED + IFUNC + ar + GNU ld script + --gc-sections PASSED!\n");
    return 0;
}
