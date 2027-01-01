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

static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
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
        fprintf(stderr, "FAIL [test_elf]: %s\n", msg);
        exit(1);
    }
}

static void test_arm64_linux_elf_structure(ZeusOptLevel opt) {
    const char *src =
        "#if !defined(__linux__) || !defined(__aarch64__) || !defined(__ELF__)\n"
        "#error missing linux predefined macros\n"
        "#endif\n"
        "#ifdef __APPLE__\n"
        "#error unexpected __APPLE__ on arm64-linux\n"
        "#endif\n"
        "_Static_assert((char)-1 > 0, \"ARM64 Linux char must be unsigned\");\n"
        "_Static_assert(sizeof(__builtin_va_list) == 32, \"AAPCS64 va_list must be 32 bytes\");\n"
        "typedef __builtin_va_list va_list;\n"
        "extern int ext_fn(int a, int b);\n"
        "extern int ext_global;\n"
        "static int local_var = 42;\n"
        "int bss_arr[16];\n"
        "const char *msg_ptr = \"hello_arm64_linux\";\n"
        "int *data_reloc_ptr = &bss_arr[3];\n"
        "int tail_caller(int x, int y) { return ext_fn(x + 1, y + 2); }\n"
        "double va_sum(int n, ...) {\n"
        "    va_list ap, ap2;\n"
        "    __builtin_va_start(ap, n);\n"
        "    __builtin_va_copy(ap2, ap);\n"
        "    double acc = 0.0;\n"
        "    for (int i = 0; i < n; i++) {\n"
        "        acc += (double)__builtin_va_arg(ap, int);\n"
        "        acc += __builtin_va_arg(ap2, double);\n"
        "    }\n"
        "    __builtin_va_end(ap2);\n"
        "    __builtin_va_end(ap);\n"
        "    return acc;\n"
        "}\n"
        "int main(void) {\n"
        "    return tail_caller(local_var, ext_global) + (int)msg_ptr[0] + *data_reloc_ptr;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    assert_true(ctx != NULL, "zeus_new");
    assert_true(zeus_set_target(ctx, ZEUS_TARGET_ARM64_LINUX) == ZEUS_OK, "set target arm64-linux");
    assert_true(zeus_set_opt_level(ctx, opt) == ZEUS_OK, "set opt level");
    zeus_set_dump_flags(ctx, ZEUS_DUMP_NONE | ZEUS_VERIFY_IR);

    ZeusStatus st = zeus_compile_string(ctx, "test_linux.c", src, strlen(src));
    if (st != ZEUS_OK) {
        size_t n = zeus_diag_count(ctx);
        for (size_t i = 0u; i < n; i++) {
            const ZeusDiag *d = zeus_diag_get(ctx, i);
            fprintf(stderr, "diag: %s:%u:%u: %s\n",
                    d->loc.filename ? d->loc.filename : "?", d->loc.line, d->loc.col, d->message);
        }
    }
    assert_true(st == ZEUS_OK, "compile arm64-linux translation unit");

    const char *out_path = "/tmp/zeus_test_arm64_linux.o";
    assert_true(zeus_emit_object_file(ctx, out_path) == ZEUS_OK, "zeus_emit_object_file ELF");

    size_t len = 0u;
    uint8_t *buf = read_whole_file(out_path, &len);
    assert_true(buf != NULL && len >= 64u, "read emitted ELF file");

    /* Validate ELF64 header */
    assert_true(buf[0] == 0x7fu && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F', "ELF magic");
    assert_true(buf[4] == 2u, "ELFCLASS64");
    assert_true(buf[5] == 1u, "ELFDATA2LSB");
    assert_true(rd16(buf + 16) == 1u, "ET_REL");
    assert_true(rd16(buf + 18) == 183u, "EM_AARCH64");
    assert_true(rd16(buf + 52) == 64u, "e_ehsize == 64");
    assert_true(rd16(buf + 58) == 64u, "e_shentsize == 64");

    uint64_t shoff = rd64(buf + 40);
    uint16_t shnum = rd16(buf + 60);
    uint16_t shstrndx = rd16(buf + 62);
    assert_true(shnum >= 8u && shstrndx < shnum, "section count and shstrndx");
    assert_true(shoff + (uint64_t)shnum * 64u <= len, "section table in bounds");

    const uint8_t *shstr_hdr = buf + shoff + (size_t)shstrndx * 64u;
    uint64_t shstr_off = rd64(shstr_hdr + 24);
    uint64_t shstr_sz = rd64(shstr_hdr + 32);
    assert_true(shstr_off + shstr_sz <= len, "shstrtab in bounds");

    bool saw_text = false, saw_rodata = false, saw_data = false, saw_bss = false;
    bool saw_gnu_stack = false, saw_symtab = false, saw_rela_text = false, saw_rela_data = false;
    uint32_t symtab_idx = 0u, strtab_idx = 0u, rela_text_idx = 0u, rela_data_idx = 0u;

    for (uint16_t i = 0u; i < shnum; i++) {
        const uint8_t *sh = buf + shoff + (size_t)i * 64u;
        uint32_t name_off = rd32(sh + 0);
        uint32_t sh_type = rd32(sh + 4);
        uint64_t sh_flags = rd64(sh + 8);
        assert_true(name_off < shstr_sz, "section name in bounds");
        const char *sname = (const char *)(buf + shstr_off + name_off);
        if (strcmp(sname, ".text") == 0) { saw_text = true; }
        else if (strcmp(sname, ".rodata") == 0) { saw_rodata = true; }
        else if (strcmp(sname, ".data") == 0) { saw_data = true; }
        else if (strcmp(sname, ".bss") == 0) { saw_bss = true; }
        else if (strcmp(sname, ".note.GNU-stack") == 0) {
            saw_gnu_stack = true;
            assert_true(sh_flags == 0u, ".note.GNU-stack must be non-executable");
        } else if (strcmp(sname, ".symtab") == 0) {
            saw_symtab = true;
            symtab_idx = i;
            assert_true(sh_type == 2u, "SHT_SYMTAB");
        } else if (strcmp(sname, ".strtab") == 0) {
            strtab_idx = i;
            assert_true(sh_type == 3u, "SHT_STRTAB");
        } else if (strcmp(sname, ".rela.text") == 0) {
            saw_rela_text = true;
            rela_text_idx = i;
            assert_true(sh_type == 4u, "SHT_RELA");
        } else if (strcmp(sname, ".rela.data") == 0) {
            saw_rela_data = true;
            rela_data_idx = i;
            assert_true(sh_type == 4u, "SHT_RELA");
        }
    }

    assert_true(saw_text && saw_rodata && saw_data && saw_bss, "core ELF sections");
    assert_true(saw_gnu_stack && saw_symtab && saw_rela_text && saw_rela_data,
                "metadata and relocation sections");

    /* Validate strict ELF .symtab ordering: STN_UNDEF, all STB_LOCAL < sh_info <= all STB_GLOBAL */
    const uint8_t *sym_sh = buf + shoff + (size_t)symtab_idx * 64u;
    const uint8_t *str_sh = buf + shoff + (size_t)strtab_idx * 64u;
    uint64_t sym_off = rd64(sym_sh + 24);
    uint64_t sym_sz = rd64(sym_sh + 32);
    uint32_t first_global = rd32(sym_sh + 44);
    uint64_t str_off = rd64(str_sh + 24);
    uint64_t str_sz = rd64(str_sh + 32);
    uint32_t sym_cnt = (uint32_t)(sym_sz / 24u);
    assert_true(sym_cnt >= 6u && first_global >= 1u && first_global <= sym_cnt,
                "symtab count and sh_info");

    bool saw_main = false, saw_ext_fn = false, saw_ext_global = false, saw_local_var = false;
    for (uint32_t i = 1u; i < sym_cnt; i++) {
        const uint8_t *se = buf + sym_off + (size_t)i * 24u;
        uint32_t st_name = rd32(se + 0);
        uint8_t st_info = se[4];
        uint8_t bind = (uint8_t)(st_info >> 4);
        if (i < first_global) {
            assert_true(bind == 0u, "symbol before sh_info must be STB_LOCAL");
        } else {
            assert_true(bind == 1u, "symbol at/after sh_info must be STB_GLOBAL");
        }
        assert_true(st_name < str_sz, "st_name in bounds");
        const char *name = (const char *)(buf + str_off + st_name);
        if (strcmp(name, "main") == 0) { saw_main = true; }
        if (strcmp(name, "ext_fn") == 0) { saw_ext_fn = true; }
        if (strcmp(name, "ext_global") == 0) { saw_ext_global = true; }
        if (strcmp(name, "local_var") == 0) { saw_local_var = true; }
        assert_true(strcmp(name, "_main") != 0, "ELF must not prepend leading underscore");
    }
    assert_true(saw_main && saw_ext_fn && saw_ext_global && saw_local_var,
                "expected ELF symbols present");

    /* Validate .rela.text relocation kinds */
    const uint8_t *rt_sh = buf + shoff + (size_t)rela_text_idx * 64u;
    uint64_t rt_off = rd64(rt_sh + 24);
    uint64_t rt_sz = rd64(rt_sh + 32);
    uint32_t rt_cnt = (uint32_t)(rt_sz / 24u);
    bool saw_call26 = false, saw_jump26 = false, saw_adrp = false, saw_addlo = false;
    bool saw_got_pg = false, saw_got_lo = false;
    for (uint32_t i = 0u; i < rt_cnt; i++) {
        const uint8_t *re = buf + rt_off + (size_t)i * 24u;
        uint64_t r_info = rd64(re + 8);
        uint32_t r_sym = (uint32_t)(r_info >> 32);
        uint32_t r_type = (uint32_t)(r_info & 0xffffffffu);
        assert_true(r_sym < sym_cnt, ".rela.text r_sym in bounds");
        if (r_type == 283u) { saw_call26 = true; }
        if (r_type == 282u) { saw_jump26 = true; }
        if (r_type == 275u) { saw_adrp = true; }
        if (r_type == 277u) { saw_addlo = true; }
        if (r_type == 311u) { saw_got_pg = true; }
        if (r_type == 312u) { saw_got_lo = true; }
    }
    assert_true(saw_call26 || saw_jump26, "branch relocation emitted");
    assert_true(saw_adrp && saw_addlo, "local ADRP+ADD relocations emitted");
    assert_true(saw_got_pg && saw_got_lo, "external GOT relocations emitted");
    if (opt == ZEUS_OPT_O2) {
        assert_true(saw_jump26, "tail-call R_AARCH64_JUMP26 emitted at -O2");
    }

    /* Validate .rela.data has R_AARCH64_ABS64 with addend 12 for &bss_arr[3] */
    const uint8_t *rd_sh = buf + shoff + (size_t)rela_data_idx * 64u;
    uint64_t rd_off = rd64(rd_sh + 24);
    uint64_t rd_sz = rd64(rd_sh + 32);
    uint32_t rd_cnt = (uint32_t)(rd_sz / 24u);
    bool saw_abs64_addend12 = false;
    for (uint32_t i = 0u; i < rd_cnt; i++) {
        const uint8_t *re = buf + rd_off + (size_t)i * 24u;
        uint64_t r_info = rd64(re + 8);
        int64_t r_addend = (int64_t)rd64(re + 16);
        uint32_t r_type = (uint32_t)(r_info & 0xffffffffu);
        assert_true(r_type == 257u, ".rela.data uses R_AARCH64_ABS64");
        if (r_addend == 12) { saw_abs64_addend12 = true; }
    }
    assert_true(saw_abs64_addend12, "data pointer relocation preserves +12 byte addend");

    free(buf);
    zeus_free(ctx);
}

static void test_elf_dynamic_tls_relocs(ZeusTargetKind tgt, bool is_pic, bool is_x86_64) {
    const char *src =
        "_Thread_local int g_tdata = 42;\n"
        "_Thread_local int g_tbss;\n"
        "static _Thread_local long s_tls = 7;\n"
        "int *tls_addr_fn(void) {\n"
        "    static _Thread_local int block_tls = 100;\n"
        "    block_tls += g_tdata + g_tbss + (int)s_tls;\n"
        "    return &block_tls;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    assert_true(ctx != NULL, "zeus_new tls");
    assert_true(zeus_set_target(ctx, tgt) == ZEUS_OK, "set target tls");
    assert_true(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK, "set opt tls");
    if (is_pic) {
        zeus_set_target_features(ctx, ZEUS_FEAT_PIC);
    }
    zeus_set_dump_flags(ctx, ZEUS_VERIFY_IR);
    assert_true(zeus_compile_string(ctx, "tls_pic.c", src, strlen(src)) == ZEUS_OK,
                "compile tls unit");

    const char *out_path = "/tmp/zeus_test_elf_tls.o";
    assert_true(zeus_emit_object_file(ctx, out_path) == ZEUS_OK, "emit tls ELF");

    size_t len = 0u;
    uint8_t *buf = read_whole_file(out_path, &len);
    assert_true(buf != NULL && len >= 64u, "read tls ELF");
    uint64_t shoff = rd64(buf + 40);
    uint16_t shnum = rd16(buf + 60);
    uint16_t shstrndx = rd16(buf + 62);
    const uint8_t *shstr_sh = buf + shoff + (size_t)shstrndx * 64u;
    uint64_t shstr_off = rd64(shstr_sh + 24);

    uint32_t rela_text_idx = 0u, symtab_idx = 0u, strtab_idx = 0u;
    bool saw_tdata = false, saw_tbss = false;
    for (uint16_t i = 0u; i < shnum; i++) {
        const uint8_t *sh = buf + shoff + (size_t)i * 64u;
        const char *name = (const char *)(buf + shstr_off + rd32(sh));
        if (strcmp(name, ".rela.text") == 0) { rela_text_idx = i; }
        else if (strcmp(name, ".symtab") == 0) { symtab_idx = i; }
        else if (strcmp(name, ".strtab") == 0) { strtab_idx = i; }
        else if (strcmp(name, ".tdata") == 0) { saw_tdata = true; }
        else if (strcmp(name, ".tbss") == 0) { saw_tbss = true; }
    }
    assert_true(saw_tdata && saw_tbss && rela_text_idx != 0u && symtab_idx != 0u,
                "TLS sections and .rela.text present");

    const uint8_t *rt_sh = buf + shoff + (size_t)rela_text_idx * 64u;
    uint64_t rt_off = rd64(rt_sh + 24);
    uint32_t rt_cnt = (uint32_t)(rd64(rt_sh + 32) / 24u);

    bool saw_td_pg = false, saw_td_ld = false, saw_td_add = false, saw_td_call = false;
    bool saw_le_hi = false, saw_le_lo = false;
    bool saw_tlsgd = false, saw_tpoff = false, saw_tga_call = false;

    const uint8_t *sym_sh = buf + shoff + (size_t)symtab_idx * 64u;
    const uint8_t *str_sh = buf + shoff + (size_t)strtab_idx * 64u;
    uint64_t sym_off = rd64(sym_sh + 24);
    uint64_t str_off = rd64(str_sh + 24);

    for (uint32_t i = 0u; i < rt_cnt; i++) {
        const uint8_t *re = buf + rt_off + (size_t)i * 24u;
        uint64_t r_info = rd64(re + 8);
        uint32_t r_sym = (uint32_t)(r_info >> 32);
        uint32_t r_type = (uint32_t)(r_info & 0xffffffffu);
        if (!is_x86_64) {
            if (r_type == 562u) { saw_td_pg = true; }
            if (r_type == 563u) { saw_td_ld = true; }
            if (r_type == 564u) { saw_td_add = true; }
            if (r_type == 569u) { saw_td_call = true; }
            if (r_type == 549u) { saw_le_hi = true; }
            if (r_type == 551u) { saw_le_lo = true; }
        } else {
            if (r_type == 19u) { saw_tlsgd = true; }
            if (r_type == 23u) { saw_tpoff = true; }
            if (r_type == 4u) {
                const uint8_t *se = buf + sym_off + (size_t)r_sym * 24u;
                const char *sname = (const char *)(buf + str_off + rd32(se));
                if (strcmp(sname, "__tls_get_addr") == 0) { saw_tga_call = true; }
            }
        }
    }

    if (!is_x86_64 && is_pic) {
        assert_true(saw_td_pg && saw_td_ld && saw_td_add && saw_td_call,
                    "ARM64 PIC emits all 4 R_AARCH64_TLSDESC_* relocations");
        assert_true(!saw_le_hi && !saw_le_lo, "ARM64 PIC must not emit TLSLE");
    } else if (!is_x86_64 && !is_pic) {
        assert_true(saw_le_hi && saw_le_lo, "ARM64 non-PIC keeps fast TLSLE");
        assert_true(!saw_td_pg, "ARM64 non-PIC does not emit TLSDESC");
    } else if (is_x86_64 && is_pic) {
        assert_true(saw_tlsgd && saw_tga_call, "x86_64 PIC emits R_X86_64_TLSGD + __tls_get_addr");
        assert_true(!saw_tpoff, "x86_64 PIC must not emit TPOFF32");
    } else {
        assert_true(saw_tpoff && !saw_tlsgd, "x86_64 non-PIC keeps fast TPOFF32");
    }

    free(buf);
    (void)remove(out_path);
    zeus_free(ctx);
}

static void test_riscv64_linux_elf_structure(ZeusOptLevel opt) {
    const char *src =
        "#if !defined(__linux__) || !defined(__riscv) || !defined(__ELF__)\n"
        "#error missing riscv64 predefined macros\n"
        "#endif\n"
        "#if __riscv_xlen != 64 || __riscv_flen != 64 || !defined(__riscv_float_abi_double)\n"
        "#error missing riscv64 LP64D macros\n"
        "#endif\n"
        "_Static_assert((char)-1 > 0, \"RV64 Linux char must be unsigned\");\n"
        "_Static_assert(sizeof(void *) == 8 && sizeof(long) == 8 && sizeof(long double) == 16,\n"
        "               \"RV64 LP64D type sizes\");\n"
        "extern int ext_fn(int a, int b);\n"
        "extern int ext_global;\n"
        "static int local_var = 42;\n"
        "int bss_arr[16];\n"
        "const char *msg_ptr = \"hello_rv64_linux\";\n"
        "int *data_reloc_ptr = &bss_arr[3];\n"
        "int caller(int x, int y) { return ext_fn(x + 1, y + 2); }\n"
        "int main(void) {\n"
        "    return caller(local_var, ext_global) + (int)msg_ptr[0] + *data_reloc_ptr;\n"
        "}\n";

    ZeusContext *ctx = zeus_new();
    assert_true(ctx != NULL, "zeus_new rv64");
    assert_true(zeus_set_target(ctx, ZEUS_TARGET_RISCV64_LINUX) == ZEUS_OK, "set target riscv64-linux");
    assert_true(zeus_set_opt_level(ctx, opt) == ZEUS_OK, "set opt level rv64");
    zeus_set_dump_flags(ctx, ZEUS_DUMP_NONE | ZEUS_VERIFY_IR);
    assert_true(zeus_compile_string(ctx, "test_rv64.c", src, strlen(src)) == ZEUS_OK,
                "compile riscv64-linux translation unit");

    const char *out_path = "/tmp/zeus_test_rv64_linux.o";
    assert_true(zeus_emit_object_file(ctx, out_path) == ZEUS_OK, "zeus_emit_object_file RV64 ELF");

    size_t len = 0u;
    uint8_t *buf = read_whole_file(out_path, &len);
    assert_true(buf != NULL && len >= 64u, "read emitted RV64 ELF");
    assert_true(buf[0] == 0x7fu && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F', "RV64 ELF magic");
    assert_true(buf[4] == 2u && buf[5] == 1u, "RV64 ELF64 LE");
    assert_true(rd16(buf + 16) == 1u, "RV64 ET_REL");
    assert_true(rd16(buf + 18) == 243u, "EM_RISCV (243)");
    assert_true((rd32(buf + 48) & 0x0004u) == 0x0004u, "EF_RISCV_FLOAT_ABI_DOUBLE");

    uint64_t shoff = rd64(buf + 40);
    uint16_t shnum = rd16(buf + 60);
    uint16_t shstrndx = rd16(buf + 62);
    uint64_t shstr_off = rd64(buf + shoff + (size_t)shstrndx * 64u + 24u);

    uint32_t rela_text_idx = 0u, rela_data_idx = 0u, symtab_idx = 0u;
    for (uint16_t i = 0u; i < shnum; i++) {
        const uint8_t *sh = buf + shoff + (size_t)i * 64u;
        const char *sname = (const char *)(buf + shstr_off + rd32(sh));
        if (strcmp(sname, ".rela.text") == 0) { rela_text_idx = i; }
        else if (strcmp(sname, ".rela.data") == 0) { rela_data_idx = i; }
        else if (strcmp(sname, ".symtab") == 0) { symtab_idx = i; }
    }
    assert_true(rela_text_idx != 0u && rela_data_idx != 0u && symtab_idx != 0u,
                "RV64 rela & symtab sections");

    const uint8_t *rt_sh = buf + shoff + (size_t)rela_text_idx * 64u;
    uint64_t rt_off = rd64(rt_sh + 24);
    uint32_t rt_cnt = (uint32_t)(rd64(rt_sh + 32) / 24u);
    bool saw_call_plt = false, saw_pcrel_hi = false, saw_pcrel_lo = false, saw_got_hi = false;
    for (uint32_t i = 0u; i < rt_cnt; i++) {
        const uint8_t *re = buf + rt_off + (size_t)i * 24u;
        uint32_t r_type = (uint32_t)(rd64(re + 8) & 0xffffffffu);
        int64_t r_addend = (int64_t)rd64(re + 16);
        if (r_type == 19u) { saw_call_plt = true; }
        if (r_type == 23u) { saw_pcrel_hi = true; }
        if (r_type == 24u) {
            saw_pcrel_lo = true;
            assert_true(r_addend == 0, "R_RISCV_PCREL_LO12_I must have addend 0 (local AUIPC sym)");
        }
        if (r_type == 20u) { saw_got_hi = true; }
    }
    assert_true(saw_call_plt && saw_pcrel_hi && saw_pcrel_lo && saw_got_hi,
                "RV64 CALL_PLT, PCREL_HI20, PCREL_LO12_I, GOT_HI20 relocs");

    const uint8_t *rd_sh = buf + shoff + (size_t)rela_data_idx * 64u;
    uint64_t rd_off = rd64(rd_sh + 24);
    uint32_t rd_cnt = (uint32_t)(rd64(rd_sh + 32) / 24u);
    bool saw_rv64_addend12 = false;
    for (uint32_t i = 0u; i < rd_cnt; i++) {
        const uint8_t *re = buf + rd_off + (size_t)i * 24u;
        uint32_t r_type = (uint32_t)(rd64(re + 8) & 0xffffffffu);
        int64_t r_addend = (int64_t)rd64(re + 16);
        assert_true(r_type == 2u, "RV64 .rela.data uses R_RISCV_64 (2)");
        if (r_addend == 12) { saw_rv64_addend12 = true; }
    }
    assert_true(saw_rv64_addend12, "RV64 data reloc preserves +12 addend");

    free(buf);
    (void)remove(out_path);
    zeus_free(ctx);
}

static void test_riscv64_tls_relocs(bool is_pic) {
    const char *src =
        "_Thread_local int rv_tdata = 7;\n"
        "_Thread_local int rv_tbss;\n"
        "int *rv_tls_fn(void) { rv_tdata += rv_tbss + 1; return &rv_tdata; }\n";
    ZeusContext *ctx = zeus_new();
    assert_true(ctx != NULL, "zeus_new rv64 tls");
    assert_true(zeus_set_target(ctx, ZEUS_TARGET_RISCV64_LINUX) == ZEUS_OK, "set target rv64 tls");
    assert_true(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK, "set opt rv64 tls");
    if (is_pic) { zeus_set_target_features(ctx, ZEUS_FEAT_PIC); }
    assert_true(zeus_compile_string(ctx, "rv64_tls.c", src, strlen(src)) == ZEUS_OK, "compile rv64 tls");

    const char *out_path = "/tmp/zeus_test_rv64_tls.o";
    assert_true(zeus_emit_object_file(ctx, out_path) == ZEUS_OK, "emit rv64 tls ELF");
    size_t len = 0u;
    uint8_t *buf = read_whole_file(out_path, &len);
    assert_true(buf != NULL && len >= 64u, "read rv64 tls ELF");
    uint64_t shoff = rd64(buf + 40);
    uint16_t shnum = rd16(buf + 60);
    uint16_t shstrndx = rd16(buf + 62);
    uint64_t shstr_off = rd64(buf + shoff + (size_t)shstrndx * 64u + 24u);

    uint32_t rt_idx = 0u;
    for (uint16_t i = 0u; i < shnum; i++) {
        const uint8_t *sh = buf + shoff + (size_t)i * 64u;
        if (strcmp((const char *)(buf + shstr_off + rd32(sh)), ".rela.text") == 0) { rt_idx = i; }
    }
    assert_true(rt_idx != 0u, "rv64 tls .rela.text");
    const uint8_t *rt_sh = buf + shoff + (size_t)rt_idx * 64u;
    uint64_t rt_off = rd64(rt_sh + 24);
    uint32_t rt_cnt = (uint32_t)(rd64(rt_sh + 32) / 24u);
    bool saw_gd = false, saw_tprel_hi = false, saw_tprel_lo = false, saw_tprel_add = false;
    for (uint32_t i = 0u; i < rt_cnt; i++) {
        uint32_t rt = (uint32_t)(rd64(buf + rt_off + (size_t)i * 24u + 8u) & 0xffffffffu);
        if (rt == 22u) { saw_gd = true; }
        if (rt == 29u) { saw_tprel_hi = true; }
        if (rt == 30u) { saw_tprel_lo = true; }
        if (rt == 32u) { saw_tprel_add = true; }
    }
    if (is_pic) {
        assert_true(saw_gd && !saw_tprel_hi, "RV64 PIC emits R_RISCV_TLS_GD_HI20");
    } else {
        assert_true(saw_tprel_hi && saw_tprel_lo && saw_tprel_add && !saw_gd,
                    "RV64 non-PIC emits R_RISCV_TPREL_HI20/ADD/LO12_I");
    }
    free(buf);
    (void)remove(out_path);
    zeus_free(ctx);
}

static void test_elf_streaming_data_align_forward_const_struct(ZeusTargetKind target) {
    /* Regression test for Campaign 22 M1: forward-declared extern const struct
     * completed later and emitted in streaming mode after a 22-byte string in .data
     * must have 8-byte aligned ELF st_value in .data. */
    size_t cap = 16384u;
    char *src = (char *)malloc(cap);
    assert_true(src != NULL, "alloc elf streaming align src");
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
    assert_true(ctx != NULL, "zeus_new elf align");
    assert_true(zeus_set_target(ctx, target) == ZEUS_OK, "set target elf align");
    assert_true(zeus_set_opt_level(ctx, ZEUS_OPT_O2) == ZEUS_OK, "set O2 elf align");
    assert_true(zeus_compile_string(ctx, "elf_stream_align.c", src, pos) == ZEUS_OK,
                "compile elf streaming align");

    const char *out_path = "/tmp/zeus_test_elf_stream_align.o";
    assert_true(zeus_emit_object_file(ctx, out_path) == ZEUS_OK, "emit elf streaming align");

    size_t len = 0u;
    uint8_t *buf = read_whole_file(out_path, &len);
    assert_true(buf != NULL && len >= 64u, "read elf streaming align");

    uint64_t shoff = rd64(buf + 40);
    uint16_t shnum = rd16(buf + 60);
    uint16_t shstrndx = rd16(buf + 62);
    uint64_t shstr_off = rd64(buf + shoff + (size_t)shstrndx * 64u + 24u);

    uint64_t sym_off = 0u, sym_sz = 0u, str_off = 0u;
    for (uint16_t i = 0u; i < shnum; i++) {
        const uint8_t *sh = buf + shoff + (size_t)i * 64u;
        const char *sname = (const char *)(buf + shstr_off + rd32(sh));
        if (strcmp(sname, ".symtab") == 0) {
            sym_off = rd64(sh + 24);
            sym_sz = rd64(sh + 32);
        } else if (strcmp(sname, ".strtab") == 0) {
            str_off = rd64(sh + 24);
        }
    }
    assert_true(sym_off > 0u && sym_sz >= 24u && str_off > 0u, "found .symtab and .strtab");

    bool found_g_ops = false;
    uint64_t g_ops_val = 1u;
    for (uint64_t off = 0u; off + 24u <= sym_sz; off += 24u) {
        const uint8_t *sym = buf + sym_off + off;
        const char *name = (const char *)(buf + str_off + rd32(sym));
        if (strcmp(name, "g_ops") == 0) {
            found_g_ops = true;
            g_ops_val = rd64(sym + 8);
            break;
        }
    }
    assert_true(found_g_ops, "found g_ops symbol in ELF .symtab");
    assert_true((g_ops_val & 7u) == 0u, "g_ops offset in ELF .data is 8-byte aligned");

    free(buf);
    (void)remove(out_path);
    zeus_free(ctx);
    free(src);
}

int main(void) {
    test_arm64_linux_elf_structure(ZEUS_OPT_O0);
    test_arm64_linux_elf_structure(ZEUS_OPT_O1);
    test_arm64_linux_elf_structure(ZEUS_OPT_O2);
    test_riscv64_linux_elf_structure(ZEUS_OPT_O0);
    test_riscv64_linux_elf_structure(ZEUS_OPT_O1);
    test_riscv64_linux_elf_structure(ZEUS_OPT_O2);
    test_elf_dynamic_tls_relocs(ZEUS_TARGET_ARM64_LINUX, true, false);
    test_elf_dynamic_tls_relocs(ZEUS_TARGET_ARM64_LINUX, false, false);
    test_elf_dynamic_tls_relocs(ZEUS_TARGET_X86_64_LINUX, true, true);
    test_elf_dynamic_tls_relocs(ZEUS_TARGET_X86_64_LINUX, false, true);
    test_riscv64_tls_relocs(true);
    test_riscv64_tls_relocs(false);
    test_elf_streaming_data_align_forward_const_struct(ZEUS_TARGET_ARM64_LINUX);
    test_elf_streaming_data_align_forward_const_struct(ZEUS_TARGET_X86_64_LINUX);
    printf("test_elf: ALL PASSED\n");
    return 0;
}
