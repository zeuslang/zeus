#include "zeus.h"
#include "core/zeus_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return NULL; }
    (void)fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);
    if (sz <= 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (buf == NULL) { fclose(f); return NULL; }
    if (fread(buf, 1u, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return NULL;
    }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static bool has_bytes(const uint8_t *buf, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0u || nlen > len) { return false; }
    for (size_t i = 0u; i + nlen <= len; i++) {
        if (memcmp(buf + i, needle, nlen) == 0) { return true; }
    }
    return false;
}

/* Validate DWARF4 .debug_info, .debug_line, and .debug_abbrev section payloads */
static void validate_dwarf4_sections(const uint8_t *info, size_t info_sz,
                                     const uint8_t *line, size_t line_sz,
                                     const uint8_t *abbrev, size_t abbrev_sz,
                                     const char *expect_file) {
    /* .debug_info DWARF4 compile-unit header: u32 unit_length, u16 ver=4, u32 abbrev_off=0, u8 addr_sz=8 */
    ZEUS_ASSERT(info != NULL && info_sz >= 12u);
    uint32_t info_len = zeus_read_le32(info);
    uint16_t info_ver = zeus_read_le16(info + 4u);
    uint32_t abbrev_off = zeus_read_le32(info + 6u);
    uint8_t addr_sz = info[10u];
    ZEUS_ASSERT(info_len > 7u && (size_t)info_len + 4u <= info_sz);
    ZEUS_ASSERT(info_ver == 4u);
    ZEUS_ASSERT(abbrev_off == 0u);
    ZEUS_ASSERT(addr_sz == 8u);
    ZEUS_ASSERT(info[11u] == 1u); /* DW_TAG_compile_unit abbrev code 1 */
    ZEUS_ASSERT(has_bytes(info, info_sz, "ZEUS C11 Compiler"));

    /* .debug_line DWARF4 line-number program header: u32 unit_len, u16 ver=4, u32 hdr_len,
     * u8 min_inst_len, u8 max_ops, u8 default_is_stmt, s8 line_base, u8 line_range, u8 opcode_base */
    ZEUS_ASSERT(line != NULL && line_sz >= 16u);
    uint32_t line_len = zeus_read_le32(line);
    uint16_t line_ver = zeus_read_le16(line + 4u);
    uint32_t line_hdr_len = zeus_read_le32(line + 6u);
    uint8_t min_inst_len = line[10u];
    uint8_t opcode_base = line[15u];
    ZEUS_ASSERT(line_len > 10u && (size_t)line_len + 4u <= line_sz);
    ZEUS_ASSERT(line_ver == 4u);
    ZEUS_ASSERT(line_hdr_len > 0u && 10u + (size_t)line_hdr_len <= (size_t)line_len + 4u);
    ZEUS_ASSERT(min_inst_len == 1u || min_inst_len == 4u);
    ZEUS_ASSERT(opcode_base >= 10u);
    ZEUS_ASSERT(has_bytes(line, line_sz, expect_file));

    /* .debug_abbrev: abbrev code 1, DW_TAG_compile_unit (0x11) */
    ZEUS_ASSERT(abbrev != NULL && abbrev_sz >= 4u);
    ZEUS_ASSERT(abbrev[0u] == 1u);
    ZEUS_ASSERT(abbrev[1u] == 0x11u);
}

/* Validate .eh_frame structure: at least 1 CIE (id == 0) + >= 2 FDEs (id != 0) */
static void validate_eh_frame(const uint8_t *eh, size_t eh_sz) {
    ZEUS_ASSERT(eh != NULL && eh_sz >= 16u);
    size_t pos = 0u;
    uint32_t cie_cnt = 0u;
    uint32_t fde_cnt = 0u;
    while (pos + 4u <= eh_sz) {
        uint32_t rec_len = zeus_read_le32(eh + pos);
        if (rec_len == 0u) { break; }
        ZEUS_ASSERT(pos + 4u + (size_t)rec_len <= eh_sz);
        ZEUS_ASSERT(rec_len >= 4u);
        uint32_t cie_id = zeus_read_le32(eh + pos + 4u);
        if (cie_id == 0u) {
            cie_cnt++;
            ZEUS_ASSERT(rec_len >= 6u);
            uint8_t ver = eh[pos + 8u];
            ZEUS_ASSERT(ver == 1u || ver == 3u);
        } else {
            /* CIE_pointer must point back inside [0, pos) */
            ZEUS_ASSERT(cie_id <= pos + 4u);
            fde_cnt++;
        }
        pos += 4u + (size_t)rec_len;
    }
    ZEUS_ASSERT(cie_cnt >= 1u);
    ZEUS_ASSERT(fde_cnt >= 2u); /* helper + main */
}

typedef struct SecSlice {
    const uint8_t *data;
    size_t size;
    uint64_t addr;
    uint32_t type;
    bool found;
} SecSlice;

static SecSlice find_elf64_section(const uint8_t *buf, size_t len, uint16_t expect_type,
                                   uint16_t expect_machine, const char *sec_name) {
    SecSlice out;
    memset(&out, 0, sizeof(out));
    ZEUS_ASSERT(len >= 64u);
    ZEUS_ASSERT(buf[0] == 0x7fu && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F');
    ZEUS_ASSERT(buf[4] == 2u && buf[5] == 1u); /* ELFCLASS64, ELFDATA2LSB */
    uint16_t e_type = zeus_read_le16(buf + 16u);
    uint16_t e_machine = zeus_read_le16(buf + 18u);
    uint64_t e_shoff = zeus_read_le64(buf + 40u);
    uint16_t e_shentsize = zeus_read_le16(buf + 58u);
    uint16_t e_shnum = zeus_read_le16(buf + 60u);
    uint16_t e_shstrndx = zeus_read_le16(buf + 62u);
    ZEUS_ASSERT(e_type == expect_type);
    ZEUS_ASSERT(e_machine == expect_machine);
    ZEUS_ASSERT(e_shentsize == 64u && e_shnum > 0u && e_shstrndx < e_shnum);
    ZEUS_ASSERT(e_shoff + (uint64_t)e_shnum * 64u <= len);

    uint64_t str_sh = e_shoff + (uint64_t)e_shstrndx * 64u;
    uint64_t str_off = zeus_read_le64(buf + str_sh + 24u);
    uint64_t str_sz = zeus_read_le64(buf + str_sh + 32u);
    ZEUS_ASSERT(str_off + str_sz <= len);

    for (uint16_t i = 0u; i < e_shnum; i++) {
        uint64_t sh = e_shoff + (uint64_t)i * 64u;
        uint32_t sh_name = zeus_read_le32(buf + sh);
        uint32_t sh_type = zeus_read_le32(buf + sh + 4u);
        uint64_t sh_addr = zeus_read_le64(buf + sh + 16u);
        uint64_t sh_offset = zeus_read_le64(buf + sh + 24u);
        uint64_t sh_size = zeus_read_le64(buf + sh + 32u);
        if (sh_name >= str_sz) { continue; }
        const char *name = (const char *)(buf + str_off + sh_name);
        size_t max_n = (size_t)(str_sz - sh_name);
        if (strncmp(name, sec_name, max_n) == 0 && strlen(sec_name) < max_n) {
            if (sh_type != 8u && sh_size > 0u) { /* not SHT_NOBITS */
                ZEUS_ASSERT(sh_offset + sh_size <= len);
                out.data = buf + sh_offset;
            }
            out.size = (size_t)sh_size;
            out.addr = sh_addr;
            out.type = sh_type;
            out.found = true;
            return out;
        }
    }
    return out;
}

static SecSlice find_macho64_section(const uint8_t *buf, size_t len, uint32_t expect_cputype,
                                     uint32_t expect_filetype, const char *seg_name,
                                     const char *sect_name) {
    SecSlice out;
    memset(&out, 0, sizeof(out));
    ZEUS_ASSERT(len >= 32u);
    ZEUS_ASSERT(zeus_read_le32(buf) == 0xfeedfacfu); /* MH_MAGIC_64 */
    uint32_t cputype = zeus_read_le32(buf + 4u);
    uint32_t filetype = zeus_read_le32(buf + 12u);
    uint32_t ncmds = zeus_read_le32(buf + 16u);
    uint32_t sizeofcmds = zeus_read_le32(buf + 20u);
    ZEUS_ASSERT(cputype == expect_cputype);
    ZEUS_ASSERT(filetype == expect_filetype);
    ZEUS_ASSERT(32u + (size_t)sizeofcmds <= len);

    size_t off = 32u;
    for (uint32_t c = 0u; c < ncmds; c++) {
        ZEUS_ASSERT(off + 8u <= len);
        uint32_t cmd = zeus_read_le32(buf + off);
        uint32_t cmdsize = zeus_read_le32(buf + off + 4u);
        ZEUS_ASSERT(cmdsize >= 8u && off + cmdsize <= len);
        if (cmd == 0x19u) { /* LC_SEGMENT_64 */
            ZEUS_ASSERT(cmdsize >= 72u);
            uint32_t nsects = zeus_read_le32(buf + off + 64u);
            ZEUS_ASSERT(72u + (size_t)nsects * 80u <= cmdsize);
            for (uint32_t s = 0u; s < nsects; s++) {
                size_t so = off + 72u + (size_t)s * 80u;
                char sname[17];
                char gname[17];
                memcpy(sname, buf + so, 16u); sname[16] = '\0';
                memcpy(gname, buf + so + 16u, 16u); gname[16] = '\0';
                if (strcmp(gname, seg_name) == 0 && strcmp(sname, sect_name) == 0) {
                    uint64_t addr = zeus_read_le64(buf + so + 32u);
                    uint64_t size = zeus_read_le64(buf + so + 40u);
                    uint32_t foff = zeus_read_le32(buf + so + 48u);
                    uint32_t flags = zeus_read_le32(buf + so + 64u);
                    if ((flags & 0xffu) != 1u && size > 0u) {
                        ZEUS_ASSERT((uint64_t)foff + size <= len);
                        out.data = buf + foff;
                    }
                    out.size = (size_t)size;
                    out.addr = addr;
                    out.found = true;
                    return out;
                }
            }
        }
        off += cmdsize;
    }
    return out;
}

static SecSlice find_coff_section(const uint8_t *buf, size_t len, size_t coff_off,
                                  uint16_t expect_mach, const char *sec_name) {
    SecSlice out;
    memset(&out, 0, sizeof(out));
    ZEUS_ASSERT(coff_off + 20u <= len);
    uint16_t mach = zeus_read_le16(buf + coff_off);
    uint16_t nsecs = zeus_read_le16(buf + coff_off + 2u);
    uint32_t sym_ptr = zeus_read_le32(buf + coff_off + 8u);
    uint32_t sym_cnt = zeus_read_le32(buf + coff_off + 12u);
    uint16_t opt_sz = zeus_read_le16(buf + coff_off + 16u);
    ZEUS_ASSERT(mach == expect_mach);
    size_t strtab_off = (sym_ptr > 0u) ? ((size_t)sym_ptr + (size_t)sym_cnt * 18u) : 0u;
    size_t sec_tbl = coff_off + 20u + (size_t)opt_sz;
    ZEUS_ASSERT(sec_tbl + (size_t)nsecs * 40u <= len);

    for (uint16_t i = 0u; i < nsecs; i++) {
        size_t so = sec_tbl + (size_t)i * 40u;
        char name[9];
        memcpy(name, buf + so, 8u);
        name[8] = '\0';
        const char *resolved = name;
        if (name[0] == '/' && strtab_off > 0u && strtab_off + 4u <= len) {
            uint32_t soff = (uint32_t)strtoul(name + 1, NULL, 10);
            if (strtab_off + (size_t)soff < len) {
                resolved = (const char *)(buf + strtab_off + (size_t)soff);
            }
        }
        if (strcmp(resolved, sec_name) == 0) {
            uint32_t vsz = zeus_read_le32(buf + so + 8u);
            uint32_t rva = zeus_read_le32(buf + so + 12u);
            uint32_t raw_sz = zeus_read_le32(buf + so + 16u);
            uint32_t raw_ptr = zeus_read_le32(buf + so + 20u);
            if (raw_sz > 0u) {
                ZEUS_ASSERT((size_t)raw_ptr + (size_t)raw_sz <= len);
                out.data = buf + raw_ptr;
            }
            out.size = raw_sz > 0u ? (size_t)raw_sz : (size_t)vsz;
            out.addr = rva;
            out.found = true;
            return out;
        }
    }
    return out;
}

static const char *k_prog =
    "int helper(int x) {\n"
    "    int y = x * 3;\n"
    "    return y + 1;\n"
    "}\n"
    "int main(void) {\n"
    "    int a = helper(10);\n"
    "    int b = helper(a);\n"
    "    return b - 94;\n"
    "}\n";

static ZeusContext *make_ctx(const char *target, ZeusOptLevel opt, bool dbg) {
    ZeusContext *ctx = zeus_new();
    ZEUS_ASSERT(ctx != NULL);
    ZEUS_ASSERT(zeus_set_target_name(ctx, target) == ZEUS_OK);
    ZEUS_ASSERT(zeus_set_opt_level(ctx, opt) == ZEUS_OK);
    zeus_set_debug_info(ctx, dbg);
    ZEUS_ASSERT(zeus_get_debug_info(ctx) == dbg);
    return ctx;
}

static void check_elf_dwarf(const char *target, ZeusOptLevel opt) {
    uint16_t em = (strncmp(target, "arm64", 5u) == 0) ? 183u : 62u;
    ZeusContext *ctx = make_ctx(target, opt, true);
    ZEUS_ASSERT(zeus_compile_string(ctx, "src/sample_dbg.c", k_prog, strlen(k_prog)) == ZEUS_OK);

    const char *obj_p = "/tmp/zeus_test_dbg_elf.o";
    const char *exe_p = "/tmp/zeus_test_dbg_elf.bin";
    ZEUS_ASSERT(zeus_emit_object_file(ctx, obj_p) == ZEUS_OK);
    ZEUS_ASSERT(zeus_link_executable(ctx, exe_p, NULL, 0u, NULL, 0u) == ZEUS_OK);

    size_t olen = 0u, elen = 0u;
    uint8_t *ob = read_all(obj_p, &olen);
    uint8_t *eb = read_all(exe_p, &elen);
    ZEUS_ASSERT(ob != NULL && eb != NULL);

    /* Validate ELF64 ET_REL (.o) section headers + DWARF4 + .eh_frame */
    SecSlice o_eh   = find_elf64_section(ob, olen, 1u, em, ".eh_frame");
    SecSlice o_line = find_elf64_section(ob, olen, 1u, em, ".debug_line");
    SecSlice o_info = find_elf64_section(ob, olen, 1u, em, ".debug_info");
    SecSlice o_abbr = find_elf64_section(ob, olen, 1u, em, ".debug_abbrev");
    ZEUS_ASSERT(o_eh.found && o_line.found && o_info.found && o_abbr.found);
    validate_eh_frame(o_eh.data, o_eh.size);
    validate_dwarf4_sections(o_info.data, o_info.size, o_line.data, o_line.size,
                             o_abbr.data, o_abbr.size, "sample_dbg.c");

    /* Validate ELF64 ET_DYN (PIE executable) section headers + DWARF4 + .eh_frame */
    SecSlice e_eh   = find_elf64_section(eb, elen, 3u, em, ".eh_frame");
    SecSlice e_line = find_elf64_section(eb, elen, 3u, em, ".debug_line");
    SecSlice e_info = find_elf64_section(eb, elen, 3u, em, ".debug_info");
    SecSlice e_abbr = find_elf64_section(eb, elen, 3u, em, ".debug_abbrev");
    ZEUS_ASSERT(e_eh.found && e_line.found && e_info.found && e_abbr.found);
    validate_eh_frame(e_eh.data, e_eh.size);
    validate_dwarf4_sections(e_info.data, e_info.size, e_line.data, e_line.size,
                             e_abbr.data, e_abbr.size, "sample_dbg.c");

    free(ob); free(eb);
    (void)remove(obj_p); (void)remove(exe_p);
    zeus_free(ctx);
}

static void check_macho_dwarf(const char *target, ZeusOptLevel opt) {
    uint32_t cpu = (strncmp(target, "arm64", 5u) == 0) ? 0x0100000cu : 0x01000007u;
    ZeusContext *ctx = make_ctx(target, opt, true);
    ZEUS_ASSERT(zeus_compile_string(ctx, "src/sample_dbg.c", k_prog, strlen(k_prog)) == ZEUS_OK);

    const char *obj_p = "/tmp/zeus_test_dbg_macho.o";
    const char *exe_p = "/tmp/zeus_test_dbg_macho.bin";
    ZEUS_ASSERT(zeus_emit_object_file(ctx, obj_p) == ZEUS_OK);
    ZEUS_ASSERT(zeus_link_executable(ctx, exe_p, NULL, 0u, NULL, 0u) == ZEUS_OK);

    size_t olen = 0u, elen = 0u;
    uint8_t *ob = read_all(obj_p, &olen);
    uint8_t *eb = read_all(exe_p, &elen);
    ZEUS_ASSERT(ob != NULL && eb != NULL);

    /* Validate Mach-O MH_OBJECT (1): __LD,__compact_unwind + __DWARF sections */
    SecSlice o_cu   = find_macho64_section(ob, olen, cpu, 1u, "__LD", "__compact_unwind");
    SecSlice o_line = find_macho64_section(ob, olen, cpu, 1u, "__DWARF", "__debug_line");
    SecSlice o_info = find_macho64_section(ob, olen, cpu, 1u, "__DWARF", "__debug_info");
    SecSlice o_abbr = find_macho64_section(ob, olen, cpu, 1u, "__DWARF", "__debug_abbrev");
    ZEUS_ASSERT(o_cu.found && o_line.found && o_info.found && o_abbr.found);
    /* Each 64-bit compact unwind entry is 32 bytes; >= 2 functions => >= 64 bytes */
    ZEUS_ASSERT(o_cu.size >= 64u && (o_cu.size % 32u) == 0u);
    validate_dwarf4_sections(o_info.data, o_info.size, o_line.data, o_line.size,
                             o_abbr.data, o_abbr.size, "sample_dbg.c");

    /* Validate Mach-O MH_EXECUTE (2): __TEXT,__eh_frame + __DWARF sections */
    SecSlice e_eh   = find_macho64_section(eb, elen, cpu, 2u, "__TEXT", "__eh_frame");
    SecSlice e_line = find_macho64_section(eb, elen, cpu, 2u, "__DWARF", "__debug_line");
    SecSlice e_info = find_macho64_section(eb, elen, cpu, 2u, "__DWARF", "__debug_info");
    SecSlice e_abbr = find_macho64_section(eb, elen, cpu, 2u, "__DWARF", "__debug_abbrev");
    ZEUS_ASSERT(e_eh.found && e_line.found && e_info.found && e_abbr.found);
    validate_eh_frame(e_eh.data, e_eh.size);
    validate_dwarf4_sections(e_info.data, e_info.size, e_line.data, e_line.size,
                             e_abbr.data, e_abbr.size, "sample_dbg.c");

    free(ob); free(eb);
    (void)remove(obj_p); (void)remove(exe_p);
    zeus_free(ctx);
}

static void check_win_seh(const char *target, ZeusOptLevel opt) {
    bool is_arm64 = (strncmp(target, "arm64", 5u) == 0);
    uint16_t mach = is_arm64 ? 0xaa64u : 0x8664u;
    size_t pdata_entry_sz = is_arm64 ? 8u : 12u;

    ZeusContext *ctx = make_ctx(target, opt, true);
    ZEUS_ASSERT(zeus_compile_string(ctx, "src/sample_seh.c", k_prog, strlen(k_prog)) == ZEUS_OK);

    const char *obj_p = "/tmp/zeus_test_seh.obj";
    const char *exe_p = "/tmp/zeus_test_seh.exe";
    ZEUS_ASSERT(zeus_emit_object_file(ctx, obj_p) == ZEUS_OK);
    ZEUS_ASSERT(zeus_link_executable(ctx, exe_p, NULL, 0u, NULL, 0u) == ZEUS_OK);

    size_t olen = 0u, elen = 0u;
    uint8_t *ob = read_all(obj_p, &olen);
    uint8_t *eb = read_all(exe_p, &elen);
    ZEUS_ASSERT(ob != NULL && eb != NULL);

    /* Validate COFF .obj .pdata, .xdata AND DWARF4 (.debug_info/.debug_line/.debug_abbrev) */
    SecSlice o_pd = find_coff_section(ob, olen, 0u, mach, ".pdata");
    SecSlice o_xd = find_coff_section(ob, olen, 0u, mach, ".xdata");
    SecSlice o_dl = find_coff_section(ob, olen, 0u, mach, ".debug_line");
    SecSlice o_di = find_coff_section(ob, olen, 0u, mach, ".debug_info");
    SecSlice o_da = find_coff_section(ob, olen, 0u, mach, ".debug_abbrev");
    ZEUS_ASSERT(o_pd.found && o_xd.found && o_dl.found && o_di.found && o_da.found);
    validate_dwarf4_sections(o_di.data, o_di.size, o_dl.data, o_dl.size,
                             o_da.data, o_da.size, "sample_seh.c");
    ZEUS_ASSERT(o_pd.size >= 2u * pdata_entry_sz && (o_pd.size % pdata_entry_sz) == 0u);
    ZEUS_ASSERT(o_xd.size >= 4u);
    if (!is_arm64) {
        /* x64 UNWIND_INFO first byte: bits [2:0] == Version (1) */
        ZEUS_ASSERT((o_xd.data[0] & 0x7u) == 1u);
    }

    /* Validate PE32+ .exe DOS/PE headers, Exception Data Directory [3], and .pdata RUNTIME_FUNCTIONs */
    ZEUS_ASSERT(elen >= 64u && eb[0] == 'M' && eb[1] == 'Z');
    uint32_t lfanew = zeus_read_le32(eb + 60u);
    ZEUS_ASSERT(lfanew + 4u + 20u + 240u <= elen);
    ZEUS_ASSERT(eb[lfanew] == 'P' && eb[lfanew + 1u] == 'E' &&
               eb[lfanew + 2u] == 0u && eb[lfanew + 3u] == 0u);
    uint16_t opt_magic = zeus_read_le16(eb + lfanew + 24u);
    ZEUS_ASSERT(opt_magic == 0x20bu); /* PE32+ */
    uint32_t dd_off = lfanew + 4u + 20u + 112u;
    uint32_t exc_rva = zeus_read_le32(eb + dd_off + 3u * 8u);
    uint32_t exc_sz = zeus_read_le32(eb + dd_off + 3u * 8u + 4u);
    ZEUS_ASSERT(exc_rva > 0u && exc_sz >= 2u * (uint32_t)pdata_entry_sz);
    ZEUS_ASSERT((exc_sz % (uint32_t)pdata_entry_sz) == 0u);

    SecSlice e_text = find_coff_section(eb, elen, lfanew + 4u, mach, ".text");
    SecSlice e_pd = find_coff_section(eb, elen, lfanew + 4u, mach, ".pdata");
    SecSlice e_dl = find_coff_section(eb, elen, lfanew + 4u, mach, ".debug_line");
    SecSlice e_di = find_coff_section(eb, elen, lfanew + 4u, mach, ".debug_info");
    SecSlice e_da = find_coff_section(eb, elen, lfanew + 4u, mach, ".debug_abbrev");
    ZEUS_ASSERT(e_text.found && e_pd.found && e_dl.found && e_di.found && e_da.found);
    validate_dwarf4_sections(e_di.data, e_di.size, e_dl.data, e_dl.size,
                             e_da.data, e_da.size, "sample_seh.c");
    ZEUS_ASSERT(e_pd.addr == exc_rva && e_pd.size >= exc_sz);

    uint32_t prev_begin = 0u;
    uint32_t n_entries = exc_sz / (uint32_t)pdata_entry_sz;
    for (uint32_t k = 0u; k < n_entries; k++) {
        size_t off = (size_t)k * pdata_entry_sz;
        uint32_t begin_rva = zeus_read_le32(e_pd.data + off);
        ZEUS_ASSERT(begin_rva >= (uint32_t)e_text.addr);
        ZEUS_ASSERT(begin_rva >= prev_begin);
        if (!is_arm64) {
            uint32_t end_rva = zeus_read_le32(e_pd.data + off + 4u);
            uint32_t unwind_rva = zeus_read_le32(e_pd.data + off + 8u);
            ZEUS_ASSERT(end_rva > begin_rva && unwind_rva > 0u);
        } else {
            uint32_t unwind_data = zeus_read_le32(e_pd.data + off + 4u);
            ZEUS_ASSERT(unwind_data != 0u);
        }
        prev_begin = begin_rva;
    }

    free(ob); free(eb);
    (void)remove(obj_p); (void)remove(exe_p);
    zeus_free(ctx);
}

/* Regression test for streaming FuncAstArena recycling + -g DWARF emission:
 * > 4 KiB source triggers streaming AST->IR lowering; local array/pointer/
 * function-pointer/self-referential struct types allocated in body_arena must
 * be deep-cloned into func_arena so DWARF emission never dereferences freed
 * AST types under ASan. */
static void check_streaming_dwarf_local_types(const char *target) {
    char *src = (char *)malloc(8192u);
    ZEUS_ASSERT(src != NULL);
    size_t pos = 0u;
    pos += (size_t)snprintf(src + pos, 8192u - pos,
        "typedef int (*cb_t)(int);\n"
        "static int inc1(int x) { return x + 1; }\n"
        "struct CycB;\n"
        "struct CycA { int x; struct CycA *self; struct CycB *b; };\n"
        "struct CycB { int y; struct CycA *a; struct CycB *self; };\n"
        "int main(void) {\n"
        "    struct LocalNode { int val; struct LocalNode *next; };\n"
        "    struct LocalNode n = { 7, 0 };\n"
        "    struct CycA ca = { 1, 0, 0 };\n"
        "    struct CycB cb = { 2, &ca, 0 };\n"
        "    ca.b = &cb;\n"
        "    int arr[4] = { 1, 2, 3, 4 };\n"
        "    int *p = arr;\n"
        "    cb_t fp = inc1;\n"
        "    return fp(p[2] + n.val + ca.x + cb.y) - 14;\n"
        "}\n");
    for (int i = 0; i < 60 && pos < 7800u; i++) {
        pos += (size_t)snprintf(src + pos, 8192u - pos,
            "static int pad_fn_%d(int a) { int tmp[2] = { a, a + 1 }; int *q = tmp; return q[0] + q[1]; }\n",
            i);
    }
    ZEUS_ASSERT(pos > 4096u);

    const char *obj_p1 = "/tmp/zeus_test_stream_dbg1.o";
    const char *obj_p2 = "/tmp/zeus_test_stream_dbg2.o";
    ZeusContext *ctx = make_ctx(target, ZEUS_OPT_O2, true);
    ZEUS_ASSERT(zeus_compile_string(ctx, "src/stream_dbg.c", src, pos) == ZEUS_OK);
    ZEUS_ASSERT(zeus_emit_object_file(ctx, obj_p1) == ZEUS_OK);
    zeus_free(ctx);

    /* Second compilation after dirtying heap must emit bit-identical DWARF bytes
     * (catches uninitialized val_off/alloca_off leaking into DW_OP_fbreg). */
    void *poison = malloc(4096u);
    if (poison != NULL) { memset(poison, 0xa5, 4096u); free(poison); }
    ZeusContext *ctx2 = make_ctx(target, ZEUS_OPT_O2, true);
    ZEUS_ASSERT(zeus_compile_string(ctx2, "src/stream_dbg.c", src, pos) == ZEUS_OK);
    ZEUS_ASSERT(zeus_emit_object_file(ctx2, obj_p2) == ZEUS_OK);
    zeus_free(ctx2);

    size_t sz1 = 0u, sz2 = 0u;
    uint8_t *b1 = read_all(obj_p1, &sz1);
    uint8_t *b2 = read_all(obj_p2, &sz2);
    ZEUS_ASSERT(b1 != NULL && b2 != NULL && sz1 > 0u && sz1 == sz2);
    ZEUS_ASSERT(memcmp(b1, b2, sz1) == 0);
    free(b1);
    free(b2);
    (void)remove(obj_p1);
    (void)remove(obj_p2);
    free(src);
}

/* Regression: -g DWARF type interning over mutually recursive struct graphs with
 * qualified/pointer wrappers (like sqlite3/Parse/Vdbe/Expr/Select) must finish in O(N). */
static void check_recursive_struct_dwarf_dedup(const char *target) {
    const char *src =
        "struct S1; struct S2; struct S3; struct S4;\n"
        "struct S1 { const struct S2 *a; struct S3 *const b; struct S4 *c; struct S1 *self; int v; };\n"
        "struct S2 { const struct S1 *a; const struct S3 *b; struct S4 *c; struct S2 *self; int v; };\n"
        "struct S3 { struct S1 *a; const struct S2 *b; const struct S4 *c; struct S3 *self; int v; };\n"
        "struct S4 { const struct S1 *a; struct S2 *b; struct S3 *c; const struct S4 *self; int v; };\n"
        "int walk(const struct S1 *p1, struct S2 *p2, const struct S3 *p3, struct S4 *p4) {\n"
        "    const struct S1 *q1 = p2 ? p2->a : p1;\n"
        "    const struct S2 *q2 = q1 ? q1->a : p2;\n"
        "    const struct S3 *q3 = q2 ? q2->b : p3;\n"
        "    const struct S4 *q4 = q3 ? q3->c : p4;\n"
        "    return (q1 ? q1->v : 0) + (q4 ? q4->v : 0);\n"
        "}\n";
    ZeusContext *ctx = make_ctx(target, ZEUS_OPT_O2, true);
    ZEUS_ASSERT(zeus_compile_string(ctx, "src/rec_dbg.c", src, strlen(src)) == ZEUS_OK);
    const char *obj_p = "/tmp/zeus_test_rec_dbg.o";
    ZEUS_ASSERT(zeus_emit_object_file(ctx, obj_p) == ZEUS_OK);
    (void)remove(obj_p);
    zeus_free(ctx);
}

int main(void) {
    const ZeusOptLevel opts[3] = { ZEUS_OPT_O0, ZEUS_OPT_O1, ZEUS_OPT_O2 };
    for (size_t i = 0u; i < 3u; i++) {
        check_macho_dwarf("arm64-darwin", opts[i]);
        check_macho_dwarf("x86_64-darwin", opts[i]);
        check_elf_dwarf("arm64-linux", opts[i]);
        check_elf_dwarf("x86_64-linux", opts[i]);
        check_win_seh("arm64-windows", opts[i]);
        check_win_seh("x86_64-windows", opts[i]);
    }
    check_streaming_dwarf_local_types("arm64-darwin");
    check_streaming_dwarf_local_types("arm64-linux");
    check_streaming_dwarf_local_types("x86_64-darwin");
    check_recursive_struct_dwarf_dedup("arm64-darwin");
    check_recursive_struct_dwarf_dedup("x86_64-linux");
    printf("test_debug_unwind: PASS (verified ELF64/Mach-O/PE section headers, DWARF4, .eh_frame CIE/FDE, SEH .pdata/.xdata across 6 targets x O0/O1/O2)\n");
    return 0;
}
