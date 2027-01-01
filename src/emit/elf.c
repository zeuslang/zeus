#include "emit/elf.h"
#include "emit/dwarf.h"
#include "backend/arm64/arm64_enc.h"
#include "backend/riscv64/rv64_enc.h"
#include "core/buf.h"
#include "core/zeus_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ELF64 constants (pure ISO C11, zero host <elf.h> dependency!) */
#define ELFCLASS64 2u
#define ELFDATA2LSB 1u
#define EV_CURRENT 1u
#define ELFOSABI_NONE 0u
#define ET_REL 1u
#define EM_X86_64 62u
#define EM_AARCH64 183u
#define EM_RISCV 243u
#define EF_RISCV_RVC 0x0001u
#define EF_RISCV_FLOAT_ABI_DOUBLE 0x0004u

#define SHT_NULL 0u
#define SHT_PROGBITS 1u
#define SHT_SYMTAB 2u
#define SHT_STRTAB 3u
#define SHT_RELA 4u
#define SHT_NOBITS 8u
#define SHT_INIT_ARRAY 14u
#define SHT_FINI_ARRAY 15u

#define SHF_WRITE 0x1u
#define SHF_ALLOC 0x2u
#define SHF_EXECINSTR 0x4u
#define SHF_INFO_LINK 0x40u
#define SHF_TLS 0x400u

#define STB_LOCAL 0u
#define STB_GLOBAL 1u

#define STT_NOTYPE 0u
#define STT_OBJECT 1u
#define STT_FUNC 2u
#define STT_SECTION 3u
#define STT_TLS 6u

#define SHN_UNDEF 0u

/* AArch64 ELF relocation types (AAELF64) */
#define R_AARCH64_ABS64 257u
#define R_AARCH64_PREL32 261u
#define R_AARCH64_ADR_PREL_PG_HI21 275u
#define R_AARCH64_ADD_ABS_LO12_NC 277u
#define R_AARCH64_JUMP26 282u
#define R_AARCH64_CALL26 283u
#define R_AARCH64_ADR_GOT_PAGE 311u
#define R_AARCH64_LD64_GOT_LO12_NC 312u
#define R_AARCH64_TLSLE_ADD_TPREL_HI12 549u
#define R_AARCH64_TLSLE_ADD_TPREL_LO12_NC 551u
#define R_AARCH64_TLSDESC_ADR_PAGE21 562u
#define R_AARCH64_TLSDESC_LD64_LO12 563u
#define R_AARCH64_TLSDESC_ADD_LO12 564u
#define R_AARCH64_TLSDESC_CALL 569u
#define R_X86_64_TLSGD 19u

/* RISC-V ELF relocation types */
#define R_RISCV_64 2u
#define R_RISCV_BRANCH 16u
#define R_RISCV_JAL 17u
#define R_RISCV_CALL 18u
#define R_RISCV_CALL_PLT 19u
#define R_RISCV_GOT_HI20 20u
#define R_RISCV_TLS_GD_HI20 22u
#define R_RISCV_PCREL_HI20 23u
#define R_RISCV_PCREL_LO12_I 24u
#define R_RISCV_PCREL_LO12_S 25u
#define R_RISCV_TPREL_HI20 29u
#define R_RISCV_TPREL_LO12_I 30u
#define R_RISCV_TPREL_ADD 32u
#define R_RISCV_32_PCREL 57u

typedef struct ElfSecSpec {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
    const uint8_t *bytes;
} ElfSecSpec;

static uint64_t elf_norm_align(uint32_t align, uint64_t min_align) {
    uint64_t a = min_align;
    while (a < (uint64_t)align && a < (UINT64_C(1) << 30)) {
        a <<= 1u;
    }
    return a;
}

static bool strtab_add(ZeusBuf *tab, const char *s, uint32_t *out_off) {
    if (tab->len > UINT32_MAX) {
        return false;
    }
    uint32_t off = (uint32_t)tab->len;
    if (!zeus_buf_push_str(tab, s) || !zeus_buf_push_u8(tab, 0u) || tab->len > UINT32_MAX) {
        return false;
    }
    *out_off = off;
    return true;
}

static bool push_elf64_sym(ZeusBuf *symtab, uint32_t st_name, uint8_t bind, uint8_t type,
                           uint8_t st_other, uint16_t shndx, uint64_t value, uint64_t size) {
    uint8_t info = (uint8_t)(((bind & 0xfu) << 4) | (type & 0xfu));
    return zeus_buf_push_le32(symtab, st_name) &&
           zeus_buf_push_u8(symtab, info) &&
           zeus_buf_push_u8(symtab, st_other) &&
           zeus_buf_push_le16(symtab, shndx) &&
           zeus_buf_push_le64(symtab, value) &&
           zeus_buf_push_le64(symtab, size);
}

static bool push_elf64_rela(ZeusBuf *rela, uint64_t offset, uint32_t sym_idx,
                            uint32_t rtype, int64_t addend) {
    uint64_t r_info = ((uint64_t)sym_idx << 32) | (uint64_t)rtype;
    return zeus_buf_push_le64(rela, offset) &&
           zeus_buf_push_le64(rela, r_info) &&
           zeus_buf_push_le64(rela, (uint64_t)addend);
}

bool zeus_emit_elf(const ZeusObjImage *obj, const char *out_path, ZeusDiagList *diags) {
    ZEUS_ASSERT(obj != NULL && out_path != NULL && diags != NULL);

    uint16_t e_machine = 0u;
    uint32_t e_flags = 0u;
    if (obj->target->arch == ZEUS_ARCH_ARM64) {
        e_machine = EM_AARCH64;
    } else if (obj->target->arch == ZEUS_ARCH_X86_64) {
        e_machine = EM_X86_64;
    } else if (obj->target->arch == ZEUS_ARCH_RISCV64) {
        e_machine = EM_RISCV;
        e_flags = EF_RISCV_RVC | EF_RISCV_FLOAT_ABI_DOUBLE;
    } else {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "ELF emitter does not support architecture for target '%s'",
                       obj->target->name);
        return false;
    }

    ZeusBuf text_copy, data_copy;
    zeus_buf_init(&text_copy);
    zeus_buf_init(&data_copy);
    if ((obj->text.len > 0u && !zeus_buf_push_bytes(&text_copy, obj->text.data, obj->text.len)) ||
        (obj->data.len > 0u && !zeus_buf_push_bytes(&data_copy, obj->data.data, obj->data.len))) {
        zeus_buf_free(&text_copy);
        zeus_buf_free(&data_copy);
        return false;
    }

    /* 1. Assign ELF section indices for content sections */
    ZeusBuf shstrtab, strtab, symtab, rela_text, rela_data, rela_tdata, out;
    ZeusBuf init_arr, fini_arr, rela_init_arr, rela_fini_arr;
    ZeusBuf eh_frame, rela_eh;
    ZeusBuf dbg_line, dbg_info, dbg_abbrev, rela_dbg_line, rela_dbg_info;
    ZeusDwarfRelocList eh_rlist, line_rlist, info_rlist;
    uint32_t *sym_map = NULL;
    uint8_t *sym_ref = NULL;
    uint32_t *rv_lo_syms = NULL;
    uint32_t ctor_cnt = 0u, dtor_cnt = 0u;
    ZeusObjInitEntry *ctors = NULL, *dtors = NULL;
    zeus_buf_init(&shstrtab);
    zeus_buf_init(&strtab);
    zeus_buf_init(&symtab);
    zeus_buf_init(&rela_text);
    zeus_buf_init(&rela_data);
    zeus_buf_init(&rela_tdata);
    zeus_buf_init(&out);
    zeus_buf_init(&init_arr);
    zeus_buf_init(&fini_arr);
    zeus_buf_init(&rela_init_arr);
    zeus_buf_init(&rela_fini_arr);
    zeus_buf_init(&eh_frame);
    zeus_buf_init(&rela_eh);
    zeus_buf_init(&dbg_line);
    zeus_buf_init(&dbg_info);
    zeus_buf_init(&dbg_abbrev);
    zeus_buf_init(&rela_dbg_line);
    zeus_buf_init(&rela_dbg_info);
    zeus_dwarf_relocs_init(&eh_rlist);
    zeus_dwarf_relocs_init(&line_rlist);
    zeus_dwarf_relocs_init(&info_rlist);
    if (!zeus_buf_push_u8(&shstrtab, 0u) || !zeus_buf_push_u8(&strtab, 0u)) {
        goto fail;
    }

    if (obj->func_count > 0u) {
        if (!zeus_dwarf_build_eh_frame(obj, 0u, 0u, true, &eh_frame, &eh_rlist)) { goto fail; }
    }
    if (obj->emit_debug_info && obj->text.len > 0u) {
        if (!zeus_dwarf_build_line(obj, 0u, true, &dbg_line, &line_rlist) ||
            !zeus_dwarf_build_info(obj, 0u, true, &dbg_info, &dbg_abbrev, &info_rlist)) {
            goto fail;
        }
    }

    ElfSecSpec secs[32];
    uint32_t nsecs = 0u;
    uint16_t sec_idx[7] = {0u, 0u, 0u, 0u, 0u, 0u, 0u};
    uint16_t init_arr_sec_idx = 0u;
    uint16_t fini_arr_sec_idx = 0u;
    uint16_t eh_sec_idx = 0u;
    uint16_t dbg_line_sec_idx = 0u;
    uint16_t dbg_info_sec_idx = 0u;
    uint16_t dbg_abbrev_sec_idx = 0u;

    /* [0] SHT_NULL */
    memset(&secs[nsecs++], 0, sizeof(ElfSecSpec));

    /* [1] .text (always present) */
    {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".text", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_PROGBITS;
        s->sh_flags = SHF_ALLOC | SHF_EXECINSTR;
        s->sh_size = text_copy.len;
        s->sh_addralign = 16u;
        s->bytes = text_copy.data;
        sec_idx[ZEUS_SEC_TEXT] = (uint16_t)nsecs++;
    }
    if (obj->rodata.len > 0u) {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".rodata", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_PROGBITS;
        s->sh_flags = SHF_ALLOC;
        s->sh_size = obj->rodata.len;
        s->sh_addralign = elf_norm_align(obj->rodata_align, 64u);
        s->bytes = obj->rodata.data;
        sec_idx[ZEUS_SEC_RODATA] = (uint16_t)nsecs++;
    }
    if (data_copy.len > 0u) {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".data", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_PROGBITS;
        s->sh_flags = SHF_ALLOC | SHF_WRITE;
        s->sh_size = data_copy.len;
        s->sh_addralign = elf_norm_align(obj->data_align, 64u);
        s->bytes = data_copy.data;
        sec_idx[ZEUS_SEC_DATA] = (uint16_t)nsecs++;
    }
    if (obj->bss_size > 0u) {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".bss", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_NOBITS;
        s->sh_flags = SHF_ALLOC | SHF_WRITE;
        s->sh_size = obj->bss_size;
        s->sh_addralign = elf_norm_align(obj->bss_align, 64u);
        s->bytes = NULL;
        sec_idx[ZEUS_SEC_BSS] = (uint16_t)nsecs++;
    }
    if (obj->tdata.len > 0u) {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".tdata", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_PROGBITS;
        s->sh_flags = SHF_ALLOC | SHF_WRITE | SHF_TLS;
        s->sh_size = obj->tdata.len;
        s->sh_addralign = elf_norm_align(obj->tls_align, 8u);
        s->bytes = obj->tdata.data;
        sec_idx[ZEUS_SEC_TDATA] = (uint16_t)nsecs++;
    }
    if (obj->tbss_size > 0u) {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".tbss", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_NOBITS;
        s->sh_flags = SHF_ALLOC | SHF_WRITE | SHF_TLS;
        s->sh_size = obj->tbss_size;
        s->sh_addralign = elf_norm_align(obj->tls_align, 8u);
        s->bytes = NULL;
        sec_idx[ZEUS_SEC_TBSS] = (uint16_t)nsecs++;
    }

    /* .init_array and .fini_array for __attribute__((constructor/destructor)) */
    if (obj->init_count > 0u) {
        ctors = (ZeusObjInitEntry *)malloc(sizeof(ZeusObjInitEntry) * obj->init_count);
        dtors = (ZeusObjInitEntry *)malloc(sizeof(ZeusObjInitEntry) * obj->init_count);
        if (ctors == NULL || dtors == NULL) { goto fail; }
        for (uint32_t i = 0u; i < obj->init_count; i++) {
            if (obj->inits[i].sym_idx >= obj->sym_count) { continue; }
            if (obj->inits[i].is_dtor) { dtors[dtor_cnt++] = obj->inits[i]; }
            else { ctors[ctor_cnt++] = obj->inits[i]; }
        }
        for (uint32_t i = 1u; i < ctor_cnt; i++) {
            ZeusObjInitEntry key = ctors[i];
            uint32_t j = i;
            while (j > 0u && ctors[j - 1u].priority > key.priority) {
                ctors[j] = ctors[j - 1u];
                j--;
            }
            ctors[j] = key;
        }
        for (uint32_t i = 1u; i < dtor_cnt; i++) {
            ZeusObjInitEntry key = dtors[i];
            uint32_t j = i;
            while (j > 0u && dtors[j - 1u].priority > key.priority) {
                dtors[j] = dtors[j - 1u];
                j--;
            }
            dtors[j] = key;
        }
        if (ctor_cnt > 0u) {
            if (!zeus_buf_push_zero(&init_arr, (size_t)ctor_cnt * 8u)) { goto fail; }
            ElfSecSpec *s = &secs[nsecs];
            memset(s, 0, sizeof(*s));
            if (!strtab_add(&shstrtab, ".init_array", &s->sh_name)) { goto fail; }
            s->sh_type = SHT_INIT_ARRAY;
            s->sh_flags = SHF_ALLOC | SHF_WRITE;
            s->sh_size = init_arr.len;
            s->sh_addralign = 8u;
            s->sh_entsize = 8u;
            s->bytes = init_arr.data;
            init_arr_sec_idx = (uint16_t)nsecs++;
        }
        if (dtor_cnt > 0u) {
            if (!zeus_buf_push_zero(&fini_arr, (size_t)dtor_cnt * 8u)) { goto fail; }
            ElfSecSpec *s = &secs[nsecs];
            memset(s, 0, sizeof(*s));
            if (!strtab_add(&shstrtab, ".fini_array", &s->sh_name)) { goto fail; }
            s->sh_type = SHT_FINI_ARRAY;
            s->sh_flags = SHF_ALLOC | SHF_WRITE;
            s->sh_size = fini_arr.len;
            s->sh_addralign = 8u;
            s->sh_entsize = 8u;
            s->bytes = fini_arr.data;
            fini_arr_sec_idx = (uint16_t)nsecs++;
        }
    }

    /* .eh_frame (CFI unwind tables) */
    if (eh_frame.len > 0u) {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".eh_frame", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_PROGBITS;
        s->sh_flags = SHF_ALLOC;
        s->sh_size = eh_frame.len;
        s->sh_addralign = 8u;
        s->bytes = eh_frame.data;
        eh_sec_idx = (uint16_t)nsecs++;
    }

    /* Optional DWARF 4 debug sections (-g) */
    if (dbg_line.len > 0u) {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".debug_line", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_PROGBITS;
        s->sh_flags = 0u;
        s->sh_size = dbg_line.len;
        s->sh_addralign = 1u;
        s->bytes = dbg_line.data;
        dbg_line_sec_idx = (uint16_t)nsecs++;
    }
    if (dbg_info.len > 0u) {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".debug_info", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_PROGBITS;
        s->sh_flags = 0u;
        s->sh_size = dbg_info.len;
        s->sh_addralign = 1u;
        s->bytes = dbg_info.data;
        dbg_info_sec_idx = (uint16_t)nsecs++;
    }
    if (dbg_abbrev.len > 0u) {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".debug_abbrev", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_PROGBITS;
        s->sh_flags = 0u;
        s->sh_size = dbg_abbrev.len;
        s->sh_addralign = 1u;
        s->bytes = dbg_abbrev.data;
        dbg_abbrev_sec_idx = (uint16_t)nsecs++;
    }

    /* Optional embedded ZIR1 ThinLTO SSA IR section (.zeus.ir, non-ALLOC) */
    if (obj->lto_ir.len > 0u) {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".zeus.ir", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_PROGBITS;
        s->sh_flags = 0u;
        s->sh_size = obj->lto_ir.len;
        s->sh_addralign = 4u;
        s->bytes = obj->lto_ir.data;
        nsecs++;
    }

    /* .note.GNU-stack (non-executable stack marker for Linux ld/lld) */
    {
        ElfSecSpec *s = &secs[nsecs];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".note.GNU-stack", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_PROGBITS;
        s->sh_flags = 0u;
        s->sh_size = 0u;
        s->sh_addralign = 1u;
        nsecs++;
    }

    /* 2. Build .symtab with strict ELF ordering: STN_UNDEF, all STB_LOCAL, then all STB_GLOBAL.
     * Omit unreferenced undefined externals (e.g. unused libc prototypes from <stdio.h>) so GNU ld
     * never emits spurious linker warnings on uncalled functions like tmpnam/tempnam. */
    sym_map = (uint32_t *)calloc(obj->sym_count > 0u ? obj->sym_count : 1u,
                                 sizeof(uint32_t));
    sym_ref = (uint8_t *)calloc(obj->sym_count > 0u ? obj->sym_count : 1u, 1u);
    if (sym_map == NULL || sym_ref == NULL) {
        goto fail;
    }
    for (uint32_t i = 0u; i < obj->reloc_count; i++) {
        if (obj->relocs[i].sym_idx < obj->sym_count) {
            sym_ref[obj->relocs[i].sym_idx] = 1u;
        }
    }
    for (uint32_t i = 0u; i < ctor_cnt; i++) { sym_ref[ctors[i].sym_idx] = 1u; }
    for (uint32_t i = 0u; i < dtor_cnt; i++) { sym_ref[dtors[i].sym_idx] = 1u; }

    /* Index 0: mandatory STN_UNDEF */
    if (!push_elf64_sym(&symtab, 0u, STB_LOCAL, STT_NOTYPE, 0u, SHN_UNDEF, 0u, 0u)) { goto fail; }
    uint32_t cur_sym = 1u;
    /* Index 1: STT_SECTION for .text (used by .rela.eh_frame and .rela.debug_*) */
    uint32_t text_sec_sym = cur_sym++;
    if (!push_elf64_sym(&symtab, 0u, STB_LOCAL, STT_SECTION, 0u, sec_idx[ZEUS_SEC_TEXT], 0u, 0u)) {
        goto fail;
    }

    /* Pass A: STB_LOCAL defined symbols */
    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        const ZeusObjSym *s = &obj->syms[i];
        if (!(s->is_defined && !s->is_global)) { continue; }
        uint32_t st_name = 0u;
        if (!strtab_add(&strtab, s->name.ptr, &st_name)) { goto fail; }
        uint8_t stype = (s->section == ZEUS_SEC_TEXT) ? STT_FUNC
                      : (s->is_tls || s->section == ZEUS_SEC_TDATA || s->section == ZEUS_SEC_TBSS)
                            ? STT_TLS : STT_OBJECT;
        if (cur_sym == UINT32_MAX ||
            !push_elf64_sym(&symtab, st_name, STB_LOCAL, stype, 0u, sec_idx[s->section], s->offset, 0u)) {
            goto fail;
        }
        sym_map[i] = cur_sym++;
    }
    /* Pass A2 (RISC-V): local STT_NOTYPE label per AUIPC for R_RISCV_PCREL_LO12_* (addend=0) */
    if (e_machine == EM_RISCV && obj->reloc_count > 0u) {
        rv_lo_syms = (uint32_t *)calloc(obj->reloc_count, sizeof(uint32_t));
        if (rv_lo_syms == NULL) {
            goto fail;
        }
        for (uint32_t i = 0u; i < obj->reloc_count; i++) {
            const ZeusObjReloc *r = &obj->relocs[i];
            if (r->section == ZEUS_SEC_TEXT &&
                (r->kind == ZEUS_RELOC_RV64_PCREL_LO12_I ||
                 r->kind == ZEUS_RELOC_RV64_PCREL_LO12_S)) {
                if (cur_sym == UINT32_MAX ||
                    !push_elf64_sym(&symtab, 0u, STB_LOCAL, STT_NOTYPE, 0u,
                                    sec_idx[ZEUS_SEC_TEXT], (uint64_t)r->addend, 0u)) {
                    goto fail;
                }
                rv_lo_syms[i] = cur_sym++;
            }
        }
    }
    uint32_t first_global_sym = cur_sym;

    /* Pass B: STB_GLOBAL symbols (defined globals + referenced undefined externals) */
    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        const ZeusObjSym *s = &obj->syms[i];
        if (s->is_defined && !s->is_global) { continue; }
        if (!s->is_defined && sym_ref[i] == 0u) { continue; }
        uint32_t st_name = 0u;
        if (!strtab_add(&strtab, s->name.ptr, &st_name)) { goto fail; }
        uint8_t sbind = s->is_weak ? 2u /* STB_WEAK */ : STB_GLOBAL;
        uint8_t sother = 0u;
        if (s->is_defined) {
            if (s->is_hidden) { sother = 2u; /* STV_HIDDEN */ }
            else if (s->is_protected) { sother = 3u; /* STV_PROTECTED */ }
        }
        if (cur_sym == UINT32_MAX) { goto fail; }
        if (s->is_defined) {
            uint8_t stype = (s->section == ZEUS_SEC_TEXT) ? STT_FUNC
                          : (s->is_tls || s->section == ZEUS_SEC_TDATA || s->section == ZEUS_SEC_TBSS)
                                ? STT_TLS : STT_OBJECT;
            if (!push_elf64_sym(&symtab, st_name, sbind, stype, sother, sec_idx[s->section],
                                s->offset, 0u)) {
                goto fail;
            }
        } else {
            uint8_t stype = s->is_tls ? STT_TLS : STT_NOTYPE;
            if (!push_elf64_sym(&symtab, st_name, sbind, stype, 0u, SHN_UNDEF, 0u, 0u)) {
                goto fail;
            }
        }
        sym_map[i] = cur_sym++;
    }
    free(sym_ref);
    sym_ref = NULL;

    /* 3. Build .rela.text and .rela.data */
    for (uint32_t i = 0u; i < obj->reloc_count; i++) {
        const ZeusObjReloc *r = &obj->relocs[i];
        if (r->sym_idx >= obj->sym_count) { continue; }
        const ZeusObjSym *sym = &obj->syms[r->sym_idx];
        uint32_t esym = sym_map[r->sym_idx];
        bool is_local_defined = sym->is_defined && !sym->is_global;

        if (r->section == ZEUS_SEC_TEXT) {
            if (e_machine == EM_AARCH64) {
                if (r->kind == ZEUS_RELOC_ARM64_CALL26) {
                    if (r->offset + 4u > text_copy.len) { goto fail; }
                    uint32_t w = zeus_read_le32(text_copy.data + r->offset);
                    uint32_t rtype = ((w & 0xfc000000u) == 0x14000000u)
                                         ? R_AARCH64_JUMP26
                                         : R_AARCH64_CALL26;
                    if (!push_elf64_rela(&rela_text, r->offset, esym, rtype, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_ADRP21) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym,
                                         R_AARCH64_ADR_PREL_PG_HI21, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_ADD_LO12) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym,
                                         R_AARCH64_ADD_ABS_LO12_NC, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_GOT_ADRP) {
                    uint32_t rtype = is_local_defined ? R_AARCH64_ADR_PREL_PG_HI21
                                                      : R_AARCH64_ADR_GOT_PAGE;
                    if (!push_elf64_rela(&rela_text, r->offset, esym, rtype,
                                         is_local_defined ? r->addend : 0)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_GOT_LD64) {
                    if (is_local_defined) {
                        if (r->offset + 4u > text_copy.len) { goto fail; }
                        uint32_t existing = zeus_read_le32(text_copy.data + (size_t)r->offset);
                        uint32_t rd = existing & 31u;
                        uint32_t rn = (existing >> 5) & 31u;
                        if (!zeus_buf_patch_le32(&text_copy, (size_t)r->offset,
                                                 arm64_add_imm(true, rd, rn, 0u, false)) ||
                            !push_elf64_rela(&rela_text, r->offset, esym,
                                             R_AARCH64_ADD_ABS_LO12_NC, r->addend)) {
                            goto fail;
                        }
                    } else {
                        if (!push_elf64_rela(&rela_text, r->offset, esym,
                                             R_AARCH64_LD64_GOT_LO12_NC, 0)) { goto fail; }
                    }
                } else if (r->kind == ZEUS_RELOC_ARM64_TLSLE_HI12) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym,
                                         R_AARCH64_TLSLE_ADD_TPREL_HI12, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_TLSLE_LO12) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym,
                                         R_AARCH64_TLSLE_ADD_TPREL_LO12_NC, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_TLSDESC_ADR_PAGE21) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym,
                                         R_AARCH64_TLSDESC_ADR_PAGE21, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_TLSDESC_LD64_LO12) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym,
                                         R_AARCH64_TLSDESC_LD64_LO12, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_TLSDESC_ADD_LO12) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym,
                                         R_AARCH64_TLSDESC_ADD_LO12, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_TLSDESC_CALL) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym,
                                         R_AARCH64_TLSDESC_CALL, r->addend)) { goto fail; }
                }
            } else if (e_machine == EM_X86_64) {
                if (r->kind == ZEUS_RELOC_X86_64_BRANCH32) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym, 4u /* R_X86_64_PLT32 */,
                                         r->addend - 4)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_X86_64_RIP32) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym, 2u /* R_X86_64_PC32 */,
                                         r->addend - 4)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_X86_64_TPOFF32) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym, 23u /* R_X86_64_TPOFF32 */,
                                         r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_X86_64_TLSGD) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym, R_X86_64_TLSGD,
                                         r->addend - 4)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_X86_64_GOTPCREL) {
                    if (is_local_defined) {
                        if (r->offset >= 2u && r->offset <= text_copy.len &&
                            text_copy.data[r->offset - 2u] == 0x8bu) {
                            text_copy.data[r->offset - 2u] = 0x8du;
                        }
                        if (!push_elf64_rela(&rela_text, r->offset, esym, 2u /* R_X86_64_PC32 */,
                                             r->addend - 4)) { goto fail; }
                    } else {
                        if (!push_elf64_rela(&rela_text, r->offset, esym, 9u /* R_X86_64_GOTPCREL */,
                                             -4)) { goto fail; }
                    }
                }
            } else if (e_machine == EM_RISCV) {
                if (r->kind == ZEUS_RELOC_RV64_CALL_PLT) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym, R_RISCV_CALL_PLT, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_RV64_PCREL_HI20) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym, R_RISCV_PCREL_HI20, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_RV64_GOT_HI20) {
                    if (is_local_defined) {
                        if (!push_elf64_rela(&rela_text, r->offset, esym, R_RISCV_PCREL_HI20, r->addend)) {
                            goto fail;
                        }
                        if (r->offset + 8u <= text_copy.len) {
                            uint32_t lo_w = zeus_read_le32(text_copy.data + (size_t)r->offset + 4u);
                            uint32_t rd = (lo_w >> 7) & 31u;
                            uint32_t rs1 = (lo_w >> 15) & 31u;
                            if (!zeus_buf_patch_le32(&text_copy, (size_t)r->offset + 4u, rv64_addi(rd, rs1, 0))) {
                                goto fail;
                            }
                        }
                    } else {
                        if (!push_elf64_rela(&rela_text, r->offset, esym, R_RISCV_GOT_HI20, 0)) { goto fail; }
                    }
                } else if (r->kind == ZEUS_RELOC_RV64_TLS_GD_HI20) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym, R_RISCV_TLS_GD_HI20, 0)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_RV64_PCREL_LO12_I) {
                    uint32_t lsym = (rv_lo_syms != NULL && rv_lo_syms[i] != 0u) ? rv_lo_syms[i] : text_sec_sym;
                    if (!push_elf64_rela(&rela_text, r->offset, lsym, R_RISCV_PCREL_LO12_I, 0)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_RV64_PCREL_LO12_S) {
                    uint32_t lsym = (rv_lo_syms != NULL && rv_lo_syms[i] != 0u) ? rv_lo_syms[i] : text_sec_sym;
                    if (!push_elf64_rela(&rela_text, r->offset, lsym, R_RISCV_PCREL_LO12_S, 0)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_RV64_TPREL_HI20) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym, R_RISCV_TPREL_HI20, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_RV64_TPREL_ADD) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym, R_RISCV_TPREL_ADD, r->addend)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_RV64_TPREL_LO12_I) {
                    if (!push_elf64_rela(&rela_text, r->offset, esym, R_RISCV_TPREL_LO12_I, r->addend)) { goto fail; }
                }
            }
        } else if (r->section == ZEUS_SEC_DATA && r->kind == ZEUS_RELOC_ABS64) {
            uint32_t rtype = (e_machine == EM_AARCH64) ? R_AARCH64_ABS64
                           : (e_machine == EM_RISCV) ? R_RISCV_64 : 1u;
            if (!push_elf64_rela(&rela_data, r->offset, esym, rtype, r->addend)) { goto fail; }
        } else if (r->section == ZEUS_SEC_TDATA && r->kind == ZEUS_RELOC_ABS64) {
            uint32_t rtype = (e_machine == EM_AARCH64) ? R_AARCH64_ABS64
                           : (e_machine == EM_RISCV) ? R_RISCV_64 : 1u;
            if (!push_elf64_rela(&rela_tdata, r->offset, esym, rtype, r->addend)) { goto fail; }
        }
    }
    {
        uint32_t abs64_rt = (e_machine == EM_AARCH64) ? R_AARCH64_ABS64
                          : (e_machine == EM_RISCV) ? R_RISCV_64 : 1u;
        for (uint32_t i = 0u; i < ctor_cnt; i++) {
            if (!push_elf64_rela(&rela_init_arr, (uint64_t)i * 8u, sym_map[ctors[i].sym_idx], abs64_rt, 0)) {
                goto fail;
            }
        }
        for (uint32_t i = 0u; i < dtor_cnt; i++) {
            if (!push_elf64_rela(&rela_fini_arr, (uint64_t)i * 8u, sym_map[dtors[i].sym_idx], abs64_rt, 0)) {
                goto fail;
            }
        }
    }
    free(ctors);
    free(dtors);
    ctors = NULL;
    dtors = NULL;
    free(sym_map);
    sym_map = NULL;
    free(rv_lo_syms);
    rv_lo_syms = NULL;

    /* 3b. Build .rela.eh_frame, .rela.debug_line, .rela.debug_info */
    {
        uint32_t prel32_rt = (e_machine == EM_AARCH64) ? R_AARCH64_PREL32
                           : (e_machine == EM_RISCV) ? R_RISCV_32_PCREL : 2u;
        uint32_t abs64_rt = (e_machine == EM_AARCH64) ? R_AARCH64_ABS64
                          : (e_machine == EM_RISCV) ? R_RISCV_64 : 1u;
        for (size_t i = 0u; i < eh_rlist.count; i++) {
            if (!push_elf64_rela(&rela_eh, eh_rlist.data[i].offset, text_sec_sym,
                                 prel32_rt, eh_rlist.data[i].addend)) { goto fail; }
        }
        for (size_t i = 0u; i < line_rlist.count; i++) {
            if (!push_elf64_rela(&rela_dbg_line, line_rlist.data[i].offset, text_sec_sym,
                                 abs64_rt, line_rlist.data[i].addend)) { goto fail; }
        }
        for (size_t i = 0u; i < info_rlist.count; i++) {
            if (!push_elf64_rela(&rela_dbg_info, info_rlist.data[i].offset, text_sec_sym,
                                 abs64_rt, info_rlist.data[i].addend)) { goto fail; }
        }
    }

    /* 4. Register .symtab, .strtab, .rela.*, .shstrtab section headers */
    uint32_t symtab_idx = nsecs++;
    uint32_t strtab_idx = nsecs++;
    uint32_t rela_text_idx = 0u;
    uint32_t rela_data_idx = 0u;
    uint32_t rela_tdata_idx = 0u;
    uint32_t rela_init_idx = 0u;
    uint32_t rela_fini_idx = 0u;
    uint32_t rela_eh_idx = 0u;
    uint32_t rela_dbg_line_idx = 0u;
    uint32_t rela_dbg_info_idx = 0u;
    if (rela_text.len > 0u) { rela_text_idx = nsecs++; }
    if (rela_data.len > 0u) { rela_data_idx = nsecs++; }
    if (rela_tdata.len > 0u && sec_idx[ZEUS_SEC_TDATA] != 0u) { rela_tdata_idx = nsecs++; }
    if (rela_init_arr.len > 0u && init_arr_sec_idx != 0u) { rela_init_idx = nsecs++; }
    if (rela_fini_arr.len > 0u && fini_arr_sec_idx != 0u) { rela_fini_idx = nsecs++; }
    if (rela_eh.len > 0u && eh_sec_idx != 0u) { rela_eh_idx = nsecs++; }
    if (rela_dbg_line.len > 0u && dbg_line_sec_idx != 0u) { rela_dbg_line_idx = nsecs++; }
    if (rela_dbg_info.len > 0u && dbg_info_sec_idx != 0u) { rela_dbg_info_idx = nsecs++; }
    uint32_t shstrtab_idx = nsecs++;

    {
        ElfSecSpec *s = &secs[symtab_idx];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".symtab", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_SYMTAB;
        s->sh_size = symtab.len;
        s->sh_link = strtab_idx;
        s->sh_info = first_global_sym;
        s->sh_addralign = 8u;
        s->sh_entsize = 24u;
        s->bytes = symtab.data;
    }
    {
        ElfSecSpec *s = &secs[strtab_idx];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".strtab", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_STRTAB;
        s->sh_size = strtab.len;
        s->sh_addralign = 1u;
        s->bytes = strtab.data;
    }
    if (rela_text_idx != 0u) {
        ElfSecSpec *s = &secs[rela_text_idx];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".rela.text", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_RELA;
        s->sh_flags = SHF_INFO_LINK;
        s->sh_size = rela_text.len;
        s->sh_link = symtab_idx;
        s->sh_info = sec_idx[ZEUS_SEC_TEXT];
        s->sh_addralign = 8u;
        s->sh_entsize = 24u;
        s->bytes = rela_text.data;
    }
    if (rela_data_idx != 0u) {
        ElfSecSpec *s = &secs[rela_data_idx];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".rela.data", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_RELA;
        s->sh_flags = SHF_INFO_LINK;
        s->sh_size = rela_data.len;
        s->sh_link = symtab_idx;
        s->sh_info = sec_idx[ZEUS_SEC_DATA];
        s->sh_addralign = 8u;
        s->sh_entsize = 24u;
        s->bytes = rela_data.data;
    }
    if (rela_tdata_idx != 0u) {
        ElfSecSpec *s = &secs[rela_tdata_idx];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".rela.tdata", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_RELA;
        s->sh_flags = SHF_INFO_LINK;
        s->sh_size = rela_tdata.len;
        s->sh_link = symtab_idx;
        s->sh_info = sec_idx[ZEUS_SEC_TDATA];
        s->sh_addralign = 8u;
        s->sh_entsize = 24u;
        s->bytes = rela_tdata.data;
    }
    if (rela_init_idx != 0u) {
        ElfSecSpec *s = &secs[rela_init_idx];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".rela.init_array", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_RELA;
        s->sh_flags = SHF_INFO_LINK;
        s->sh_size = rela_init_arr.len;
        s->sh_link = symtab_idx;
        s->sh_info = init_arr_sec_idx;
        s->sh_addralign = 8u;
        s->sh_entsize = 24u;
        s->bytes = rela_init_arr.data;
    }
    if (rela_fini_idx != 0u) {
        ElfSecSpec *s = &secs[rela_fini_idx];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".rela.fini_array", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_RELA;
        s->sh_flags = SHF_INFO_LINK;
        s->sh_size = rela_fini_arr.len;
        s->sh_link = symtab_idx;
        s->sh_info = fini_arr_sec_idx;
        s->sh_addralign = 8u;
        s->sh_entsize = 24u;
        s->bytes = rela_fini_arr.data;
    }
    if (rela_eh_idx != 0u) {
        ElfSecSpec *s = &secs[rela_eh_idx];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".rela.eh_frame", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_RELA;
        s->sh_flags = SHF_INFO_LINK;
        s->sh_size = rela_eh.len;
        s->sh_link = symtab_idx;
        s->sh_info = eh_sec_idx;
        s->sh_addralign = 8u;
        s->sh_entsize = 24u;
        s->bytes = rela_eh.data;
    }
    if (rela_dbg_line_idx != 0u) {
        ElfSecSpec *s = &secs[rela_dbg_line_idx];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".rela.debug_line", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_RELA;
        s->sh_flags = SHF_INFO_LINK;
        s->sh_size = rela_dbg_line.len;
        s->sh_link = symtab_idx;
        s->sh_info = dbg_line_sec_idx;
        s->sh_addralign = 8u;
        s->sh_entsize = 24u;
        s->bytes = rela_dbg_line.data;
    }
    if (rela_dbg_info_idx != 0u) {
        ElfSecSpec *s = &secs[rela_dbg_info_idx];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".rela.debug_info", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_RELA;
        s->sh_flags = SHF_INFO_LINK;
        s->sh_size = rela_dbg_info.len;
        s->sh_link = symtab_idx;
        s->sh_info = dbg_info_sec_idx;
        s->sh_addralign = 8u;
        s->sh_entsize = 24u;
        s->bytes = rela_dbg_info.data;
    }
    {
        ElfSecSpec *s = &secs[shstrtab_idx];
        memset(s, 0, sizeof(*s));
        if (!strtab_add(&shstrtab, ".shstrtab", &s->sh_name)) { goto fail; }
        s->sh_type = SHT_STRTAB;
        s->sh_size = shstrtab.len;
        s->sh_addralign = 1u;
        s->bytes = shstrtab.data;
    }

    /* 5. Compute file offsets for every section and section header table */
    uint64_t fcur = 64u; /* sizeof(Elf64_Ehdr) */
    for (uint32_t i = 1u; i < nsecs; i++) {
        uint64_t al = secs[i].sh_addralign > 0u ? secs[i].sh_addralign : 1u;
        uint64_t file_al = al > 4096u ? 4096u : al;
        if (secs[i].sh_type == SHT_NOBITS) {
            if (!zeus_align_up_u64(fcur, file_al, &secs[i].sh_offset)) { goto fail; }
            continue;
        }
        if (!zeus_align_up_u64(fcur, file_al, &fcur)) { goto fail; }
        secs[i].sh_offset = fcur;
        if (!zeus_add_u64(fcur, secs[i].sh_size, &fcur)) { goto fail; }
    }
    uint64_t shoff = 0u;
    if (!zeus_align_up_u64(fcur, 8u, &shoff)) { goto fail; }

    /* 6. Assemble ELF64 image */
    /* Elf64_Ehdr (64 bytes) */
    static const uint8_t k_ident[16] = {
        0x7fu, 'E', 'L', 'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ELFOSABI_NONE,
        0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
    };
    if (!zeus_buf_push_bytes(&out, k_ident, 16u) ||
        !zeus_buf_push_le16(&out, ET_REL) ||
        !zeus_buf_push_le16(&out, e_machine) ||
        !zeus_buf_push_le32(&out, EV_CURRENT) ||
        !zeus_buf_push_le64(&out, 0u) ||      /* e_entry */
        !zeus_buf_push_le64(&out, 0u) ||      /* e_phoff */
        !zeus_buf_push_le64(&out, shoff) ||   /* e_shoff */
        !zeus_buf_push_le32(&out, e_flags) || /* e_flags */
        !zeus_buf_push_le16(&out, 64u) ||     /* e_ehsize */
        !zeus_buf_push_le16(&out, 0u) ||      /* e_phentsize */
        !zeus_buf_push_le16(&out, 0u) ||      /* e_phnum */
        !zeus_buf_push_le16(&out, 64u) ||     /* e_shentsize */
        !zeus_buf_push_le16(&out, (uint16_t)nsecs) ||
        !zeus_buf_push_le16(&out, (uint16_t)shstrtab_idx)) {
        goto fail;
    }

    /* Section contents */
    for (uint32_t i = 1u; i < nsecs; i++) {
        if (secs[i].sh_type == SHT_NOBITS || secs[i].sh_size == 0u) { continue; }
        if (out.len > secs[i].sh_offset) { goto fail; }
        if (out.len < secs[i].sh_offset) {
            if (!zeus_buf_push_zero(&out, (size_t)(secs[i].sh_offset - out.len))) { goto fail; }
        }
        if (!zeus_buf_push_bytes(&out, secs[i].bytes, (size_t)secs[i].sh_size)) { goto fail; }
    }

    /* Section header table */
    if (out.len > shoff) { goto fail; }
    if (out.len < shoff) {
        if (!zeus_buf_push_zero(&out, (size_t)(shoff - out.len))) { goto fail; }
    }
    for (uint32_t i = 0u; i < nsecs; i++) {
        const ElfSecSpec *s = &secs[i];
        if (!zeus_buf_push_le32(&out, s->sh_name) ||
            !zeus_buf_push_le32(&out, s->sh_type) ||
            !zeus_buf_push_le64(&out, s->sh_flags) ||
            !zeus_buf_push_le64(&out, s->sh_addr) ||
            !zeus_buf_push_le64(&out, s->sh_offset) ||
            !zeus_buf_push_le64(&out, s->sh_size) ||
            !zeus_buf_push_le32(&out, s->sh_link) ||
            !zeus_buf_push_le32(&out, s->sh_info) ||
            !zeus_buf_push_le64(&out, s->sh_addralign) ||
            !zeus_buf_push_le64(&out, s->sh_entsize)) {
            goto fail;
        }
    }

    FILE *fp = fopen(out_path, "wb");
    if (fp == NULL) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "cannot open output file '%s'", out_path);
        goto fail;
    }
    bool w_ok = (out.len == 0u || fwrite(out.data, 1u, out.len, fp) == out.len);
    if (fclose(fp) != 0) { w_ok = false; }
    if (!w_ok) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "failed writing ELF object '%s'", out_path);
        goto fail;
    }

    (void)dbg_abbrev_sec_idx;
    zeus_buf_free(&out);
    zeus_buf_free(&shstrtab);
    zeus_buf_free(&strtab);
    zeus_buf_free(&symtab);
    zeus_buf_free(&rela_text);
    zeus_buf_free(&rela_data);
    zeus_buf_free(&rela_tdata);
    zeus_buf_free(&init_arr);
    zeus_buf_free(&fini_arr);
    zeus_buf_free(&rela_init_arr);
    zeus_buf_free(&rela_fini_arr);
    zeus_buf_free(&eh_frame);
    zeus_buf_free(&rela_eh);
    zeus_buf_free(&dbg_line);
    zeus_buf_free(&dbg_info);
    zeus_buf_free(&dbg_abbrev);
    zeus_buf_free(&rela_dbg_line);
    zeus_buf_free(&rela_dbg_info);
    zeus_dwarf_relocs_free(&eh_rlist);
    zeus_dwarf_relocs_free(&line_rlist);
    zeus_dwarf_relocs_free(&info_rlist);
    zeus_buf_free(&text_copy);
    zeus_buf_free(&data_copy);
    return true;

fail:
    free(ctors);
    free(dtors);
    free(sym_map);
    free(sym_ref);
    free(rv_lo_syms);
    zeus_buf_free(&out);
    zeus_buf_free(&shstrtab);
    zeus_buf_free(&strtab);
    zeus_buf_free(&symtab);
    zeus_buf_free(&rela_text);
    zeus_buf_free(&rela_data);
    zeus_buf_free(&rela_tdata);
    zeus_buf_free(&init_arr);
    zeus_buf_free(&fini_arr);
    zeus_buf_free(&rela_init_arr);
    zeus_buf_free(&rela_fini_arr);
    zeus_buf_free(&eh_frame);
    zeus_buf_free(&rela_eh);
    zeus_buf_free(&dbg_line);
    zeus_buf_free(&dbg_info);
    zeus_buf_free(&dbg_abbrev);
    zeus_buf_free(&rela_dbg_line);
    zeus_buf_free(&rela_dbg_info);
    zeus_dwarf_relocs_free(&eh_rlist);
    zeus_dwarf_relocs_free(&line_rlist);
    zeus_dwarf_relocs_free(&info_rlist);
    zeus_buf_free(&text_copy);
    zeus_buf_free(&data_copy);
    return false;
}
