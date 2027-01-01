#include "emit/macho.h"
#include "emit/dwarf.h"
#include "backend/arm64/arm64_enc.h"
#include "core/buf.h"
#include "core/zeus_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Mach-O 64-bit constants (pure ISO C11, zero host header dependency!) */
#define MH_MAGIC_64 0xfeedfacfu
#define CPU_TYPE_X86_64 0x01000007u
#define CPU_SUBTYPE_X86_64_ALL 3u
#define CPU_TYPE_ARM64 0x0100000cu
#define CPU_SUBTYPE_ARM64_ALL 0u
#define MH_OBJECT 1u
#define MH_SUBSECTIONS_VIA_SYMBOLS 0x00002000u

#define LC_SYMTAB 0x02u
#define LC_SEGMENT_64 0x19u
#define LC_BUILD_VERSION 0x32u

#define PLATFORM_MACOS 1u
#define S_ZEROFILL 0x00000001u
#define S_MOD_INIT_FUNC_POINTERS 0x00000009u
#define S_THREAD_LOCAL_REGULAR 0x00000011u
#define S_THREAD_LOCAL_ZEROFILL 0x00000012u
#define S_THREAD_LOCAL_VARIABLES 0x00000013u
#define S_ATTR_DEBUG 0x02000000u
#define S_ATTR_PURE_INSTRUCTIONS 0x80000000u
#define S_ATTR_SOME_INSTRUCTIONS 0x00000400u

#define N_EXT 0x01u
#define N_UNDF 0x00u
#define N_SECT 0x0eu

#define ARM64_RELOC_UNSIGNED 0u
#define ARM64_RELOC_BRANCH26 2u
#define ARM64_RELOC_PAGE21 3u
#define ARM64_RELOC_PAGEOFF12 4u
#define ARM64_RELOC_GOT_LOAD_PAGE21 5u
#define ARM64_RELOC_GOT_LOAD_PAGEOFF12 6u
#define ARM64_RELOC_TLVP_LOAD_PAGE21 8u
#define ARM64_RELOC_TLVP_LOAD_PAGEOFF12 9u
#define ARM64_RELOC_ADDEND 10u

#define X86_64_RELOC_UNSIGNED 0u
#define X86_64_RELOC_SIGNED 1u
#define X86_64_RELOC_BRANCH 2u
#define X86_64_RELOC_GOT_LOAD 3u
#define X86_64_RELOC_TLV 9u

static bool push_fixed_name16(ZeusBuf *b, const char *name) {
    uint8_t tmp[16];
    memset(tmp, 0, sizeof(tmp));
    size_t n = strlen(name);
    if (n > 16u) { n = 16u; }
    memcpy(tmp, name, n);
    return zeus_buf_push_bytes(b, tmp, 16u);
}

static bool macho_align_log2(uint32_t align, uint32_t min_log2, const char *sec_name,
                             const char *out_path, ZeusDiagList *diags, uint32_t *out_log2) {
    if (align > (UINT32_C(1) << 15)) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "macho: section '%s' alignment %u exceeds Mach-O maximum (32768)",
                       sec_name, (unsigned)align);
        return false;
    }
    uint32_t l2 = min_log2;
    while (l2 < 15u && (UINT32_C(1) << l2) < align) {
        l2++;
    }
    *out_log2 = l2;
    return true;
}

static bool macho_check_u32(uint64_t val, const char *what, const char *out_path,
                            ZeusDiagList *diags) {
    if (val > UINT32_MAX) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "macho: %s exceeds 32-bit Mach-O format limit", what);
        return false;
    }
    return true;
}

static bool push_macho_reloc(ZeusBuf *rbuf, uint64_t offset, uint32_t symnum, bool pcrel,
                             uint32_t len_log2, bool is_ext, uint32_t rtype,
                             const char *out_path, ZeusDiagList *diags) {
    if (offset > UINT32_MAX) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc,
                      "macho: relocation offset exceeds 32-bit limit");
        return false;
    }
    if (symnum > 0x00ffffffu) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "macho: relocation symbol index %u exceeds 24-bit Mach-O limit",
                       (unsigned)symnum);
        return false;
    }
    uint32_t info = (symnum & 0x00ffffffu) |
                    ((pcrel ? 1u : 0u) << 24) |
                    ((len_log2 & 3u) << 25) |
                    ((is_ext ? 1u : 0u) << 27) |
                    ((rtype & 0xfu) << 28);
    return zeus_buf_push_le32(rbuf, (uint32_t)offset) &&
           zeus_buf_push_le32(rbuf, info);
}

typedef struct MachoSectionSpec {
    ZeusSectionKind kind;
    const char *sectname;
    const char *segname;
    uint64_t addr;
    uint64_t size;
    uint32_t file_off;
    uint32_t align_log2;
    uint32_t reloff;
    uint32_t nreloc;
    uint32_t flags;
    const uint8_t *bytes;
} MachoSectionSpec;

bool zeus_emit_macho(const ZeusObjImage *obj, const char *out_path, ZeusDiagList *diags) {
    ZEUS_ASSERT(obj != NULL && out_path != NULL && diags != NULL);

    /* Copy mutable text and data buffers so Mach-O local-GOT relaxation & addends never mutate obj */
    ZeusBuf text_copy, data_copy;
    ZeusBuf cu_buf, cu_relocs, eh_buf, init_buf, init_relocs, dbg_line, dbg_info, dbg_abbrev;
    ZeusBuf tdata_copy, tdata_relocs, tvars_buf, tvars_relocs;
    ZeusBuf text_relocs, data_relocs, symtab, strtab, out;
    zeus_buf_init(&text_copy);
    zeus_buf_init(&data_copy);
    zeus_buf_init(&cu_buf);
    zeus_buf_init(&cu_relocs);
    zeus_buf_init(&eh_buf);
    zeus_buf_init(&init_buf);
    zeus_buf_init(&init_relocs);
    zeus_buf_init(&dbg_line);
    zeus_buf_init(&dbg_info);
    zeus_buf_init(&dbg_abbrev);
    zeus_buf_init(&tdata_copy);
    zeus_buf_init(&tdata_relocs);
    zeus_buf_init(&tvars_buf);
    zeus_buf_init(&tvars_relocs);
    zeus_buf_init(&text_relocs);
    zeus_buf_init(&data_relocs);
    zeus_buf_init(&symtab);
    zeus_buf_init(&strtab);
    zeus_buf_init(&out);
    bool write_ok = false;

    if ((obj->text.len > 0u && !zeus_buf_push_bytes(&text_copy, obj->text.data, obj->text.len)) ||
        (obj->data.len > 0u && !zeus_buf_push_bytes(&data_copy, obj->data.data, obj->data.len)) ||
        (obj->tdata.len > 0u && !zeus_buf_push_bytes(&tdata_copy, obj->tdata.data, obj->tdata.len))) {
        goto cleanup;
    }

    MachoSectionSpec secs[16];
    uint32_t nsects = 0u;
    uint8_t sec_index[7] = {0u, 0u, 0u, 0u, 0u, 0u, 0u};
    uint64_t sec_addr[7] = {0u, 0u, 0u, 0u, 0u, 0u, 0u};
    int tvars_idx = -1;
    int init_idx = -1;
    int cu_idx = -1;
    int eh_idx = -1;
    int dbg_line_idx = -1;
    int dbg_info_idx = -1;
    int dbg_abbrev_idx = -1;
    int lto_ir_idx = -1;

    /* __TEXT,__text always present as section 1 */
    {
        MachoSectionSpec *s = &secs[nsects++];
        memset(s, 0, sizeof(*s));
        s->kind = ZEUS_SEC_TEXT;
        s->sectname = "__text";
        s->segname = "__TEXT";
        s->size = text_copy.len;
        s->align_log2 = 2u;
        s->flags = S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS;
        sec_index[ZEUS_SEC_TEXT] = (uint8_t)nsects;
    }
    if (obj->rodata.len > 0u) {
        uint32_t al_log2 = 6u;
        if (!macho_align_log2(obj->rodata_align, 6u, "__const", out_path, diags, &al_log2)) {
            goto cleanup;
        }
        MachoSectionSpec *s = &secs[nsects++];
        memset(s, 0, sizeof(*s));
        s->kind = ZEUS_SEC_RODATA;
        s->sectname = "__const";
        s->segname = "__TEXT";
        s->size = obj->rodata.len;
        s->align_log2 = al_log2;
        s->flags = 0u;
        sec_index[ZEUS_SEC_RODATA] = (uint8_t)nsects;
    }
    if (data_copy.len > 0u) {
        uint32_t al_log2 = 6u;
        if (!macho_align_log2(obj->data_align, 6u, "__data", out_path, diags, &al_log2)) {
            goto cleanup;
        }
        MachoSectionSpec *s = &secs[nsects++];
        memset(s, 0, sizeof(*s));
        s->kind = ZEUS_SEC_DATA;
        s->sectname = "__data";
        s->segname = "__DATA";
        s->size = data_copy.len;
        s->align_log2 = al_log2;
        s->flags = 0u;
        sec_index[ZEUS_SEC_DATA] = (uint8_t)nsects;
    }
    if (obj->bss_size > 0u) {
        uint32_t al_log2 = 6u;
        if (!macho_align_log2(obj->bss_align, 6u, "__bss", out_path, diags, &al_log2)) {
            goto cleanup;
        }
        MachoSectionSpec *s = &secs[nsects++];
        memset(s, 0, sizeof(*s));
        s->kind = ZEUS_SEC_BSS;
        s->sectname = "__bss";
        s->segname = "__DATA";
        s->size = obj->bss_size;
        s->align_log2 = al_log2;
        s->flags = S_ZEROFILL;
        sec_index[ZEUS_SEC_BSS] = (uint8_t)nsects;
    }

    /* Native Darwin TLV sections: __thread_data, __thread_bss, __thread_vars */
    uint32_t tls_al_log2 = 3u;
    if (tdata_copy.len > 0u || obj->tbss_size > 0u) {
        if (!macho_align_log2(obj->tls_align, 3u, "__thread_data", out_path, diags, &tls_al_log2)) {
            goto cleanup;
        }
    }
    if (tdata_copy.len > 0u) {
        MachoSectionSpec *s = &secs[nsects++];
        memset(s, 0, sizeof(*s));
        s->kind = ZEUS_SEC_TDATA;
        s->sectname = "__thread_data";
        s->segname = "__DATA";
        s->size = tdata_copy.len;
        s->align_log2 = tls_al_log2;
        s->flags = S_THREAD_LOCAL_REGULAR;
        sec_index[ZEUS_SEC_TDATA] = (uint8_t)nsects;
    }
    if (obj->tbss_size > 0u) {
        MachoSectionSpec *s = &secs[nsects++];
        memset(s, 0, sizeof(*s));
        s->kind = ZEUS_SEC_TBSS;
        s->sectname = "__thread_bss";
        s->segname = "__DATA";
        s->size = obj->tbss_size;
        s->align_log2 = tls_al_log2;
        s->flags = S_THREAD_LOCAL_ZEROFILL;
        sec_index[ZEUS_SEC_TBSS] = (uint8_t)nsects;
    }
    uint32_t tls_var_cnt = 0u;
    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        const ZeusObjSym *s = &obj->syms[i];
        if (s->is_defined && (s->section == ZEUS_SEC_TDATA || s->section == ZEUS_SEC_TBSS)) {
            tls_var_cnt++;
        }
    }
    uint64_t total_nsyms64 = (uint64_t)obj->sym_count +
                             (tls_var_cnt > 0u ? (uint64_t)tls_var_cnt + 1u : 0u);
    if (!macho_check_u32(total_nsyms64, "symbol count", out_path, diags)) {
        goto cleanup;
    }
    uint32_t tlv_boot_sym = obj->sym_count;
    if (tls_var_cnt > 0u) {
        uint32_t rtype = (obj->target->arch == ZEUS_ARCH_ARM64) ? ARM64_RELOC_UNSIGNED
                                                               : X86_64_RELOC_UNSIGNED;
        uint32_t init_sym_cur = obj->sym_count + 1u;
        for (uint32_t i = 0u; i < obj->sym_count; i++) {
            const ZeusObjSym *s = &obj->syms[i];
            if (!(s->is_defined && (s->section == ZEUS_SEC_TDATA || s->section == ZEUS_SEC_TBSS))) {
                continue;
            }
            uint64_t entry_off = tvars_buf.len;
            if (!zeus_buf_push_le64(&tvars_buf, 0u) ||
                !zeus_buf_push_le64(&tvars_buf, 0u) ||
                !zeus_buf_push_le64(&tvars_buf, 0u) ||
                !push_macho_reloc(&tvars_relocs, entry_off, tlv_boot_sym, false, 3u, true, rtype,
                                  out_path, diags) ||
                !push_macho_reloc(&tvars_relocs, entry_off + 16u, init_sym_cur++, false, 3u, true,
                                  rtype, out_path, diags)) {
                goto cleanup;
            }
        }
        tvars_idx = (int)nsects;
        MachoSectionSpec *s = &secs[nsects++];
        memset(s, 0, sizeof(*s));
        s->kind = ZEUS_SEC_NONE;
        s->sectname = "__thread_vars";
        s->segname = "__DATA";
        s->size = tvars_buf.len;
        s->align_log2 = 3u;
        s->flags = S_THREAD_LOCAL_VARIABLES;
    }

    /* __DATA,__mod_init_func for __attribute__((constructor)) (priority-sorted ascending) */
    if (obj->init_count > 0u) {
        ZeusObjInitEntry *ctors = (ZeusObjInitEntry *)malloc(sizeof(ZeusObjInitEntry) * obj->init_count);
        if (ctors == NULL) { goto cleanup; }
        uint32_t ctor_cnt = 0u;
        for (uint32_t i = 0u; i < obj->init_count; i++) {
            if (!obj->inits[i].is_dtor && obj->inits[i].sym_idx < obj->sym_count) {
                ctors[ctor_cnt++] = obj->inits[i];
            }
        }
        /* Insertion sort preserves declaration order for equal priorities */
        for (uint32_t i = 1u; i < ctor_cnt; i++) {
            ZeusObjInitEntry key = ctors[i];
            uint32_t j = i;
            while (j > 0u && ctors[j - 1u].priority > key.priority) {
                ctors[j] = ctors[j - 1u];
                j--;
            }
            ctors[j] = key;
        }
        uint32_t rtype = (obj->target->arch == ZEUS_ARCH_ARM64) ? ARM64_RELOC_UNSIGNED
                                                               : X86_64_RELOC_UNSIGNED;
        for (uint32_t i = 0u; i < ctor_cnt; i++) {
            uint64_t entry_off = init_buf.len;
            if (!zeus_buf_push_le64(&init_buf, 0u) ||
                !push_macho_reloc(&init_relocs, entry_off, ctors[i].sym_idx, false, 3u, true,
                                  rtype, out_path, diags)) {
                free(ctors);
                goto cleanup;
            }
        }
        free(ctors);
        if (init_buf.len > 0u) {
            init_idx = (int)nsects;
            MachoSectionSpec *s = &secs[nsects++];
            memset(s, 0, sizeof(*s));
            s->kind = ZEUS_SEC_NONE;
            s->sectname = "__mod_init_func";
            s->segname = "__DATA";
            s->size = init_buf.len;
            s->align_log2 = 3u;
            s->flags = S_MOD_INIT_FUNC_POINTERS;
        }
    }

    /* Apple __LD,__compact_unwind (consumed natively by ld64 into __TEXT,__unwind_info) */
    bool needs_eh_frame = false;
    if (obj->func_count > 0u) {
        bool is_arm64 = (obj->target->arch == ZEUS_ARCH_ARM64);
        for (uint32_t fi_i = 0u; fi_i < obj->func_count; fi_i++) {
            const ZeusObjFuncInfo *fi = &obj->funcs[fi_i];
            if (fi->code_size == 0u || fi->sym_idx >= obj->sym_count) { continue; }
            uint64_t entry_off = cu_buf.len;
            uint32_t enc = 0u;
            if (is_arm64) {
                if (fi->has_fp) {
                    enc = 0x04000000u; /* UNWIND_ARM64_MODE_FRAME */
                } else {
                    uint32_t q = fi->frame_size / 16u;
                    if ((fi->frame_size & 15u) == 0u && q <= 0xfffu) {
                        enc = 0x02000000u | (q << 12); /* UNWIND_ARM64_MODE_FRAMELESS */
                    } else {
                        enc = 0x03000000u; /* UNWIND_ARM64_MODE_DWARF */
                        needs_eh_frame = true;
                    }
                }
            } else {
                if (fi->has_fp) {
                    enc = 0x01000000u; /* UNWIND_X86_64_MODE_RBP_FRAME */
                } else {
                    /* UNWIND_X86_64_MODE_STACK_IMMD: stack size in 8-byte units (including 8B retaddr) */
                    uint64_t stack_q = ((uint64_t)fi->frame_size + 8u) / 8u;
                    if ((fi->frame_size & 7u) == 0u && stack_q <= 0xffu) {
                        enc = 0x02000000u | ((uint32_t)stack_q << 16);
                    } else {
                        enc = 0x04000000u; /* UNWIND_X86_64_MODE_DWARF */
                        needs_eh_frame = true;
                    }
                }
            }
            if (!zeus_buf_push_le64(&cu_buf, 0u) ||          /* functionStart (relocated) */
                !zeus_buf_push_le32(&cu_buf, fi->code_size) ||
                !zeus_buf_push_le32(&cu_buf, enc) ||
                !zeus_buf_push_le64(&cu_buf, 0u) ||          /* personality */
                !zeus_buf_push_le64(&cu_buf, 0u)) {          /* lsda */
                goto cleanup;
            }
            uint32_t rtype = is_arm64 ? ARM64_RELOC_UNSIGNED : X86_64_RELOC_UNSIGNED;
            if (!push_macho_reloc(&cu_relocs, entry_off, fi->sym_idx, false, 3u, true, rtype,
                                  out_path, diags)) {
                goto cleanup;
            }
        }
        if (cu_buf.len > 0u) {
            cu_idx = (int)nsects;
            MachoSectionSpec *s = &secs[nsects++];
            memset(s, 0, sizeof(*s));
            s->kind = ZEUS_SEC_NONE;
            s->sectname = "__compact_unwind";
            s->segname = "__LD";
            s->size = cu_buf.len;
            s->align_log2 = 3u;
            s->flags = S_ATTR_DEBUG;
        }
        if (needs_eh_frame) {
            if (!zeus_dwarf_build_eh_frame(obj, 0u, 0u, false, &eh_buf, NULL)) {
                goto cleanup;
            }
            if (eh_buf.len > 0u) {
                eh_idx = (int)nsects;
                MachoSectionSpec *s = &secs[nsects++];
                memset(s, 0, sizeof(*s));
                s->kind = ZEUS_SEC_NONE;
                s->sectname = "__eh_frame";
                s->segname = "__TEXT";
                s->size = eh_buf.len;
                s->align_log2 = 3u;
                /* S_COALESCED | S_ATTR_NO_TOC | S_ATTR_STRIP_STATIC_SYMS | S_ATTR_LIVE_SUPPORT */
                s->flags = 0x6800000bu;
            }
        }
    }
    if (obj->emit_debug_info && obj->text.len > 0u) {
        if (!zeus_dwarf_build_line(obj, 0u, false, &dbg_line, NULL) ||
            !zeus_dwarf_build_info(obj, 0u, false, &dbg_info, &dbg_abbrev, NULL)) {
            goto cleanup;
        }
        if (dbg_line.len > 0u) {
            dbg_line_idx = (int)nsects;
            MachoSectionSpec *s = &secs[nsects++];
            memset(s, 0, sizeof(*s));
            s->kind = ZEUS_SEC_NONE;
            s->sectname = "__debug_line";
            s->segname = "__DWARF";
            s->size = dbg_line.len;
            s->align_log2 = 0u;
            s->flags = S_ATTR_DEBUG;
        }
        if (dbg_info.len > 0u) {
            dbg_info_idx = (int)nsects;
            MachoSectionSpec *s = &secs[nsects++];
            memset(s, 0, sizeof(*s));
            s->kind = ZEUS_SEC_NONE;
            s->sectname = "__debug_info";
            s->segname = "__DWARF";
            s->size = dbg_info.len;
            s->align_log2 = 0u;
            s->flags = S_ATTR_DEBUG;
        }
        if (dbg_abbrev.len > 0u) {
            dbg_abbrev_idx = (int)nsects;
            MachoSectionSpec *s = &secs[nsects++];
            memset(s, 0, sizeof(*s));
            s->kind = ZEUS_SEC_NONE;
            s->sectname = "__debug_abbrev";
            s->segname = "__DWARF";
            s->size = dbg_abbrev.len;
            s->align_log2 = 0u;
            s->flags = S_ATTR_DEBUG;
        }
    }
    if (obj->lto_ir.len > 0u) {
        lto_ir_idx = (int)nsects;
        MachoSectionSpec *s = &secs[nsects++];
        memset(s, 0, sizeof(*s));
        s->kind = ZEUS_SEC_NONE;
        s->sectname = "__zeus_ir";
        s->segname = "__LLVM";
        s->size = obj->lto_ir.len;
        s->align_log2 = 2u;
        s->flags = 0u;
    }

    /* 2. Compute load command & section file/VM offsets */
    uint32_t hdr_size = 32u;
    uint32_t seg_cmd_size = 72u + nsects * 80u;
    uint32_t build_cmd_size = 24u;
    uint32_t symtab_cmd_size = 24u;
    uint32_t sizeofcmds = seg_cmd_size + build_cmd_size + symtab_cmd_size;

    uint64_t max_al = 8u;
    for (uint32_t i = 0u; i < nsects; i++) {
        uint64_t al = UINT64_C(1) << secs[i].align_log2;
        if (al > max_al) { max_al = al; }
    }
    uint64_t vm_cursor = 0u;
    uint64_t file_cursor = (uint64_t)hdr_size + (uint64_t)sizeofcmds;
    if (!zeus_align_up_u64(file_cursor, max_al, &file_cursor)) { goto cleanup; }
    uint64_t seg_fileoff = file_cursor;

    for (uint32_t i = 0u; i < nsects; i++) {
        uint64_t al = UINT64_C(1) << secs[i].align_log2;
        if (!zeus_align_up_u64(vm_cursor, al, &vm_cursor)) { goto cleanup; }
        secs[i].addr = vm_cursor;
        if (secs[i].kind != ZEUS_SEC_NONE) {
            sec_addr[secs[i].kind] = vm_cursor;
        }
        if (!zeus_add_u64(vm_cursor, secs[i].size, &vm_cursor)) { goto cleanup; }

        if (secs[i].flags == S_ZEROFILL || secs[i].flags == S_THREAD_LOCAL_ZEROFILL) {
            secs[i].file_off = 0u;
        } else {
            if (!zeus_align_up_u64(file_cursor, al, &file_cursor) ||
                !macho_check_u32(file_cursor, "section file offset", out_path, diags)) {
                goto cleanup;
            }
            secs[i].file_off = (uint32_t)file_cursor;
            if (!zeus_add_u64(file_cursor, secs[i].size, &file_cursor)) { goto cleanup; }
        }
    }
    if (eh_idx >= 0) {
        eh_buf.len = 0u;
        if (!zeus_dwarf_build_eh_frame(obj, sec_addr[ZEUS_SEC_TEXT], secs[eh_idx].addr,
                                       false, &eh_buf, NULL) ||
            eh_buf.len != secs[eh_idx].size) {
            goto cleanup;
        }
    }
    uint64_t seg_filesize = file_cursor - seg_fileoff;
    uint64_t seg_vmsize = vm_cursor;

    /* 3. Build Mach-O relocations per section (__text and __data) */
    for (uint32_t i = 0u; i < obj->reloc_count; i++) {
        const ZeusObjReloc *r = &obj->relocs[i];
        if (r->sym_idx >= obj->sym_count) {
            ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                           "macho: relocation symbol index %u out of range (sym_count=%u)",
                           (unsigned)r->sym_idx, (unsigned)obj->sym_count);
            goto cleanup;
        }
        const ZeusObjSym *sym = &obj->syms[r->sym_idx];
        bool is_local_defined = sym->is_defined && !sym->is_global;

        if (r->section == ZEUS_SEC_TEXT) {
            if (r->kind == ZEUS_RELOC_ARM64_CALL26) {
                if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, true, 2u, true,
                                      ARM64_RELOC_BRANCH26, out_path, diags)) { goto cleanup; }
            } else if (r->kind == ZEUS_RELOC_ARM64_ADRP21) {
                if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, true, 2u, true,
                                      ARM64_RELOC_PAGE21, out_path, diags)) { goto cleanup; }
            } else if (r->kind == ZEUS_RELOC_ARM64_ADD_LO12) {
                if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, false, 2u, true,
                                      ARM64_RELOC_PAGEOFF12, out_path, diags)) { goto cleanup; }
            } else if (r->kind == ZEUS_RELOC_ARM64_GOT_ADRP) {
                /* Local static symbols in Mach-O use PAGE21/PAGEOFF12 (ld64 forbids local GOT) */
                uint32_t rtype = is_local_defined ? ARM64_RELOC_PAGE21 : ARM64_RELOC_GOT_LOAD_PAGE21;
                if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, true, 2u, true, rtype,
                                      out_path, diags)) { goto cleanup; }
            } else if (r->kind == ZEUS_RELOC_ARM64_GOT_LD64) {
                if (is_local_defined) {
                    /* Rewrite LDR Xd, [Xn, #0] -> ADD Xd, Xn, #0 for direct PAGEOFF12 */
                    if (r->offset + 4u > text_copy.len) { goto cleanup; }
                    uint32_t existing = zeus_read_le32(text_copy.data + (size_t)r->offset);
                    uint32_t rd = existing & 31u;
                    uint32_t rn = (existing >> 5) & 31u;
                    if (!zeus_buf_patch_le32(&text_copy, (size_t)r->offset,
                                             arm64_add_imm(true, rd, rn, 0u, false)) ||
                        !push_macho_reloc(&text_relocs, r->offset, r->sym_idx, false, 2u, true,
                                          ARM64_RELOC_PAGEOFF12, out_path, diags)) {
                        goto cleanup;
                    }
                } else {
                    if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, false, 2u, true,
                                          ARM64_RELOC_GOT_LOAD_PAGEOFF12, out_path, diags)) {
                        goto cleanup;
                    }
                }
            } else if (r->kind == ZEUS_RELOC_ARM64_TLVP_PAGE21) {
                if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, true, 2u, true,
                                      ARM64_RELOC_TLVP_LOAD_PAGE21, out_path, diags)) {
                    goto cleanup;
                }
            } else if (r->kind == ZEUS_RELOC_ARM64_TLVP_PAGEOFF12) {
                if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, false, 2u, true,
                                      ARM64_RELOC_TLVP_LOAD_PAGEOFF12, out_path, diags)) {
                    goto cleanup;
                }
            } else if (r->kind == ZEUS_RELOC_X86_64_TLVP) {
                if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, true, 2u, true,
                                      X86_64_RELOC_TLV, out_path, diags)) { goto cleanup; }
            } else if (r->kind == ZEUS_RELOC_X86_64_BRANCH32) {
                if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, true, 2u, true,
                                      X86_64_RELOC_BRANCH, out_path, diags)) { goto cleanup; }
            } else if (r->kind == ZEUS_RELOC_X86_64_RIP32) {
                if (r->addend != 0 &&
                    (r->offset > (uint64_t)SIZE_MAX ||
                     !zeus_buf_patch_le32(&text_copy, (size_t)r->offset, (uint32_t)(int32_t)r->addend))) {
                    goto cleanup;
                }
                if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, true, 2u, true,
                                      X86_64_RELOC_SIGNED, out_path, diags)) { goto cleanup; }
            } else if (r->kind == ZEUS_RELOC_X86_64_GOTPCREL) {
                if (is_local_defined) {
                    /* Relax MOV r64, [RIP+disp32] (opcode 0x8b at offset-2) -> LEA r64, [RIP+disp32] (0x8d) */
                    if (r->offset >= 2u && r->offset <= text_copy.len &&
                        text_copy.data[r->offset - 2u] == 0x8bu) {
                        text_copy.data[r->offset - 2u] = 0x8du;
                    }
                    if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, true, 2u, true,
                                          X86_64_RELOC_SIGNED, out_path, diags)) { goto cleanup; }
                } else {
                    if (!push_macho_reloc(&text_relocs, r->offset, r->sym_idx, true, 2u, true,
                                          X86_64_RELOC_GOT_LOAD, out_path, diags)) { goto cleanup; }
                }
            }
        } else if (r->section == ZEUS_SEC_DATA && r->kind == ZEUS_RELOC_ABS64) {
            /* Mach-O stores addend inline in the 8-byte data slot for ARM64_RELOC_UNSIGNED */
            if (r->addend != 0 &&
                (r->offset > (uint64_t)SIZE_MAX ||
                 !zeus_buf_patch_le64(&data_copy, (size_t)r->offset, (uint64_t)r->addend))) {
                goto cleanup;
            }
            if (!push_macho_reloc(&data_relocs, r->offset, r->sym_idx, false, 3u, true,
                                  ARM64_RELOC_UNSIGNED, out_path, diags)) { goto cleanup; }
        } else if (r->section == ZEUS_SEC_TDATA && r->kind == ZEUS_RELOC_ABS64) {
            if (r->addend != 0 &&
                (r->offset > (uint64_t)SIZE_MAX ||
                 !zeus_buf_patch_le64(&tdata_copy, (size_t)r->offset, (uint64_t)r->addend))) {
                goto cleanup;
            }
            if (!push_macho_reloc(&tdata_relocs, r->offset, r->sym_idx, false, 3u, true,
                                  ARM64_RELOC_UNSIGNED, out_path, diags)) { goto cleanup; }
        }
    }

    if (!zeus_align_up_u64(file_cursor, 4u, &file_cursor)) { goto cleanup; }
    for (uint32_t i = 0u; i < nsects; i++) {
        size_t rlen = 0u;
        if (secs[i].kind == ZEUS_SEC_TEXT && text_relocs.len > 0u) { rlen = text_relocs.len; }
        else if (secs[i].kind == ZEUS_SEC_DATA && data_relocs.len > 0u) { rlen = data_relocs.len; }
        else if (secs[i].kind == ZEUS_SEC_TDATA && tdata_relocs.len > 0u) { rlen = tdata_relocs.len; }
        else if ((int)i == tvars_idx && tvars_relocs.len > 0u) { rlen = tvars_relocs.len; }
        else if ((int)i == cu_idx && cu_relocs.len > 0u) { rlen = cu_relocs.len; }
        else if ((int)i == init_idx && init_relocs.len > 0u) { rlen = init_relocs.len; }
        if (rlen > 0u) {
            if (!macho_check_u32(file_cursor, "relocation table offset", out_path, diags) ||
                !macho_check_u32(rlen / 8u, "relocation count", out_path, diags)) {
                goto cleanup;
            }
            secs[i].reloff = (uint32_t)file_cursor;
            secs[i].nreloc = (uint32_t)(rlen / 8u);
            if (!zeus_add_u64(file_cursor, (uint64_t)rlen, &file_cursor)) { goto cleanup; }
        }
    }

    /* 4. Build symbol table (nlist_64) & string table */
    if (!zeus_buf_push_u8(&strtab, 0u)) { goto cleanup; } /* Leading NUL at strx 0 */

    uint32_t tvars_desc_i = 0u;
    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        const ZeusObjSym *s = &obj->syms[i];
        if (!macho_check_u32(strtab.len, "string table offset", out_path, diags)) { goto cleanup; }
        uint32_t strx = (uint32_t)strtab.len;
        if (s->name.ptr[0] == '.') {
            /* Local label `.Lstr.0` -> `lstr.0` (lowercase 'l' is ld64's linker-private
             * atom-boundary prefix required under MH_SUBSECTIONS_VIA_SYMBOLS on x86_64/arm64). */
            if (s->name.ptr[1] == 'L') {
                if (!zeus_buf_push_u8(&strtab, 'l') ||
                    !zeus_buf_push_str(&strtab, s->name.ptr + 2) ||
                    !zeus_buf_push_u8(&strtab, 0u)) { goto cleanup; }
            } else {
                if (!zeus_buf_push_str(&strtab, s->name.ptr + 1) ||
                    !zeus_buf_push_u8(&strtab, 0u)) { goto cleanup; }
            }
        } else {
            if (obj->target->has_leading_underscore) {
                if (!zeus_buf_push_u8(&strtab, '_')) { goto cleanup; }
            }
            if (!zeus_buf_push_str(&strtab, s->name.ptr) ||
                !zeus_buf_push_u8(&strtab, 0u)) { goto cleanup; }
        }

        uint8_t n_type = 0u;
        uint8_t n_sect = 0u;
        uint16_t n_desc = 0u;
        uint64_t n_value = 0u;
        if (s->is_defined) {
            n_type = (uint8_t)(N_SECT | (s->is_global ? N_EXT : 0u) |
                               ((s->is_global && s->is_hidden) ? 0x10u /* N_PEXT */ : 0u));
            if (tvars_idx >= 0 && (s->section == ZEUS_SEC_TDATA || s->section == ZEUS_SEC_TBSS)) {
                n_sect = (uint8_t)(tvars_idx + 1);
                n_value = secs[tvars_idx].addr + (uint64_t)tvars_desc_i * 24u;
                tvars_desc_i++;
            } else {
                n_sect = sec_index[s->section];
                n_value = sec_addr[s->section] + s->offset;
            }
            if (s->is_weak && s->is_global) { n_desc = 0x0080u; /* N_WEAK_DEF */ }
        } else {
            n_type = (uint8_t)(N_UNDF | N_EXT);
            n_sect = 0u;
            n_value = 0u;
            if (s->is_weak) { n_desc = 0x0040u; /* N_WEAK_REF */ }
        }

        if (!zeus_buf_push_le32(&symtab, strx) ||
            !zeus_buf_push_u8(&symtab, n_type) ||
            !zeus_buf_push_u8(&symtab, n_sect) ||
            !zeus_buf_push_le16(&symtab, n_desc) ||
            !zeus_buf_push_le64(&symtab, n_value)) {
            goto cleanup;
        }
    }

    uint32_t total_nsyms = obj->sym_count;
    if (tls_var_cnt > 0u) {
        /* Append __tlv_bootstrap undefined external symbol */
        if (!macho_check_u32(strtab.len, "string table offset", out_path, diags)) { goto cleanup; }
        uint32_t boot_strx = (uint32_t)strtab.len;
        if (!zeus_buf_push_str(&strtab, "__tlv_bootstrap") ||
            !zeus_buf_push_u8(&strtab, 0u) ||
            !zeus_buf_push_le32(&symtab, boot_strx) ||
            !zeus_buf_push_u8(&symtab, (uint8_t)(N_UNDF | N_EXT)) ||
            !zeus_buf_push_u8(&symtab, 0u) ||
            !zeus_buf_push_le16(&symtab, 0u) ||
            !zeus_buf_push_le64(&symtab, 0u)) {
            goto cleanup;
        }
        total_nsyms++;

        /* Append local _<name>$tlv$init symbols pointing into __thread_data / __thread_bss */
        for (uint32_t i = 0u; i < obj->sym_count; i++) {
            const ZeusObjSym *s = &obj->syms[i];
            if (!(s->is_defined && (s->section == ZEUS_SEC_TDATA || s->section == ZEUS_SEC_TBSS))) {
                continue;
            }
            if (!macho_check_u32(strtab.len, "string table offset", out_path, diags)) { goto cleanup; }
            uint32_t istrx = (uint32_t)strtab.len;
            if (obj->target->has_leading_underscore && s->name.ptr[0] != '.') {
                if (!zeus_buf_push_u8(&strtab, '_')) { goto cleanup; }
            }
            if (!zeus_buf_push_str(&strtab, s->name.ptr[0] == '.' ? (s->name.ptr + 1) : s->name.ptr) ||
                !zeus_buf_push_str(&strtab, "$tlv$init") ||
                !zeus_buf_push_u8(&strtab, 0u) ||
                !zeus_buf_push_le32(&symtab, istrx) ||
                !zeus_buf_push_u8(&symtab, (uint8_t)N_SECT) ||
                !zeus_buf_push_u8(&symtab, sec_index[s->section]) ||
                !zeus_buf_push_le16(&symtab, 0u) ||
                !zeus_buf_push_le64(&symtab, sec_addr[s->section] + s->offset)) {
                goto cleanup;
            }
            total_nsyms++;
        }
    }

    uint64_t stroff64 = 0u;
    if (!zeus_align_up_u64(file_cursor, 8u, &file_cursor) ||
        !macho_check_u32(file_cursor, "symbol table offset", out_path, diags) ||
        !zeus_add_u64(file_cursor, symtab.len, &stroff64) ||
        !macho_check_u32(stroff64, "string table offset", out_path, diags) ||
        !macho_check_u32(strtab.len, "string table size", out_path, diags)) {
        goto cleanup;
    }
    uint32_t symoff = (uint32_t)file_cursor;
    uint32_t stroff = (uint32_t)stroff64;

    /* 5. Assemble complete Mach-O image */
    /* mach_header_64 (32 bytes) */
    uint32_t cpu_type = (obj->target->arch == ZEUS_ARCH_X86_64) ? CPU_TYPE_X86_64 : CPU_TYPE_ARM64;
    uint32_t cpu_sub = (obj->target->arch == ZEUS_ARCH_X86_64) ? CPU_SUBTYPE_X86_64_ALL : CPU_SUBTYPE_ARM64_ALL;
    if (!zeus_buf_push_le32(&out, MH_MAGIC_64) ||
        !zeus_buf_push_le32(&out, cpu_type) ||
        !zeus_buf_push_le32(&out, cpu_sub) ||
        !zeus_buf_push_le32(&out, MH_OBJECT) ||
        !zeus_buf_push_le32(&out, 3u) || /* ncmds: SEGMENT_64, BUILD_VERSION, SYMTAB */
        !zeus_buf_push_le32(&out, sizeofcmds) ||
        !zeus_buf_push_le32(&out, MH_SUBSECTIONS_VIA_SYMBOLS) || /* flags */
        !zeus_buf_push_le32(&out, 0u)) { /* reserved */
        goto cleanup;
    }

    /* LC_SEGMENT_64 (72 bytes + nsects * 80 bytes) */
    if (!zeus_buf_push_le32(&out, LC_SEGMENT_64) ||
        !zeus_buf_push_le32(&out, seg_cmd_size) ||
        !push_fixed_name16(&out, "") ||
        !zeus_buf_push_le64(&out, 0u) || /* vmaddr */
        !zeus_buf_push_le64(&out, seg_vmsize) ||
        !zeus_buf_push_le64(&out, seg_fileoff) ||
        !zeus_buf_push_le64(&out, seg_filesize) ||
        !zeus_buf_push_le32(&out, 7u) || /* maxprot */
        !zeus_buf_push_le32(&out, 7u) || /* initprot */
        !zeus_buf_push_le32(&out, nsects) ||
        !zeus_buf_push_le32(&out, 0u)) { /* flags */
        goto cleanup;
    }

    for (uint32_t i = 0u; i < nsects; i++) {
        if (!push_fixed_name16(&out, secs[i].sectname) ||
            !push_fixed_name16(&out, secs[i].segname) ||
            !zeus_buf_push_le64(&out, secs[i].addr) ||
            !zeus_buf_push_le64(&out, secs[i].size) ||
            !zeus_buf_push_le32(&out, secs[i].file_off) ||
            !zeus_buf_push_le32(&out, secs[i].align_log2) ||
            !zeus_buf_push_le32(&out, secs[i].reloff) ||
            !zeus_buf_push_le32(&out, secs[i].nreloc) ||
            !zeus_buf_push_le32(&out, secs[i].flags) ||
            !zeus_buf_push_le32(&out, 0u) ||
            !zeus_buf_push_le32(&out, 0u) ||
            !zeus_buf_push_le32(&out, 0u)) {
            goto cleanup;
        }
    }

    /* LC_BUILD_VERSION (24 bytes) */
    if (!zeus_buf_push_le32(&out, LC_BUILD_VERSION) ||
        !zeus_buf_push_le32(&out, build_cmd_size) ||
        !zeus_buf_push_le32(&out, PLATFORM_MACOS) ||
        !zeus_buf_push_le32(&out, 0x000e0000u) || /* macOS 14.0 */
        !zeus_buf_push_le32(&out, 0x000e0000u) || /* SDK 14.0 */
        !zeus_buf_push_le32(&out, 0u)) {          /* ntools */
        goto cleanup;
    }

    /* LC_SYMTAB (24 bytes) */
    if (!zeus_buf_push_le32(&out, LC_SYMTAB) ||
        !zeus_buf_push_le32(&out, symtab_cmd_size) ||
        !zeus_buf_push_le32(&out, symoff) ||
        !zeus_buf_push_le32(&out, total_nsyms) ||
        !zeus_buf_push_le32(&out, stroff) ||
        !zeus_buf_push_le32(&out, (uint32_t)strtab.len)) {
        goto cleanup;
    }

    /* Section payloads */
    for (uint32_t i = 0u; i < nsects; i++) {
        if (secs[i].flags == S_ZEROFILL || secs[i].flags == S_THREAD_LOCAL_ZEROFILL) {
            continue;
        }
        if (out.len > secs[i].file_off) {
            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                          "macho: internal section file offset mismatch");
            goto cleanup;
        }
        if (!zeus_buf_push_zero(&out, secs[i].file_off - out.len)) { goto cleanup; }
        if (secs[i].kind == ZEUS_SEC_TEXT && text_copy.len > 0u) {
            if (!zeus_buf_push_bytes(&out, text_copy.data, text_copy.len)) { goto cleanup; }
        } else if (secs[i].kind == ZEUS_SEC_RODATA && obj->rodata.len > 0u) {
            if (!zeus_buf_push_bytes(&out, obj->rodata.data, obj->rodata.len)) { goto cleanup; }
        } else if (secs[i].kind == ZEUS_SEC_DATA && data_copy.len > 0u) {
            if (!zeus_buf_push_bytes(&out, data_copy.data, data_copy.len)) { goto cleanup; }
        } else if (secs[i].kind == ZEUS_SEC_TDATA && tdata_copy.len > 0u) {
            if (!zeus_buf_push_bytes(&out, tdata_copy.data, tdata_copy.len)) { goto cleanup; }
        } else if ((int)i == tvars_idx && tvars_buf.len > 0u) {
            if (!zeus_buf_push_bytes(&out, tvars_buf.data, tvars_buf.len)) { goto cleanup; }
        } else if ((int)i == cu_idx && cu_buf.len > 0u) {
            if (!zeus_buf_push_bytes(&out, cu_buf.data, cu_buf.len)) { goto cleanup; }
        } else if ((int)i == eh_idx && eh_buf.len > 0u) {
            if (!zeus_buf_push_bytes(&out, eh_buf.data, eh_buf.len)) { goto cleanup; }
        } else if ((int)i == init_idx && init_buf.len > 0u) {
            if (!zeus_buf_push_bytes(&out, init_buf.data, init_buf.len)) { goto cleanup; }
        } else if ((int)i == dbg_line_idx && dbg_line.len > 0u) {
            if (!zeus_buf_push_bytes(&out, dbg_line.data, dbg_line.len)) { goto cleanup; }
        } else if ((int)i == dbg_info_idx && dbg_info.len > 0u) {
            if (!zeus_buf_push_bytes(&out, dbg_info.data, dbg_info.len)) { goto cleanup; }
        } else if ((int)i == dbg_abbrev_idx && dbg_abbrev.len > 0u) {
            if (!zeus_buf_push_bytes(&out, dbg_abbrev.data, dbg_abbrev.len)) { goto cleanup; }
        } else if ((int)i == lto_ir_idx && obj->lto_ir.len > 0u) {
            if (!zeus_buf_push_bytes(&out, obj->lto_ir.data, obj->lto_ir.len)) { goto cleanup; }
        }
    }

    /* Relocations */
    for (uint32_t i = 0u; i < nsects; i++) {
        if (secs[i].nreloc == 0u) { continue; }
        if (out.len > secs[i].reloff) {
            zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                          "macho: internal relocation offset mismatch");
            goto cleanup;
        }
        if (!zeus_buf_push_zero(&out, secs[i].reloff - out.len)) { goto cleanup; }
        if (secs[i].kind == ZEUS_SEC_TEXT) {
            if (!zeus_buf_push_bytes(&out, text_relocs.data, text_relocs.len)) { goto cleanup; }
        } else if (secs[i].kind == ZEUS_SEC_DATA) {
            if (!zeus_buf_push_bytes(&out, data_relocs.data, data_relocs.len)) { goto cleanup; }
        } else if (secs[i].kind == ZEUS_SEC_TDATA) {
            if (!zeus_buf_push_bytes(&out, tdata_relocs.data, tdata_relocs.len)) { goto cleanup; }
        } else if ((int)i == tvars_idx) {
            if (!zeus_buf_push_bytes(&out, tvars_relocs.data, tvars_relocs.len)) { goto cleanup; }
        } else if ((int)i == cu_idx) {
            if (!zeus_buf_push_bytes(&out, cu_relocs.data, cu_relocs.len)) { goto cleanup; }
        } else if ((int)i == init_idx) {
            if (!zeus_buf_push_bytes(&out, init_relocs.data, init_relocs.len)) { goto cleanup; }
        }
    }

    /* Symbol table & string table */
    if (out.len > symoff) {
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, (ZeusSourceLoc){0},
                      "macho: internal symtab offset mismatch");
        goto cleanup;
    }
    if (!zeus_buf_push_zero(&out, symoff - out.len) ||
        (symtab.len > 0u && !zeus_buf_push_bytes(&out, symtab.data, symtab.len)) ||
        (strtab.len > 0u && !zeus_buf_push_bytes(&out, strtab.data, strtab.len))) {
        goto cleanup;
    }

    FILE *fp = fopen(out_path, "wb");
    if (fp != NULL) {
        write_ok = (out.len == 0u || fwrite(out.data, 1u, out.len, fp) == out.len);
        if (fclose(fp) != 0) {
            write_ok = false;
        }
    }
    if (!write_ok) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "failed writing Mach-O object file '%s'", out_path);
    }

cleanup:
    zeus_buf_free(&out);
    zeus_buf_free(&symtab);
    zeus_buf_free(&strtab);
    zeus_buf_free(&text_relocs);
    zeus_buf_free(&data_relocs);
    zeus_buf_free(&tdata_copy);
    zeus_buf_free(&tdata_relocs);
    zeus_buf_free(&tvars_buf);
    zeus_buf_free(&tvars_relocs);
    zeus_buf_free(&cu_buf);
    zeus_buf_free(&cu_relocs);
    zeus_buf_free(&eh_buf);
    zeus_buf_free(&init_buf);
    zeus_buf_free(&init_relocs);
    zeus_buf_free(&dbg_line);
    zeus_buf_free(&dbg_info);
    zeus_buf_free(&dbg_abbrev);
    zeus_buf_free(&text_copy);
    zeus_buf_free(&data_copy);
    return write_ok;
}
