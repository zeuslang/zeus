#include "emit/coff.h"
#include "emit/dwarf.h"
#include "backend/arm64/arm64_enc.h"
#include "core/buf.h"
#include "core/zeus_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Windows COFF 64-bit constants (pure ISO C11, zero host header dependency) */
#define COFF_MACHINE_AMD64 0x8664u
#define COFF_MACHINE_ARM64 0xaa64u

#define COFF_SCN_CNT_CODE               0x00000020u
#define COFF_SCN_CNT_INITIALIZED_DATA   0x00000040u
#define COFF_SCN_CNT_UNINITIALIZED_DATA 0x00000080u
#define COFF_SCN_LNK_NRELOC_OVFL        0x01000000u
#define COFF_SCN_MEM_DISCARDABLE        0x02000000u
#define COFF_SCN_ALIGN_1BYTES           0x00100000u
#define COFF_SCN_ALIGN_4BYTES           0x00300000u
#define COFF_SCN_ALIGN_8BYTES           0x00400000u
#define COFF_SCN_ALIGN_16BYTES          0x00500000u
#define COFF_SCN_ALIGN_64BYTES          0x00700000u
#define COFF_SCN_MEM_EXECUTE            0x20000000u
#define COFF_SCN_MEM_READ               0x40000000u
#define COFF_SCN_MEM_WRITE              0x80000000u

#define COFF_SYM_CLASS_EXTERNAL         2u
#define COFF_SYM_CLASS_STATIC           3u
#define COFF_SYM_CLASS_WEAK_EXTERNAL    105u
#define COFF_WEAK_EXTERN_SEARCH_ALIAS   3u
#define COFF_SYM_TYPE_FUNCTION          0x0020u

/* ARM64 COFF relocation types */
#define IMAGE_REL_ARM64_ADDR32NB        0x0002u
#define IMAGE_REL_ARM64_BRANCH26        0x0003u
#define IMAGE_REL_ARM64_PAGEBASE_REL21  0x0004u
#define IMAGE_REL_ARM64_PAGEOFFSET_12A  0x0006u
#define IMAGE_REL_ARM64_PAGEOFFSET_12L  0x0007u
#define IMAGE_REL_ARM64_SECREL          0x0008u
#define IMAGE_REL_ARM64_SECREL_LOW12A   0x0009u
#define IMAGE_REL_ARM64_SECREL_HIGH12A  0x000au
#define IMAGE_REL_ARM64_ADDR64          0x000eu

/* AMD64 COFF relocation types */
#define IMAGE_REL_AMD64_ADDR64          0x0001u
#define IMAGE_REL_AMD64_ADDR32NB        0x0003u
#define IMAGE_REL_AMD64_REL32           0x0004u
#define IMAGE_REL_AMD64_SECREL          0x000bu

typedef struct CoffSec {
    ZeusSectionKind kind;
    const char *name;
    uint32_t size;
    uint32_t raw_off;
    uint32_t rel_off;
    uint32_t rel_cnt;
    uint32_t flags;
    const uint8_t *bytes;
    ZeusBuf relocs;
} CoffSec;

static bool coff_align_flag(uint32_t align, uint32_t min_align, const char *sec_name,
                            const char *out_path, ZeusDiagList *diags, uint32_t *out_flag) {
    if (align > 8192u) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "coff: section '%s' alignment %u exceeds COFF maximum (8192)",
                       sec_name, (unsigned)align);
        return false;
    }
    uint32_t eff = align > min_align ? align : min_align;
    uint32_t l2 = 0u;
    while (l2 < 13u && (UINT32_C(1) << l2) < eff) {
        l2++;
    }
    *out_flag = (l2 + 1u) << 20;
    return true;
}

static bool push_name8(ZeusBuf *b, const char *name) {
    uint8_t tmp[8];
    memset(tmp, 0, sizeof(tmp));
    size_t n = strlen(name);
    if (n > 8u) { n = 8u; }
    memcpy(tmp, name, n);
    return zeus_buf_push_bytes(b, tmp, 8u);
}

static bool push_coff_reloc(ZeusBuf *b, uint32_t vaddr, uint32_t sym_idx, uint16_t type) {
    return zeus_buf_push_le32(b, vaddr) &&
           zeus_buf_push_le32(b, sym_idx) &&
           zeus_buf_push_le16(b, type);
}

static bool push_coff_sym_ex(ZeusBuf *symtab, ZeusBuf *strtab, const char *name,
                             uint32_t value, int16_t sec_num, uint16_t type, uint8_t sclass,
                             uint8_t naux) {
    size_t n = strlen(name);
    if (n <= 8u) {
        if (!push_name8(symtab, name)) { return false; }
    } else {
        if (strtab->len > UINT32_MAX) { return false; }
        uint32_t str_off = (uint32_t)strtab->len;
        if (!zeus_buf_push_bytes(strtab, name, n + 1u) || strtab->len > UINT32_MAX) { return false; }
        if (!zeus_buf_push_le32(symtab, 0u) || !zeus_buf_push_le32(symtab, str_off)) {
            return false;
        }
    }
    return zeus_buf_push_le32(symtab, value) &&
           zeus_buf_push_le16(symtab, (uint16_t)sec_num) &&
           zeus_buf_push_le16(symtab, type) &&
           zeus_buf_push_u8(symtab, sclass) &&
           zeus_buf_push_u8(symtab, naux);
}

static bool push_coff_sym(ZeusBuf *symtab, ZeusBuf *strtab, const char *name,
                          uint32_t value, int16_t sec_num, uint16_t type, uint8_t sclass) {
    return push_coff_sym_ex(symtab, strtab, name, value, sec_num, type, sclass, 0u);
}

static bool coff_check_u32(uint64_t val, const char *what, const char *out_path,
                           ZeusDiagList *diags) {
    if (val > UINT32_MAX) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "coff: %s exceeds 32-bit COFF format limit", what);
        return false;
    }
    return true;
}

bool zeus_emit_coff(const ZeusObjImage *obj, const char *out_path, ZeusDiagList *diags) {
    ZEUS_ASSERT(obj != NULL && out_path != NULL && diags != NULL);

    uint16_t machine = (obj->target->arch == ZEUS_ARCH_X86_64) ? COFF_MACHINE_AMD64
                                                               : COFF_MACHINE_ARM64;

    uint32_t rdata_al_flag = COFF_SCN_ALIGN_64BYTES;
    uint32_t data_al_flag = COFF_SCN_ALIGN_64BYTES;
    uint32_t bss_al_flag = COFF_SCN_ALIGN_64BYTES;
    uint32_t tls_al_flag = COFF_SCN_ALIGN_16BYTES;
    if ((obj->rodata.len > 0u &&
         !coff_align_flag(obj->rodata_align, 64u, ".rdata", out_path, diags, &rdata_al_flag)) ||
        (obj->data.len > 0u &&
         !coff_align_flag(obj->data_align, 64u, ".data", out_path, diags, &data_al_flag)) ||
        (obj->bss_size > 0u &&
         !coff_align_flag(obj->bss_align, 64u, ".bss", out_path, diags, &bss_al_flag)) ||
        ((obj->tdata.len > 0u || obj->tbss_size > 0u) &&
         !coff_align_flag(obj->tls_align, 16u, ".tls$", out_path, diags, &tls_al_flag))) {
        return false;
    }

    ZeusBuf text_copy, data_copy;
    ZeusBuf pdata_buf, xdata_buf, crt_xcu_buf, tls_buf;
    ZeusBuf dw_line, dw_info, dw_abbrev;
    ZeusBuf symtab, strtab, out;
    ZeusDwarfRelocList pdata_rlist, dw_line_rlist, dw_info_rlist;
    zeus_buf_init(&text_copy);
    zeus_buf_init(&data_copy);
    zeus_buf_init(&pdata_buf);
    zeus_buf_init(&xdata_buf);
    zeus_buf_init(&crt_xcu_buf);
    zeus_buf_init(&tls_buf);
    zeus_buf_init(&dw_line);
    zeus_buf_init(&dw_info);
    zeus_buf_init(&dw_abbrev);
    zeus_buf_init(&symtab);
    zeus_buf_init(&strtab);
    zeus_buf_init(&out);
    zeus_dwarf_relocs_init(&pdata_rlist);
    zeus_dwarf_relocs_init(&dw_line_rlist);
    zeus_dwarf_relocs_init(&dw_info_rlist);

    CoffSec secs[16];
    uint32_t nsecs = 0u;
    int16_t sec_num[7] = { 0, 0, 0, 0, 0, 0, 0 };
    uint64_t tbss_base_off = 0u;
    int16_t xdata_sec_num = 0;
    int pdata_sec_idx = -1;
    int crt_xcu_idx = -1;
    int dw_line_idx = -1;
    int dw_info_idx = -1;
    uint32_t ctor_cnt = 0u;
    ZeusObjInitEntry *ctors = NULL;
    uint32_t *sym_map = NULL;
    uint8_t *sym_ref = NULL;
    bool ok = false;

    if ((obj->text.len > 0u && !zeus_buf_push_bytes(&text_copy, obj->text.data, obj->text.len)) ||
        (obj->data.len > 0u && !zeus_buf_push_bytes(&data_copy, obj->data.data, obj->data.len))) {
        goto fail;
    }

    /* 1. Register sections (.text always section 1) */
    {
        if (!coff_check_u32(text_copy.len, ".text size", out_path, diags)) { goto fail; }
        CoffSec *s = &secs[nsecs++];
        memset(s, 0, sizeof(*s));
        zeus_buf_init(&s->relocs);
        s->kind = ZEUS_SEC_TEXT;
        s->name = ".text";
        s->size = (uint32_t)text_copy.len;
        s->flags = COFF_SCN_CNT_CODE | COFF_SCN_MEM_EXECUTE | COFF_SCN_MEM_READ |
                   COFF_SCN_ALIGN_16BYTES;
        sec_num[ZEUS_SEC_TEXT] = (int16_t)nsecs;
    }
    if (obj->rodata.len > 0u) {
        if (!coff_check_u32(obj->rodata.len, ".rdata size", out_path, diags)) { goto fail; }
        CoffSec *s = &secs[nsecs++];
        memset(s, 0, sizeof(*s));
        zeus_buf_init(&s->relocs);
        s->kind = ZEUS_SEC_RODATA;
        s->name = ".rdata";
        s->size = (uint32_t)obj->rodata.len;
        s->flags = COFF_SCN_CNT_INITIALIZED_DATA | COFF_SCN_MEM_READ | rdata_al_flag;
        s->bytes = obj->rodata.data;
        sec_num[ZEUS_SEC_RODATA] = (int16_t)nsecs;
    }
    if (data_copy.len > 0u) {
        if (!coff_check_u32(data_copy.len, ".data size", out_path, diags)) { goto fail; }
        CoffSec *s = &secs[nsecs++];
        memset(s, 0, sizeof(*s));
        zeus_buf_init(&s->relocs);
        s->kind = ZEUS_SEC_DATA;
        s->name = ".data";
        s->size = (uint32_t)data_copy.len;
        s->flags = COFF_SCN_CNT_INITIALIZED_DATA | COFF_SCN_MEM_READ | COFF_SCN_MEM_WRITE |
                   data_al_flag;
        sec_num[ZEUS_SEC_DATA] = (int16_t)nsecs;
    }
    if (obj->bss_size > 0u) {
        if (!coff_check_u32(obj->bss_size, ".bss size", out_path, diags)) { goto fail; }
        CoffSec *s = &secs[nsecs++];
        memset(s, 0, sizeof(*s));
        zeus_buf_init(&s->relocs);
        s->kind = ZEUS_SEC_BSS;
        s->name = ".bss";
        s->size = (uint32_t)obj->bss_size;
        s->flags = COFF_SCN_CNT_UNINITIALIZED_DATA | COFF_SCN_MEM_READ | COFF_SCN_MEM_WRITE |
                   bss_al_flag;
        sec_num[ZEUS_SEC_BSS] = (int16_t)nsecs;
    }
    if (obj->tdata.len > 0u || obj->tbss_size > 0u) {
        if (!coff_check_u32(obj->tdata.len, ".tls$ tdata size", out_path, diags) ||
            !coff_check_u32(obj->tbss_size, ".tls$ tbss size", out_path, diags)) {
            goto fail;
        }
        if (obj->tdata.len > 0u && !zeus_buf_push_bytes(&tls_buf, obj->tdata.data, obj->tdata.len)) {
            goto fail;
        }
        size_t tal = obj->tls_align > 8u ? (size_t)obj->tls_align : 8u;
        if (obj->tbss_size > 0u) {
            if (!zeus_buf_align_zero(&tls_buf, tal)) {
                goto fail;
            }
            tbss_base_off = tls_buf.len;
            uint64_t tls_end = 0u;
            if (!zeus_add_u64(tbss_base_off, obj->tbss_size, &tls_end) ||
                !coff_check_u32(tls_end, ".tls$ size", out_path, diags)) {
                goto fail;
            }
            if (!zeus_buf_push_zero(&tls_buf, (size_t)obj->tbss_size)) {
                goto fail;
            }
        }
        if (!coff_check_u32(tls_buf.len, ".tls$ size", out_path, diags)) { goto fail; }
        CoffSec *s = &secs[nsecs++];
        memset(s, 0, sizeof(*s));
        zeus_buf_init(&s->relocs);
        s->kind = ZEUS_SEC_TDATA;
        s->name = ".tls$";
        s->size = (uint32_t)tls_buf.len;
        s->flags = COFF_SCN_CNT_INITIALIZED_DATA | COFF_SCN_MEM_READ | COFF_SCN_MEM_WRITE |
                   tls_al_flag;
        s->bytes = tls_buf.data;
        sec_num[ZEUS_SEC_TDATA] = (int16_t)nsecs;
        sec_num[ZEUS_SEC_TBSS] = (int16_t)nsecs;
    }

    if (obj->init_count > 0u) {
        ctors = (ZeusObjInitEntry *)malloc(sizeof(ZeusObjInitEntry) * obj->init_count);
        if (ctors == NULL) {
            goto fail;
        }
        for (uint32_t i = 0u; i < obj->init_count; i++) {
            if (!obj->inits[i].is_dtor && obj->inits[i].sym_idx < obj->sym_count) {
                ctors[ctor_cnt++] = obj->inits[i];
            }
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
        if (ctor_cnt > 0u) {
            uint64_t xcu_sz = (uint64_t)ctor_cnt * 8u;
            if (!coff_check_u32(xcu_sz, ".CRT$XCU size", out_path, diags) ||
                !zeus_buf_push_zero(&crt_xcu_buf, (size_t)xcu_sz)) {
                goto fail;
            }
            crt_xcu_idx = (int)nsecs;
            CoffSec *cs = &secs[nsecs++];
            memset(cs, 0, sizeof(*cs));
            zeus_buf_init(&cs->relocs);
            cs->kind = ZEUS_SEC_NONE;
            cs->name = ".CRT$XCU";
            cs->size = (uint32_t)crt_xcu_buf.len;
            cs->flags = COFF_SCN_CNT_INITIALIZED_DATA | COFF_SCN_MEM_READ | COFF_SCN_ALIGN_8BYTES;
            cs->bytes = crt_xcu_buf.data;
        }
    }

    if (obj->func_count > 0u) {
        if (!zeus_win_build_unwind(obj, 0u, 0u, true, &pdata_buf, &xdata_buf, &pdata_rlist)) {
            goto fail;
        }
        if (xdata_buf.len > 0u && pdata_buf.len > 0u) {
            if (!coff_check_u32(xdata_buf.len, ".xdata size", out_path, diags) ||
                !coff_check_u32(pdata_buf.len, ".pdata size", out_path, diags)) {
                goto fail;
            }
            CoffSec *xs = &secs[nsecs++];
            memset(xs, 0, sizeof(*xs));
            zeus_buf_init(&xs->relocs);
            xs->kind = ZEUS_SEC_NONE;
            xs->name = ".xdata";
            xs->size = (uint32_t)xdata_buf.len;
            xs->flags = COFF_SCN_CNT_INITIALIZED_DATA | COFF_SCN_MEM_READ | COFF_SCN_ALIGN_4BYTES;
            xs->bytes = xdata_buf.data;
            xdata_sec_num = (int16_t)nsecs;

            pdata_sec_idx = (int)nsecs;
            CoffSec *ps = &secs[nsecs++];
            memset(ps, 0, sizeof(*ps));
            zeus_buf_init(&ps->relocs);
            ps->kind = ZEUS_SEC_NONE;
            ps->name = ".pdata";
            ps->size = (uint32_t)pdata_buf.len;
            ps->flags = COFF_SCN_CNT_INITIALIZED_DATA | COFF_SCN_MEM_READ | COFF_SCN_ALIGN_4BYTES;
            ps->bytes = pdata_buf.data;
        }
    }

    sym_map = (uint32_t *)calloc(obj->sym_count > 0u ? obj->sym_count : 1u, sizeof(uint32_t));
    sym_ref = (uint8_t *)calloc(obj->sym_count > 0u ? obj->sym_count : 1u, 1u);

    if (sym_map == NULL || sym_ref == NULL || !zeus_buf_push_le32(&strtab, 4u)) {
        goto fail;
    }

    if (obj->emit_debug_info && obj->text.len > 0u) {
        if (!zeus_dwarf_build_line(obj, 0u, true, &dw_line, &dw_line_rlist) ||
            !zeus_dwarf_build_info(obj, 0u, true, &dw_info, &dw_abbrev, &dw_info_rlist)) {
            goto fail;
        }
        uint32_t dbg_flags = COFF_SCN_CNT_INITIALIZED_DATA | COFF_SCN_MEM_READ |
                             COFF_SCN_MEM_DISCARDABLE | COFF_SCN_ALIGN_1BYTES;
        if (dw_line.len > 0u) {
            if (!coff_check_u32(dw_line.len, ".debug_line size", out_path, diags)) { goto fail; }
            dw_line_idx = (int)nsecs;
            CoffSec *ds = &secs[nsecs++];
            memset(ds, 0, sizeof(*ds));
            zeus_buf_init(&ds->relocs);
            ds->kind = ZEUS_SEC_NONE;
            ds->name = ".debug_line";
            ds->size = (uint32_t)dw_line.len;
            ds->flags = dbg_flags;
            ds->bytes = dw_line.data;
        }
        if (dw_info.len > 0u) {
            if (!coff_check_u32(dw_info.len, ".debug_info size", out_path, diags)) { goto fail; }
            dw_info_idx = (int)nsecs;
            CoffSec *ds = &secs[nsecs++];
            memset(ds, 0, sizeof(*ds));
            zeus_buf_init(&ds->relocs);
            ds->kind = ZEUS_SEC_NONE;
            ds->name = ".debug_info";
            ds->size = (uint32_t)dw_info.len;
            ds->flags = dbg_flags;
            ds->bytes = dw_info.data;
        }
        if (dw_abbrev.len > 0u) {
            if (!coff_check_u32(dw_abbrev.len, ".debug_abbrev size", out_path, diags)) { goto fail; }
            CoffSec *ds = &secs[nsecs++];
            memset(ds, 0, sizeof(*ds));
            zeus_buf_init(&ds->relocs);
            ds->kind = ZEUS_SEC_NONE;
            ds->name = ".debug_abbrev";
            ds->size = (uint32_t)dw_abbrev.len;
            ds->flags = dbg_flags;
            ds->bytes = dw_abbrev.data;
        }
    }
    if (obj->lto_ir.len > 0u) {
        if (!coff_check_u32(obj->lto_ir.len, ".zeusir size", out_path, diags)) { goto fail; }
        CoffSec *ls = &secs[nsecs++];
        memset(ls, 0, sizeof(*ls));
        zeus_buf_init(&ls->relocs);
        ls->kind = ZEUS_SEC_NONE;
        ls->name = ".zeusir";
        ls->size = (uint32_t)obj->lto_ir.len;
        ls->flags = COFF_SCN_CNT_INITIALIZED_DATA | COFF_SCN_MEM_READ |
                    COFF_SCN_MEM_DISCARDABLE | COFF_SCN_ALIGN_4BYTES;
        ls->bytes = obj->lto_ir.data;
    }

    for (uint32_t i = 0u; i < obj->reloc_count; i++) {
        if (obj->relocs[i].sym_idx < obj->sym_count) {
            sym_ref[obj->relocs[i].sym_idx] = 1u;
        }
    }
    for (uint32_t i = 0u; i < ctor_cnt; i++) {
        sym_ref[ctors[i].sym_idx] = 1u;
    }

    /* 2. Build COFF symbol table (18 bytes/entry) */
    uint32_t nsyms = 0u;
    uint32_t text_sec_csym = 0u;
    uint32_t xdata_sec_csym = 0u;

    if (pdata_sec_idx >= 0 || dw_line_idx >= 0 || dw_info_idx >= 0) {
        text_sec_csym = nsyms++;
        if (!push_coff_sym(&symtab, &strtab, ".text", 0u, sec_num[ZEUS_SEC_TEXT], 0u,
                           COFF_SYM_CLASS_STATIC)) { goto fail; }
    }
    if (pdata_sec_idx >= 0) {
        xdata_sec_csym = nsyms++;
        if (!push_coff_sym(&symtab, &strtab, ".xdata", 0u, xdata_sec_num, 0u,
                           COFF_SYM_CLASS_STATIC)) { goto fail; }
    }
    for (uint32_t i = 0u; i < obj->sym_count; i++) {
        const ZeusObjSym *s = &obj->syms[i];
        if (!s->is_defined && sym_ref[i] == 0u) { continue; }
        int16_t sn = s->is_defined ? sec_num[s->section] : 0;
        uint32_t val = 0u;
        if (s->is_defined) {
            uint64_t val64 = s->offset;
            if (s->section == ZEUS_SEC_TBSS) {
                if (!zeus_add_u64(tbss_base_off, s->offset, &val64)) {
                    (void)coff_check_u32(UINT64_MAX, "TLS symbol offset", out_path, diags);
                    goto fail;
                }
            }
            if (!coff_check_u32(val64, "symbol offset", out_path, diags)) { goto fail; }
            val = (uint32_t)val64;
        }
        uint16_t ty = (s->is_defined && s->section == ZEUS_SEC_TEXT) ? COFF_SYM_TYPE_FUNCTION : 0u;
        if (s->is_defined && s->is_global && s->is_weak) {
            if (nsyms > UINT32_MAX - 3u) {
                (void)coff_check_u32((uint64_t)nsyms + 3u, "symbol count", out_path, diags);
                goto fail;
            }
            /* Standard COFF weak external alias (selectany / weak): static default + WEAK_EXTERNAL */
            char def_name[64];
            (void)snprintf(def_name, sizeof(def_name), ".weak.%u", i);
            uint32_t def_idx = nsyms++;
            if (!push_coff_sym(&symtab, &strtab, def_name, val, sn, ty, COFF_SYM_CLASS_STATIC)) {
                goto fail;
            }
            sym_map[i] = nsyms;
            nsyms += 2u; /* symbol + 1 aux record */
            uint8_t aux_pad[10];
            memset(aux_pad, 0, sizeof(aux_pad));
            if (!push_coff_sym_ex(&symtab, &strtab, s->name.ptr, 0u, 0, ty,
                                  COFF_SYM_CLASS_WEAK_EXTERNAL, 1u) ||
                !zeus_buf_push_le32(&symtab, def_idx) ||
                !zeus_buf_push_le32(&symtab, COFF_WEAK_EXTERN_SEARCH_ALIAS) ||
                !zeus_buf_push_bytes(&symtab, aux_pad, sizeof(aux_pad))) {
                goto fail;
            }
            continue;
        }
        if (nsyms == UINT32_MAX) {
            (void)coff_check_u32((uint64_t)nsyms + 1u, "symbol count", out_path, diags);
            goto fail;
        }
        sym_map[i] = nsyms++;
        uint8_t sc = (!s->is_defined || s->is_global) ? COFF_SYM_CLASS_EXTERNAL : COFF_SYM_CLASS_STATIC;
        if (!push_coff_sym(&symtab, &strtab, s->name.ptr, val, sn, ty, sc)) { goto fail; }
    }
    if (!coff_check_u32(strtab.len, "string table size", out_path, diags)) { goto fail; }
    zeus_write_le32(strtab.data, (uint32_t)strtab.len);

    /* 3. Build COFF relocations & apply inline addends / Windows GOT-to-ADRP+ADD relaxation */
    CoffSec *text_sec = &secs[0];
    CoffSec *data_sec = (sec_num[ZEUS_SEC_DATA] > 0) ? &secs[sec_num[ZEUS_SEC_DATA] - 1] : NULL;
    CoffSec *tls_sec = (sec_num[ZEUS_SEC_TDATA] > 0) ? &secs[sec_num[ZEUS_SEC_TDATA] - 1] : NULL;

    for (uint32_t i = 0u; i < obj->reloc_count; i++) {
        const ZeusObjReloc *r = &obj->relocs[i];
        if (r->sym_idx >= obj->sym_count) { continue; }
        if (!coff_check_u32(r->offset, "relocation offset", out_path, diags)) { goto fail; }
        uint32_t csym = sym_map[r->sym_idx];

        if (r->section == ZEUS_SEC_TEXT) {
            if (machine == COFF_MACHINE_ARM64) {
                if (r->kind == ZEUS_RELOC_ARM64_CALL26) {
                    if (!push_coff_reloc(&text_sec->relocs, (uint32_t)r->offset, csym,
                                         IMAGE_REL_ARM64_BRANCH26)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_ADRP21 ||
                           r->kind == ZEUS_RELOC_ARM64_GOT_ADRP) {
                    if (!push_coff_reloc(&text_sec->relocs, (uint32_t)r->offset, csym,
                                         IMAGE_REL_ARM64_PAGEBASE_REL21)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_ADD_LO12) {
                    if (!push_coff_reloc(&text_sec->relocs, (uint32_t)r->offset, csym,
                                         IMAGE_REL_ARM64_PAGEOFFSET_12A)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_WIN_LD32_LO12) {
                    if (!push_coff_reloc(&text_sec->relocs, (uint32_t)r->offset, csym,
                                         IMAGE_REL_ARM64_PAGEOFFSET_12L)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_SECREL_HI12) {
                    if (!push_coff_reloc(&text_sec->relocs, (uint32_t)r->offset, csym,
                                         IMAGE_REL_ARM64_SECREL_HIGH12A)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_SECREL_LO12) {
                    if (!push_coff_reloc(&text_sec->relocs, (uint32_t)r->offset, csym,
                                         IMAGE_REL_ARM64_SECREL_LOW12A)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_ARM64_GOT_LD64) {
                    /* COFF has no GOT relocation: rewrite LDR Xd, [Xn, #0] -> ADD Xd, Xn, #0 */
                    if (r->offset + 4u > text_copy.len) { goto fail; }
                    uint32_t existing = zeus_read_le32(text_copy.data + (size_t)r->offset);
                    uint32_t rd = existing & 31u;
                    uint32_t rn = (existing >> 5) & 31u;
                    if (!zeus_buf_patch_le32(&text_copy, (size_t)r->offset,
                                             arm64_add_imm(true, rd, rn, 0u, false)) ||
                        !push_coff_reloc(&text_sec->relocs, (uint32_t)r->offset, csym,
                                         IMAGE_REL_ARM64_PAGEOFFSET_12A)) { goto fail; }
                }
            } else {
                /* AMD64 COFF */
                if (r->kind == ZEUS_RELOC_X86_64_BRANCH32 || r->kind == ZEUS_RELOC_X86_64_RIP32 ||
                    r->kind == ZEUS_RELOC_X86_64_RIP32_LOAD32) {
                    if (r->addend != 0 &&
                        (r->offset > (uint64_t)SIZE_MAX ||
                         !zeus_buf_patch_le32(&text_copy, (size_t)r->offset, (uint32_t)(int32_t)r->addend))) {
                        goto fail;
                    }
                    if (!push_coff_reloc(&text_sec->relocs, (uint32_t)r->offset, csym,
                                         IMAGE_REL_AMD64_REL32)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_X86_64_SECREL) {
                    if (!push_coff_reloc(&text_sec->relocs, (uint32_t)r->offset, csym,
                                         IMAGE_REL_AMD64_SECREL)) { goto fail; }
                } else if (r->kind == ZEUS_RELOC_X86_64_GOTPCREL) {
                    if (r->offset >= 2u && r->offset <= text_copy.len &&
                        text_copy.data[r->offset - 2u] == 0x8bu) {
                        text_copy.data[r->offset - 2u] = 0x8du; /* MOV -> LEA */
                    }
                    if (!push_coff_reloc(&text_sec->relocs, (uint32_t)r->offset, csym,
                                         IMAGE_REL_AMD64_REL32)) { goto fail; }
                }
            }
        } else if (r->section == ZEUS_SEC_DATA && r->kind == ZEUS_RELOC_ABS64 && data_sec != NULL) {
            if (r->addend != 0 &&
                (r->offset > (uint64_t)SIZE_MAX ||
                 !zeus_buf_patch_le64(&data_copy, (size_t)r->offset, (uint64_t)r->addend))) {
                goto fail;
            }
            uint16_t rt = (machine == COFF_MACHINE_ARM64) ? IMAGE_REL_ARM64_ADDR64
                                                          : IMAGE_REL_AMD64_ADDR64;
            if (!push_coff_reloc(&data_sec->relocs, (uint32_t)r->offset, csym, rt)) { goto fail; }
        } else if (r->section == ZEUS_SEC_TDATA && r->kind == ZEUS_RELOC_ABS64 && tls_sec != NULL) {
            if (r->addend != 0 &&
                (r->offset > (uint64_t)SIZE_MAX ||
                 !zeus_buf_patch_le64(&tls_buf, (size_t)r->offset, (uint64_t)r->addend))) {
                goto fail;
            }
            uint16_t rt = (machine == COFF_MACHINE_ARM64) ? IMAGE_REL_ARM64_ADDR64
                                                          : IMAGE_REL_AMD64_ADDR64;
            if (!push_coff_reloc(&tls_sec->relocs, (uint32_t)r->offset, csym, rt)) { goto fail; }
        }
    }

    if (crt_xcu_idx >= 0) {
        uint16_t a64_rt = (machine == COFF_MACHINE_ARM64) ? IMAGE_REL_ARM64_ADDR64
                                                          : IMAGE_REL_AMD64_ADDR64;
        for (uint32_t i = 0u; i < ctor_cnt; i++) {
            if (!push_coff_reloc(&secs[crt_xcu_idx].relocs, i * 8u,
                                 sym_map[ctors[i].sym_idx], a64_rt)) { goto fail; }
        }
    }

    if (pdata_sec_idx >= 0) {
        uint16_t nb_rt = (machine == COFF_MACHINE_ARM64) ? IMAGE_REL_ARM64_ADDR32NB
                                                         : IMAGE_REL_AMD64_ADDR32NB;
        for (size_t i = 0u; i < pdata_rlist.count; i++) {
            uint32_t csym = (pdata_rlist.data[i].kind == ZEUS_DW_RELOC_COFF_XDATA_NB)
                            ? xdata_sec_csym : text_sec_csym;
            if (!push_coff_reloc(&secs[pdata_sec_idx].relocs, pdata_rlist.data[i].offset,
                                 csym, nb_rt)) { goto fail; }
        }
    }

    if (dw_line_idx >= 0) {
        uint16_t a64_rt = (machine == COFF_MACHINE_ARM64) ? IMAGE_REL_ARM64_ADDR64
                                                          : IMAGE_REL_AMD64_ADDR64;
        for (size_t i = 0u; i < dw_line_rlist.count; i++) {
            uint32_t roff = dw_line_rlist.data[i].offset;
            if (dw_line_rlist.data[i].addend != 0 && roff + 8u <= dw_line.len) {
                (void)zeus_buf_patch_le64(&dw_line, roff, (uint64_t)dw_line_rlist.data[i].addend);
            }
            if (!push_coff_reloc(&secs[dw_line_idx].relocs, roff, text_sec_csym, a64_rt)) {
                goto fail;
            }
        }
        secs[dw_line_idx].bytes = dw_line.data;
    }
    if (dw_info_idx >= 0) {
        uint16_t a64_rt = (machine == COFF_MACHINE_ARM64) ? IMAGE_REL_ARM64_ADDR64
                                                          : IMAGE_REL_AMD64_ADDR64;
        for (size_t i = 0u; i < dw_info_rlist.count; i++) {
            uint32_t roff = dw_info_rlist.data[i].offset;
            if (dw_info_rlist.data[i].addend != 0 && roff + 8u <= dw_info.len) {
                (void)zeus_buf_patch_le64(&dw_info, roff, (uint64_t)dw_info_rlist.data[i].addend);
            }
            if (!push_coff_reloc(&secs[dw_info_idx].relocs, roff, text_sec_csym, a64_rt)) {
                goto fail;
            }
        }
        secs[dw_info_idx].bytes = dw_info.data;
    }

    text_sec->bytes = text_copy.data;
    if (data_sec != NULL) { data_sec->bytes = data_copy.data; }
    if (tls_sec != NULL) { tls_sec->bytes = tls_buf.data; }

    /* 4. Compute file layout */
    uint64_t cur = 20u + (uint64_t)nsecs * 40u;
    for (uint32_t i = 0u; i < nsecs; i++) {
        CoffSec *s = &secs[i];
        uint64_t rcnt64 = s->relocs.len / 10u;
        if (rcnt64 >= UINT32_MAX) {
            (void)coff_check_u32(UINT64_MAX, "relocation count", out_path, diags);
            goto fail;
        }
        s->rel_cnt = (uint32_t)rcnt64;
        if (s->kind != ZEUS_SEC_BSS && s->size > 0u) {
            if (!zeus_align_up_u64(cur, 16u, &cur) ||
                !coff_check_u32(cur, "section raw offset", out_path, diags)) {
                goto fail;
            }
            s->raw_off = (uint32_t)cur;
            if (!zeus_add_u64(cur, (uint64_t)s->size, &cur)) { goto fail; }
        }
        if (s->rel_cnt > 0u) {
            if (!zeus_align_up_u64(cur, 4u, &cur) ||
                !coff_check_u32(cur, "relocation table offset", out_path, diags)) {
                goto fail;
            }
            s->rel_off = (uint32_t)cur;
            if (s->rel_cnt >= 0xffffu) {
                s->flags |= COFF_SCN_LNK_NRELOC_OVFL;
                if (!zeus_add_u64(cur, 10u, &cur)) { goto fail; }
            }
            uint64_t rel_bytes = 0u;
            if (!zeus_mul_u64((uint64_t)s->rel_cnt, 10u, &rel_bytes) ||
                !zeus_add_u64(cur, rel_bytes, &cur)) {
                goto fail;
            }
        }
    }
    if (!zeus_align_up_u64(cur, 4u, &cur) ||
        !coff_check_u32(cur, "symbol table offset", out_path, diags)) {
        goto fail;
    }
    uint32_t symtab_off = (uint32_t)cur;

    /* 5. Emit COFF file header (20 bytes) */
    if (!zeus_buf_push_le16(&out, machine) ||
        !zeus_buf_push_le16(&out, (uint16_t)nsecs) ||
        !zeus_buf_push_le32(&out, 0u) ||          /* TimeDateStamp = 0 (deterministic) */
        !zeus_buf_push_le32(&out, symtab_off) ||
        !zeus_buf_push_le32(&out, nsyms) ||
        !zeus_buf_push_le16(&out, 0u) ||          /* SizeOfOptionalHeader */
        !zeus_buf_push_le16(&out, 0u)) {          /* Characteristics */
        goto fail;
    }

    /* Intern long COFF section names (> 8 bytes) into string table before header emission */
    char sec_hdr_names[16][16];
    for (uint32_t i = 0u; i < nsecs; i++) {
        size_t nl = strlen(secs[i].name);
        if (nl <= 8u) {
            memcpy(sec_hdr_names[i], secs[i].name, nl + 1u);
        } else {
            if (!coff_check_u32(strtab.len, "string table offset", out_path, diags)) { goto fail; }
            uint32_t soff = (uint32_t)strtab.len;
            if (!zeus_buf_push_bytes(&strtab, secs[i].name, nl + 1u) ||
                !coff_check_u32(strtab.len, "string table size", out_path, diags)) {
                goto fail;
            }
            (void)snprintf(sec_hdr_names[i], sizeof(sec_hdr_names[i]), "/%u", soff);
        }
    }
    zeus_write_le32(strtab.data, (uint32_t)strtab.len);

    /* Section headers (40 bytes each) */
    for (uint32_t i = 0u; i < nsecs; i++) {
        const CoffSec *s = &secs[i];
        uint16_t nrel_hdr = (s->rel_cnt >= 0xffffu) ? 0xffffu : (uint16_t)s->rel_cnt;
        if (!push_name8(&out, sec_hdr_names[i]) ||
            !zeus_buf_push_le32(&out, 0u) ||      /* VirtualSize (0 for .obj) */
            !zeus_buf_push_le32(&out, 0u) ||      /* VirtualAddress */
            !zeus_buf_push_le32(&out, s->size) ||
            !zeus_buf_push_le32(&out, s->raw_off) ||
            !zeus_buf_push_le32(&out, s->rel_off) ||
            !zeus_buf_push_le32(&out, 0u) ||      /* PointerToLinenumbers */
            !zeus_buf_push_le16(&out, nrel_hdr) ||
            !zeus_buf_push_le16(&out, 0u) ||      /* NumberOfLinenumbers */
            !zeus_buf_push_le32(&out, s->flags)) {
            goto fail;
        }
    }

    /* Section data + relocations */
    for (uint32_t i = 0u; i < nsecs; i++) {
        const CoffSec *s = &secs[i];
        if (s->kind != ZEUS_SEC_BSS && s->size > 0u) {
            if (out.len > s->raw_off ||
                !zeus_buf_push_zero(&out, s->raw_off - out.len) ||
                !zeus_buf_push_bytes(&out, s->bytes, s->size)) {
                goto fail;
            }
        }
        if (s->rel_cnt > 0u) {
            if (out.len > s->rel_off ||
                !zeus_buf_push_zero(&out, s->rel_off - out.len)) { goto fail; }
            if (s->rel_cnt >= 0xffffu) {
                if (!push_coff_reloc(&out, s->rel_cnt + 1u, 0u, 0u)) { goto fail; }
            }
            if (!zeus_buf_push_bytes(&out, s->relocs.data, s->relocs.len)) { goto fail; }
        }
    }

    /* Symbol table + String table */
    if (out.len > symtab_off ||
        !zeus_buf_push_zero(&out, symtab_off - out.len) ||
        (symtab.len > 0u && !zeus_buf_push_bytes(&out, symtab.data, symtab.len)) ||
        !zeus_buf_push_bytes(&out, strtab.data, strtab.len)) {
        goto fail;
    }

    FILE *fp = fopen(out_path, "wb");
    if (fp == NULL) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "failed opening '%s' for COFF emission", out_path);
        goto fail;
    }
    bool w_ok = (fwrite(out.data, 1u, out.len, fp) == out.len);
    if (fclose(fp) != 0) { w_ok = false; }
    if (!w_ok) {
        ZeusSourceLoc loc = {out_path, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc, "write error on COFF output '%s'", out_path);
        goto fail;
    }
    ok = true;

fail:
    free(ctors);
    free(sym_map);
    free(sym_ref);
    for (uint32_t i = 0u; i < nsecs; i++) { zeus_buf_free(&secs[i].relocs); }
    zeus_buf_free(&symtab);
    zeus_buf_free(&strtab);
    zeus_buf_free(&out);
    zeus_buf_free(&pdata_buf);
    zeus_buf_free(&xdata_buf);
    zeus_buf_free(&crt_xcu_buf);
    zeus_buf_free(&tls_buf);
    zeus_buf_free(&dw_line);
    zeus_buf_free(&dw_info);
    zeus_buf_free(&dw_abbrev);
    zeus_dwarf_relocs_free(&pdata_rlist);
    zeus_dwarf_relocs_free(&dw_line_rlist);
    zeus_dwarf_relocs_free(&dw_info_rlist);
    zeus_buf_free(&text_copy);
    zeus_buf_free(&data_copy);
    return ok;
}
