#ifndef ZEUS_DWARF_H
#define ZEUS_DWARF_H

#include "core/buf.h"
#include "emit/obj.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct ZeusType;

/* Intern an AST C type into obj->dbg_types (returns index or UINT32_MAX for void). */
uint32_t zeus_dwarf_intern_type(ZeusObjImage *obj, const struct ZeusType *ty);

typedef enum ZeusDwarfRelocKind {
    ZEUS_DW_RELOC_TEXT_ABS64 = 1,   /* 64-bit address in .text + addend */
    ZEUS_DW_RELOC_TEXT_PREL32 = 2,  /* 32-bit PC-relative offset to .text + addend */
    ZEUS_DW_RELOC_COFF_TEXT_NB = 3, /* 32-bit IMAGE_REL_*_ADDR32NB to .text (offset in-place) */
    ZEUS_DW_RELOC_COFF_XDATA_NB = 4 /* 32-bit IMAGE_REL_*_ADDR32NB to .xdata (offset in-place) */
} ZeusDwarfRelocKind;

typedef struct ZeusDwarfReloc {
    uint32_t offset;
    ZeusDwarfRelocKind kind;
    int64_t addend;
} ZeusDwarfReloc;

typedef struct ZeusDwarfRelocList {
    ZeusDwarfReloc *data;
    size_t count;
    size_t cap;
} ZeusDwarfRelocList;

void zeus_dwarf_relocs_init(ZeusDwarfRelocList *list);
void zeus_dwarf_relocs_free(ZeusDwarfRelocList *list);

/* Build DWARF 4 .debug_line section.
 * If is_relocatable is true, emits 0 for addresses and records ZEUS_DW_RELOC_TEXT_ABS64.
 * If is_relocatable is false, writes text_base_addr + code_off directly. */
bool zeus_dwarf_build_line(const ZeusObjImage *obj, uint64_t text_base_addr, bool is_relocatable,
                          ZeusBuf *out_line, ZeusDwarfRelocList *out_relocs);

/* Build DWARF 4 .debug_info and .debug_abbrev sections. */
bool zeus_dwarf_build_info(const ZeusObjImage *obj, uint64_t text_base_addr, bool is_relocatable,
                          ZeusBuf *out_info, ZeusBuf *out_abbrev, ZeusDwarfRelocList *out_relocs);

/* Build DWARF .eh_frame CFI unwind section (ARM64 & x86_64).
 * If is_relocatable is true, writes 0 for FDE pc_begin and records ZEUS_DW_RELOC_TEXT_PREL32.
 * If is_relocatable is false, computes (text_vaddr + code_off) - (eh_vaddr + pc_begin_off). */
bool zeus_dwarf_build_eh_frame(const ZeusObjImage *obj, uint64_t text_vaddr, uint64_t eh_vaddr,
                              bool is_relocatable, ZeusBuf *out_eh, ZeusDwarfRelocList *out_relocs);

/* Build Windows ARM64 or AMD64 SEH .pdata and .xdata unwind tables.
 * If is_relocatable is true (COFF .obj), writes section-relative offsets in .pdata and records
 * ZEUS_DW_RELOC_COFF_TEXT_NB / ZEUS_DW_RELOC_COFF_XDATA_NB relocations.
 * If is_relocatable is false (PE .exe or Windows JIT), writes text_rva + code_off and
 * xdata_rva + xdata_off directly. */
bool zeus_win_build_unwind(const ZeusObjImage *obj, uint32_t text_rva, uint32_t xdata_rva,
                          bool is_relocatable, ZeusBuf *out_pdata, ZeusBuf *out_xdata,
                          ZeusDwarfRelocList *out_pdata_relocs);

#endif /* ZEUS_DWARF_H */
