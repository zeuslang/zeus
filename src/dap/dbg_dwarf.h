#ifndef ZEUS_DBG_DWARF_H
#define ZEUS_DBG_DWARF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum DbgArch {
    DBG_ARCH_UNKNOWN = 0,
    DBG_ARCH_ARM64   = 1,
    DBG_ARCH_X86_64  = 2,
    DBG_ARCH_RISCV64 = 3
} DbgArch;

typedef enum DbgObjFmt {
    DBG_FMT_UNKNOWN = 0,
    DBG_FMT_MACHO64 = 1,
    DBG_FMT_ELF64   = 2,
    DBG_FMT_PE64    = 3
} DbgObjFmt;

typedef enum DbgTypeKind {
    DBG_TY_VOID    = 0,
    DBG_TY_INT     = 1,
    DBG_TY_UINT    = 2,
    DBG_TY_FLOAT   = 3,
    DBG_TY_BOOL    = 4,
    DBG_TY_CHAR    = 5,
    DBG_TY_PTR     = 6,
    DBG_TY_ARRAY   = 7,
    DBG_TY_STRUCT  = 8,
    DBG_TY_UNION   = 9,
    DBG_TY_ENUM    = 10,
    DBG_TY_TYPEDEF = 11
} DbgTypeKind;

typedef struct DbgMember {
    char *name;
    uint64_t type_off;
    uint32_t offset;
} DbgMember;

typedef struct DbgType {
    uint64_t die_off;
    DbgTypeKind kind;
    char *name;
    uint32_t byte_size;
    uint64_t ref_type_off; /* pointee, array element, or underlying typedef/enum type */
    uint64_t array_len;    /* element count for DBG_TY_ARRAY */
    DbgMember *members;
    size_t member_count;
} DbgType;

typedef enum DbgLocKind {
    DBG_LOC_NONE  = 0,
    DBG_LOC_FBREG = 1, /* frame_base + loc_val */
    DBG_LOC_REG   = 2, /* DWARF register reg_num */
    DBG_LOC_BREG  = 3, /* DWARF register reg_num + loc_val */
    DBG_LOC_ADDR  = 4, /* link-time virtual address (+ slide) */
    DBG_LOC_CONST = 5, /* constant integer value */
    DBG_LOC_CFA   = 6  /* .eh_frame Canonical Frame Address */
} DbgLocKind;

typedef struct DbgVar {
    char *name;
    uint64_t type_off;
    DbgLocKind loc_kind;
    int64_t loc_val;
    uint32_t reg_num;
    bool is_param;
    bool is_global;
} DbgVar;

typedef struct DbgFunc {
    char *name;
    uint64_t low_pc;
    uint64_t high_pc;
    uint32_t decl_file_idx;
    uint32_t decl_line;
    bool has_frame_base;
    DbgLocKind fb_kind;
    uint32_t fb_reg;
    int64_t fb_off;
    DbgVar *vars;
    size_t var_count;
    size_t var_cap;
} DbgFunc;

typedef struct DbgSym {
    char *name;
    uint64_t addr;
    uint64_t size;
    bool is_func;
} DbgSym;

typedef struct DbgLineEntry {
    uint64_t addr;
    uint32_t file_idx;
    uint32_t line;
    bool is_stmt;
    bool end_seq;
} DbgLineEntry;

typedef enum DbgCfaRegRuleKind {
    DBG_CFA_RULE_UNDEF      = 0,
    DBG_CFA_RULE_SAME_VALUE = 1,
    DBG_CFA_RULE_OFFSET     = 2, /* saved in memory at *(CFA + offset) */
    DBG_CFA_RULE_VAL_OFFSET = 3, /* value is CFA + offset */
    DBG_CFA_RULE_REGISTER   = 4  /* value is in register reg_num */
} DbgCfaRegRuleKind;

typedef struct DbgCfaRegRule {
    DbgCfaRegRuleKind kind;
    int64_t offset;
    uint32_t reg_num;
} DbgCfaRegRule;

typedef struct DbgCfaRow {
    uint64_t pc_begin;
    uint64_t pc_end;
    uint32_t cfa_reg;
    int64_t cfa_off;
    uint32_t ra_reg;
    DbgCfaRegRule ra_rule;
    DbgCfaRegRule fp_rule;
    DbgCfaRegRule sp_rule;
} DbgCfaRow;

typedef struct DbgDwarf {
    DbgObjFmt fmt;
    DbgArch arch;
    uint64_t link_base; /* __TEXT vmaddr (Mach-O), PT_LOAD base (ELF), ImageBase (PE) */
    bool is_pie;
    bool has_dwarf;

    char **files;
    size_t file_count;
    size_t file_cap;

    DbgLineEntry *lines;
    size_t line_count;
    size_t line_cap;

    DbgSym *syms;
    size_t sym_count;
    size_t sym_cap;

    DbgType *types;
    size_t type_count;
    size_t type_cap;

    DbgFunc *funcs;
    size_t func_count;
    size_t func_cap;

    DbgVar *globals;
    size_t global_count;
    size_t global_cap;

    DbgCfaRow *cfa_rows;
    size_t cfa_count;
    size_t cfa_cap;
} DbgDwarf;

/* Load executable metadata, symbol table, and DWARF4/5 debug info (auto-detects Mach-O/ELF/PE).
 * On macOS, automatically falls back to <exe>.dSYM/Contents/Resources/DWARF/<basename>. */
bool dbg_dwarf_load(DbgDwarf *dw, const char *exe_path);
void dbg_dwarf_free(DbgDwarf *dw);

/* Lookups (all addresses are link-time unslid virtual addresses). */
const DbgSym *dbg_dwarf_find_sym_by_name(const DbgDwarf *dw, const char *name);
const DbgSym *dbg_dwarf_find_sym_by_addr(const DbgDwarf *dw, uint64_t link_addr,
                                         uint64_t *out_offset);
const DbgFunc *dbg_dwarf_find_func_by_addr(const DbgDwarf *dw, uint64_t link_addr);
const DbgFunc *dbg_dwarf_find_func_by_name(const DbgDwarf *dw, const char *name);
const DbgType *dbg_dwarf_find_type(const DbgDwarf *dw, uint64_t die_off);
const DbgVar *dbg_dwarf_find_global(const DbgDwarf *dw, const char *name);

bool dbg_dwarf_addr_to_line(const DbgDwarf *dw, uint64_t link_addr,
                            const char **out_file, uint32_t *out_line);
bool dbg_dwarf_line_to_addr(const DbgDwarf *dw, const char *file_or_null, uint32_t line,
                            uint64_t *out_link_addr, const char **out_file, uint32_t *out_line);
const char *dbg_dwarf_file_name(const DbgDwarf *dw, uint32_t file_idx);
bool dbg_dwarf_lookup_cfa(const DbgDwarf *dw, uint64_t link_addr,
                          uint32_t *out_reg, int64_t *out_off);
const DbgCfaRow *dbg_dwarf_lookup_cfa_row(const DbgDwarf *dw, uint64_t link_addr);

#endif /* ZEUS_DBG_DWARF_H */
