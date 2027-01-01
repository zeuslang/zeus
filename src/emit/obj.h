#ifndef ZEUS_OBJ_H
#define ZEUS_OBJ_H

#include "core/buf.h"
#include "core/intern.h"
#include "core/target.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum ZeusSectionKind {
    ZEUS_SEC_NONE = 0,
    ZEUS_SEC_TEXT = 1,
    ZEUS_SEC_RODATA = 2,
    ZEUS_SEC_DATA = 3,
    ZEUS_SEC_BSS = 4,
    ZEUS_SEC_TDATA = 5,
    ZEUS_SEC_TBSS = 6
} ZeusSectionKind;

typedef enum ZeusRelocKind {
    ZEUS_RELOC_ARM64_CALL26 = 1,   /* BL sym */
    ZEUS_RELOC_ARM64_ADRP21 = 2,   /* ADRP Xd, sym@PAGE */
    ZEUS_RELOC_ARM64_ADD_LO12 = 3, /* ADD Xd, Xd, sym@PAGEOFF */
    ZEUS_RELOC_ARM64_GOT_ADRP = 4, /* ADRP Xd, sym@GOTPAGE */
    ZEUS_RELOC_ARM64_GOT_LD64 = 5, /* LDR Xd, [Xd, sym@GOTPAGEOFF] */
    ZEUS_RELOC_ABS64 = 6,          /* 64-bit absolute pointer in .data */
    ZEUS_RELOC_X86_64_BRANCH32 = 7, /* x86_64 CALL/JMP rel32 */
    ZEUS_RELOC_X86_64_RIP32 = 8,    /* x86_64 LEA reg, [RIP+disp32] (local sym) */
    ZEUS_RELOC_X86_64_GOTPCREL = 9, /* x86_64 MOV reg, [RIP+disp32] via GOT */
    ZEUS_RELOC_ARM64_TLVP_PAGE21 = 10,    /* Darwin ADRP x0, sym@TLVPPAGE */
    ZEUS_RELOC_ARM64_TLVP_PAGEOFF12 = 11, /* Darwin LDR x0, [x0, sym@TLVPPAGEOFF] */
    ZEUS_RELOC_ARM64_TLSLE_HI12 = 12,     /* Linux ELF ADD xD, xN, #:tprel_hi12:sym */
    ZEUS_RELOC_ARM64_TLSLE_LO12 = 13,     /* Linux ELF ADD xD, xN, #:tprel_lo12_nc:sym */
    ZEUS_RELOC_ARM64_WIN_LD32_LO12 = 14,  /* Windows COFF LDR wD, [xN, :lo12:_tls_index] */
    ZEUS_RELOC_ARM64_SECREL_HI12 = 15,    /* Windows COFF ADD xD, xN, :secrel_hi12:sym */
    ZEUS_RELOC_ARM64_SECREL_LO12 = 16,    /* Windows COFF ADD xD, xN, :secrel_lo12:sym */
    ZEUS_RELOC_X86_64_TLVP = 17,          /* Darwin MOVQ sym@TLVP(%rip), %rdi */
    ZEUS_RELOC_X86_64_TPOFF32 = 18,       /* Linux ELF LEAQ sym@TPOFF(%rax), %rax */
    ZEUS_RELOC_X86_64_SECREL = 19,        /* Windows COFF LEAQ sym@SECREL(%rax), %rax */
    ZEUS_RELOC_X86_64_RIP32_LOAD32 = 20,  /* Windows COFF MOVL _tls_index(%rip), %eax */
    ZEUS_RELOC_ARM64_TLSDESC_ADR_PAGE21 = 21, /* Linux ELF PIC ADRP x0, :tlsdesc:sym */
    ZEUS_RELOC_ARM64_TLSDESC_LD64_LO12 = 22,  /* Linux ELF PIC LDR x1, [x0, :tlsdesc_lo12:sym] */
    ZEUS_RELOC_ARM64_TLSDESC_ADD_LO12 = 23,   /* Linux ELF PIC ADD x0, x0, :tlsdesc_lo12:sym */
    ZEUS_RELOC_ARM64_TLSDESC_CALL = 24,       /* Linux ELF PIC BLR x1 (.tlsdesccall sym) */
    ZEUS_RELOC_X86_64_TLSGD = 25,             /* Linux ELF PIC LEAQ sym@TLSGD(%rip), %rdi */
    ZEUS_RELOC_RV64_CALL_PLT = 26,            /* RV64 auipc+jalr -> R_RISCV_CALL_PLT */
    ZEUS_RELOC_RV64_PCREL_HI20 = 27,          /* RV64 auipc rd, %pcrel_hi(sym) */
    ZEUS_RELOC_RV64_PCREL_LO12_I = 28,        /* RV64 addi/ld rd, %pcrel_lo(auipc_off) */
    ZEUS_RELOC_RV64_PCREL_LO12_S = 29,        /* RV64 sd/sw rs2, %pcrel_lo(auipc_off)(rs1) */
    ZEUS_RELOC_RV64_GOT_HI20 = 30,            /* RV64 auipc rd, %got_pcrel_hi(sym) */
    ZEUS_RELOC_RV64_TPREL_HI20 = 31,          /* RV64 lui rd, %tprel_hi(sym) */
    ZEUS_RELOC_RV64_TPREL_ADD = 32,           /* RV64 add rd, rd, tp (%tprel_add) */
    ZEUS_RELOC_RV64_TPREL_LO12_I = 33,        /* RV64 addi rd, rd, %tprel_lo(sym) */
    ZEUS_RELOC_RV64_TLS_GD_HI20 = 34          /* RV64 auipc a0, %tls_gd_pcrel_hi(sym) */
} ZeusRelocKind;

typedef struct ZeusObjSym {
    ZeusStr name;
    ZeusSectionKind section;
    uint64_t offset;
    bool is_defined;
    bool is_global;
    bool is_weak;
    bool is_tls;
    bool is_hidden;
    bool is_protected;
    bool vis_explicit;
} ZeusObjSym;

typedef struct ZeusObjReloc {
    ZeusSectionKind section;
    uint64_t offset;
    uint32_t sym_idx;
    ZeusRelocKind kind;
    int64_t addend;
} ZeusObjReloc;

typedef enum ZeusDbgTypeKind {
    ZEUS_DBG_TY_BASE = 1,
    ZEUS_DBG_TY_PTR = 2,
    ZEUS_DBG_TY_STRUCT = 3,
    ZEUS_DBG_TY_UNION = 4,
    ZEUS_DBG_TY_ARRAY = 5
} ZeusDbgTypeKind;

typedef enum ZeusDbgBaseEnc {
    ZEUS_DW_ATE_BOOLEAN = 2u,
    ZEUS_DW_ATE_FLOAT = 4u,
    ZEUS_DW_ATE_SIGNED = 5u,
    ZEUS_DW_ATE_SIGNED_CHAR = 6u,
    ZEUS_DW_ATE_UNSIGNED = 7u,
    ZEUS_DW_ATE_UNSIGNED_CHAR = 8u
} ZeusDbgBaseEnc;

typedef struct ZeusObjDbgMember {
    const char *name;
    uint32_t type_idx;
    uint32_t offset;
} ZeusObjDbgMember;

typedef struct ZeusObjDbgType {
    ZeusDbgTypeKind kind;
    const char *name;
    uint32_t byte_size;
    uint32_t encoding;
    uint32_t base_idx;       /* target type index for PTR/ARRAY, or UINT32_MAX for void */
    uint32_t member_start;
    uint32_t member_count;
    uint64_t array_len;
    const void *ast_key;
} ZeusObjDbgType;

typedef enum ZeusDbgLocKind {
    ZEUS_DBG_LOC_NONE = 0,
    ZEUS_DBG_LOC_FBREG = 1,      /* DW_OP_fbreg + loc_offset */
    ZEUS_DBG_LOC_REG = 2,        /* DW_OP_regN / DW_OP_regx(dwarf_reg) */
    ZEUS_DBG_LOC_CONST_S = 3,    /* DW_OP_consts + DW_OP_stack_value */
    ZEUS_DBG_LOC_CONST_U = 4,    /* DW_OP_constu + DW_OP_stack_value */
    ZEUS_DBG_LOC_WASM_LOCAL = 5  /* DW_OP_WASM_location(0x00, dwarf_reg) + DW_OP_stack_value */
} ZeusDbgLocKind;

typedef struct ZeusObjDbgVar {
    const char *name;
    uint32_t type_idx;
    uint32_t decl_line;
    bool is_param;
    ZeusDbgLocKind loc_kind;
    uint32_t dwarf_reg;
    int32_t loc_offset;
    uint64_t const_val;
} ZeusObjDbgVar;

typedef struct ZeusObjFuncInfo {
    uint32_t sym_idx;
    uint32_t code_off;
    uint32_t code_size;
    uint32_t frame_size;
    uint32_t cfa_off;
    uint32_t prolog_size;
    uint32_t src_line;
    bool has_fp;
    bool is_fast_frame;
    bool win_va_home;
    uint32_t ret_type_idx;
    uint32_t var_start;
    uint32_t var_count;
    uint32_t fb_dwarf_reg;
    bool fb_is_breg;
    int32_t fb_offset;
} ZeusObjFuncInfo;

typedef struct ZeusObjLineEntry {
    uint32_t code_off;
    uint32_t line;
} ZeusObjLineEntry;

typedef struct ZeusObjInitEntry {
    uint32_t sym_idx;
    uint32_t priority;
    bool is_dtor;
} ZeusObjInitEntry;

typedef struct ZeusObjImage {
    const ZeusTarget *target;
    ZeusBuf text;
    ZeusBuf rodata;
    ZeusBuf data;
    uint64_t bss_size;
    uint32_t rodata_align;
    uint32_t data_align;
    uint32_t bss_align;
    ZeusBuf tdata;
    uint64_t tbss_size;
    uint32_t tls_align;
    ZeusBuf lto_ir; /* Optional embedded ZIR1 ThinLTO SSA IR payload (-flto) */

    ZeusObjSym *syms;
    uint32_t sym_count;
    uint32_t sym_cap;
    uint32_t *sym_hash;     /* Open-addressed hash table storing sym_idx + 1 (0 = empty) */
    uint32_t sym_hash_cap;  /* Always power of two */

    ZeusObjReloc *relocs;
    uint32_t reloc_count;
    uint32_t reloc_cap;

    ZeusObjFuncInfo *funcs;
    uint32_t func_count;
    uint32_t func_cap;

    ZeusObjLineEntry *lines;
    uint32_t line_count;
    uint32_t line_cap;

    ZeusObjInitEntry *inits;
    uint32_t init_count;
    uint32_t init_cap;

    ZeusObjDbgType *dbg_types;
    uint32_t dbg_type_count;
    uint32_t dbg_type_cap;
    uint32_t *dbg_type_hash;
    uint32_t dbg_type_hash_cap;

    ZeusObjDbgMember *dbg_members;
    uint32_t dbg_member_count;
    uint32_t dbg_member_cap;

    ZeusObjDbgVar *dbg_vars;
    uint32_t dbg_var_count;
    uint32_t dbg_var_cap;

    const char *debug_filename;
    uint32_t target_features;
    bool emit_debug_info;
    bool verify_ir;
} ZeusObjImage;

void zeus_obj_init(ZeusObjImage *obj, const ZeusTarget *target);
void zeus_obj_reserve_syms(ZeusObjImage *obj, uint32_t expected_syms);
void zeus_obj_free(ZeusObjImage *obj);

uint32_t zeus_obj_intern_sym(ZeusObjImage *obj, ZeusStr name);
uint32_t zeus_obj_get_tls_index_sym(ZeusObjImage *obj);
uint32_t zeus_obj_get_tls_get_addr_sym(ZeusObjImage *obj);
uint32_t zeus_obj_find_sym(const ZeusObjImage *obj, ZeusStr name);
uint32_t zeus_obj_define_sym(ZeusObjImage *obj, ZeusStr name, ZeusSectionKind sec,
                            uint64_t offset, bool is_global);
bool zeus_obj_add_reloc(ZeusObjImage *obj, ZeusSectionKind sec, uint64_t offset,
                       uint32_t sym_idx, ZeusRelocKind kind, int64_t addend);
bool zeus_obj_add_func_info(ZeusObjImage *obj, const ZeusObjFuncInfo *fi);
bool zeus_obj_add_line(ZeusObjImage *obj, uint32_t code_off, uint32_t line);
bool zeus_obj_add_init(ZeusObjImage *obj, uint32_t sym_idx, uint32_t priority, bool is_dtor);
uint32_t zeus_obj_add_dbg_type(ZeusObjImage *obj, const ZeusObjDbgType *dt);
bool zeus_obj_add_dbg_member(ZeusObjImage *obj, const ZeusObjDbgMember *dm);
bool zeus_obj_add_dbg_var(ZeusObjImage *obj, const ZeusObjDbgVar *dv);

void zeus_obj_dump(const ZeusObjImage *obj, FILE *out);

#endif /* ZEUS_OBJ_H */
