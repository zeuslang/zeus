#ifndef ZEUS_BACKEND_X86_64_INTERNAL_H
#define ZEUS_BACKEND_X86_64_INTERNAL_H

#include "backend/x86_64/x86_64_codegen.h"
#include "backend/x86_64/x86_64_enc.h"
#include "backend/regalloc.h"
#include "core/zeus_core.h"
#include "emit/dwarf.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Shared Types, ABI Tables, & Inline Helpers for x86_64 Backend Modules
 * ========================================================================= */

extern const uint32_t zeus_x64_sysv_gp_args[6];
extern const uint32_t zeus_x64_win64_gp_args[4];

typedef enum X64ArgKind {
    X64_ARG_GP = 0,
    X64_ARG_FP,
    X64_ARG_SYSV_STRUCT, /* 1 or 2 eightbytes, each in GP or XMM */
    X64_ARG_STACK_SCALAR,
    X64_ARG_STACK_MEM,   /* aggregate copied directly onto caller stack */
    X64_ARG_WIN_PTR      /* Win64 >8B struct passed by hidden pointer */
} X64ArgKind;

typedef struct X64ArgLoc {
    X64ArgKind kind;
    uint32_t reg[2];      /* GP or XMM register index per eightbyte */
    uint8_t eb_cls[2];    /* 1=GP, 2=XMM (for X64_ARG_SYSV_STRUCT) */
    uint32_t eb_cnt;
    uint32_t stack_off;
    uint32_t size;
    bool is_f64;
    bool win_dup_gp;      /* Win64 variadic FP arg mirrored in GP reg */
    uint32_t win_gp_reg;
} X64ArgLoc;

typedef enum X64BfixKind {
    X64_BFIX_REL32 = 0,
    X64_BFIX_JTABLE32,
    X64_BFIX_LEA_JTAB
} X64BfixKind;

typedef struct X64BranchFix {
    size_t disp_off;
    size_t base_off;
    uint32_t target_bb;
    uint8_t kind;
} X64BranchFix;

typedef struct X64SibSlot {
    uint32_t base_id;
    uint32_t idx_id;
    int32_t disp;
    uint8_t scale_shift;
    uint8_t is_rbp_alloca;
} X64SibSlot;

typedef struct X64SibMatch {
    uint32_t base_id;
    uint32_t idx_id;
    int32_t disp;
    uint8_t scale_shift;
    bool is_rbp_alloca;
    uint32_t fused[5];
    uint32_t fused_cnt;
} X64SibMatch;

typedef struct X64FnGen {
    const ZeusIrFunc *fn;
    const ZeusTarget *target;
    ZeusOptLevel opt_level;
    uint16_t inline_math_mask;
    ZeusObjImage *obj;

    int8_t *val_reg;       /* >=0 allocated GP reg, -1 spilled/XMM */
    int8_t *val_xmm;       /* >=0 allocated XMM reg, -1 spilled/GP */
    uint32_t *use_cnt;     /* exact SSA use count (for cmp+br fusion) */
    uint8_t *skip_inst;    /* 1 if instruction folded into consumer */
    X64SibSlot *sib_slots; /* optional multi-use SIB info (indexed by inst id when skip_inst==8) */
    int32_t *val_off;      /* positive offset below RBP: [RBP - val_off[id]] */
    int32_t *alloca_off;   /* positive offset below RBP: [RBP - alloca_off[id]] */
    int32_t sret_off;      /* [RBP - sret_off] stores incoming hidden sret ptr */
    int32_t va_save_off;   /* [RBP - va_save_off] = start of 176B SysV reg save area */
    int32_t scratch16_off; /* [RBP - scratch16_off] = 16B struct scratch */
    uint32_t va_fixed_ngp;
    uint32_t va_fixed_nfp;
    uint32_t va_caller_stk;
    uint32_t va_win_fixed_stk;
    uint32_t frame_size;   /* total bytes subtracted from RSP after callee-save pushes */
    uint32_t out_arg_size; /* aligned outgoing stack arg area reserved below dynamic allocas */
    bool is_frameless;     /* true when leaf function needs zero frame / zero callee-saves */
    bool is_win;
    bool has_sret;
    bool has_setjmp;
    bool has_allocas;
    bool uses_ymm256;      /* true if function uses 256-bit YMM ops (emit vzeroupper at call/ret) */

    /* Entry-block early-return shrink-wrapping (-O2) */
    uint32_t shrink_fast_bb;
    uint32_t shrink_slow_bb;
    uint32_t shrink_prolog_bb;
    uint32_t shrink_fast_stub_bb;
    uint32_t shrink_deferred_mask;
    const X64ArgLoc *shrink_param_locs;
    bool in_shrink_pre;

    /* Switch-dispatch tail duplication with shared jump table (-O2) */
    uint32_t sw_dup_hdr;
    uint32_t sw_dup_mid;
    uint32_t sw_dup_slow;
    uint32_t sw_dup_bb;
    size_t sw_dup_jtab_off;
    size_t fn_start_off;
    bool in_sw_dup;

    uint32_t saved_regs[7];
    uint32_t saved_cnt;

    size_t *bb_off;
    X64BranchFix *fixes;
    size_t fix_cnt;
    size_t fix_cap;
} X64FnGen;

/* Tiny inline helpers shared across all x86_64 codegen modules */

static inline uint32_t align_u32(uint32_t v, uint32_t al) {
    if (al <= 1u) { return v; }
    uint32_t m = al - 1u;
    return (v + m) & ~m;
}

static inline uint32_t ir_type_bytes(ZeusIrType ty) {
    switch (ty) {
        case IR_I8:  return 1u;
        case IR_I16: return 2u;
        case IR_I32:
        case IR_F32: return 4u;
        case IR_I64:
        case IR_F64:
        case IR_PTR: return 8u;
        default:     return 0u;
    }
}

static inline bool ir_type_is_64(ZeusIrType ty) {
    return ty == IR_I64 || ty == IR_PTR || ty == IR_F64;
}

static inline int8_t eff_val_reg(const X64FnGen *g, uint32_t id) {
    if (g->in_shrink_pre && id < g->fn->inst_count && g->fn->insts[id].op == IR_ARG) {
        uint32_t idx = (uint32_t)g->fn->insts[id].imm_u64;
        if (idx < 32u && (g->shrink_deferred_mask & (1u << idx)) != 0u &&
            g->shrink_param_locs != NULL && g->shrink_param_locs[idx].kind == X64_ARG_GP) {
            return (int8_t)g->shrink_param_locs[idx].reg[0];
        }
    }
    return g->val_reg[id];
}

static inline int8_t eff_val_xmm(const X64FnGen *g, uint32_t id) {
    if (g->in_shrink_pre && id < g->fn->inst_count && g->fn->insts[id].op == IR_ARG) {
        uint32_t idx = (uint32_t)g->fn->insts[id].imm_u64;
        if (idx < 32u && (g->shrink_deferred_mask & (1u << idx)) != 0u &&
            g->shrink_param_locs != NULL && g->shrink_param_locs[idx].kind == X64_ARG_FP) {
            return (int8_t)g->shrink_param_locs[idx].reg[0];
        }
    }
    return g->val_xmm[id];
}

static inline X64Cond invert_cc(X64Cond cc) {
    return (X64Cond)((unsigned)cc ^ 1u);
}

static inline ZeusIrCmp swap_icmp_op(ZeusIrCmp c) {
    switch (c) {
        case IR_CMP_SLT: return IR_CMP_SGT;
        case IR_CMP_SGT: return IR_CMP_SLT;
        case IR_CMP_SLE: return IR_CMP_SGE;
        case IR_CMP_SGE: return IR_CMP_SLE;
        case IR_CMP_ULT: return IR_CMP_UGT;
        case IR_CMP_UGT: return IR_CMP_ULT;
        case IR_CMP_ULE: return IR_CMP_UGE;
        case IR_CMP_UGE: return IR_CMP_ULE;
        default:         return c;
    }
}

static inline X64Cond map_icmp_cc(ZeusIrCmp cmp) {
    switch (cmp) {
        case IR_CMP_EQ:  return X64_CC_E;
        case IR_CMP_NE:  return X64_CC_NE;
        case IR_CMP_SLT: return X64_CC_L;
        case IR_CMP_SLE: return X64_CC_LE;
        case IR_CMP_SGT: return X64_CC_G;
        case IR_CMP_SGE: return X64_CC_GE;
        case IR_CMP_ULT: return X64_CC_B;
        case IR_CMP_ULE: return X64_CC_BE;
        case IR_CMP_UGT: return X64_CC_A;
        case IR_CMP_UGE: return X64_CC_AE;
    }
    return X64_CC_E;
}

/* x86_64_abi.c */
uint32_t zeus_x64_compute_arg_locs(const ZeusTarget *target, bool has_sret,
                                   const ZeusAbiType *abis, uint32_t arg_count,
                                   bool is_variadic, uint32_t fixed_count,
                                   X64ArgLoc *out_locs, uint32_t *out_ngp, uint32_t *out_nfp);
bool zeus_x64_load_val_gp(const X64FnGen *g, uint32_t id, uint32_t reg);
bool zeus_x64_store_val_gp(const X64FnGen *g, uint32_t id, uint32_t reg);
bool zeus_x64_load_val_fp(const X64FnGen *g, uint32_t id, bool is_f64, uint32_t xmm);
bool zeus_x64_store_val_fp(const X64FnGen *g, uint32_t id, bool is_f64, uint32_t xmm);
bool zeus_x64_load_val_vec(const X64FnGen *g, uint32_t id, uint32_t xmm);
bool zeus_x64_store_val_vec(const X64FnGen *g, uint32_t id, uint32_t xmm);
bool zeus_x64_vec_src(const X64FnGen *g, uint32_t id, uint32_t scratch, uint32_t *out_xmm);
bool zeus_x64_gp_src(const X64FnGen *g, uint32_t id, uint32_t scratch, uint32_t *out_reg);
bool zeus_x64_fp_src(const X64FnGen *g, uint32_t id, bool is_f64, uint32_t scratch,
                     uint32_t *out_xmm);
bool zeus_x64_emit_memcpy_inline(ZeusBuf *b, uint32_t dst_reg, uint32_t src_reg, uint32_t nbytes);
bool zeus_x64_emit_extend_narrow(ZeusBuf *b, ZeusIrType ty, bool is_signed, uint32_t reg);
bool zeus_x64_has_phi_moves(const X64FnGen *g, uint32_t pred_bb, uint32_t succ_bb);
bool zeus_x64_emit_phi_moves(const X64FnGen *g, uint32_t pred_bb, uint32_t succ_bb);
bool zeus_x64_emit_prologue_body(const X64FnGen *g);
bool zeus_x64_emit_epilogue_no_ret(const X64FnGen *g);
bool zeus_x64_emit_epilogue(const X64FnGen *g);
bool zeus_x64_emit_inst_va_call(X64FnGen *g, uint32_t cur);

/* x86_64_peep.c */
bool zeus_x64_val_already_zext64(const ZeusIrFunc *fn, uint32_t id, ZeusIrType src_ty,
                                 uint32_t vis[6], uint32_t vis_cnt);
bool zeus_x64_is_remat_inttoptr_const(const ZeusIrFunc *fn, uint32_t id, uint64_t *out_val);
bool zeus_x64_is_imm32_val(const ZeusIrFunc *fn, uint32_t id, bool is64, int32_t *out_imm);
bool zeus_x64_is_spilled_gp(const X64FnGen *g, uint32_t id);
bool zeus_x64_const_fits_store_imm(const ZeusIrFunc *fn, uint32_t id, uint32_t bytes,
                                   int32_t *out_imm);
bool zeus_x64_is_fused_cmp(const X64FnGen *g, uint32_t cmp_id, uint32_t br_id);
bool zeus_x64_match_mem_addr(const X64FnGen *g, uint32_t mem_id, uint32_t ptr_id,
                             uint32_t *out_base_id, int32_t *out_disp,
                             bool *out_is_rbp_alloca);
bool zeus_x64_match_sib_addr(const X64FnGen *g, uint32_t mem_id, uint32_t ptr_id,
                             X64SibMatch *out);
bool zeus_x64_match_lea_sib_add(const X64FnGen *g, uint32_t add_id,
                                uint32_t *out_base, uint32_t *out_idx,
                                uint8_t *out_scale, int32_t *out_disp,
                                uint32_t out_fused[2], uint32_t *out_fcnt);
bool zeus_x64_reg_is_callee_saved(int8_t r, bool is_fp, bool is_win);
bool zeus_x64_bb_starts_with_phi(const ZeusIrFunc *fn, uint32_t bb);
bool zeus_x64_block_is_frameless_safe(const X64FnGen *g, uint32_t bb,
                                      uint32_t deferred_arg_mask,
                                      uint32_t def_gp_mask, uint32_t def_fp_mask,
                                      bool is_ret_bb);
bool zeus_x64_premark_fusions(X64FnGen *g, bool has_ra);

/* x86_64_isel.c */
bool zeus_x64_emit_inst_const_mem(X64FnGen *g, uint32_t cur);
bool zeus_x64_emit_inst_int_alu(X64FnGen *g, uint32_t cur);
bool zeus_x64_emit_inst_cmp_conv(X64FnGen *g, uint32_t cur);
bool zeus_x64_emit_inst_atomic_sel(X64FnGen *g, uint32_t cur);

/* x86_64_simd.c */
bool zeus_x64_emit_inst_simd(X64FnGen *g, uint32_t cur);
bool zeus_x64_emit_inst_fp(X64FnGen *g, uint32_t cur);

/* x86_64_branch.c */
bool zeus_x64_add_bfix_ex(X64FnGen *g, size_t disp_off, size_t base_off,
                          uint32_t target_bb, X64BfixKind kind);
bool zeus_x64_add_bfix(X64FnGen *g, size_t disp_off, uint32_t target_bb);
uint32_t zeus_x64_thread_jmp_target(const X64FnGen *g, uint32_t pred_bb, uint32_t tgt,
                                    bool has_phi);
bool zeus_x64_emit_inst_term(X64FnGen *g, uint32_t cur, uint32_t bi,
                             uint32_t emit_b[3], uint32_t *emit_n, uint32_t ei,
                             uint32_t outer_next);
bool zeus_x64_emit_inst_full(X64FnGen *g, uint32_t cur, uint32_t bi,
                             uint32_t emit_b[3], uint32_t *emit_n, uint32_t ei,
                             uint32_t outer_next);

#endif /* ZEUS_BACKEND_X86_64_INTERNAL_H */
