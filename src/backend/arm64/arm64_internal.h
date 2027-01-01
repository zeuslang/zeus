#ifndef ZEUS_ARM64_INTERNAL_H
#define ZEUS_ARM64_INTERNAL_H

#include "backend/arm64/arm64_codegen.h"
#include "backend/arm64/arm64_enc.h"
#include "backend/regalloc.h"
#include "core/zeus_core.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef enum BranchFixKind {
    BFIX_B = 0,
    BFIX_CBZ32,
    BFIX_CBNZ32,
    BFIX_CBZ64,
    BFIX_CBNZ64,
    BFIX_BCOND,
    BFIX_TBZ,
    BFIX_TBNZ,
    BFIX_JTABLE32,
    BFIX_ADR_JTAB
} BranchFixKind;

typedef struct BranchFix {
    size_t code_offset;
    size_t base_offset;
    uint32_t target_bb;
    BranchFixKind kind;
    uint32_t reg;
    uint32_t bit;
    Arm64Cond cond;
} BranchFix;

typedef enum ArgPassKind {
    ARG_GP_REG = 0,
    ARG_FP_REG,
    ARG_STACK_SCALAR,
    ARG_STACK_MEM,
    ARG_GP_PTR,
    ARG_STACK_PTR
} ArgPassKind;

typedef struct ArgLoc {
    ArgPassKind kind;
    uint32_t reg_idx;
    uint32_t reg_count;
    uint32_t stack_off;
    uint32_t size;
    bool is_f64;
    bool is_f128;
} ArgLoc;

typedef struct Arm64CgPool {
    uint32_t *val_off;
    uint32_t *alloca_off;
    int8_t *alloca_reg;
    uint32_t alloca_reg_limit;
    const uint32_t *alias;
    uint32_t *use_count;
    uint8_t *skip_inst;
    uint32_t inst_cap;

    size_t *bb_offsets;
    uint32_t bb_cap;

    BranchFix *fixes;
    size_t fix_cap;

    ArgLoc *param_locs;
    uint32_t param_cap;
    uint16_t inline_math_mask;

    ZeusArena ra_arena;
} Arm64CgPool;

typedef struct Arm64FnGen {
    const ZeusIrFunc *fn;
    const ZeusTarget *target;
    ZeusOptLevel opt_level;
    ZeusObjImage *obj;
    ZeusRegAlloc ra;
    bool use_regalloc;
    bool is_frameless;
    bool omit_fp_lr;
    bool fast_frame;
    bool win_va_home;
    bool has_live_allocas;
    bool has_setjmp;
    uint16_t inline_math_mask;
    uint32_t shrink_fast_bb;
    uint32_t shrink_slow_bb;
    uint32_t shrink_prolog_bb;
    uint32_t shrink_fast_stub_bb;
    uint32_t shrink_last_pre_bb;
    uint32_t shrink_pre_bbs[4];
    uint32_t shrink_pre_cnt;
    uint32_t shrink_deferred_mask;
    const ArgLoc *shrink_param_locs;
    bool in_shrink_pre;

    /* Switch-dispatch loop tail duplication (shared single jump table) */
    uint32_t sw_dup_hdr;
    uint32_t sw_dup_mid;
    uint32_t sw_dup_slow;
    uint32_t sw_dup_bb;
    size_t sw_dup_jtab_off;
    size_t fn_start_off;
    bool in_sw_dup;
    uint32_t *emit_order;
    uint32_t *bb_pos;

    uint32_t *val_off;
    uint32_t *alloca_off;
    int8_t *alloca_reg;
    uint32_t alloca_reg_limit;
    const uint32_t *alias;
    uint32_t *use_count;
    uint8_t *skip_inst;
    uint8_t *ret_const_valid;
    uint64_t *ret_const_lo;
    uint64_t *ret_const_hi;
    uint32_t scratch16_off;
    uint32_t sret_off;
    uint32_t sret_inst_id;
    uint32_t save_area_off;
    uint32_t va_start_caller_off;
    uint32_t va_gr_base_off;
    uint32_t va_vr_base_off;
    uint32_t va_fixed_ngr;
    uint32_t va_fixed_nvr;
    uint32_t frame_size;
    uint32_t out_arg_size;
    uint32_t fp_base; /* ARM64_SP normally, or 28 (x28) when fn->has_dyn_alloca */

    uint8_t saved_gp[10];
    uint32_t saved_gp_cnt;
    uint8_t saved_fp[8];
    uint32_t saved_fp_cnt;

    size_t *bb_offsets;
    size_t last_label_off;
    bool ft_cmp_valid;
    uint32_t ft_cmp_next_bb;
    uint32_t ft_cmp_word;
    size_t ft_cmp_end_off;
    uint32_t last_emitted_cmp_word;
    BranchFix *fixes;
    size_t fix_count;
    size_t fix_cap;
} Arm64FnGen;

static inline bool emit32(ZeusObjImage *obj, uint32_t word) {
    ZeusBuf *b = &obj->text;
    if (b->len + 4u <= b->cap) {
        zeus_write_le32(b->data + b->len, word);
        b->len += 4u;
        return true;
    }
    return zeus_buf_push_le32(b, word);
}


static inline uint32_t align_u32(uint32_t val, uint32_t align) {
    if (align <= 1u) { return val; }
    uint32_t mask = align - 1u;
    return (val + mask) & ~mask;
}

static inline uint32_t ir_type_bytes(ZeusIrType ty) {
    switch (ty) {
        case IR_I8: return 1u;
        case IR_I16: return 2u;
        case IR_I32:
        case IR_F32: return 4u;
        case IR_I64:
        case IR_F64:
        case IR_PTR: return 8u;
        default: return 0u;
    }
}

static inline bool ir_type_is_64(ZeusIrType ty) {
    return ty == IR_I64 || ty == IR_PTR || ty == IR_F64;
}

typedef struct BaseImmAddrMatch {
    bool is_sp;
    bool is_unscaled; /* true => use LDUR/STUR with simm9 in [-256, 255] */
    uint32_t base_id;
    uint32_t imm;
    int32_t simm9;
    uint32_t fused[3];
    uint32_t fused_cnt;
} BaseImmAddrMatch;

typedef struct IndexedAddrMatch {
    uint32_t base_id;
    uint32_t idx_id;
    uint32_t option; /* 3 = LSL (64-bit idx), 6 = SXTW (32-bit signed idx) */
    bool scale;
    uint32_t fused[5];
    uint32_t fused_cnt;
} IndexedAddrMatch;

/* Match a contiguous suffix right before mem_id:
 *   [sext(idx32) ->] [shl(..., log2(bytes)) ->] [ptrtoint(base) ->] add(base, off) -> inttoptr -> mem_id
 * Requiring strict adjacency (modulo zero-emission 1-inst constants) guarantees zero intervening
 * instructions can clobber base/idx regs! */

bool zeus_a64_fast_regalloc_o0(const ZeusIrFunc *fn, const ZeusTarget *target,
                              ZeusArena *ar, uint32_t *use_count, uint8_t *skip_inst,
                              uint32_t *val_off, ZeusRegAlloc *out, int8_t **out_alloca_reg,
                              uint32_t *out_alloca_reg_limit,
                              const uint32_t **out_alias, uint32_t *out_spill_bytes,
                              bool *out_has_calls, bool *out_uses_va,
                              bool *out_needs_scratch16, uint32_t *out_max_out_stack);


/* Prototypes required by inline helpers */
uint32_t zeus_a64_arm64_noop_alias(const ZeusIrFunc *fn, uint32_t v);
bool zeus_a64_emit_load_val(Arm64FnGen *g, uint32_t val_id, uint32_t reg);
bool zeus_a64_emit_load_val_fp(Arm64FnGen *g, uint32_t val_id, bool is_f64, uint32_t vreg);
bool zeus_a64_emit_load_val_vec(Arm64FnGen *g, uint32_t val_id, uint32_t vreg);
bool zeus_a64_emit_store_base(ZeusObjImage *obj, uint32_t bytes, uint32_t rt, uint32_t base, uint32_t off);
bool zeus_a64_emit_store_sp64(ZeusObjImage *obj, uint32_t rt, uint32_t sp_off);
bool zeus_a64_phi_moves_are_noop(const Arm64FnGen *g, uint32_t from_bb, uint32_t to_bb);

static inline uint32_t resolve_alias(const Arm64FnGen *g, uint32_t v) {
    if (g->alias != NULL && v < g->fn->inst_count) { return g->alias[v]; }
    return g->use_regalloc ? zeus_a64_arm64_noop_alias(g->fn, v) : v;
}

static inline int8_t val_reg_resolved(const Arm64FnGen *g, uint32_t val_id) {
    if (g->in_shrink_pre && val_id < g->fn->inst_count &&
        g->fn->insts[val_id].op == IR_ARG && g->shrink_param_locs != NULL) {
        const ZeusIrInst *ai = &g->fn->insts[val_id];
        uint32_t idx = (uint32_t)ai->imm_u64;
        if (idx < g->fn->param_count) {
            const ArgLoc *al = &g->shrink_param_locs[idx];
            bool fp = (al->kind == ARG_FP_REG);
            uint32_t woff = (g->fn->param_abis[idx].kind == ABI_STRUCT_REGS &&
                             ai->a == ZEUS_IR_NONE)
                                ? ai->b
                                : 0u;
            uint32_t phys_in = al->reg_idx + woff;
            uint32_t dbit = fp ? (8u + phys_in) : phys_in;
            if (dbit < 32u && (g->shrink_deferred_mask & (1u << dbit)) != 0u) {
                return (int8_t)phys_in;
            }
        }
    }
    if (!g->use_regalloc || val_id >= g->ra.inst_count) {
        return -1;
    }
    return g->ra.reg[val_id];
}

static inline int8_t val_reg(const Arm64FnGen *g, uint32_t val_id) {
    return val_reg_resolved(g, resolve_alias(g, val_id));
}

static inline bool is_remat_const(const Arm64FnGen *g, uint32_t val_id) {
    val_id = resolve_alias(g, val_id);
    if (!g->use_regalloc || val_id >= g->fn->inst_count) { return false; }
    const ZeusIrInst *ins = &g->fn->insts[val_id];
    ZeusIrOp op = (ZeusIrOp)ins->op;
    return (op == IR_CONST_I || op == IR_CONST_F ||
            op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR) &&
           val_reg_resolved(g, val_id) < 0;
}

static inline bool get_gp_operand(Arm64FnGen *g, uint32_t val_id, uint32_t scratch, uint32_t *out_reg) {
    val_id = resolve_alias(g, val_id);
    int8_t r = val_reg_resolved(g, val_id);
    if (r >= 0 && !zeus_ir_type_is_float(g->fn->insts[val_id].type)) {
        *out_reg = (uint32_t)r;
        return true;
    }
    if (!zeus_a64_emit_load_val(g, val_id, scratch)) {
        return false;
    }
    *out_reg = scratch;
    return true;
}

static inline uint32_t get_gp_dst(const Arm64FnGen *g, uint32_t inst_id, uint32_t fallback) {
    int8_t r = val_reg(g, inst_id);
    return (r >= 0) ? (uint32_t)r : fallback;
}

static inline bool emit_store_val(Arm64FnGen *g, uint32_t val_id, uint32_t reg) {
    ZEUS_ASSERT(val_id < g->fn->inst_count);
    const ZeusIrInst *ins = &g->fn->insts[val_id];
    int8_t r = val_reg(g, val_id);
    if (r >= 0) {
        if (zeus_ir_type_is_float(ins->type)) {
            return emit32(g->obj, arm64_fmov_gp_to_fp(ins->type == IR_F64, (uint32_t)r, reg));
        }
        if ((uint32_t)r != reg) {
            return emit32(g->obj, arm64_mov_reg(true, (uint32_t)r, reg));
        }
        return true;
    }
    return zeus_a64_emit_store_base(g->obj, 8u, reg, g->fp_base, g->val_off[val_id]);
}

static inline bool get_fp_operand(Arm64FnGen *g, uint32_t val_id, bool is_f64, uint32_t scratch_v,
                           uint32_t *out_vreg) {
    int8_t r = val_reg(g, val_id);
    if (r >= 0 && zeus_ir_type_is_float(g->fn->insts[val_id].type)) {
        *out_vreg = (uint32_t)r;
        return true;
    }
    if (!zeus_a64_emit_load_val_fp(g, val_id, is_f64, scratch_v)) {
        return false;
    }
    *out_vreg = scratch_v;
    return true;
}

static inline uint32_t get_fp_dst(const Arm64FnGen *g, uint32_t inst_id, uint32_t fallback_v) {
    int8_t r = val_reg(g, inst_id);
    return (r >= 0) ? (uint32_t)r : fallback_v;
}


static inline bool get_vec_operand(Arm64FnGen *g, uint32_t val_id, uint32_t scratch_v,
                            uint32_t *out_vreg) {
    int8_t r = val_reg(g, val_id);
    if (r >= 0) {
        *out_vreg = (uint32_t)r;
        return true;
    }
    if (!zeus_a64_emit_load_val_vec(g, val_id, scratch_v)) { return false; }
    *out_vreg = scratch_v;
    return true;
}


static inline bool spilled_same_slot(const Arm64FnGen *g, uint32_t a, uint32_t b) {
    a = resolve_alias(g, a);
    b = resolve_alias(g, b);
    if (a == b) { return true; }
    if (is_remat_const(g, a) || is_remat_const(g, b)) { return false; }
    if (g->fn->insts[a].op == IR_ALLOCA || g->fn->insts[b].op == IR_ALLOCA) { return false; }
    return g->val_off[a] != UINT32_MAX && g->val_off[a] == g->val_off[b];
}

static inline bool is_noop_trampoline_step(const Arm64FnGen *g, uint32_t bb, uint32_t *out_target) {
    if (!g->use_regalloc || bb == 0u || bb >= g->fn->block_count) { return false; }
    const ZeusIrFunc *fn = g->fn;
    uint32_t f = fn->blocks[bb].first_inst;
    uint32_t l = fn->blocks[bb].last_inst;
    if (f != ZEUS_IR_NONE && f == l && fn->insts[f].op == IR_JMP) {
        uint32_t tgt = fn->insts[f].a;
        if (tgt != bb && tgt < fn->block_count &&
            (g->opt_level == ZEUS_OPT_O0 || zeus_a64_phi_moves_are_noop(g, bb, tgt))) {
            if (out_target != NULL) { *out_target = tgt; }
            return true;
        }
    }
    return false;
}

static inline uint32_t resolve_bb_target(const Arm64FnGen *g, uint32_t bb) {
    if (g->opt_level == ZEUS_OPT_O0) { return bb; }
    uint32_t slow = bb;
    uint32_t fast = bb;
    for (;;) {
        uint32_t nxt = fast;
        if (!is_noop_trampoline_step(g, fast, &nxt)) { return fast; }
        fast = nxt;
        if (!is_noop_trampoline_step(g, fast, &nxt)) { return fast; }
        fast = nxt;
        (void)is_noop_trampoline_step(g, slow, &slow);
        if (slow == fast) {
            /* Cycle of pure trampoline blocks (e.g. empty while(1){}): do not bypass */
            return bb;
        }
    }
}

static inline bool is_noop_trampoline(const Arm64FnGen *g, uint32_t bb, uint32_t *out_target) {
    if (g->opt_level == ZEUS_OPT_O0) { return false; }
    uint32_t nxt = bb;
    if (!is_noop_trampoline_step(g, bb, &nxt)) { return false; }
    uint32_t final_tgt = resolve_bb_target(g, bb);
    if (final_tgt == bb) { return false; }
    if (out_target != NULL) { *out_target = final_tgt; }
    return true;
}

/* ---------- Use-Count Analysis (for fused compare+branch) ---------- */


/* Cross-module ARM64 backend helpers */
bool zeus_a64_add_branch_fix_bit(Arm64FnGen *g, size_t code_offset, uint32_t target_bb, BranchFixKind kind, uint32_t reg, uint32_t bit, Arm64Cond cond);
bool zeus_a64_add_branch_fix(Arm64FnGen *g, size_t code_offset, uint32_t target_bb, BranchFixKind kind, uint32_t reg, Arm64Cond cond);
bool zeus_a64_match_indexed_addr(const ZeusIrFunc *fn, const uint32_t *uses, uint32_t cur_bb, uint32_t mem_id, uint32_t ptr_id, uint32_t bytes, IndexedAddrMatch *out);
bool zeus_a64_add_jtable_fix(Arm64FnGen *g, size_t entry_offset, size_t table_base, uint32_t target_bb);
uint32_t zeus_a64_arm64_cond_false_nzcv(Arm64Cond cond);
bool zeus_a64_arm64_val_is_zext(const ZeusIrFunc *fn, uint32_t id);
bool zeus_a64_bb_starts_with_phi(const ZeusIrFunc *fn, uint32_t bb);
bool zeus_a64_block_is_frameless_safe(const Arm64FnGen *g, uint32_t bb, uint32_t deferred_arg_mask, uint32_t deferred_gp_mask, uint32_t deferred_fp_mask, bool require_ret);
bool zeus_a64_can_fold_imm12(const ZeusIrFunc *fn, uint32_t val_id, uint32_t *out_imm);
bool zeus_a64_can_fold_neg_imm12(const ZeusIrFunc *fn, uint32_t val_id, bool op64, uint32_t *out_imm);
bool zeus_a64_cg_pool_ensure(Arm64CgPool *p, uint32_t ninst, uint32_t nbb, uint32_t nparam);
void zeus_a64_cg_pool_free(Arm64CgPool *p);
uint32_t zeus_a64_compute_arg_locs(const ZeusTarget *target, const ZeusAbiType *abis, uint32_t arg_count, bool is_variadic, uint32_t fixed_count, ArgLoc *out_locs);
uint32_t zeus_a64_compute_arg_locs_ex(const ZeusTarget *target, const ZeusAbiType *abis, uint32_t arg_count, bool is_variadic, uint32_t fixed_count, ArgLoc *out_locs, uint32_t *out_ngr, uint32_t *out_nsr);
void zeus_a64_compute_use_counts(const ZeusIrFunc *fn, uint32_t *uses);
bool zeus_a64_emit_blocks_o0(Arm64FnGen *g, uint32_t shared_epilogue_bb);
bool zeus_a64_emit_epilogue_only(Arm64FnGen *g);
bool zeus_a64_emit_icmp_flags(Arm64FnGen *g, const ZeusIrInst *cmp_ins, Arm64Cond *out_cond);
bool zeus_a64_emit_load_base(ZeusObjImage *obj, uint32_t bytes, uint32_t rt, uint32_t base, uint32_t off);
bool zeus_a64_emit_load_sp64(ZeusObjImage *obj, uint32_t rt, uint32_t sp_off);
bool zeus_a64_emit_memcpy_regs(ZeusObjImage *obj, uint32_t dst_reg, uint32_t src_reg, uint32_t size);
bool zeus_a64_emit_phi_moves(Arm64FnGen *g, uint32_t from_bb, uint32_t to_bb);
bool zeus_a64_emit_prologue_body(Arm64FnGen *g, bool needs_sret);
bool zeus_a64_emit_reg_add_imm(ZeusObjImage *obj, uint32_t rd, uint32_t rn, uint32_t off, bool is_sub);
bool zeus_a64_emit_store_val_fp(Arm64FnGen *g, uint32_t val_id, bool is_f64, uint32_t vreg);
bool zeus_a64_emit_store_val_vec(Arm64FnGen *g, uint32_t val_id, uint32_t vreg);
bool zeus_a64_emit_udiv_const(Arm64FnGen *g, bool sf64, uint32_t rd, uint32_t r_lhs, uint64_t d);
bool zeus_a64_extract_mem64_base_off(const Arm64FnGen *g, uint32_t bb, uint32_t mem_id, uint32_t ptr_id, uint32_t bytes, bool *out_is_sp, uint32_t *out_base_id, uint32_t *out_imm);
bool zeus_a64_inst_directly_uses(const ZeusIrFunc *fn, uint32_t inst_id, uint32_t val);
bool zeus_a64_ir_val_is_narrow_uext(const ZeusIrFunc *fn, uint32_t id, ZeusIrType op_ty);
bool zeus_a64_is_tail_call_inst(const Arm64FnGen *g, uint32_t cur, uint32_t out_stack_bytes);
bool zeus_a64_is_x0_targetable_gp_op(ZeusIrOp op);
Arm64Cond zeus_a64_map_fcmp_cond(ZeusIrCmp cmp);
Arm64Cond zeus_a64_map_icmp_cond(ZeusIrCmp cmp);
bool zeus_a64_match_base_imm_addr(const Arm64FnGen *g, uint32_t cur_bb, uint32_t mem_id, uint32_t ptr_id, uint32_t bytes, BaseImmAddrMatch *out);
const ZeusIrInst *zeus_a64_match_ccmp_mid_block(const Arm64FnGen *g, uint32_t m, const ZeusIrInst **out_br);
bool zeus_a64_match_ext_add_sub(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_sh_id, uint32_t *out_ext_id, uint32_t *out_rn, uint32_t *out_rm, bool *out_signed, uint32_t *out_shift);
bool zeus_a64_match_fmadd_fmsub(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_mul, uint32_t *out_ma, uint32_t *out_mb, uint32_t *out_acc);
bool zeus_a64_match_vmla(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_mul, uint32_t *out_ma, uint32_t *out_mb, uint32_t *out_acc);
bool zeus_a64_match_vsmlal(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_mul, uint32_t *out_ma, uint32_t *out_mb, uint32_t *out_acc);
bool zeus_a64_match_vsadalp(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_lp, uint32_t *out_src, uint32_t *out_acc);
bool zeus_a64_match_madd_sub(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_mul, uint32_t *out_ma, uint32_t *out_mb, uint32_t *out_acc);
bool zeus_a64_match_shifted_alu(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_sh_id, uint32_t *out_rn, uint32_t *out_rm, uint32_t *out_stype, uint32_t *out_shift);
bool zeus_a64_match_shifted_cmp(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_sh_id, uint32_t *out_rn, uint32_t *out_rm, uint32_t *out_stype, uint32_t *out_shift, bool *out_swapped);
bool zeus_a64_match_tbz_branch(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t br_id, uint32_t *out_val, uint32_t *out_bit, bool *out_nz, uint32_t *out_fused_id);
bool zeus_a64_match_tst_branch(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t br_id, uint8_t expect_and_skip, uint32_t *out_and_id, uint32_t *out_val_id, uint32_t *out_n, uint32_t *out_immr, uint32_t *out_imms, bool *out_sf64, bool *out_invert);
bool zeus_a64_match_tst_icmp(const ZeusIrFunc *fn, const uint32_t *uses, uint32_t cmp_id, uint32_t *out_and_id, uint32_t *out_val_id, uint32_t *out_n, uint32_t *out_immr, uint32_t *out_imms, bool *out_sf64);
bool zeus_a64_match_ubfx(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_lshr, uint32_t *out_src, uint32_t *out_lsb, uint32_t *out_width);
bool zeus_a64_match_widening_mul(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip, uint32_t mul_id, uint8_t expect_ext_skip, bool *out_signed, uint32_t *out_wa, uint32_t *out_wb, uint32_t *out_skip_a, uint32_t *out_skip_b);
bool zeus_a64_mem_bases_equal(const ZeusIrFunc *fn, uint32_t b1, uint32_t b2);
uint32_t zeus_a64_next_emitted_inst(const Arm64FnGen *g, uint32_t id);
bool zeus_a64_op_preserves_nzcv(ZeusIrOp op);
bool zeus_a64_reg_is_callee_saved_arm64(int8_t r, bool is_fp);
ZeusIrCmp zeus_a64_swap_ir_cmp(ZeusIrCmp cmp);
uint32_t zeus_a64_tbz_next_non_const(const ZeusIrFunc *fn, uint32_t id);
bool zeus_a64_try_emit_neon_sat_sub_u16_loop(Arm64FnGen *g, uint32_t b);
bool zeus_a64_emit_inst_va_call(Arm64FnGen *g, uint32_t b, uint32_t cur);
bool zeus_a64_emit_inst_copy_select(Arm64FnGen *g, uint32_t b, uint32_t cur);
bool zeus_a64_emit_inst_const_addr(Arm64FnGen *g, uint32_t cur);
bool zeus_a64_emit_inst_load(Arm64FnGen *g, uint32_t b, uint32_t cur);
bool zeus_a64_emit_inst_store(Arm64FnGen *g, uint32_t b, uint32_t cur);
bool zeus_a64_emit_inst_int_alu(Arm64FnGen *g, uint32_t b, uint32_t cur);
bool zeus_a64_emit_inst_fp_simd(Arm64FnGen *g, uint32_t b, uint32_t cur);
bool zeus_a64_emit_inst_cmp_conv(Arm64FnGen *g, uint32_t b, uint32_t cur, bool *out_ret_in_x0);
bool zeus_a64_emit_abi_extend_narrow(ZeusObjImage *obj, ZeusIrType ty, bool is_signed, uint32_t reg);
bool zeus_a64_emit_inst_full(Arm64FnGen *g, uint32_t b, uint32_t cur, uint32_t next_non_empty, uint32_t shared_epilogue_bb, uint8_t *ccmp_skip_bb, const uint32_t *bb_preds, bool *out_ret_in_x0);

#endif /* ZEUS_ARM64_INTERNAL_H */
