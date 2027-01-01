#ifndef ZEUS_OPT_INTERNAL_H
#define ZEUS_OPT_INTERNAL_H

#include "opt/opt.h"
#include "core/arena.h"
#include "core/zeus_core.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct CfgInfo {
    uint32_t nblocks;
    uint32_t *rpo;         /* rpo[0..rpo_count-1] = block ids in RPO */
    uint32_t *rpo_pos;     /* rpo_pos[bb] = position in RPO, or ZEUS_IR_NONE if unreachable */
    uint32_t rpo_count;

    uint32_t *pred_off;    /* CSR offsets into pred_data, length nblocks+1 */
    uint32_t *pred_data;

    uint32_t *idom;        /* Immediate dominator block id, or ZEUS_IR_NONE */
    uint32_t *dom_child;   /* First child in dominator tree */
    uint32_t *dom_sibling; /* Next sibling in dominator tree */
    uint32_t *dom_tin;     /* Euler-tour entry timestamp for O(1) dominance queries */
    uint32_t *dom_tout;    /* Euler-tour exit timestamp for O(1) dominance queries */
} CfgInfo;

static inline bool cfg_dominates(const CfgInfo *c, uint32_t dom, uint32_t node) {
    if (dom == node) { return true; }
    if (c->rpo_pos[dom] == ZEUS_IR_NONE || c->rpo_pos[node] == ZEUS_IR_NONE) {
        return false;
    }
    return c->dom_tin[dom] <= c->dom_tin[node] && c->dom_tout[node] <= c->dom_tout[dom];
}

static inline uint32_t resolve_rep(const uint32_t *rep, uint32_t v) {
    uint32_t guard = 0u;
    while (v != ZEUS_IR_NONE && rep[v] != ZEUS_IR_NONE && rep[v] != v && guard < 128u) {
        v = rep[v];
        guard++;
    }
    return v;
}

static inline void zeus_opt_rewrite_inst_operands(ZeusIrFunc *fn, ZeusIrInst *ins, const uint32_t *rep) {
    switch (ins->op) {
        case IR_NOP:
        case IR_CONST_I:
        case IR_CONST_F:
        case IR_SYM_ADDR:
        case IR_GLOBAL_ADDR:
        case IR_TLS_ADDR:
        case IR_ARG:
        case IR_ALLOCA:
        case IR_FRAME_ADDR:
        case IR_SRET_PTR:
        case IR_BLOCK_ADDR:
        case IR_JMP:
        case IR_UNREACHABLE:
        case IR_TRAP:
            break;
        case IR_BR:
        case IR_SWITCH:
        case IR_INDIRECT_BR: {
            uint32_t a = ins->a;
            if (a != ZEUS_IR_NONE && rep[a] != ZEUS_IR_NONE) { ins->a = resolve_rep(rep, a); }
            break;
        }
        case IR_RET: {
            uint32_t a = ins->a;
            if (a != ZEUS_IR_NONE && rep[a] != ZEUS_IR_NONE) { ins->a = resolve_rep(rep, a); }
            break;
        }
        case IR_PHI:
            for (uint32_t i = 0u; i < ins->arg_count; i += 2u) {
                uint32_t idx = ins->arg_start + i + 1u;
                uint32_t v = fn->arg_pool[idx];
                if (v != ZEUS_IR_NONE && rep[v] != ZEUS_IR_NONE) {
                    fn->arg_pool[idx] = resolve_rep(rep, v);
                }
            }
            break;
        case IR_CALL:
            if (ins->sym.ptr == NULL && ins->a != ZEUS_IR_NONE && rep[ins->a] != ZEUS_IR_NONE) {
                ins->a = resolve_rep(rep, ins->a);
            }
            if (ins->call_ret_ptr != ZEUS_IR_NONE && rep[ins->call_ret_ptr] != ZEUS_IR_NONE) {
                ins->call_ret_ptr = resolve_rep(rep, ins->call_ret_ptr);
            }
            for (uint32_t i = 0u; i < ins->arg_count; i++) {
                uint32_t idx = ins->arg_start + i;
                uint32_t v = fn->arg_pool[idx];
                if (v != ZEUS_IR_NONE && rep[v] != ZEUS_IR_NONE) {
                    fn->arg_pool[idx] = resolve_rep(rep, v);
                }
            }
            break;
        default: {
            uint32_t a = ins->a;
            if (a != ZEUS_IR_NONE && rep[a] != ZEUS_IR_NONE) { ins->a = resolve_rep(rep, a); }
            uint32_t b = ins->b;
            if (b != ZEUS_IR_NONE && rep[b] != ZEUS_IR_NONE) { ins->b = resolve_rep(rep, b); }
            uint32_t c = ins->c;
            if (c != ZEUS_IR_NONE && rep[c] != ZEUS_IR_NONE) { ins->c = resolve_rep(rep, c); }
            break;
        }
    }
}

/* opt_cfg.c */
bool zeus_opt_block_has_succ(const ZeusIrFunc *fn, uint32_t bb, uint32_t target);
void zeus_opt_cfg_build(const ZeusIrFunc *fn, ZeusArena *ar, CfgInfo *c);
void zeus_opt_apply_replacements(ZeusIrFunc *fn, const uint32_t *rep);
bool zeus_opt_target_has_phi(const ZeusIrFunc *fn, uint32_t bb);
bool zeus_opt_pass_cfg_simplify(ZeusIrFunc *fn, ZeusArena *ar);
void zeus_opt_check_always_traps(ZeusIrFunc *fn, const ZeusTarget *target,
                                 ZeusArena *ar, ZeusDiagList *diags);
bool zeus_opt_pass_if_convert(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar);
void zeus_opt_split_critical_edges(ZeusIrFunc *fn);
void zeus_opt_pass_reorder_blocks_rpo(ZeusIrFunc *fn, ZeusArena *ar);
void zeus_opt_pass_reorder_blocks_layout(ZeusIrFunc *fn, ZeusArena *ar);
void zeus_opt_compact_insts(ZeusIrFunc *fn, ZeusArena *ar);
bool zeus_opt_pass_tail_dup_ret(ZeusIrFunc *fn);
bool zeus_opt_pass_tail_merge(ZeusIrFunc *fn, ZeusArena *ar);
bool zeus_opt_pass_merge_cold_traps(ZeusIrFunc *fn, ZeusArena *ar, bool preserve_trap_info);
bool zeus_opt_pass_switch_to_lut(ZeusIrModule *mod, ZeusIrFunc *fn, ZeusArena *ar);

/* opt_thread.c */
bool zeus_opt_pass_jump_thread(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *initial_cfg);

/* opt_ssa.c */
typedef struct ZeusOptAliasInfo {
    uint32_t ninst;
    uint32_t *obj;                     /* underlying object (IR_ALLOCA/IR_ARG/global) or ZEUS_IR_NONE */
    uint8_t *alloca_no_escape;         /* 1 if IR_ALLOCA never escapes (no call/store-val/ret/phi/arith-mix) */
    uint8_t *alloca_is_arg_slot;       /* 1 if IR_ALLOCA backs a non-scalar IR_ARG aggregate param */
    uint8_t *alloca_ptr_arith_escape;  /* 1 if IR_ALLOCA escapes via non-offset arith/phi/select/atomic */
} ZeusOptAliasInfo;

void zeus_opt_alias_build(const ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *cfg,
                          ZeusOptAliasInfo *out);
bool zeus_opt_alias_disjoint(const ZeusOptAliasInfo *aa, const ZeusIrFunc *fn,
                             uint32_t b1, int64_t o1, int64_t s1,
                             uint32_t b2, int64_t o2, int64_t s2);
void zeus_opt_decompose_ptr_offset(const ZeusIrFunc *fn, uint32_t ptr, uint32_t *out_base, int64_t *out_off);
bool zeus_opt_load_slots_disjoint(const ZeusIrFunc *fn, const ZeusTarget *target,
                                 const ZeusOptAliasInfo *aa,
                                 uint32_t b1, int64_t o1, ZeusIrType t1,
                                 uint32_t b2, int64_t o2, ZeusIrType t2);
bool zeus_opt_pass_sret_nrvo(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar, const CfgInfo *cfg_in);
bool zeus_opt_pass_ro_indirect_params(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar, const CfgInfo *cfg_in);
bool zeus_opt_pass_ro_struct_regs_params(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar, const CfgInfo *cfg_in);
bool zeus_opt_pass_sroa(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar, const CfgInfo *cfg_in);
bool zeus_opt_pass_mem2reg(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar, const CfgInfo *cfg_in);
bool zeus_opt_pass_load_elim(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar, const CfgInfo *cfg_in);
bool zeus_opt_pass_local_dse(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *cfg_in);
bool zeus_opt_pass_dce(ZeusIrFunc *fn, ZeusArena *ar);

/* opt_constfold.c */
bool zeus_opt_is_gvn_eligible(ZeusIrOp op);
bool zeus_opt_is_safe_div_rem(const ZeusIrFunc *fn, const ZeusIrInst *ins);
bool zeus_opt_pass_const_fold_and_simplify(ZeusIrFunc *fn, ZeusArena *ar);
bool zeus_opt_pass_crc32_idiom(ZeusIrFunc *fn, const ZeusTarget *target, uint32_t target_features);
bool zeus_opt_pass_reassoc(ZeusIrFunc *fn, ZeusArena *ar);
bool zeus_opt_pass_gvn_cse(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *cfg_in);

/* opt_sink.c */
bool zeus_opt_pass_sink_addr(ZeusIrFunc *fn, ZeusArena *ar);
bool zeus_opt_pass_sink_local_pure(ZeusIrFunc *fn, ZeusArena *ar);
bool zeus_opt_pass_sink_to_single_pred_succ(ZeusIrFunc *fn, ZeusArena *ar);
bool zeus_opt_pass_coalesce_byte_loads(ZeusIrFunc *fn, ZeusArena *ar);
bool zeus_opt_pass_coalesce_byte_stores(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar);
bool zeus_opt_pass_pair_mem_ops(ZeusIrFunc *fn, ZeusArena *ar);
bool zeus_opt_pass_lower_mem_builtins(const ZeusIrModule *mod, ZeusIrFunc *fn, ZeusArena *ar,
                                     bool allow_memset, bool allow_memcpy,
                                     bool allow_memmove, bool allow_memcmp);

/* opt_loop.c */
uint32_t zeus_opt_rot_lookup(const uint32_t *keys, const uint32_t *vals, uint32_t cnt, uint32_t v);
bool zeus_opt_is_rotatable_hdr_op(ZeusIrOp op);
bool zeus_opt_inst_uses_any(const ZeusIrFunc *fn, uint32_t id, const uint32_t *keys,
                           uint32_t cnt, uint8_t *hit_flags);
bool zeus_opt_pass_licm(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar, const CfgInfo *cfg_in);
bool zeus_opt_pass_loop_bounds_elim(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *cfg_in);
bool zeus_opt_pass_loop_backedge_fwd(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *cfg_in);
bool zeus_opt_pass_loop_memset_idiom(ZeusIrModule *mod, ZeusIrFunc *fn, const ZeusTarget *target,
                                     ZeusArena *ar, bool allow_memset);
bool zeus_opt_pass_tail_rec(ZeusIrFunc *fn, ZeusArena *ar);
bool zeus_opt_pass_loop_rotate(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *initial_cfg);

/* opt_unroll.c */
bool zeus_opt_pass_unroll_small_loops(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *initial_cfg);
bool zeus_opt_pass_unroll_runtime_loops(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar);

/* opt_inline.c */
bool zeus_opt_pass_ipcp(ZeusIrModule *mod, ZeusArena *ar);
bool zeus_opt_pass_self_inline(ZeusIrFunc *fn, ZeusArena *ar);
bool zeus_opt_pass_inline_module(ZeusIrModule *mod, ZeusArena *ar, int max_rounds,
                                bool opt_size, uint8_t *ever_inlined, bool verify_each,
                                ZeusDiagList *diags, bool *out_verify_failed);
void zeus_opt_pass_dead_internal_elim(ZeusIrModule *mod);

/* opt_vec.c */
bool zeus_opt_pass_auto_vectorize(ZeusIrFunc *fn, const ZeusTarget *target,
                                  uint32_t target_features, ZeusArena *ar);
bool zeus_opt_pass_slp_vectorize(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar);

/* opt_split.c */
bool zeus_opt_pass_live_range_split(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar);

#endif /* ZEUS_OPT_INTERNAL_H */
