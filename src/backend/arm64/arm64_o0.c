#include "backend/arm64/arm64_internal.h"

static inline uint32_t o0_noop_alias(const ZeusIrInst *insts, uint32_t ninst, uint32_t v) {
    ZeusIrOp op0 = (ZeusIrOp)insts[v].op;
    if (op0 != IR_PTRTOINT && op0 != IR_INTTOPTR && op0 != IR_ZEXT) {
        return v;
    }
    for (uint32_t depth = 0u; depth < 16u && v < ninst; depth++) {
        const ZeusIrInst *ins = &insts[v];
        ZeusIrOp op = (ZeusIrOp)ins->op;
        if (op == IR_PTRTOINT && ins->type == IR_I64 && ins->a < ninst &&
            insts[ins->a].type == IR_PTR && insts[ins->a].op != IR_ALLOCA) {
            v = ins->a;
        } else if (op == IR_INTTOPTR && ins->type == IR_PTR && ins->a < ninst &&
                   insts[ins->a].type == IR_I64 && insts[ins->a].op != IR_ALLOCA) {
            v = ins->a;
        } else if (op == IR_ZEXT && ins->a < ninst) {
            const ZeusIrInst *src = &insts[ins->a];
            if (src->op == IR_LOAD &&
                (src->type == IR_I8 || src->type == IR_I16 || src->type == IR_I32)) {
                v = ins->a;
                continue;
            }
            break;
        } else {
            break;
        }
    }
    return v;
}

static inline bool o0_val_needs_loc(const ZeusIrInst *ins) {
    if (ins->type == IR_VOID) { return false; }
    uint32_t op = ins->op;
    if (op < 64u) {
        const uint64_t no_loc =
            (UINT64_C(1) << IR_ALLOCA) | (UINT64_C(1) << IR_CONST_I) |
            (UINT64_C(1) << IR_CONST_F) | (UINT64_C(1) << IR_SYM_ADDR) |
            (UINT64_C(1) << IR_GLOBAL_ADDR) | (UINT64_C(1) << IR_NOP);
        return (no_loc & (UINT64_C(1) << op)) == 0u;
    }
    return true;
}

static inline void o0_alloc_spill(const ZeusIrInst *ins, uint32_t v, int8_t *ra_reg,
                                  uint32_t *val_off, uint32_t *spill_bytes) {
    ra_reg[v] = -2;
    if (zeus_ir_type_is_vec(ins->type)) {
        uint32_t sb = (*spill_bytes + 15u) & ~15u;
        val_off[v] = sb;
        *spill_bytes = sb + 16u;
    } else {
        uint32_t sb = *spill_bytes;
        val_off[v] = sb;
        *spill_bytes = sb + 8u;
    }
}

typedef struct O0RaState {
    const ZeusIrInst *insts;
    uint32_t alloca_limit;
    uint8_t *prom_a;
    int8_t *ra_reg;
    uint32_t *val_off;
    uint32_t spill_bytes;
    uint32_t gp_owner[4];
    uint32_t fp_owner[16];
    uint32_t fp_live_mask;
} O0RaState;

static inline void o0_use_resolved(O0RaState *st, uint32_t v, uint32_t cur_bb) {
    if (v < st->alloca_limit) { st->prom_a[v] = 0u; }
    const ZeusIrInst *vi = &st->insts[v];
    if (!o0_val_needs_loc(vi)) { return; }
    int8_t r = st->ra_reg[v];
    if (vi->block_id != cur_bb || vi->op == IR_ARG || vi->op == IR_PHI ||
        zeus_ir_type_is_vec(vi->type)) {
        if (r != -2) { o0_alloc_spill(vi, v, st->ra_reg, st->val_off, &st->spill_bytes); }
    } else if (r == -1) {
        if (zeus_ir_type_is_float(vi->type)) {
            uint32_t free_m = (~st->fp_live_mask) & 0xffffu;
            if (free_m != 0u) {
                uint32_t k = 0u;
                while ((free_m & (1u << k)) == 0u) { k++; }
                st->fp_live_mask |= (1u << k);
                st->fp_owner[k] = v;
                st->ra_reg[v] = (int8_t)(16u + k);
            } else {
                o0_alloc_spill(vi, v, st->ra_reg, st->val_off, &st->spill_bytes);
            }
        } else {
            uint32_t k = 4u;
            if (st->gp_owner[0] == ZEUS_IR_NONE) { k = 0u; }
            else if (st->gp_owner[1] == ZEUS_IR_NONE) { k = 1u; }
            else if (st->gp_owner[2] == ZEUS_IR_NONE) { k = 2u; }
            else if (st->gp_owner[3] == ZEUS_IR_NONE) { k = 3u; }
            if (k < 4u) {
                st->gp_owner[k] = v;
                st->ra_reg[v] = (int8_t)(12u + k);
            } else {
                o0_alloc_spill(vi, v, st->ra_reg, st->val_off, &st->spill_bytes);
            }
        }
    }
}

bool zeus_a64_fast_regalloc_o0(const ZeusIrFunc *fn, const ZeusTarget *target,
                              ZeusArena *ar, uint32_t *use_count, uint8_t *skip_inst,
                              uint32_t *val_off, ZeusRegAlloc *out, int8_t **out_alloca_reg,
                              uint32_t *out_alloca_reg_limit,
                              const uint32_t **out_alias, uint32_t *out_spill_bytes,
                              bool *out_has_calls, bool *out_uses_va,
                              bool *out_needs_scratch16, uint32_t *out_max_out_stack) {
    memset(out, 0, sizeof(*out));
    uint32_t ninst = fn->inst_count;
    out->inst_count = ninst;
    out->owns_mem = false;
    uint32_t sz = ninst > 0u ? ninst : 1u;
    out->reg = (int8_t *)zeus_arena_alloc_aligned(ar, sizeof(int8_t) * sz, 1u);
    out->is_fp = NULL;
    out->spill_slot = NULL;
    if (!out->reg) { return false; }
    memset(out->reg, 0xff, sizeof(int8_t) * sz);
    *out_alloca_reg = NULL;
    *out_alloca_reg_limit = 0u;
    *out_alias = NULL;
    *out_spill_bytes = 0u;
    if (ninst == 0u || fn->block_count == 0u) { return true; }

    /* O(B0) pre-scan: bound entry allocas to [0..alloca_limit) (typically < 64 vs ninst=25000!) */
    uint32_t alloca_limit = 0u;
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_ALLOCA && !ins->is_volatile &&
            (ins->imm_u64 == 4u || ins->imm_u64 == 8u)) {
            if (cur + 1u > alloca_limit) { alloca_limit = cur + 1u; }
        }
    }
    int8_t *areg = NULL;
    uint8_t *prom_a = NULL;
    ZeusIrType *prom_ty = NULL;
    uint32_t *a_uses = NULL;
    if (alloca_limit > 0u) {
        areg = (int8_t *)zeus_arena_alloc_aligned(ar, sizeof(int8_t) * alloca_limit, 1u);
        prom_a = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, alloca_limit);
        prom_ty = ZEUS_ARENA_NEW_ARRAY(ar, ZeusIrType, alloca_limit);
        a_uses = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, alloca_limit);
        if (!areg || !prom_a || !prom_ty || !a_uses) { return false; }
        memset(areg, 0xff, sizeof(int8_t) * alloca_limit);
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_ALLOCA && !ins->is_volatile &&
                (ins->imm_u64 == 4u || ins->imm_u64 == 8u)) {
                prom_a[cur] = 1u;
            }
        }
        *out_alloca_reg = areg;
        *out_alloca_reg_limit = alloca_limit;
    }

    uint32_t *alias = (uint32_t *)zeus_arena_alloc_aligned(ar, sizeof(uint32_t) * ninst, 4u);
    if (!alias) { return false; }
    *out_alias = alias;

    /* Single fused backward O(N) sweep:
     * computes alias, use_count, alloca promotion, same-block caller-saved temp regs
     * (x12..x15, d16..d31), AND stack spill offsets (val_off) in ONE pass with zero O0LiveInfo! */
    O0RaState rst;
    rst.insts = fn->insts;
    rst.alloca_limit = alloca_limit;
    rst.prom_a = prom_a;
    rst.ra_reg = out->reg;
    rst.val_off = val_off;
    rst.spill_bytes = 0u;
    rst.fp_live_mask = 0u;
    const ZeusIrInst *insts = fn->insts;
    int8_t *ra_reg = out->reg;

#define O0_USE_VAL(raw_id, cur_bb) do { \
    uint32_t _rid = (raw_id); \
    if (_rid < ninst) { \
        use_count[_rid]++; \
        uint32_t _v = o0_noop_alias(insts, ninst, _rid); \
        if (_v != _rid) { use_count[_v]++; } \
        o0_use_resolved(&rst, _v, (cur_bb)); \
    } \
} while (0)

#define O0_DEF_RELEASE(cur_id, ins_ptr) do { \
    int8_t _dr = ra_reg[(cur_id)]; \
    if (_dr >= 0) { \
        if (zeus_ir_type_is_float((ins_ptr)->type)) { \
            uint32_t _k = (uint32_t)_dr - 16u; \
            if (_k < 16u && rst.fp_owner[_k] == (cur_id)) { \
                rst.fp_owner[_k] = ZEUS_IR_NONE; \
                rst.fp_live_mask &= ~(1u << _k); \
            } \
        } else { \
            uint32_t _k = (uint32_t)_dr - 12u; \
            if (_k < 4u && rst.gp_owner[_k] == (cur_id)) { rst.gp_owner[_k] = ZEUS_IR_NONE; } \
        } \
    } else if (_dr == -1 && o0_val_needs_loc((ins_ptr))) { \
        o0_alloc_spill((ins_ptr), (cur_id), ra_reg, val_off, &rst.spill_bytes); \
    } \
} while (0)

#define O0_EVICT_ALL() do { \
    for (uint32_t _k = 0u; _k < 4u; _k++) { \
        uint32_t _ev = rst.gp_owner[_k]; \
        if (_ev != ZEUS_IR_NONE) { \
            rst.gp_owner[_k] = ZEUS_IR_NONE; \
            if (ra_reg[_ev] >= 0) { \
                o0_alloc_spill(&insts[_ev], _ev, ra_reg, val_off, &rst.spill_bytes); \
            } \
        } \
    } \
    if (rst.fp_live_mask != 0u) { \
        for (uint32_t _k = 0u; _k < 16u; _k++) { \
            if ((rst.fp_live_mask & (1u << _k)) != 0u) { \
                uint32_t _ev = rst.fp_owner[_k]; \
                rst.fp_owner[_k] = ZEUS_IR_NONE; \
                if (_ev != ZEUS_IR_NONE && ra_reg[_ev] >= 0) { \
                    o0_alloc_spill(&insts[_ev], _ev, ra_reg, val_off, &rst.spill_bytes); \
                } \
            } \
        } \
        rst.fp_live_mask = 0u; \
    } \
} while (0)

    for (uint32_t b = fn->block_count; b-- > 0u;) {
        rst.gp_owner[0] = rst.gp_owner[1] = rst.gp_owner[2] = rst.gp_owner[3] = ZEUS_IR_NONE;
        if (rst.fp_live_mask != 0u) {
            for (uint32_t k = 0u; k < 16u; k++) { rst.fp_owner[k] = ZEUS_IR_NONE; }
            rst.fp_live_mask = 0u;
        }
        for (uint32_t cur = fn->blocks[b].last_inst; cur != ZEUS_IR_NONE;
             cur = insts[cur].prev_inst) {
            const ZeusIrInst *ins = &insts[cur];
            ZeusIrOp iop = (ZeusIrOp)ins->op;
            uint32_t al = o0_noop_alias(insts, ninst, cur);
            alias[cur] = al;
            if (al != cur) {
                continue;
            }

            if (iop == IR_CALL) {
                /* 1. Call result is defined after the call: release its reg (or spill if unused) */
                O0_DEF_RELEASE(cur, ins);
                /* 2. Everything still live after the call crosses the call -> evict to stack */
                O0_EVICT_ALL();
                /* 3. Call operands are evaluated before the call */
                if (ins->call_ret_ptr < ninst) {
                    use_count[ins->call_ret_ptr]++;
                    uint32_t v = o0_noop_alias(insts, ninst, ins->call_ret_ptr);
                    if (v != ins->call_ret_ptr) { use_count[v]++; }
                    if (v < alloca_limit) { prom_a[v] = 0u; }
                    if (o0_val_needs_loc(&insts[v]) && ra_reg[v] != -2) {
                        o0_alloc_spill(&insts[v], v, ra_reg, val_off, &rst.spill_bytes);
                    }
                }
                if (ins->sym.ptr == NULL && ins->a < ninst) {
                    O0_USE_VAL(ins->a, b);
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    O0_USE_VAL(fn->arg_pool[ins->arg_start + k], b);
                }
                *out_has_calls = true;
                if (ins->call->ret_abi.kind == ABI_STRUCT_REGS) { *out_needs_scratch16 = true; }
                bool all_scalar = true;
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    ZeusAbiClassKind ak = (ZeusAbiClassKind)ins->call->arg_abis[k].kind;
                    if (ak != ABI_SCALAR) {
                        all_scalar = false;
                        if (ak == ABI_STRUCT_REGS) { *out_needs_scratch16 = true; }
                    }
                }
                if (ins->arg_count > 0u &&
                    (ins->call->is_variadic || !all_scalar || ins->arg_count > 8u)) {
                    uint32_t bytes = zeus_a64_compute_arg_locs(target, ins->call->arg_abis, ins->arg_count,
                                                      ins->call->is_variadic, ins->call->fixed_arg_count, NULL);
                    if (bytes > *out_max_out_stack) { *out_max_out_stack = bytes; }
                }
                continue;
            }

            if (iop == IR_TLS_ADDR) {
                O0_DEF_RELEASE(cur, ins);
                O0_EVICT_ALL();
                *out_has_calls = true;
                continue;
            }

            if (iop == IR_VA_START || iop == IR_VA_ARG || iop == IR_FRAME_ADDR) {
                *out_uses_va = true;
            }
            if (iop == IR_ARG) {
                if (ins->a < alloca_limit) {
                    uint32_t pidx = (uint32_t)ins->imm_u64;
                    if (pidx < fn->param_count && fn->param_abis[pidx].kind != ABI_SCALAR) {
                        prom_a[ins->a] = 0u;
                    }
                }
                if (ra_reg[cur] != -2) {
                    o0_alloc_spill(ins, cur, ra_reg, val_off, &rst.spill_bytes);
                }
                continue;
            }
            if (iop == IR_LOAD) {
                if (ins->a < ninst) {
                    use_count[ins->a]++;
                    uint32_t v = o0_noop_alias(insts, ninst, ins->a);
                    if (v != ins->a) { use_count[v]++; }
                    if (v < alloca_limit && prom_a[v]) {
                        uint64_t tbytes = ir_type_bytes(ins->type);
                        if (ins->is_volatile || tbytes != insts[v].imm_u64 ||
                            (prom_ty[v] != IR_VOID && prom_ty[v] != ins->type)) {
                            prom_a[v] = 0u;
                        } else {
                            prom_ty[v] = ins->type;
                            a_uses[v]++;
                        }
                    } else {
                        o0_use_resolved(&rst, v, b);
                    }
                }
                O0_DEF_RELEASE(cur, ins);
                continue;
            }
            if (iop == IR_STORE) {
                if (ins->b < ninst) {
                    O0_USE_VAL(ins->b, b);
                }
                if (ins->a < ninst) {
                    use_count[ins->a]++;
                    uint32_t va = o0_noop_alias(insts, ninst, ins->a);
                    if (va != ins->a) { use_count[va]++; }
                    if (va < alloca_limit && prom_a[va]) {
                        ZeusIrType vty = insts[ins->b].type;
                        uint64_t tbytes = ir_type_bytes(vty);
                        if (ins->is_volatile || tbytes != insts[va].imm_u64 ||
                            (prom_ty[va] != IR_VOID && prom_ty[va] != vty)) {
                            prom_a[va] = 0u;
                        } else {
                            prom_ty[va] = vty;
                            a_uses[va]++;
                        }
                    } else {
                        o0_use_resolved(&rst, va, b);
                    }
                }
                continue;
            }
            if (iop == IR_PHI) {
                if (ra_reg[cur] != -2) {
                    o0_alloc_spill(ins, cur, ra_reg, val_off, &rst.spill_bytes);
                }
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t raw_pv = fn->arg_pool[ins->arg_start + k + 1u];
                    if (raw_pv < ninst) {
                        use_count[raw_pv]++;
                        uint32_t pv = o0_noop_alias(insts, ninst, raw_pv);
                        if (pv != raw_pv) { use_count[pv]++; }
                        if (pv < alloca_limit) { prom_a[pv] = 0u; }
                        if (o0_val_needs_loc(&insts[pv]) && ra_reg[pv] != -2) {
                            o0_alloc_spill(&insts[pv], pv, ra_reg, val_off, &rst.spill_bytes);
                        }
                    }
                }
                continue;
            }
            if (iop == IR_JMP || iop == IR_ALLOCA || iop == IR_UNREACHABLE || iop == IR_TRAP ||
                iop == IR_CONST_I || iop == IR_CONST_F ||
                iop == IR_SYM_ADDR || iop == IR_GLOBAL_ADDR || iop == IR_NOP) {
                continue;
            }
            if (iop == IR_FRAME_ADDR || iop == IR_SRET_PTR) {
                O0_DEF_RELEASE(cur, ins);
                continue;
            }
            if (iop == IR_ICMP && use_count[cur] == 1u && ins->next_inst != ZEUS_IR_NONE &&
                insts[ins->next_inst].op == IR_BR && insts[ins->next_inst].a == cur &&
                ra_reg[cur] == -1) {
                /* Fused into following IR_BR: still process operands, no def slot needed */
                O0_USE_VAL(ins->a, b);
                O0_USE_VAL(ins->b, b);
                continue;
            }
            /* Process operands BEFORE releasing def(cur) so rd != ra && rd != rb */
            if (iop == IR_BR && ins->a < ninst && ins->a == ins->prev_inst &&
                insts[ins->a].op == IR_ICMP && use_count[ins->a] == 0u &&
                ra_reg[ins->a] == -1) {
                /* Fused IR_ICMP + IR_BR: increment use_count without giving ICMP a slot */
                use_count[ins->a]++;
                continue;
            }
            if (ins->a < ninst) {
                O0_USE_VAL(ins->a, b);
            }
            if (iop != IR_BR && iop != IR_SWITCH && iop != IR_INDIRECT_BR && iop != IR_RET) {
                if (ins->b < ninst) {
                    O0_USE_VAL(ins->b, b);
                }
                if ((iop == IR_SELECT || iop == IR_VSELECT || iop == IR_CAS ||
                     iop == IR_ATOMIC_CAS16 || iop == IR_CPUID ||
                     iop == IR_VSHA256 || iop == IR_VNEON) && ins->c < ninst) {
                    O0_USE_VAL(ins->c, b);
                }
            }
            O0_DEF_RELEASE(cur, ins);
        }
    }
#undef O0_USE_VAL
#undef O0_DEF_RELEASE
#undef O0_EVICT_ALL
    *out_spill_bytes = rst.spill_bytes;

    /* Assign top 10 GP scalar allocas to x19..x28 and top 8 FP scalar allocas to d8..d15.
       Skip alloca_reg promotion when fn->has_dyn_alloca (uses full isel path, not o0 path). */
    if (alloca_limit > 0u && !fn->has_dyn_alloca) {
        uint32_t top_gp[10], top_gp_w[10], top_gp_cnt = 0u;
        uint32_t top_fp[8], top_fp_w[8], top_fp_cnt = 0u;
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (cur >= alloca_limit || !prom_a[cur] || prom_ty[cur] == IR_VOID ||
                a_uses[cur] == 0u) {
                continue;
            }
            uint32_t w = a_uses[cur];
            if (zeus_ir_type_is_float(prom_ty[cur])) {
                if (top_fp_cnt < 8u) {
                    top_fp[top_fp_cnt] = cur;
                    top_fp_w[top_fp_cnt++] = w;
                } else {
                    uint32_t min_i = 0u;
                    for (uint32_t k = 1u; k < 8u; k++) {
                        if (top_fp_w[k] < top_fp_w[min_i]) { min_i = k; }
                    }
                    if (w > top_fp_w[min_i]) { top_fp[min_i] = cur; top_fp_w[min_i] = w; }
                }
            } else {
                if (top_gp_cnt < 10u) {
                    top_gp[top_gp_cnt] = cur;
                    top_gp_w[top_gp_cnt++] = w;
                } else {
                    uint32_t min_i = 0u;
                    for (uint32_t k = 1u; k < 10u; k++) {
                        if (top_gp_w[k] < top_gp_w[min_i]) { min_i = k; }
                    }
                    if (w > top_gp_w[min_i]) { top_gp[min_i] = cur; top_gp_w[min_i] = w; }
                }
            }
        }
        for (uint32_t k = 0u; k < top_gp_cnt; k++) {
            uint32_t r = 19u + k;
            areg[top_gp[k]] = (int8_t)r;
            out->callee_gp_mask |= (1u << r);
        }
        for (uint32_t k = 0u; k < top_fp_cnt; k++) {
            uint32_t r = 8u + k;
            areg[top_fp[k]] = (int8_t)r;
            out->callee_fp_mask |= (1u << r);
        }
    }

    /* O(B) pre-mark double-compare branches at -O0:
     *   %p2 = icmp/fcmp ... (use_count == 1)
     *   [optional IR_CONST_I 0]
     *   %p1 = icmp ne/eq %p2, 0 (use_count == 1)
     *   br %p1, bb_t, bb_f
     * Fuses all 5 instructions into 2 (cmp + b.cond)! */
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE || fn->insts[last].op != IR_BR) { continue; }
        uint32_t p1 = fn->insts[last].prev_inst;
        if (p1 == ZEUS_IR_NONE || p1 != fn->insts[last].a || use_count[p1] != 1u) { continue; }
        const ZeusIrInst *i1 = &fn->insts[p1];
        if (i1->op != IR_ICMP || (i1->cmp != IR_CMP_NE && i1->cmp != IR_CMP_EQ)) { continue; }
        if (i1->b >= ninst || fn->insts[i1->b].op != IR_CONST_I || fn->insts[i1->b].imm_u64 != 0u) {
            continue;
        }
        uint32_t p2 = i1->a;
        if (p2 >= ninst || fn->insts[p2].block_id != b || use_count[p2] != 1u) { continue; }
        if (fn->insts[p2].op != IR_ICMP && fn->insts[p2].op != IR_FCMP) { continue; }
        bool only_consts = true;
        for (uint32_t w = fn->insts[p2].next_inst; w != ZEUS_IR_NONE && w != p1;
             w = fn->insts[w].next_inst) {
            if (fn->insts[w].op != IR_CONST_I) { only_consts = false; break; }
        }
        if (only_consts) {
            skip_inst[p2] = 1u;
            skip_inst[p1] = 1u;
            skip_inst[last] = 10u; /* Fused double-compare branch */
        }
    }
    return true;
}

bool zeus_a64_emit_blocks_o0(Arm64FnGen *g, uint32_t shared_epilogue_bb) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    const ZeusIrInst *insts = fn->insts;
    const uint32_t ninst = fn->inst_count;
    const uint32_t nbb = fn->block_count;
    const uint32_t *alias = g->alias;
    const int8_t *ra_reg = g->ra.reg;
    const uint32_t *val_off = g->val_off;
    const int8_t *areg = g->alloca_reg;
    const uint32_t areg_lim = g->alloca_reg_limit;
    const uint32_t *aoff = g->alloca_off;
    const uint8_t *skip = g->skip_inst;
    const uint32_t *uses = g->use_count;
    const bool fast_frame = g->fast_frame;

    uint8_t *cp = obj->text.data + obj->text.len;
    uint8_t *cend = obj->text.data + obj->text.cap;

#define O0_SYNC() do { obj->text.len = (size_t)(cp - obj->text.data); } while (0)
#define O0_RELOAD() do { cp = obj->text.data + obj->text.len; cend = obj->text.data + obj->text.cap; } while (0)
#define O0_EMIT(word) do { \
    zeus_write_le32(cp, (word)); \
    cp += 4u; \
} while (0)
#define O0_LOAD_GP(id_expr, scratch, out_r) do { \
    uint32_t _v = alias[(id_expr)]; \
    int8_t _vr = ra_reg[_v]; \
    if (_vr >= 0 && !zeus_ir_type_is_float(insts[_v].type)) { \
        (out_r) = (uint32_t)_vr; \
    } else { \
        ZeusIrOp _vop = (ZeusIrOp)insts[_v].op; \
        if (_vop == IR_CONST_I) { \
            uint64_t _cv = insts[_v].imm_u64; \
            if (_cv <= 0xffffu) { \
                O0_EMIT(arm64_movz(true, (scratch), (uint16_t)_cv, 0u)); \
            } else if (!ir_type_is_64(insts[_v].type) && (~(uint32_t)_cv) <= 0xffffu) { \
                O0_EMIT(arm64_movn(false, (scratch), (uint16_t)(~(uint32_t)_cv), 0u)); \
            } else { \
                O0_SYNC(); \
                if (!zeus_a64_emit_load_val(g, _v, (scratch))) { return false; } \
                O0_RELOAD(); \
            } \
            (out_r) = (scratch); \
        } else if (_vop == IR_ALLOCA) { \
            if (insts[_v].a <= 16u && aoff[_v] <= 0xfffu) { \
                O0_EMIT(arm64_add_imm(true, (scratch), ARM64_SP, aoff[_v], false)); \
            } else { \
                O0_SYNC(); \
                if (!zeus_a64_emit_load_val(g, _v, (scratch))) { return false; } \
                O0_RELOAD(); \
            } \
            (out_r) = (scratch); \
        } else if (_vop != IR_SYM_ADDR && _vop != IR_GLOBAL_ADDR && _vop != IR_CONST_F && \
                   fast_frame && val_off[_v] <= 0xfffu * 8u) { \
            O0_EMIT(arm64_ldr_uoff(8u, (scratch), ARM64_SP, val_off[_v])); \
            (out_r) = (scratch); \
        } else { \
            O0_SYNC(); \
            if (!zeus_a64_emit_load_val(g, _v, (scratch))) { return false; } \
            O0_RELOAD(); \
            (out_r) = (scratch); \
        } \
    } \
} while (0)
#define O0_STORE_GP(id_expr, rd_val) do { \
    int8_t _dr = ra_reg[alias[(id_expr)]]; \
    if (_dr >= 0) { \
        if ((uint32_t)_dr != (rd_val)) { O0_EMIT(arm64_mov_reg(true, (uint32_t)_dr, (rd_val))); } \
    } else if (fast_frame && val_off[(id_expr)] <= 0xfffu * 8u) { \
        O0_EMIT(arm64_str_uoff(8u, (rd_val), ARM64_SP, val_off[(id_expr)])); \
    } else { \
        O0_SYNC(); \
        if (!emit_store_val(g, (id_expr), (rd_val))) { return false; } \
        O0_RELOAD(); \
    } \
} while (0)

    for (uint32_t b = 0u; b < nbb; b++) {
        size_t boff = (size_t)(cp - obj->text.data);
        g->bb_offsets[b] = boff;
        g->last_label_off = boff;
        uint32_t first = fn->blocks[b].first_inst;
        if (first == ZEUS_IR_NONE) { continue; }
        uint32_t next_non_empty = b + 1u;
        while (next_non_empty < nbb && fn->blocks[next_non_empty].first_inst == ZEUS_IR_NONE) {
            next_non_empty++;
        }

        for (uint32_t cur = first; cur != ZEUS_IR_NONE; cur = insts[cur].next_inst) {
            if (skip[cur] == 1u || alias[cur] != cur) { continue; }
            if (cp + 128u > cend) {
                O0_SYNC();
                if (!zeus_buf_reserve(&obj->text, 4096u)) { return false; }
                O0_RELOAD();
            }
            const ZeusIrInst *ins = &insts[cur];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_CONST_I || op == IR_CONST_F ||
                op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR ||
                op == IR_ALLOCA || op == IR_ARG || op == IR_NOP) {
                continue;
            }
            bool sf64 = ir_type_is_64(ins->type);

            switch (op) {
                case IR_LOAD: {
                    if (zeus_ir_type_is_float(ins->type)) { goto slow_inst; }
                    int8_t dr = ra_reg[cur];
                    if (areg != NULL && ins->a < areg_lim && areg[ins->a] >= 0) {
                        uint32_t ar = (uint32_t)areg[ins->a];
                        uint32_t rd = (dr >= 0) ? (uint32_t)dr : ar;
                        if (rd != ar) { O0_EMIT(arm64_mov_reg(true, rd, ar)); }
                        O0_STORE_GP(cur, rd);
                        break;
                    }
                    uint32_t bytes = ir_type_bytes(ins->type);
                    uint32_t rd = (dr >= 0) ? (uint32_t)dr : ARM64_X9;
                    if (ins->a < ninst && insts[ins->a].op == IR_ALLOCA &&
                        insts[ins->a].a <= 16u &&
                        (aoff[ins->a] & (bytes - 1u)) == 0u &&
                        aoff[ins->a] <= 0xfffu * bytes) {
                        O0_EMIT(arm64_ldr_uoff(bytes, rd, ARM64_SP, aoff[ins->a]));
                    } else {
                        uint32_t rp = ARM64_X9;
                        O0_LOAD_GP(ins->a, ARM64_X9, rp);
                        O0_EMIT(arm64_ldr_uoff(bytes, rd, rp, 0u));
                    }
                    O0_STORE_GP(cur, rd);
                    break;
                }

                case IR_STORE: {
                    ZeusIrType vty = insts[ins->b].type;
                    if (zeus_ir_type_is_float(vty)) { goto slow_inst; }
                    if (areg != NULL && ins->a < areg_lim && areg[ins->a] >= 0) {
                        uint32_t ar = (uint32_t)areg[ins->a];
                        uint32_t rs = ar;
                        O0_LOAD_GP(ins->b, ar, rs);
                        if (vty == IR_I32) {
                            O0_EMIT(arm64_mov_reg(false, ar, rs));
                        } else if (rs != ar) {
                            O0_EMIT(arm64_mov_reg(true, ar, rs));
                        }
                        break;
                    }
                    uint32_t bytes = ir_type_bytes(vty);
                    if (ins->a < ninst && insts[ins->a].op == IR_ALLOCA &&
                        insts[ins->a].a <= 16u &&
                        (aoff[ins->a] & (bytes - 1u)) == 0u &&
                        aoff[ins->a] <= 0xfffu * bytes) {
                        uint32_t rv = ARM64_X10;
                        O0_LOAD_GP(ins->b, ARM64_X10, rv);
                        O0_EMIT(arm64_str_uoff(bytes, rv, ARM64_SP, aoff[ins->a]));
                    } else {
                        uint32_t rp = ARM64_X9, rv = ARM64_X10;
                        O0_LOAD_GP(ins->a, ARM64_X9, rp);
                        O0_LOAD_GP(ins->b, ARM64_X10, rv);
                        O0_EMIT(arm64_str_uoff(bytes, rv, rp, 0u));
                    }
                    break;
                }

                case IR_ADD:
                case IR_SUB: {
                    int8_t dr = ra_reg[cur];
                    uint32_t rd = (dr >= 0) ? (uint32_t)dr : ARM64_X9;
                    uint32_t ra = ARM64_X9;
                    O0_LOAD_GP(ins->a, ARM64_X9, ra);
                    uint32_t bid = alias[ins->b];
                    if (insts[bid].op == IR_CONST_I) {
                        uint64_t cv = sf64 ? insts[bid].imm_u64 : (uint32_t)insts[bid].imm_u64;
                        if (cv <= 0xfffu) {
                            O0_EMIT(op == IR_ADD ? arm64_add_imm(sf64, rd, ra, (uint32_t)cv, false)
                                                 : arm64_sub_imm(sf64, rd, ra, (uint32_t)cv, false));
                            O0_STORE_GP(cur, rd);
                            break;
                        }
                    }
                    uint32_t rb = ARM64_X10;
                    O0_LOAD_GP(ins->b, ARM64_X10, rb);
                    O0_EMIT(op == IR_ADD ? arm64_add_reg(sf64, rd, ra, rb)
                                         : arm64_sub_reg(sf64, rd, ra, rb));
                    O0_STORE_GP(cur, rd);
                    break;
                }

                case IR_MUL:
                case IR_UMULH:
                case IR_SMULH:
                case IR_AND:
                case IR_OR:
                case IR_XOR: {
                    int8_t dr = ra_reg[cur];
                    uint32_t rd = (dr >= 0) ? (uint32_t)dr : ARM64_X9;
                    uint32_t ra = ARM64_X9, rb = ARM64_X10;
                    O0_LOAD_GP(ins->a, ARM64_X9, ra);
                    O0_LOAD_GP(ins->b, ARM64_X10, rb);
                    uint32_t w = (op == IR_MUL) ? arm64_mul(sf64, rd, ra, rb)
                                 : (op == IR_UMULH) ? arm64_umulh(rd, ra, rb)
                                 : (op == IR_SMULH) ? arm64_smulh(rd, ra, rb)
                                 : (op == IR_AND) ? arm64_and_reg(sf64, rd, ra, rb)
                                 : (op == IR_OR)  ? arm64_orr_reg(sf64, rd, ra, rb)
                                                  : arm64_eor_reg(sf64, rd, ra, rb);
                    O0_EMIT(w);
                    O0_STORE_GP(cur, rd);
                    break;
                }

                case IR_SHL:
                case IR_LSHR:
                case IR_ASHR: {
                    if (ins->type != IR_I32 && ins->type != IR_I64) { goto slow_inst; }
                    int8_t dr = ra_reg[cur];
                    uint32_t rd = (dr >= 0) ? (uint32_t)dr : ARM64_X9;
                    uint32_t ra = ARM64_X9, rb = ARM64_X10;
                    O0_LOAD_GP(ins->a, ARM64_X9, ra);
                    O0_LOAD_GP(ins->b, ARM64_X10, rb);
                    uint32_t w = (op == IR_SHL) ? arm64_lslv(sf64, rd, ra, rb)
                                 : (op == IR_LSHR) ? arm64_lsrv(sf64, rd, ra, rb)
                                                   : arm64_asrv(sf64, rd, ra, rb);
                    O0_EMIT(w);
                    O0_STORE_GP(cur, rd);
                    break;
                }

                case IR_SEXT: {
                    ZeusIrType sty = insts[ins->a].type;
                    int8_t dr = ra_reg[cur];
                    uint32_t rd = (dr >= 0) ? (uint32_t)dr : ARM64_X9;
                    uint32_t rs = ARM64_X9;
                    O0_LOAD_GP(ins->a, ARM64_X9, rs);
                    if (sty == IR_I8) { O0_EMIT(arm64_sxtb(sf64, rd, rs)); }
                    else if (sty == IR_I16) { O0_EMIT(arm64_sxth(sf64, rd, rs)); }
                    else if (sty == IR_I32 && sf64) { O0_EMIT(arm64_sxtw(rd, rs)); }
                    else if (rd != rs) { O0_EMIT(arm64_mov_reg(true, rd, rs)); }
                    O0_STORE_GP(cur, rd);
                    break;
                }

                case IR_ZEXT: {
                    ZeusIrType sty = insts[ins->a].type;
                    int8_t dr = ra_reg[cur];
                    uint32_t rd = (dr >= 0) ? (uint32_t)dr : ARM64_X9;
                    uint32_t rs = ARM64_X9;
                    O0_LOAD_GP(ins->a, ARM64_X9, rs);
                    if (sty == IR_I8) { O0_EMIT(arm64_uxtb(rd, rs)); }
                    else if (sty == IR_I16) { O0_EMIT(arm64_uxth(rd, rs)); }
                    else if (sty == IR_I32 && sf64) { O0_EMIT(arm64_mov_reg(false, rd, rs)); }
                    else if (rd != rs) { O0_EMIT(arm64_mov_reg(true, rd, rs)); }
                    O0_STORE_GP(cur, rd);
                    break;
                }

                case IR_TRUNC: {
                    int8_t dr = ra_reg[cur];
                    uint32_t rd = (dr >= 0) ? (uint32_t)dr : ARM64_X9;
                    uint32_t rs = ARM64_X9;
                    O0_LOAD_GP(ins->a, ARM64_X9, rs);
                    if (ins->type == IR_I8) { O0_EMIT(arm64_uxtb(rd, rs)); }
                    else if (ins->type == IR_I16) { O0_EMIT(arm64_uxth(rd, rs)); }
                    else if (ins->type == IR_I32) { O0_EMIT(arm64_mov_reg(false, rd, rs)); }
                    else if (rd != rs) { O0_EMIT(arm64_mov_reg(true, rd, rs)); }
                    O0_STORE_GP(cur, rd);
                    break;
                }

                case IR_COPY:
                case IR_PTRTOINT:
                case IR_INTTOPTR: {
                    if (zeus_ir_type_is_float(ins->type) ||
                        zeus_ir_type_is_float(insts[ins->a].type)) { goto slow_inst; }
                    int8_t dr = ra_reg[cur];
                    uint32_t rd = (dr >= 0) ? (uint32_t)dr : ARM64_X9;
                    uint32_t rs = rd;
                    O0_LOAD_GP(ins->a, rd, rs);
                    if (rs != rd) { O0_EMIT(arm64_mov_reg(true, rd, rs)); }
                    O0_STORE_GP(cur, rd);
                    break;
                }

                case IR_NEG:
                case IR_NOT: {
                    int8_t dr = ra_reg[cur];
                    uint32_t rd = (dr >= 0) ? (uint32_t)dr : ARM64_X9;
                    uint32_t rs = ARM64_X9;
                    O0_LOAD_GP(ins->a, ARM64_X9, rs);
                    O0_EMIT(op == IR_NEG ? arm64_neg_reg(sf64, rd, rs)
                                         : arm64_mvn_reg(sf64, rd, rs));
                    O0_STORE_GP(cur, rd);
                    break;
                }

                case IR_CALL: {
                    if (ins->sym.ptr == NULL || ins->call->is_variadic || ins->arg_count > 8u ||
                        ins->call->ret_abi.kind != ABI_SCALAR ||
                        zeus_ir_type_is_float(ins->type) ||
                        strcmp(ins->sym.ptr, "__zeus_inline_syscall") == 0) {
                        goto slow_inst;
                    }
                    bool fast_call = true;
                    for (uint32_t k = 0u; k < ins->arg_count; k++) {
                        const ZeusAbiType *ab = &ins->call->arg_abis[k];
                        if (ab->kind != ABI_SCALAR || zeus_ir_type_is_float(ab->scalar_ty) ||
                            ab->size < 4u) {
                            fast_call = false;
                            break;
                        }
                    }
                    if (!fast_call) { goto slow_inst; }
                    for (uint32_t k = 0u; k < ins->arg_count; k++) {
                        uint32_t aid = fn->arg_pool[ins->arg_start + k];
                        uint32_t rk = k;
                        O0_LOAD_GP(aid, k, rk);
                        if (rk != k) { O0_EMIT(arm64_mov_reg(true, k, rk)); }
                    }
                    uint32_t sym_idx = zeus_obj_intern_sym(obj, ins->sym);
                    size_t bl_off = (size_t)(cp - obj->text.data);
                    O0_EMIT(arm64_bl(0));
                    if (!zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, bl_off, sym_idx,
                                           ZEUS_RELOC_ARM64_CALL26, 0)) {
                        return false;
                    }
                    if (ins->type != IR_VOID && uses[cur] > 0u) {
                        O0_STORE_GP(cur, ARM64_X0);
                    }
                    break;
                }

                case IR_ICMP: {
                    if (uses[cur] == 1u && ins->next_inst != ZEUS_IR_NONE &&
                        insts[ins->next_inst].op == IR_BR && insts[ins->next_inst].a == cur) {
                        continue;
                    }
                    ZeusIrType cty = insts[ins->a].type;
                    if (cty != IR_I32 && cty != IR_I64 && cty != IR_PTR) { goto slow_inst; }
                    bool c64 = ir_type_is_64(cty);
                    int8_t dr = ra_reg[cur];
                    uint32_t rd = (dr >= 0) ? (uint32_t)dr : ARM64_X9;
                    uint32_t ra = ARM64_X9;
                    O0_LOAD_GP(ins->a, ARM64_X9, ra);
                    uint32_t bid = alias[ins->b];
                    if (insts[bid].op == IR_CONST_I) {
                        uint64_t cv = c64 ? insts[bid].imm_u64 : (uint32_t)insts[bid].imm_u64;
                        if (cv <= 0xfffu) {
                            O0_EMIT(arm64_cmp_imm(c64, ra, (uint32_t)cv));
                        } else {
                            uint32_t rb = ARM64_X10;
                            O0_LOAD_GP(ins->b, ARM64_X10, rb);
                            O0_EMIT(arm64_cmp_reg(c64, ra, rb));
                        }
                    } else {
                        uint32_t rb = ARM64_X10;
                        O0_LOAD_GP(ins->b, ARM64_X10, rb);
                        O0_EMIT(arm64_cmp_reg(c64, ra, rb));
                    }
                    O0_EMIT(arm64_cset(false, rd, zeus_a64_map_icmp_cond(ins->cmp)));
                    O0_STORE_GP(cur, rd);
                    break;
                }

                case IR_JMP: {
                    if (ins->a != next_non_empty) {
                        size_t br_off = (size_t)(cp - obj->text.data);
                        O0_EMIT(arm64_b(0));
                        if (!zeus_a64_add_branch_fix(g, br_off, ins->a, BFIX_B, 0u, ARM64_COND_AL)) {
                            return false;
                        }
                    }
                    break;
                }

                case IR_BR: {
                    uint32_t br_t = ins->b;
                    uint32_t br_f = ins->c;
                    const ZeusIrInst *p = (ins->prev_inst != ZEUS_IR_NONE) ? &insts[ins->prev_inst] : NULL;
                    if (skip[cur] == 10u && p != NULL) {
                        if (p->cmp == IR_CMP_EQ) { uint32_t tmp = br_t; br_t = br_f; br_f = tmp; }
                        p = &insts[p->a];
                    }
                    if (p != NULL &&
                        (skip[cur] == 10u || (p->id == ins->a && uses[ins->a] == 1u))) {
                        if (p->op != IR_ICMP) { goto slow_inst; }
                        ZeusIrType cty = insts[p->a].type;
                        if (cty != IR_I32 && cty != IR_I64 && cty != IR_PTR) { goto slow_inst; }
                        bool c64 = ir_type_is_64(cty);
                        uint32_t bid = alias[p->b];
                        if ((p->cmp == IR_CMP_EQ || p->cmp == IR_CMP_NE) &&
                            insts[bid].op == IR_CONST_I && insts[bid].imm_u64 == 0u) {
                            bool is_ne = (p->cmp == IR_CMP_NE);
                            uint32_t rv = ARM64_X9;
                            O0_LOAD_GP(p->a, ARM64_X9, rv);
                            BranchFixKind fkz = c64 ? BFIX_CBZ64 : BFIX_CBZ32;
                            BranchFixKind fknz = c64 ? BFIX_CBNZ64 : BFIX_CBNZ32;
                            if (br_f == next_non_empty) {
                                size_t bo = (size_t)(cp - obj->text.data);
                                O0_EMIT(is_ne ? arm64_cbnz(c64, rv, 0) : arm64_cbz(c64, rv, 0));
                                if (!zeus_a64_add_branch_fix(g, bo, br_t, is_ne ? fknz : fkz, rv, ARM64_COND_AL)) { return false; }
                            } else if (br_t == next_non_empty) {
                                size_t bo = (size_t)(cp - obj->text.data);
                                O0_EMIT(is_ne ? arm64_cbz(c64, rv, 0) : arm64_cbnz(c64, rv, 0));
                                if (!zeus_a64_add_branch_fix(g, bo, br_f, is_ne ? fkz : fknz, rv, ARM64_COND_AL)) { return false; }
                            } else {
                                size_t b1 = (size_t)(cp - obj->text.data);
                                O0_EMIT(is_ne ? arm64_cbnz(c64, rv, 0) : arm64_cbz(c64, rv, 0));
                                size_t b2 = (size_t)(cp - obj->text.data);
                                O0_EMIT(arm64_b(0));
                                if (!zeus_a64_add_branch_fix(g, b1, br_t, is_ne ? fknz : fkz, rv, ARM64_COND_AL) ||
                                    !zeus_a64_add_branch_fix(g, b2, br_f, BFIX_B, 0u, ARM64_COND_AL)) { return false; }
                            }
                            break;
                        }
                        uint32_t ra = ARM64_X9;
                        O0_LOAD_GP(p->a, ARM64_X9, ra);
                        if (insts[bid].op == IR_CONST_I) {
                            uint64_t cv = c64 ? insts[bid].imm_u64 : (uint32_t)insts[bid].imm_u64;
                            if (cv <= 0xfffu) {
                                O0_EMIT(arm64_cmp_imm(c64, ra, (uint32_t)cv));
                            } else {
                                uint32_t rb = ARM64_X10;
                                O0_LOAD_GP(p->b, ARM64_X10, rb);
                                O0_EMIT(arm64_cmp_reg(c64, ra, rb));
                            }
                        } else {
                            uint32_t rb = ARM64_X10;
                            O0_LOAD_GP(p->b, ARM64_X10, rb);
                            O0_EMIT(arm64_cmp_reg(c64, ra, rb));
                        }
                        Arm64Cond cc = zeus_a64_map_icmp_cond(p->cmp);
                        if (br_f == next_non_empty) {
                            size_t bo = (size_t)(cp - obj->text.data);
                            O0_EMIT(arm64_b_cond(cc, 0));
                            if (!zeus_a64_add_branch_fix(g, bo, br_t, BFIX_BCOND, 0u, cc)) { return false; }
                        } else if (br_t == next_non_empty) {
                            Arm64Cond inv = (Arm64Cond)((uint32_t)cc ^ 1u);
                            size_t bo = (size_t)(cp - obj->text.data);
                            O0_EMIT(arm64_b_cond(inv, 0));
                            if (!zeus_a64_add_branch_fix(g, bo, br_f, BFIX_BCOND, 0u, inv)) { return false; }
                        } else {
                            size_t b1 = (size_t)(cp - obj->text.data);
                            O0_EMIT(arm64_b_cond(cc, 0));
                            size_t b2 = (size_t)(cp - obj->text.data);
                            O0_EMIT(arm64_b(0));
                            if (!zeus_a64_add_branch_fix(g, b1, br_t, BFIX_BCOND, 0u, cc) ||
                                !zeus_a64_add_branch_fix(g, b2, br_f, BFIX_B, 0u, ARM64_COND_AL)) { return false; }
                        }
                        break;
                    }
                    bool c64 = ir_type_is_64(insts[ins->a].type);
                    BranchFixKind fkz = c64 ? BFIX_CBZ64 : BFIX_CBZ32;
                    BranchFixKind fknz = c64 ? BFIX_CBNZ64 : BFIX_CBNZ32;
                    uint32_t rc = ARM64_X9;
                    O0_LOAD_GP(ins->a, ARM64_X9, rc);
                    if (br_f == next_non_empty) {
                        size_t bo = (size_t)(cp - obj->text.data);
                        O0_EMIT(arm64_cbnz(c64, rc, 0));
                        if (!zeus_a64_add_branch_fix(g, bo, br_t, fknz, rc, ARM64_COND_AL)) { return false; }
                    } else if (br_t == next_non_empty) {
                        size_t bo = (size_t)(cp - obj->text.data);
                        O0_EMIT(arm64_cbz(c64, rc, 0));
                        if (!zeus_a64_add_branch_fix(g, bo, br_f, fkz, rc, ARM64_COND_AL)) { return false; }
                    } else {
                        size_t b1 = (size_t)(cp - obj->text.data);
                        O0_EMIT(arm64_cbnz(c64, rc, 0));
                        size_t b2 = (size_t)(cp - obj->text.data);
                        O0_EMIT(arm64_b(0));
                        if (!zeus_a64_add_branch_fix(g, b1, br_t, fknz, rc, ARM64_COND_AL) ||
                            !zeus_a64_add_branch_fix(g, b2, br_f, BFIX_B, 0u, ARM64_COND_AL)) { return false; }
                    }
                    break;
                }

                case IR_RET: {
                    if (ins->a != ZEUS_IR_NONE) {
                        if (fn->ret_abi.kind != ABI_SCALAR || zeus_ir_type_is_float(fn->ret_type)) {
                            goto slow_inst;
                        }
                        uint32_t rv = ARM64_X0;
                        O0_LOAD_GP(ins->a, ARM64_X0, rv);
                        if (rv != ARM64_X0) { O0_EMIT(arm64_mov_reg(true, ARM64_X0, rv)); }
                        if (fn->ret_type == IR_I8) {
                            O0_EMIT(fn->ret_abi.is_signed ? arm64_sxtb(false, ARM64_X0, ARM64_X0)
                                                          : arm64_uxtb(ARM64_X0, ARM64_X0));
                        } else if (fn->ret_type == IR_I16) {
                            O0_EMIT(fn->ret_abi.is_signed ? arm64_sxth(false, ARM64_X0, ARM64_X0)
                                                          : arm64_uxth(ARM64_X0, ARM64_X0));
                        }
                    }
                    if (g->is_frameless) {
                        O0_EMIT(arm64_ret());
                    } else if (shared_epilogue_bb != ZEUS_IR_NONE) {
                        if (next_non_empty < nbb) {
                            size_t bo = (size_t)(cp - obj->text.data);
                            O0_EMIT(arm64_b(0));
                            if (!zeus_a64_add_branch_fix(g, bo, shared_epilogue_bb, BFIX_B, 0u, ARM64_COND_AL)) {
                                return false;
                            }
                        }
                    } else {
                        O0_SYNC();
                        if (!zeus_a64_emit_epilogue_only(g) || !emit32(obj, arm64_ret())) { return false; }
                        O0_RELOAD();
                    }
                    break;
                }

                case IR_TRAP:
                    O0_EMIT(arm64_brk(1u));
                    break;

                default:
                slow_inst: {
                    bool dummy_ret = false;
                    O0_SYNC();
                    if (!zeus_a64_emit_inst_full(g, b, cur, next_non_empty, shared_epilogue_bb,
                                        NULL, NULL, &dummy_ret)) {
                        return false;
                    }
                    O0_RELOAD();
                    break;
                }
            }
        }
    }

    O0_SYNC();
#undef O0_EMIT
#undef O0_SYNC
#undef O0_RELOAD
#undef O0_LOAD_GP
#undef O0_STORE_GP
    return true;
}

