#include "opt/opt_internal.h"

/* =========================================================================
 * Pass 5c: Small Constant-Trip Loop Unrolling (-O2)
 * ========================================================================= */

static bool is_unroll_pure_op(ZeusIrOp op) {
    if (zeus_opt_is_gvn_eligible(op) || op == IR_SELECT) { return true; }
    switch (op) {
        case IR_VSPLAT:
        case IR_VADD:
        case IR_VSUB:
        case IR_VMUL:
        case IR_VFDIV:
        case IR_VAND:
        case IR_VOR:
        case IR_VXOR:
        case IR_VSMIN:
        case IR_VSMAX:
        case IR_VUMIN:
        case IR_VUMAX:
        case IR_VCMP:
        case IR_VSELECT:
        case IR_VMOVMASK:
        case IR_VPACK:
        case IR_VSADDLP:
        case IR_VSMUL_SUM:
        case IR_VREDUCE_ADD:
        case IR_VREDUCE_AND:
        case IR_VREDUCE_OR:
        case IR_VREDUCE_XOR:
        case IR_VREDUCE_SMIN:
        case IR_VREDUCE_SMAX:
        case IR_VREDUCE_UMIN:
        case IR_VREDUCE_UMAX:
        case IR_VBITCAST:
        case IR_VSHUFFLE:
        case IR_VEXT:
        case IR_VSHIFT:
        case IR_VAES:
        case IR_VSHA256:
        case IR_VNEON:
            return true;
        default:
            return false;
    }
}

static uint64_t unroll_mask_u(uint64_t v, ZeusIrType ty) {
    switch (ty) {
        case IR_I8:  return (uint64_t)(uint8_t)v;
        case IR_I16: return (uint64_t)(uint16_t)v;
        case IR_I32: return (uint64_t)(uint32_t)v;
        default:     return v;
    }
}

static int64_t unroll_sext_i(uint64_t v, ZeusIrType ty) {
    switch (ty) {
        case IR_I8:  return (int64_t)(int8_t)(uint8_t)v;
        case IR_I16: return (int64_t)(int16_t)(uint16_t)v;
        case IR_I32: return (int64_t)(int32_t)(uint32_t)v;
        default:     return (int64_t)v;
    }
}

bool zeus_opt_pass_unroll_small_loops(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *initial_cfg) {
    if (fn->block_count < 2u || fn->inst_count == 0u) { return false; }
    bool any_changed = false;

    for (int round = 0; round < 12; round++) {
        CfgInfo local_cfg;
        const CfgInfo *cfg_p = initial_cfg;
        if (round > 0 || cfg_p == NULL) {
            zeus_opt_cfg_build(fn, ar, &local_cfg);
            cfg_p = &local_cfg;
        }
        CfgInfo cfg = *cfg_p;
        bool changed = false;

        for (uint32_t ri = 0u; ri < cfg.rpo_count; ri++) {
            uint32_t hdr = cfg.rpo[ri];
            if (hdr == 0u) { continue; }
            uint32_t npred = cfg.pred_off[hdr + 1u] - cfg.pred_off[hdr];
            if (npred != 2u) { continue; }

            uint32_t hlast = fn->blocks[hdr].last_inst;
            if (hlast == ZEUS_IR_NONE || fn->insts[hlast].op != IR_BR) { continue; }
            uint32_t cond_id = fn->insts[hlast].a;
            uint32_t body = fn->insts[hlast].b;
            uint32_t exit_bb = fn->insts[hlast].c;
            if (body == hdr || body == exit_bb || exit_bb == hdr) { continue; }

            /* body must have sole pred hdr and end with unconditional jmp hdr */
            if ((cfg.pred_off[body + 1u] - cfg.pred_off[body]) != 1u ||
                cfg.pred_data[cfg.pred_off[body]] != hdr) {
                continue;
            }
            uint32_t blast = fn->blocks[body].last_inst;
            if (blast == ZEUS_IR_NONE || fn->insts[blast].op != IR_JMP ||
                fn->insts[blast].a != hdr) {
                continue;
            }

            /* Identify preheader pred */
            uint32_t p0 = cfg.pred_data[cfg.pred_off[hdr]];
            uint32_t p1 = cfg.pred_data[cfg.pred_off[hdr] + 1u];
            uint32_t pre = (p0 == body) ? p1 : ((p1 == body) ? p0 : ZEUS_IR_NONE);
            if (pre == ZEUS_IR_NONE || pre == hdr) { continue; }

            /* hdr must contain ONLY PHIs + cond_id + br */
            uint32_t phi_ids[16];
            uint32_t phi_pre_vals[16];
            uint32_t phi_body_vals[16];
            uint32_t phi_cnt = 0u;
            bool hdr_ok = true;
            for (uint32_t c = fn->blocks[hdr].first_inst; c != ZEUS_IR_NONE;
                 c = fn->insts[c].next_inst) {
                const ZeusIrInst *ins = &fn->insts[c];
                if (ins->op == IR_PHI) {
                    if (phi_cnt >= 16u || ins->arg_count != 4u) { hdr_ok = false; break; }
                    uint32_t pv = ZEUS_IR_NONE, bv = ZEUS_IR_NONE;
                    for (uint32_t k = 0u; k < 4u; k += 2u) {
                        uint32_t pb = fn->arg_pool[ins->arg_start + k];
                        uint32_t val = fn->arg_pool[ins->arg_start + k + 1u];
                        if (pb == pre) { pv = val; }
                        else if (pb == body) { bv = val; }
                    }
                    if (pv == ZEUS_IR_NONE || bv == ZEUS_IR_NONE) { hdr_ok = false; break; }
                    phi_ids[phi_cnt] = c;
                    phi_pre_vals[phi_cnt] = pv;
                    phi_body_vals[phi_cnt] = bv;
                    phi_cnt++;
                } else if (c != cond_id && c != hlast && ins->op != IR_CONST_I) {
                    hdr_ok = false;
                    break;
                }
            }
            if (!hdr_ok || phi_cnt == 0u) { continue; }

            /* Check cond_id: icmp slt/ult iv_phi, C_limit */
            const ZeusIrInst *cmp = &fn->insts[cond_id];
            if (cmp->block_id != hdr || cmp->op != IR_ICMP ||
                (cmp->cmp != IR_CMP_SLT && cmp->cmp != IR_CMP_ULT)) {
                continue;
            }
            if (cmp->b >= fn->inst_count || fn->insts[cmp->b].op != IR_CONST_I) { continue; }
            uint32_t iv_phi = cmp->a;
            int iv_idx = -1;
            for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                if (phi_ids[pi] == iv_phi) { iv_idx = (int)pi; break; }
            }
            if (iv_idx < 0) { continue; }
            ZeusIrType iv_ty = (ZeusIrType)fn->insts[iv_phi].type;
            if (iv_ty != IR_I8 && iv_ty != IR_I16 && iv_ty != IR_I32 && iv_ty != IR_I64) {
                continue;
            }
            uint32_t iv_init = phi_pre_vals[iv_idx];
            uint32_t iv_step_id = phi_body_vals[iv_idx];
            if (iv_init >= fn->inst_count || fn->insts[iv_init].op != IR_CONST_I ||
                fn->insts[iv_init].type != iv_ty || fn->insts[cmp->b].type != iv_ty) {
                continue;
            }
            if (iv_step_id >= fn->inst_count) { continue; }
            const ZeusIrInst *step_ins = &fn->insts[iv_step_id];
            bool step_ok = false;
            uint64_t step_u = 0u;
            if (step_ins->block_id == body && step_ins->op == IR_ADD) {
                if (step_ins->a == iv_phi && step_ins->b < fn->inst_count &&
                    fn->insts[step_ins->b].op == IR_CONST_I) {
                    step_u = unroll_mask_u(fn->insts[step_ins->b].imm_u64, iv_ty);
                    step_ok = (step_u >= 1u && step_u <= 1024u);
                } else if (step_ins->b == iv_phi && step_ins->a < fn->inst_count &&
                           fn->insts[step_ins->a].op == IR_CONST_I) {
                    step_u = unroll_mask_u(fn->insts[step_ins->a].imm_u64, iv_ty);
                    step_ok = (step_u >= 1u && step_u <= 1024u);
                }
            }
            if (!step_ok) {
                continue;
            }
            uint64_t diff = 0u;
            if (cmp->cmp == IR_CMP_SLT) {
                int64_t sv = unroll_sext_i(fn->insts[iv_init].imm_u64, iv_ty);
                int64_t lv = unroll_sext_i(fn->insts[cmp->b].imm_u64, iv_ty);
                if (lv <= sv) { continue; }
                int64_t max_s = (iv_ty == IR_I8) ? INT8_MAX
                                : (iv_ty == IR_I16 ? INT16_MAX
                                                   : (iv_ty == IR_I32 ? INT32_MAX : INT64_MAX));
                if (lv > max_s - (int64_t)step_u) { continue; }
                diff = (uint64_t)lv - (uint64_t)sv;
            } else {
                uint64_t sv = unroll_mask_u(fn->insts[iv_init].imm_u64, iv_ty);
                uint64_t lv = unroll_mask_u(fn->insts[cmp->b].imm_u64, iv_ty);
                if (lv <= sv) { continue; }
                uint64_t max_u = (iv_ty == IR_I8) ? UINT8_MAX
                                 : (iv_ty == IR_I16 ? UINT16_MAX
                                                    : (iv_ty == IR_I32 ? UINT32_MAX : UINT64_MAX));
                if (lv > max_u - step_u) { continue; }
                diff = lv - sv;
            }
            if ((diff % step_u) != 0u) { continue; }
            uint64_t trip_u = diff / step_u;
            if (trip_u < 2u || trip_u > 8u) {
                continue;
            }
            uint32_t trip = (uint32_t)trip_u;

            /* Check body contains small pure ALU/SIMD or non-volatile load/store sequence
             * (unrolling trip<=8 local-array/NEON loops exposes constant offsets to SROA + LDP!) */
            uint32_t body_ids[96];
            uint32_t body_cnt = 0u;
            bool body_ok = true;
            bool has_mem = false;
            uint32_t max_body = (trip <= 4u) ? 84u : 48u;
            for (uint32_t c = fn->blocks[body].first_inst; c != ZEUS_IR_NONE;
                 c = fn->insts[c].next_inst) {
                if (c == blast) { break; }
                const ZeusIrInst *bi = &fn->insts[c];
                bool mem_ok = ((bi->op == IR_LOAD || bi->op == IR_STORE ||
                                bi->op == IR_VLOAD || bi->op == IR_VSTORE) && !bi->is_volatile);
                if (mem_ok) { has_mem = true; }
                if (body_cnt >= max_body || (!is_unroll_pure_op(bi->op) && !mem_ok)) {
                    body_ok = false;
                    break;
                }
                body_ids[body_cnt++] = c;
            }
            if (!body_ok || body_cnt == 0u) { continue; }
            if (has_mem && (fn->inst_count >= 2000u || (uint64_t)trip * body_cnt > 448u)) {
                continue;
            }
            if (!has_mem && body_cnt > 14u) { continue; }

            /* Verify no body instruction escapes outside hdr/body */
            bool escapes = false;
            for (uint32_t b = 0u; b < fn->block_count && !escapes; b++) {
                if (b == body) { continue; }
                for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE && !escapes;
                     c = fn->insts[c].next_inst) {
                    const ZeusIrInst *ins = &fn->insts[c];
                    if (b == hdr && ins->op == IR_PHI) { continue; }
                    if (ins->op == IR_PHI) {
                        for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                            uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                            if (v < fn->inst_count && fn->insts[v].block_id == body) {
                                escapes = true;
                                break;
                            }
                        }
                    } else if (ins->op == IR_CALL) {
                        if (ins->sym.ptr == NULL && ins->a < fn->inst_count &&
                            fn->insts[ins->a].block_id == body) { escapes = true; }
                        for (uint32_t k = 0u; k < ins->arg_count; k++) {
                            uint32_t v = fn->arg_pool[ins->arg_start + k];
                            if (v < fn->inst_count && fn->insts[v].block_id == body) {
                                escapes = true;
                                break;
                            }
                        }
                    } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                        if (ins->a < fn->inst_count && fn->insts[ins->a].block_id == body) {
                            escapes = true;
                        }
                    } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                               ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                               ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                               ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                        if ((ins->a < fn->inst_count && fn->insts[ins->a].block_id == body) ||
                            (ins->b < fn->inst_count && fn->insts[ins->b].block_id == body) ||
                            (ins->c < fn->inst_count && fn->insts[ins->c].block_id == body)) {
                            escapes = true;
                        }
                    }
                }
            }
            if (escapes) { continue; }

            /* Unroll `trip` iterations straight into hdr before hlast! */
            uint32_t orig_ninst = fn->inst_count;
            uint32_t *vmap = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
            for (uint32_t i = 0u; i < orig_ninst; i++) { vmap[i] = i; }
            for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                vmap[phi_ids[pi]] = phi_pre_vals[pi];
            }

            for (uint32_t iter = 0u; iter < trip; iter++) {
                for (uint32_t bi = 0u; bi < body_cnt; bi++) {
                    uint32_t old_id = body_ids[bi];
                    ZeusIrInst tmpl = fn->insts[old_id]; /* Copy by value before alloc realloc */
                    ZeusIrInst *ni = zeus_ir_alloc_inst(fn, (ZeusIrOp)tmpl.op, (ZeusIrType)tmpl.type);
                    ni->cmp = tmpl.cmp;
                    ni->is_volatile = tmpl.is_volatile;
                    if (tmpl.op == IR_SYM_ADDR || tmpl.op == IR_GLOBAL_ADDR ||
                        tmpl.op == IR_TLS_ADDR || tmpl.op == IR_CALL) {
                        ni->sym = tmpl.sym;
                        ni->call = tmpl.call;
                    } else {
                        ni->imm_u64 = tmpl.imm_u64;
                        ni->imm_f64 = tmpl.imm_f64;
                    }
                    if (tmpl.op != IR_CONST_I && tmpl.op != IR_CONST_F &&
                        tmpl.op != IR_SYM_ADDR && tmpl.op != IR_GLOBAL_ADDR &&
                        tmpl.op != IR_TLS_ADDR) {
                        if (tmpl.a < orig_ninst) { ni->a = vmap[tmpl.a]; }
                        if (tmpl.b < orig_ninst) { ni->b = vmap[tmpl.b]; }
                        if (tmpl.c < orig_ninst) { ni->c = vmap[tmpl.c]; }
                    }
                    uint32_t new_id = ni->id;
                    zeus_ir_insert_before(fn, hlast, new_id);
                    vmap[old_id] = new_id;
                }
                /* Parallel PHI update for next iteration */
                uint32_t next_phi_vals[16];
                for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                    uint32_t bv = phi_body_vals[pi];
                    next_phi_vals[pi] = bv < orig_ninst ? vmap[bv] : bv;
                }
                for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                    vmap[phi_ids[pi]] = next_phi_vals[pi];
                }
            }

            /* Replace all uses of hdr PHIs with their final unrolled values */
            uint32_t *rep = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, fn->inst_count);
            for (uint32_t i = 0u; i < fn->inst_count; i++) { rep[i] = ZEUS_IR_NONE; }
            for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                rep[phi_ids[pi]] = vmap[phi_ids[pi]];
            }
            zeus_opt_apply_replacements(fn, rep);

            /* Remove old PHIs, cond_id, and body; rewrite hdr br -> jmp exit_bb */
            for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                zeus_ir_unlink_inst(fn, phi_ids[pi]);
            }
            zeus_ir_unlink_inst(fn, cond_id);
            fn->insts[hlast].op = IR_JMP;
            fn->insts[hlast].a = exit_bb;
            fn->insts[hlast].b = ZEUS_IR_NONE;
            fn->insts[hlast].c = ZEUS_IR_NONE;
            while (fn->blocks[body].first_inst != ZEUS_IR_NONE) {
                zeus_ir_unlink_inst(fn, fn->blocks[body].first_inst);
            }

            changed = true;
            any_changed = true;
            break;
        }
        if (!changed) { break; }
    }

    return any_changed;
}

/* =========================================================================
 * Pass 5g: 4x Runtime Unrolling for Tight Single-Block Store Loops (-O2)
 * ========================================================================= */

static ZeusIrCmp flip_icmp_pred(ZeusIrCmp c) {
    switch (c) {
        case IR_CMP_SLT: return IR_CMP_SGT;
        case IR_CMP_SLE: return IR_CMP_SGE;
        case IR_CMP_SGT: return IR_CMP_SLT;
        case IR_CMP_SGE: return IR_CMP_SLE;
        case IR_CMP_ULT: return IR_CMP_UGT;
        case IR_CMP_ULE: return IR_CMP_UGE;
        case IR_CMP_UGT: return IR_CMP_ULT;
        case IR_CMP_UGE: return IR_CMP_ULE;
        default: return c;
    }
}

static ZeusIrCmp invert_icmp_pred(ZeusIrCmp c) {
    switch (c) {
        case IR_CMP_EQ:  return IR_CMP_NE;
        case IR_CMP_NE:  return IR_CMP_EQ;
        case IR_CMP_SLT: return IR_CMP_SGE;
        case IR_CMP_SLE: return IR_CMP_SGT;
        case IR_CMP_SGT: return IR_CMP_SLE;
        case IR_CMP_SGE: return IR_CMP_SLT;
        case IR_CMP_ULT: return IR_CMP_UGE;
        case IR_CMP_ULE: return IR_CMP_UGT;
        case IR_CMP_UGT: return IR_CMP_ULE;
        case IR_CMP_UGE: return IR_CMP_ULT;
        default: return c;
    }
}

static bool unroll_const_trip4_loops(ZeusIrFunc *fn, ZeusArena *ar) {
    bool any_changed = false;
    uint32_t orig_blocks = fn->block_count;
    uint32_t unrolled_cnt = 0u;

    for (uint32_t round = 0u; round < 6u && unrolled_cnt < 6u; round++) {
        CfgInfo cfg;
        zeus_opt_cfg_build(fn, ar, &cfg);
        uint32_t nb = fn->block_count;
        bool did_one = false;

        for (uint32_t L = 1u; L < orig_blocks && L < nb && !did_one; L++) {
            uint32_t lterm_id = fn->blocks[L].last_inst;
            if (lterm_id == ZEUS_IR_NONE || fn->insts[lterm_id].op != IR_BR) { continue; }
            uint32_t tbb = fn->insts[lterm_id].b;
            uint32_t ebb = fn->insts[lterm_id].c;
            bool cont_is_true = false;
            if (tbb == L && ebb != L) { cont_is_true = true; }
            else if (ebb == L && tbb != L) { cont_is_true = false; }
            else { continue; }

            if ((cfg.pred_off[L + 1u] - cfg.pred_off[L]) != 2u) { continue; }
            uint32_t p0 = cfg.pred_data[cfg.pred_off[L]];
            uint32_t p1 = cfg.pred_data[cfg.pred_off[L] + 1u];
            uint32_t pre = (p0 == L) ? p1 : (p1 == L ? p0 : ZEUS_IR_NONE);
            if (pre == ZEUS_IR_NONE || pre == L) { continue; }

            /* Collect 1..12 PHIs in L */
            uint32_t phi_ids[12];
            uint32_t phi_init[12];
            uint32_t phi_next[12];
            uint32_t phi_back_k[12];
            uint32_t phi_cnt = 0u;
            bool phis_ok = true;
            uint32_t first_non_phi = fn->blocks[L].first_inst;
            while (first_non_phi != ZEUS_IR_NONE && fn->insts[first_non_phi].op == IR_PHI) {
                const ZeusIrInst *pi = &fn->insts[first_non_phi];
                if (phi_cnt >= 12u || pi->arg_count != 4u) { phis_ok = false; break; }
                uint32_t iv0 = ZEUS_IR_NONE, nv0 = ZEUS_IR_NONE, bk = UINT32_MAX;
                for (uint32_t k = 0u; k < 4u; k += 2u) {
                    uint32_t pb = fn->arg_pool[pi->arg_start + k];
                    uint32_t pv = fn->arg_pool[pi->arg_start + k + 1u];
                    if (pb == pre) { iv0 = pv; }
                    else if (pb == L) { nv0 = pv; bk = k; }
                }
                if (iv0 == ZEUS_IR_NONE || nv0 == ZEUS_IR_NONE || bk == UINT32_MAX) {
                    phis_ok = false;
                    break;
                }
                phi_ids[phi_cnt] = first_non_phi;
                phi_init[phi_cnt] = iv0;
                phi_next[phi_cnt] = nv0;
                phi_back_k[phi_cnt] = bk;
                phi_cnt++;
                first_non_phi = pi->next_inst;
            }
            if (!phis_ok || phi_cnt == 0u || first_non_phi == ZEUS_IR_NONE) { continue; }

            /* Match loop condition: icmp slt/sle/ult/ule iv_next, const_limit right before lterm */
            uint32_t cmp_id = fn->insts[lterm_id].a;
            if (cmp_id >= fn->inst_count || fn->insts[cmp_id].block_id != L ||
                fn->insts[cmp_id].op != IR_ICMP ||
                fn->insts[cmp_id].next_inst != lterm_id) {
                continue;
            }
            ZeusIrCmp norm_cmp = cont_is_true ? fn->insts[cmp_id].cmp
                                             : invert_icmp_pred(fn->insts[cmp_id].cmp);
            uint32_t cmp_lhs = fn->insts[cmp_id].a;
            uint32_t cmp_rhs = fn->insts[cmp_id].b;
            bool iv_on_lhs = true;
            uint32_t iv_next = cmp_lhs;
            uint32_t limit_id = cmp_rhs;
            if (limit_id >= fn->inst_count || fn->insts[limit_id].op != IR_CONST_I) {
                if (cmp_lhs < fn->inst_count && fn->insts[cmp_lhs].op == IR_CONST_I) {
                    iv_on_lhs = false;
                    iv_next = cmp_rhs;
                    limit_id = cmp_lhs;
                    norm_cmp = flip_icmp_pred(norm_cmp);
                } else {
                    continue;
                }
            }
            if (norm_cmp != IR_CMP_SLT && norm_cmp != IR_CMP_SLE &&
                norm_cmp != IR_CMP_ULT && norm_cmp != IR_CMP_ULE) {
                continue;
            }

            /* Find induction-variable PHI matching iv_next = add(iv_phi, const 1) */
            int iv_idx = -1;
            for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                if (phi_next[pi] == iv_next) { iv_idx = (int)pi; break; }
            }
            if (iv_idx < 0) { continue; }
            uint32_t iv_id = phi_ids[iv_idx];
            ZeusIrType iv_ty = fn->insts[iv_id].type;
            if (iv_ty != IR_I32 && iv_ty != IR_I64) { continue; }
            if (phi_init[iv_idx] >= fn->inst_count ||
                fn->insts[phi_init[iv_idx]].op != IR_CONST_I) {
                continue;
            }
            if (iv_next >= fn->inst_count || fn->insts[iv_next].block_id != L ||
                fn->insts[iv_next].op != IR_ADD || fn->insts[iv_next].type != iv_ty) {
                continue;
            }
            uint32_t step_id = ZEUS_IR_NONE;
            if (fn->insts[iv_next].a == iv_id) { step_id = fn->insts[iv_next].b; }
            else if (fn->insts[iv_next].b == iv_id) { step_id = fn->insts[iv_next].a; }
            else { continue; }
            if (step_id >= fn->inst_count || fn->insts[step_id].op != IR_CONST_I) {
                continue;
            }
            uint64_t step_u = unroll_mask_u(fn->insts[step_id].imm_u64, iv_ty);
            if (step_u < 1u || step_u > 1024u) {
                continue;
            }

            /* Compute exact constant trip count (supports full unroll 2..8 or 4x unroll) */
            uint64_t trip = 0u;
            bool is_signed = (norm_cmp == IR_CMP_SLT || norm_cmp == IR_CMP_SLE);
            bool is_le = (norm_cmp == IR_CMP_SLE || norm_cmp == IR_CMP_ULE);
            if (is_signed) {
                int64_t sv = (iv_ty == IR_I32)
                                 ? (int64_t)(int32_t)fn->insts[phi_init[iv_idx]].imm_u64
                                 : (int64_t)fn->insts[phi_init[iv_idx]].imm_u64;
                int64_t lv = (iv_ty == IR_I32)
                                 ? (int64_t)(int32_t)fn->insts[limit_id].imm_u64
                                 : (int64_t)fn->insts[limit_id].imm_u64;
                if (lv <= sv) { continue; }
                int64_t max_s = (iv_ty == IR_I32) ? INT32_MAX : INT64_MAX;
                if (lv > max_s - (int64_t)step_u) { continue; }
                uint64_t diff = (uint64_t)lv - (uint64_t)sv;
                if (is_le) {
                    if (step_u != 1u || diff == UINT64_MAX) { continue; }
                    diff++;
                }
                if ((diff % step_u) != 0u) { continue; }
                if (iv_ty == IR_I32 && diff > (uint64_t)((int64_t)INT32_MAX - sv)) { continue; }
                trip = diff / step_u;
            } else {
                uint64_t sv = (iv_ty == IR_I32)
                                  ? (uint64_t)(uint32_t)fn->insts[phi_init[iv_idx]].imm_u64
                                  : fn->insts[phi_init[iv_idx]].imm_u64;
                uint64_t lv = (iv_ty == IR_I32)
                                  ? (uint64_t)(uint32_t)fn->insts[limit_id].imm_u64
                                  : fn->insts[limit_id].imm_u64;
                if (lv <= sv) { continue; }
                uint64_t max_u = (iv_ty == IR_I32) ? UINT32_MAX : UINT64_MAX;
                if (lv > max_u - step_u) { continue; }
                uint64_t diff = lv - sv;
                if (is_le) {
                    if (step_u != 1u || diff == UINT64_MAX) { continue; }
                    diff++;
                }
                if ((diff % step_u) != 0u) { continue; }
                if (iv_ty == IR_I32 && (sv + diff > UINT32_MAX)) { continue; }
                trip = diff / step_u;
            }
            if (trip < 2u || trip > 256u) { continue; }
            if (trip > 8u && (trip % 4u) != 0u) { continue; }

            /* Collect body instructions (<= 112, pure/SIMD + loads/stores, no calls/atomics/volatiles) */
            uint32_t body_ids[112];
            uint32_t body_cnt = 0u;
            bool ok = true;
            bool has_fp_arith = false, has_load = false, has_store = false, has_vec = false;
            for (uint32_t c = first_non_phi; c != ZEUS_IR_NONE && c != lterm_id;
                 c = fn->insts[c].next_inst) {
                if (c == cmp_id) { continue; }
                const ZeusIrInst *ci = &fn->insts[c];
                if (ci->op == IR_CALL || ci->op == IR_ALLOCA || ci->op == IR_DYN_ALLOCA ||
                    ci->op == IR_VA_START || ci->op == IR_VA_ARG || ci->op == IR_BLOCK_ADDR ||
                    ci->op == IR_FRAME_ADDR || ci->op == IR_SRET_PTR || zeus_ir_op_is_atomic((ZeusIrOp)ci->op) ||
                    ((ci->op == IR_LOAD || ci->op == IR_STORE ||
                      ci->op == IR_VLOAD || ci->op == IR_VSTORE) && ci->is_volatile)) {
                    ok = false;
                    break;
                }
                if (zeus_ir_type_is_vec((ZeusIrType)ci->type) ||
                    ci->op == IR_VLOAD || ci->op == IR_VSTORE ||
                    ci->op == IR_VREDUCE_ADD || ci->op == IR_VNEON) {
                    has_vec = true;
                }
                if (ci->op == IR_FADD || ci->op == IR_FSUB || ci->op == IR_FMUL || ci->op == IR_FDIV) {
                    has_fp_arith = true;
                } else if (ci->op == IR_LOAD) {
                    has_load = true;
                } else if (ci->op == IR_STORE) {
                    has_store = true;
                }
                if (body_cnt >= 112u) { ok = false; break; }
                body_ids[body_cnt++] = c;
            }
            /* Leave counted FP array loops with trip >= 32 for Stage-3 NEON/SSE/AVX2 auto_vectorize! */
            if (!ok || body_cnt == 0u || (has_fp_arith && has_load && has_store && trip >= 32u)) {
                continue;
            }
            if (!has_vec && ((trip % 4u) != 0u || trip < 4u)) {
                continue;
            }
            uint32_t max_full_body = (has_vec && trip <= 4u) ? 104u : 48u;
            bool full_unroll = (trip <= 8u && (!has_fp_arith || (has_vec && trip <= 4u)) &&
                                body_cnt <= max_full_body &&
                                (uint64_t)trip * body_cnt <= (has_vec ? 448u : 384u) &&
                                fn->inst_count < (has_vec ? 2400u : 1600u));
            if (!full_unroll && (trip < 4u || (trip % 4u) != 0u || body_cnt > 64u ||
                                 (trip == 4u && (has_fp_arith || body_cnt > 48u || fn->inst_count >= 1600u)))) {
                continue;
            }

            /* Ensure cmp_id is not used anywhere else (only by lterm_id) */
            bool cmp_used_elsewhere = false;
            for (uint32_t b = 0u; b < nb && !cmp_used_elsewhere; b++) {
                for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                     c = fn->insts[c].next_inst) {
                    if (c == lterm_id) { continue; }
                    uint8_t hit = 0u;
                    if (zeus_opt_inst_uses_any(fn, c, &cmp_id, 1u, &hit)) {
                        cmp_used_elsewhere = true;
                        break;
                    }
                }
            }
            if (cmp_used_elsewhere) { continue; }

            /* Unroll (full_unroll ? trip : 4) copies in-place right before cmp_id */
            uint32_t orig_ninst = fn->inst_count;
            uint32_t *vmap = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
            for (uint32_t i = 0u; i < orig_ninst; i++) { vmap[i] = i; }

            if (full_unroll) {
                /* Seed vmap[phi_id] = phi_init BEFORE cloning copies 1..trip-1 so cross-PHI
                 * recurrences resolve cleanly, while leaving body_ids[] untouched as templates! */
                for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                    vmap[phi_ids[pi]] = phi_init[pi];
                }
            }

            uint32_t unroll_n = full_unroll ? (uint32_t)trip : 4u;
            for (uint32_t copy = 1u; copy < unroll_n; copy++) {
                uint32_t next_phi_vals[12];
                for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                    uint32_t nv = phi_next[pi];
                    next_phi_vals[pi] = (nv < orig_ninst) ? vmap[nv] : nv;
                }
                for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                    vmap[phi_ids[pi]] = next_phi_vals[pi];
                }
                for (uint32_t bi = 0u; bi < body_cnt; bi++) {
                    uint32_t old_id = body_ids[bi];
                    ZeusIrInst tmpl = fn->insts[old_id];
                    ZeusIrInst *ni = zeus_ir_alloc_inst(fn, (ZeusIrOp)tmpl.op, (ZeusIrType)tmpl.type);
                    uint32_t new_id = ni->id;
                    ni->cmp = tmpl.cmp;
                    ni->is_volatile = tmpl.is_volatile;
                    if (tmpl.op == IR_SYM_ADDR || tmpl.op == IR_GLOBAL_ADDR ||
                        tmpl.op == IR_TLS_ADDR || tmpl.op == IR_CALL) {
                        ni->sym = tmpl.sym;
                        ni->call = tmpl.call;
                    } else {
                        ni->imm_u64 = tmpl.imm_u64;
                        ni->imm_f64 = tmpl.imm_f64;
                    }
                    if (tmpl.op != IR_CONST_I && tmpl.op != IR_CONST_F &&
                        tmpl.op != IR_SYM_ADDR && tmpl.op != IR_GLOBAL_ADDR &&
                        tmpl.op != IR_TLS_ADDR) {
                        if (tmpl.a < orig_ninst) { ni->a = vmap[tmpl.a]; }
                        if (tmpl.b < orig_ninst) { ni->b = vmap[tmpl.b]; }
                        if (tmpl.c < orig_ninst) { ni->c = vmap[tmpl.c]; }
                    }
                    zeus_ir_insert_before(fn, cmp_id, new_id);
                    vmap[old_id] = new_id;
                }
            }

            if (full_unroll) {
                /* Now rewrite copy 0's uses of phi_ids[pi] -> phi_init[pi] and drop backedge! */
                for (uint32_t bi = 0u; bi < body_cnt; bi++) {
                    ZeusIrInst *ins0 = &fn->insts[body_ids[bi]];
                    if (ins0->op != IR_CONST_I && ins0->op != IR_CONST_F &&
                        ins0->op != IR_SYM_ADDR && ins0->op != IR_GLOBAL_ADDR &&
                        ins0->op != IR_TLS_ADDR) {
                        for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                            if (ins0->a == phi_ids[pi]) { ins0->a = phi_init[pi]; }
                            if (ins0->b == phi_ids[pi]) { ins0->b = phi_init[pi]; }
                            if (ins0->c == phi_ids[pi]) { ins0->c = phi_init[pi]; }
                        }
                    }
                }
                uint32_t exit_bb = cont_is_true ? ebb : tbb;
                for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                    zeus_ir_unlink_inst(fn, phi_ids[pi]);
                }
                zeus_ir_unlink_inst(fn, cmp_id);
                fn->insts[lterm_id].op = IR_JMP;
                fn->insts[lterm_id].a = exit_bb;
                fn->insts[lterm_id].b = ZEUS_IR_NONE;
                fn->insts[lterm_id].c = ZEUS_IR_NONE;
            } else {
                /* Update L's PHI backedges to final-copy values */
                for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                    uint32_t nv = phi_next[pi];
                    uint32_t final_nv = (nv < orig_ninst) ? vmap[nv] : nv;
                    fn->arg_pool[fn->insts[phi_ids[pi]].arg_start + phi_back_k[pi] + 1u] = final_nv;
                }
                /* Update loop exit compare to test final-copy iv_next */
                uint32_t final_iv_next = vmap[iv_next];
                if (iv_on_lhs) { fn->insts[cmp_id].a = final_iv_next; }
                else { fn->insts[cmp_id].b = final_iv_next; }
            }

            /* Rewrite any external uses (in blocks b != L) of values defined in L to final-copy vmap */
            for (uint32_t b = 0u; b < nb; b++) {
                if (b == L) { continue; }
                for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                     c = fn->insts[c].next_inst) {
                    ZeusIrInst *ins = &fn->insts[c];
                    if (ins->op == IR_PHI) {
                        for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                            uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                            if (v < orig_ninst && fn->insts[v].block_id == L) {
                                fn->arg_pool[ins->arg_start + k + 1u] = vmap[v];
                            }
                        }
                    } else if (ins->op == IR_CALL) {
                        if (ins->sym.ptr == NULL && ins->a < orig_ninst &&
                            fn->insts[ins->a].block_id == L) {
                            ins->a = vmap[ins->a];
                        }
                        if (ins->call_ret_ptr < orig_ninst &&
                            fn->insts[ins->call_ret_ptr].block_id == L) {
                            ins->call_ret_ptr = vmap[ins->call_ret_ptr];
                        }
                        for (uint32_t k = 0u; k < ins->arg_count; k++) {
                            uint32_t v = fn->arg_pool[ins->arg_start + k];
                            if (v < orig_ninst && fn->insts[v].block_id == L) {
                                fn->arg_pool[ins->arg_start + k] = vmap[v];
                            }
                        }
                    } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                               ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                        if (ins->a < orig_ninst && fn->insts[ins->a].block_id == L) {
                            ins->a = vmap[ins->a];
                        }
                    } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                               ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                               ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                               ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                        if (ins->a < orig_ninst && fn->insts[ins->a].block_id == L) {
                            ins->a = vmap[ins->a];
                        }
                        if (ins->b < orig_ninst && fn->insts[ins->b].block_id == L) {
                            ins->b = vmap[ins->b];
                        }
                        if (ins->c < orig_ninst && fn->insts[ins->c].block_id == L) {
                            ins->c = vmap[ins->c];
                        }
                    }
                }
            }

            did_one = true;
            any_changed = true;
            unrolled_cnt++;
        }
        if (!did_one) { break; }
    }
    return any_changed;
}

bool zeus_opt_pass_unroll_runtime_loops(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar) {
    if (fn->block_count < 2u || fn->inst_count == 0u || fn->inst_count > 4096u) {
        return false;
    }

    /* Fast O(nb) pre-check: skip zeus_opt_cfg_build completely if no block has a self-loop IR_BR */
    bool has_self_loop = false;
    for (uint32_t L = 1u; L < fn->block_count; L++) {
        uint32_t lt = fn->blocks[L].last_inst;
        if (lt != ZEUS_IR_NONE && fn->insts[lt].op == IR_BR &&
            (fn->insts[lt].b == L || fn->insts[lt].c == L) &&
            fn->insts[lt].b != fn->insts[lt].c) {
            has_self_loop = true;
            break;
        }
    }
    if (!has_self_loop) {
        return false;
    }

    bool any_changed = unroll_const_trip4_loops(fn, ar);
    uint32_t orig_blocks = fn->block_count;
    uint32_t unrolled_cnt = 0u;

    for (uint32_t round = 0u; round < 8u && unrolled_cnt < 8u; round++) {
        CfgInfo cfg;
        zeus_opt_cfg_build(fn, ar, &cfg);
        uint32_t nb = fn->block_count;
        bool did_one = false;

        for (uint32_t L = 1u; L < orig_blocks && L < nb && !did_one; L++) {
            uint32_t lterm_id = fn->blocks[L].last_inst;
            if (lterm_id == ZEUS_IR_NONE || fn->insts[lterm_id].op != IR_BR) { continue; }
            uint32_t tbb = fn->insts[lterm_id].b;
            uint32_t ebb = fn->insts[lterm_id].c;
            bool cont_is_true = false;
            if (tbb == L && ebb != L) { cont_is_true = true; }
            else if (ebb == L && tbb != L) { cont_is_true = false; }
            else { continue; }

            /* L must have exactly 2 predecessors: pre (outside) and L (self backedge) */
            if ((cfg.pred_off[L + 1u] - cfg.pred_off[L]) != 2u) { continue; }
            uint32_t p0 = cfg.pred_data[cfg.pred_off[L]];
            uint32_t p1 = cfg.pred_data[cfg.pred_off[L] + 1u];
            uint32_t pre = (p0 == L) ? p1 : (p1 == L ? p0 : ZEUS_IR_NONE);
            if (pre == ZEUS_IR_NONE || pre == L) { continue; }
            uint32_t pterm_id = fn->blocks[pre].last_inst;
            if (pterm_id == ZEUS_IR_NONE) { continue; }
            ZeusIrOp ptop = fn->insts[pterm_id].op;
            if (ptop != IR_JMP && ptop != IR_BR) { continue; }

            /* Must have exactly 1 PHI (the induction variable) of type IR_I32 or IR_I64 */
            uint32_t iv_id = fn->blocks[L].first_inst;
            if (iv_id == ZEUS_IR_NONE || fn->insts[iv_id].op != IR_PHI) { continue; }
            uint32_t second = fn->insts[iv_id].next_inst;
            if (second == ZEUS_IR_NONE || fn->insts[second].op == IR_PHI) { continue; }
            ZeusIrType iv_ty = fn->insts[iv_id].type;
            if ((iv_ty != IR_I32 && iv_ty != IR_I64) || fn->insts[iv_id].arg_count != 4u) {
                continue;
            }

            uint32_t iv_init = ZEUS_IR_NONE, iv_next = ZEUS_IR_NONE;
            for (uint32_t k = 0u; k < 4u; k += 2u) {
                uint32_t pb = fn->arg_pool[fn->insts[iv_id].arg_start + k];
                uint32_t pv = fn->arg_pool[fn->insts[iv_id].arg_start + k + 1u];
                if (pb == pre) { iv_init = pv; }
                else if (pb == L) { iv_next = pv; }
            }
            if (iv_init == ZEUS_IR_NONE || iv_next == ZEUS_IR_NONE ||
                fn->insts[iv_next].block_id != L || fn->insts[iv_next].op != IR_ADD ||
                fn->insts[iv_next].type != iv_ty) {
                continue;
            }
            uint32_t step_id = ZEUS_IR_NONE;
            if (fn->insts[iv_next].a == iv_id) { step_id = fn->insts[iv_next].b; }
            else if (fn->insts[iv_next].b == iv_id) { step_id = fn->insts[iv_next].a; }
            else { continue; }
            if (step_id >= fn->inst_count ||
                (fn->insts[step_id].block_id == L && fn->insts[step_id].op != IR_CONST_I)) {
                continue;
            }

            /* Condition must be IR_ICMP comparing iv_next against loop-invariant limit */
            uint32_t cmp_id = fn->insts[lterm_id].a;
            if (cmp_id >= fn->inst_count || fn->insts[cmp_id].block_id != L ||
                fn->insts[cmp_id].op != IR_ICMP) {
                continue;
            }
            ZeusIrCmp norm_cmp = cont_is_true ? fn->insts[cmp_id].cmp
                                             : invert_icmp_pred(fn->insts[cmp_id].cmp);
            uint32_t limit_id = ZEUS_IR_NONE;
            if (fn->insts[cmp_id].a == iv_next) {
                limit_id = fn->insts[cmp_id].b;
            } else if (fn->insts[cmp_id].b == iv_next) {
                limit_id = fn->insts[cmp_id].a;
                norm_cmp = flip_icmp_pred(norm_cmp);
            } else {
                continue;
            }
            if (limit_id >= fn->inst_count || fn->insts[limit_id].block_id == L ||
                fn->insts[limit_id].type != iv_ty) {
                continue;
            }
            if (norm_cmp != IR_CMP_SLT && norm_cmp != IR_CMP_SLE &&
                norm_cmp != IR_CMP_ULT && norm_cmp != IR_CMP_ULE) {
                continue;
            }

            /* Inspect L body: small (<= 12 insts), >= 1 IR_STORE, no calls/divs,
             * and no instruction in L escapes outside L. */
            uint32_t body_ids[16];
            uint32_t body_cnt = 0u;
            uint32_t store_cnt = 0u;
            bool ok = true;
            for (uint32_t c = second; c != ZEUS_IR_NONE && c != lterm_id;
                 c = fn->insts[c].next_inst) {
                if (c == iv_next || c == cmp_id) { continue; }
                if (fn->insts[c].is_volatile) {
                    ok = false;
                    break;
                }
                ZeusIrOp op = fn->insts[c].op;
                if (op == IR_STORE) {
                    store_cnt++;
                } else if (op != IR_LOAD && !zeus_opt_is_rotatable_hdr_op(op)) {
                    ok = false;
                    break;
                }
                if (body_cnt >= 12u) { ok = false; break; }
                body_ids[body_cnt++] = c;
            }
            if (!ok || store_cnt == 0u || body_cnt == 0u) { continue; }

            /* Verify no value defined inside L is used by any instruction outside L */
            uint32_t l_all[16];
            uint32_t l_all_cnt = 0u;
            l_all[l_all_cnt++] = iv_id;
            l_all[l_all_cnt++] = iv_next;
            l_all[l_all_cnt++] = cmp_id;
            for (uint32_t i = 0u; i < body_cnt; i++) { l_all[l_all_cnt++] = body_ids[i]; }

            bool escapes = false;
            uint8_t dummy_hits[16];
            memset(dummy_hits, 0, sizeof(dummy_hits));
            for (uint32_t b = 0u; b < nb && !escapes; b++) {
                if (b == L) { continue; }
                for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                     c = fn->insts[c].next_inst) {
                    if (zeus_opt_inst_uses_any(fn, c, l_all, l_all_cnt, dummy_hits)) {
                        escapes = true;
                        break;
                    }
                }
            }
            if (escapes) { continue; }
            /* Also ensure iv_next is not used by any body instruction before the loop test */
            bool body_uses_next = false;
            for (uint32_t i = 0u; i < body_cnt; i++) {
                const ZeusIrInst *bi = &fn->insts[body_ids[i]];
                if (bi->a == iv_next || bi->b == iv_next || bi->c == iv_next) {
                    body_uses_next = true;
                    break;
                }
            }
            if (body_uses_next) { continue; }

            /* === FAST PATH: 32-byte/iter 64-bit word fill for byte-fill loops
             *     `for (i = init; i <=/< lim; i += 1) base[i] = const_byte;` === */
            bool is_signed = (norm_cmp == IR_CMP_SLT || norm_cmp == IR_CMP_SLE);
            if (store_cnt == 1u && fn->insts[step_id].op == IR_CONST_I &&
                fn->insts[step_id].imm_u64 == 1u) {
                uint32_t st_id = ZEUS_IR_NONE;
                bool has_load = false;
                for (uint32_t i = 0u; i < body_cnt; i++) {
                    if (fn->insts[body_ids[i]].op == IR_STORE) { st_id = body_ids[i]; }
                    else if (fn->insts[body_ids[i]].op == IR_LOAD) { has_load = true; }
                }
                if (!has_load && st_id != ZEUS_IR_NONE) {
                    uint32_t st_ptr = fn->insts[st_id].a;
                    uint32_t st_val = fn->insts[st_id].b;
                    bool val_const = (st_val < fn->inst_count && fn->insts[st_val].op == IR_CONST_I);
                    bool val_inv = (st_val < fn->inst_count &&
                                    (val_const || fn->insts[st_val].block_id != L));
                    if (val_inv && fn->insts[st_val].type == IR_I8 &&
                        st_ptr < fn->inst_count && fn->insts[st_ptr].block_id == L &&
                        fn->insts[st_ptr].op == IR_INTTOPTR) {
                        uint32_t add_id = fn->insts[st_ptr].a;
                        if (add_id < fn->inst_count && fn->insts[add_id].block_id == L &&
                            fn->insts[add_id].op == IR_ADD && fn->insts[add_id].type == IR_I64) {
                            uint32_t op_a = fn->insts[add_id].a;
                            uint32_t op_b = fn->insts[add_id].b;
                            uint32_t base_i64 = ZEUS_IR_NONE;
                            uint32_t base_ptr = ZEUS_IR_NONE;
                            bool idx_ok = false;
                            for (int side = 0; side < 2 && !idx_ok; side++) {
                                uint32_t cand_idx = (side == 0) ? op_a : op_b;
                                uint32_t cand_base = (side == 0) ? op_b : op_a;
                                bool matches_iv = false;
                                if (iv_ty == IR_I64 && cand_idx == iv_id) {
                                    matches_iv = true;
                                } else if (iv_ty == IR_I32 && cand_idx < fn->inst_count &&
                                           fn->insts[cand_idx].block_id == L &&
                                           fn->insts[cand_idx].a == iv_id &&
                                           ((is_signed && fn->insts[cand_idx].op == IR_SEXT) ||
                                            (!is_signed && fn->insts[cand_idx].op == IR_ZEXT))) {
                                    matches_iv = true;
                                }
                                if (!matches_iv || cand_base >= fn->inst_count) { continue; }
                                if (fn->insts[cand_base].block_id != L) {
                                    base_i64 = cand_base;
                                    idx_ok = true;
                                } else if (fn->insts[cand_base].op == IR_PTRTOINT &&
                                           fn->insts[cand_base].a < fn->inst_count &&
                                           fn->insts[fn->insts[cand_base].a].block_id != L) {
                                    base_ptr = fn->insts[cand_base].a;
                                    idx_ok = true;
                                }
                            }
                            if (idx_ok) {
                                uint64_t val8 = val_const ? (fn->insts[st_val].imm_u64 & 0xffu) : 0u;
                                uint64_t word64 = val8 * UINT64_C(0x0101010101010101);
                                bool use_simd_fill = (target != NULL && target->arch == ZEUS_ARCH_ARM64);
                                uint64_t fill_step = use_simd_fill ? 64u : 32u;
                                uint32_t pre_u4 = zeus_ir_new_block(fn);
                                uint32_t u4_loop = zeus_ir_new_block(fn);

                                if (ptop == IR_JMP) {
                                    fn->insts[pterm_id].a = pre_u4;
                                } else {
                                    if (fn->insts[pterm_id].b == L) { fn->insts[pterm_id].b = pre_u4; }
                                    if (fn->insts[pterm_id].c == L) { fn->insts[pterm_id].c = pre_u4; }
                                }

                                if (base_i64 == ZEUS_IR_NONE) {
                                    ZeusIrInst *bp = zeus_ir_alloc_inst(fn, IR_PTRTOINT, IR_I64);
                                    bp->a = base_ptr;
                                    base_i64 = bp->id;
                                    zeus_ir_append_inst(fn, pre_u4, base_i64);
                                }
                                uint32_t cw_id = ZEUS_IR_NONE;
                                if (use_simd_fill) {
                                    uint32_t cb_id = st_val;
                                    if (val_const) {
                                        ZeusIrInst *cb = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I8);
                                        cb->imm_u64 = val8;
                                        cb_id = cb->id;
                                        zeus_ir_append_inst(fn, pre_u4, cb_id);
                                    }
                                    ZeusIrInst *vs = zeus_ir_alloc_inst(fn, IR_VSPLAT, IR_V16I8);
                                    vs->a = cb_id;
                                    cw_id = vs->id;
                                    zeus_ir_append_inst(fn, pre_u4, cw_id);
                                } else if (val_const) {
                                    ZeusIrInst *cw = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                                    cw->imm_u64 = word64;
                                    cw_id = cw->id;
                                    zeus_ir_append_inst(fn, pre_u4, cw_id);
                                } else {
                                    ZeusIrInst *zx = zeus_ir_alloc_inst(fn, IR_ZEXT, IR_I64);
                                    zx->a = st_val;
                                    uint32_t zx_id = zx->id;
                                    zeus_ir_append_inst(fn, pre_u4, zx_id);
                                    ZeusIrInst *cmul = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                                    cmul->imm_u64 = UINT64_C(0x0101010101010101);
                                    uint32_t cmul_id = cmul->id;
                                    zeus_ir_append_inst(fn, pre_u4, cmul_id);
                                    ZeusIrInst *mw = zeus_ir_alloc_inst(fn, IR_MUL, IR_I64);
                                    mw->a = zx_id;
                                    mw->b = cmul_id;
                                    cw_id = mw->id;
                                    zeus_ir_append_inst(fn, pre_u4, cw_id);
                                }

                                ZeusIrInst *c32 = zeus_ir_alloc_inst(fn, IR_CONST_I, iv_ty);
                                c32->imm_u64 = fill_step;
                                uint32_t c32_id = c32->id;
                                zeus_ir_append_inst(fn, pre_u4, c32_id);

                                uint32_t lim_ok_id = ZEUS_IR_NONE;
                                if (is_signed) {
                                    uint64_t min_lim_s = (iv_ty == IR_I32)
                                                             ? (uint64_t)(int64_t)(INT32_MIN + 128)
                                                             : (uint64_t)(INT64_MIN + INT64_C(128));
                                    ZeusIrInst *cm = zeus_ir_alloc_inst(fn, IR_CONST_I, iv_ty);
                                    cm->imm_u64 = min_lim_s;
                                    uint32_t cm_id = cm->id;
                                    zeus_ir_append_inst(fn, pre_u4, cm_id);
                                    ZeusIrInst *lo = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                                    lo->cmp = IR_CMP_SGE;
                                    lo->a = limit_id;
                                    lo->b = cm_id;
                                    lim_ok_id = lo->id;
                                    zeus_ir_append_inst(fn, pre_u4, lim_ok_id);
                                } else {
                                    ZeusIrInst *lo = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                                    lo->cmp = IR_CMP_UGE;
                                    lo->a = limit_id;
                                    lo->b = c32_id;
                                    lim_ok_id = lo->id;
                                    zeus_ir_append_inst(fn, pre_u4, lim_ok_id);
                                }

                                ZeusIrInst *e32 = zeus_ir_alloc_inst(fn, IR_SUB, iv_ty);
                                e32->a = limit_id;
                                e32->b = c32_id;
                                uint32_t end32_id = e32->id;
                                zeus_ir_append_inst(fn, pre_u4, end32_id);

                                ZeusIrInst *ci = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                                ci->cmp = (uint8_t)norm_cmp;
                                ci->a = iv_init;
                                ci->b = end32_id;
                                uint32_t ci_id = ci->id;
                                zeus_ir_append_inst(fn, pre_u4, ci_id);

                                ZeusIrInst *ent = zeus_ir_alloc_inst(fn, IR_AND, IR_I32);
                                ent->a = lim_ok_id;
                                ent->b = ci_id;
                                uint32_t ent_id = ent->id;
                                zeus_ir_append_inst(fn, pre_u4, ent_id);

                                ZeusIrInst *pbr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
                                pbr->a = ent_id;
                                pbr->b = u4_loop;
                                pbr->c = L;
                                uint32_t pbr_id = pbr->id;
                                zeus_ir_append_inst(fn, pre_u4, pbr_id);

                                ZeusIrInst *uphi = zeus_ir_alloc_inst(fn, IR_PHI, iv_ty);
                                uint32_t u4_iv_id = uphi->id;
                                zeus_ir_append_inst(fn, u4_loop, u4_iv_id);

                                uint32_t idx64_id = u4_iv_id;
                                if (iv_ty == IR_I32) {
                                    ZeusIrInst *ext = zeus_ir_alloc_inst(
                                        fn, is_signed ? IR_SEXT : IR_ZEXT, IR_I64);
                                    ext->a = u4_iv_id;
                                    idx64_id = ext->id;
                                    zeus_ir_append_inst(fn, u4_loop, idx64_id);
                                }
                                ZeusIrInst *pbase = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
                                pbase->a = base_i64;
                                pbase->b = idx64_id;
                                uint32_t pbase_id = pbase->id;
                                zeus_ir_append_inst(fn, u4_loop, pbase_id);

                                ZeusIrInst *ptr0 = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
                                ptr0->a = pbase_id;
                                uint32_t p0_id = ptr0->id;
                                zeus_ir_append_inst(fn, u4_loop, p0_id);

                                if (use_simd_fill) {
                                    for (uint64_t off = 0u; off < 64u; off += 16u) {
                                        ZeusIrInst *vst = zeus_ir_alloc_inst(fn, IR_VSTORE, IR_VOID);
                                        vst->a = p0_id;
                                        vst->b = cw_id;
                                        vst->imm_u64 = off;
                                        zeus_ir_append_inst(fn, u4_loop, vst->id);
                                    }
                                } else {
                                    ZeusIrInst *s0 = zeus_ir_alloc_inst(fn, IR_STORE, IR_VOID);
                                    s0->a = p0_id;
                                    s0->b = cw_id;
                                    zeus_ir_append_inst(fn, u4_loop, s0->id);

                                    for (uint64_t off = 8u; off <= 24u; off += 8u) {
                                        ZeusIrInst *co = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                                        co->imm_u64 = off;
                                        uint32_t co_id = co->id;
                                        zeus_ir_append_inst(fn, u4_loop, co_id);

                                        ZeusIrInst *p2i = zeus_ir_alloc_inst(fn, IR_PTRTOINT, IR_I64);
                                        p2i->a = p0_id;
                                        uint32_t p2i_id = p2i->id;
                                        zeus_ir_append_inst(fn, u4_loop, p2i_id);

                                        ZeusIrInst *pa = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
                                        pa->a = p2i_id;
                                        pa->b = co_id;
                                        uint32_t pa_id = pa->id;
                                        zeus_ir_append_inst(fn, u4_loop, pa_id);

                                        ZeusIrInst *pp = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
                                        pp->a = pa_id;
                                        uint32_t pp_id = pp->id;
                                        zeus_ir_append_inst(fn, u4_loop, pp_id);

                                        ZeusIrInst *st = zeus_ir_alloc_inst(fn, IR_STORE, IR_VOID);
                                        st->a = pp_id;
                                        st->b = cw_id;
                                        zeus_ir_append_inst(fn, u4_loop, st->id);
                                    }
                                }

                                ZeusIrInst *iv32 = zeus_ir_alloc_inst(fn, IR_ADD, iv_ty);
                                iv32->a = u4_iv_id;
                                iv32->b = c32_id;
                                uint32_t iv32_id = iv32->id;
                                zeus_ir_append_inst(fn, u4_loop, iv32_id);

                                ZeusIrInst *ucmp = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                                ucmp->cmp = (uint8_t)norm_cmp;
                                ucmp->a = iv32_id;
                                ucmp->b = end32_id;
                                uint32_t ucmp_id = ucmp->id;
                                zeus_ir_append_inst(fn, u4_loop, ucmp_id);

                                ZeusIrInst *ubr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
                                ubr->a = ucmp_id;
                                ubr->b = u4_loop;
                                ubr->c = L;
                                uint32_t ubr_id = ubr->id;
                                zeus_ir_append_inst(fn, u4_loop, ubr_id);

                                uint32_t ust = zeus_ir_alloc_arg_pool(fn, 4u);
                                fn->arg_pool[ust + 0u] = pre_u4;
                                fn->arg_pool[ust + 1u] = iv_init;
                                fn->arg_pool[ust + 2u] = u4_loop;
                                fn->arg_pool[ust + 3u] = iv32_id;
                                fn->insts[u4_iv_id].arg_start = ust;
                                fn->insts[u4_iv_id].arg_count = 4u;

                                uint32_t lst = zeus_ir_alloc_arg_pool(fn, 6u);
                                fn->arg_pool[lst + 0u] = pre_u4;
                                fn->arg_pool[lst + 1u] = iv_init;
                                fn->arg_pool[lst + 2u] = u4_loop;
                                fn->arg_pool[lst + 3u] = iv32_id;
                                fn->arg_pool[lst + 4u] = L;
                                fn->arg_pool[lst + 5u] = iv_next;
                                fn->insts[iv_id].arg_start = lst;
                                fn->insts[iv_id].arg_count = 6u;

                                did_one = true;
                                any_changed = true;
                                unrolled_cnt++;
                                continue;
                            }
                        }
                    }
                }
                /* ZEUS-053.3: Leave simple unit-stride copy loops (`dst[i] = src[i]`) intact
                 * on SIMD targets so zeus_opt_pass_auto_vectorize lowers them to 64B/iter
                 * SIMD VLOAD+VSTORE (with runtime overlap check) instead of 4x scalar bytes! */
                if (has_load && st_id != ZEUS_IR_NONE && target != NULL &&
                    (target->arch == ZEUS_ARCH_ARM64 || target->arch == ZEUS_ARCH_X86_64 ||
                     target->arch == ZEUS_ARCH_WASM32 || target->arch == ZEUS_ARCH_WASM64)) {
                    uint32_t ld_cnt = 0u;
                    uint32_t ld_id = ZEUS_IR_NONE;
                    for (uint32_t i = 0u; i < body_cnt; i++) {
                        if (fn->insts[body_ids[i]].op == IR_LOAD) {
                            ld_cnt++;
                            ld_id = body_ids[i];
                        }
                    }
                    if (ld_cnt == 1u && fn->insts[st_id].b == ld_id) {
                        ZeusIrType cty = (ZeusIrType)fn->insts[ld_id].type;
                        if (cty == IR_I8 || cty == IR_I16 || cty == IR_I32 ||
                            cty == IR_F32 || cty == IR_F64) {
                            continue;
                        }
                    }
                }
            }

            /* Check for strided byte-store strength reduction BEFORE emitting pre_u4 guard:
             *   `for (m = init; m <=/< lim; m += step) base[m] = inv_byte;`
             * Use 8x unrolling + single 64-bit pointer PHI compared directly against
             * `p_end = base + (limit - 8*step)` so ZERO index counter is live in the loop! */
            bool stride_ptr_ok = false;
            uint32_t sp_base_i64 = ZEUS_IR_NONE;
            uint32_t sp_base_ptr = ZEUS_IR_NONE;
            uint32_t sp_val = ZEUS_IR_NONE;
            if (store_cnt == 1u && target != NULL && target->ptr_size == 8u) {
                uint32_t st_id = ZEUS_IR_NONE;
                bool has_load = false;
                for (uint32_t i = 0u; i < body_cnt; i++) {
                    if (fn->insts[body_ids[i]].op == IR_STORE) { st_id = body_ids[i]; }
                    else if (fn->insts[body_ids[i]].op == IR_LOAD) { has_load = true; }
                }
                if (!has_load && st_id != ZEUS_IR_NONE) {
                    uint32_t st_ptr = fn->insts[st_id].a;
                    uint32_t st_v = fn->insts[st_id].b;
                    bool val_inv = (st_v < fn->inst_count &&
                                    (fn->insts[st_v].block_id != L ||
                                     fn->insts[st_v].op == IR_CONST_I));
                    if (val_inv && fn->insts[st_v].type == IR_I8 &&
                        st_ptr < fn->inst_count && fn->insts[st_ptr].block_id == L &&
                        fn->insts[st_ptr].op == IR_INTTOPTR) {
                        uint32_t add_id = fn->insts[st_ptr].a;
                        if (add_id < fn->inst_count && fn->insts[add_id].block_id == L &&
                            fn->insts[add_id].op == IR_ADD && fn->insts[add_id].type == IR_I64) {
                            uint32_t op_a = fn->insts[add_id].a;
                            uint32_t op_b = fn->insts[add_id].b;
                            for (int side = 0; side < 2 && !stride_ptr_ok; side++) {
                                uint32_t cand_idx = (side == 0) ? op_a : op_b;
                                uint32_t cand_base = (side == 0) ? op_b : op_a;
                                bool matches_iv = false;
                                if (iv_ty == IR_I64 && cand_idx == iv_id) {
                                    matches_iv = true;
                                } else if (iv_ty == IR_I32 && cand_idx < fn->inst_count &&
                                           fn->insts[cand_idx].block_id == L &&
                                           fn->insts[cand_idx].a == iv_id &&
                                           ((is_signed && fn->insts[cand_idx].op == IR_SEXT) ||
                                            (!is_signed && fn->insts[cand_idx].op == IR_ZEXT))) {
                                    matches_iv = true;
                                }
                                if (!matches_iv || cand_base >= fn->inst_count) { continue; }
                                if (fn->insts[cand_base].block_id != L) {
                                    sp_base_i64 = cand_base;
                                    sp_val = st_v;
                                    stride_ptr_ok = true;
                                } else if (fn->insts[cand_base].op == IR_PTRTOINT &&
                                           fn->insts[cand_base].a < fn->inst_count &&
                                           fn->insts[fn->insts[cand_base].a].block_id != L) {
                                    sp_base_ptr = fn->insts[cand_base].a;
                                    sp_val = st_v;
                                    stride_ptr_ok = true;
                                }
                            }
                        }
                    }
                }
            }

            /* === EMIT 4x (or 8x strided-ptr) UNROLLED LOOP === */
            uint32_t pre_u4 = zeus_ir_new_block(fn);
            uint32_t u4_loop = zeus_ir_new_block(fn);
            uint32_t u8_exit = stride_ptr_ok ? zeus_ir_new_block(fn) : ZEUS_IR_NONE;

            /* If step_id is an IR_CONST_I defined inside L, clone it into pre_u4 */
            uint32_t u4_step_id = step_id;
            if (fn->insts[step_id].block_id == L && fn->insts[step_id].op == IR_CONST_I) {
                ZeusIrInst *cs = zeus_ir_alloc_inst(fn, IR_CONST_I, iv_ty);
                cs->imm_u64 = fn->insts[step_id].imm_u64;
                u4_step_id = cs->id;
                zeus_ir_append_inst(fn, pre_u4, u4_step_id);
            }

            /* Redirect pre's branch/jmp target L -> pre_u4 */
            if (ptop == IR_JMP) {
                fn->insts[pterm_id].a = pre_u4;
            } else {
                if (fn->insts[pterm_id].b == L) { fn->insts[pterm_id].b = pre_u4; }
                if (fn->insts[pterm_id].c == L) { fn->insts[pterm_id].c = pre_u4; }
            }

            uint64_t max_step = stride_ptr_ok ? 0x07ffffffu : 0x0fffffffu;
            uint64_t min_lim_s = (iv_ty == IR_I32)
                                     ? (uint64_t)(int64_t)(INT32_MIN + 0x40000000)
                                     : (uint64_t)(INT64_MIN + INT64_C(0x40000000));

            ZeusIrInst *c_zero = zeus_ir_alloc_inst(fn, IR_CONST_I, iv_ty);
            c_zero->imm_u64 = 0u;
            uint32_t c_zero_id = c_zero->id;
            zeus_ir_append_inst(fn, pre_u4, c_zero_id);

            ZeusIrInst *c_maxs = zeus_ir_alloc_inst(fn, IR_CONST_I, iv_ty);
            c_maxs->imm_u64 = max_step;
            uint32_t c_maxs_id = c_maxs->id;
            zeus_ir_append_inst(fn, pre_u4, c_maxs_id);

            ZeusIrInst *s_gt0 = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
            s_gt0->cmp = is_signed ? IR_CMP_SGT : IR_CMP_UGT;
            s_gt0->a = u4_step_id;
            s_gt0->b = c_zero_id;
            uint32_t s_gt0_id = s_gt0->id;
            zeus_ir_append_inst(fn, pre_u4, s_gt0_id);

            ZeusIrInst *s_lemax = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
            s_lemax->cmp = is_signed ? IR_CMP_SLE : IR_CMP_ULE;
            s_lemax->a = u4_step_id;
            s_lemax->b = c_maxs_id;
            uint32_t s_lemax_id = s_lemax->id;
            zeus_ir_append_inst(fn, pre_u4, s_lemax_id);

            ZeusIrInst *s_ok = zeus_ir_alloc_inst(fn, IR_AND, IR_I32);
            s_ok->a = s_gt0_id;
            s_ok->b = s_lemax_id;
            uint32_t s_ok_id = s_ok->id;
            zeus_ir_append_inst(fn, pre_u4, s_ok_id);

            /* Precompute step2 = 2*step, step3 = 3*step, step4 = 4*step (and step8 if 8x) */
            ZeusIrInst *st2 = zeus_ir_alloc_inst(fn, IR_ADD, iv_ty);
            st2->a = u4_step_id;
            st2->b = u4_step_id;
            uint32_t step2_id = st2->id;
            zeus_ir_append_inst(fn, pre_u4, step2_id);

            ZeusIrInst *st3 = zeus_ir_alloc_inst(fn, IR_ADD, iv_ty);
            st3->a = step2_id;
            st3->b = u4_step_id;
            uint32_t step3_id = st3->id;
            zeus_ir_append_inst(fn, pre_u4, step3_id);

            ZeusIrInst *st4 = zeus_ir_alloc_inst(fn, IR_ADD, iv_ty);
            st4->a = step2_id;
            st4->b = step2_id;
            uint32_t step4_id = st4->id;
            zeus_ir_append_inst(fn, pre_u4, step4_id);

            uint32_t step_tot_id = step4_id;
            if (stride_ptr_ok) {
                ZeusIrInst *st8 = zeus_ir_alloc_inst(fn, IR_ADD, iv_ty);
                st8->a = step4_id;
                st8->b = step4_id;
                step_tot_id = st8->id;
                zeus_ir_append_inst(fn, pre_u4, step_tot_id);
            }

            /* Guard limit so `end = limit - step_tot` never underflows */
            uint32_t lim_ok_id = ZEUS_IR_NONE;
            if (is_signed) {
                ZeusIrInst *c_minl = zeus_ir_alloc_inst(fn, IR_CONST_I, iv_ty);
                c_minl->imm_u64 = min_lim_s;
                uint32_t c_minl_id = c_minl->id;
                zeus_ir_append_inst(fn, pre_u4, c_minl_id);

                ZeusIrInst *lo = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                lo->cmp = IR_CMP_SGE;
                lo->a = limit_id;
                lo->b = c_minl_id;
                lim_ok_id = lo->id;
                zeus_ir_append_inst(fn, pre_u4, lim_ok_id);
            } else {
                ZeusIrInst *lo = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                lo->cmp = IR_CMP_UGE;
                lo->a = limit_id;
                lo->b = step_tot_id;
                lim_ok_id = lo->id;
                zeus_ir_append_inst(fn, pre_u4, lim_ok_id);
            }

            ZeusIrInst *g1 = zeus_ir_alloc_inst(fn, IR_AND, IR_I32);
            g1->a = s_ok_id;
            g1->b = lim_ok_id;
            uint32_t g1_id = g1->id;
            zeus_ir_append_inst(fn, pre_u4, g1_id);

            ZeusIrInst *e4 = zeus_ir_alloc_inst(fn, IR_SUB, iv_ty);
            e4->a = limit_id;
            e4->b = step_tot_id;
            uint32_t end4_id = e4->id;
            zeus_ir_append_inst(fn, pre_u4, end4_id);

            ZeusIrInst *c_init = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
            c_init->cmp = (uint8_t)norm_cmp;
            c_init->a = iv_init;
            c_init->b = end4_id;
            uint32_t c_init_id = c_init->id;
            zeus_ir_append_inst(fn, pre_u4, c_init_id);

            ZeusIrInst *enter_u4 = zeus_ir_alloc_inst(fn, IR_AND, IR_I32);
            enter_u4->a = g1_id;
            enter_u4->b = c_init_id;
            uint32_t enter_u4_id = enter_u4->id;
            zeus_ir_append_inst(fn, pre_u4, enter_u4_id);

            uint32_t sp_ptr_init = ZEUS_IR_NONE;
            uint32_t sp_ptr_end = ZEUS_IR_NONE;
            uint32_t sp_s1_64 = ZEUS_IR_NONE, sp_s2_64 = ZEUS_IR_NONE;
            uint32_t sp_s3_64 = ZEUS_IR_NONE, sp_s4_64 = ZEUS_IR_NONE;
            uint32_t sp_val_pre = sp_val;
            if (stride_ptr_ok) {
                if (sp_base_i64 == ZEUS_IR_NONE) {
                    ZeusIrInst *bp = zeus_ir_alloc_inst(fn, IR_PTRTOINT, IR_I64);
                    bp->a = sp_base_ptr;
                    sp_base_i64 = bp->id;
                    zeus_ir_append_inst(fn, pre_u4, sp_base_i64);
                }
                if (fn->insts[sp_val].block_id == L && fn->insts[sp_val].op == IR_CONST_I) {
                    uint64_t cv = fn->insts[sp_val].imm_u64;
                    ZeusIrInst *nc = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I8);
                    nc->imm_u64 = cv;
                    sp_val_pre = nc->id;
                    zeus_ir_append_inst(fn, pre_u4, sp_val_pre);
                }
                uint32_t init64 = iv_init;
                uint32_t end64 = end4_id;
                sp_s1_64 = u4_step_id;
                sp_s2_64 = step2_id;
                sp_s3_64 = step3_id;
                sp_s4_64 = step4_id;
                if (iv_ty == IR_I32) {
                    ZeusIrOp eop = is_signed ? IR_SEXT : IR_ZEXT;
                    ZeusIrInst *e0 = zeus_ir_alloc_inst(fn, eop, IR_I64); e0->a = iv_init;
                    init64 = e0->id; zeus_ir_append_inst(fn, pre_u4, init64);
                    ZeusIrInst *ee = zeus_ir_alloc_inst(fn, eop, IR_I64); ee->a = end4_id;
                    end64 = ee->id; zeus_ir_append_inst(fn, pre_u4, end64);
                    ZeusIrInst *e1 = zeus_ir_alloc_inst(fn, eop, IR_I64); e1->a = u4_step_id;
                    sp_s1_64 = e1->id; zeus_ir_append_inst(fn, pre_u4, sp_s1_64);
                    ZeusIrInst *e2 = zeus_ir_alloc_inst(fn, eop, IR_I64); e2->a = step2_id;
                    sp_s2_64 = e2->id; zeus_ir_append_inst(fn, pre_u4, sp_s2_64);
                    ZeusIrInst *e3 = zeus_ir_alloc_inst(fn, eop, IR_I64); e3->a = step3_id;
                    sp_s3_64 = e3->id; zeus_ir_append_inst(fn, pre_u4, sp_s3_64);
                    ZeusIrInst *e4x = zeus_ir_alloc_inst(fn, eop, IR_I64); e4x->a = step4_id;
                    sp_s4_64 = e4x->id; zeus_ir_append_inst(fn, pre_u4, sp_s4_64);
                }
                ZeusIrInst *pi0 = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
                pi0->a = sp_base_i64;
                pi0->b = init64;
                sp_ptr_init = pi0->id;
                zeus_ir_append_inst(fn, pre_u4, sp_ptr_init);

                ZeusIrInst *pe0 = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
                pe0->a = sp_base_i64;
                pe0->b = end64;
                sp_ptr_end = pe0->id;
                zeus_ir_append_inst(fn, pre_u4, sp_ptr_end);
            }

            ZeusIrInst *pbr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
            pbr->a = enter_u4_id;
            pbr->b = u4_loop;
            pbr->c = L;
            uint32_t pbr_id = pbr->id;
            zeus_ir_append_inst(fn, pre_u4, pbr_id);

            if (stride_ptr_ok) {
                /* 8x unrolled strided byte-store loop with pointer-only PHI (0 iv counter!) */
                ZeusIrInst *pphi = zeus_ir_alloc_inst(fn, IR_PHI, IR_I64);
                uint32_t u4_ptr_id = pphi->id;
                zeus_ir_append_inst(fn, u4_loop, u4_ptr_id);

                uint32_t offs64[4] = {ZEUS_IR_NONE, sp_s1_64, sp_s2_64, sp_s3_64};
                uint32_t cur_p = u4_ptr_id;
                for (uint32_t half = 0u; half < 2u; half++) {
                    for (uint32_t k = 0u; k < 4u; k++) {
                        uint32_t addr_i = cur_p;
                        if (k > 0u) {
                            ZeusIrInst *pa = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
                            pa->a = cur_p;
                            pa->b = offs64[k];
                            addr_i = pa->id;
                            zeus_ir_append_inst(fn, u4_loop, addr_i);
                        }
                        ZeusIrInst *pp = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
                        pp->a = addr_i;
                        uint32_t pp_id = pp->id;
                        zeus_ir_append_inst(fn, u4_loop, pp_id);

                        ZeusIrInst *st = zeus_ir_alloc_inst(fn, IR_STORE, IR_VOID);
                        st->a = pp_id;
                        st->b = sp_val_pre;
                        zeus_ir_append_inst(fn, u4_loop, st->id);
                    }
                    ZeusIrInst *pn = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
                    pn->a = cur_p;
                    pn->b = sp_s4_64;
                    cur_p = pn->id;
                    zeus_ir_append_inst(fn, u4_loop, cur_p);
                }
                uint32_t u4_ptr_next = cur_p;

                ZeusIrInst *ucmp = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                ucmp->cmp = (uint8_t)((norm_cmp == IR_CMP_SLE || norm_cmp == IR_CMP_ULE)
                                          ? IR_CMP_ULE : IR_CMP_ULT);
                ucmp->a = u4_ptr_next;
                ucmp->b = sp_ptr_end;
                uint32_t ucmp_id = ucmp->id;
                zeus_ir_append_inst(fn, u4_loop, ucmp_id);

                ZeusIrInst *ubr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
                ubr->a = ucmp_id;
                ubr->b = u4_loop;
                ubr->c = u8_exit;
                zeus_ir_append_inst(fn, u4_loop, ubr->id);

                uint32_t pst = zeus_ir_alloc_arg_pool(fn, 4u);
                fn->arg_pool[pst + 0u] = pre_u4;
                fn->arg_pool[pst + 1u] = sp_ptr_init;
                fn->arg_pool[pst + 2u] = u4_loop;
                fn->arg_pool[pst + 3u] = u4_ptr_next;
                fn->insts[u4_ptr_id].arg_start = pst;
                fn->insts[u4_ptr_id].arg_count = 4u;

                /* u8_exit: recover iv_after = trunc(u4_ptr_next - sp_base_i64) once on exit */
                ZeusIrInst *subp = zeus_ir_alloc_inst(fn, IR_SUB, IR_I64);
                subp->a = u4_ptr_next;
                subp->b = sp_base_i64;
                uint32_t iv_after = subp->id;
                zeus_ir_append_inst(fn, u8_exit, iv_after);
                if (iv_ty == IR_I32) {
                    ZeusIrInst *tr = zeus_ir_alloc_inst(fn, IR_TRUNC, IR_I32);
                    tr->a = iv_after;
                    iv_after = tr->id;
                    zeus_ir_append_inst(fn, u8_exit, iv_after);
                }
                ZeusIrInst *ej = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
                ej->a = L;
                zeus_ir_append_inst(fn, u8_exit, ej->id);

                uint32_t lst = zeus_ir_alloc_arg_pool(fn, 6u);
                fn->arg_pool[lst + 0u] = pre_u4;
                fn->arg_pool[lst + 1u] = iv_init;
                fn->arg_pool[lst + 2u] = u8_exit;
                fn->arg_pool[lst + 3u] = iv_after;
                fn->arg_pool[lst + 4u] = L;
                fn->arg_pool[lst + 5u] = iv_next;
                fn->insts[iv_id].arg_start = lst;
                fn->insts[iv_id].arg_count = 6u;

                did_one = true;
                any_changed = true;
                unrolled_cnt++;
                continue;
            }

            /* Emit u4_loop: PHI + 4 parallel-indexed unrolled body copies + step4 bump */
            ZeusIrInst *uphi = zeus_ir_alloc_inst(fn, IR_PHI, iv_ty);
            uint32_t u4_iv_id = uphi->id;
            zeus_ir_append_inst(fn, u4_loop, u4_iv_id);

            {
                uint32_t step_offs[4] = {ZEUS_IR_NONE, u4_step_id, step2_id, step3_id};
                uint32_t u4_keys[16];
                uint32_t u4_vals[16];
                for (uint32_t k = 0u; k < 4u; k++) {
                    uint32_t cur_iv = u4_iv_id;
                    if (k > 0u) {
                        ZeusIrInst *ia = zeus_ir_alloc_inst(fn, IR_ADD, iv_ty);
                        ia->a = u4_iv_id;
                        ia->b = step_offs[k];
                        cur_iv = ia->id;
                        zeus_ir_append_inst(fn, u4_loop, cur_iv);
                    }
                    u4_keys[0] = iv_id;
                    u4_vals[0] = cur_iv;
                    uint32_t map_cnt = 1u;
                    for (uint32_t bi = 0u; bi < body_cnt; bi++) {
                        uint32_t sid = body_ids[bi];
                        ZeusIrOp sop = fn->insts[sid].op;
                        ZeusIrType sty = fn->insts[sid].type;
                        ZeusIrCmp scmp = fn->insts[sid].cmp;
                        uint64_t simm_u = fn->insts[sid].imm_u64;
                        double simm_f = fn->insts[sid].imm_f64;
                        ZeusStr ssym = fn->insts[sid].sym;
                        uint32_t sa = fn->insts[sid].a;
                        uint32_t sb = fn->insts[sid].b;
                        uint32_t sc = fn->insts[sid].c;

                        ZeusIrInst *ni = zeus_ir_alloc_inst(fn, sop, sty);
                        uint32_t nid = ni->id;
                        ni->cmp = (uint8_t)scmp;
                        if (sop == IR_SYM_ADDR || sop == IR_GLOBAL_ADDR ||
                            sop == IR_TLS_ADDR || sop == IR_CALL) {
                            ni->sym = ssym;
                        } else {
                            ni->imm_u64 = simm_u;
                            ni->imm_f64 = simm_f;
                        }
                        if (sop != IR_CONST_I && sop != IR_CONST_F &&
                            sop != IR_SYM_ADDR && sop != IR_GLOBAL_ADDR && sop != IR_TLS_ADDR) {
                            if (sa != ZEUS_IR_NONE) { ni->a = zeus_opt_rot_lookup(u4_keys, u4_vals, map_cnt, sa); }
                            if (sb != ZEUS_IR_NONE) { ni->b = zeus_opt_rot_lookup(u4_keys, u4_vals, map_cnt, sb); }
                            if (sc != ZEUS_IR_NONE) { ni->c = zeus_opt_rot_lookup(u4_keys, u4_vals, map_cnt, sc); }
                        }
                        zeus_ir_append_inst(fn, u4_loop, nid);
                        u4_keys[map_cnt] = sid;
                        u4_vals[map_cnt] = nid;
                        map_cnt++;
                    }
                }
            }

            ZeusIrInst *iv4_ins = zeus_ir_alloc_inst(fn, IR_ADD, iv_ty);
            iv4_ins->a = u4_iv_id;
            iv4_ins->b = step4_id;
            uint32_t iv4_id = iv4_ins->id;
            zeus_ir_append_inst(fn, u4_loop, iv4_id);

            ZeusIrInst *ucmp = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
            ucmp->cmp = (uint8_t)norm_cmp;
            ucmp->a = iv4_id;
            ucmp->b = end4_id;
            uint32_t ucmp_id = ucmp->id;
            zeus_ir_append_inst(fn, u4_loop, ucmp_id);

            ZeusIrInst *ubr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
            ubr->a = ucmp_id;
            ubr->b = u4_loop;
            ubr->c = L;
            uint32_t ubr_id = ubr->id;
            zeus_ir_append_inst(fn, u4_loop, ubr_id);

            /* Populate u4_iv PHI: [pre_u4: iv_init], [u4_loop: iv4_id] */
            uint32_t ust = zeus_ir_alloc_arg_pool(fn, 4u);
            fn->arg_pool[ust + 0u] = pre_u4;
            fn->arg_pool[ust + 1u] = iv_init;
            fn->arg_pool[ust + 2u] = u4_loop;
            fn->arg_pool[ust + 3u] = iv4_id;
            fn->insts[u4_iv_id].arg_start = ust;
            fn->insts[u4_iv_id].arg_count = 4u;

            /* Update L's PHI: [pre_u4: iv_init], [u4_loop: iv4_id], [L: iv_next] */
            uint32_t lst = zeus_ir_alloc_arg_pool(fn, 6u);
            fn->arg_pool[lst + 0u] = pre_u4;
            fn->arg_pool[lst + 1u] = iv_init;
            fn->arg_pool[lst + 2u] = u4_loop;
            fn->arg_pool[lst + 3u] = iv4_id;
            fn->arg_pool[lst + 4u] = L;
            fn->arg_pool[lst + 5u] = iv_next;
            fn->insts[iv_id].arg_start = lst;
            fn->insts[iv_id].arg_count = 6u;

            did_one = true;
            any_changed = true;
            unrolled_cnt++;
        }

        if (!did_one) { break; }
    }

    return any_changed;
}

