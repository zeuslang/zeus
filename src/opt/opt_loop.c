#include "opt/opt_internal.h"

/* =========================================================================
 * Pass 5: LICM (Loop-Invariant Code Motion, -O2)
 * ========================================================================= */

static bool is_licm_hoistable(const ZeusIrFunc *fn, const ZeusIrInst *ins,
                              const uint8_t *icmp_only_add) {
    /* Pure, non-trapping, side-effect-free ops — excluding zero-cost casts,
     * 1-instruction integer constants, and small pointer+offset address adds
     * (hoisting struct->field address adds out of huge loops explodes register
     * pressure and defeats ARM64 [base, #off] addressing!), EXCEPT when an
     * add(ptrtoint, const) only feeds IR_ICMP (Safe C slice bounds checks!). */
    if (!zeus_opt_is_gvn_eligible(ins->op) && !zeus_opt_is_safe_div_rem(fn, ins)) { return false; }
    if (ins->op == IR_PTRTOINT || ins->op == IR_INTTOPTR) { return false; }
    if (ins->op == IR_CONST_I && (ins->imm_u64 <= 0xffffu || ~ins->imm_u64 <= 0xffffu)) {
        return false;
    }
    if ((ins->op == IR_ADD || ins->op == IR_SUB) && ins->type == IR_I64 &&
        ins->a < fn->inst_count && ins->b < fn->inst_count &&
        !(icmp_only_add != NULL && ins->id < fn->inst_count && icmp_only_add[ins->id])) {
        const ZeusIrInst *la = &fn->insts[ins->a];
        const ZeusIrInst *lb = &fn->insts[ins->b];
        if ((la->op == IR_PTRTOINT && lb->op == IR_CONST_I && lb->imm_u64 <= 32760u) ||
            (lb->op == IR_PTRTOINT && la->op == IR_CONST_I && la->imm_u64 <= 32760u)) {
            return false;
        }
    }
    return true;
}

static bool licm_block_is_cold_trap(const ZeusIrFunc *fn, uint32_t bb,
                                    const uint32_t *in_loop_stamp, uint32_t loop_stamp) {
    if (bb >= fn->block_count) { return false; }
    uint32_t first = fn->blocks[bb].first_inst;
    uint32_t last = fn->blocks[bb].last_inst;
    if (first == ZEUS_IR_NONE || last == ZEUS_IR_NONE) { return false; }
    if (fn->insts[first].op == IR_PHI) { return false; }
    ZeusIrOp lop = fn->insts[last].op;
    if (lop != IR_TRAP && lop != IR_UNREACHABLE) { return false; }
    /* Verify no instruction in trap_bb references any value defined inside the loop */
    for (uint32_t cur = first; cur != ZEUS_IR_NONE; cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_CALL) {
            if (ins->sym.ptr == NULL && ins->a < fn->inst_count) {
                uint32_t db = fn->insts[ins->a].block_id;
                if (db < fn->block_count && in_loop_stamp[db] == loop_stamp) { return false; }
            }
            for (uint32_t k = 0u; k < ins->arg_count; k++) {
                uint32_t v = fn->arg_pool[ins->arg_start + k];
                if (v < fn->inst_count) {
                    uint32_t db = fn->insts[v].block_id;
                    if (db < fn->block_count && in_loop_stamp[db] == loop_stamp) { return false; }
                }
            }
        } else if (ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                   ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                   ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR &&
                   ins->op != IR_TRAP && ins->op != IR_UNREACHABLE) {
            uint32_t ops[3] = { ins->a, ins->b, ins->c };
            for (int k = 0; k < 3; k++) {
                if (ops[k] != ZEUS_IR_NONE && ops[k] < fn->inst_count) {
                    uint32_t db = fn->insts[ops[k]].block_id;
                    if (db < fn->block_count && in_loop_stamp[db] == loop_stamp) { return false; }
                }
            }
        }
    }
    return true;
}

static bool licm_hdr_side_effect_free_before_term(const ZeusIrFunc *fn, uint32_t hdr) {
    uint32_t last = fn->blocks[hdr].last_inst;
    for (uint32_t cur = fn->blocks[hdr].first_inst; cur != ZEUS_IR_NONE && cur != last;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_PHI || ins->op == IR_CONST_I || ins->op == IR_CONST_F ||
            ins->op == IR_PTRTOINT || ins->op == IR_INTTOPTR ||
            zeus_opt_is_gvn_eligible(ins->op)) {
            continue;
        }
        return false;
    }
    return true;
}

static bool licm_val_is_inv(const ZeusIrFunc *fn, const CfgInfo *cfg,
                            const uint32_t *in_loop_stamp, uint32_t loop_stamp,
                            uint32_t preheader, uint32_t v) {
    if (v == ZEUS_IR_NONE || v >= fn->inst_count) { return false; }
    const ZeusIrInst *vi = &fn->insts[v];
    if (vi->op == IR_CONST_I) { return true; }
    if ((vi->op == IR_PTRTOINT || vi->op == IR_INTTOPTR) && vi->a < fn->inst_count) {
        uint32_t pb = fn->insts[vi->a].block_id;
        return pb != ZEUS_IR_NONE && in_loop_stamp[pb] != loop_stamp &&
               cfg_dominates(cfg, pb, preheader);
    }
    uint32_t vb = vi->block_id;
    return vb != ZEUS_IR_NONE && in_loop_stamp[vb] != loop_stamp &&
           cfg_dominates(cfg, vb, preheader);
}

static uint32_t licm_materialize_in_pre(ZeusIrFunc *fn, const uint32_t *in_loop_stamp,
                                        uint32_t loop_stamp, uint32_t pre_term, uint32_t v) {
    const ZeusIrInst *vi = &fn->insts[v];
    if (vi->block_id != ZEUS_IR_NONE && in_loop_stamp[vi->block_id] != loop_stamp) {
        return v;
    }
    if (vi->op == IR_CONST_I) {
        uint64_t imm = vi->imm_u64;
        ZeusIrType ty = (ZeusIrType)vi->type;
        ZeusIrInst *c = zeus_ir_alloc_inst(fn, IR_CONST_I, ty);
        c->imm_u64 = imm;
        uint32_t cid = c->id;
        zeus_ir_insert_before(fn, pre_term, cid);
        return cid;
    }
    if (vi->op == IR_PTRTOINT || vi->op == IR_INTTOPTR) {
        uint32_t base = vi->a;
        ZeusIrOp op = (ZeusIrOp)vi->op;
        ZeusIrType ty = (ZeusIrType)vi->type;
        ZeusIrInst *p = zeus_ir_alloc_inst(fn, op, ty);
        p->a = base;
        uint32_t pid = p->id;
        zeus_ir_insert_before(fn, pre_term, pid);
        return pid;
    }
    return v;
}

static bool ensure_loop_preheaders(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *cfg) {
    bool any_created = false;
    uint32_t orig_nb = fn->block_count;
    for (uint32_t i = 0u; i < cfg->rpo_count; i++) {
        uint32_t hdr = cfg->rpo[i];
        if (hdr == 0u || hdr >= orig_nb) { continue; }
        uint32_t back_cnt = 0u;
        uint32_t out_preds[16];
        uint32_t out_cnt = 0u;
        bool ok = true;
        for (uint32_t pi = cfg->pred_off[hdr]; pi < cfg->pred_off[hdr + 1u]; pi++) {
            uint32_t p = cfg->pred_data[pi];
            if (cfg_dominates(cfg, hdr, p)) {
                back_cnt++;
            } else {
                if (out_cnt >= 16u || p >= orig_nb || p == hdr) { ok = false; break; }
                uint32_t pt = fn->blocks[p].last_inst;
                if (pt == ZEUS_IR_NONE ||
                    (fn->insts[pt].op != IR_JMP && fn->insts[pt].op != IR_BR)) {
                    ok = false;
                    break;
                }
                out_preds[out_cnt++] = p;
            }
        }
        if (!ok || back_cnt == 0u || out_cnt < 2u) { continue; }

        /* Verify every PHI in hdr has consistent entries for out_preds */
        uint32_t pre = zeus_ir_new_block(fn);
        ZeusIrInst *jmp = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
        jmp->a = hdr;
        uint32_t jid = jmp->id;
        zeus_ir_append_inst(fn, pre, jid);

        for (uint32_t k = 0u; k < out_cnt; k++) {
            ZeusIrInst *pt = &fn->insts[fn->blocks[out_preds[k]].last_inst];
            if (pt->op == IR_JMP) {
                if (pt->a == hdr) { pt->a = pre; }
            } else {
                if (pt->b == hdr) { pt->b = pre; }
                if (pt->c == hdr) { pt->c = pre; }
            }
        }

        for (uint32_t c = fn->blocks[hdr].first_inst; c != ZEUS_IR_NONE;
             c = fn->insts[c].next_inst) {
            if (fn->insts[c].op != IR_PHI) { break; }
            uint32_t old_st = fn->insts[c].arg_start;
            uint32_t old_cnt = fn->insts[c].arg_count;
            uint32_t op_b[16], op_v[16];
            uint32_t op_n = 0u;
            uint32_t back_n = 0u;
            for (uint32_t k = 0u; k < old_cnt; k += 2u) {
                uint32_t pb = fn->arg_pool[old_st + k];
                uint32_t pv = fn->arg_pool[old_st + k + 1u];
                bool is_out = false;
                for (uint32_t j = 0u; j < out_cnt; j++) {
                    if (out_preds[j] == pb) { is_out = true; break; }
                }
                if (is_out) {
                    if (op_n < 16u) {
                        op_b[op_n] = pb;
                        op_v[op_n] = pv;
                        op_n++;
                    }
                } else {
                    back_n++;
                }
            }
            if (op_n == 0u) { continue; }
            bool same_v = true;
            for (uint32_t j = 1u; j < op_n; j++) {
                if (op_v[j] != op_v[0]) { same_v = false; break; }
            }
            uint32_t pre_val = op_v[0];
            if (!same_v) {
                ZeusIrInst *np = zeus_ir_alloc_inst(fn, IR_PHI, fn->insts[c].type);
                uint32_t np_id = np->id;
                uint32_t nst = zeus_ir_alloc_arg_pool(fn, op_n * 2u);
                for (uint32_t j = 0u; j < op_n; j++) {
                    fn->arg_pool[nst + j * 2u] = op_b[j];
                    fn->arg_pool[nst + j * 2u + 1u] = op_v[j];
                }
                fn->insts[np_id].arg_start = nst;
                fn->insts[np_id].arg_count = op_n * 2u;
                zeus_ir_insert_before(fn, jid, np_id);
                pre_val = np_id;
            }
            uint32_t hst = zeus_ir_alloc_arg_pool(fn, (back_n + 1u) * 2u);
            uint32_t w = 0u;
            for (uint32_t k = 0u; k < old_cnt; k += 2u) {
                uint32_t pb = fn->arg_pool[old_st + k];
                uint32_t pv = fn->arg_pool[old_st + k + 1u];
                bool is_out = false;
                for (uint32_t j = 0u; j < out_cnt; j++) {
                    if (out_preds[j] == pb) { is_out = true; break; }
                }
                if (!is_out) {
                    fn->arg_pool[hst + w++] = pb;
                    fn->arg_pool[hst + w++] = pv;
                }
            }
            fn->arg_pool[hst + w++] = pre;
            fn->arg_pool[hst + w++] = pre_val;
            fn->insts[c].arg_start = hst;
            fn->insts[c].arg_count = w;
        }
        any_created = true;
    }
    (void)ar;
    return any_created;
}

bool zeus_opt_pass_licm(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar, const CfgInfo *cfg_in) {
    if (fn->block_count < 2u || fn->inst_count == 0u) { return false; }
    CfgInfo cfg_local;
    const CfgInfo *cfgp = cfg_in;
    if (cfgp == NULL) {
        zeus_opt_cfg_build(fn, ar, &cfg_local);
        cfgp = &cfg_local;
    }
    bool pre_created = ensure_loop_preheaders(fn, ar, cfgp);
    if (pre_created) {
        zeus_opt_cfg_build(fn, ar, &cfg_local);
        cfgp = &cfg_local;
    }
    const CfgInfo cfg = *cfgp;

    ZeusOptAliasInfo aa;
    bool aa_built = false;

    bool changed = pre_created;
    uint32_t nb = fn->block_count;
    uint32_t *in_loop_stamp = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    uint8_t *hdr_done = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint32_t *wl = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    uint32_t loop_stamp = 0u;

    /* Precompute IR_ADD/IR_SUB instructions whose ONLY uses are IR_ICMP (Safe C end_i = p_i + sz) */
    uint32_t init_ninst = fn->inst_count;
    uint8_t *icmp_only_add = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, init_ninst);
    uint8_t *non_icmp_use = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, init_ninst);
    for (uint32_t id = 0u; id < init_ninst; id++) {
        const ZeusIrInst *ui = &fn->insts[id];
        if (ui->block_id == ZEUS_IR_NONE) { continue; }
        bool is_cmp = (ui->op == IR_ICMP);
        if (ui->op == IR_PHI) {
            for (uint32_t k = 0u; k < ui->arg_count; k += 2u) {
                uint32_t v = fn->arg_pool[ui->arg_start + k + 1u];
                if (v < init_ninst) { non_icmp_use[v] = 1u; }
            }
        } else if (ui->op == IR_CALL) {
            if (ui->sym.ptr == NULL && ui->a < init_ninst) { non_icmp_use[ui->a] = 1u; }
            if (ui->call_ret_ptr < init_ninst) { non_icmp_use[ui->call_ret_ptr] = 1u; }
            for (uint32_t k = 0u; k < ui->arg_count; k++) {
                uint32_t v = fn->arg_pool[ui->arg_start + k];
                if (v < init_ninst) { non_icmp_use[v] = 1u; }
            }
        } else if (ui->op == IR_BR || ui->op == IR_SWITCH || ui->op == IR_INDIRECT_BR ||
                   ui->op == IR_RET) {
            if (ui->a < init_ninst) { non_icmp_use[ui->a] = 1u; }
        } else if (ui->op != IR_JMP && ui->op != IR_ALLOCA && ui->op != IR_ARG &&
                   ui->op != IR_CONST_I && ui->op != IR_CONST_F &&
                   ui->op != IR_SYM_ADDR && ui->op != IR_GLOBAL_ADDR &&
                   ui->op != IR_TLS_ADDR && ui->op != IR_BLOCK_ADDR) {
            if (ui->a < init_ninst) {
                if (is_cmp) { icmp_only_add[ui->a] = 1u; } else { non_icmp_use[ui->a] = 1u; }
            }
            if (ui->b < init_ninst) {
                if (is_cmp) { icmp_only_add[ui->b] = 1u; } else { non_icmp_use[ui->b] = 1u; }
            }
            if (ui->c < init_ninst) {
                if (is_cmp) { icmp_only_add[ui->c] = 1u; } else { non_icmp_use[ui->c] = 1u; }
            }
        }
    }
    for (uint32_t id = 0u; id < init_ninst; id++) {
        if (non_icmp_use[id]) { icmp_only_add[id] = 0u; }
    }

    for (uint32_t i = 0u; i < cfg.rpo_count; i++) {
        uint32_t hdr = cfg.rpo[i];
        if (hdr_done[hdr]) { continue; }
        /* Collect ALL back-edges into hdr in one pass (avoids 100x re-walk on big switch VMs!) */
        uint32_t wl_len = 0u;
        uint32_t preheader = ZEUS_IR_NONE;
        uint32_t outside_preds = 0u;
        for (uint32_t pi = cfg.pred_off[hdr]; pi < cfg.pred_off[hdr + 1u]; pi++) {
            uint32_t p = cfg.pred_data[pi];
            if (cfg_dominates(&cfg, hdr, p)) {
                wl[wl_len++] = p;
            } else {
                preheader = p;
                outside_preds++;
            }
        }
        if (wl_len == 0u || outside_preds != 1u || preheader == ZEUS_IR_NONE) { continue; }
        uint32_t pre_term = fn->blocks[preheader].last_inst;
        if (pre_term == ZEUS_IR_NONE || fn->insts[pre_term].op != IR_JMP) { continue; }
        hdr_done[hdr] = 1u;

        loop_stamp++;
        in_loop_stamp[hdr] = loop_stamp;
        uint32_t q_end = 0u;
        for (uint32_t k = 0u; k < wl_len; k++) {
            uint32_t p = wl[k];
            if (in_loop_stamp[p] != loop_stamp) {
                in_loop_stamp[p] = loop_stamp;
                wl[q_end++] = p;
            }
        }
        wl_len = q_end;
        uint32_t q = 0u;
        while (q < wl_len) {
            uint32_t b = wl[q++];
            for (uint32_t pi = cfg.pred_off[b]; pi < cfg.pred_off[b + 1u]; pi++) {
                uint32_t p = cfg.pred_data[pi];
                if (in_loop_stamp[p] != loop_stamp) {
                    in_loop_stamp[p] = loop_stamp;
                    wl[wl_len++] = p;
                }
            }
        }

        /* Collect loop memory-write summary for alias-aware invariant load hoisting
         * (only when loop has no calls/volatiles and <= 16 stores). */
        uint32_t hdr_phi_cnt = 0u;
        for (uint32_t c = fn->blocks[hdr].first_inst; c != ZEUS_IR_NONE;
             c = fn->insts[c].next_inst) {
            if (fn->insts[c].op == IR_PHI) { hdr_phi_cnt++; }
            else { break; }
        }
        uint32_t max_hoist_loads = (hdr_phi_cnt >= 14u) ? 0u
                                 : ((hdr_phi_cnt <= 8u) ? 6u : (14u - hdr_phi_cnt));
        uint32_t hoisted_loads = 0u;
        bool loop_has_mem_barrier = (max_hoist_loads == 0u);
        uint32_t loop_stores[16];
        uint32_t loop_store_cnt = 0u;
        for (uint32_t ri = 0u; ri < cfg.rpo_count && !loop_has_mem_barrier; ri++) {
            uint32_t b = cfg.rpo[ri];
            if (in_loop_stamp[b] != loop_stamp) { continue; }
            for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                 c = fn->insts[c].next_inst) {
                const ZeusIrInst *mi = &fn->insts[c];
                if (mi->is_volatile || mi->op == IR_CALL || mi->op == IR_VSTORE ||
                    zeus_ir_op_is_atomic(mi->op) || mi->op == IR_DYN_ALLOCA ||
                    mi->op == IR_VA_START || mi->op == IR_VA_ARG) {
                    loop_has_mem_barrier = true;
                    break;
                }
                if (mi->op == IR_STORE) {
                    if (loop_store_cnt < 16u) {
                        loop_stores[loop_store_cnt++] = c;
                    } else {
                        loop_has_mem_barrier = true;
                        break;
                    }
                }
            }
        }

        /* Hoist loop-invariant pure instructions & guaranteed-executed non-aliasing loads */
        uint32_t loop_blocks = wl_len + 1u;
        uint32_t reassoc_cnt = 0u;
        bool loop_changed = true;
        while (loop_changed) {
            loop_changed = false;
            for (uint32_t ri = 0u; ri < cfg.rpo_count; ri++) {
                uint32_t b = cfg.rpo[ri];
                if (in_loop_stamp[b] != loop_stamp) { continue; }
                uint32_t cur = fn->blocks[b].first_inst;
                while (cur != ZEUS_IR_NONE) {
                    uint32_t next = fn->insts[cur].next_inst;
                    const ZeusIrInst *ins = &fn->insts[cur];
                    /* Do not speculatively hoist cold symbol/string addresses out of
                     * non-header blocks of multi-branch/switch VM loops (bloats frame
                     * and executes dozens of cold adrp+add+str on every loop entry). */
                    if ((ins->op == IR_SYM_ADDR || ins->op == IR_GLOBAL_ADDR || ins->op == IR_TLS_ADDR) &&
                        b != hdr && loop_blocks > 4u) {
                        cur = next;
                        continue;
                    }
                    bool can_hoist_load = false;
                    if (!loop_has_mem_barrier && hoisted_loads < max_hoist_loads &&
                        b == hdr && ins->op == IR_LOAD &&
                        !ins->is_volatile && ins->a < fn->inst_count) {
                        /* Header loads execute unconditionally on every loop entry (trap-safe).
                         * Verify pointer (including inttoptr of an invariant address) is
                         * loop-invariant and disjoint from every store in the loop. */
                        if (licm_val_is_inv(fn, &cfg, in_loop_stamp, loop_stamp, preheader, ins->a)) {
                            if (!aa_built) {
                                zeus_opt_alias_build(fn, ar, &cfg, &aa);
                                aa_built = true;
                            }
                            uint32_t lb = ZEUS_IR_NONE;
                            int64_t loff = 0;
                            zeus_opt_decompose_ptr_offset(fn, ins->a, &lb, &loff);
                            bool all_disjoint = true;
                            for (uint32_t si = 0u; si < loop_store_cnt; si++) {
                                const ZeusIrInst *st = &fn->insts[loop_stores[si]];
                                uint32_t sb = ZEUS_IR_NONE;
                                int64_t soff = 0;
                                zeus_opt_decompose_ptr_offset(fn, st->a, &sb, &soff);
                                ZeusIrType sty = fn->insts[st->b].type;
                                if (!zeus_opt_load_slots_disjoint(fn, target, &aa, lb, loff, ins->type,
                                                         sb, soff, sty)) {
                                    all_disjoint = false;
                                    break;
                                }
                            }
                            if (all_disjoint) {
                                can_hoist_load = true;
                            }
                        }
                    }
                    if (can_hoist_load) {
                        uint32_t pre_ptr = licm_materialize_in_pre(
                            fn, in_loop_stamp, loop_stamp, pre_term, fn->insts[cur].a);
                        fn->insts[cur].a = pre_ptr;
                        zeus_ir_unlink_inst(fn, cur);
                        zeus_ir_insert_before(fn, pre_term, cur);
                        hoisted_loads++;
                        loop_changed = true;
                        changed = true;
                    } else if (is_licm_hoistable(fn, ins, cur < init_ninst ? icmp_only_add : NULL)) {
                        bool inv = true;
                        if (ins->a != ZEUS_IR_NONE && ins->a < fn->inst_count &&
                            !licm_val_is_inv(fn, &cfg, in_loop_stamp, loop_stamp, preheader, ins->a)) {
                            inv = false;
                        }
                        if (inv && ins->b != ZEUS_IR_NONE && ins->b < fn->inst_count &&
                            !licm_val_is_inv(fn, &cfg, in_loop_stamp, loop_stamp, preheader, ins->b)) {
                            inv = false;
                        }
                        if (inv && ins->c != ZEUS_IR_NONE && ins->c < fn->inst_count &&
                            !licm_val_is_inv(fn, &cfg, in_loop_stamp, loop_stamp, preheader, ins->c)) {
                            inv = false;
                        }
                        if (inv) {
                            uint32_t oa = ins->a;
                            uint32_t ob = ins->b;
                            uint32_t oc_op = ins->c;
                            if (oa != ZEUS_IR_NONE && oa < fn->inst_count) {
                                oa = licm_materialize_in_pre(fn, in_loop_stamp, loop_stamp, pre_term, oa);
                            }
                            if (ob != ZEUS_IR_NONE && ob < fn->inst_count) {
                                ob = licm_materialize_in_pre(fn, in_loop_stamp, loop_stamp, pre_term, ob);
                            }
                            if (oc_op != ZEUS_IR_NONE && oc_op < fn->inst_count) {
                                oc_op = licm_materialize_in_pre(fn, in_loop_stamp, loop_stamp, pre_term, oc_op);
                            }
                            fn->insts[cur].a = oa;
                            fn->insts[cur].b = ob;
                            fn->insts[cur].c = oc_op;
                            zeus_ir_unlink_inst(fn, cur);
                            zeus_ir_insert_before(fn, pre_term, cur);
                            loop_changed = true;
                            changed = true;
                        } else if (ins->op == IR_ADD &&
                                   (ins->type == IR_I32 || ins->type == IR_I64) &&
                                   reassoc_cnt < 8u && loop_blocks <= 16u &&
                                   ins->a < fn->inst_count && ins->b < fn->inst_count) {
                            /* Provably sound 2's-complement additive reassociation:
                             *   inv1 + (inv2 + var) -> (inv1 + inv2) + var
                             * Hoists pointer+outer_idx and outer_idx+const out of inner loops! */
                            uint32_t oa = ins->a;
                            uint32_t ob = ins->b;
                            bool a_inv = licm_val_is_inv(fn, &cfg, in_loop_stamp, loop_stamp, preheader, oa);
                            bool b_inv = licm_val_is_inv(fn, &cfg, in_loop_stamp, loop_stamp, preheader, ob);
                            if (a_inv != b_inv) {
                                uint32_t inv_x = a_inv ? oa : ob;
                                uint32_t var_y = a_inv ? ob : oa;
                                const ZeusIrInst *yi = &fn->insts[var_y];
                                if (yi->op == IR_ADD && yi->type == ins->type &&
                                    yi->block_id != ZEUS_IR_NONE &&
                                    in_loop_stamp[yi->block_id] == loop_stamp &&
                                    yi->a < fn->inst_count && yi->b < fn->inst_count) {
                                    uint32_t ya = yi->a;
                                    uint32_t yb = yi->b;
                                    bool ya_inv = licm_val_is_inv(fn, &cfg, in_loop_stamp, loop_stamp, preheader, ya);
                                    bool yb_inv = licm_val_is_inv(fn, &cfg, in_loop_stamp, loop_stamp, preheader, yb);
                                    if (ya_inv != yb_inv) {
                                        uint32_t inv_a = ya_inv ? ya : yb;
                                        uint32_t var_b = ya_inv ? yb : ya;
                                        bool skip_small_ptr =
                                            (fn->insts[inv_x].op == IR_PTRTOINT &&
                                             fn->insts[inv_a].op == IR_CONST_I &&
                                             fn->insts[inv_a].imm_u64 <= 32760u) ||
                                            (fn->insts[inv_a].op == IR_PTRTOINT &&
                                             fn->insts[inv_x].op == IR_CONST_I &&
                                             fn->insts[inv_x].imm_u64 <= 32760u);
                                        if (!skip_small_ptr) {
                                            ZeusIrType add_ty = (ZeusIrType)ins->type;
                                            uint32_t pre_x = licm_materialize_in_pre(
                                                fn, in_loop_stamp, loop_stamp, pre_term, inv_x);
                                            uint32_t pre_a = licm_materialize_in_pre(
                                                fn, in_loop_stamp, loop_stamp, pre_term, inv_a);
                                            ZeusIrInst *hoist_add = zeus_ir_alloc_inst(fn, IR_ADD, add_ty);
                                            hoist_add->a = pre_x;
                                            hoist_add->b = pre_a;
                                            uint32_t hid = hoist_add->id;
                                            zeus_ir_insert_before(fn, pre_term, hid);
                                            fn->insts[cur].a = hid;
                                            fn->insts[cur].b = var_b;
                                            reassoc_cnt++;
                                            loop_changed = true;
                                            changed = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    cur = next;
                }
            }
        }

        /* ZEUS-041: Hoist loop-invariant Safe C trap branch out of a side-effect-free loop header
         * into the preheader (`hdr: ... br inv_cond, trap_bb, cont_bb`). Because `hdr` runs
         * unconditionally on every loop entry (and after loop-rotation `preheader` only executes
         * when trip count > 0), moving the guard to `preheader` preserves exact trap semantics! */
        uint32_t hlast = fn->blocks[hdr].last_inst;
        if (hlast != ZEUS_IR_NONE && fn->insts[hlast].op == IR_BR &&
            licm_hdr_side_effect_free_before_term(fn, hdr)) {
            uint32_t hcond = fn->insts[hlast].a;
            uint32_t htrue = fn->insts[hlast].b;
            uint32_t hfalse = fn->insts[hlast].c;
            if (hcond < fn->inst_count &&
                fn->insts[hcond].block_id != ZEUS_IR_NONE &&
                fn->insts[hcond].block_id < nb &&
                in_loop_stamp[fn->insts[hcond].block_id] != loop_stamp &&
                cfg_dominates(&cfg, fn->insts[hcond].block_id, preheader)) {
                bool t_trap = (htrue < nb && in_loop_stamp[htrue] != loop_stamp &&
                               licm_block_is_cold_trap(fn, htrue, in_loop_stamp, loop_stamp) &&
                               hfalse < nb && in_loop_stamp[hfalse] == loop_stamp);
                bool f_trap = (!t_trap && hfalse < nb && in_loop_stamp[hfalse] != loop_stamp &&
                               licm_block_is_cold_trap(fn, hfalse, in_loop_stamp, loop_stamp) &&
                               htrue < nb && in_loop_stamp[htrue] == loop_stamp);
                if (t_trap || f_trap) {
                    uint32_t trap_bb = t_trap ? htrue : hfalse;
                    uint32_t cont_bb = t_trap ? hfalse : htrue;
                    /* Split a fresh preheader block `new_pre -> jmp hdr` so subsequent LICM rounds
                     * can keep hoisting chained invariant guards (cbz, SIZE_MAX/sizeof(T), wrap)! */
                    uint32_t new_pre = zeus_ir_new_block(fn);
                    ZeusIrInst *nj = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
                    nj->a = hdr;
                    zeus_ir_append_inst(fn, new_pre, nj->id);
                    for (uint32_t p = fn->blocks[hdr].first_inst; p != ZEUS_IR_NONE;
                         p = fn->insts[p].next_inst) {
                        if (fn->insts[p].op != IR_PHI) { break; }
                        ZeusIrInst *phi = &fn->insts[p];
                        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                            if (fn->arg_pool[phi->arg_start + k] == preheader) {
                                fn->arg_pool[phi->arg_start + k] = new_pre;
                            }
                        }
                    }
                    /* Update preheader terminator `jmp hdr` -> `br hcond, trap/new_pre` */
                    fn->insts[pre_term].op = IR_BR;
                    fn->insts[pre_term].a = hcond;
                    fn->insts[pre_term].b = t_trap ? trap_bb : new_pre;
                    fn->insts[pre_term].c = t_trap ? new_pre : trap_bb;
                    /* Replace header branch with unconditional `jmp cont_bb` */
                    fn->insts[hlast].op = IR_JMP;
                    fn->insts[hlast].a = cont_bb;
                    fn->insts[hlast].b = ZEUS_IR_NONE;
                    fn->insts[hlast].c = ZEUS_IR_NONE;
                    changed = true;
                    break; /* CFG changed; let outer driver rebuild domtree cleanly */
                }
            }
        }
    }

    return changed;
}

/* =========================================================================
 * Pass 5g: Counted-Loop Safe C Bounds Check Widening & Elimination (-O2)
 *
 * For single-exit rotated counted loops (0 <= i < n with n > 0 guarded on
 * preheader entry, no calls/volatiles/atomics/unsafe-divs/early-exits),
 * widens per-iteration Safe C slice bounds checks on `base + i * stride`
 * into a single preheader check (or eliminates them entirely when `n <= slice_len`
 * is already proved in IR), preserving exact OOB trapping & 0-trip semantics.
 * ========================================================================= */

static bool lbe_is_const_u64(const ZeusIrFunc *fn, uint32_t id, uint64_t *out) {
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op != IR_CONST_I) { return false; }
    *out = ins->imm_u64;
    return true;
}

static bool lbe_is_pow2_u64(uint64_t v, uint32_t *out_log2) {
    if (v == 0u || (v & (v - 1u)) != 0u) { return false; }
    uint32_t k = 0u;
    while ((v >> k) > 1u) { k++; }
    *out_log2 = k;
    return true;
}

static bool lbe_base_known_nonnull(const ZeusIrFunc *fn, uint32_t base_id) {
    if (base_id >= fn->inst_count) { return false; }
    uint32_t cur = base_id;
    if (fn->insts[cur].op == IR_PTRTOINT && fn->insts[cur].a < fn->inst_count) {
        cur = fn->insts[cur].a;
    }
    ZeusIrOp op = (ZeusIrOp)fn->insts[cur].op;
    return op == IR_ALLOCA || op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR;
}

/* Check whether entering `hdr` from `pre` is guarded by `0 < iv_limit` (trip count >= 1). */
static bool lbe_pre_proves_limit_pos(const ZeusIrFunc *fn, const CfgInfo *cfg,
                                     uint32_t pre, uint32_t hdr,
                                     uint32_t iv_limit, bool is_signed) {
    uint64_t cval = 0u;
    if (lbe_is_const_u64(fn, iv_limit, &cval)) {
        if (is_signed) {
            return (fn->insts[iv_limit].type == IR_I32)
                       ? ((int32_t)(uint32_t)cval > 0)
                       : ((int64_t)cval > 0);
        }
        return cval > 0u;
    }
    uint32_t cur = hdr;
    uint32_t pred = pre;
    for (uint32_t hop = 0u; hop < 4u; hop++) {
        uint32_t pl = fn->blocks[pred].last_inst;
        if (pl != ZEUS_IR_NONE && fn->insts[pl].op == IR_BR) {
            const ZeusIrInst *br = &fn->insts[pl];
            if (br->b != br->c && (br->b == cur || br->c == cur) &&
                br->a < fn->inst_count && fn->insts[br->a].op == IR_ICMP) {
                const ZeusIrInst *ci = &fn->insts[br->a];
                bool on_true = (br->b == cur);
                ZeusIrCmp cmp = (ZeusIrCmp)ci->cmp;
                if (!on_true) {
                    switch (cmp) {
                        case IR_CMP_EQ:  cmp = IR_CMP_NE;  break;
                        case IR_CMP_NE:  cmp = IR_CMP_EQ;  break;
                        case IR_CMP_SLT: cmp = IR_CMP_SGE; break;
                        case IR_CMP_SLE: cmp = IR_CMP_SGT; break;
                        case IR_CMP_SGT: cmp = IR_CMP_SLE; break;
                        case IR_CMP_SGE: cmp = IR_CMP_SLT; break;
                        case IR_CMP_ULT: cmp = IR_CMP_UGE; break;
                        case IR_CMP_ULE: cmp = IR_CMP_UGT; break;
                        case IR_CMP_UGT: cmp = IR_CMP_ULE; break;
                        case IR_CMP_UGE: cmp = IR_CMP_ULT; break;
                    }
                }
                uint64_t z = 0u;
                if (ci->a == iv_limit && lbe_is_const_u64(fn, ci->b, &z) && z == 0u) {
                    if (!is_signed && (cmp == IR_CMP_UGT || cmp == IR_CMP_NE)) { return true; }
                    if (is_signed && cmp == IR_CMP_SGT) { return true; }
                }
                if (ci->b == iv_limit && lbe_is_const_u64(fn, ci->a, &z) && z == 0u) {
                    if (!is_signed && (cmp == IR_CMP_ULT || cmp == IR_CMP_NE)) { return true; }
                    if (is_signed && cmp == IR_CMP_SLT) { return true; }
                }
            }
        }
        if (pred == 0u) { break; }
        uint32_t ps = cfg->pred_off[pred];
        uint32_t pe = cfg->pred_off[pred + 1u];
        if (pe - ps != 1u) { break; }
        cur = pred;
        pred = cfg->pred_data[ps];
    }
    return false;
}

/* Check whether `n64 <=u slice_len` is already guaranteed at `pre` (via equality, min-select,
 * constants, or a dominating guard branch on `pre`'s idom chain). */
static bool lbe_proves_ule(const ZeusIrFunc *fn, const CfgInfo *cfg, uint32_t pre,
                           uint32_t n_val, uint32_t slice_len) {
    if (n_val == slice_len) { return true; }
    uint64_t cn = 0u, cs = 0u;
    if (lbe_is_const_u64(fn, n_val, &cn) && lbe_is_const_u64(fn, slice_len, &cs)) {
        return cn <= cs;
    }
    if (n_val < fn->inst_count && fn->insts[n_val].op == IR_SELECT) {
        const ZeusIrInst *sel = &fn->insts[n_val];
        if (sel->a < fn->inst_count && fn->insts[sel->a].op == IR_ICMP) {
            const ZeusIrInst *ci = &fn->insts[sel->a];
            ZeusIrCmp cmp = (ZeusIrCmp)ci->cmp;
            /* select(x <u/<=u slice_len, x, slice_len) or select(slice_len >u/>=u x, x, slice_len) */
            if (sel->c == slice_len) {
                if ((ci->a == sel->b && ci->b == slice_len &&
                     (cmp == IR_CMP_ULT || cmp == IR_CMP_ULE)) ||
                    (ci->a == slice_len && ci->b == sel->b &&
                     (cmp == IR_CMP_UGT || cmp == IR_CMP_UGE))) {
                    return true;
                }
            }
            /* select(slice_len <u/<=u x, slice_len, x) or select(x >u/>=u slice_len, slice_len, x) */
            if (sel->b == slice_len) {
                if ((ci->a == slice_len && ci->b == sel->c &&
                     (cmp == IR_CMP_ULT || cmp == IR_CMP_ULE)) ||
                    (ci->a == sel->c && ci->b == slice_len &&
                     (cmp == IR_CMP_UGT || cmp == IR_CMP_UGE))) {
                    return true;
                }
            }
        }
    }
    uint32_t cur = pre;
    for (uint32_t hop = 0u; hop < 8u && cur != 0u; hop++) {
        uint32_t d = cfg->idom[cur];
        if (d == ZEUS_IR_NONE || d == cur) { break; }
        uint32_t dl = fn->blocks[d].last_inst;
        if (dl != ZEUS_IR_NONE && fn->insts[dl].op == IR_BR) {
            const ZeusIrInst *br = &fn->insts[dl];
            bool dom_t = (br->b != br->c) && cfg_dominates(cfg, br->b, pre) &&
                         (cfg->pred_off[br->b + 1u] - cfg->pred_off[br->b] == 1u);
            bool dom_f = (br->b != br->c) && cfg_dominates(cfg, br->c, pre) &&
                         (cfg->pred_off[br->c + 1u] - cfg->pred_off[br->c] == 1u);
            if ((dom_t != dom_f) && br->a < fn->inst_count && fn->insts[br->a].op == IR_ICMP) {
                const ZeusIrInst *ci = &fn->insts[br->a];
                ZeusIrCmp cmp = (ZeusIrCmp)ci->cmp;
                if (dom_f) {
                    switch (cmp) {
                        case IR_CMP_EQ:  cmp = IR_CMP_NE;  break;
                        case IR_CMP_NE:  cmp = IR_CMP_EQ;  break;
                        case IR_CMP_SLT: cmp = IR_CMP_SGE; break;
                        case IR_CMP_SLE: cmp = IR_CMP_SGT; break;
                        case IR_CMP_SGT: cmp = IR_CMP_SLE; break;
                        case IR_CMP_SGE: cmp = IR_CMP_SLT; break;
                        case IR_CMP_ULT: cmp = IR_CMP_UGE; break;
                        case IR_CMP_ULE: cmp = IR_CMP_UGT; break;
                        case IR_CMP_UGT: cmp = IR_CMP_ULE; break;
                        case IR_CMP_UGE: cmp = IR_CMP_ULT; break;
                    }
                }
                if (ci->a == n_val && ci->b == slice_len &&
                    (cmp == IR_CMP_ULT || cmp == IR_CMP_ULE || cmp == IR_CMP_EQ)) {
                    return true;
                }
                if (ci->a == slice_len && ci->b == n_val &&
                    (cmp == IR_CMP_UGT || cmp == IR_CMP_UGE || cmp == IR_CMP_EQ)) {
                    return true;
                }
            }
        }
        cur = d;
    }
    return false;
}

/* Check whether `hi == base + slice_len * stride` with overflow/wrap guards dominating `pre`. */
static bool lbe_match_slice_hi(const ZeusIrFunc *fn, const CfgInfo *cfg, uint32_t pre,
                               uint32_t base_id, uint32_t hi_id, uint64_t stride,
                               uint32_t *out_slice_len) {
    if (hi_id >= fn->inst_count || fn->insts[hi_id].op != IR_ADD) { return false; }
    const ZeusIrInst *hadd = &fn->insts[hi_id];
    uint32_t span_id = ZEUS_IR_NONE;
    if (hadd->a == base_id) { span_id = hadd->b; }
    else if (hadd->b == base_id) { span_id = hadd->a; }
    else { return false; }

    uint32_t slen = ZEUS_IR_NONE;
    if (stride == 1u) {
        slen = span_id;
    } else if (span_id < fn->inst_count) {
        const ZeusIrInst *si = &fn->insts[span_id];
        uint32_t log2_s = 0u;
        uint64_t cv = 0u;
        if (si->op == IR_SHL && lbe_is_pow2_u64(stride, &log2_s) &&
            lbe_is_const_u64(fn, si->b, &cv) && cv == (uint64_t)log2_s) {
            slen = si->a;
        } else if (si->op == IR_MUL) {
            if (lbe_is_const_u64(fn, si->b, &cv) && cv == stride) { slen = si->a; }
            else if (lbe_is_const_u64(fn, si->a, &cv) && cv == stride) { slen = si->b; }
        }
    }
    if (slen == ZEUS_IR_NONE) { return false; }

    /* Verify Safe C's entry overflow guards (`slen <= UINT64_MAX/stride` when stride>1,
     * and `hi >= base`) dominate `pre`! */
    bool have_mul_ok = (stride == 1u);
    bool have_wrap_ok = false;
    uint64_t max_n = UINT64_MAX / stride;
    uint32_t cur = pre;
    for (uint32_t hop = 0u; hop < 12u && cur != 0u && (!have_mul_ok || !have_wrap_ok); hop++) {
        uint32_t d = cfg->idom[cur];
        if (d == ZEUS_IR_NONE || d == cur) { break; }
        uint32_t dl = fn->blocks[d].last_inst;
        if (dl != ZEUS_IR_NONE && fn->insts[dl].op == IR_BR) {
            const ZeusIrInst *br = &fn->insts[dl];
            bool dom_t = (br->b != br->c) && cfg_dominates(cfg, br->b, pre) &&
                         (cfg->pred_off[br->b + 1u] - cfg->pred_off[br->b] == 1u);
            bool dom_f = (br->b != br->c) && cfg_dominates(cfg, br->c, pre) &&
                         (cfg->pred_off[br->c + 1u] - cfg->pred_off[br->c] == 1u);
            if ((dom_t != dom_f) && br->a < fn->inst_count && fn->insts[br->a].op == IR_ICMP) {
                const ZeusIrInst *ci = &fn->insts[br->a];
                uint64_t cv = 0u;
                if (dom_f) {
                    /* br (slen > max_n), trap, ok  -> on false edge, slen <= max_n */
                    if (ci->cmp == IR_CMP_UGT && ci->a == slen &&
                        lbe_is_const_u64(fn, ci->b, &cv) && cv <= max_n) {
                        have_mul_ok = true;
                    }
                    /* br (hi < base), trap, ok -> on false edge, hi >= base */
                    if (ci->cmp == IR_CMP_ULT && ci->a == hi_id && ci->b == base_id) {
                        have_wrap_ok = true;
                    }
                }
            }
        }
        cur = d;
    }
    if (have_mul_ok && have_wrap_ok) {
        *out_slice_len = slen;
        return true;
    }
    return false;
}

static bool lbe_match_iv_ext(const ZeusIrFunc *fn, uint32_t id, uint32_t iv_phi) {
    if (id == iv_phi) { return true; }
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    return (ins->op == IR_SEXT || ins->op == IR_ZEXT) && ins->type == IR_I64 && ins->a == iv_phi;
}

static bool lbe_match_affine_ptr_ex(const ZeusIrFunc *fn, const CfgInfo *cfg,
                                    const uint32_t *in_loop_stamp, uint32_t loop_stamp,
                                    uint32_t pre, uint32_t iv_phi, uint32_t p_id,
                                    uint32_t *out_base, uint64_t *out_stride,
                                    uint64_t *out_const_off) {
    if (p_id >= fn->inst_count) { return false; }
    const ZeusIrInst *pi = &fn->insts[p_id];
    if (pi->op != IR_ADD || pi->type != IR_I64) { return false; }
    *out_const_off = 0u;
    /* Handle `add(add(base, iv*stride), const_off)` (e.g. `scs[2*j + 1]` -> `(&scs + j*8) + 4`) */
    uint64_t tail_c = 0u;
    if (lbe_is_const_u64(fn, pi->b, &tail_c) && tail_c >= 1u && tail_c <= 4096u) {
        if (lbe_match_affine_ptr_ex(fn, cfg, in_loop_stamp, loop_stamp, pre, iv_phi,
                                    pi->a, out_base, out_stride, out_const_off) &&
            *out_const_off == 0u) {
            *out_const_off = tail_c;
            return true;
        }
    } else if (lbe_is_const_u64(fn, pi->a, &tail_c) && tail_c >= 1u && tail_c <= 4096u) {
        if (lbe_match_affine_ptr_ex(fn, cfg, in_loop_stamp, loop_stamp, pre, iv_phi,
                                    pi->b, out_base, out_stride, out_const_off) &&
            *out_const_off == 0u) {
            *out_const_off = tail_c;
            return true;
        }
    }
    uint32_t ops[2] = { pi->a, pi->b };
    for (int side = 0; side < 2; side++) {
        uint32_t b_cand = ops[side];
        uint32_t o_cand = ops[1 - side];
        if (!licm_val_is_inv(fn, cfg, in_loop_stamp, loop_stamp, pre, b_cand)) { continue; }
        if (lbe_match_iv_ext(fn, o_cand, iv_phi)) {
            *out_base = b_cand;
            *out_stride = 1u;
            return true;
        }
        if (o_cand < fn->inst_count) {
            const ZeusIrInst *oi = &fn->insts[o_cand];
            uint64_t cv = 0u;
            if (oi->op == IR_SHL && lbe_is_const_u64(fn, oi->b, &cv) &&
                cv >= 1u && cv <= 12u && lbe_match_iv_ext(fn, oi->a, iv_phi)) {
                *out_base = b_cand;
                *out_stride = UINT64_C(1) << cv;
                return true;
            }
            if (oi->op == IR_MUL) {
                if (lbe_is_const_u64(fn, oi->b, &cv) && cv >= 1u && cv <= 4096u &&
                    lbe_match_iv_ext(fn, oi->a, iv_phi)) {
                    *out_base = b_cand;
                    *out_stride = cv;
                    return true;
                }
                if (lbe_is_const_u64(fn, oi->a, &cv) && cv >= 1u && cv <= 4096u &&
                    lbe_match_iv_ext(fn, oi->b, iv_phi)) {
                    *out_base = b_cand;
                    *out_stride = cv;
                    return true;
                }
            }
            /* Handle `shl(shl(iv, k1), k2)` -> `iv * 2^(k1+k2)` (e.g. `scs[j*2]` = `(j<<1)<<2`)
             * and `shl(or/add(shl(iv, k1), c1), k2)` -> `iv * 2^(k1+k2) + c1 * 2^k2`
             * (e.g. `scs[j*2 + 1]` = `((j << 1) | 1) << 2` = `j*8 + 4`!) */
            if (oi->op == IR_SHL && lbe_is_const_u64(fn, oi->b, &cv) &&
                cv >= 1u && cv <= 6u && oi->a < fn->inst_count) {
                const ZeusIrInst *inn = &fn->insts[oi->a];
                uint64_t k1 = 0u;
                if (inn->op == IR_SHL && lbe_is_const_u64(fn, inn->b, &k1) &&
                    k1 >= 1u && k1 <= 6u && (k1 + cv) <= 12u &&
                    lbe_match_iv_ext(fn, inn->a, iv_phi)) {
                    *out_base = b_cand;
                    *out_stride = UINT64_C(1) << (k1 + cv);
                    return true;
                }
                if (inn->op == IR_ADD || inn->op == IR_OR) {
                    uint32_t ia = inn->a, ib = inn->b;
                    uint64_t ic = 0u;
                    uint32_t isrc = ZEUS_IR_NONE;
                    if (lbe_is_const_u64(fn, ib, &ic) && ic >= 1u && ic <= 64u) { isrc = ia; }
                    else if (lbe_is_const_u64(fn, ia, &ic) && ic >= 1u && ic <= 64u) { isrc = ib; }
                    if (isrc != ZEUS_IR_NONE && isrc < fn->inst_count) {
                        const ZeusIrInst *sh1 = &fn->insts[isrc];
                        if (sh1->op == IR_SHL && lbe_is_const_u64(fn, sh1->b, &k1) &&
                            k1 >= 1u && k1 <= 6u && (k1 + cv) <= 12u &&
                            (inn->op == IR_ADD || ic < (UINT64_C(1) << k1)) &&
                            lbe_match_iv_ext(fn, sh1->a, iv_phi)) {
                            *out_base = b_cand;
                            *out_stride = UINT64_C(1) << (k1 + cv);
                            *out_const_off = ic << cv;
                            return true;
                        }
                    }
                }
            }
        }
    }
    return false;
}

static bool lbe_match_affine_ptr(const ZeusIrFunc *fn, const CfgInfo *cfg,
                                 const uint32_t *in_loop_stamp, uint32_t loop_stamp,
                                 uint32_t pre, uint32_t iv_phi, uint32_t p_id,
                                 uint32_t *out_base, uint64_t *out_stride) {
    uint64_t coff = 0u;
    if (!lbe_match_affine_ptr_ex(fn, cfg, in_loop_stamp, loop_stamp, pre, iv_phi,
                                 p_id, out_base, out_stride, &coff)) {
        return false;
    }
    return coff == 0u;
}

typedef struct LbeBoundsCheck {
    uint32_t p_id;
    uint32_t p_end_id;
    uint32_t base_id;
    uint32_t lo_id;
    uint32_t hi_id;
    uint64_t elem_sz;
    uint64_t stride;
    uint64_t const_off;
    bool has_null_chk;
    bool has_lo_chk;
    bool has_hi_chk;
    bool has_wrap_chk;
} LbeBoundsCheck;

static bool lbe_collect_or_leaves(const ZeusIrFunc *fn, uint32_t id,
                                  uint32_t *leaves, uint32_t *cnt) {
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_OR) {
        return lbe_collect_or_leaves(fn, ins->a, leaves, cnt) &&
               lbe_collect_or_leaves(fn, ins->b, leaves, cnt);
    }
    if (ins->op == IR_ICMP) {
        if (*cnt >= 8u) { return false; }
        leaves[(*cnt)++] = id;
        return true;
    }
    return false;
}

static bool lbe_match_safec_bounds_check(const ZeusIrFunc *fn, const CfgInfo *cfg,
                                         const uint32_t *in_loop_stamp, uint32_t loop_stamp,
                                         uint32_t pre, uint32_t iv_phi, uint32_t bcond,
                                         LbeBoundsCheck *out) {
    uint32_t leaves[8];
    uint32_t lcnt = 0u;
    if (!lbe_collect_or_leaves(fn, bcond, leaves, &lcnt) || lcnt == 0u) {
        return false;
    }

    memset(out, 0, sizeof(*out));
    out->p_id = ZEUS_IR_NONE;
    out->p_end_id = ZEUS_IR_NONE;
    out->lo_id = ZEUS_IR_NONE;
    out->hi_id = ZEUS_IR_NONE;

    /* Fast path: standalone Safe C null check `icmp eq (base + iv*stride), 0` */
    if (lcnt == 1u) {
        const ZeusIrInst *ci = &fn->insts[leaves[0]];
        uint64_t zv = 0u;
        uint32_t cand_p = ZEUS_IR_NONE;
        if (ci->cmp == IR_CMP_EQ) {
            if (lbe_is_const_u64(fn, ci->b, &zv) && zv == 0u) { cand_p = ci->a; }
            else if (lbe_is_const_u64(fn, ci->a, &zv) && zv == 0u) { cand_p = ci->b; }
        }
        if (cand_p != ZEUS_IR_NONE && cand_p < fn->inst_count) {
            if (fn->insts[cand_p].op == IR_INTTOPTR && fn->insts[cand_p].a < fn->inst_count) {
                cand_p = fn->insts[cand_p].a;
            }
            if (lbe_match_affine_ptr(fn, cfg, in_loop_stamp, loop_stamp, pre, iv_phi,
                                     cand_p, &out->base_id, &out->stride)) {
                out->p_id = cand_p;
                out->elem_sz = out->stride;
                out->has_null_chk = true;
                return true;
            }
        }
    }

    /* Pass 1: find p_end = add.i64(p, elem_sz) from ugt/ult leaf */
    for (uint32_t k = 0u; k < lcnt; k++) {
        const ZeusIrInst *ci = &fn->insts[leaves[k]];
        if (ci->cmp == IR_CMP_UGT && ci->a < fn->inst_count &&
            fn->insts[ci->a].op == IR_ADD && fn->insts[ci->a].type == IR_I64) {
            const ZeusIrInst *pa = &fn->insts[ci->a];
            uint64_t esz = 0u;
            if (lbe_is_const_u64(fn, pa->b, &esz) && esz >= 1u && esz <= 4096u) {
                out->p_end_id = ci->a;
                out->p_id = pa->a;
                out->elem_sz = esz;
                break;
            }
            if (lbe_is_const_u64(fn, pa->a, &esz) && esz >= 1u && esz <= 4096u) {
                out->p_end_id = ci->a;
                out->p_id = pa->b;
                out->elem_sz = esz;
                break;
            }
        }
    }
    if (out->p_id == ZEUS_IR_NONE || out->p_end_id == ZEUS_IR_NONE) { return false; }

    /* Pass 2: validate every leaf in the OR tree matches one of the 4 Safe C checks */
    for (uint32_t k = 0u; k < lcnt; k++) {
        const ZeusIrInst *ci = &fn->insts[leaves[k]];
        uint64_t zv = 0u;
        if (ci->cmp == IR_CMP_EQ &&
            ((ci->a == out->p_id && lbe_is_const_u64(fn, ci->b, &zv) && zv == 0u) ||
             (ci->b == out->p_id && lbe_is_const_u64(fn, ci->a, &zv) && zv == 0u))) {
            out->has_null_chk = true;
        } else if (ci->cmp == IR_CMP_ULT && ci->a == out->p_id &&
                   licm_val_is_inv(fn, cfg, in_loop_stamp, loop_stamp, pre, ci->b)) {
            if (out->has_lo_chk && out->lo_id != ci->b) { return false; }
            out->has_lo_chk = true;
            out->lo_id = ci->b;
        } else if (ci->cmp == IR_CMP_UGT && ci->a == out->p_end_id &&
                   licm_val_is_inv(fn, cfg, in_loop_stamp, loop_stamp, pre, ci->b)) {
            if (out->has_hi_chk && out->hi_id != ci->b) { return false; }
            out->has_hi_chk = true;
            out->hi_id = ci->b;
        } else if (ci->cmp == IR_CMP_ULT && ci->a == out->p_end_id && ci->b == out->p_id) {
            out->has_wrap_chk = true;
        } else {
            return false;
        }
    }

    if (!out->has_hi_chk) { return false; }
    if (!lbe_match_affine_ptr_ex(fn, cfg, in_loop_stamp, loop_stamp, pre, iv_phi,
                                 out->p_id, &out->base_id, &out->stride, &out->const_off)) {
        return false;
    }
    return true;
}

static uint32_t lbe_or_cond(ZeusIrFunc *fn, uint32_t pre_term, uint32_t acc, uint32_t term) {
    if (acc == ZEUS_IR_NONE) { return term; }
    ZeusIrInst *o = zeus_ir_alloc_inst(fn, IR_OR, IR_I32);
    o->a = acc;
    o->b = term;
    uint32_t oid = o->id;
    zeus_ir_insert_before(fn, pre_term, oid);
    return oid;
}

bool zeus_opt_pass_loop_bounds_elim(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *cfg_in) {
    if (fn->block_count < 4u || fn->inst_count == 0u || fn->has_indirect_br) { return false; }

    /* Fast O(B) pre-check: skip completely if function has no IR_TRAP blocks */
    bool has_trap = false;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last != ZEUS_IR_NONE && fn->insts[last].op == IR_TRAP) {
            has_trap = true;
            break;
        }
    }
    if (!has_trap) { return false; }

    bool any_changed = false;
    for (uint32_t round = 0u; round < 8u; round++) {
        CfgInfo cfg_local;
        const CfgInfo *cfgp = (round == 0u && cfg_in != NULL) ? cfg_in : NULL;
        if (cfgp == NULL) {
            zeus_opt_cfg_build(fn, ar, &cfg_local);
            cfgp = &cfg_local;
        }
        const CfgInfo cfg = *cfgp;

        uint32_t nb = fn->block_count;
        uint32_t *in_loop_stamp = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        uint32_t *wl = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        uint32_t loop_stamp = 0u;
        bool round_changed = false;

        for (uint32_t ri = 0u; ri < cfg.rpo_count && !round_changed; ri++) {
            uint32_t hdr = cfg.rpo[ri];
            if (hdr == 0u) { continue; }
            uint32_t ps = cfg.pred_off[hdr];
            uint32_t pe = cfg.pred_off[hdr + 1u];
            if (pe - ps != 2u) { continue; }
            uint32_t p0 = cfg.pred_data[ps];
            uint32_t p1 = cfg.pred_data[ps + 1u];
            uint32_t pre = ZEUS_IR_NONE, latch = ZEUS_IR_NONE;
            if (cfg_dominates(&cfg, hdr, p1) && !cfg_dominates(&cfg, hdr, p0)) {
                pre = p0; latch = p1;
            } else if (cfg_dominates(&cfg, hdr, p0) && !cfg_dominates(&cfg, hdr, p1)) {
                pre = p1; latch = p0;
            } else {
                continue;
            }
            uint32_t pre_term = fn->blocks[pre].last_inst;
            if (pre_term == ZEUS_IR_NONE) { continue; }
            bool pre_is_jmp = (fn->insts[pre_term].op == IR_JMP && fn->insts[pre_term].a == hdr);
            bool pre_is_br = (fn->insts[pre_term].op == IR_BR &&
                              fn->insts[pre_term].b != fn->insts[pre_term].c &&
                              (fn->insts[pre_term].b == hdr || fn->insts[pre_term].c == hdr));
            if (!pre_is_jmp && !pre_is_br) { continue; }

            /* Collect natural loop blocks */
            loop_stamp++;
            in_loop_stamp[hdr] = loop_stamp;
            uint32_t wl_len = 0u;
            if (latch != hdr) {
                in_loop_stamp[latch] = loop_stamp;
                wl[wl_len++] = latch;
            }
            uint32_t q = 0u;
            while (q < wl_len) {
                uint32_t b = wl[q++];
                for (uint32_t pi = cfg.pred_off[b]; pi < cfg.pred_off[b + 1u]; pi++) {
                    uint32_t p = cfg.pred_data[pi];
                    if (in_loop_stamp[p] != loop_stamp) {
                        in_loop_stamp[p] = loop_stamp;
                        wl[wl_len++] = p;
                    }
                }
            }

            /* Identify latch_br and exit_bb */
            uint32_t latch_br = latch;
            uint32_t cont_target = hdr;
            uint32_t llast = fn->blocks[latch].last_inst;
            if (llast == ZEUS_IR_NONE) { continue; }
            if (fn->insts[llast].op == IR_JMP) {
                if (fn->insts[llast].a != hdr) { continue; }
                if (cfg.pred_off[latch + 1u] - cfg.pred_off[latch] != 1u) { continue; }
                latch_br = cfg.pred_data[cfg.pred_off[latch]];
                if (in_loop_stamp[latch_br] != loop_stamp) { continue; }
                cont_target = latch;
                llast = fn->blocks[latch_br].last_inst;
                if (llast == ZEUS_IR_NONE) { continue; }
            }
            if (fn->insts[llast].op != IR_BR) { continue; }
            uint32_t lb_t = fn->insts[llast].b;
            uint32_t lb_f = fn->insts[llast].c;
            bool cont_on_true = false;
            uint32_t exit_bb = ZEUS_IR_NONE;
            if (lb_t == cont_target && in_loop_stamp[lb_f] != loop_stamp) {
                cont_on_true = true;
                exit_bb = lb_f;
            } else if (lb_f == cont_target && in_loop_stamp[lb_t] != loop_stamp) {
                cont_on_true = false;
                exit_bb = lb_t;
            } else {
                continue;
            }

            /* Verify single-exit loop with zero calls, volatiles, atomics, or unsafe divs */
            bool loop_safe = true;
            for (uint32_t rj = 0u; rj < cfg.rpo_count && loop_safe; rj++) {
                uint32_t b = cfg.rpo[rj];
                if (in_loop_stamp[b] != loop_stamp) { continue; }
                for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                     c = fn->insts[c].next_inst) {
                    const ZeusIrInst *ins = &fn->insts[c];
                    ZeusIrOp op = (ZeusIrOp)ins->op;
                    if (ins->is_volatile || op == IR_CALL || zeus_ir_op_is_atomic(op) ||
                        op == IR_DYN_ALLOCA || op == IR_VA_START || op == IR_VA_ARG ||
                        op == IR_SWITCH || op == IR_INDIRECT_BR || op == IR_RET ||
                        op == IR_TRAP || op == IR_UNREACHABLE) {
                        loop_safe = false;
                        break;
                    }
                    if ((op == IR_SDIV || op == IR_UDIV || op == IR_SREM || op == IR_UREM) &&
                        !zeus_opt_is_safe_div_rem(fn, ins)) {
                        loop_safe = false;
                        break;
                    }
                }
                if (!loop_safe) { break; }
                uint32_t bl = fn->blocks[b].last_inst;
                if (bl == ZEUS_IR_NONE) { loop_safe = false; break; }
                const ZeusIrInst *term = &fn->insts[bl];
                if (term->op == IR_JMP) {
                    if (term->a >= nb || in_loop_stamp[term->a] != loop_stamp) {
                        loop_safe = false;
                    }
                } else if (term->op == IR_BR) {
                    uint32_t succs[2] = { term->b, term->c };
                    for (int s = 0; s < 2; s++) {
                        uint32_t sb = succs[s];
                        if (sb >= nb) { loop_safe = false; break; }
                        if (in_loop_stamp[sb] == loop_stamp) { continue; }
                        if (b == latch_br && sb == exit_bb) { continue; }
                        if (licm_block_is_cold_trap(fn, sb, in_loop_stamp, loop_stamp)) { continue; }
                        loop_safe = false;
                        break;
                    }
                } else {
                    loop_safe = false;
                }
            }
            if (!loop_safe) { continue; }

            /* Match canonical primary induction variable `iv_phi` (0 .. iv_limit, step +1) */
            uint32_t lcond = fn->insts[llast].a;
            if (lcond >= fn->inst_count || fn->insts[lcond].op != IR_ICMP) { continue; }
            ZeusIrCmp lcmp = (ZeusIrCmp)fn->insts[lcond].cmp;
            if (!cont_on_true) {
                switch (lcmp) {
                    case IR_CMP_EQ:  lcmp = IR_CMP_NE;  break;
                    case IR_CMP_NE:  lcmp = IR_CMP_EQ;  break;
                    case IR_CMP_SLT: lcmp = IR_CMP_SGE; break;
                    case IR_CMP_SLE: lcmp = IR_CMP_SGT; break;
                    case IR_CMP_SGT: lcmp = IR_CMP_SLE; break;
                    case IR_CMP_SGE: lcmp = IR_CMP_SLT; break;
                    case IR_CMP_ULT: lcmp = IR_CMP_UGE; break;
                    case IR_CMP_ULE: lcmp = IR_CMP_UGT; break;
                    case IR_CMP_UGT: lcmp = IR_CMP_ULE; break;
                    case IR_CMP_UGE: lcmp = IR_CMP_ULT; break;
                }
            }
            uint32_t iv_next = ZEUS_IR_NONE;
            uint32_t iv_limit = ZEUS_IR_NONE;
            bool is_signed = false;
            if (lcmp == IR_CMP_ULT || lcmp == IR_CMP_NE) {
                iv_next = fn->insts[lcond].a;
                iv_limit = fn->insts[lcond].b;
                is_signed = false;
            } else if (lcmp == IR_CMP_UGT) {
                iv_next = fn->insts[lcond].b;
                iv_limit = fn->insts[lcond].a;
                is_signed = false;
            } else if (lcmp == IR_CMP_SLT) {
                iv_next = fn->insts[lcond].a;
                iv_limit = fn->insts[lcond].b;
                is_signed = true;
            } else if (lcmp == IR_CMP_SGT) {
                iv_next = fn->insts[lcond].b;
                iv_limit = fn->insts[lcond].a;
                is_signed = true;
            } else {
                continue;
            }
            if (iv_next >= fn->inst_count || iv_limit >= fn->inst_count) { continue; }
            if (!licm_val_is_inv(fn, &cfg, in_loop_stamp, loop_stamp, pre, iv_limit)) { continue; }

            const ZeusIrInst *inext = &fn->insts[iv_next];
            if (inext->op != IR_ADD || (inext->type != IR_I64 && inext->type != IR_I32)) {
                continue;
            }
            uint32_t iv_phi = ZEUS_IR_NONE;
            uint64_t step_v = 0u;
            if (lbe_is_const_u64(fn, inext->b, &step_v) && step_v == 1u) {
                iv_phi = inext->a;
            } else if (lbe_is_const_u64(fn, inext->a, &step_v) && step_v == 1u) {
                iv_phi = inext->b;
            } else {
                continue;
            }
            if (iv_phi >= fn->inst_count || fn->insts[iv_phi].op != IR_PHI ||
                fn->insts[iv_phi].block_id != hdr || fn->insts[iv_phi].arg_count != 4u) {
                continue;
            }
            uint32_t iv_init = ZEUS_IR_NONE;
            uint32_t iv_back = ZEUS_IR_NONE;
            for (uint32_t k = 0u; k < 4u; k += 2u) {
                uint32_t pb = fn->arg_pool[fn->insts[iv_phi].arg_start + k];
                uint32_t pv = fn->arg_pool[fn->insts[iv_phi].arg_start + k + 1u];
                if (pb == pre) { iv_init = pv; }
                else if (pb == latch) { iv_back = pv; }
            }
            uint64_t init_c = 1u;
            if (iv_back != iv_next || !lbe_is_const_u64(fn, iv_init, &init_c) || init_c != 0u) {
                continue;
            }
            /* Require entry guard proving `iv_limit > 0` so 0-trip loops never reach `pre`! */
            if (!lbe_pre_proves_limit_pos(fn, &cfg, pre, hdr, iv_limit, is_signed)) {
                continue;
            }

            /* Walk the unconditional spine starting at `hdr` and widen every Safe C bounds check */
            uint32_t cur_bb = hdr;
            uint32_t cur_pre = pre;
            uint32_t cur_pre_term = pre_term;
            bool cur_pre_is_br = pre_is_br;
            for (uint32_t spine = 0u; spine < 16u; spine++) {
                uint32_t slast = fn->blocks[cur_bb].last_inst;
                if (slast == ZEUS_IR_NONE) { break; }
                ZeusIrOp sop = (ZeusIrOp)fn->insts[slast].op;
                if (sop == IR_JMP) {
                    uint32_t nxt = fn->insts[slast].a;
                    if (nxt == hdr || nxt >= nb || in_loop_stamp[nxt] != loop_stamp ||
                        cfg.pred_off[nxt + 1u] - cfg.pred_off[nxt] != 1u) {
                        break;
                    }
                    cur_bb = nxt;
                    continue;
                }
                if (sop != IR_BR || cur_bb == latch_br) { break; }
                uint32_t tbb = fn->insts[slast].b;
                uint32_t fbb = fn->insts[slast].c;
                if (tbb >= nb || fbb >= nb) { break; }
                bool t_trap = (in_loop_stamp[tbb] != loop_stamp) &&
                              licm_block_is_cold_trap(fn, tbb, in_loop_stamp, loop_stamp) &&
                              (in_loop_stamp[fbb] == loop_stamp) && (fbb != hdr) &&
                              (cfg.pred_off[fbb + 1u] - cfg.pred_off[fbb] == 1u);
                bool f_trap = (!t_trap &&
                               (in_loop_stamp[fbb] != loop_stamp) &&
                               licm_block_is_cold_trap(fn, fbb, in_loop_stamp, loop_stamp) &&
                               (in_loop_stamp[tbb] == loop_stamp) && (tbb != hdr) &&
                               (cfg.pred_off[tbb + 1u] - cfg.pred_off[tbb] == 1u));
                if (!t_trap && !f_trap) { break; }
                uint32_t trap_bb = t_trap ? tbb : fbb;
                uint32_t cont_bb = t_trap ? fbb : tbb;

                LbeBoundsCheck bc;
                bool matched_bc = false;
                if (t_trap) {
                    matched_bc = lbe_match_safec_bounds_check(fn, &cfg, in_loop_stamp, loop_stamp,
                                                              pre, iv_phi, fn->insts[slast].a, &bc);
                } else {
                    /* Trap on false edge: match standalone null check `br (p != 0)` or `br p` */
                    memset(&bc, 0, sizeof(bc));
                    bc.p_id = ZEUS_IR_NONE;
                    bc.p_end_id = ZEUS_IR_NONE;
                    bc.lo_id = ZEUS_IR_NONE;
                    bc.hi_id = ZEUS_IR_NONE;
                    uint32_t bcond = fn->insts[slast].a;
                    uint32_t cand_p = ZEUS_IR_NONE;
                    if (bcond < fn->inst_count) {
                        const ZeusIrInst *ci = &fn->insts[bcond];
                        uint64_t zv = 0u;
                        if (ci->op == IR_ICMP && ci->cmp == IR_CMP_NE) {
                            if (lbe_is_const_u64(fn, ci->b, &zv) && zv == 0u) { cand_p = ci->a; }
                            else if (lbe_is_const_u64(fn, ci->a, &zv) && zv == 0u) { cand_p = ci->b; }
                        } else if (ci->type == IR_PTR || ci->type == IR_I64) {
                            cand_p = bcond;
                        }
                    }
                    if (cand_p != ZEUS_IR_NONE && cand_p < fn->inst_count) {
                        if (fn->insts[cand_p].op == IR_INTTOPTR && fn->insts[cand_p].a < fn->inst_count) {
                            cand_p = fn->insts[cand_p].a;
                        }
                        if (lbe_match_affine_ptr(fn, &cfg, in_loop_stamp, loop_stamp, pre, iv_phi,
                                                 cand_p, &bc.base_id, &bc.stride)) {
                            bc.p_id = cand_p;
                            bc.elem_sz = bc.stride;
                            bc.has_null_chk = true;
                            matched_bc = true;
                        }
                    }
                }
                if (matched_bc) {
                    /* Check Case 1: `hi == base + slice_len * stride`, `lo == base`, and `n <=u slice_len` */
                    uint32_t slice_len = ZEUS_IR_NONE;
                    bool n_in_slice = false;
                    bool pure_null = (bc.has_null_chk && !bc.has_hi_chk &&
                                      !bc.has_lo_chk && !bc.has_wrap_chk);
                    if (!pure_null && bc.const_off == 0u && bc.elem_sz <= bc.stride &&
                        (!bc.has_lo_chk || bc.lo_id == bc.base_id) &&
                        fn->insts[iv_phi].type == IR_I64 &&
                        lbe_match_slice_hi(fn, &cfg, pre, bc.base_id, bc.hi_id, bc.stride, &slice_len) &&
                        lbe_proves_ule(fn, &cfg, pre, iv_limit, slice_len)) {
                        n_in_slice = true;
                    }

                    bool can_widen = n_in_slice || pure_null ||
                                     (bc.elem_sz <= bc.stride && bc.has_hi_chk && bc.has_wrap_chk);
                    if (can_widen) {
                        /* If cur_pre ends in IR_BR (rotated loop guard before split_critical_edges),
                         * materialize a dedicated preheader block on the pre -> hdr edge so checks
                         * ONLY execute when the entry guard (n > 0) passes! */
                        if (cur_pre_is_br) {
                            uint32_t edge_bb = zeus_ir_new_block(fn);
                            ZeusIrInst *ej = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
                            ej->a = hdr;
                            uint32_t ej_id = ej->id;
                            zeus_ir_append_inst(fn, edge_bb, ej_id);
                            if (fn->insts[cur_pre_term].b == hdr) {
                                fn->insts[cur_pre_term].b = edge_bb;
                            } else {
                                fn->insts[cur_pre_term].c = edge_bb;
                            }
                            for (uint32_t p = fn->blocks[hdr].first_inst; p != ZEUS_IR_NONE;
                                 p = fn->insts[p].next_inst) {
                                if (fn->insts[p].op != IR_PHI) { break; }
                                for (uint32_t k = 0u; k < fn->insts[p].arg_count; k += 2u) {
                                    if (fn->arg_pool[fn->insts[p].arg_start + k] == cur_pre) {
                                        fn->arg_pool[fn->insts[p].arg_start + k] = edge_bb;
                                    }
                                }
                            }
                            cur_pre = edge_bb;
                            cur_pre_term = ej_id;
                            cur_pre_is_br = false;
                        }
                        uint32_t pre_base = licm_materialize_in_pre(
                            fn, in_loop_stamp, loop_stamp, cur_pre_term, bc.base_id);
                        uint32_t pre_cond = ZEUS_IR_NONE;

                        /* If element has constant field offset (e.g. scs[2*j+1] -> base + 4),
                         * advance pre_base by const_off and check wrap on that addition! */
                        uint32_t pre_start = pre_base;
                        if (bc.const_off > 0u) {
                            ZeusIrInst *fc = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                            fc->imm_u64 = bc.const_off;
                            uint32_t fc_id = fc->id;
                            zeus_ir_insert_before(fn, cur_pre_term, fc_id);
                            ZeusIrInst *fa = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
                            fa->a = pre_base;
                            fa->b = fc_id;
                            pre_start = fa->id;
                            zeus_ir_insert_before(fn, cur_pre_term, pre_start);
                            ZeusIrInst *fw = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                            fw->cmp = IR_CMP_ULT;
                            fw->a = pre_start;
                            fw->b = pre_base;
                            uint32_t fw_id = fw->id;
                            zeus_ir_insert_before(fn, cur_pre_term, fw_id);
                            pre_cond = lbe_or_cond(fn, cur_pre_term, pre_cond, fw_id);
                        }

                        if (bc.has_null_chk && !lbe_base_known_nonnull(fn, pre_base)) {
                            ZeusIrInst *z0 = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                            z0->imm_u64 = 0u;
                            uint32_t z0_id = z0->id;
                            zeus_ir_insert_before(fn, cur_pre_term, z0_id);
                            ZeusIrInst *cn = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                            cn->cmp = IR_CMP_EQ;
                            cn->a = pre_start;
                            cn->b = z0_id;
                            uint32_t cn_id = cn->id;
                            zeus_ir_insert_before(fn, cur_pre_term, cn_id);
                            pre_cond = lbe_or_cond(fn, cur_pre_term, pre_cond, cn_id);
                        }

                        if (!n_in_slice) {
                            if (bc.has_lo_chk && (bc.const_off > 0u || bc.lo_id != bc.base_id)) {
                                uint32_t pre_lo = licm_materialize_in_pre(
                                    fn, in_loop_stamp, loop_stamp, cur_pre_term, bc.lo_id);
                                ZeusIrInst *cl = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                                cl->cmp = IR_CMP_ULT;
                                cl->a = pre_start;
                                cl->b = pre_lo;
                                uint32_t cl_id = cl->id;
                                zeus_ir_insert_before(fn, cur_pre_term, cl_id);
                                pre_cond = lbe_or_cond(fn, cur_pre_term, pre_cond, cl_id);
                            }

                            uint32_t pre_lim = licm_materialize_in_pre(
                                fn, in_loop_stamp, loop_stamp, cur_pre_term, iv_limit);
                            uint32_t n64 = pre_lim;
                            bool lim_is_i32 = (fn->insts[iv_phi].type == IR_I32);
                            if (lim_is_i32) {
                                ZeusIrInst *ze = zeus_ir_alloc_inst(fn, IR_ZEXT, IR_I64);
                                ze->a = pre_lim;
                                n64 = ze->id;
                                zeus_ir_insert_before(fn, cur_pre_term, n64);
                            }
                            bool use_n_minus_1 = (pure_null || bc.elem_sz < bc.stride);
                            uint32_t cnt_id = n64;
                            if (use_n_minus_1) {
                                /* Last accessed element starts at `pre_start + (n - 1) * stride` (n > 0 proved) */
                                ZeusIrInst *c1 = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                                c1->imm_u64 = 1u;
                                uint32_t c1_id = c1->id;
                                zeus_ir_insert_before(fn, cur_pre_term, c1_id);
                                ZeusIrInst *sb1 = zeus_ir_alloc_inst(fn, IR_SUB, IR_I64);
                                sb1->a = n64;
                                sb1->b = c1_id;
                                cnt_id = sb1->id;
                                zeus_ir_insert_before(fn, cur_pre_term, cnt_id);
                            }
                            if (bc.stride > 1u && !lim_is_i32) {
                                uint64_t ovf_lim = (!pure_null && bc.elem_sz < bc.stride)
                                                       ? ((UINT64_MAX - bc.elem_sz) / bc.stride)
                                                       : (UINT64_MAX / bc.stride);
                                ZeusIrInst *mc = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                                mc->imm_u64 = ovf_lim;
                                uint32_t mc_id = mc->id;
                                zeus_ir_insert_before(fn, cur_pre_term, mc_id);
                                ZeusIrInst *cm = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                                cm->cmp = IR_CMP_UGT;
                                cm->a = cnt_id;
                                cm->b = mc_id;
                                uint32_t cm_id = cm->id;
                                zeus_ir_insert_before(fn, cur_pre_term, cm_id);
                                pre_cond = lbe_or_cond(fn, cur_pre_term, pre_cond, cm_id);
                            }

                            uint32_t span_id = cnt_id;
                            if (bc.stride > 1u) {
                                uint32_t log2_s = 0u;
                                if (lbe_is_pow2_u64(bc.stride, &log2_s)) {
                                    ZeusIrInst *sc = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                                    sc->imm_u64 = log2_s;
                                    uint32_t sc_id = sc->id;
                                    zeus_ir_insert_before(fn, cur_pre_term, sc_id);
                                    ZeusIrInst *sh = zeus_ir_alloc_inst(fn, IR_SHL, IR_I64);
                                    sh->a = cnt_id;
                                    sh->b = sc_id;
                                    span_id = sh->id;
                                    zeus_ir_insert_before(fn, cur_pre_term, span_id);
                                } else {
                                    ZeusIrInst *sc = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                                    sc->imm_u64 = bc.stride;
                                    uint32_t sc_id = sc->id;
                                    zeus_ir_insert_before(fn, cur_pre_term, sc_id);
                                    ZeusIrInst *ml = zeus_ir_alloc_inst(fn, IR_MUL, IR_I64);
                                    ml->a = cnt_id;
                                    ml->b = sc_id;
                                    span_id = ml->id;
                                    zeus_ir_insert_before(fn, cur_pre_term, span_id);
                                }
                            }
                            if (!pure_null && bc.elem_sz < bc.stride) {
                                ZeusIrInst *ec = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                                ec->imm_u64 = bc.elem_sz;
                                uint32_t ec_id = ec->id;
                                zeus_ir_insert_before(fn, cur_pre_term, ec_id);
                                ZeusIrInst *ea = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
                                ea->a = span_id;
                                ea->b = ec_id;
                                span_id = ea->id;
                                zeus_ir_insert_before(fn, cur_pre_term, span_id);
                            }

                            ZeusIrInst *eadd = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
                            eadd->a = pre_start;
                            eadd->b = span_id;
                            uint32_t end_all = eadd->id;
                            zeus_ir_insert_before(fn, cur_pre_term, end_all);

                            if (!pure_null) {
                                uint32_t pre_hi = licm_materialize_in_pre(
                                    fn, in_loop_stamp, loop_stamp, cur_pre_term, bc.hi_id);
                                ZeusIrInst *ch = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                                ch->cmp = IR_CMP_UGT;
                                ch->a = end_all;
                                ch->b = pre_hi;
                                uint32_t ch_id = ch->id;
                                zeus_ir_insert_before(fn, cur_pre_term, ch_id);
                                pre_cond = lbe_or_cond(fn, cur_pre_term, pre_cond, ch_id);
                            }

                            ZeusIrInst *cw = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                            cw->cmp = IR_CMP_ULT;
                            cw->a = end_all;
                            cw->b = pre_start;
                            uint32_t cw_id = cw->id;
                            zeus_ir_insert_before(fn, cur_pre_term, cw_id);
                            pre_cond = lbe_or_cond(fn, cur_pre_term, pre_cond, cw_id);
                        }

                        if (pre_cond != ZEUS_IR_NONE) {
                            uint32_t pre_next = zeus_ir_new_block(fn);
                            ZeusIrInst *nj = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
                            nj->a = hdr;
                            uint32_t nj_id = nj->id;
                            zeus_ir_append_inst(fn, pre_next, nj_id);

                            fn->insts[cur_pre_term].op = IR_BR;
                            fn->insts[cur_pre_term].a = pre_cond;
                            fn->insts[cur_pre_term].b = trap_bb;
                            fn->insts[cur_pre_term].c = pre_next;

                            for (uint32_t p = fn->blocks[hdr].first_inst; p != ZEUS_IR_NONE;
                                 p = fn->insts[p].next_inst) {
                                if (fn->insts[p].op != IR_PHI) { break; }
                                for (uint32_t k = 0u; k < fn->insts[p].arg_count; k += 2u) {
                                    if (fn->arg_pool[fn->insts[p].arg_start + k] == cur_pre) {
                                        fn->arg_pool[fn->insts[p].arg_start + k] = pre_next;
                                    }
                                }
                            }
                            cur_pre = pre_next;
                            cur_pre_term = nj_id;
                        }

                        /* Eliminate per-iteration trap branch inside the loop! */
                        fn->insts[slast].op = IR_JMP;
                        fn->insts[slast].a = cont_bb;
                        fn->insts[slast].b = ZEUS_IR_NONE;
                        fn->insts[slast].c = ZEUS_IR_NONE;
                        round_changed = true;
                        any_changed = true;
                    }
                }
                cur_bb = cont_bb;
            }
        }

        if (!round_changed) { break; }
    }

    return any_changed;
}

/* =========================================================================
 * Pass 5d: Tail-Recursion & Associative Accumulator Elimination (-O2)
 * ========================================================================= */

static bool is_assoc_int_op(ZeusIrOp op, ZeusIrType ty) {
    if (ty != IR_I32 && ty != IR_I64) { return false; }
    return op == IR_ADD || op == IR_MUL || op == IR_XOR || op == IR_OR;
}

bool zeus_opt_pass_tail_rec(ZeusIrFunc *fn, ZeusArena *ar) {
    if (fn->block_count == 0u || fn->is_variadic || fn->has_indirect_br || fn->is_weak ||
        fn->param_count == 0u || fn->param_count > 8u || fn->ret_abi.kind != ABI_SCALAR) {
        return false;
    }
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        if (fn->param_abis[i].kind != ABI_SCALAR) { return false; }
    }

    /* Fast O(B) pre-check: require at least one IR_RET whose value is a self-call
     * (or binary op taking a self-call) before scanning all instructions! */
    uint32_t ninst = fn->inst_count;
    bool has_self_ret = false;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE || fn->insts[last].op != IR_RET) { continue; }
        uint32_t rv = fn->insts[last].a;
        if (rv == ZEUS_IR_NONE || rv >= ninst) { continue; }
        const ZeusIrInst *rins = &fn->insts[rv];
        if (rins->op == IR_CALL && rins->sym.ptr == fn->name.ptr) {
            has_self_ret = true;
            break;
        }
        if ((rins->op == IR_ADD || rins->op == IR_MUL || rins->op == IR_AND ||
             rins->op == IR_OR || rins->op == IR_XOR) &&
            ((rins->a < ninst && fn->insts[rins->a].op == IR_CALL &&
              fn->insts[rins->a].sym.ptr == fn->name.ptr) ||
             (rins->b < ninst && fn->insts[rins->b].op == IR_CALL &&
              fn->insts[rins->b].sym.ptr == fn->name.ptr))) {
            has_self_ret = true;
            break;
        }
    }
    if (!has_self_ret) { return false; }

    /* Require zero IR_ALLOCA / VA_START / VA_ARG so no local stack addresses escape */
    uint32_t arg_ids[8];
    for (uint32_t i = 0u; i < fn->param_count; i++) { arg_ids[i] = ZEUS_IR_NONE; }
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE; c = fn->insts[c].next_inst) {
            const ZeusIrInst *ins = &fn->insts[c];
            if (ins->op == IR_ALLOCA || ins->op == IR_DYN_ALLOCA || ins->op == IR_VA_START ||
                ins->op == IR_VA_ARG || ins->op == IR_FRAME_ADDR || ins->op == IR_SRET_PTR) {
                return false;
            }
            if (ins->op == IR_ARG && ins->imm_u64 < fn->param_count) {
                arg_ids[ins->imm_u64] = c;
            }
        }
    }
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        if (arg_ids[i] == ZEUS_IR_NONE) { return false; }
    }

    /* Compute use counts to verify tail calls have single use */
    uint32_t *uses = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE; c = fn->insts[c].next_inst) {
            const ZeusIrInst *ins = &fn->insts[c];
            if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                    if (v < ninst) { uses[v]++; }
                }
            } else if (ins->op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < ninst) { uses[ins->a]++; }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k];
                    if (v < ninst) { uses[v]++; }
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                if (ins->a < ninst) { uses[ins->a]++; }
            } else if (ins->op != IR_JMP && ins->op != IR_ARG &&
                       ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                       ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                if (ins->a < ninst) { uses[ins->a]++; }
                if (ins->b < ninst) { uses[ins->b]++; }
                if (ins->c < ninst) { uses[ins->c]++; }
            }
        }
    }

    /* Find tail-recursive return blocks: direct `ret self(...)` or `ret op(x, self(...))` */
    typedef struct TailSite {
        uint32_t bb;
        uint32_t ret_id;
        uint32_t call_id;
        uint32_t acc_op_id;  /* ZEUS_IR_NONE if direct tail call */
        uint32_t acc_other;  /* Non-call operand of associative op */
    } TailSite;
    TailSite sites[8];
    uint32_t site_cnt = 0u;
    bool needs_acc = false;
    ZeusIrOp acc_op = IR_NOP;

    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE || fn->insts[last].op != IR_RET) { continue; }
        uint32_t rv = fn->insts[last].a;
        if (rv == ZEUS_IR_NONE || rv >= ninst) { continue; }
        const ZeusIrInst *rins = &fn->insts[rv];

        if (rins->op == IR_CALL && rins->sym.ptr == fn->name.ptr &&
            rins->arg_count == fn->param_count && rins->block_id == b &&
            rins->next_inst == last && uses[rv] == 1u) {
            if (site_cnt < 8u) {
                sites[site_cnt].bb = b;
                sites[site_cnt].ret_id = last;
                sites[site_cnt].call_id = rv;
                sites[site_cnt].acc_op_id = ZEUS_IR_NONE;
                sites[site_cnt].acc_other = ZEUS_IR_NONE;
                site_cnt++;
            }
        } else if (is_assoc_int_op(rins->op, fn->ret_type) && rins->block_id == b &&
                   rins->next_inst == last && uses[rv] == 1u) {
            uint32_t call_id = ZEUS_IR_NONE, other = ZEUS_IR_NONE;
            if (rins->b < ninst && fn->insts[rins->b].op == IR_CALL &&
                fn->insts[rins->b].sym.ptr == fn->name.ptr &&
                fn->insts[rins->b].arg_count == fn->param_count &&
                fn->insts[rins->b].block_id == b &&
                fn->insts[rins->b].next_inst == rv && uses[rins->b] == 1u) {
                call_id = rins->b;
                other = rins->a;
            } else if (rins->a < ninst && fn->insts[rins->a].op == IR_CALL &&
                       fn->insts[rins->a].sym.ptr == fn->name.ptr &&
                       fn->insts[rins->a].arg_count == fn->param_count &&
                       fn->insts[rins->a].block_id == b &&
                       fn->insts[rins->a].next_inst == rv && uses[rins->a] == 1u) {
                call_id = rins->a;
                other = rins->b;
            }
            if (call_id != ZEUS_IR_NONE && other != call_id && site_cnt < 8u) {
                if (needs_acc && acc_op != rins->op) { return false; }
                needs_acc = true;
                acc_op = rins->op;
                sites[site_cnt].bb = b;
                sites[site_cnt].ret_id = last;
                sites[site_cnt].call_id = call_id;
                sites[site_cnt].acc_op_id = rv;
                sites[site_cnt].acc_other = other;
                site_cnt++;
            }
        }
    }
    if (site_cnt == 0u) { return false; }

    /* Verify entry bb0 has no incoming edges already */
    CfgInfo cfg;
    zeus_opt_cfg_build(fn, ar, &cfg);
    if ((cfg.pred_off[1] - cfg.pred_off[0]) != 0u) { return false; }

    /* Create loop_hdr block and move all non-IR_ARG instructions of bb0 into loop_hdr */
    uint32_t loop_hdr = zeus_ir_new_block(fn);
    for (uint32_t c = fn->blocks[0].first_inst; c != ZEUS_IR_NONE;) {
        uint32_t next = fn->insts[c].next_inst;
        if (fn->insts[c].op != IR_ARG) {
            zeus_ir_unlink_inst(fn, c);
            zeus_ir_append_inst(fn, loop_hdr, c);
        }
        c = next;
    }
    /* Update any PHIs in loop_hdr's successors that referenced bb0 -> loop_hdr */
    {
        uint32_t llast = fn->blocks[loop_hdr].last_inst;
        if (llast != ZEUS_IR_NONE) {
            const ZeusIrInst *lterm = &fn->insts[llast];
            uint32_t total = 0u;
            if (lterm->op == IR_JMP) { total = 1u; }
            else if (lterm->op == IR_BR) { total = 2u; }
            else if (lterm->op == IR_SWITCH) { total = 1u + lterm->arg_count; }
            for (uint32_t s = 0u; s < total; s++) {
                uint32_t sb = (lterm->op == IR_JMP) ? lterm->a
                              : (lterm->op == IR_BR ? (s == 0u ? lterm->b : lterm->c)
                                                    : (s == 0u ? lterm->b : fn->arg_pool[lterm->arg_start + s - 1u]));
                for (uint32_t p = fn->blocks[sb].first_inst; p != ZEUS_IR_NONE; p = fn->insts[p].next_inst) {
                    ZeusIrInst *phi = &fn->insts[p];
                    if (phi->op != IR_PHI) { break; }
                    for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                        if (fn->arg_pool[phi->arg_start + k] == 0u) {
                            fn->arg_pool[phi->arg_start + k] = loop_hdr;
                        }
                    }
                }
            }
        }
    }
    /* Update any tail sites that were originally in bb0 -> loop_hdr */
    for (uint32_t si = 0u; si < site_cnt; si++) {
        if (sites[si].bb == 0u) { sites[si].bb = loop_hdr; }
    }

    /* Emit optional accumulator identity constant in bb0 + jmp loop_hdr */
    uint32_t acc_init = ZEUS_IR_NONE;
    if (needs_acc) {
        ZeusIrInst *ci = zeus_ir_alloc_inst(fn, IR_CONST_I, fn->ret_type);
        ci->imm_u64 = (acc_op == IR_MUL) ? 1u : 0u;
        acc_init = ci->id;
        zeus_ir_append_inst(fn, 0u, acc_init);
    }
    ZeusIrInst *ejmp = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
    ejmp->a = loop_hdr;
    uint32_t ejmp_id = ejmp->id;
    zeus_ir_append_inst(fn, 0u, ejmp_id);

    /* Create PHIs in loop_hdr for each parameter (and optional accumulator) */
    uint32_t param_phis[8];
    uint32_t acc_phi = ZEUS_IR_NONE;
    uint32_t insert_before = fn->blocks[loop_hdr].first_inst;
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        ZeusIrInst *phi = zeus_ir_alloc_inst(fn, IR_PHI, fn->param_types[i]);
        param_phis[i] = phi->id;
        zeus_ir_insert_before(fn, insert_before, param_phis[i]);
    }
    if (needs_acc) {
        ZeusIrInst *phi = zeus_ir_alloc_inst(fn, IR_PHI, fn->ret_type);
        acc_phi = phi->id;
        zeus_ir_insert_before(fn, insert_before, acc_phi);
    }

    /* Replace all uses of IR_ARG i with param_phis[i] */
    uint32_t *rep = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, fn->inst_count);
    for (uint32_t i = 0u; i < fn->inst_count; i++) { rep[i] = ZEUS_IR_NONE; }
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        rep[arg_ids[i]] = param_phis[i];
    }
    zeus_opt_apply_replacements(fn, rep);

    /* Rewrite each tail-recursive site into accumulator update + jmp loop_hdr */
    uint32_t site_args[8][8];
    uint32_t site_acc_next[8];
    for (uint32_t si = 0u; si < site_cnt; si++) {
        ZeusIrInst *cins = &fn->insts[sites[si].call_id];
        for (uint32_t i = 0u; i < fn->param_count; i++) {
            site_args[si][i] = fn->arg_pool[cins->arg_start + i];
        }
        if (needs_acc) {
            if (sites[si].acc_op_id != ZEUS_IR_NONE) {
                uint32_t other = sites[si].acc_other;
                if (other < fn->inst_count && rep[other] != ZEUS_IR_NONE) { other = rep[other]; }
                ZeusIrInst *an = zeus_ir_alloc_inst(fn, acc_op, fn->ret_type);
                an->a = acc_phi;
                an->b = other;
                site_acc_next[si] = an->id;
                zeus_ir_insert_before(fn, sites[si].call_id, site_acc_next[si]);
                zeus_ir_unlink_inst(fn, sites[si].acc_op_id);
            } else {
                site_acc_next[si] = acc_phi;
            }
        }
        zeus_ir_unlink_inst(fn, sites[si].call_id);
        fn->insts[sites[si].ret_id].op = IR_JMP;
        fn->insts[sites[si].ret_id].a = loop_hdr;
        fn->insts[sites[si].ret_id].b = ZEUS_IR_NONE;
        fn->insts[sites[si].ret_id].c = ZEUS_IR_NONE;
    }

    /* Populate PHI incoming edges in loop_hdr */
    uint32_t num_edges = 1u + site_cnt;
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        uint32_t start = zeus_ir_alloc_arg_pool(fn, num_edges * 2u);
        fn->arg_pool[start] = 0u;
        fn->arg_pool[start + 1u] = arg_ids[i];
        for (uint32_t si = 0u; si < site_cnt; si++) {
            fn->arg_pool[start + (1u + si) * 2u] = sites[si].bb;
            fn->arg_pool[start + (1u + si) * 2u + 1u] = site_args[si][i];
        }
        fn->insts[param_phis[i]].arg_start = start;
        fn->insts[param_phis[i]].arg_count = num_edges * 2u;
    }
    if (needs_acc) {
        uint32_t start = zeus_ir_alloc_arg_pool(fn, num_edges * 2u);
        fn->arg_pool[start] = 0u;
        fn->arg_pool[start + 1u] = acc_init;
        for (uint32_t si = 0u; si < site_cnt; si++) {
            fn->arg_pool[start + (1u + si) * 2u] = sites[si].bb;
            fn->arg_pool[start + (1u + si) * 2u + 1u] = site_acc_next[si];
        }
        fn->insts[acc_phi].arg_start = start;
        fn->insts[acc_phi].arg_count = num_edges * 2u;

        /* Update all remaining base-case IR_RET v -> IR_RET op(acc_phi, v) */
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            uint32_t last = fn->blocks[b].last_inst;
            if (last == ZEUS_IR_NONE || fn->insts[last].op != IR_RET) { continue; }
            uint32_t rv = fn->insts[last].a;
            if (rv == ZEUS_IR_NONE) { continue; }
            ZeusIrInst *comb = zeus_ir_alloc_inst(fn, acc_op, fn->ret_type);
            comb->a = acc_phi;
            comb->b = rv;
            uint32_t cid = comb->id;
            zeus_ir_insert_before(fn, last, cid);
            fn->insts[last].a = cid;
        }
    }

    return true;
}

/* =========================================================================
 * Pass 5f: SSA Loop Rotation (Top-Tested -> Bottom-Tested Loops, -O2)
 * ========================================================================= */

uint32_t zeus_opt_rot_lookup(const uint32_t *keys, const uint32_t *vals, uint32_t cnt, uint32_t v) {
    for (uint32_t i = 0u; i < cnt; i++) {
        if (keys[i] == v) { return vals[i]; }
    }
    return v;
}

bool zeus_opt_is_rotatable_hdr_op(ZeusIrOp op) {
    switch (op) {
        case IR_CONST_I:
        case IR_CONST_F:
        case IR_ADD:
        case IR_SUB:
        case IR_MUL:
        case IR_AND:
        case IR_OR:
        case IR_XOR:
        case IR_SHL:
        case IR_LSHR:
        case IR_ASHR:
        case IR_ROTR:
        case IR_NEG:
        case IR_NOT:
        case IR_CLZ:
        case IR_CTZ:
        case IR_BSWAP:
        case IR_CRC32:
        case IR_POPCNT:
        case IR_FADD:
        case IR_FSUB:
        case IR_FMUL:
        case IR_FNEG:
        case IR_ICMP:
        case IR_FCMP:
        case IR_SEXT:
        case IR_ZEXT:
        case IR_TRUNC:
        case IR_FEXT:
        case IR_FTRUNC:
        case IR_SITOFP:
        case IR_UITOFP:
        case IR_PTRTOINT:
        case IR_INTTOPTR:
            return true;
        default:
            return false;
    }
}

static void rot_replace_in_inst(ZeusIrFunc *fn, uint32_t id,
                                const uint32_t *from, const uint32_t *to, uint32_t cnt) {
    ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_PHI) {
        for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
            uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
            fn->arg_pool[ins->arg_start + k + 1u] = zeus_opt_rot_lookup(from, to, cnt, v);
        }
    } else if (ins->op == IR_CALL) {
        if (ins->sym.ptr == NULL && ins->a != ZEUS_IR_NONE) {
            ins->a = zeus_opt_rot_lookup(from, to, cnt, ins->a);
        }
        if (ins->call_ret_ptr != ZEUS_IR_NONE) {
            ins->call_ret_ptr = zeus_opt_rot_lookup(from, to, cnt, ins->call_ret_ptr);
        }
        for (uint32_t k = 0u; k < ins->arg_count; k++) {
            uint32_t v = fn->arg_pool[ins->arg_start + k];
            fn->arg_pool[ins->arg_start + k] = zeus_opt_rot_lookup(from, to, cnt, v);
        }
    } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
        if (ins->a != ZEUS_IR_NONE) { ins->a = zeus_opt_rot_lookup(from, to, cnt, ins->a); }
    } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
               ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
               ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
        if (ins->a != ZEUS_IR_NONE) { ins->a = zeus_opt_rot_lookup(from, to, cnt, ins->a); }
        if (ins->b != ZEUS_IR_NONE) { ins->b = zeus_opt_rot_lookup(from, to, cnt, ins->b); }
        if (ins->c != ZEUS_IR_NONE) { ins->c = zeus_opt_rot_lookup(from, to, cnt, ins->c); }
    }
}

bool zeus_opt_inst_uses_any(const ZeusIrFunc *fn, uint32_t id,
                          const uint32_t *keys, uint32_t cnt, uint8_t *hit_flags) {
    const ZeusIrInst *ins = &fn->insts[id];
    bool any = false;
    if (ins->op == IR_PHI) {
        for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
            uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
            for (uint32_t i = 0u; i < cnt; i++) {
                if (keys[i] == v) { hit_flags[i] = 1u; any = true; }
            }
        }
    } else if (ins->op == IR_CALL) {
        if (ins->sym.ptr == NULL) {
            for (uint32_t i = 0u; i < cnt; i++) {
                if (keys[i] == ins->a) { hit_flags[i] = 1u; any = true; }
            }
        }
        for (uint32_t i = 0u; i < cnt; i++) {
            if (keys[i] == ins->call_ret_ptr) { hit_flags[i] = 1u; any = true; }
        }
        for (uint32_t k = 0u; k < ins->arg_count; k++) {
            uint32_t v = fn->arg_pool[ins->arg_start + k];
            for (uint32_t i = 0u; i < cnt; i++) {
                if (keys[i] == v) { hit_flags[i] = 1u; any = true; }
            }
        }
    } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
        for (uint32_t i = 0u; i < cnt; i++) {
            if (keys[i] == ins->a) { hit_flags[i] = 1u; any = true; }
        }
    } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
               ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
               ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
        for (uint32_t i = 0u; i < cnt; i++) {
            if (keys[i] == ins->a || keys[i] == ins->b || keys[i] == ins->c) {
                hit_flags[i] = 1u;
                any = true;
            }
        }
    }
    return any;
}

static bool rot_has_cand(const ZeusIrFunc *fn) {
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t l = fn->blocks[b].last_inst;
        if (l == ZEUS_IR_NONE || fn->insts[l].op != IR_JMP) { continue; }
        uint32_t hdr = fn->insts[l].a;
        if (hdr > 0u && hdr != b && hdr < fn->block_count) {
            uint32_t hl = fn->blocks[hdr].last_inst;
            if (hl != ZEUS_IR_NONE && fn->insts[hl].op == IR_BR) {
                return true;
            }
        }
    }
    return false;
}

bool zeus_opt_pass_loop_rotate(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *initial_cfg) {
    if (fn->block_count < 3u || fn->inst_count == 0u || fn->inst_count > 8192u) { return false; }
    if (!rot_has_cand(fn)) { return false; }

    bool any_changed = false;
    for (uint32_t rot_iter = 0u; rot_iter < 16u; rot_iter++) {
        if (rot_iter > 0u && !rot_has_cand(fn)) { break; }
        CfgInfo local_cfg;
        const CfgInfo *cfg_p = initial_cfg;
        if (rot_iter > 0u || cfg_p == NULL) {
            zeus_opt_cfg_build(fn, ar, &local_cfg);
            cfg_p = &local_cfg;
        }
        CfgInfo cfg = *cfg_p;
        uint32_t nb = fn->block_count;
        uint8_t *in_loop = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
        uint32_t *wl = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
        bool rotated = false;

        for (uint32_t ri = 0u; ri < cfg.rpo_count && !rotated; ri++) {
            uint32_t latch = cfg.rpo[ri];
            uint32_t lterm_id = fn->blocks[latch].last_inst;
            if (lterm_id == ZEUS_IR_NONE || fn->insts[lterm_id].op != IR_JMP) { continue; }
            uint32_t hdr = fn->insts[lterm_id].a;
            if (hdr == 0u || hdr == latch || !cfg_dominates(&cfg, hdr, latch)) { continue; }

            uint32_t hterm_id = fn->blocks[hdr].last_inst;
            if (hterm_id == ZEUS_IR_NONE || fn->insts[hterm_id].op != IR_BR) { continue; }

            /* hdr must have exactly 2 predecessors: pre (outside) and latch (inside) */
            if ((cfg.pred_off[hdr + 1u] - cfg.pred_off[hdr]) != 2u) { continue; }

            /* Collect natural loop blocks for latch -> hdr */
            memset(in_loop, 0, nb);
            in_loop[hdr] = 1u;
            uint32_t wl_len = 0u;
            in_loop[latch] = 1u;
            wl[wl_len++] = latch;
            while (wl_len > 0u) {
                uint32_t b = wl[--wl_len];
                for (uint32_t pi = cfg.pred_off[b]; pi < cfg.pred_off[b + 1u]; pi++) {
                    uint32_t p = cfg.pred_data[pi];
                    if (!in_loop[p]) {
                        in_loop[p] = 1u;
                        wl[wl_len++] = p;
                    }
                }
            }

            uint32_t p0 = cfg.pred_data[cfg.pred_off[hdr]];
            uint32_t p1 = cfg.pred_data[cfg.pred_off[hdr] + 1u];
            uint32_t pre = (p0 == latch) ? p1 : (p1 == latch ? p0 : ZEUS_IR_NONE);
            if (pre == ZEUS_IR_NONE || in_loop[pre]) { continue; }
            uint32_t pterm_id = fn->blocks[pre].last_inst;
            if (pterm_id == ZEUS_IR_NONE || fn->insts[pterm_id].op != IR_JMP ||
                fn->insts[pterm_id].a != hdr) {
                continue;
            }

            /* One branch target must be body_bb (sole pred hdr, no PHIs), other exit_bb (outside) */
            uint32_t tbb = fn->insts[hterm_id].b;
            uint32_t ebb = fn->insts[hterm_id].c;
            if (tbb == ebb || tbb == hdr || ebb == hdr) { continue; }
            bool body_is_true = false;
            uint32_t body_bb = ZEUS_IR_NONE;
            uint32_t exit_bb = ZEUS_IR_NONE;
            if (in_loop[tbb] && !in_loop[ebb]) {
                body_is_true = true;
                body_bb = tbb;
                exit_bb = ebb;
            } else if (in_loop[ebb] && !in_loop[tbb]) {
                body_is_true = false;
                body_bb = ebb;
                exit_bb = tbb;
            } else {
                continue;
            }
            if ((cfg.pred_off[body_bb + 1u] - cfg.pred_off[body_bb]) != 1u) { continue; }
            if (fn->blocks[body_bb].first_inst == ZEUS_IR_NONE ||
                fn->insts[fn->blocks[body_bb].first_inst].op == IR_PHI) {
                continue;
            }

            /* Inspect hdr's PHIs and pure condition instructions */
            uint32_t h_ids[64];
            uint8_t h_is_phi[64];
            uint32_t val_pre[64];
            uint32_t val_latch[64];
            uint32_t h_cnt = 0u;
            uint32_t phi_cnt = 0u;
            uint32_t pure_cnt = 0u;
            bool hdr_ok = true;

            for (uint32_t c = fn->blocks[hdr].first_inst; c != ZEUS_IR_NONE && c != hterm_id;
                 c = fn->insts[c].next_inst) {
                const ZeusIrInst *ins = &fn->insts[c];
                if (h_cnt >= 64u) { hdr_ok = false; break; }
                if (ins->op == IR_PHI) {
                    if (ins->arg_count != 4u || phi_cnt >= 48u) { hdr_ok = false; break; }
                    uint32_t vp = ZEUS_IR_NONE, vl = ZEUS_IR_NONE;
                    for (uint32_t k = 0u; k < 4u; k += 2u) {
                        uint32_t pb = fn->arg_pool[ins->arg_start + k];
                        uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                        if (pb == pre) { vp = pv; }
                        else if (pb == latch) { vl = pv; }
                    }
                    if (vp == ZEUS_IR_NONE || vl == ZEUS_IR_NONE) { hdr_ok = false; break; }
                    if (fn->insts[vl].block_id == hdr && fn->insts[vl].op != IR_PHI) {
                        hdr_ok = false;
                        break;
                    }
                    h_ids[h_cnt] = c;
                    h_is_phi[h_cnt] = 1u;
                    val_pre[h_cnt] = vp;
                    val_latch[h_cnt] = vl;
                    h_cnt++;
                    phi_cnt++;
                } else {
                    if (!zeus_opt_is_rotatable_hdr_op(ins->op) || pure_cnt >= 8u) { hdr_ok = false; break; }
                    h_ids[h_cnt] = c;
                    h_is_phi[h_cnt] = 0u;
                    val_pre[h_cnt] = ZEUS_IR_NONE;
                    val_latch[h_cnt] = ZEUS_IR_NONE;
                    h_cnt++;
                    pure_cnt++;
                }
            }
            if (!hdr_ok || pure_cnt == 0u) { continue; }

            /* Scan uses of hdr instructions inside body (including early-break blocks dominated
             * by body_bb!) and outside the loop. */
            uint8_t *in_body = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
            for (uint32_t b = 0u; b < nb; b++) {
                if (b != hdr && (in_loop[b] || cfg_dominates(&cfg, body_bb, b))) {
                    in_body[b] = 1u;
                }
            }

            uint8_t used_in_body[64];
            uint8_t used_exit_phi[64];
            uint8_t used_outside_direct[64];
            memset(used_in_body, 0, sizeof(used_in_body));
            memset(used_exit_phi, 0, sizeof(used_exit_phi));
            memset(used_outside_direct, 0, sizeof(used_outside_direct));

            bool dom_ok = true;
            for (uint32_t b = 0u; b < nb && dom_ok; b++) {
                if (b == hdr) { continue; }
                for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                     c = fn->insts[c].next_inst) {
                    if (in_body[b]) {
                        (void)zeus_opt_inst_uses_any(fn, c, h_ids, h_cnt, used_in_body);
                    } else if (b == exit_bb && fn->insts[c].op == IR_PHI) {
                        const ZeusIrInst *ep = &fn->insts[c];
                        for (uint32_t k = 0u; k < ep->arg_count; k += 2u) {
                            uint32_t pb = fn->arg_pool[ep->arg_start + k];
                            uint32_t pv = fn->arg_pool[ep->arg_start + k + 1u];
                            for (uint32_t i = 0u; i < h_cnt; i++) {
                                if (h_ids[i] == pv) {
                                    if (pb == hdr) { used_exit_phi[i] = 1u; }
                                    else if (in_body[pb]) { used_in_body[i] = 1u; }
                                    else { dom_ok = false; }
                                }
                            }
                        }
                    } else if (fn->insts[c].op == IR_PHI) {
                        const ZeusIrInst *ep = &fn->insts[c];
                        for (uint32_t k = 0u; k < ep->arg_count; k += 2u) {
                            uint32_t pb = fn->arg_pool[ep->arg_start + k];
                            uint32_t pv = fn->arg_pool[ep->arg_start + k + 1u];
                            for (uint32_t i = 0u; i < h_cnt; i++) {
                                if (h_ids[i] == pv) {
                                    if (cfg_dominates(&cfg, exit_bb, pb)) {
                                        used_outside_direct[i] = 1u;
                                    } else {
                                        dom_ok = false;
                                    }
                                }
                            }
                        }
                    } else {
                        uint8_t tmp[64];
                        memset(tmp, 0, sizeof(tmp));
                        if (zeus_opt_inst_uses_any(fn, c, h_ids, h_cnt, tmp)) {
                            if (!cfg_dominates(&cfg, exit_bb, b)) {
                                dom_ok = false;
                                break;
                            }
                            for (uint32_t i = 0u; i < h_cnt; i++) {
                                if (tmp[i]) { used_outside_direct[i] = 1u; }
                            }
                        }
                    }
                }
            }
            if (!dom_ok) { continue; }

            bool any_outside_direct = false;
            for (uint32_t i = 0u; i < h_cnt; i++) {
                if (used_outside_direct[i]) { any_outside_direct = true; }
            }
            uint32_t exit_preds = cfg.pred_off[exit_bb + 1u] - cfg.pred_off[exit_bb];
            if (any_outside_direct) {
                /* Require every predecessor of exit_bb to be hdr or dominated by body_bb
                 * (handles early `break` exits like mandelbrot cleanly!) */
                bool all_preds_in_loop = true;
                for (uint32_t pi = cfg.pred_off[exit_bb]; pi < cfg.pred_off[exit_bb + 1u]; pi++) {
                    uint32_t pb = cfg.pred_data[pi];
                    if (pb != hdr && !in_body[pb]) {
                        all_preds_in_loop = false;
                        break;
                    }
                }
                if (!all_preds_in_loop || exit_preds > 8u) { continue; }
            }

            /* === COMMIT ROTATION === */
            uint32_t cond_id = fn->insts[hterm_id].a;

            /* 1. Move hdr's PHIs to the top of body_bb (same IDs, same [pre, latch] preds!) */
            uint32_t body_first = fn->blocks[body_bb].first_inst;
            for (uint32_t i = 0u; i < h_cnt; i++) {
                if (h_is_phi[i]) {
                    zeus_ir_unlink_inst(fn, h_ids[i]);
                    zeus_ir_insert_before(fn, body_first, h_ids[i]);
                }
            }

            /* 2. Clone hdr's pure condition ops into pre (before pterm_id) and latch (before lterm_id) */
            for (uint32_t i = 0u; i < h_cnt; i++) {
                if (h_is_phi[i]) { continue; }
                uint32_t src_id = h_ids[i];
                ZeusIrOp sop = fn->insts[src_id].op;
                ZeusIrType sty = fn->insts[src_id].type;
                ZeusIrCmp scmp = fn->insts[src_id].cmp;
                uint64_t simm_u = fn->insts[src_id].imm_u64;
                double simm_f = fn->insts[src_id].imm_f64;
                ZeusStr ssym = fn->insts[src_id].sym;
                uint32_t sa = fn->insts[src_id].a;
                uint32_t sb = fn->insts[src_id].b;
                uint32_t sc = fn->insts[src_id].c;

                ZeusIrInst *np = zeus_ir_alloc_inst(fn, sop, sty);
                uint32_t np_id = np->id;
                np->cmp = (uint8_t)scmp;
                if (sop == IR_SYM_ADDR || sop == IR_GLOBAL_ADDR || sop == IR_TLS_ADDR || sop == IR_CALL) {
                    np->sym = ssym;
                } else {
                    np->imm_u64 = simm_u;
                    np->imm_f64 = simm_f;
                }
                if (sop != IR_CONST_I && sop != IR_CONST_F &&
                    sop != IR_SYM_ADDR && sop != IR_GLOBAL_ADDR && sop != IR_TLS_ADDR) {
                    if (sa != ZEUS_IR_NONE) { np->a = zeus_opt_rot_lookup(h_ids, val_pre, i, sa); }
                    if (sb != ZEUS_IR_NONE) { np->b = zeus_opt_rot_lookup(h_ids, val_pre, i, sb); }
                    if (sc != ZEUS_IR_NONE) { np->c = zeus_opt_rot_lookup(h_ids, val_pre, i, sc); }
                }
                zeus_ir_insert_before(fn, pterm_id, np_id);
                val_pre[i] = np_id;

                ZeusIrInst *nl = zeus_ir_alloc_inst(fn, sop, sty);
                uint32_t nl_id = nl->id;
                nl->cmp = (uint8_t)scmp;
                if (sop == IR_SYM_ADDR || sop == IR_GLOBAL_ADDR || sop == IR_TLS_ADDR || sop == IR_CALL) {
                    nl->sym = ssym;
                } else {
                    nl->imm_u64 = simm_u;
                    nl->imm_f64 = simm_f;
                }
                if (sop != IR_CONST_I && sop != IR_CONST_F &&
                    sop != IR_SYM_ADDR && sop != IR_GLOBAL_ADDR && sop != IR_TLS_ADDR) {
                    if (sa != ZEUS_IR_NONE) { nl->a = zeus_opt_rot_lookup(h_ids, val_latch, i, sa); }
                    if (sb != ZEUS_IR_NONE) { nl->b = zeus_opt_rot_lookup(h_ids, val_latch, i, sb); }
                    if (sc != ZEUS_IR_NONE) { nl->c = zeus_opt_rot_lookup(h_ids, val_latch, i, sc); }
                }
                zeus_ir_insert_before(fn, lterm_id, nl_id);
                val_latch[i] = nl_id;
            }

            /* 3. For any non-PHI hdr op used inside loop body (or early break), create a body PHI */
            uint32_t h_in_body[64];
            uint32_t body_from[64];
            uint32_t body_to[64];
            uint32_t body_rep_cnt = 0u;
            for (uint32_t i = 0u; i < h_cnt; i++) {
                if (h_is_phi[i]) {
                    h_in_body[i] = h_ids[i];
                } else if (used_in_body[i] || (used_outside_direct[i] && exit_preds > 1u)) {
                    ZeusIrInst *bp = zeus_ir_alloc_inst(fn, IR_PHI, fn->insts[h_ids[i]].type);
                    uint32_t bp_id = bp->id;
                    uint32_t st = zeus_ir_alloc_arg_pool(fn, 4u);
                    fn->arg_pool[st + 0u] = pre;
                    fn->arg_pool[st + 1u] = val_pre[i];
                    fn->arg_pool[st + 2u] = latch;
                    fn->arg_pool[st + 3u] = val_latch[i];
                    fn->insts[bp_id].arg_start = st;
                    fn->insts[bp_id].arg_count = 4u;
                    zeus_ir_insert_before(fn, body_first, bp_id);
                    h_in_body[i] = bp_id;
                    body_from[body_rep_cnt] = h_ids[i];
                    body_to[body_rep_cnt] = bp_id;
                    body_rep_cnt++;
                } else {
                    h_in_body[i] = h_ids[i];
                }
            }
            if (body_rep_cnt > 0u) {
                for (uint32_t b = 0u; b < nb; b++) {
                    if (!in_body[b]) { continue; }
                    for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                         c = fn->insts[c].next_inst) {
                        rot_replace_in_inst(fn, c, body_from, body_to, body_rep_cnt);
                    }
                }
            }

            /* 4. Determine exit_target (exit_bb directly if 1-pred & no PHIs, else new exit_join) */
            bool exit_has_phi = (fn->blocks[exit_bb].first_inst != ZEUS_IR_NONE &&
                                 fn->insts[fn->blocks[exit_bb].first_inst].op == IR_PHI);
            uint32_t exit_target = exit_bb;
            bool made_join = false;
            if (exit_preds > 1u || exit_has_phi) {
                exit_target = zeus_ir_new_block(fn);
                ZeusIrInst *ej = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
                ej->a = exit_bb;
                uint32_t ej_id = ej->id;
                zeus_ir_append_inst(fn, exit_target, ej_id);
                made_join = true;
            }

            /* 5. Create exit_target PHIs for hdr values used outside in_loop or by exit_bb PHIs */
            uint32_t h_join[64];
            uint32_t out_from[64];
            uint32_t out_to[64];
            uint32_t out_rep_cnt = 0u;
            uint32_t exit_target_first = fn->blocks[exit_target].first_inst;
            for (uint32_t i = 0u; i < h_cnt; i++) {
                h_join[i] = ZEUS_IR_NONE;
                if (!used_exit_phi[i] && !used_outside_direct[i]) { continue; }
                ZeusIrInst *jp = zeus_ir_alloc_inst(fn, IR_PHI, fn->insts[h_ids[i]].type);
                uint32_t jp_id = jp->id;
                uint32_t st = zeus_ir_alloc_arg_pool(fn, 4u);
                fn->arg_pool[st + 0u] = pre;
                fn->arg_pool[st + 1u] = val_pre[i];
                fn->arg_pool[st + 2u] = latch;
                fn->arg_pool[st + 3u] = val_latch[i];
                fn->insts[jp_id].arg_start = st;
                fn->insts[jp_id].arg_count = 4u;
                zeus_ir_insert_before(fn, exit_target_first, jp_id);
                h_join[i] = jp_id;
            }

            if (made_join) {
                /* Update pre-existing PHIs in exit_bb: pred hdr -> exit_target (+ remap h_ids) */
                for (uint32_t c = fn->blocks[exit_bb].first_inst; c != ZEUS_IR_NONE;
                     c = fn->insts[c].next_inst) {
                    ZeusIrInst *ep = &fn->insts[c];
                    if (ep->op != IR_PHI) { break; }
                    for (uint32_t k = 0u; k < ep->arg_count; k += 2u) {
                        uint32_t pb = fn->arg_pool[ep->arg_start + k];
                        uint32_t pv = fn->arg_pool[ep->arg_start + k + 1u];
                        if (pb == hdr) {
                            fn->arg_pool[ep->arg_start + k] = exit_target;
                            for (uint32_t i = 0u; i < h_cnt; i++) {
                                if (h_ids[i] == pv && h_join[i] != ZEUS_IR_NONE) {
                                    fn->arg_pool[ep->arg_start + k + 1u] = h_join[i];
                                    break;
                                }
                            }
                        } else if (in_body[pb] && body_rep_cnt > 0u) {
                            fn->arg_pool[ep->arg_start + k + 1u] =
                                zeus_opt_rot_lookup(body_from, body_to, body_rep_cnt, pv);
                        }
                    }
                }
                /* If exit_bb has >1 pred, add merge PHIs in exit_bb for directly-used hdr values */
                uint32_t eb_first = fn->blocks[exit_bb].first_inst;
                for (uint32_t i = 0u; i < h_cnt; i++) {
                    if (!used_outside_direct[i]) { continue; }
                    if (exit_preds == 1u) {
                        out_from[out_rep_cnt] = h_ids[i];
                        out_to[out_rep_cnt] = h_join[i];
                        out_rep_cnt++;
                    } else {
                        ZeusIrInst *ep = zeus_ir_alloc_inst(fn, IR_PHI, fn->insts[h_ids[i]].type);
                        uint32_t ep_id = ep->id;
                        uint32_t st = zeus_ir_alloc_arg_pool(fn, exit_preds * 2u);
                        uint32_t wi = 0u;
                        for (uint32_t pi = cfg.pred_off[exit_bb]; pi < cfg.pred_off[exit_bb + 1u]; pi++) {
                            uint32_t pb = cfg.pred_data[pi];
                            if (pb == hdr) {
                                fn->arg_pool[st + wi * 2u] = exit_target;
                                fn->arg_pool[st + wi * 2u + 1u] = h_join[i];
                            } else {
                                fn->arg_pool[st + wi * 2u] = pb;
                                fn->arg_pool[st + wi * 2u + 1u] = h_in_body[i];
                            }
                            wi++;
                        }
                        fn->insts[ep_id].arg_start = st;
                        fn->insts[ep_id].arg_count = exit_preds * 2u;
                        zeus_ir_insert_before(fn, eb_first, ep_id);
                        out_from[out_rep_cnt] = h_ids[i];
                        out_to[out_rep_cnt] = ep_id;
                        out_rep_cnt++;
                    }
                }
            } else {
                for (uint32_t i = 0u; i < h_cnt; i++) {
                    if (used_outside_direct[i]) {
                        out_from[out_rep_cnt] = h_ids[i];
                        out_to[out_rep_cnt] = h_join[i];
                        out_rep_cnt++;
                    }
                }
            }

            if (out_rep_cnt > 0u) {
                for (uint32_t b = 0u; b < nb; b++) {
                    if (b == hdr || in_body[b]) { continue; }
                    for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                         c = fn->insts[c].next_inst) {
                        if (b == exit_bb && fn->insts[c].op == IR_PHI) { continue; }
                        rot_replace_in_inst(fn, c, out_from, out_to, out_rep_cnt);
                    }
                }
            }

            /* 6. Rewrite pre & latch terminators to IR_BR, and clear dead hdr block */
            uint32_t cond_pre = zeus_opt_rot_lookup(h_ids, val_pre, h_cnt, cond_id);
            uint32_t cond_latch = zeus_opt_rot_lookup(h_ids, val_latch, h_cnt, cond_id);

            fn->insts[pterm_id].op = IR_BR;
            fn->insts[pterm_id].a = cond_pre;
            fn->insts[pterm_id].b = body_is_true ? body_bb : exit_target;
            fn->insts[pterm_id].c = body_is_true ? exit_target : body_bb;

            fn->insts[lterm_id].op = IR_BR;
            fn->insts[lterm_id].a = cond_latch;
            fn->insts[lterm_id].b = body_is_true ? body_bb : exit_target;
            fn->insts[lterm_id].c = body_is_true ? exit_target : body_bb;

            uint32_t hc = fn->blocks[hdr].first_inst;
            while (hc != ZEUS_IR_NONE) {
                uint32_t hn = fn->insts[hc].next_inst;
                zeus_ir_unlink_inst(fn, hc);
                hc = hn;
            }

            rotated = true;
            any_changed = true;
        }

        if (!rotated) { break; }
    }

    return any_changed;
}

/* =========================================================================
 * Pass 5h: Campaign 18 P12 (C18-R5) Counted Byte-Fill Loop Idiom Lowering
 *
 * Recognizes single-block rotated counted byte-fill loops:
 *   for (i = S; i < N; i++) dst[i] = C;   (8 <= N - S <= 128 for C==0, <= 64 for C!=0)
 * and replaces them with straight-line wide/NEON stores (emitting 4x STP Q0,Q0
 * on ARM64 for 128-byte zeroing!).
 * ========================================================================= */

static bool lmi_val_used_outside_bb(const ZeusIrFunc *fn, uint32_t bb) {
    uint32_t nb = fn->block_count;
    uint32_t ninst = fn->inst_count;
    for (uint32_t b = 0u; b < nb; b++) {
        if (b == bb) { continue; }
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                    if (v < ninst && fn->insts[v].block_id == bb) { return true; }
                }
            } else if (op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < ninst && fn->insts[ins->a].block_id == bb) {
                    return true;
                }
                if (ins->call_ret_ptr < ninst && fn->insts[ins->call_ret_ptr].block_id == bb) {
                    return true;
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k];
                    if (v < ninst && fn->insts[v].block_id == bb) { return true; }
                }
            } else if (op == IR_BR || op == IR_SWITCH || op == IR_INDIRECT_BR || op == IR_RET) {
                if (ins->a < ninst && fn->insts[ins->a].block_id == bb) { return true; }
            } else if (op != IR_JMP && op != IR_ALLOCA && op != IR_ARG &&
                       op != IR_CONST_I && op != IR_CONST_F &&
                       op != IR_SYM_ADDR && op != IR_GLOBAL_ADDR &&
                       op != IR_TLS_ADDR && op != IR_BLOCK_ADDR &&
                       op != IR_FRAME_ADDR && op != IR_SRET_PTR &&
                       op != IR_TRAP && op != IR_UNREACHABLE && op != IR_NOP) {
                if (ins->a < ninst && fn->insts[ins->a].block_id == bb) { return true; }
                if (ins->b < ninst && fn->insts[ins->b].block_id == bb) { return true; }
                if (ins->c < ninst && fn->insts[ins->c].block_id == bb) { return true; }
            }
        }
    }
    return false;
}

static bool lmi_is_iv_or_ext(const ZeusIrFunc *fn, uint32_t v, uint32_t iv_id) {
    if (v == iv_id) { return true; }
    if (v >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[v];
    if ((ins->op == IR_ZEXT || ins->op == IR_SEXT || ins->op == IR_COPY) && ins->a == iv_id) {
        return true;
    }
    return false;
}

static bool lmi_match_scaled_iv(const ZeusIrFunc *fn, uint32_t v, uint32_t iv_id,
                                uint64_t elem_sz) {
    if (elem_sz == 1u) { return lmi_is_iv_or_ext(fn, v, iv_id); }
    if (v >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[v];
    uint32_t log2_sz = 0u;
    uint64_t cv = 0u;
    if (ins->op == IR_SHL && lbe_is_pow2_u64(elem_sz, &log2_sz) &&
        lbe_is_const_u64(fn, ins->b, &cv) && cv == (uint64_t)log2_sz &&
        lmi_is_iv_or_ext(fn, ins->a, iv_id)) {
        return true;
    }
    if (ins->op == IR_MUL) {
        if (lbe_is_const_u64(fn, ins->b, &cv) && cv == elem_sz &&
            lmi_is_iv_or_ext(fn, ins->a, iv_id)) {
            return true;
        }
        if (lbe_is_const_u64(fn, ins->a, &cv) && cv == elem_sz &&
            lmi_is_iv_or_ext(fn, ins->b, iv_id)) {
            return true;
        }
    }
    return false;
}

static bool lmi_const_is_repeated_byte(uint64_t val, uint64_t elem_sz, uint8_t *out_byte) {
    uint8_t b0 = (uint8_t)(val & 0xffu);
    for (uint64_t i = 1u; i < elem_sz; i++) {
        if ((uint8_t)((val >> (i * 8u)) & 0xffu) != b0) {
            return false;
        }
    }
    *out_byte = b0;
    return true;
}

static const ZeusIrCallInfo *lmi_get_memset_ci(ZeusIrModule *mod, const ZeusTarget *target) {
    if (!mod->memset_ci_init) {
        ZeusIrType sz_ty = (target->ptr_size == 8u) ? IR_I64 : IR_I32;
        memset(mod->memset_arg_abis, 0, sizeof(mod->memset_arg_abis));
        memset(&mod->memset_call_info, 0, sizeof(mod->memset_call_info));
        mod->memset_arg_abis[0].kind = ABI_SCALAR;
        mod->memset_arg_abis[0].scalar_ty = IR_PTR;
        mod->memset_arg_abis[0].size = target->ptr_size;
        mod->memset_arg_abis[0].align = target->ptr_size;
        mod->memset_arg_abis[1].kind = ABI_SCALAR;
        mod->memset_arg_abis[1].scalar_ty = IR_I32;
        mod->memset_arg_abis[1].is_signed = true;
        mod->memset_arg_abis[1].size = 4u;
        mod->memset_arg_abis[1].align = 4u;
        mod->memset_arg_abis[2].kind = ABI_SCALAR;
        mod->memset_arg_abis[2].scalar_ty = (uint8_t)sz_ty;
        mod->memset_arg_abis[2].size = target->ptr_size;
        mod->memset_arg_abis[2].align = target->ptr_size;

        mod->memset_call_info.arg_abis = mod->memset_arg_abis;
        mod->memset_call_info.ret_abi = mod->memset_arg_abis[0];
        mod->memset_call_info.fixed_arg_count = 3u;
        mod->memset_call_info.is_variadic = false;
        mod->memset_ci_init = true;
    }
    return &mod->memset_call_info;
}

bool zeus_opt_pass_loop_memset_idiom(ZeusIrModule *mod, ZeusIrFunc *fn, const ZeusTarget *target,
                                     ZeusArena *ar, bool allow_memset) {
    if (mod == NULL || fn == NULL || target == NULL || !fn->is_defined ||
        fn->block_count < 2u || fn->has_indirect_br) {
        return false;
    }
    bool native_memset_ok = allow_memset && mod->interner != NULL &&
                            (target->arch == ZEUS_ARCH_ARM64 ||
                             target->arch == ZEUS_ARCH_X86_64 ||
                             target->arch == ZEUS_ARCH_RISCV64);

    CfgInfo cfg;
    bool cfg_built = false;
    bool changed = false;
    uint32_t nb = fn->block_count;
    for (uint32_t bb = 1u; bb < nb; bb++) {
        uint32_t first = fn->blocks[bb].first_inst;
        uint32_t last = fn->blocks[bb].last_inst;
        if (first == ZEUS_IR_NONE || last == ZEUS_IR_NONE || first == last) { continue; }
        if (fn->blocks[bb].addr_sym.ptr != NULL) { continue; }

        /* Single-block self-loop ending in IR_BR to (bb, exit_bb) */
        const ZeusIrInst *term = &fn->insts[last];
        if (term->op != IR_BR || term->b == term->c) { continue; }
        bool back_on_true = (term->b == bb);
        bool back_on_false = (term->c == bb);
        if (back_on_true == back_on_false) { continue; }
        uint32_t exit_bb = back_on_true ? term->c : term->b;
        if (exit_bb >= nb || exit_bb == bb) { continue; }

        /* Exactly one integer IV PHI with 2 incoming edges: (pre, init_const), (bb, iv_next) */
        const ZeusIrInst *phi = &fn->insts[first];
        if (phi->op != IR_PHI || phi->arg_count != 4u) { continue; }
        if (phi->type != IR_I32 && phi->type != IR_I64) { continue; }
        if (phi->next_inst != ZEUS_IR_NONE && fn->insts[phi->next_inst].op == IR_PHI) { continue; }

        uint32_t p0 = fn->arg_pool[phi->arg_start + 0u];
        uint32_t v0 = fn->arg_pool[phi->arg_start + 1u];
        uint32_t p1 = fn->arg_pool[phi->arg_start + 2u];
        uint32_t v1 = fn->arg_pool[phi->arg_start + 3u];
        uint32_t pre_bb = ZEUS_IR_NONE;
        uint32_t init_v = ZEUS_IR_NONE;
        uint32_t iv_next = ZEUS_IR_NONE;
        if (p0 == bb && p1 != bb) {
            iv_next = v0;
            pre_bb = p1;
            init_v = v1;
        } else if (p1 == bb && p0 != bb) {
            iv_next = v1;
            pre_bb = p0;
            init_v = v0;
        } else {
            continue;
        }
        if (init_v >= fn->inst_count || fn->insts[init_v].op != IR_CONST_I) { continue; }
        if (iv_next >= fn->inst_count || fn->insts[iv_next].block_id != bb ||
            fn->insts[iv_next].op != IR_ADD) {
            continue;
        }

        /* Verify iv_next == iv + 1 */
        const ZeusIrInst *add_iv = &fn->insts[iv_next];
        uint64_t step_v = 0u;
        bool step_ok = false;
        if (add_iv->a == first && lbe_is_const_u64(fn, add_iv->b, &step_v) && step_v == 1u) {
            step_ok = true;
        } else if (add_iv->b == first && lbe_is_const_u64(fn, add_iv->a, &step_v) && step_v == 1u) {
            step_ok = true;
        }
        if (!step_ok) { continue; }

        /* Verify loop exit condition tests iv_next < limit (or != limit) */
        uint32_t cond_id = term->a;
        if (cond_id >= fn->inst_count || fn->insts[cond_id].op != IR_ICMP) { continue; }
        const ZeusIrInst *ci = &fn->insts[cond_id];
        ZeusIrCmp eff = (ZeusIrCmp)ci->cmp;
        if (!back_on_true) {
            switch (eff) {
                case IR_CMP_EQ:  eff = IR_CMP_NE;  break;
                case IR_CMP_NE:  eff = IR_CMP_EQ;  break;
                case IR_CMP_SLT: eff = IR_CMP_SGE; break;
                case IR_CMP_SLE: eff = IR_CMP_SGT; break;
                case IR_CMP_SGT: eff = IR_CMP_SLE; break;
                case IR_CMP_SGE: eff = IR_CMP_SLT; break;
                case IR_CMP_ULT: eff = IR_CMP_UGE; break;
                case IR_CMP_ULE: eff = IR_CMP_UGT; break;
                case IR_CMP_UGT: eff = IR_CMP_ULE; break;
                case IR_CMP_UGE: eff = IR_CMP_ULT; break;
            }
        }
        uint32_t limit_id = ZEUS_IR_NONE;
        bool is_signed_cmp = false;
        bool bound_ok = false;
        if (ci->a == iv_next) {
            limit_id = ci->b;
            if (eff == IR_CMP_ULT || eff == IR_CMP_NE) { bound_ok = true; }
            else if (eff == IR_CMP_SLT) { bound_ok = true; is_signed_cmp = true; }
        } else if (ci->b == iv_next) {
            limit_id = ci->a;
            if (eff == IR_CMP_UGT || eff == IR_CMP_NE) { bound_ok = true; }
            else if (eff == IR_CMP_SGT) { bound_ok = true; is_signed_cmp = true; }
        }
        if (!bound_ok || limit_id >= fn->inst_count) { continue; }

        uint64_t init_u = fn->insts[init_v].imm_u64;
        if (phi->type == IR_I32) { init_u &= 0xffffffffu; }
        uint64_t limit_raw = 0u;
        bool is_const_limit = lbe_is_const_u64(fn, limit_id, &limit_raw);
        uint64_t count = 0u;
        if (is_const_limit) {
            uint64_t limit_u = (phi->type == IR_I32) ? (limit_raw & 0xffffffffu) : limit_raw;
            if (is_signed_cmp) {
                int64_t s_init = (phi->type == IR_I32) ? (int64_t)(int32_t)(uint32_t)init_u
                                                       : (int64_t)init_u;
                int64_t s_lim = (phi->type == IR_I32) ? (int64_t)(int32_t)(uint32_t)limit_u
                                                      : (int64_t)limit_u;
                if (s_init < 0 || s_lim <= s_init) { continue; }
                count = (uint64_t)(s_lim - s_init);
            } else {
                if (limit_u <= init_u) { continue; }
                count = limit_u - init_u;
            }
        } else {
            /* Runtime limit: require native memset, init == 0, loop-invariant limit,
             * and dominating entry guard proving limit > 0 (excludes do-while n==0!). */
            if (!native_memset_ok || init_u != 0u || eff == IR_CMP_NE ||
                fn->insts[limit_id].block_id == bb) {
                continue;
            }
        }

        /* Scan all instructions in bb: must have EXACTLY ONE non-volatile integer store
         * (I8/I16/I32/I64) and only pure address/counter arithmetic! */
        uint32_t store_id = ZEUS_IR_NONE;
        uint64_t elem_sz = 0u;
        bool body_ok = true;
        for (uint32_t cur = phi->next_inst; cur != ZEUS_IR_NONE && cur != last;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_STORE) {
                if (store_id != ZEUS_IR_NONE || ins->is_volatile || ins->b >= fn->inst_count) {
                    body_ok = false;
                    break;
                }
                ZeusIrType sty = (ZeusIrType)fn->insts[ins->b].type;
                if (sty == IR_I8) { elem_sz = 1u; }
                else if (sty == IR_I16) { elem_sz = 2u; }
                else if (sty == IR_I32) { elem_sz = 4u; }
                else if (sty == IR_I64) { elem_sz = 8u; }
                else { body_ok = false; break; }
                store_id = cur;
            } else if (op != IR_CONST_I && op != IR_PTRTOINT && op != IR_INTTOPTR &&
                       op != IR_ADD && op != IR_SHL && op != IR_MUL &&
                       op != IR_ZEXT && op != IR_SEXT &&
                       op != IR_COPY && op != IR_ICMP && op != IR_NOP) {
                body_ok = false;
                break;
            }
        }
        if (!body_ok || store_id == ZEUS_IR_NONE) { continue; }

        /* Verify stored constant has identical bytes across elem_sz (e.g. 0, -1, 0x01010101) */
        uint32_t val_id = fn->insts[store_id].b;
        uint64_t fill_u64 = 0u;
        uint8_t fill_byte = 0u;
        if (!lbe_is_const_u64(fn, val_id, &fill_u64) ||
            !lmi_const_is_repeated_byte(fill_u64, elem_sz, &fill_byte)) {
            continue;
        }

        uint64_t max_inline = (fill_byte == 0u) ? 128u : 64u;
        uint64_t total_bytes = 0u;
        uint64_t init_bytes = 0u;
        bool use_memset_call = false;
        if (is_const_limit) {
            if (!zeus_mul_u64(count, elem_sz, &total_bytes) ||
                !zeus_mul_u64(init_u, elem_sz, &init_bytes)) {
                continue;
            }
            if (total_bytes < 8u) { continue; }
            if (total_bytes > max_inline) {
                if (!native_memset_ok) { continue; }
                use_memset_call = true;
            }
        } else {
            /* For runtime limit, require elem_sz == 1 or 32-bit limit (so limit*elem_sz
             * cannot overflow 64-bit size_t!) and prove limit > 0 on pre_bb -> bb edge! */
            if (elem_sz > 1u && !(phi->type == IR_I32 && target->ptr_size == 8u)) {
                continue;
            }
            if (!cfg_built) {
                zeus_opt_cfg_build(fn, ar, &cfg);
                cfg_built = true;
            }
            if (pre_bb >= nb ||
                !lbe_pre_proves_limit_pos(fn, &cfg, pre_bb, bb, limit_id, is_signed_cmp)) {
                continue;
            }
            use_memset_call = true;
        }

        /* Verify store address is `base + iv * elem_sz` where base is loop-invariant */
        uint32_t sptr = fn->insts[store_id].a;
        if (sptr >= fn->inst_count || fn->insts[sptr].op != IR_INTTOPTR) { continue; }
        uint32_t saddr = fn->insts[sptr].a;
        if (saddr >= fn->inst_count || fn->insts[saddr].op != IR_ADD) { continue; }
        uint32_t sa = fn->insts[saddr].a;
        uint32_t sb = fn->insts[saddr].b;
        uint32_t base_int = ZEUS_IR_NONE;
        if (lmi_match_scaled_iv(fn, sb, first, elem_sz)) {
            base_int = sa;
        } else if (lmi_match_scaled_iv(fn, sa, first, elem_sz)) {
            base_int = sb;
        } else {
            continue;
        }
        if (base_int >= fn->inst_count) { continue; }

        uint32_t base_ptr = ZEUS_IR_NONE;
        if (fn->insts[base_int].op == IR_PTRTOINT &&
            fn->insts[base_int].a < fn->inst_count &&
            fn->insts[fn->insts[base_int].a].block_id != bb) {
            base_ptr = fn->insts[base_int].a;
        } else if (fn->insts[base_int].block_id != bb) {
            base_ptr = ZEUS_IR_NONE; /* Will emit inttoptr(base_int) */
        } else {
            continue;
        }

        /* No value defined inside bb may escape outside bb */
        if (lmi_val_used_outside_bb(fn, bb)) { continue; }

        ZeusIrType iv_ty = (ZeusIrType)phi->type;

        /* Clear all old instructions in bb and emit memset call OR straight-line wide/NEON stores */
        uint32_t cur = fn->blocks[bb].first_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t next = fn->insts[cur].next_inst;
            zeus_ir_unlink_inst(fn, cur);
            cur = next;
        }

        ZeusIrType pi_ty = (target->ptr_size == 8u) ? IR_I64 : IR_I32;
        uint32_t start_ptr = base_ptr;
        if (start_ptr == ZEUS_IR_NONE) {
            ZeusIrInst *i2p = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
            i2p->a = base_int;
            start_ptr = i2p->id;
            zeus_ir_append_inst(fn, bb, start_ptr);
        }
        if (init_bytes != 0u) {
            ZeusIrInst *p2i = zeus_ir_alloc_inst(fn, IR_PTRTOINT, pi_ty);
            p2i->a = start_ptr;
            uint32_t p2i_id = p2i->id;
            zeus_ir_append_inst(fn, bb, p2i_id);

            ZeusIrInst *co = zeus_ir_alloc_inst(fn, IR_CONST_I, pi_ty);
            co->imm_u64 = init_bytes;
            uint32_t co_id = co->id;
            zeus_ir_append_inst(fn, bb, co_id);

            ZeusIrInst *ad = zeus_ir_alloc_inst(fn, IR_ADD, pi_ty);
            ad->a = p2i_id;
            ad->b = co_id;
            uint32_t ad_id = ad->id;
            zeus_ir_append_inst(fn, bb, ad_id);

            ZeusIrInst *i2p = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
            i2p->a = ad_id;
            start_ptr = i2p->id;
            zeus_ir_append_inst(fn, bb, start_ptr);
        }

        if (use_memset_call) {
            ZeusIrInst *fb = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I32);
            fb->imm_u64 = (uint64_t)fill_byte;
            uint32_t fb_id = fb->id;
            zeus_ir_append_inst(fn, bb, fb_id);

            uint32_t len_id = ZEUS_IR_NONE;
            if (is_const_limit) {
                ZeusIrInst *lc = zeus_ir_alloc_inst(fn, IR_CONST_I, pi_ty);
                lc->imm_u64 = total_bytes;
                len_id = lc->id;
                zeus_ir_append_inst(fn, bb, len_id);
            } else {
                len_id = limit_id;
                if (iv_ty == IR_I32 && pi_ty == IR_I64) {
                    ZeusIrInst *ze = zeus_ir_alloc_inst(fn, IR_ZEXT, IR_I64);
                    ze->a = limit_id;
                    len_id = ze->id;
                    zeus_ir_append_inst(fn, bb, len_id);
                } else if (iv_ty == IR_I64 && pi_ty == IR_I32) {
                    ZeusIrInst *tr = zeus_ir_alloc_inst(fn, IR_TRUNC, IR_I32);
                    tr->a = limit_id;
                    len_id = tr->id;
                    zeus_ir_append_inst(fn, bb, len_id);
                }
                if (elem_sz > 1u) {
                    uint32_t sh_amt = (elem_sz == 2u) ? 1u : (elem_sz == 4u ? 2u : 3u);
                    ZeusIrInst *sc = zeus_ir_alloc_inst(fn, IR_CONST_I, pi_ty);
                    sc->imm_u64 = sh_amt;
                    uint32_t sc_id = sc->id;
                    zeus_ir_append_inst(fn, bb, sc_id);
                    ZeusIrInst *sh = zeus_ir_alloc_inst(fn, IR_SHL, pi_ty);
                    sh->a = len_id;
                    sh->b = sc_id;
                    len_id = sh->id;
                    zeus_ir_append_inst(fn, bb, len_id);
                }
            }

            uint32_t ap = zeus_ir_alloc_arg_pool(fn, 3u);
            fn->arg_pool[ap + 0u] = start_ptr;
            fn->arg_pool[ap + 1u] = fb_id;
            fn->arg_pool[ap + 2u] = len_id;

            ZeusIrInst *mc = zeus_ir_alloc_inst(fn, IR_CALL, IR_PTR);
            mc->sym = zeus_intern(mod->interner, "memset");
            mc->arg_start = ap;
            mc->arg_count = 3u;
            mc->call_ret_ptr = ZEUS_IR_NONE;
            mc->call = lmi_get_memset_ci(mod, target);
            uint32_t mc_id = mc->id;
            zeus_ir_append_inst(fn, bb, mc_id);
        } else {
            uint64_t off = 0u;
            if (target->arch == ZEUS_ARCH_ARM64 && total_bytes >= 32u) {
                ZeusIrInst *cb = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I8);
                cb->imm_u64 = (uint64_t)fill_byte;
                uint32_t cb_id = cb->id;
                zeus_ir_append_inst(fn, bb, cb_id);

                ZeusIrInst *vs = zeus_ir_alloc_inst(fn, IR_VSPLAT, IR_V16I8);
                vs->a = cb_id;
                uint32_t vs_id = vs->id;
                zeus_ir_append_inst(fn, bb, vs_id);

                while (off + 16u <= total_bytes) {
                    ZeusIrInst *vst = zeus_ir_alloc_inst(fn, IR_VSTORE, IR_VOID);
                    vst->a = start_ptr;
                    vst->b = vs_id;
                    vst->imm_u64 = off;
                    uint32_t vst_id = vst->id;
                    zeus_ir_append_inst(fn, bb, vst_id);
                    off += 16u;
                }
            }

            uint64_t rep64 = (uint64_t)fill_byte * UINT64_C(0x0101010101010101);
            uint32_t base_i = ZEUS_IR_NONE;
            while (off < total_bytes) {
                uint64_t rem = total_bytes - off;
                ZeusIrType sty = IR_I8;
                uint64_t step = 1u;
                uint64_t sval = (uint64_t)fill_byte;
                if (rem >= 8u) { sty = IR_I64; step = 8u; sval = rep64; }
                else if (rem >= 4u) { sty = IR_I32; step = 4u; sval = rep64 & 0xffffffffu; }
                else if (rem >= 2u) { sty = IR_I16; step = 2u; sval = rep64 & 0xffffu; }

                uint32_t dst_p = start_ptr;
                if (off > 0u) {
                    if (base_i == ZEUS_IR_NONE) {
                        ZeusIrInst *p2i = zeus_ir_alloc_inst(fn, IR_PTRTOINT, pi_ty);
                        p2i->a = start_ptr;
                        base_i = p2i->id;
                        zeus_ir_append_inst(fn, bb, base_i);
                    }
                    ZeusIrInst *co = zeus_ir_alloc_inst(fn, IR_CONST_I, pi_ty);
                    co->imm_u64 = off;
                    uint32_t co_id = co->id;
                    zeus_ir_append_inst(fn, bb, co_id);

                    ZeusIrInst *ad = zeus_ir_alloc_inst(fn, IR_ADD, pi_ty);
                    ad->a = base_i;
                    ad->b = co_id;
                    uint32_t ad_id = ad->id;
                    zeus_ir_append_inst(fn, bb, ad_id);

                    ZeusIrInst *i2p = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
                    i2p->a = ad_id;
                    dst_p = i2p->id;
                    zeus_ir_append_inst(fn, bb, dst_p);
                }

                ZeusIrInst *cv = zeus_ir_alloc_inst(fn, IR_CONST_I, sty);
                cv->imm_u64 = sval;
                uint32_t cv_id = cv->id;
                zeus_ir_append_inst(fn, bb, cv_id);

                ZeusIrInst *st = zeus_ir_alloc_inst(fn, IR_STORE, IR_VOID);
                st->a = dst_p;
                st->b = cv_id;
                uint32_t st_id = st->id;
                zeus_ir_append_inst(fn, bb, st_id);
                off += step;
            }
        }

        ZeusIrInst *jmp = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
        jmp->a = exit_bb;
        uint32_t jmp_id = jmp->id;
        zeus_ir_append_inst(fn, bb, jmp_id);

        changed = true;
    }

    return changed;
}

/* =========================================================================
 * Pass 11f: Loop-Backedge Store-to-Load Forwarding
 *
 * When a loop header loads a loop-invariant address `p` (e.g., an address-taken
 * scalar `alloca` passed to a cold helper like `&state` in a DFA loop, or a
 * struct field `p->pos` in a lexer/parser loop) before any aliasing store/call,
 * and EVERY backedge latch has a known SSA value stored to `p` with no
 * intervening aliasing store/call, forward the stored value across the backedge
 * via a header PHI (`phi [pre: load p], [latch: stored_val]`).
 * Breaks 4-5 cycle store-to-load forwarding chains on loop critical paths!
 * ========================================================================= */

static uint32_t lbf_scalar_byte_size(ZeusIrType ty) {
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

bool zeus_opt_pass_loop_backedge_fwd(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *cfg_in) {
    uint32_t nb = fn->block_count;
    if (nb < 2u || nb > 1024u || fn->has_indirect_br) { return false; }

    CfgInfo cfg_local;
    const CfgInfo *cfg = cfg_in;
    if (cfg == NULL) {
        zeus_opt_cfg_build(fn, ar, &cfg_local);
        cfg = &cfg_local;
    }

    uint32_t *in_loop = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    uint32_t *work = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t *loop_bbs = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, 32u);
    uint32_t *bb_to_lidx = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t loop_stamp = 0u;
    bool changed = false;

    const uint32_t VAL_UNDEF = UINT32_MAX;
    const uint32_t VAL_CLOBBER = UINT32_MAX - 1u;

    for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
        uint32_t hdr = cfg->rpo[ri];
        if (hdr == 0u) { continue; }

        uint32_t pre = ZEUS_IR_NONE;
        uint32_t pre_cnt = 0u;
        uint32_t latches[8];
        uint32_t nlat = 0u;
        bool lat_overflow = false;
        for (uint32_t pi = cfg->pred_off[hdr]; pi < cfg->pred_off[hdr + 1u]; pi++) {
            uint32_t p = cfg->pred_data[pi];
            if (cfg_dominates(cfg, hdr, p)) {
                if (nlat < 8u) { latches[nlat++] = p; }
                else { lat_overflow = true; }
            } else {
                pre = p;
                pre_cnt++;
            }
        }
        if (nlat == 0u || lat_overflow || pre_cnt != 1u || pre == ZEUS_IR_NONE) { continue; }

        uint32_t pre_last = fn->blocks[pre].last_inst;
        if (pre_last == ZEUS_IR_NONE) { continue; }
        bool pre_uncond = (fn->insts[pre_last].op == IR_JMP && fn->insts[pre_last].a == hdr);

        /* Collect natural loop blocks */
        loop_stamp++;
        in_loop[hdr] = loop_stamp;
        uint32_t wtop = 0u;
        for (uint32_t li = 0u; li < nlat; li++) {
            if (in_loop[latches[li]] != loop_stamp) {
                in_loop[latches[li]] = loop_stamp;
                work[wtop++] = latches[li];
            }
        }
        while (wtop > 0u) {
            uint32_t cur_b = work[--wtop];
            for (uint32_t pi = cfg->pred_off[cur_b]; pi < cfg->pred_off[cur_b + 1u]; pi++) {
                uint32_t p = cfg->pred_data[pi];
                if (in_loop[p] != loop_stamp) {
                    in_loop[p] = loop_stamp;
                    work[wtop++] = p;
                }
            }
        }

        /* Build RPO list of loop blocks (hdr first) */
        uint32_t lcnt = 0u;
        bool too_big = false;
        for (uint32_t rj = 0u; rj < cfg->rpo_count; rj++) {
            uint32_t b = cfg->rpo[rj];
            if (in_loop[b] != loop_stamp) { continue; }
            if (lcnt >= 32u) { too_big = true; break; }
            bb_to_lidx[b] = lcnt;
            loop_bbs[lcnt++] = b;
        }
        if (too_big || lcnt == 0u || loop_bbs[0] != hdr) { continue; }

        /* Collect candidate scalar loads in hdr before any store/call/volatile/atomic */
        uint32_t cands[8];
        uint32_t cand_base[8];
        int64_t cand_off[8];
        uint32_t cand_sz[8];
        uint32_t ncand = 0u;
        for (uint32_t c = fn->blocks[hdr].first_inst; c != ZEUS_IR_NONE;
             c = fn->insts[c].next_inst) {
            const ZeusIrInst *ins = &fn->insts[c];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_CALL || op == IR_STORE || op == IR_VSTORE ||
                ins->is_volatile || zeus_ir_op_is_atomic(op)) {
                break;
            }
            if (op != IR_LOAD || ncand >= 8u) { continue; }
            uint32_t sz = lbf_scalar_byte_size((ZeusIrType)ins->type);
            if (sz == 0u || ins->a >= fn->inst_count) { continue; }
            uint32_t p = ins->a;
            uint32_t pbase = p;
            int64_t poff = 0;
            zeus_opt_decompose_ptr_offset(fn, p, &pbase, &poff);
            if (pbase >= fn->inst_count) { continue; }
            uint32_t pb_blk = fn->insts[pbase].block_id;
            if (pb_blk == ZEUS_IR_NONE || in_loop[pb_blk] == loop_stamp || !cfg_dominates(cfg, pb_blk, pre)) {
                continue;
            }
            if (fn->insts[pbase].type != IR_PTR) { continue; }
            if (!pre_uncond && !(fn->insts[pbase].op == IR_ALLOCA && poff == 0)) { continue; }
            /* Deduplicate by (pbase, poff) */
            bool dup = false;
            for (uint32_t ci = 0u; ci < ncand; ci++) {
                if (cand_base[ci] == pbase && cand_off[ci] == poff) { dup = true; break; }
            }
            if (dup) { continue; }
            cands[ncand] = c;
            cand_base[ncand] = pbase;
            cand_off[ncand] = poff;
            cand_sz[ncand] = sz;
            ncand++;
        }
        if (ncand == 0u) { continue; }

        /* For each candidate, run exact forward dataflow across loop blocks */
        for (uint32_t ci = 0u; ci < ncand; ci++) {
            uint32_t ld_id = cands[ci];
            uint32_t p = fn->insts[ld_id].a;
            ZeusIrType ty = (ZeusIrType)fn->insts[ld_id].type;
            uint32_t pbase = cand_base[ci];
            int64_t poff = cand_off[ci];
            uint32_t psz = cand_sz[ci];
            bool p_is_alloca = (pbase < fn->inst_count && fn->insts[pbase].op == IR_ALLOCA);

            uint32_t out_val[32];
            for (uint32_t k = 0u; k < lcnt; k++) { out_val[k] = VAL_UNDEF; }

            for (int iter = 0; iter < 5; iter++) {
                bool iter_ch = false;
                for (uint32_t li = 0u; li < lcnt; li++) {
                    uint32_t b = loop_bbs[li];
                    uint32_t cur_val = VAL_UNDEF;
                    if (li == 0u) {
                        /* Header starts at ld_id (we stop at first store/call before ld_id) */
                        cur_val = ld_id;
                    } else {
                        for (uint32_t pi = cfg->pred_off[b]; pi < cfg->pred_off[b + 1u]; pi++) {
                            uint32_t pred = cfg->pred_data[pi];
                            if (in_loop[pred] != loop_stamp) {
                                cur_val = VAL_CLOBBER;
                                break;
                            }
                            uint32_t pv = out_val[bb_to_lidx[pred]];
                            if (pv == VAL_UNDEF) { continue; }
                            if (pv == VAL_CLOBBER) { cur_val = VAL_CLOBBER; break; }
                            if (cur_val == VAL_UNDEF) { cur_val = pv; }
                            else if (cur_val != pv) { cur_val = VAL_CLOBBER; break; }
                        }
                    }

                    bool past_ld = (li != 0u);
                    for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                         c = fn->insts[c].next_inst) {
                        if (c == ld_id) {
                            past_ld = true;
                            cur_val = ld_id;
                            continue;
                        }
                        if (!past_ld) { continue; }
                        const ZeusIrInst *ins = &fn->insts[c];
                        ZeusIrOp op = (ZeusIrOp)ins->op;
                        if (op == IR_STORE) {
                            uint32_t sb = ins->a;
                            int64_t so = 0;
                            zeus_opt_decompose_ptr_offset(fn, ins->a, &sb, &so);
                            ZeusIrType sty = (ins->b < fn->inst_count) ? (ZeusIrType)fn->insts[ins->b].type : IR_VOID;
                            uint32_t ssz = lbf_scalar_byte_size(sty);
                            bool exact_same = (ins->a == p || (sb == pbase && so == poff));
                            if (exact_same && sty == ty) {
                                cur_val = ins->b;
                            } else if (sb == pbase && ssz > 0u &&
                                       ((so + (int64_t)ssz <= poff) || (poff + (int64_t)psz <= so))) {
                                /* Provably disjoint field on same base */
                            } else if (p_is_alloca && sb < fn->inst_count &&
                                       fn->insts[sb].op == IR_ALLOCA && sb != pbase) {
                                /* Distinct stack allocas never alias */
                            } else {
                                cur_val = VAL_CLOBBER;
                            }
                        } else if (op == IR_VSTORE) {
                            uint32_t sb = ins->a;
                            int64_t so = 0;
                            zeus_opt_decompose_ptr_offset(fn, ins->a, &sb, &so);
                            so += (int64_t)ins->imm_u64;
                            if (sb == pbase && ((so + 16 <= poff) || (poff + (int64_t)psz <= so))) {
                                /* Disjoint same-base vector store */
                            } else if (p_is_alloca && sb < fn->inst_count &&
                                       fn->insts[sb].op == IR_ALLOCA && sb != pbase) {
                                /* Distinct stack allocas */
                            } else {
                                cur_val = VAL_CLOBBER;
                            }
                        } else if (op == IR_CALL || zeus_ir_op_is_atomic(op) || ins->is_volatile) {
                            cur_val = VAL_CLOBBER;
                        }
                    }
                    if (out_val[li] != cur_val) {
                        out_val[li] = cur_val;
                        iter_ch = true;
                    }
                }
                if (!iter_ch) { break; }
            }

            bool all_latches_ok = true;
            bool any_updated = false;
            for (uint32_t li = 0u; li < nlat; li++) {
                uint32_t lv = out_val[bb_to_lidx[latches[li]]];
                if (lv == VAL_UNDEF || lv == VAL_CLOBBER || lv >= fn->inst_count) {
                    all_latches_ok = false;
                    break;
                }
                if ((ZeusIrType)fn->insts[lv].type != ty) {
                    all_latches_ok = false;
                    break;
                }
                uint32_t lv_blk = fn->insts[lv].block_id;
                if (lv_blk == ZEUS_IR_NONE || !cfg_dominates(cfg, lv_blk, latches[li])) {
                    all_latches_ok = false;
                    break;
                }
                if (lv != ld_id) { any_updated = true; }
            }
            if (!all_latches_ok) { continue; }
            /* If never updated (read-only disjoint struct field like lx->len while lx->pos
             * is updated), hoist directly to preheader when preheader jumps unconditionally! */
            if (!any_updated && !pre_uncond) { continue; }

            /* Materialize preheader address if p was computed inside the loop (e.g. pbase + poff) */
            uint32_t pre_ptr = p;
            uint32_t p_orig_blk = fn->insts[p].block_id;
            if (p_orig_blk == ZEUS_IR_NONE || in_loop[p_orig_blk] == loop_stamp ||
                !cfg_dominates(cfg, p_orig_blk, pre)) {
                if (poff == 0) {
                    pre_ptr = pbase;
                } else {
                    ZeusIrType pi_ty = IR_I64;
                    if (fn->insts[p].op == IR_INTTOPTR && fn->insts[p].a < fn->inst_count &&
                        fn->insts[fn->insts[p].a].type == IR_I32) {
                        pi_ty = IR_I32;
                    }
                    uint32_t pre_term_id = fn->blocks[pre].last_inst;
                    ZeusIrInst *p2i = zeus_ir_alloc_inst(fn, IR_PTRTOINT, pi_ty);
                    p2i->a = pbase;
                    uint32_t p2i_id = p2i->id;
                    zeus_ir_insert_before(fn, pre_term_id, p2i_id);

                    ZeusIrInst *co = zeus_ir_alloc_inst(fn, IR_CONST_I, pi_ty);
                    co->imm_u64 = (uint64_t)poff;
                    uint32_t co_id = co->id;
                    zeus_ir_insert_before(fn, pre_term_id, co_id);

                    ZeusIrInst *ad = zeus_ir_alloc_inst(fn, IR_ADD, pi_ty);
                    ad->a = p2i_id;
                    ad->b = co_id;
                    uint32_t ad_id = ad->id;
                    zeus_ir_insert_before(fn, pre_term_id, ad_id);

                    ZeusIrInst *i2p = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
                    i2p->a = ad_id;
                    pre_ptr = i2p->id;
                    zeus_ir_insert_before(fn, pre_term_id, pre_ptr);
                }
            }

            /* Emit preheader load and (if updated in loop) header PHI forwarding across backedges */
            ZeusIrInst *init_ld = zeus_ir_alloc_inst(fn, IR_LOAD, ty);
            init_ld->a = pre_ptr;
            uint32_t init_ld_id = init_ld->id;
            zeus_ir_insert_before(fn, fn->blocks[pre].last_inst, init_ld_id);

            uint32_t repl_id = init_ld_id;
            if (any_updated) {
                uint32_t ap = zeus_ir_alloc_arg_pool(fn, (1u + nlat) * 2u);
                ZeusIrInst *phi = zeus_ir_alloc_inst(fn, IR_PHI, ty);
                phi->arg_start = ap;
                phi->arg_count = (1u + nlat) * 2u;
                uint32_t phi_id = phi->id;

                fn->arg_pool[ap + 0u] = pre;
                fn->arg_pool[ap + 1u] = init_ld_id;
                for (uint32_t li = 0u; li < nlat; li++) {
                    uint32_t lv = out_val[bb_to_lidx[latches[li]]];
                    fn->arg_pool[ap + (1u + li) * 2u + 0u] = latches[li];
                    fn->arg_pool[ap + (1u + li) * 2u + 1u] = (lv == ld_id) ? phi_id : lv;
                }
                zeus_ir_prepend_inst(fn, hdr, phi_id);
                repl_id = phi_id;
            }

            for (uint32_t rb = 0u; rb < nb; rb++) {
                for (uint32_t rc = fn->blocks[rb].first_inst; rc != ZEUS_IR_NONE;
                     rc = fn->insts[rc].next_inst) {
                    if (rc != repl_id && rc != ld_id) {
                        rot_replace_in_inst(fn, rc, &ld_id, &repl_id, 1u);
                    }
                }
            }
            zeus_ir_unlink_inst(fn, ld_id);
            changed = true;
        }
    }

    return changed;
}

