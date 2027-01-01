#include "opt/opt_internal.h"

/* =========================================================================
 * Pass 5h: Constant-PHI Jump Threading (-O2)
 *   Threads `M: %c = phi [p1: 1], [p2: 0]; ...; br %c, T, F` so each pred
 *   jumps directly to T or F, eliminating merge branches AND spurious outer
 *   mem2reg PHIs for conditionally-initialized locals (e.g. Lua tonumberns!).
 * ========================================================================= */


static void jt_replace_operand(ZeusIrFunc *fn, uint32_t uid, uint32_t old_v, uint32_t new_v,
                               const CfgInfo *cfg, uint32_t dom_bb) {
    ZeusIrInst *ins = &fn->insts[uid];
    if (ins->op == IR_PHI) {
        for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
            uint32_t pb = fn->arg_pool[ins->arg_start + k];
            if (fn->arg_pool[ins->arg_start + k + 1u] == old_v && cfg_dominates(cfg, dom_bb, pb)) {
                fn->arg_pool[ins->arg_start + k + 1u] = new_v;
            }
        }
    } else if (ins->op == IR_CALL) {
        if (ins->sym.ptr == NULL && ins->a == old_v) { ins->a = new_v; }
        if (ins->call_ret_ptr == old_v) { ins->call_ret_ptr = new_v; }
        for (uint32_t k = 0u; k < ins->arg_count; k++) {
            if (fn->arg_pool[ins->arg_start + k] == old_v) {
                fn->arg_pool[ins->arg_start + k] = new_v;
            }
        }
    } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
        if (ins->a == old_v) { ins->a = new_v; }
    } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
               ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
               ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
        if (ins->a == old_v) { ins->a = new_v; }
        if (ins->b == old_v) { ins->b = new_v; }
        if (ins->c == old_v) { ins->c = new_v; }
    }
}

static uint32_t jt_phi_val_for_pred(const ZeusIrFunc *fn, uint32_t phi_id, uint32_t pbb) {
    const ZeusIrInst *phi = &fn->insts[phi_id];
    for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
        if (fn->arg_pool[phi->arg_start + k] == pbb) {
            return fn->arg_pool[phi->arg_start + k + 1u];
        }
    }
    return ZEUS_IR_NONE;
}

static uint32_t jt_find_cands(const ZeusIrFunc *fn, uint32_t *track_id, uint32_t ninst) {
    uint32_t n_tracked = 0u;
    for (uint32_t b = 1u; b < fn->block_count; b++) {
        uint32_t f = fn->blocks[b].first_inst;
        uint32_t l = fn->blocks[b].last_inst;
        if (f == ZEUS_IR_NONE || l == ZEUS_IR_NONE || fn->insts[f].op != IR_PHI) { continue; }
        const ZeusIrInst *term = &fn->insts[l];
        if (term->op == IR_JMP) {
            uint32_t s = term->a;
            if (s != b && s != 0u && s < fn->block_count && zeus_opt_target_has_phi(fn, s)) {
                bool phi_only = true;
                for (uint32_t c = f; c != ZEUS_IR_NONE && c != l; c = fn->insts[c].next_inst) {
                    ZeusIrOp cop = fn->insts[c].op;
                    if (cop != IR_PHI && cop != IR_CONST_I) { phi_only = false; break; }
                }
                if (phi_only) {
                    if (track_id == NULL) { return 1u; }
                    for (uint32_t c = f; c != ZEUS_IR_NONE && c != l; c = fn->insts[c].next_inst) {
                        if (c < ninst && fn->insts[c].op == IR_PHI && track_id[c] == 0u) {
                            track_id[c] = ++n_tracked;
                        }
                    }
                    for (uint32_t sc = fn->blocks[s].first_inst; sc != ZEUS_IR_NONE;
                         sc = fn->insts[sc].next_inst) {
                        if (sc < ninst && fn->insts[sc].op == IR_ICMP && track_id[sc] == 0u) {
                            track_id[sc] = ++n_tracked;
                        }
                    }
                }
            }
        } else if (term->op == IR_BR) {
            uint32_t cond = term->a;
            if (cond >= ninst) { continue; }
            uint32_t cmp_id = ZEUS_IR_NONE;
            uint32_t phi_id = ZEUS_IR_NONE;
            bool shape_ok = true;
            for (uint32_t c = f; c != ZEUS_IR_NONE && c != l; c = fn->insts[c].next_inst) {
                const ZeusIrInst *ins = &fn->insts[c];
                if (ins->op == IR_PHI) {
                    if (cmp_id != ZEUS_IR_NONE) { shape_ok = false; break; }
                } else if (ins->op == IR_ICMP && cmp_id == ZEUS_IR_NONE && c == cond &&
                           (ins->cmp == IR_CMP_EQ || ins->cmp == IR_CMP_NE) &&
                           ins->b < ninst && fn->insts[ins->b].op == IR_CONST_I &&
                           fn->insts[ins->b].imm_u64 == 0u &&
                           ins->a < ninst && fn->insts[ins->a].op == IR_PHI &&
                           fn->insts[ins->a].block_id == b) {
                    cmp_id = c;
                    phi_id = ins->a;
                } else if (ins->op == IR_CONST_I && ins->imm_u64 == 0u &&
                           ins->next_inst != ZEUS_IR_NONE &&
                           fn->insts[ins->next_inst].op == IR_ICMP &&
                           fn->insts[ins->next_inst].b == c) {
                    /* Inline zero constant before cmp */
                } else {
                    shape_ok = false;
                    break;
                }
            }
            if (!shape_ok) { continue; }
            if (cmp_id == ZEUS_IR_NONE && fn->insts[cond].op == IR_PHI &&
                fn->insts[cond].block_id == b) {
                phi_id = cond;
            }
            if (phi_id != ZEUS_IR_NONE) {
                const ZeusIrInst *phi = &fn->insts[phi_id];
                bool has_const_in = false;
                for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[phi->arg_start + k + 1u];
                    if (pv < ninst && fn->insts[pv].op == IR_CONST_I) {
                        has_const_in = true;
                        break;
                    }
                }
                if (has_const_in) {
                    if (track_id == NULL) { return 1u; }
                    for (uint32_t c = f; c != ZEUS_IR_NONE && c != l; c = fn->insts[c].next_inst) {
                        if (c < ninst && (fn->insts[c].op == IR_PHI || fn->insts[c].op == IR_ICMP) &&
                            track_id[c] == 0u) {
                            track_id[c] = ++n_tracked;
                        }
                    }
                }
            }
        }
    }
    return n_tracked;
}

typedef struct JtEdge {
    uint32_t tid;
    uint32_t user;
} JtEdge;

static void jt_add_edge(ZeusArena *ar, JtEdge **edges, uint32_t *ecnt, uint32_t *ecap,
                        uint32_t *u_cnt, uint32_t tid, uint32_t user) {
    if (*ecnt >= *ecap) {
        uint32_t nc = *ecap != 0u ? (*ecap * 2u) : 64u;
        JtEdge *ne = ZEUS_ARENA_ALLOC_ARRAY(ar, JtEdge, nc);
        if (*ecnt > 0u) { memcpy(ne, *edges, sizeof(JtEdge) * (*ecnt)); }
        *edges = ne;
        *ecap = nc;
    }
    (*edges)[*ecnt].tid = tid;
    (*edges)[*ecnt].user = user;
    (*ecnt)++;
    u_cnt[tid]++;
}

bool zeus_opt_pass_jump_thread(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *initial_cfg) {
    if (fn->block_count < 4u || fn->inst_count == 0u) { return false; }
    if (jt_find_cands(fn, NULL, fn->inst_count) == 0u) { return false; }

    bool any_changed = false;
    for (uint32_t round = 0u; round < 64u; round++) {
        uint32_t ninst = fn->inst_count;
        uint32_t *track_id = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
        uint32_t n_tracked = jt_find_cands(fn, track_id, ninst);
        if (n_tracked == 0u) { break; }

        CfgInfo local_cfg;
        const CfgInfo *cfg_p = (round == 0u && initial_cfg != NULL) ? initial_cfg : NULL;
        if (cfg_p == NULL) {
            zeus_opt_cfg_build(fn, ar, &local_cfg);
            cfg_p = &local_cfg;
        }
        CfgInfo cfg = *cfg_p;

        /* SINGLE-PASS dense-ID CSR use-list for tracked candidate PHIs/ICMPs only! */
        uint32_t *u_cnt = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, n_tracked + 1u);
        JtEdge *edges = NULL;
        uint32_t ecnt = 0u, ecap = 0u;
        for (uint32_t bi = 0u; bi < cfg.rpo_count; bi++) {
            uint32_t b = cfg.rpo[bi];
            for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                 c = fn->insts[c].next_inst) {
                const ZeusIrInst *ins = &fn->insts[c];
                if (ins->op == IR_PHI) {
                    for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                        uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                        if (v < ninst && track_id[v] != 0u) {
                            jt_add_edge(ar, &edges, &ecnt, &ecap, u_cnt, track_id[v], c);
                        }
                    }
                } else if (ins->op == IR_CALL) {
                    if (ins->sym.ptr == NULL && ins->a < ninst && track_id[ins->a] != 0u) {
                        jt_add_edge(ar, &edges, &ecnt, &ecap, u_cnt, track_id[ins->a], c);
                    }
                    if (ins->call_ret_ptr < ninst && track_id[ins->call_ret_ptr] != 0u) {
                        jt_add_edge(ar, &edges, &ecnt, &ecap, u_cnt, track_id[ins->call_ret_ptr], c);
                    }
                    for (uint32_t k = 0u; k < ins->arg_count; k++) {
                        uint32_t v = fn->arg_pool[ins->arg_start + k];
                        if (v < ninst && track_id[v] != 0u) {
                            jt_add_edge(ar, &edges, &ecnt, &ecap, u_cnt, track_id[v], c);
                        }
                    }
                } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                    if (ins->a < ninst && track_id[ins->a] != 0u) {
                        jt_add_edge(ar, &edges, &ecnt, &ecap, u_cnt, track_id[ins->a], c);
                    }
                } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                           ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                           ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                    if (ins->a < ninst && track_id[ins->a] != 0u) {
                        jt_add_edge(ar, &edges, &ecnt, &ecap, u_cnt, track_id[ins->a], c);
                    }
                    if (ins->b < ninst && track_id[ins->b] != 0u) {
                        jt_add_edge(ar, &edges, &ecnt, &ecap, u_cnt, track_id[ins->b], c);
                    }
                    if (ins->c < ninst && track_id[ins->c] != 0u) {
                        jt_add_edge(ar, &edges, &ecnt, &ecap, u_cnt, track_id[ins->c], c);
                    }
                }
            }
        }
        uint32_t *u_off = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, n_tracked + 2u);
        u_off[0] = 0u;
        uint32_t u_tot = 0u;
        for (uint32_t t = 1u; t <= n_tracked; t++) {
            u_off[t] = u_tot;
            u_tot += u_cnt[t];
        }
        u_off[n_tracked + 1u] = u_tot;
        uint32_t *u_data = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, u_tot > 0u ? u_tot : 1u);
        uint32_t *u_cur = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, n_tracked + 1u);
        memcpy(u_cur, u_off, sizeof(uint32_t) * (n_tracked + 1u));
        for (uint32_t ei = 0u; ei < ecnt; ei++) {
            u_data[u_cur[edges[ei].tid]++] = edges[ei].user;
        }

        uint8_t *touched = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, fn->block_count);
        uint8_t *phi_tgt = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, fn->block_count);
        bool did_any = false;

        /* Sub-pass A: Collapse PHI-only `IR_JMP S` blocks into S (flattens nested `a ? 1 : b ? 1 : 0`) */
        for (uint32_t ri = cfg.rpo_count; ri-- > 1u;) {
            uint32_t B = cfg.rpo[ri];
            if (touched[B]) { continue; }
            uint32_t bterm = fn->blocks[B].last_inst;
            if (bterm == ZEUS_IR_NONE || fn->insts[bterm].op != IR_JMP) { continue; }
            uint32_t S = fn->insts[bterm].a;
            if (S == B || S == 0u || touched[S] || !zeus_opt_target_has_phi(fn, S)) { continue; }

            uint32_t b_npreds = cfg.pred_off[B + 1u] - cfg.pred_off[B];
            if (b_npreds < 2u || b_npreds > 32u) { continue; }
            if ((cfg.pred_off[S + 1u] - cfg.pred_off[S]) > 64u) { continue; }

            /* Verify B has ONLY IR_PHIs (and hoistable IR_CONST_I) before IR_JMP,
             * and every PHI in B is used ONLY by S's PHIs */
            bool b_ok = true;
            uint32_t b_phi_cnt = 0u;
            for (uint32_t c = fn->blocks[B].first_inst; c != ZEUS_IR_NONE && c != bterm;
                 c = fn->insts[c].next_inst) {
                if (fn->insts[c].op == IR_CONST_I) {
                    continue; /* Hoisted to bb0 on commit */
                }
                if (fn->insts[c].op != IR_PHI || fn->insts[c].arg_count != b_npreds * 2u) {
                    b_ok = false;
                    break;
                }
                uint32_t tc = track_id[c];
                for (uint32_t ui = u_off[tc]; ui < u_off[tc + 1u]; ui++) {
                    uint32_t u = u_data[ui];
                    if (fn->insts[u].block_id != S || fn->insts[u].op != IR_PHI) {
                        b_ok = false;
                        break;
                    }
                    const ZeusIrInst *sphi = &fn->insts[u];
                    for (uint32_t k = 0u; k < sphi->arg_count; k += 2u) {
                        if (fn->arg_pool[sphi->arg_start + k + 1u] == c &&
                            fn->arg_pool[sphi->arg_start + k] != B) {
                            b_ok = false;
                            break;
                        }
                    }
                    if (!b_ok) { break; }
                }
                if (!b_ok) { break; }
                b_phi_cnt++;
            }
            if (!b_ok || b_phi_cnt == 0u) { continue; }

            /* Verify every pred of B can be rewritten to S and isn't already a pred of S */
            uint32_t b_preds[32];
            for (uint32_t k = 0u; k < b_npreds; k++) {
                uint32_t pbb = cfg.pred_data[cfg.pred_off[B] + k];
                if (pbb == B || pbb == S || touched[pbb]) { b_ok = false; break; }
                uint32_t pt = fn->blocks[pbb].last_inst;
                if (pt == ZEUS_IR_NONE) { b_ok = false; break; }
                ZeusIrOp ptop = fn->insts[pt].op;
                if (ptop == IR_JMP) {
                    if (fn->insts[pt].a != B) { b_ok = false; break; }
                } else if (ptop == IR_BR) {
                    if ((fn->insts[pt].b == B) == (fn->insts[pt].c == B)) { b_ok = false; break; }
                } else {
                    b_ok = false;
                    break;
                }
                if (zeus_opt_block_has_succ(fn, pbb, S)) { b_ok = false; break; }
                b_preds[k] = pbb;
            }
            if (!b_ok) { continue; }

            /* Commit collapse B -> S */
            for (uint32_t k = 0u; k < b_npreds; k++) {
                ZeusIrInst *pt = &fn->insts[fn->blocks[b_preds[k]].last_inst];
                if (pt->op == IR_JMP) { pt->a = S; }
                else if (pt->b == B) { pt->b = S; }
                else { pt->c = S; }
                touched[b_preds[k]] = 1u;
            }
            for (uint32_t c = fn->blocks[S].first_inst; c != ZEUS_IR_NONE;
                 c = fn->insts[c].next_inst) {
                if (fn->insts[c].op != IR_PHI) { break; }
                uint32_t old_cnt = fn->insts[c].arg_count;
                uint32_t old_st = fn->insts[c].arg_start;
                uint32_t new_cnt = old_cnt - 2u + b_npreds * 2u;
                uint32_t new_st = zeus_ir_alloc_arg_pool(fn, new_cnt);
                uint32_t w = 0u;
                for (uint32_t k = 0u; k < old_cnt; k += 2u) {
                    uint32_t pb = fn->arg_pool[old_st + k];
                    uint32_t pv = fn->arg_pool[old_st + k + 1u];
                    if (pb == B) {
                        bool pv_in_b = (pv < ninst && fn->insts[pv].block_id == B &&
                                        fn->insts[pv].op == IR_PHI);
                        for (uint32_t j = 0u; j < b_npreds; j++) {
                            uint32_t iv = pv_in_b ? jt_phi_val_for_pred(fn, pv, b_preds[j]) : pv;
                            fn->arg_pool[new_st + w++] = b_preds[j];
                            fn->arg_pool[new_st + w++] = iv;
                            if (iv < ninst && fn->insts[iv].op == IR_PHI &&
                                fn->insts[iv].block_id < fn->block_count) {
                                touched[fn->insts[iv].block_id] = 1u;
                            }
                        }
                    } else {
                        fn->arg_pool[new_st + w++] = pb;
                        fn->arg_pool[new_st + w++] = pv;
                    }
                }
                fn->insts[c].arg_start = new_st;
                fn->insts[c].arg_count = w;
            }
            uint32_t bc = fn->blocks[B].first_inst;
            uint32_t bb0_term = fn->blocks[0].last_inst;
            while (bc != ZEUS_IR_NONE) {
                uint32_t bn = fn->insts[bc].next_inst;
                bool hoist_c = ((fn->insts[bc].op == IR_CONST_I || fn->insts[bc].op == IR_CONST_F) &&
                                bb0_term != ZEUS_IR_NONE);
                zeus_ir_unlink_inst(fn, bc);
                if (hoist_c) {
                    zeus_ir_insert_before(fn, bb0_term, bc);
                }
                bc = bn;
            }
            /* O(1) local check in S: collapsing B into S can expose `icmp ne (0/1-const-PHI), 0`
             * right before `IR_JMP` in `&&` RHS blocks — fold it locally without scanning fn! */
            for (uint32_t sc = fn->blocks[S].first_inst; sc != ZEUS_IR_NONE;) {
                uint32_t sn = fn->insts[sc].next_inst;
                const ZeusIrInst *sins = &fn->insts[sc];
                if (sins->op == IR_ICMP && sins->cmp == IR_CMP_NE && sins->type == IR_I32 &&
                    sins->a < ninst && sins->b < ninst &&
                    fn->insts[sins->b].op == IR_CONST_I && fn->insts[sins->b].imm_u64 == 0u &&
                    fn->insts[sins->a].op == IR_PHI && fn->insts[sins->a].block_id == S &&
                    fn->insts[sins->a].type == IR_I32 && fn->insts[sins->a].arg_count > 0u) {
                    const ZeusIrInst *sp = &fn->insts[sins->a];
                    bool all_bool = true;
                    for (uint32_t k = 0u; k < sp->arg_count; k += 2u) {
                        uint32_t pv = fn->arg_pool[sp->arg_start + k + 1u];
                        if (pv >= ninst) { all_bool = false; break; }
                        const ZeusIrInst *pi = &fn->insts[pv];
                        if ((pi->op == IR_CONST_I && pi->imm_u64 <= 1u) ||
                            pi->op == IR_ICMP || pi->op == IR_FCMP) {
                            continue;
                        }
                        all_bool = false;
                        break;
                    }
                    if (all_bool) {
                        uint32_t rep_v = sins->a;
                        uint32_t c0_id = sins->b;
                        /* Replace all uses of sc using CSR u_off/u_data */
                        uint32_t tsc = track_id[sc];
                        for (uint32_t ui = u_off[tsc]; ui < u_off[tsc + 1u]; ui++) {
                            uint32_t u = u_data[ui];
                            ZeusIrInst *ui_ins = &fn->insts[u];
                            if (ui_ins->block_id == ZEUS_IR_NONE) { continue; }
                            if (ui_ins->op == IR_PHI) {
                                for (uint32_t k = 0u; k < ui_ins->arg_count; k += 2u) {
                                    if (fn->arg_pool[ui_ins->arg_start + k + 1u] == sc) {
                                        fn->arg_pool[ui_ins->arg_start + k + 1u] = rep_v;
                                    }
                                }
                            } else if (ui_ins->op == IR_BR || ui_ins->op == IR_SWITCH || ui_ins->op == IR_RET) {
                                if (ui_ins->a == sc) { ui_ins->a = rep_v; }
                            } else if (ui_ins->op == IR_CALL) {
                                if (ui_ins->sym.ptr == NULL && ui_ins->a == sc) { ui_ins->a = rep_v; }
                                for (uint32_t k = 0u; k < ui_ins->arg_count; k++) {
                                    if (fn->arg_pool[ui_ins->arg_start + k] == sc) {
                                        fn->arg_pool[ui_ins->arg_start + k] = rep_v;
                                    }
                                }
                            } else if (ui_ins->op != IR_JMP && ui_ins->op != IR_ALLOCA &&
                                       ui_ins->op != IR_ARG && ui_ins->op != IR_CONST_I &&
                                       ui_ins->op != IR_CONST_F && ui_ins->op != IR_SYM_ADDR &&
                                       ui_ins->op != IR_GLOBAL_ADDR && ui_ins->op != IR_TLS_ADDR) {
                                if (ui_ins->a == sc) { ui_ins->a = rep_v; }
                                if (ui_ins->b == sc) { ui_ins->b = rep_v; }
                                if (ui_ins->c == sc) { ui_ins->c = rep_v; }
                            }
                        }
                        zeus_ir_unlink_inst(fn, sc);
                        /* Also unlink inline local const 0 in S if it immediately preceded sc */
                        if (fn->insts[c0_id].block_id == S && fn->insts[c0_id].next_inst == sn) {
                            /* Only unlink if no other inst in S uses c0_id (it's a pre-GVN local const) */
                            bool c0_used = false;
                            for (uint32_t q = fn->blocks[S].first_inst; q != ZEUS_IR_NONE;
                                 q = fn->insts[q].next_inst) {
                                const ZeusIrInst *qi = &fn->insts[q];
                                if (qi->a == c0_id || qi->b == c0_id || qi->c == c0_id) {
                                    c0_used = true;
                                    break;
                                }
                            }
                            if (!c0_used && bb0_term != ZEUS_IR_NONE) {
                                zeus_ir_unlink_inst(fn, c0_id);
                                zeus_ir_insert_before(fn, bb0_term, c0_id);
                            }
                        }
                    }
                }
                sc = sn;
            }
            touched[B] = 1u;
            touched[S] = 1u;
            did_any = true;
            any_changed = true;
        }
        if (did_any) { continue; }

        /* Sub-pass B: Thread ALL disjoint constant-PHI branch blocks bottom-up in this round! */
        for (uint32_t ri = cfg.rpo_count; ri-- > 1u;) {
            uint32_t M = cfg.rpo[ri];
            if (touched[M] || phi_tgt[M]) { continue; }
            uint32_t term_id = fn->blocks[M].last_inst;
            if (term_id == ZEUS_IR_NONE || fn->insts[term_id].op != IR_BR) { continue; }
            uint32_t T = fn->insts[term_id].b;
            uint32_t F = fn->insts[term_id].c;
            if (T == F || T == M || F == M || touched[T] || touched[F]) { continue; }
            bool t_has_phi = zeus_opt_target_has_phi(fn, T);
            bool f_has_phi = zeus_opt_target_has_phi(fn, F);
            if ((!t_has_phi && phi_tgt[T]) || (!f_has_phi && phi_tgt[F])) { continue; }

            uint32_t npreds = cfg.pred_off[M + 1u] - cfg.pred_off[M];
            if (npreds < 2u || npreds > 32u) { continue; }

            /* Verify M contains only IR_PHIs + optional single `icmp eq/ne %c, 0` + IR_BR */
            uint32_t phis[64];
            uint32_t phi_cnt = 0u;
            uint32_t cmp_id = ZEUS_IR_NONE;
            uint32_t cond_phi = ZEUS_IR_NONE;
            bool invert = false;
            bool shape_ok = true;
            for (uint32_t c = fn->blocks[M].first_inst; c != ZEUS_IR_NONE && c != term_id;
                 c = fn->insts[c].next_inst) {
                const ZeusIrInst *ins = &fn->insts[c];
                if (ins->op == IR_PHI) {
                    if (cmp_id != ZEUS_IR_NONE || phi_cnt >= 64u) { shape_ok = false; break; }
                    phis[phi_cnt++] = c;
                } else if (ins->op == IR_ICMP && cmp_id == ZEUS_IR_NONE &&
                           c == fn->insts[term_id].a &&
                           (ins->cmp == IR_CMP_EQ || ins->cmp == IR_CMP_NE) &&
                           ins->b < ninst && fn->insts[ins->b].op == IR_CONST_I &&
                           fn->insts[ins->b].imm_u64 == 0u &&
                           ins->a < ninst && fn->insts[ins->a].op == IR_PHI &&
                           fn->insts[ins->a].block_id == M) {
                    cmp_id = c;
                    cond_phi = ins->a;
                    invert = (ins->cmp == IR_CMP_EQ);
                } else if (ins->op == IR_CONST_I && ins->imm_u64 == 0u &&
                           ins->next_inst != ZEUS_IR_NONE &&
                           fn->insts[ins->next_inst].op == IR_ICMP &&
                           fn->insts[ins->next_inst].b == c) {
                    /* Inline zero constant right before cmp_id */
                } else {
                    shape_ok = false;
                    break;
                }
            }
            if (!shape_ok || phi_cnt == 0u) { continue; }
            if (cmp_id == ZEUS_IR_NONE) {
                uint32_t ca = fn->insts[term_id].a;
                if (ca >= ninst || fn->insts[ca].op != IR_PHI || fn->insts[ca].block_id != M) {
                    continue;
                }
                cond_phi = ca;
            } else {
                uint32_t tcmp = track_id[cmp_id];
                if (u_off[tcmp + 1u] - u_off[tcmp] != 1u || u_data[u_off[tcmp]] != term_id) {
                    continue;
                }
            }
            bool cond_ext = false;
            uint32_t tcp = track_id[cond_phi];
            for (uint32_t ui = u_off[tcp]; ui < u_off[tcp + 1u]; ui++) {
                uint32_t u = u_data[ui];
                if (fn->insts[u].block_id != M) { cond_ext = true; break; }
            }
            if (cond_ext) { continue; }

            const ZeusIrInst *cp = &fn->insts[cond_phi];
            if (cp->arg_count != npreds * 2u) { continue; }
            uint32_t t_preds[32], f_preds[32], dyn_preds[32], dyn_vals[32];
            uint32_t t_cnt = 0u, f_cnt = 0u, dyn_cnt = 0u;
            bool preds_ok = true;
            for (uint32_t k = 0u; k < cp->arg_count; k += 2u) {
                uint32_t pbb = fn->arg_pool[cp->arg_start + k];
                uint32_t pval = fn->arg_pool[cp->arg_start + k + 1u];
                if (pbb == M || pbb >= fn->block_count || touched[pbb] || pval >= ninst) {
                    preds_ok = false;
                    break;
                }
                uint32_t pt = fn->blocks[pbb].last_inst;
                if (pt == ZEUS_IR_NONE) { preds_ok = false; break; }
                ZeusIrOp ptop = fn->insts[pt].op;
                if (fn->insts[pval].op == IR_CONST_I) {
                    if (ptop == IR_JMP) {
                        if (fn->insts[pt].a != M) { preds_ok = false; break; }
                    } else if (ptop == IR_BR) {
                        bool bm = (fn->insts[pt].b == M);
                        bool cm = (fn->insts[pt].c == M);
                        if (bm == cm) { preds_ok = false; break; }
                    } else {
                        preds_ok = false;
                        break;
                    }
                    bool go_t = ((fn->insts[pval].imm_u64 != 0u) ^ invert);
                    if (go_t) { t_preds[t_cnt++] = pbb; }
                    else { f_preds[f_cnt++] = pbb; }
                } else if (ptop == IR_JMP && fn->insts[pt].a == M &&
                           fn->insts[pval].block_id != M &&
                           !zeus_ir_type_is_float(fn->insts[pval].type) &&
                           fn->insts[pval].type != IR_PTR &&
                           fn->insts[pval].type != IR_VOID) {
                    dyn_preds[dyn_cnt] = pbb;
                    dyn_vals[dyn_cnt] = pval;
                    dyn_cnt++;
                } else {
                    preds_ok = false;
                    break;
                }
            }
            if (!preds_ok || (t_cnt == 0u && f_cnt == 0u)) { continue; }
            /* Ensure no extra PHI in M has a self/same-block incoming value (loop header guard) */
            for (uint32_t pi = 0u; pi < phi_cnt && preds_ok; pi++) {
                uint32_t pid = phis[pi];
                if (pid == cond_phi) { continue; }
                const ZeusIrInst *pi_ins = &fn->insts[pid];
                for (uint32_t k = 0u; k < pi_ins->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[pi_ins->arg_start + k + 1u];
                    if (pv < ninst && fn->insts[pv].block_id == M) {
                        preds_ok = false;
                        break;
                    }
                }
            }
            if (!preds_ok) { continue; }
            uint32_t eff_t_preds[64], eff_f_preds[64];
            uint32_t eff_t_cnt = 0u, eff_f_cnt = 0u;
            for (uint32_t k = 0u; k < t_cnt; k++) { eff_t_preds[eff_t_cnt++] = t_preds[k]; }
            for (uint32_t k = 0u; k < dyn_cnt; k++) { eff_t_preds[eff_t_cnt++] = dyn_preds[k]; }
            for (uint32_t k = 0u; k < f_cnt; k++) { eff_f_preds[eff_f_cnt++] = f_preds[k]; }
            for (uint32_t k = 0u; k < dyn_cnt; k++) { eff_f_preds[eff_f_cnt++] = dyn_preds[k]; }
            if (t_has_phi) {
                if (eff_t_cnt == 0u) { continue; }
                bool ok_t = true;
                for (uint32_t k = 0u; k < eff_t_cnt; k++) {
                    if (eff_t_preds[k] == T || zeus_opt_block_has_succ(fn, eff_t_preds[k], T)) {
                        ok_t = false;
                        break;
                    }
                }
                if (!ok_t) { continue; }
            }
            if (f_has_phi) {
                if (eff_f_cnt == 0u) { continue; }
                bool ok_f = true;
                for (uint32_t k = 0u; k < eff_f_cnt; k++) {
                    if (eff_f_preds[k] == F || zeus_opt_block_has_succ(fn, eff_f_preds[k], F)) {
                        ok_f = false;
                        break;
                    }
                }
                if (!ok_f) { continue; }
            }

            uint8_t used_t[64], used_f[64];
            memset(used_t, 0, sizeof(used_t));
            memset(used_f, 0, sizeof(used_f));
            bool any_used_t = false, any_used_f = false;
            bool uses_ok = true;
            for (uint32_t pi = 0u; pi < phi_cnt && uses_ok; pi++) {
                uint32_t pid = phis[pi];
                if (pid == cond_phi) { continue; }
                uint32_t tpid = track_id[pid];
                for (uint32_t ui = u_off[tpid]; ui < u_off[tpid + 1u]; ui++) {
                    uint32_t u = u_data[ui];
                    if (fn->insts[u].block_id == ZEUS_IR_NONE) { continue; }
                    if (fn->insts[u].block_id == M) { uses_ok = false; break; }
                    if (fn->insts[u].op == IR_PHI) {
                        const ZeusIrInst *uphi = &fn->insts[u];
                        uint32_t ub = uphi->block_id;
                        for (uint32_t k = 0u; k < uphi->arg_count; k += 2u) {
                            if (fn->arg_pool[uphi->arg_start + k + 1u] != pid) { continue; }
                            uint32_t pb = fn->arg_pool[uphi->arg_start + k];
                            if (pb == M && ((ub == T && t_has_phi) || (ub == F && f_has_phi))) {
                                continue; /* Expanded directly in T/F pre-existing PHIs */
                            }
                            if (cfg_dominates(&cfg, T, pb)) { used_t[pi] = 1u; any_used_t = true; }
                            else if (cfg_dominates(&cfg, F, pb)) { used_f[pi] = 1u; any_used_f = true; }
                            else { uses_ok = false; break; }
                        }
                    } else {
                        uint32_t ub = fn->insts[u].block_id;
                        if (cfg_dominates(&cfg, T, ub)) { used_t[pi] = 1u; any_used_t = true; }
                        else if (cfg_dominates(&cfg, F, ub)) { used_f[pi] = 1u; any_used_f = true; }
                        else { uses_ok = false; break; }
                    }
                }
            }
            if (!uses_ok) { continue; }
            uint32_t t_npreds = cfg.pred_off[T + 1u] - cfg.pred_off[T];
            uint32_t f_npreds = cfg.pred_off[F + 1u] - cfg.pred_off[F];
            bool t_diamond = false, f_diamond = false;
            uint32_t other_t_preds[32], other_f_preds[32];
            uint32_t other_t_cnt = 0u, other_f_cnt = 0u;

            if (any_used_t) {
                if (t_has_phi || eff_t_cnt == 0u) { continue; }
                if (t_npreds != 1u) {
                    /* Diamond merge: T has M plus preds all dominated by F (where F has sole pred M) */
                    if (f_has_phi || f_npreds != 1u || eff_f_cnt == 0u ||
                        cfg_dominates(&cfg, T, F) || cfg_dominates(&cfg, F, T) ||
                        t_npreds - 1u > 32u || eff_t_cnt + (t_npreds - 1u) > 64u) {
                        continue;
                    }
                    bool dm_ok = true;
                    for (uint32_t k = 0u; k < eff_t_cnt; k++) {
                        if (eff_t_preds[k] == T || zeus_opt_block_has_succ(fn, eff_t_preds[k], T)) {
                            dm_ok = false;
                            break;
                        }
                    }
                    for (uint32_t pi = cfg.pred_off[T]; pi < cfg.pred_off[T + 1u] && dm_ok; pi++) {
                        uint32_t pbb = cfg.pred_data[pi];
                        if (pbb == M) { continue; }
                        if (pbb == T || touched[pbb] || !cfg_dominates(&cfg, F, pbb)) {
                            dm_ok = false;
                            break;
                        }
                        uint32_t pt = fn->blocks[pbb].last_inst;
                        if (pt == ZEUS_IR_NONE) { dm_ok = false; break; }
                        ZeusIrOp ptop = fn->insts[pt].op;
                        if (!((ptop == IR_JMP && fn->insts[pt].a == T) ||
                              (ptop == IR_BR && ((fn->insts[pt].b == T) != (fn->insts[pt].c == T))))) {
                            dm_ok = false;
                            break;
                        }
                        for (uint32_t j = 0u; j < other_t_cnt; j++) {
                            if (other_t_preds[j] == pbb) { dm_ok = false; break; }
                        }
                        if (dm_ok) { other_t_preds[other_t_cnt++] = pbb; }
                    }
                    if (!dm_ok || other_t_cnt == 0u) { continue; }
                    t_diamond = true;
                }
            }
            if (any_used_f) {
                if (f_has_phi || eff_f_cnt == 0u) { continue; }
                if (f_npreds != 1u) {
                    /* Diamond merge: F has M plus preds all dominated by T (where T has sole pred M) */
                    if (t_has_phi || t_npreds != 1u || eff_t_cnt == 0u ||
                        cfg_dominates(&cfg, T, F) || cfg_dominates(&cfg, F, T) ||
                        f_npreds - 1u > 32u || eff_f_cnt + (f_npreds - 1u) > 64u) {
                        continue;
                    }
                    bool dm_ok = true;
                    for (uint32_t k = 0u; k < eff_f_cnt; k++) {
                        if (eff_f_preds[k] == F || zeus_opt_block_has_succ(fn, eff_f_preds[k], F)) {
                            dm_ok = false;
                            break;
                        }
                    }
                    for (uint32_t pi = cfg.pred_off[F]; pi < cfg.pred_off[F + 1u] && dm_ok; pi++) {
                        uint32_t pbb = cfg.pred_data[pi];
                        if (pbb == M) { continue; }
                        if (pbb == F || touched[pbb] || !cfg_dominates(&cfg, T, pbb)) {
                            dm_ok = false;
                            break;
                        }
                        uint32_t pt = fn->blocks[pbb].last_inst;
                        if (pt == ZEUS_IR_NONE) { dm_ok = false; break; }
                        ZeusIrOp ptop = fn->insts[pt].op;
                        if (!((ptop == IR_JMP && fn->insts[pt].a == F) ||
                              (ptop == IR_BR && ((fn->insts[pt].b == F) != (fn->insts[pt].c == F))))) {
                            dm_ok = false;
                            break;
                        }
                        for (uint32_t j = 0u; j < other_f_cnt; j++) {
                            if (other_f_preds[j] == pbb) { dm_ok = false; break; }
                        }
                        if (dm_ok) { other_f_preds[other_f_cnt++] = pbb; }
                    }
                    if (!dm_ok || other_f_cnt == 0u) { continue; }
                    f_diamond = true;
                }
            }
            if (t_diamond && f_diamond) { continue; }

            /* === COMMIT JUMP THREADING ON M === */
            for (uint32_t k = 0u; k < t_cnt; k++) {
                ZeusIrInst *pt = &fn->insts[fn->blocks[t_preds[k]].last_inst];
                if (pt->op == IR_JMP) { pt->a = T; }
                else if (pt->b == M) { pt->b = T; }
                else { pt->c = T; }
                touched[t_preds[k]] = 1u;
            }
            for (uint32_t k = 0u; k < f_cnt; k++) {
                ZeusIrInst *pt = &fn->insts[fn->blocks[f_preds[k]].last_inst];
                if (pt->op == IR_JMP) { pt->a = F; }
                else if (pt->b == M) { pt->b = F; }
                else { pt->c = F; }
                touched[f_preds[k]] = 1u;
            }
            for (uint32_t k = 0u; k < dyn_cnt; k++) {
                ZeusIrInst *pt = &fn->insts[fn->blocks[dyn_preds[k]].last_inst];
                pt->op = IR_BR;
                pt->a = dyn_vals[k];
                pt->b = invert ? F : T;
                pt->c = invert ? T : F;
                touched[dyn_preds[k]] = 1u;
            }

            uint32_t t_first = fn->blocks[T].first_inst;
            uint32_t f_first = fn->blocks[F].first_inst;
            for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                uint32_t pid = phis[pi];
                if (pid == cond_phi) { continue; }
                bool need_t = (used_t[pi] != 0u) || (f_diamond && used_f[pi] != 0u);
                bool need_f = (used_f[pi] != 0u) || (t_diamond && used_t[pi] != 0u);
                uint32_t rep_t = ZEUS_IR_NONE;
                uint32_t rep_f = ZEUS_IR_NONE;

                /* Materialize non-diamond arm first so diamond arm can reference it */
                if (!t_diamond && need_t) {
                    if (eff_t_cnt == 1u) {
                        rep_t = jt_phi_val_for_pred(fn, pid, eff_t_preds[0]);
                        if (rep_t < ninst && fn->insts[rep_t].op == IR_PHI &&
                            fn->insts[rep_t].block_id < fn->block_count) {
                            touched[fn->insts[rep_t].block_id] = 1u;
                        }
                    } else {
                        ZeusIrInst *np = zeus_ir_alloc_inst(fn, IR_PHI, fn->insts[pid].type);
                        uint32_t np_id = np->id;
                        uint32_t st = zeus_ir_alloc_arg_pool(fn, eff_t_cnt * 2u);
                        for (uint32_t k = 0u; k < eff_t_cnt; k++) {
                            uint32_t iv = jt_phi_val_for_pred(fn, pid, eff_t_preds[k]);
                            fn->arg_pool[st + k * 2u] = eff_t_preds[k];
                            fn->arg_pool[st + k * 2u + 1u] = iv;
                            if (iv < ninst && fn->insts[iv].op == IR_PHI &&
                                fn->insts[iv].block_id < fn->block_count) {
                                touched[fn->insts[iv].block_id] = 1u;
                            }
                        }
                        fn->insts[np_id].arg_start = st;
                        fn->insts[np_id].arg_count = eff_t_cnt * 2u;
                        zeus_ir_insert_before(fn, t_first, np_id);
                        rep_t = np_id;
                    }
                }
                if (!f_diamond && need_f) {
                    if (eff_f_cnt == 1u) {
                        rep_f = jt_phi_val_for_pred(fn, pid, eff_f_preds[0]);
                        if (rep_f < ninst && fn->insts[rep_f].op == IR_PHI &&
                            fn->insts[rep_f].block_id < fn->block_count) {
                            touched[fn->insts[rep_f].block_id] = 1u;
                        }
                    } else {
                        ZeusIrInst *np = zeus_ir_alloc_inst(fn, IR_PHI, fn->insts[pid].type);
                        uint32_t np_id = np->id;
                        uint32_t st = zeus_ir_alloc_arg_pool(fn, eff_f_cnt * 2u);
                        for (uint32_t k = 0u; k < eff_f_cnt; k++) {
                            uint32_t iv = jt_phi_val_for_pred(fn, pid, eff_f_preds[k]);
                            fn->arg_pool[st + k * 2u] = eff_f_preds[k];
                            fn->arg_pool[st + k * 2u + 1u] = iv;
                            if (iv < ninst && fn->insts[iv].op == IR_PHI &&
                                fn->insts[iv].block_id < fn->block_count) {
                                touched[fn->insts[iv].block_id] = 1u;
                            }
                        }
                        fn->insts[np_id].arg_start = st;
                        fn->insts[np_id].arg_count = eff_f_cnt * 2u;
                        zeus_ir_insert_before(fn, f_first, np_id);
                        rep_f = np_id;
                    }
                }
                if (t_diamond && used_t[pi]) {
                    ZeusIrInst *np = zeus_ir_alloc_inst(fn, IR_PHI, fn->insts[pid].type);
                    uint32_t np_id = np->id;
                    uint32_t total_p = eff_t_cnt + other_t_cnt;
                    uint32_t st = zeus_ir_alloc_arg_pool(fn, total_p * 2u);
                    uint32_t w = 0u;
                    for (uint32_t k = 0u; k < eff_t_cnt; k++) {
                        uint32_t iv = jt_phi_val_for_pred(fn, pid, eff_t_preds[k]);
                        fn->arg_pool[st + w++] = eff_t_preds[k];
                        fn->arg_pool[st + w++] = iv;
                        if (iv < ninst && fn->insts[iv].op == IR_PHI &&
                            fn->insts[iv].block_id < fn->block_count) {
                            touched[fn->insts[iv].block_id] = 1u;
                        }
                    }
                    for (uint32_t k = 0u; k < other_t_cnt; k++) {
                        fn->arg_pool[st + w++] = other_t_preds[k];
                        fn->arg_pool[st + w++] = rep_f;
                    }
                    fn->insts[np_id].arg_start = st;
                    fn->insts[np_id].arg_count = w;
                    zeus_ir_insert_before(fn, t_first, np_id);
                    rep_t = np_id;
                }
                if (f_diamond && used_f[pi]) {
                    ZeusIrInst *np = zeus_ir_alloc_inst(fn, IR_PHI, fn->insts[pid].type);
                    uint32_t np_id = np->id;
                    uint32_t total_p = eff_f_cnt + other_f_cnt;
                    uint32_t st = zeus_ir_alloc_arg_pool(fn, total_p * 2u);
                    uint32_t w = 0u;
                    for (uint32_t k = 0u; k < eff_f_cnt; k++) {
                        uint32_t iv = jt_phi_val_for_pred(fn, pid, eff_f_preds[k]);
                        fn->arg_pool[st + w++] = eff_f_preds[k];
                        fn->arg_pool[st + w++] = iv;
                        if (iv < ninst && fn->insts[iv].op == IR_PHI &&
                            fn->insts[iv].block_id < fn->block_count) {
                            touched[fn->insts[iv].block_id] = 1u;
                        }
                    }
                    for (uint32_t k = 0u; k < other_f_cnt; k++) {
                        fn->arg_pool[st + w++] = other_f_preds[k];
                        fn->arg_pool[st + w++] = rep_t;
                    }
                    fn->insts[np_id].arg_start = st;
                    fn->insts[np_id].arg_count = w;
                    zeus_ir_insert_before(fn, f_first, np_id);
                    rep_f = np_id;
                }

                uint32_t tpid2 = track_id[pid];
                if (used_t[pi]) {
                    for (uint32_t ui = u_off[tpid2]; ui < u_off[tpid2 + 1u]; ui++) {
                        uint32_t u = u_data[ui];
                        if (fn->insts[u].block_id == ZEUS_IR_NONE) { continue; }
                        if (fn->insts[u].op == IR_PHI || cfg_dominates(&cfg, T, fn->insts[u].block_id)) {
                            jt_replace_operand(fn, u, pid, rep_t, &cfg, T);
                        }
                    }
                }
                if (used_f[pi]) {
                    for (uint32_t ui = u_off[tpid2]; ui < u_off[tpid2 + 1u]; ui++) {
                        uint32_t u = u_data[ui];
                        if (fn->insts[u].block_id == ZEUS_IR_NONE) { continue; }
                        if (fn->insts[u].op == IR_PHI || cfg_dominates(&cfg, F, fn->insts[u].block_id)) {
                            jt_replace_operand(fn, u, pid, rep_f, &cfg, F);
                        }
                    }
                }
            }

            /* Expand pre-existing PHIs in T / F (replacing [M: pv] with each threaded pred) */
            for (int arm = 0; arm < 2; arm++) {
                bool has_p = (arm == 0) ? t_has_phi : f_has_phi;
                if (!has_p) { continue; }
                uint32_t dst_bb = (arm == 0) ? T : F;
                const uint32_t *plist = (arm == 0) ? eff_t_preds : eff_f_preds;
                uint32_t pcnt = (arm == 0) ? eff_t_cnt : eff_f_cnt;
                for (uint32_t c = fn->blocks[dst_bb].first_inst; c != ZEUS_IR_NONE;
                     c = fn->insts[c].next_inst) {
                    if (fn->insts[c].op != IR_PHI) { break; }
                    uint32_t old_cnt = fn->insts[c].arg_count;
                    uint32_t old_st = fn->insts[c].arg_start;
                    uint32_t new_cnt = old_cnt - 2u + pcnt * 2u;
                    uint32_t new_st = zeus_ir_alloc_arg_pool(fn, new_cnt);
                    uint32_t w = 0u;
                    for (uint32_t k = 0u; k < old_cnt; k += 2u) {
                        uint32_t pb = fn->arg_pool[old_st + k];
                        uint32_t pv = fn->arg_pool[old_st + k + 1u];
                        if (pb == M) {
                            bool pv_in_m = (pv < ninst && fn->insts[pv].block_id == M &&
                                            fn->insts[pv].op == IR_PHI);
                            for (uint32_t j = 0u; j < pcnt; j++) {
                                uint32_t iv = pv_in_m ? jt_phi_val_for_pred(fn, pv, plist[j]) : pv;
                                fn->arg_pool[new_st + w++] = plist[j];
                                fn->arg_pool[new_st + w++] = iv;
                                if (iv < ninst && fn->insts[iv].op == IR_PHI &&
                                    fn->insts[iv].block_id < fn->block_count) {
                                    touched[fn->insts[iv].block_id] = 1u;
                                }
                            }
                        } else {
                            fn->arg_pool[new_st + w++] = pb;
                            fn->arg_pool[new_st + w++] = pv;
                        }
                    }
                    fn->insts[c].arg_start = new_st;
                    fn->insts[c].arg_count = w;
                }
            }

            uint32_t mc = fn->blocks[M].first_inst;
            uint32_t bb0_term_m = fn->blocks[0].last_inst;
            while (mc != ZEUS_IR_NONE) {
                uint32_t mn = fn->insts[mc].next_inst;
                bool hoist_c = ((fn->insts[mc].op == IR_CONST_I || fn->insts[mc].op == IR_CONST_F) &&
                                bb0_term_m != ZEUS_IR_NONE);
                zeus_ir_unlink_inst(fn, mc);
                if (hoist_c) {
                    zeus_ir_insert_before(fn, bb0_term_m, mc);
                }
                mc = mn;
            }
            touched[M] = 1u;
            for (uint32_t k = 0u; k < other_t_cnt; k++) { touched[other_t_preds[k]] = 1u; }
            for (uint32_t k = 0u; k < other_f_cnt; k++) { touched[other_f_preds[k]] = 1u; }
            if (t_has_phi) { phi_tgt[T] = 1u; } else { touched[T] = 1u; }
            if (f_has_phi) { phi_tgt[F] = 1u; } else { touched[F] = 1u; }
            did_any = true;
            any_changed = true;
        }
        if (!did_any) { break; }
    }
    return any_changed;
}

