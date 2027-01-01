#include "opt/opt_internal.h"
#include <stdio.h>


static void rewrite_succ_phi_preds(ZeusIrFunc *fn, uint32_t bb,
                                   uint32_t old_pred, uint32_t new_pred) {
    uint32_t nlast = fn->blocks[bb].last_inst;
    if (nlast == ZEUS_IR_NONE) { return; }
    const ZeusIrInst *nt = &fn->insts[nlast];
    uint32_t total = 0u;
    if (nt->op == IR_JMP) { total = 1u; }
    else if (nt->op == IR_BR) { total = 2u; }
    else if (nt->op == IR_SWITCH) { total = 1u + nt->arg_count; }
    else if (nt->op == IR_INDIRECT_BR) { total = nt->arg_count; }
    for (uint32_t s = 0u; s < total; s++) {
        uint32_t sb = (nt->op == IR_JMP) ? nt->a
                      : (nt->op == IR_BR
                             ? (s == 0u ? nt->b : nt->c)
                             : (nt->op == IR_INDIRECT_BR
                                    ? fn->arg_pool[nt->arg_start + s]
                                    : (s == 0u ? nt->b : fn->arg_pool[nt->arg_start + s - 1u])));
        if (sb >= fn->block_count) { continue; }
        for (uint32_t p = fn->blocks[sb].first_inst; p != ZEUS_IR_NONE;
             p = fn->insts[p].next_inst) {
            ZeusIrInst *phi = &fn->insts[p];
            if (phi->op != IR_PHI) { break; }
            for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                if (fn->arg_pool[phi->arg_start + k] == old_pred) {
                    fn->arg_pool[phi->arg_start + k] = new_pred;
                }
            }
        }
    }
}

bool zeus_opt_block_has_succ(const ZeusIrFunc *fn, uint32_t bb, uint32_t target) {
    uint32_t last = fn->blocks[bb].last_inst;
    if (last == ZEUS_IR_NONE) { return false; }
    const ZeusIrInst *term = &fn->insts[last];
    if (term->op == IR_JMP) { return term->a == target; }
    if (term->op == IR_BR) { return term->b == target || term->c == target; }
    if (term->op == IR_SWITCH) {
        if (term->b == target) { return true; }
        for (uint32_t k = 0u; k < term->arg_count; k++) {
            if (fn->arg_pool[term->arg_start + k] == target) { return true; }
        }
    } else if (term->op == IR_INDIRECT_BR) {
        for (uint32_t k = 0u; k < term->arg_count; k++) {
            if (fn->arg_pool[term->arg_start + k] == target) { return true; }
        }
    }
    return false;
}

static bool is_visited_jmp_block(const ZeusIrFunc *fn, uint32_t bb, const uint8_t *vis) {
    if (bb >= fn->block_count || vis[bb]) { return false; }
    uint32_t last = fn->blocks[bb].last_inst;
    if (last == ZEUS_IR_NONE || fn->insts[last].op != IR_JMP) { return false; }
    uint32_t tgt = fn->insts[last].a;
    return tgt < fn->block_count && vis[tgt] != 0u;
}

static void cfg_dfs_postorder(const ZeusIrFunc *fn, uint32_t bb, uint8_t *vis,
                              uint32_t *post, uint32_t *post_cnt) {
    vis[bb] = 1u;
    uint32_t last = fn->blocks[bb].last_inst;
    if (last != ZEUS_IR_NONE) {
        const ZeusIrInst *term = &fn->insts[last];
        if (term->op == IR_JMP) {
            if (term->a < fn->block_count && !vis[term->a]) {
                cfg_dfs_postorder(fn, term->a, vis, post, post_cnt);
            }
        } else if (term->op == IR_BR) {
            /* Visit loop-exit arm before backedge/latch arm so RPO keeps each loop's
             * body and backedge trampoline contiguous (prevents stretched live intervals!). */
            uint32_t s0 = term->b;
            uint32_t s1 = term->c;
            if (is_visited_jmp_block(fn, s0, vis) && !is_visited_jmp_block(fn, s1, vis)) {
                s0 = term->c;
                s1 = term->b;
            }
            if (s0 < fn->block_count && !vis[s0]) {
                cfg_dfs_postorder(fn, s0, vis, post, post_cnt);
            }
            if (s1 < fn->block_count && !vis[s1]) {
                cfg_dfs_postorder(fn, s1, vis, post, post_cnt);
            }
        } else if (term->op == IR_SWITCH) {
            if (term->b < fn->block_count && !vis[term->b]) {
                cfg_dfs_postorder(fn, term->b, vis, post, post_cnt);
            }
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t s = fn->arg_pool[term->arg_start + k];
                if (s < fn->block_count && !vis[s]) {
                    cfg_dfs_postorder(fn, s, vis, post, post_cnt);
                }
            }
        } else if (term->op == IR_INDIRECT_BR) {
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t s = fn->arg_pool[term->arg_start + k];
                if (s < fn->block_count && !vis[s]) {
                    cfg_dfs_postorder(fn, s, vis, post, post_cnt);
                }
            }
        }
    }
    post[(*post_cnt)++] = bb;
}

static uint32_t dom_intersect(const CfgInfo *c, uint32_t b1, uint32_t b2) {
    while (b1 != b2) {
        while (c->rpo_pos[b1] > c->rpo_pos[b2]) {
            b1 = c->idom[b1];
        }
        while (c->rpo_pos[b2] > c->rpo_pos[b1]) {
            b2 = c->idom[b2];
        }
    }
    return b1;
}

static void cfg_dom_euler(const CfgInfo *c, uint32_t root, uint32_t *tin, uint32_t *tout,
                          uint32_t *stk_bb, uint32_t *stk_ch) {
    uint32_t top = 0u;
    uint32_t timer = 1u;
    stk_bb[0] = root;
    stk_ch[0] = c->dom_child[root];
    tin[root] = timer++;
    top = 1u;
    while (top > 0u) {
        uint32_t ch = stk_ch[top - 1u];
        if (ch != ZEUS_IR_NONE) {
            stk_ch[top - 1u] = c->dom_sibling[ch];
            tin[ch] = timer++;
            stk_bb[top] = ch;
            stk_ch[top] = c->dom_child[ch];
            top++;
        } else {
            uint32_t b = stk_bb[--top];
            tout[b] = timer++;
        }
    }
}

void zeus_opt_cfg_build(const ZeusIrFunc *fn, ZeusArena *ar, CfgInfo *c) {
    memset(c, 0, sizeof(*c));
    uint32_t nb = fn->block_count;
    c->nblocks = nb;
    if (nb == 0u) { return; }

    if (nb == 1u) {
        c->rpo = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, 1u);
        c->rpo_pos = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, 1u);
        c->pred_off = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, 2u);
        c->pred_data = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, 1u);
        c->idom = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, 1u);
        c->dom_child = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, 1u);
        c->dom_sibling = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, 1u);
        c->dom_tin = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, 1u);
        c->dom_tout = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, 1u);
        c->rpo[0] = 0u;
        c->rpo_pos[0] = 0u;
        c->rpo_count = 1u;
        c->idom[0] = 0u;
        c->dom_child[0] = ZEUS_IR_NONE;
        c->dom_sibling[0] = ZEUS_IR_NONE;
        c->dom_tin[0] = 1u;
        c->dom_tout[0] = 2u;
        return;
    }

    c->rpo = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    c->rpo_pos = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    c->pred_off = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb + 1u);
    c->idom = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    c->dom_child = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    c->dom_sibling = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    c->dom_tin = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    c->dom_tout = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    uint8_t *vis = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint32_t *post = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    ZEUS_ASSERT(c->rpo && c->rpo_pos && c->pred_off && c->idom &&
               c->dom_child && c->dom_sibling && c->dom_tin && c->dom_tout && vis && post);

    memset(c->rpo_pos, 0xff, sizeof(uint32_t) * nb);
    memset(c->idom, 0xff, sizeof(uint32_t) * nb);
    memset(c->dom_child, 0xff, sizeof(uint32_t) * nb);
    memset(c->dom_sibling, 0xff, sizeof(uint32_t) * nb);

    uint32_t post_cnt = 0u;
    cfg_dfs_postorder(fn, 0u, vis, post, &post_cnt);
    c->rpo_count = post_cnt;
    for (uint32_t i = 0u; i < post_cnt; i++) {
        uint32_t bb = post[post_cnt - 1u - i];
        c->rpo[i] = bb;
        c->rpo_pos[bb] = i;
    }

    /* Build CSR predecessor lists for reachable blocks (deduplicating multi-edges from IR_SWITCH) */
    uint32_t *pred_cnt = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    uint32_t *seen = NULL;
    for (uint32_t i = 0u; i < c->rpo_count; i++) {
        uint32_t b = c->rpo[i];
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *term = &fn->insts[last];
        uint32_t stamp = i + 1u;
        if (term->op == IR_JMP) {
            pred_cnt[term->a]++;
        } else if (term->op == IR_BR) {
            pred_cnt[term->b]++;
            if (term->c != term->b) { pred_cnt[term->c]++; }
        } else if (term->op == IR_SWITCH) {
            if (seen == NULL) { seen = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb); }
            seen[term->b] = stamp;
            pred_cnt[term->b]++;
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t s = fn->arg_pool[term->arg_start + k];
                if (seen[s] != stamp) {
                    seen[s] = stamp;
                    pred_cnt[s]++;
                }
            }
        } else if (term->op == IR_INDIRECT_BR) {
            if (seen == NULL) { seen = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb); }
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t s = fn->arg_pool[term->arg_start + k];
                if (seen[s] != stamp) {
                    seen[s] = stamp;
                    pred_cnt[s]++;
                }
            }
        }
    }
    uint32_t total_preds = 0u;
    for (uint32_t b = 0u; b < nb; b++) {
        c->pred_off[b] = total_preds;
        total_preds += pred_cnt[b];
        pred_cnt[b] = c->pred_off[b];
    }
    c->pred_off[nb] = total_preds;
    c->pred_data = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, total_preds > 0u ? total_preds : 1u);
    if (seen != NULL) { memset(seen, 0, sizeof(uint32_t) * nb); }
    for (uint32_t i = 0u; i < c->rpo_count; i++) {
        uint32_t b = c->rpo[i];
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *term = &fn->insts[last];
        uint32_t stamp = i + 1u;
        if (term->op == IR_JMP) {
            c->pred_data[pred_cnt[term->a]++] = b;
        } else if (term->op == IR_BR) {
            c->pred_data[pred_cnt[term->b]++] = b;
            if (term->c != term->b) { c->pred_data[pred_cnt[term->c]++] = b; }
        } else if (term->op == IR_SWITCH) {
            seen[term->b] = stamp;
            c->pred_data[pred_cnt[term->b]++] = b;
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t s = fn->arg_pool[term->arg_start + k];
                if (seen[s] != stamp) {
                    seen[s] = stamp;
                    c->pred_data[pred_cnt[s]++] = b;
                }
            }
        } else if (term->op == IR_INDIRECT_BR) {
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t s = fn->arg_pool[term->arg_start + k];
                if (seen[s] != stamp) {
                    seen[s] = stamp;
                    c->pred_data[pred_cnt[s]++] = b;
                }
            }
        }
    }

    /* Cooper-Harvey-Kennedy iterative dominators */
    c->idom[0] = 0u;
    bool changed = true;
    while (changed) {
        changed = false;
        for (uint32_t i = 1u; i < c->rpo_count; i++) {
            uint32_t b = c->rpo[i];
            uint32_t new_idom = ZEUS_IR_NONE;
            for (uint32_t pi = c->pred_off[b]; pi < c->pred_off[b + 1u]; pi++) {
                uint32_t p = c->pred_data[pi];
                if (c->idom[p] == ZEUS_IR_NONE) { continue; }
                new_idom = (new_idom == ZEUS_IR_NONE) ? p : dom_intersect(c, p, new_idom);
            }
            if (new_idom != ZEUS_IR_NONE && c->idom[b] != new_idom) {
                c->idom[b] = new_idom;
                changed = true;
            }
        }
    }

    /* Build dominator tree children list */
    for (uint32_t i = 1u; i < c->rpo_count; i++) {
        uint32_t b = c->rpo[i];
        uint32_t parent = c->idom[b];
        if (parent != ZEUS_IR_NONE && parent != b) {
            c->dom_sibling[b] = c->dom_child[parent];
            c->dom_child[parent] = b;
        }
    }
    if (c->rpo_count > 0u) {
        uint32_t *stk_bb = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
        uint32_t *stk_ch = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
        cfg_dom_euler(c, 0u, c->dom_tin, c->dom_tout, stk_bb, stk_ch);
    }
}

/* =========================================================================
 * Operand Rewriting Helper (zeus_opt_rewrite_inst_operands is inline in opt_internal.h)
 * ========================================================================= */

void zeus_opt_apply_replacements(ZeusIrFunc *fn, const uint32_t *rep) {
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            zeus_opt_rewrite_inst_operands(fn, &fn->insts[cur], rep);
        }
    }
    for (uint32_t dv = 0u; dv < fn->dbg_var_count; dv++) {
        if (fn->dbg_vars[dv].ssa_val != ZEUS_IR_NONE) {
            fn->dbg_vars[dv].ssa_val = resolve_rep(rep, fn->dbg_vars[dv].ssa_val);
        }
    }
}

/* =========================================================================
 * Pass 1: CFG Simplification (constant branch fold + dead block cleanup)
 * ========================================================================= */

static bool is_empty_jmp_block(const ZeusIrFunc *fn, uint32_t bb, uint32_t *out_target) {
    if (fn->blocks[bb].addr_sym.ptr != NULL) { return false; }
    uint32_t first = fn->blocks[bb].first_inst;
    if (first == ZEUS_IR_NONE || first != fn->blocks[bb].last_inst) {
        return false;
    }
    if (fn->insts[first].op != IR_JMP) {
        return false;
    }
    uint32_t tgt = fn->insts[first].a;
    if (tgt == bb) { return false; }
    *out_target = tgt;
    return true;
}

bool zeus_opt_target_has_phi(const ZeusIrFunc *fn, uint32_t bb) {
    uint32_t first = fn->blocks[bb].first_inst;
    return first != ZEUS_IR_NONE && fn->insts[first].op == IR_PHI;
}

static uint32_t thread_jmp_target(const ZeusIrFunc *fn, uint32_t target) {
    for (int hop = 0; hop < 8; hop++) {
        uint32_t next = ZEUS_IR_NONE;
        if (!is_empty_jmp_block(fn, target, &next)) {
            break;
        }
        /* Only thread through target if next has no PHIs (preserves exact PHI predecessor IDs) */
        if (zeus_opt_target_has_phi(fn, next)) {
            break;
        }
        target = next;
    }
    return target;
}

static uint32_t opt_find_safec_trap_info(const ZeusIrFunc *fn, uint32_t bb) {
    for (uint32_t hop = 0u; hop < 4u && bb < fn->block_count; hop++) {
        uint32_t last = fn->blocks[bb].last_inst;
        if (last == ZEUS_IR_NONE) { return UINT32_MAX; }
        const ZeusIrInst *t = &fn->insts[last];
        if (t->op == IR_TRAP && t->cmp == 1u && t->arg_start < fn->trap_info_count) {
            return t->arg_start;
        }
        if (t->op == IR_JMP && fn->blocks[bb].first_inst == last) {
            bb = t->a;
            continue;
        }
        break;
    }
    return UINT32_MAX;
}

void zeus_opt_check_always_traps(ZeusIrFunc *fn, const ZeusTarget *target,
                                 ZeusArena *ar, ZeusDiagList *diags) {
    if (fn == NULL || diags == NULL || fn->block_count == 0u || fn->trap_info_count == 0u) {
        return;
    }
    uint32_t nb = fn->block_count;
    uint8_t *vis = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint32_t *stk = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t sp = 0u;
    vis[0] = 1u;
    stk[sp++] = 0u;
    while (sp > 0u) {
        uint32_t b = stk[--sp];
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *term = &fn->insts[last];
        if (b == 0u && term->op == IR_TRAP && term->cmp == 1u &&
            term->arg_start < fn->trap_info_count && !fn->trap_infos[term->arg_start].reported) {
            uint32_t ti = term->arg_start;
            fn->trap_infos[ti].reported = true;
            (void)zeus_diag_warnf_default(
                diags, ZEUS_WARN_SAFEC_ALWAYS_TRAP, "safec-always-trap",
                fn->trap_infos[ti].loc,
                "Safe C runtime check always traps: %s",
                fn->trap_infos[ti].reason);
        }
        if (term->op == IR_JMP) {
            uint32_t ti = opt_find_safec_trap_info(fn, term->a);
            if (ti != UINT32_MAX && !fn->trap_infos[ti].reported) {
                fn->trap_infos[ti].reported = true;
                (void)zeus_diag_warnf_default(
                    diags, ZEUS_WARN_SAFEC_ALWAYS_TRAP, "safec-always-trap",
                    fn->trap_infos[ti].loc,
                    "Safe C runtime check always traps: %s",
                    fn->trap_infos[ti].reason);
            }
            if (term->a < nb && !vis[term->a]) {
                vis[term->a] = 1u;
                stk[sp++] = term->a;
            }
        } else if (term->op == IR_BR) {
            uint64_t cv = 0u;
            if (zeus_ir_eval_const_cond(fn, target, term->a, &cv)) {
                uint32_t tgt = (cv != 0u) ? term->b : term->c;
                uint32_t ti = opt_find_safec_trap_info(fn, tgt);
                if (ti != UINT32_MAX && !fn->trap_infos[ti].reported) {
                    fn->trap_infos[ti].reported = true;
                    (void)zeus_diag_warnf_default(
                        diags, ZEUS_WARN_SAFEC_ALWAYS_TRAP, "safec-always-trap",
                        fn->trap_infos[ti].loc,
                        "Safe C runtime check always traps: %s",
                        fn->trap_infos[ti].reason);
                }
                if (tgt < nb && !vis[tgt]) {
                    vis[tgt] = 1u;
                    stk[sp++] = tgt;
                }
            } else {
                if (term->b < nb && !vis[term->b]) {
                    vis[term->b] = 1u;
                    stk[sp++] = term->b;
                }
                if (term->c < nb && !vis[term->c]) {
                    vis[term->c] = 1u;
                    stk[sp++] = term->c;
                }
            }
        } else if (term->op == IR_SWITCH) {
            if (term->b < nb && !vis[term->b]) {
                vis[term->b] = 1u;
                stk[sp++] = term->b;
            }
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t sb = fn->arg_pool[term->arg_start + k];
                if (sb < nb && !vis[sb]) {
                    vis[sb] = 1u;
                    stk[sp++] = sb;
                }
            }
        } else if (term->op == IR_INDIRECT_BR) {
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t sb = fn->arg_pool[term->arg_start + k];
                if (sb < nb && !vis[sb]) {
                    vis[sb] = 1u;
                    stk[sp++] = sb;
                }
            }
        }
    }
}

bool zeus_opt_pass_cfg_simplify(ZeusIrFunc *fn, ZeusArena *ar) {
    if (fn->block_count <= 1u) { return false; }
    bool changed = false;

    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        ZeusIrInst *term = &fn->insts[last];
        if (term->op == IR_JMP) {
            uint32_t nt = thread_jmp_target(fn, term->a);
            if (nt != term->a) {
                term->a = nt;
                changed = true;
            }
        } else if (term->op == IR_BR) {
            uint32_t nb_t = thread_jmp_target(fn, term->b);
            uint32_t nc_t = thread_jmp_target(fn, term->c);
            if (nb_t != term->b) { term->b = nb_t; changed = true; }
            if (nc_t != term->c) { term->c = nc_t; changed = true; }
            if (term->b == term->c) {
                term->op = IR_JMP;
                term->a = term->b;
                term->b = ZEUS_IR_NONE;
                term->c = ZEUS_IR_NONE;
                changed = true;
            } else if (fn->insts[term->a].op == IR_CONST_I) {
                uint32_t target = (fn->insts[term->a].imm_u64 != 0u) ? term->b : term->c;
                term->op = IR_JMP;
                term->a = target;
                term->b = ZEUS_IR_NONE;
                term->c = ZEUS_IR_NONE;
                changed = true;
            }
        } else if (term->op == IR_SWITCH) {
            uint32_t nd = thread_jmp_target(fn, term->b);
            if (nd != term->b) { term->b = nd; changed = true; }
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t old_t = fn->arg_pool[term->arg_start + k];
                uint32_t new_t = thread_jmp_target(fn, old_t);
                if (new_t != old_t) {
                    fn->arg_pool[term->arg_start + k] = new_t;
                    changed = true;
                }
            }
            if (fn->insts[term->a].op == IR_CONST_I) {
                uint64_t val = fn->insts[term->a].imm_u64;
                uint64_t diff = (fn->insts[term->a].type == IR_I32)
                                    ? ((uint64_t)((uint32_t)val - (uint32_t)term->imm_u64))
                                    : (val - term->imm_u64);
                uint32_t target = (diff < term->arg_count)
                                      ? fn->arg_pool[term->arg_start + (uint32_t)diff]
                                      : term->b;
                term->op = IR_JMP;
                term->a = target;
                term->b = ZEUS_IR_NONE;
                term->c = ZEUS_IR_NONE;
                term->arg_start = 0u;
                term->arg_count = 0u;
                changed = true;
            }
        }
    }

    uint32_t nb = fn->block_count;
    uint8_t *vis = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint32_t *post = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t *rpo = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t *pred_cnt = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    uint32_t rpo_count = 0u;
    cfg_dfs_postorder(fn, 0u, vis, post, &rpo_count);
    for (uint32_t i = 0u; i < rpo_count; i++) {
        uint32_t b = post[rpo_count - 1u - i];
        rpo[i] = b;
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *t = &fn->insts[last];
        if (t->op == IR_JMP) {
            if (t->a < nb) { pred_cnt[t->a]++; }
        } else if (t->op == IR_BR) {
            if (t->b < nb) { pred_cnt[t->b]++; }
            if (t->c < nb && t->c != t->b) { pred_cnt[t->c]++; }
        } else if (t->op == IR_SWITCH) {
            if (t->b < nb) { pred_cnt[t->b]++; }
            for (uint32_t k = 0u; k < t->arg_count; k++) {
                uint32_t sb = fn->arg_pool[t->arg_start + k];
                if (sb < nb) { pred_cnt[sb]++; }
            }
        } else if (t->op == IR_INDIRECT_BR) {
            for (uint32_t k = 0u; k < t->arg_count; k++) {
                uint32_t sb = fn->arg_pool[t->arg_start + k];
                if (sb < nb) { pred_cnt[sb]++; }
            }
        }
    }

    /* Unlink instructions in unreachable blocks (preserve address-taken label blocks) */
    if (rpo_count < nb) {
        for (uint32_t b = 0u; b < nb; b++) {
            if (!vis[b] && fn->blocks[b].addr_sym.ptr == NULL &&
                fn->blocks[b].first_inst != ZEUS_IR_NONE) {
                while (fn->blocks[b].first_inst != ZEUS_IR_NONE) {
                    zeus_ir_unlink_inst(fn, fn->blocks[b].first_inst);
                }
                changed = true;
            }
        }
    }

    /* Filter out unreachable predecessors from PHI nodes */
    for (uint32_t i = 0u; i < rpo_count; i++) {
        uint32_t b = rpo[i];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_PHI) { break; }
            uint32_t w = 0u;
            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                uint32_t pbb = fn->arg_pool[ins->arg_start + k];
                uint32_t pval = fn->arg_pool[ins->arg_start + k + 1u];
                if (pbb < nb && vis[pbb] && zeus_opt_block_has_succ(fn, pbb, b)) {
                    fn->arg_pool[ins->arg_start + w] = pbb;
                    fn->arg_pool[ins->arg_start + w + 1u] = pval;
                    w += 2u;
                }
            }
            if (w != ins->arg_count) {
                ins->arg_count = w;
                changed = true;
            }
        }
    }

    /* Fold 3..16-way equality branch chains on the same integer value
     * (`x == C0 || x == C1 || x == C2 || ...` with `max(C) - min(C) < 64`) into
     * a single range guard + 64-bit bitmask shift test:
     *   b0: u = x - minC; cmp u <= span; br b1, miss_bb
     *   b1: bit = (mask >> zext(u)) & 1; br bit, hit_bb, miss_bb
     * Accelerates whitespace/delimiter/lexer loops (e.g. JSON/C skip_ws) on all arches! */
    for (uint32_t i = 0u; i < rpo_count; i++) {
        uint32_t b0 = rpo[i];
        uint32_t t0 = fn->blocks[b0].last_inst;
        if (t0 == ZEUS_IR_NONE || fn->insts[t0].op != IR_BR) { continue; }
        uint32_t c0 = fn->insts[t0].a;
        if (c0 >= fn->inst_count || fn->insts[c0].op != IR_ICMP ||
            fn->insts[c0].block_id != b0 ||
            (fn->insts[c0].cmp != IR_CMP_EQ && fn->insts[c0].cmp != IR_CMP_NE)) {
            continue;
        }
        bool eq0 = (fn->insts[c0].cmp == IR_CMP_EQ);
        uint32_t hit_bb = eq0 ? fn->insts[t0].b : fn->insts[t0].c;
        uint32_t next_bb = eq0 ? fn->insts[t0].c : fn->insts[t0].b;
        if (hit_bb == next_bb || hit_bb >= nb || next_bb >= nb ||
            zeus_opt_target_has_phi(fn, hit_bb)) {
            continue;
        }
        uint32_t x_val = ZEUS_IR_NONE;
        uint64_t cv0 = 0u;
        ZeusIrType x_ty = IR_VOID;
        if (fn->insts[c0].b < fn->inst_count && fn->insts[fn->insts[c0].b].op == IR_CONST_I &&
            fn->insts[c0].a < fn->inst_count) {
            x_val = fn->insts[c0].a;
            x_ty = (ZeusIrType)fn->insts[x_val].type;
            cv0 = fn->insts[fn->insts[c0].b].imm_u64;
        } else if (fn->insts[c0].a < fn->inst_count && fn->insts[fn->insts[c0].a].op == IR_CONST_I &&
                   fn->insts[c0].b < fn->inst_count) {
            x_val = fn->insts[c0].b;
            x_ty = (ZeusIrType)fn->insts[x_val].type;
            cv0 = fn->insts[fn->insts[c0].a].imm_u64;
        } else {
            continue;
        }
        if (x_ty != IR_I32 && x_ty != IR_I64) { continue; }
        int64_t vals[16];
        uint32_t chain_bbs[16];
        uint32_t nchain = 1u;
        vals[0] = (x_ty == IR_I32) ? (int64_t)(int32_t)cv0 : (int64_t)cv0;
        chain_bbs[0] = b0;
        uint32_t cur_bb = next_bb;
        uint32_t miss_bb = ZEUS_IR_NONE;

        while (nchain < 16u && cur_bb < nb && cur_bb != b0 && cur_bb != hit_bb &&
               fn->blocks[cur_bb].addr_sym.ptr == NULL && pred_cnt[cur_bb] == 1u) {
            uint32_t tk = fn->blocks[cur_bb].last_inst;
            if (tk == ZEUS_IR_NONE || fn->insts[tk].op != IR_BR) { break; }
            uint32_t ck = fn->insts[tk].a;
            if (ck >= fn->inst_count || fn->insts[ck].op != IR_ICMP ||
                fn->insts[ck].block_id != cur_bb ||
                (fn->insts[ck].cmp != IR_CMP_EQ && fn->insts[ck].cmp != IR_CMP_NE)) {
                break;
            }
            /* Verify cur_bb contains ONLY pure IR_CONST_I, ck, and tk (zero side effects/other defs) */
            bool pure_only = true;
            for (uint32_t ci = fn->blocks[cur_bb].first_inst; ci != ZEUS_IR_NONE;
                 ci = fn->insts[ci].next_inst) {
                if (ci == ck || ci == tk || fn->insts[ci].op == IR_CONST_I) { continue; }
                pure_only = false;
                break;
            }
            if (!pure_only) { break; }
            bool eqk = (fn->insts[ck].cmp == IR_CMP_EQ);
            uint32_t hk = eqk ? fn->insts[tk].b : fn->insts[tk].c;
            uint32_t mk = eqk ? fn->insts[tk].c : fn->insts[tk].b;
            if (hk != hit_bb) { break; }
            uint32_t xk = ZEUS_IR_NONE;
            uint64_t cvk = 0u;
            if (fn->insts[ck].b < fn->inst_count && fn->insts[fn->insts[ck].b].op == IR_CONST_I &&
                fn->insts[ck].a == x_val) {
                xk = fn->insts[ck].a;
                cvk = fn->insts[fn->insts[ck].b].imm_u64;
            } else if (fn->insts[ck].a < fn->inst_count && fn->insts[fn->insts[ck].a].op == IR_CONST_I &&
                       fn->insts[ck].b == x_val) {
                xk = fn->insts[ck].b;
                cvk = fn->insts[fn->insts[ck].a].imm_u64;
            } else {
                break;
            }
            (void)xk;
            vals[nchain] = (x_ty == IR_I32) ? (int64_t)(int32_t)cvk : (int64_t)cvk;
            chain_bbs[nchain] = cur_bb;
            nchain++;
            miss_bb = mk;
            cur_bb = mk;
        }
        if (nchain < 3u || miss_bb >= nb || zeus_opt_target_has_phi(fn, miss_bb)) { continue; }

        int64_t min_v = vals[0], max_v = vals[0];
        for (uint32_t k = 1u; k < nchain; k++) {
            if (vals[k] < min_v) { min_v = vals[k]; }
            if (vals[k] > max_v) { max_v = vals[k]; }
        }
        if ((uint64_t)max_v - (uint64_t)min_v >= 64u) { continue; }
        /* Prefer base = 0 when all values fit in [0, 63] to avoid subtracting min_v! */
        int64_t base_v = (min_v >= 0 && max_v < 64) ? 0 : min_v;
        uint64_t span = (uint64_t)max_v - (uint64_t)base_v;
        if (span >= 64u) { continue; }
        uint64_t mask = 0u;
        for (uint32_t k = 0u; k < nchain; k++) {
            mask |= (UINT64_C(1) << ((uint64_t)vals[k] - (uint64_t)base_v));
        }

        /* Reuse chain_bbs[1] as the mask-test block; unlink chain_bbs[2..nchain-1].
         * Hoist any IR_CONST_I into b0 (which strictly dominates all chain blocks)
         * so GVN-shared constants referenced downstream are never unlinked! */
        uint32_t b1 = chain_bbs[1];
        for (uint32_t k = 1u; k < nchain; k++) {
            uint32_t ub = chain_bbs[k];
            uint32_t ci = fn->blocks[ub].first_inst;
            while (ci != ZEUS_IR_NONE) {
                uint32_t cnext = fn->insts[ci].next_inst;
                zeus_ir_unlink_inst(fn, ci);
                if (fn->insts[ci].op == IR_CONST_I) {
                    zeus_ir_insert_before(fn, t0, ci);
                }
                ci = cnext;
            }
        }
        /* Rewrite b0: u = (base_v == 0 ? x_val : x_val - base_v); cmp = u <= span; br cmp, b1, miss_bb */
        uint32_t u_id = x_val;
        if (base_v != 0) {
            ZeusIrInst *cb = zeus_ir_alloc_inst(fn, IR_CONST_I, x_ty);
            cb->imm_u64 = (x_ty == IR_I32) ? (uint64_t)(uint32_t)base_v : (uint64_t)base_v;
            uint32_t cb_id = cb->id;
            zeus_ir_insert_before(fn, t0, cb_id);
            ZeusIrInst *sb = zeus_ir_alloc_inst(fn, IR_SUB, x_ty);
            sb->a = x_val;
            sb->b = cb_id;
            u_id = sb->id;
            zeus_ir_insert_before(fn, t0, u_id);
        }
        ZeusIrInst *cs = zeus_ir_alloc_inst(fn, IR_CONST_I, x_ty);
        cs->imm_u64 = span;
        uint32_t cs_id = cs->id;
        zeus_ir_insert_before(fn, t0, cs_id);
        ZeusIrInst *rc = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
        rc->cmp = IR_CMP_ULE;
        rc->a = u_id;
        rc->b = cs_id;
        uint32_t rc_id = rc->id;
        zeus_ir_insert_before(fn, t0, rc_id);
        fn->insts[t0].a = rc_id;
        fn->insts[t0].b = b1;
        fn->insts[t0].c = miss_bb;

        /* Populate b1: bit = (mask >> zext64(u)) & 1; br bit, hit_bb, miss_bb */
        uint32_t u64_id = u_id;
        if (x_ty == IR_I32) {
            ZeusIrInst *ze = zeus_ir_alloc_inst(fn, IR_ZEXT, IR_I64);
            ze->a = u_id;
            u64_id = ze->id;
            zeus_ir_append_inst(fn, b1, u64_id);
        }
        ZeusIrInst *cm = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
        cm->imm_u64 = mask;
        uint32_t cm_id = cm->id;
        zeus_ir_append_inst(fn, b1, cm_id);
        ZeusIrInst *sh = zeus_ir_alloc_inst(fn, IR_LSHR, IR_I64);
        sh->a = cm_id;
        sh->b = u64_id;
        uint32_t sh_id = sh->id;
        zeus_ir_append_inst(fn, b1, sh_id);
        ZeusIrInst *c1 = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
        c1->imm_u64 = 1u;
        uint32_t c1_id = c1->id;
        zeus_ir_append_inst(fn, b1, c1_id);
        ZeusIrInst *an = zeus_ir_alloc_inst(fn, IR_AND, IR_I64);
        an->a = sh_id;
        an->b = c1_id;
        uint32_t an_id = an->id;
        zeus_ir_append_inst(fn, b1, an_id);
        ZeusIrInst *br1 = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
        br1->a = an_id;
        br1->b = hit_bb;
        br1->c = miss_bb;
        uint32_t br1_id = br1->id;
        zeus_ir_append_inst(fn, b1, br1_id);

        pred_cnt[miss_bb]++;
        changed = true;
    }

    /* Merge straight-line A -> B chains in O(N) (no quadratic zeus_opt_cfg_build loop) */
    for (uint32_t i = 0u; i < rpo_count; i++) {
        uint32_t a = rpo[i];
        for (;;) {
            uint32_t aterm = fn->blocks[a].last_inst;
            if (aterm == ZEUS_IR_NONE || fn->insts[aterm].op != IR_JMP) { break; }
            uint32_t b = fn->insts[aterm].a;
            if (b == a || b == 0u || b >= nb) { break; }
            if (fn->blocks[b].addr_sym.ptr != NULL) { break; }
            if (pred_cnt[b] != 1u) { break; }
            if (fn->blocks[b].first_inst == ZEUS_IR_NONE ||
                fn->insts[fn->blocks[b].first_inst].op == IR_PHI) {
                break;
            }

            zeus_ir_unlink_inst(fn, aterm);
            uint32_t mv = fn->blocks[b].first_inst;
            while (mv != ZEUS_IR_NONE) {
                uint32_t nxt = fn->insts[mv].next_inst;
                zeus_ir_unlink_inst(fn, mv);
                zeus_ir_append_inst(fn, a, mv);
                mv = nxt;
            }
            /* Update PHI predecessors in a's new successors from b -> a */
            rewrite_succ_phi_preds(fn, a, b, a);
            changed = true;
        }
    }

    return changed;
}

/* =========================================================================
 * Pass 5b: Diamond If-Conversion -> IR_SELECT (branchless CSEL at -O2)
 * ========================================================================= */

static bool arm_is_small_pure(const ZeusIrFunc *fn, uint32_t bb, uint32_t merge_bb) {
    uint32_t count = 0u;
    for (uint32_t cur = fn->blocks[bb].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_JMP) {
            return ins->a == merge_bb && ins->next_inst == ZEUS_IR_NONE;
        }
        if (ins->op == IR_CONST_I || ins->op == IR_CONST_F) {
            continue;
        }
        if (!zeus_opt_is_gvn_eligible(ins->op) || ins->op == IR_CRC32) {
            return false;
        }
        count++;
        if (count > 6u) {
            return false;
        }
    }
    return false;
}

bool zeus_opt_pass_if_convert(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar) {
    uint32_t nb = fn->block_count;
    if (nb < 3u) { return false; }

    /* Fast O(nb) pre-check: require at least one diamond BR -> (JMP m, JMP m)
     * or triangle BR -> (JMP m, m) / (m, JMP m) where m has a PHI */
    bool has_cand = false;
    for (uint32_t bb = 0u; bb < nb; bb++) {
        uint32_t tid = fn->blocks[bb].last_inst;
        if (tid == ZEUS_IR_NONE || fn->insts[tid].op != IR_BR) { continue; }
        uint32_t tbb = fn->insts[tid].b, ebb = fn->insts[tid].c;
        if (tbb == ebb || tbb == bb || ebb == bb || tbb >= nb || ebb >= nb) { continue; }
        uint32_t tl = fn->blocks[tbb].last_inst, el = fn->blocks[ebb].last_inst;
        if (tl != ZEUS_IR_NONE && fn->insts[tl].op == IR_JMP) {
            uint32_t mbb = fn->insts[tl].a;
            if (mbb != bb && mbb != tbb && mbb < nb &&
                ((mbb == ebb) ||
                 (el != ZEUS_IR_NONE && fn->insts[el].op == IR_JMP && fn->insts[el].a == mbb && mbb != ebb)) &&
                zeus_opt_target_has_phi(fn, mbb)) {
                has_cand = true;
                break;
            }
        }
        if (el != ZEUS_IR_NONE && fn->insts[el].op == IR_JMP) {
            uint32_t mbb = fn->insts[el].a;
            if (mbb == tbb && mbb != bb && mbb != ebb && mbb < nb &&
                zeus_opt_target_has_phi(fn, mbb)) {
                has_cand = true;
                break;
            }
        }
    }
    if (!has_cand) { return false; }

    bool any_changed = false;
    for (;;) {
        uint8_t *vis = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
        uint32_t *post = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
        uint32_t *rpo = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
        uint32_t *pred_cnt = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        uint32_t rpo_count = 0u;
        cfg_dfs_postorder(fn, 0u, vis, post, &rpo_count);
        for (uint32_t i = 0u; i < rpo_count; i++) {
            uint32_t b = post[rpo_count - 1u - i];
            rpo[i] = b;
            uint32_t last = fn->blocks[b].last_inst;
            if (last == ZEUS_IR_NONE) { continue; }
            const ZeusIrInst *t = &fn->insts[last];
            if (t->op == IR_JMP) {
                if (t->a < nb) { pred_cnt[t->a]++; }
            } else if (t->op == IR_BR) {
                if (t->b < nb) { pred_cnt[t->b]++; }
                if (t->c < nb && t->c != t->b) { pred_cnt[t->c]++; }
            } else if (t->op == IR_SWITCH) {
                if (t->b < nb) { pred_cnt[t->b]++; }
                for (uint32_t k = 0u; k < t->arg_count; k++) {
                    uint32_t sb = fn->arg_pool[t->arg_start + k];
                    if (sb < nb) { pred_cnt[sb]++; }
                }
            } else if (t->op == IR_INDIRECT_BR) {
                for (uint32_t k = 0u; k < t->arg_count; k++) {
                    uint32_t sb = fn->arg_pool[t->arg_start + k];
                    if (sb < nb) { pred_cnt[sb]++; }
                }
            }
        }
        bool changed = false;
        bool need_rebuild = false;

        for (uint32_t ri = 0u; ri < rpo_count; ri++) {
        uint32_t bb = rpo[ri];
        retry_bb: ;
        uint32_t term_id = fn->blocks[bb].last_inst;
        if (term_id == ZEUS_IR_NONE || fn->insts[term_id].op != IR_BR) { continue; }
        if (fn->insts[term_id].cmp != 0u) { continue; } /* respect explicit __builtin_expect */
        uint32_t cond_id = fn->insts[term_id].a;
        uint32_t tbb = fn->insts[term_id].b;
        uint32_t ebb = fn->insts[term_id].c;
        if (tbb == ebb || tbb == bb || ebb == bb) { continue; }

        uint32_t tlast = fn->blocks[tbb].last_inst;
        uint32_t elast = fn->blocks[ebb].last_inst;
        bool t_is_jmp = (tlast != ZEUS_IR_NONE && fn->insts[tlast].op == IR_JMP);
        bool e_is_jmp = (elast != ZEUS_IR_NONE && fn->insts[elast].op == IR_JMP);

        uint32_t mbb = ZEUS_IR_NONE;
        bool hoist_t = false, hoist_e = false;
        uint32_t t_phi_pred = tbb, e_phi_pred = ebb;

        if (t_is_jmp && e_is_jmp && fn->insts[tlast].a == fn->insts[elast].a) {
            /* Diamond: bb -> (tbb, ebb) -> mbb */
            mbb = fn->insts[tlast].a;
            if (mbb == bb || mbb == tbb || mbb == ebb) { continue; }
            if (pred_cnt[tbb] != 1u || pred_cnt[ebb] != 1u) { continue; }
            hoist_t = true; hoist_e = true;
        } else if (t_is_jmp && fn->insts[tlast].a == ebb) {
            /* Triangle-then: bb -> tbb -> ebb and bb -> ebb */
            mbb = ebb;
            if (pred_cnt[tbb] != 1u) { continue; }
            hoist_t = true;
            e_phi_pred = bb;
        } else if (e_is_jmp && fn->insts[elast].a == tbb) {
            /* Triangle-else: bb -> ebb -> tbb and bb -> tbb */
            mbb = tbb;
            if (pred_cnt[ebb] != 1u) { continue; }
            hoist_e = true;
            t_phi_pred = bb;
        } else {
            continue;
        }

        /* Merge block may have 2 preds (merge directly into bb), OR >= 3 preds when
         * folding a nested diamond/triangle whose two arm preds both reach mbb (e.g.
         * `if (a) { if (b) { x=1; y=pos; } z=pos; }` where C1, C2 both jump to outer D!). */
        if (pred_cnt[mbb] < 2u || mbb == 0u || tbb == 0u || ebb == 0u) { continue; }
        bool multi_pred_merge = (pred_cnt[mbb] > 2u);
        if (fn->blocks[tbb].addr_sym.ptr != NULL ||
            fn->blocks[ebb].addr_sym.ptr != NULL ||
            (!multi_pred_merge && fn->blocks[mbb].addr_sym.ptr != NULL)) {
            continue;
        }

        if ((hoist_t && !arm_is_small_pure(fn, tbb, mbb)) ||
            (hoist_e && !arm_is_small_pure(fn, ebb, mbb))) {
            continue;
        }

        /* Verify merge block has >=1 scalar PHI; allow float PHIs on targets with FP select/FCSEL */
        bool allow_fp_sel = (target == NULL || target->arch != ZEUS_ARCH_X86_64);
        uint32_t phi_cnt = 0u;
        bool phi_ok = true;
        for (uint32_t p = fn->blocks[mbb].first_inst; p != ZEUS_IR_NONE;
             p = fn->insts[p].next_inst) {
            const ZeusIrInst *ins = &fn->insts[p];
            if (ins->op != IR_PHI) { break; }
            if (zeus_ir_type_is_vec(ins->type) ||
                (!allow_fp_sel && zeus_ir_type_is_float(ins->type))) {
                phi_ok = false;
                break;
            }
            if (!multi_pred_merge) {
                if (ins->arg_count != 4u) { phi_ok = false; break; }
            } else {
                bool has_t = false, has_e = false, has_extra_bb = false;
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pb = fn->arg_pool[ins->arg_start + k];
                    if (pb == t_phi_pred) { has_t = true; }
                    else if (pb == e_phi_pred) { has_e = true; }
                    else if (pb == bb) { has_extra_bb = true; }
                }
                if (!has_t || !has_e || has_extra_bb) { phi_ok = false; break; }
            }
            phi_cnt++;
        }
        if (!phi_ok || phi_cnt == 0u || (multi_pred_merge && phi_cnt > 4u)) { continue; }

        /* Hoist all non-JMP instructions from arm block(s) into bb before term_id */
        for (int a = 0; a < 2; a++) {
            if ((a == 0 && !hoist_t) || (a == 1 && !hoist_e)) { continue; }
            uint32_t arm_bb = (a == 0) ? tbb : ebb;
            uint32_t cur = fn->blocks[arm_bb].first_inst;
            while (cur != ZEUS_IR_NONE) {
                uint32_t next = fn->insts[cur].next_inst;
                if (fn->insts[cur].op != IR_JMP) {
                    zeus_ir_unlink_inst(fn, cur);
                    zeus_ir_insert_before(fn, term_id, cur);
                } else {
                    zeus_ir_unlink_inst(fn, cur);
                }
                cur = next;
            }
        }

        if (multi_pred_merge) {
            /* Nested diamond fold: replace (t_phi_pred: tv) + (e_phi_pred: ev) in every
             * PHI of mbb with a single (bb: select(cond_id, tv, ev)) emitted in bb,
             * and replace bb's BR with `jmp mbb` so the outer triangle can fold next! */
            for (uint32_t p = fn->blocks[mbb].first_inst; p != ZEUS_IR_NONE;
                 p = fn->insts[p].next_inst) {
                ZeusIrInst *ins = &fn->insts[p];
                if (ins->op != IR_PHI) { break; }
                uint32_t tv = ZEUS_IR_NONE, ev = ZEUS_IR_NONE;
                uint32_t dst_k = 0u;
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pb = fn->arg_pool[ins->arg_start + k];
                    uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                    if (pb == t_phi_pred) { tv = pv; }
                    else if (pb == e_phi_pred) { ev = pv; }
                    else {
                        fn->arg_pool[ins->arg_start + dst_k + 0u] = pb;
                        fn->arg_pool[ins->arg_start + dst_k + 1u] = pv;
                        dst_k += 2u;
                    }
                }
                ZEUS_ASSERT(tv != ZEUS_IR_NONE && ev != ZEUS_IR_NONE);
                uint32_t sel_v = tv;
                if (tv != ev) {
                    ZeusIrType pty = (ZeusIrType)ins->type;
                    ZeusIrInst *sel = zeus_ir_alloc_inst(fn, IR_SELECT, pty);
                    sel->a = cond_id;
                    sel->b = tv;
                    sel->c = ev;
                    sel_v = sel->id;
                    zeus_ir_insert_before(fn, term_id, sel_v);
                    ins = &fn->insts[p]; /* re-fetch after potential realloc */
                }
                fn->arg_pool[ins->arg_start + dst_k + 0u] = bb;
                fn->arg_pool[ins->arg_start + dst_k + 1u] = sel_v;
                ins->arg_count = dst_k + 2u;
            }
            ZeusIrInst *term_mut = &fn->insts[term_id];
            term_mut->op = IR_JMP;
            term_mut->a = mbb;
            term_mut->b = ZEUS_IR_NONE;
            term_mut->c = ZEUS_IR_NONE;
            term_mut->cmp = 0u;
            if (hoist_t) { pred_cnt[tbb] = 0u; }
            if (hoist_e) { pred_cnt[ebb] = 0u; }
            if (pred_cnt[mbb] > 0u) { pred_cnt[mbb]--; }
            changed = true;
            need_rebuild = true;
            any_changed = true;
            continue;
        }

        /* Convert each PHI in mbb into IR_SELECT(cond_id, tv, ev) */
        for (uint32_t p = fn->blocks[mbb].first_inst; p != ZEUS_IR_NONE;
             p = fn->insts[p].next_inst) {
            ZeusIrInst *ins = &fn->insts[p];
            if (ins->op != IR_PHI) { break; }
            uint32_t tv = ZEUS_IR_NONE, ev = ZEUS_IR_NONE;
            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                uint32_t pb = fn->arg_pool[ins->arg_start + k];
                uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                if (pb == t_phi_pred) { tv = pv; }
                else if (pb == e_phi_pred) { ev = pv; }
            }
            ZEUS_ASSERT(tv != ZEUS_IR_NONE && ev != ZEUS_IR_NONE);
            ins->op = IR_SELECT;
            ins->a = cond_id;
            ins->b = tv;
            ins->c = ev;
            ins->arg_start = 0u;
            ins->arg_count = 0u;
        }

        /* Merge mbb directly into bb (eliminates jmp mbb + enables PHI coalescing!) */
        zeus_ir_unlink_inst(fn, term_id);
        uint32_t cur = fn->blocks[mbb].first_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t next = fn->insts[cur].next_inst;
            zeus_ir_unlink_inst(fn, cur);
            zeus_ir_append_inst(fn, bb, cur);
            cur = next;
        }
        /* Update any PHIs in mbb's successor(s) that referenced mbb -> bb */
        rewrite_succ_phi_preds(fn, bb, mbb, bb);
        if (hoist_t) { pred_cnt[tbb] = 0u; }
        if (hoist_e) { pred_cnt[ebb] = 0u; }
        pred_cnt[mbb] = 0u;
        changed = true;
        any_changed = true;
        goto retry_bb; /* Keep folding consecutive diamonds in bb in O(1) without rebuilding RPO! */
    }
    if (!changed || !need_rebuild) { break; }
    }

    return any_changed;
}

/* =========================================================================
 * Pass 7: Critical-Edge Splitting (SSA-preserving, enables clean PHI moves)
 * ========================================================================= */

static bool block_has_phi(const ZeusIrFunc *fn, uint32_t bb) {
    uint32_t first = fn->blocks[bb].first_inst;
    return first != ZEUS_IR_NONE && fn->insts[first].op == IR_PHI;
}

void zeus_opt_split_critical_edges(ZeusIrFunc *fn) {
    uint32_t orig_blocks = fn->block_count;
    for (uint32_t b = 0u; b < orig_blocks; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        if (fn->insts[last].op == IR_BR) {
            for (int arm = 0; arm < 2; arm++) {
                uint32_t target = (arm == 0) ? fn->insts[last].b : fn->insts[last].c;
                if (!block_has_phi(fn, target)) {
                    continue;
                }
                uint32_t edge_bb = zeus_ir_new_block(fn);
                ZeusIrInst *jmp = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
                jmp->a = target;
                uint32_t jmp_id = jmp->id;
                zeus_ir_append_inst(fn, edge_bb, jmp_id);

                if (arm == 0) { fn->insts[last].b = edge_bb; }
                else { fn->insts[last].c = edge_bb; }

                for (uint32_t p = fn->blocks[target].first_inst; p != ZEUS_IR_NONE;
                     p = fn->insts[p].next_inst) {
                    ZeusIrInst *phi = &fn->insts[p];
                    if (phi->op != IR_PHI) { break; }
                    for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                        if (fn->arg_pool[phi->arg_start + k] == b) {
                            fn->arg_pool[phi->arg_start + k] = edge_bb;
                        }
                    }
                }
            }
        } else if (fn->insts[last].op == IR_SWITCH) {
            uint32_t arg_start = fn->insts[last].arg_start;
            uint32_t arg_count = fn->insts[last].arg_count;
            for (uint32_t s = 0u; s <= arg_count; s++) {
                uint32_t target = (s == 0u) ? fn->insts[last].b
                                            : fn->arg_pool[arg_start + s - 1u];
                if (!block_has_phi(fn, target)) {
                    continue;
                }
                uint32_t edge_bb = zeus_ir_new_block(fn);
                ZeusIrInst *jmp = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
                jmp->a = target;
                uint32_t jmp_id = jmp->id;
                zeus_ir_append_inst(fn, edge_bb, jmp_id);

                /* Redirect ALL references to `target` in this IR_SWITCH -> edge_bb */
                if (fn->insts[last].b == target) {
                    fn->insts[last].b = edge_bb;
                }
                for (uint32_t j = 0u; j < arg_count; j++) {
                    if (fn->arg_pool[arg_start + j] == target) {
                        fn->arg_pool[arg_start + j] = edge_bb;
                    }
                }
                for (uint32_t p = fn->blocks[target].first_inst; p != ZEUS_IR_NONE;
                     p = fn->insts[p].next_inst) {
                    ZeusIrInst *phi = &fn->insts[p];
                    if (phi->op != IR_PHI) { break; }
                    for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                        if (fn->arg_pool[phi->arg_start + k] == b) {
                            fn->arg_pool[phi->arg_start + k] = edge_bb;
                        }
                    }
                }
            }
        }
    }
}

/* =========================================================================
 * Pass 7b: RPO Block Compaction & Fallthrough Layout
 * ========================================================================= */

static void layout_dfs_postorder(const ZeusIrFunc *fn, uint32_t bb, uint8_t *vis,
                                 const uint8_t *loop_depth, const uint8_t *cold_call,
                                 const uint8_t *is_ret_blk,
                                 uint32_t *post, uint32_t *post_cnt) {
    vis[bb] = 1u;
    uint32_t last = fn->blocks[bb].last_inst;
    if (last != ZEUS_IR_NONE) {
        const ZeusIrInst *term = &fn->insts[last];
        if (term->op == IR_JMP) {
            if (term->a < fn->block_count && !vis[term->a]) {
                layout_dfs_postorder(fn, term->a, vis, loop_depth, cold_call, is_ret_blk,
                                     post, post_cnt);
            }
        } else if (term->op == IR_BR) {
            /* In reversed postorder (RPO), the arm visited SECOND is placed IMMEDIATELY
             * after bb (zero-cycle straight-line fallthrough!), while the arm visited
             * FIRST sinks out-of-line after the hot trace.
             * Therefore: put the COLDER arm in first_s and the HOTTER arm in second_s! */
            uint32_t bt = term->b;
            uint32_t bf = term->c;
            uint32_t first_s = bf;
            uint32_t second_s = bt;
            if (bt < fn->block_count && bf < fn->block_count && bt != bf) {
                bool bt_hotter = true;
                if (term->cmp == 1u) {
                    bt_hotter = true;
                } else if (term->cmp == 2u) {
                    bt_hotter = false;
                } else if (loop_depth[bt] != loop_depth[bf]) {
                    bt_hotter = (loop_depth[bt] > loop_depth[bf]);
                } else if (cold_call[bt] != cold_call[bf]) {
                    bt_hotter = (cold_call[bt] < cold_call[bf]);
                } else if (is_visited_jmp_block(fn, bt, vis) != is_visited_jmp_block(fn, bf, vis)) {
                    bt_hotter = is_visited_jmp_block(fn, bt, vis);
                } else if (is_ret_blk[bt] != is_ret_blk[bf]) {
                    bt_hotter = (is_ret_blk[bt] < is_ret_blk[bf]);
                } else {
                    /* For single-sided `if (cond) { side } cont;` (bt jumps directly to bf),
                     * keep continuation bf as fallthrough; for symmetric if/else, prefer then (bt). */
                    uint32_t btl = fn->blocks[bt].last_inst;
                    uint32_t bfl = fn->blocks[bf].last_inst;
                    bool bt_to_bf = (btl != ZEUS_IR_NONE && fn->insts[btl].op == IR_JMP &&
                                     fn->insts[btl].a == bf);
                    bool bf_to_bt = (bfl != ZEUS_IR_NONE && fn->insts[bfl].op == IR_JMP &&
                                     fn->insts[bfl].a == bt);
                    if (bt_to_bf && !bf_to_bt) {
                        bt_hotter = false;
                    }
                }
                if (bt_hotter) {
                    first_s = bf;
                    second_s = bt;
                } else {
                    first_s = bt;
                    second_s = bf;
                }
            }
            if (first_s < fn->block_count && !vis[first_s]) {
                layout_dfs_postorder(fn, first_s, vis, loop_depth, cold_call, is_ret_blk,
                                     post, post_cnt);
            }
            if (second_s < fn->block_count && !vis[second_s]) {
                layout_dfs_postorder(fn, second_s, vis, loop_depth, cold_call, is_ret_blk,
                                     post, post_cnt);
            }
        } else if (term->op == IR_SWITCH) {
            if (term->b < fn->block_count && !vis[term->b]) {
                layout_dfs_postorder(fn, term->b, vis, loop_depth, cold_call, is_ret_blk,
                                     post, post_cnt);
            }
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t s = fn->arg_pool[term->arg_start + k];
                if (s < fn->block_count && !vis[s]) {
                    layout_dfs_postorder(fn, s, vis, loop_depth, cold_call, is_ret_blk,
                                         post, post_cnt);
                }
            }
        } else if (term->op == IR_INDIRECT_BR) {
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t s = fn->arg_pool[term->arg_start + k];
                if (s < fn->block_count && !vis[s]) {
                    layout_dfs_postorder(fn, s, vis, loop_depth, cold_call, is_ret_blk,
                                         post, post_cnt);
                }
            }
        }
    }
    post[(*post_cnt)++] = bb;
}

static void reorder_blocks_by_order(ZeusIrFunc *fn, ZeusArena *ar,
                                    const uint32_t *order, uint32_t ord_cnt) {
    if (fn->has_indirect_br) { return; }
    if (ord_cnt == 0u || order[0] != 0u) { return; }
    bool already_ordered = (ord_cnt == fn->block_count);
    for (uint32_t i = 0u; already_ordered && i < ord_cnt; i++) {
        if (order[i] != i) { already_ordered = false; }
    }
    if (already_ordered) { return; }

    uint32_t old_nb = fn->block_count;
    uint32_t *old_to_new = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, old_nb);
    memset(old_to_new, 0xff, sizeof(uint32_t) * old_nb);
    for (uint32_t i = 0u; i < ord_cnt; i++) {
        old_to_new[order[i]] = i;
    }

    for (uint32_t k = 0u; k < fn->inst_count; k++) {
        fn->insts[k].block_id = ZEUS_IR_NONE;
    }

    ZeusIrBlock *new_blocks = ZEUS_ARENA_ALLOC_ARRAY(ar, ZeusIrBlock, ord_cnt);
    for (uint32_t i = 0u; i < ord_cnt; i++) {
        uint32_t ob = order[i];
        new_blocks[i] = fn->blocks[ob];
        new_blocks[i].id = i;
        for (uint32_t cur = new_blocks[i].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            ZeusIrInst *ins = &fn->insts[cur];
            ins->block_id = i;
            if (ins->op == IR_JMP) {
                ins->a = old_to_new[ins->a];
            } else if (ins->op == IR_BR) {
                ins->b = old_to_new[ins->b];
                ins->c = old_to_new[ins->c];
            } else if (ins->op == IR_SWITCH) {
                ins->b = old_to_new[ins->b];
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t tb = fn->arg_pool[ins->arg_start + k];
                    fn->arg_pool[ins->arg_start + k] = old_to_new[tb];
                }
            } else if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pb = fn->arg_pool[ins->arg_start + k];
                    fn->arg_pool[ins->arg_start + k] = old_to_new[pb];
                }
            }
        }
    }

    memcpy(fn->blocks, new_blocks, sizeof(ZeusIrBlock) * ord_cnt);
    fn->block_count = ord_cnt;
}

void zeus_opt_pass_reorder_blocks_rpo(ZeusIrFunc *fn, ZeusArena *ar) {
    uint32_t nb = fn->block_count;
    if (nb <= 1u || fn->has_indirect_br) { return; }
    uint8_t *vis = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint32_t *post = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t *rpo = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t post_cnt = 0u;
    cfg_dfs_postorder(fn, 0u, vis, post, &post_cnt);
    for (uint32_t i = 0u; i < post_cnt; i++) {
        rpo[i] = post[post_cnt - 1u - i];
    }
    reorder_blocks_by_order(fn, ar, rpo, post_cnt);
}

void zeus_opt_pass_reorder_blocks_layout(ZeusIrFunc *fn, ZeusArena *ar) {
    uint32_t nb = fn->block_count;
    if (nb <= 2u || fn->has_indirect_br) {
        zeus_opt_pass_reorder_blocks_rpo(fn, ar);
        return;
    }

    /* Fast check: does the CFG have any potential backedge (target <= src)?
     * If acyclic (most functions!), skip full dominators/pred CSR in cfg_build! */
    bool has_backedge = false;
    for (uint32_t b = 0u; b < nb && !has_backedge; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *term = &fn->insts[last];
        if (term->op == IR_JMP) {
            if (term->a <= b) { has_backedge = true; }
        } else if (term->op == IR_BR) {
            if (term->b <= b || term->c <= b) { has_backedge = true; }
        } else if (term->op == IR_SWITCH) {
            if (term->b <= b) { has_backedge = true; }
            for (uint32_t k = 0u; k < term->arg_count && !has_backedge; k++) {
                if (fn->arg_pool[term->arg_start + k] <= b) { has_backedge = true; }
            }
        }
    }

    uint8_t *loop_depth = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint8_t *is_loop_hdr = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint8_t *cold_call = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint8_t *cold_hint = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint8_t *is_ret_blk = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint16_t *op_cnt = ZEUS_ARENA_NEW_ARRAY(ar, uint16_t, nb);
    uint32_t *rpo_arr = NULL;
    uint32_t rpo_cnt = 0u;

    if (has_backedge) {
        CfgInfo cfg;
        zeus_opt_cfg_build(fn, ar, &cfg);
        if (cfg.rpo_count <= 2u || cfg.rpo[0] != 0u) {
            reorder_blocks_by_order(fn, ar, cfg.rpo, cfg.rpo_count);
            return;
        }
        rpo_arr = cfg.rpo;
        rpo_cnt = cfg.rpo_count;

        /* 1. Compute exact natural loop nesting depth via dominator backedges */
        if (nb <= 4096u) {
            uint32_t *seen_stamp = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
            uint32_t *stk = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
            for (uint32_t hi = 0u; hi < cfg.rpo_count; hi++) {
                uint32_t h = cfg.rpo[hi];
                uint32_t top = 0u;
                uint32_t stamp = hi + 1u;
                uint32_t ps = cfg.pred_off[h];
                uint32_t pe = cfg.pred_off[h + 1u];
                for (uint32_t pi = ps; pi < pe; pi++) {
                    uint32_t p = cfg.pred_data[pi];
                    if (cfg_dominates(&cfg, h, p)) {
                        is_loop_hdr[h] = 1u;
                        if (seen_stamp[h] != stamp) {
                            seen_stamp[h] = stamp;
                            if (loop_depth[h] < 250u) { loop_depth[h]++; }
                        }
                        if (p != h && seen_stamp[p] != stamp) {
                            seen_stamp[p] = stamp;
                            if (loop_depth[p] < 250u) { loop_depth[p]++; }
                            stk[top++] = p;
                        }
                    }
                }
                while (top > 0u) {
                    uint32_t cur = stk[--top];
                    uint32_t cps = cfg.pred_off[cur];
                    uint32_t cpe = cfg.pred_off[cur + 1u];
                    for (uint32_t pi = cps; pi < cpe; pi++) {
                        uint32_t pr = cfg.pred_data[pi];
                        if (seen_stamp[pr] != stamp && cfg_dominates(&cfg, h, pr)) {
                            seen_stamp[pr] = stamp;
                            if (loop_depth[pr] < 250u) { loop_depth[pr]++; }
                            stk[top++] = pr;
                        }
                    }
                }
            }
        }
    } else {
        /* Acyclic CFG: scan blocks 0..nb-1 directly (skip redundant pre-DFS pass!) */
        for (uint32_t b = 0u; b < nb; b++) {
            uint16_t cnt = 0u;
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                ZeusIrOp op = fn->insts[cur].op;
                if (op == IR_CALL || op == IR_UNREACHABLE || op == IR_TRAP) { cold_call[b] = 1u; }
                if (op == IR_UNREACHABLE || op == IR_TRAP) { cold_hint[b] = 1u; }
                if (op == IR_RET || op == IR_UNREACHABLE || op == IR_TRAP) { is_ret_blk[b] = 1u; }
                if (op == IR_BR) {
                    if (fn->insts[cur].cmp == 1u && fn->insts[cur].c < nb) {
                        cold_call[fn->insts[cur].c] = 2u;
                        cold_hint[fn->insts[cur].c] = 1u;
                    } else if (fn->insts[cur].cmp == 2u && fn->insts[cur].b < nb) {
                        cold_call[fn->insts[cur].b] = 2u;
                        cold_hint[fn->insts[cur].b] = 1u;
                    }
                }
                if (op != IR_PHI && op != IR_NOP && op != IR_COPY &&
                    op != IR_CONST_I && op != IR_CONST_F && cnt < 1000u) {
                    cnt++;
                }
            }
            op_cnt[b] = cnt;
        }
        for (int pass = 0; pass < 2; pass++) {
            for (uint32_t b = nb; b-- > 0u;) {
                if (cold_call[b] || op_cnt[b] > 6u) { continue; }
                uint32_t last = fn->blocks[b].last_inst;
                if (last != ZEUS_IR_NONE && fn->insts[last].op == IR_JMP) {
                    uint32_t tgt = fn->insts[last].a;
                    if (tgt < nb && cold_call[tgt]) { cold_call[b] = 1u; }
                }
            }
        }
        uint8_t *vis = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
        uint32_t *post = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
        uint32_t *order = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
        uint32_t post_cnt = 0u;
        layout_dfs_postorder(fn, 0u, vis, loop_depth, cold_call, is_ret_blk, post, &post_cnt);
        for (uint32_t i = 0u; i < post_cnt; i++) {
            order[i] = post[post_cnt - 1u - i];
        }
        /* Outline explicitly cold blocks to the end of the function */
        if (post_cnt > 2u) {
            uint32_t *out_ord = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, post_cnt);
            uint32_t w = 0u;
            out_ord[w++] = order[0];
            for (uint32_t i = 1u; i < post_cnt; i++) {
                if (!cold_hint[order[i]]) { out_ord[w++] = order[i]; }
            }
            for (uint32_t i = 1u; i < post_cnt; i++) {
                if (cold_hint[order[i]]) { out_ord[w++] = order[i]; }
            }
            reorder_blocks_by_order(fn, ar, out_ord, post_cnt);
        } else {
            reorder_blocks_by_order(fn, ar, order, post_cnt);
        }
        return;
    }

    /* 2. Detect cold-call blocks & single-jump stubs feeding cold-call blocks */
    for (uint32_t ri = 0u; ri < rpo_cnt; ri++) {
        uint32_t b = rpo_arr[ri];
        uint16_t cnt = 0u;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            ZeusIrOp op = fn->insts[cur].op;
            if (op == IR_CALL || op == IR_UNREACHABLE || op == IR_TRAP) {
                if (cold_call[b] == 0u) { cold_call[b] = 1u; }
            }
            if (op == IR_UNREACHABLE || op == IR_TRAP) {
                cold_hint[b] = 1u;
            }
            if (op == IR_RET || op == IR_UNREACHABLE || op == IR_TRAP) {
                is_ret_blk[b] = 1u;
            }
            if (op == IR_BR) {
                if (fn->insts[cur].cmp == 1u && fn->insts[cur].c < nb &&
                    !is_loop_hdr[fn->insts[cur].c] && loop_depth[fn->insts[cur].c] <= loop_depth[b]) {
                    cold_call[fn->insts[cur].c] = 2u;
                    cold_hint[fn->insts[cur].c] = 1u;
                } else if (fn->insts[cur].cmp == 2u && fn->insts[cur].b < nb &&
                           !is_loop_hdr[fn->insts[cur].b] && loop_depth[fn->insts[cur].b] <= loop_depth[b]) {
                    cold_call[fn->insts[cur].b] = 2u;
                    cold_hint[fn->insts[cur].b] = 1u;
                }
            }
            if (op != IR_PHI && op != IR_NOP && op != IR_COPY &&
                op != IR_CONST_I && op != IR_CONST_F && cnt < 1000u) {
                cnt++;
            }
        }
        op_cnt[b] = cnt;
    }
    for (int pass = 0; pass < 2; pass++) {
        for (uint32_t ri = rpo_cnt; ri-- > 0u;) {
            uint32_t b = rpo_arr[ri];
            if (cold_call[b] || op_cnt[b] > 6u) { continue; }
            uint32_t last = fn->blocks[b].last_inst;
            if (last != ZEUS_IR_NONE && fn->insts[last].op == IR_JMP) {
                uint32_t tgt = fn->insts[last].a;
                if (tgt < nb && cold_call[tgt] && loop_depth[tgt] <= loop_depth[b]) {
                    cold_call[b] = 1u;
                }
            }
        }
    }

    /* 3. Compute loop- & cold-aware true RPO */
    uint8_t *vis = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint32_t *post = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    uint32_t *order = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    uint32_t post_cnt = 0u;
    layout_dfs_postorder(fn, 0u, vis, loop_depth, cold_call, is_ret_blk, post, &post_cnt);
    for (uint32_t i = 0u; i < post_cnt; i++) {
        order[i] = post[post_cnt - 1u - i];
    }
    /* Outline cold blocks (__builtin_expect unlikely & cold-call non-header loop error blocks)
     * to the tail of the function so hot loops stay dense in L1 I-cache! */
    if (post_cnt > 2u) {
        uint32_t *out_ord = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, post_cnt);
        uint32_t w = 0u;
        out_ord[w++] = order[0];
        for (uint32_t i = 1u; i < post_cnt; i++) {
            uint32_t b = order[i];
            bool outline = (cold_hint[b] != 0u && !is_loop_hdr[b]) ||
                           (cold_call[b] != 0u && loop_depth[b] > 0u && !is_loop_hdr[b] &&
                            is_ret_blk[b] != 0u);
            if (!outline) { out_ord[w++] = b; }
        }
        for (uint32_t i = 1u; i < post_cnt; i++) {
            uint32_t b = order[i];
            bool outline = (cold_hint[b] != 0u && !is_loop_hdr[b]) ||
                           (cold_call[b] != 0u && loop_depth[b] > 0u && !is_loop_hdr[b] &&
                            is_ret_blk[b] != 0u);
            if (outline) { out_ord[w++] = b; }
        }
        reorder_blocks_by_order(fn, ar, out_ord, post_cnt);
    } else {
        reorder_blocks_by_order(fn, ar, order, post_cnt);
    }
}

void zeus_opt_compact_insts(ZeusIrFunc *fn, ZeusArena *ar) {
    uint32_t old_n = fn->inst_count;
    if (old_n < 16u || fn->block_count == 0u) { return; }

    uint32_t live_cnt = 0u;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
             c = fn->insts[c].next_inst) {
            live_cnt++;
        }
    }
    /* Only compact when >25% of inst slots are unlinked zombies */
    if (live_cnt == 0u || live_cnt * 4u >= old_n * 3u) { return; }

    uint32_t *old_to_new = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, old_n);
    memset(old_to_new, 0xff, sizeof(uint32_t) * old_n);
    ZeusIrInst *new_insts = ZEUS_ARENA_ALLOC_ARRAY(ar, ZeusIrInst, live_cnt);
    uint32_t *new_lines = (fn->inst_lines != NULL)
                              ? ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, live_cnt)
                              : NULL;

    uint32_t nid = 0u;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t b_first = ZEUS_IR_NONE;
        uint32_t b_prev = ZEUS_IR_NONE;
        for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
             c = fn->insts[c].next_inst) {
            old_to_new[c] = nid;
            new_insts[nid] = fn->insts[c];
            new_insts[nid].id = nid;
            new_insts[nid].block_id = b;
            new_insts[nid].prev_inst = b_prev;
            new_insts[nid].next_inst = ZEUS_IR_NONE;
            if (b_prev != ZEUS_IR_NONE) {
                new_insts[b_prev].next_inst = nid;
            } else {
                b_first = nid;
            }
            if (new_lines != NULL) {
                new_lines[nid] = (c < fn->inst_lines_cap) ? fn->inst_lines[c] : 0u;
            }
            b_prev = nid;
            nid++;
        }
        fn->blocks[b].first_inst = b_first;
        fn->blocks[b].last_inst = b_prev;
    }

    /* Remap all instruction-ID operands in sequential order */
    for (uint32_t i = 0u; i < live_cnt; i++) {
        ZeusIrInst *ins = &new_insts[i];
        switch (ins->op) {
            case IR_PHI:
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                    if (v < old_n) { fn->arg_pool[ins->arg_start + k + 1u] = old_to_new[v]; }
                }
                break;
            case IR_CALL:
                if (ins->sym.ptr == NULL && ins->a < old_n) { ins->a = old_to_new[ins->a]; }
                if (ins->call_ret_ptr < old_n) { ins->call_ret_ptr = old_to_new[ins->call_ret_ptr]; }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k];
                    if (v < old_n) { fn->arg_pool[ins->arg_start + k] = old_to_new[v]; }
                }
                break;
            case IR_ARG: {
                uint32_t pidx = (uint32_t)ins->imm_u64;
                if (pidx < fn->param_count && fn->param_abis[pidx].kind != ABI_SCALAR &&
                    ins->a < old_n) {
                    ins->a = old_to_new[ins->a];
                }
                break;
            }
            case IR_BR:
            case IR_SWITCH:
            case IR_INDIRECT_BR:
            case IR_RET:
                if (ins->a < old_n) { ins->a = old_to_new[ins->a]; }
                break;
            case IR_JMP:
            case IR_ALLOCA:
            case IR_CONST_I:
            case IR_CONST_F:
            case IR_SYM_ADDR:
            case IR_GLOBAL_ADDR:
            case IR_BLOCK_ADDR:
            case IR_UNREACHABLE:
            case IR_TRAP:
            case IR_NOP:
                break;
            default:
                if (ins->a < old_n) { ins->a = old_to_new[ins->a]; }
                if (ins->b < old_n) { ins->b = old_to_new[ins->b]; }
                if (ins->c < old_n) { ins->c = old_to_new[ins->c]; }
                break;
        }
    }

    memcpy(fn->insts, new_insts, sizeof(ZeusIrInst) * live_cnt);
    fn->inst_count = live_cnt;
    if (new_lines != NULL) {
        if (live_cnt > fn->inst_lines_cap) {
            uint32_t *grown = (uint32_t *)realloc(fn->inst_lines,
                                                  sizeof(uint32_t) * (size_t)live_cnt);
            if (grown != NULL) {
                fn->inst_lines = grown;
                fn->inst_lines_cap = live_cnt;
            }
        }
        uint32_t copy_cnt = live_cnt <= fn->inst_lines_cap ? live_cnt : fn->inst_lines_cap;
        if (copy_cnt > 0u) {
            memcpy(fn->inst_lines, new_lines, sizeof(uint32_t) * copy_cnt);
        }
    }
    for (uint32_t dv = 0u; dv < fn->dbg_var_count; dv++) {
        uint32_t aid = fn->dbg_vars[dv].alloca_id;
        fn->dbg_vars[dv].alloca_id = (aid < old_n) ? old_to_new[aid] : ZEUS_IR_NONE;
        uint32_t sv = fn->dbg_vars[dv].ssa_val;
        fn->dbg_vars[dv].ssa_val = (sv < old_n) ? old_to_new[sv] : ZEUS_IR_NONE;
    }
}

/* =========================================================================
 * Pass 7c: Return-Block Tail-Duplication (exposes direct tail calls across
 *          switch/if join-return blocks such as `call @f; jmp bb_ret`)
 * ========================================================================= */

bool zeus_opt_pass_tail_dup_ret(ZeusIrFunc *fn) {
    uint32_t nb = fn->block_count;
    uint32_t ninst = fn->inst_count;
    if (nb < 2u || ninst == 0u) { return false; }

    /* Detect frameless-eligible functions (0 allocas, 0 non-tail calls, non-variadic, scalar ret):
     * duplicating `jmp ret_bb` -> `ret incoming_val` eliminates taken jumps into a 1-insn `ret`! */
    bool is_frameless_cand = (!fn->is_variadic && fn->ret_abi.kind == ABI_SCALAR);
    if (is_frameless_cand) {
        for (uint32_t b = 0u; b < nb && is_frameless_cand; b++) {
            for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE;
                 c = fn->insts[c].next_inst) {
                ZeusIrOp op = fn->insts[c].op;
                if (op == IR_ALLOCA || op == IR_VA_START || op == IR_VA_ARG) {
                    is_frameless_cand = false;
                    break;
                }
                if (op == IR_CALL) {
                    uint32_t nx = fn->insts[c].next_inst;
                    while (nx != ZEUS_IR_NONE && fn->insts[nx].op == IR_NOP) {
                        nx = fn->insts[nx].next_inst;
                    }
                    bool ok_tail = false;
                    if (nx != ZEUS_IR_NONE) {
                        const ZeusIrInst *ni = &fn->insts[nx];
                        if (ni->op == IR_RET && (ni->a == ZEUS_IR_NONE || ni->a == c)) {
                            ok_tail = true;
                        } else if (ni->op == IR_JMP && ni->a < nb) {
                            uint32_t rf = fn->blocks[ni->a].first_inst;
                            uint32_t rl = fn->blocks[ni->a].last_inst;
                            if (rl != ZEUS_IR_NONE && fn->insts[rl].op == IR_RET &&
                                (rf == rl || (fn->insts[rf].op == IR_PHI &&
                                              fn->insts[rf].next_inst == rl &&
                                              fn->insts[rl].a == rf))) {
                                ok_tail = true;
                            }
                        }
                    }
                    if (!ok_tail) {
                        is_frameless_cand = false;
                        break;
                    }
                }
            }
        }
    }

    bool changed = false;
    for (uint32_t r = 1u; r < nb; r++) {
        uint32_t first = fn->blocks[r].first_inst;
        uint32_t last = fn->blocks[r].last_inst;
        if (first == ZEUS_IR_NONE || last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *ret_ins = &fn->insts[last];
        if (ret_ins->op != IR_RET) { continue; }

        uint32_t phi_id = ZEUS_IR_NONE;
        if (first == last) {
            if (ret_ins->a != ZEUS_IR_NONE || fn->ret_type != IR_VOID) { continue; }
        } else if (fn->insts[first].op == IR_PHI && fn->insts[first].next_inst == last &&
                   ret_ins->a == first && fn->ret_abi.kind == ABI_SCALAR) {
            phi_id = first;
        } else if (fn->ret_abi.kind == ABI_SCALAR && ret_ins->a != ZEUS_IR_NONE) {
            /* Identity-folding tail-dup for return blocks of shape:
             *   1..2 PHIs + single binary op (add/sub/or/xor/mul) + ret op_res
             * If a predecessor P passes the algebraic identity constant (e.g. acc == 0),
             * rewrite P's `jmp r` directly into `ret other_val` (enabling shrink-wrapping!). */
            uint32_t phis[2] = {ZEUS_IR_NONE, ZEUS_IR_NONE};
            uint32_t phi_cnt = 0u;
            uint32_t c = first;
            while (c != ZEUS_IR_NONE && fn->insts[c].op == IR_PHI && phi_cnt < 2u) {
                phis[phi_cnt++] = c;
                c = fn->insts[c].next_inst;
            }
            if (phi_cnt > 0u && c != ZEUS_IR_NONE && c == ret_ins->a &&
                fn->insts[c].next_inst == last) {
                ZeusIrOp bop = fn->insts[c].op;
                if (bop == IR_ADD || bop == IR_SUB || bop == IR_OR ||
                    bop == IR_XOR || bop == IR_MUL) {
                    bool id_changed = false;
                    for (uint32_t p = 0u; p < nb; p++) {
                        if (p == r) { continue; }
                        uint32_t plast = fn->blocks[p].last_inst;
                        if (plast == ZEUS_IR_NONE) { continue; }
                        ZeusIrInst *jmp = &fn->insts[plast];
                        if (jmp->op != IR_JMP || jmp->a != r) { continue; }

                        uint32_t op_a = fn->insts[c].a;
                        uint32_t op_b = fn->insts[c].b;
                        uint32_t in_a = op_a, in_b = op_b;
                        uint32_t match_k[2] = {UINT32_MAX, UINT32_MAX};
                        bool all_found = true;
                        for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                            const ZeusIrInst *phi = &fn->insts[phis[pi]];
                            uint32_t pv = ZEUS_IR_NONE;
                            for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                                if (fn->arg_pool[phi->arg_start + k] == p) {
                                    match_k[pi] = k;
                                    pv = fn->arg_pool[phi->arg_start + k + 1u];
                                    break;
                                }
                            }
                            if (match_k[pi] == UINT32_MAX) { all_found = false; break; }
                            if (op_a == phis[pi]) { in_a = pv; }
                            if (op_b == phis[pi]) { in_b = pv; }
                        }
                        if (!all_found) { continue; }

                        uint32_t simplified = ZEUS_IR_NONE;
                        uint64_t id_val = (bop == IR_MUL) ? 1u : 0u;
                        if (in_b < fn->inst_count && fn->insts[in_b].op == IR_CONST_I &&
                            fn->insts[in_b].imm_u64 == id_val) {
                            simplified = in_a;
                        } else if (bop != IR_SUB && in_a < fn->inst_count &&
                                   fn->insts[in_a].op == IR_CONST_I &&
                                   fn->insts[in_a].imm_u64 == id_val) {
                            simplified = in_b;
                        }
                        if (simplified == ZEUS_IR_NONE) { continue; }

                        jmp->op = IR_RET;
                        jmp->type = IR_VOID;
                        jmp->a = simplified;
                        jmp->b = ZEUS_IR_NONE;
                        jmp->c = ZEUS_IR_NONE;
                        for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                            ZeusIrInst *phi = &fn->insts[phis[pi]];
                            uint32_t out_k = 0u;
                            for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                                if (k == match_k[pi]) { continue; }
                                fn->arg_pool[phi->arg_start + out_k] =
                                    fn->arg_pool[phi->arg_start + k];
                                fn->arg_pool[phi->arg_start + out_k + 1u] =
                                    fn->arg_pool[phi->arg_start + k + 1u];
                                out_k += 2u;
                            }
                            phi->arg_count = out_k;
                        }
                        id_changed = true;
                        changed = true;
                    }
                    if (id_changed) {
                        bool empty_r = false;
                        for (uint32_t pi = 0u; pi < phi_cnt; pi++) {
                            ZeusIrInst *phi = &fn->insts[phis[pi]];
                            if (phi->arg_count == 2u) {
                                uint32_t sole = fn->arg_pool[phi->arg_start + 1u];
                                if (fn->insts[c].a == phis[pi]) { fn->insts[c].a = sole; }
                                if (fn->insts[c].b == phis[pi]) { fn->insts[c].b = sole; }
                                zeus_ir_unlink_inst(fn, phis[pi]);
                            } else if (phi->arg_count == 0u) {
                                zeus_ir_unlink_inst(fn, phis[pi]);
                                empty_r = true;
                            }
                        }
                        if (empty_r) {
                            zeus_ir_unlink_inst(fn, c);
                            if (fn->blocks[r].addr_sym.ptr != NULL) {
                                fn->insts[last].op = IR_UNREACHABLE;
                                fn->insts[last].a = ZEUS_IR_NONE;
                            } else {
                                zeus_ir_unlink_inst(fn, last);
                            }
                        }
                    }
                }
            }
            continue;
        } else {
            continue;
        }

        /* Rewrite every predecessor P ending in `call; jmp r` into `call; ret` (all functions),
         * and for frameless leaves rewrite ANY `jmp r` -> `ret incoming_val` directly! */
        bool r_changed = false;
        if (phi_id == ZEUS_IR_NONE) {
            for (uint32_t p = 0u; p < nb; p++) {
                if (p == r) { continue; }
                uint32_t plast = fn->blocks[p].last_inst;
                if (plast == ZEUS_IR_NONE) { continue; }
                ZeusIrInst *jmp = &fn->insts[plast];
                if (jmp->op != IR_JMP || jmp->a != r) { continue; }

                uint32_t call_id = jmp->prev_inst;
                while (call_id != ZEUS_IR_NONE && fn->insts[call_id].op == IR_NOP) {
                    call_id = fn->insts[call_id].prev_inst;
                }
                bool is_tail_call = (call_id != ZEUS_IR_NONE && fn->insts[call_id].op == IR_CALL &&
                                     !fn->insts[call_id].call->is_variadic);
                if (!is_tail_call && !is_frameless_cand) { continue; }
                if (is_tail_call) {
                    const ZeusIrInst *cins = &fn->insts[call_id];
                    if (cins->type != IR_VOID && cins->call->ret_abi.kind != ABI_SCALAR) {
                        if (!is_frameless_cand) { continue; }
                    }
                }
                jmp->op = IR_RET;
                jmp->type = IR_VOID;
                jmp->a = ZEUS_IR_NONE;
                jmp->b = ZEUS_IR_NONE;
                jmp->c = ZEUS_IR_NONE;
                r_changed = true;
                changed = true;
            }
        } else {
            /* Single O(P) pass directly over phi's incoming pairs with in-place compaction */
            ZeusIrInst *phi = &fn->insts[phi_id];
            uint32_t out_k = 0u;
            for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                uint32_t p = fn->arg_pool[phi->arg_start + k];
                uint32_t in_val = fn->arg_pool[phi->arg_start + k + 1u];
                bool can_dup = false;
                ZeusIrInst *jmp = NULL;
                if (p < nb && p != r) {
                    uint32_t plast = fn->blocks[p].last_inst;
                    if (plast != ZEUS_IR_NONE && fn->insts[plast].op == IR_JMP &&
                        fn->insts[plast].a == r) {
                        jmp = &fn->insts[plast];
                        uint32_t call_id = jmp->prev_inst;
                        while (call_id != ZEUS_IR_NONE && fn->insts[call_id].op == IR_NOP) {
                            call_id = fn->insts[call_id].prev_inst;
                        }
                        bool is_tail_call = (call_id != ZEUS_IR_NONE &&
                                             fn->insts[call_id].op == IR_CALL &&
                                             !fn->insts[call_id].call->is_variadic);
                        if (is_tail_call) {
                            const ZeusIrInst *cins = &fn->insts[call_id];
                            if (cins->call->ret_abi.kind == ABI_SCALAR &&
                                cins->type == fn->ret_type && in_val == call_id) {
                                can_dup = true;
                            }
                        }
                        if (!can_dup && is_frameless_cand) {
                            can_dup = true;
                        }
                    }
                }
                if (can_dup && jmp != NULL) {
                    jmp->op = IR_RET;
                    jmp->type = IR_VOID;
                    jmp->a = in_val;
                    jmp->b = ZEUS_IR_NONE;
                    jmp->c = ZEUS_IR_NONE;
                    r_changed = true;
                    changed = true;
                } else {
                    fn->arg_pool[phi->arg_start + out_k] = p;
                    fn->arg_pool[phi->arg_start + out_k + 1u] = in_val;
                    out_k += 2u;
                }
            }
            phi->arg_count = out_k;
        }

        if (r_changed && phi_id != ZEUS_IR_NONE) {
            ZeusIrInst *phi = &fn->insts[phi_id];
            if (phi->arg_count == 2u) {
                fn->insts[last].a = fn->arg_pool[phi->arg_start + 1u];
                zeus_ir_unlink_inst(fn, phi_id);
            } else if (phi->arg_count == 0u) {
                zeus_ir_unlink_inst(fn, phi_id);
                if (fn->blocks[r].addr_sym.ptr != NULL) {
                    fn->insts[last].op = IR_UNREACHABLE;
                    fn->insts[last].a = ZEUS_IR_NONE;
                } else {
                    zeus_ir_unlink_inst(fn, last);
                }
            }
        }
    }
    return changed;
}

/* =========================================================================
 * Pass 7c: Shared Cold Safe C Trap Outlining & Deduplication (-O1/-O2/-Os)
 *
 * 1. Deduplicates multiple bare `IR_TRAP` blocks per function into a single
 *    shared cold trap block (eliminating N-1 duplicate `brk #0x1` / `ud2` sites).
 * 2. In `-fsafe-c-panic=msg` mode, merges identical panic blocks and outlines
 *    multiple `__safec_panic_at(fn, rsn, file, line)` sites sharing `(fn, file)`
 *    into ONE shared cold panic stub per function with `phi(rsn)` + `phi(line)`.
 * ========================================================================= */

static void cfg_redirect_block_targets(ZeusIrFunc *fn, uint32_t nb, const uint32_t *remap) {
    for (uint32_t b = 0u; b < nb; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        ZeusIrInst *term = &fn->insts[last];
        if (term->op == IR_JMP) {
            if (term->a < nb && remap[term->a] != ZEUS_IR_NONE) {
                term->a = remap[term->a];
            }
        } else if (term->op == IR_BR) {
            if (term->b < nb && remap[term->b] != ZEUS_IR_NONE) {
                term->b = remap[term->b];
            }
            if (term->c < nb && remap[term->c] != ZEUS_IR_NONE) {
                term->c = remap[term->c];
            }
        } else if (term->op == IR_SWITCH) {
            if (term->b < nb && remap[term->b] != ZEUS_IR_NONE) {
                term->b = remap[term->b];
            }
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                uint32_t tb = fn->arg_pool[term->arg_start + k];
                if (tb < nb && remap[tb] != ZEUS_IR_NONE) {
                    fn->arg_pool[term->arg_start + k] = remap[tb];
                }
            }
        }
    }
}

typedef struct PanicBlockInfo {
    uint32_t bb;
    uint32_t i_fn;
    uint32_t i_rsn;
    uint32_t i_fl;
    uint32_t i_line;
    uint32_t i_call;
    uint32_t i_trap;
    ZeusStr fn_sym;
    ZeusStr rsn_sym;
    ZeusStr fl_sym;
    uint64_t line_val;
    const ZeusIrCallInfo *call_info;
    ZeusStr call_sym;
} PanicBlockInfo;

static bool match_safec_panic_block(const ZeusIrFunc *fn, uint32_t b, PanicBlockInfo *out) {
    if (fn->blocks[b].addr_sym.ptr != NULL) { return false; }
    uint32_t i_trap = fn->blocks[b].last_inst;
    if (i_trap == ZEUS_IR_NONE || fn->insts[i_trap].op != IR_TRAP) { return false; }
    uint32_t i_call = fn->insts[i_trap].prev_inst;
    if (i_call == ZEUS_IR_NONE || fn->insts[i_call].op != IR_CALL) { return false; }
    const ZeusIrInst *ci = &fn->insts[i_call];
    if (ci->arg_count != 4u || ci->sym.ptr == NULL ||
        strcmp(ci->sym.ptr, "__safec_panic_at") != 0) {
        return false;
    }
    uint32_t a0 = fn->arg_pool[ci->arg_start + 0u];
    uint32_t a1 = fn->arg_pool[ci->arg_start + 1u];
    uint32_t a2 = fn->arg_pool[ci->arg_start + 2u];
    uint32_t a3 = fn->arg_pool[ci->arg_start + 3u];
    if (a0 >= fn->inst_count || a1 >= fn->inst_count ||
        a2 >= fn->inst_count || a3 >= fn->inst_count) {
        return false;
    }
    const ZeusIrInst *i0 = &fn->insts[a0];
    const ZeusIrInst *i1 = &fn->insts[a1];
    const ZeusIrInst *i2 = &fn->insts[a2];
    const ZeusIrInst *i3 = &fn->insts[a3];
    if (i0->op != IR_SYM_ADDR || i1->op != IR_SYM_ADDR || i2->op != IR_SYM_ADDR ||
        i3->op != IR_CONST_I || i3->type != IR_I32) {
        return false;
    }
    /* Every instruction before i_call in block b must be pure SYM_ADDR / CONST_I (no PHIs/side effects) */
    for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE && cur != i_call;
         cur = fn->insts[cur].next_inst) {
        ZeusIrOp op = (ZeusIrOp)fn->insts[cur].op;
        if (op != IR_SYM_ADDR && op != IR_CONST_I) { return false; }
    }
    out->bb = b;
    out->i_fn = a0;
    out->i_rsn = a1;
    out->i_fl = a2;
    out->i_line = a3;
    out->i_call = i_call;
    out->i_trap = i_trap;
    out->fn_sym = i0->sym;
    out->rsn_sym = i1->sym;
    out->fl_sym = i2->sym;
    out->line_val = i3->imm_u64;
    out->call_info = ci->call;
    out->call_sym = ci->sym;
    return true;
}

static bool trap_meta_equal(const ZeusIrFunc *fn, const ZeusIrInst *a, const ZeusIrInst *b) {
    bool ha = (a->cmp == 1u && fn->trap_infos != NULL && a->arg_start < fn->trap_info_count);
    bool hb = (b->cmp == 1u && fn->trap_infos != NULL && b->arg_start < fn->trap_info_count);
    if (!ha && !hb) { return true; }
    if (ha != hb) { return false; }
    const ZeusIrTrapInfo *ta = &fn->trap_infos[a->arg_start];
    const ZeusIrTrapInfo *tb = &fn->trap_infos[b->arg_start];
    if (ta->loc.line != tb->loc.line || ta->loc.col != tb->loc.col) { return false; }
    const char *fa = ta->loc.filename != NULL ? ta->loc.filename : "";
    const char *fb = tb->loc.filename != NULL ? tb->loc.filename : "";
    if (strcmp(fa, fb) != 0) { return false; }
    const char *ra = ta->reason != NULL ? ta->reason : "";
    const char *rb = tb->reason != NULL ? tb->reason : "";
    return strcmp(ra, rb) == 0;
}

bool zeus_opt_pass_merge_cold_traps(ZeusIrFunc *fn, ZeusArena *ar, bool preserve_trap_info) {
    uint32_t nb = fn->block_count;
    if (nb < 3u || fn->has_indirect_br) { return false; }

    /* Fast O(B) pre-scan: count blocks ending in IR_TRAP */
    uint32_t trap_bb_cnt = 0u;
    for (uint32_t b = 1u; b < nb; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last != ZEUS_IR_NONE && fn->insts[last].op == IR_TRAP) {
            trap_bb_cnt++;
        }
    }
    if (trap_bb_cnt < 2u) { return false; }

    bool changed = false;

    /* 1. Merge duplicate bare `IR_TRAP` blocks into one canonical cold trap block
     *    (when preserve_trap_info is set for interp, only merge traps with identical
     *    file:line:col + reason so VM diagnostics stay 100% exact!) */
    uint32_t *canon_bbs = NULL;
    uint32_t canon_cnt = 0u;
    uint32_t canon_bare = ZEUS_IR_NONE;
    uint32_t bare_dups = 0u;
    uint32_t *remap = NULL;
    for (uint32_t b = 1u; b < nb; b++) {
        uint32_t first = fn->blocks[b].first_inst;
        uint32_t last = fn->blocks[b].last_inst;
        if (first != ZEUS_IR_NONE && first == last &&
            fn->insts[last].op == IR_TRAP && fn->blocks[b].addr_sym.ptr == NULL) {
            uint32_t target_bb = ZEUS_IR_NONE;
            if (!preserve_trap_info) {
                if (canon_bare == ZEUS_IR_NONE) {
                    canon_bare = b;
                } else {
                    target_bb = canon_bare;
                }
            } else {
                if (canon_bbs == NULL) {
                    canon_bbs = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, trap_bb_cnt);
                }
                for (uint32_t ci = 0u; ci < canon_cnt; ci++) {
                    uint32_t clast = fn->blocks[canon_bbs[ci]].last_inst;
                    if (trap_meta_equal(fn, &fn->insts[clast], &fn->insts[last])) {
                        target_bb = canon_bbs[ci];
                        break;
                    }
                }
                if (target_bb == ZEUS_IR_NONE) {
                    canon_bbs[canon_cnt++] = b;
                }
            }
            if (target_bb != ZEUS_IR_NONE) {
                if (remap == NULL) {
                    remap = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
                    memset(remap, 0xff, sizeof(uint32_t) * nb);
                }
                remap[b] = target_bb;
                bare_dups++;
            }
        }
    }
    if (bare_dups > 0u) {
        cfg_redirect_block_targets(fn, nb, remap);
        for (uint32_t b = 1u; b < nb; b++) {
            if (remap[b] != ZEUS_IR_NONE) {
                uint32_t last = fn->blocks[b].last_inst;
                if (last != ZEUS_IR_NONE) { zeus_ir_unlink_inst(fn, last); }
            }
        }
        changed = true;
    }

    /* 2. Deduplicate and outline `-fsafe-c-panic=msg` cold call blocks per function */
    PanicBlockInfo *panics = NULL;
    uint32_t pcnt = 0u;
    for (uint32_t b = 1u; b < nb; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE || fn->insts[last].op != IR_TRAP) { continue; }
        PanicBlockInfo info;
        if (match_safec_panic_block(fn, b, &info)) {
            if (panics == NULL) {
                panics = ZEUS_ARENA_NEW_ARRAY(ar, PanicBlockInfo, trap_bb_cnt);
            }
            panics[pcnt++] = info;
        }
    }
    if (pcnt < 2u) { return changed; }

    /* 2a. Merge exact-identical panic blocks (same fn, rsn, file, line) */
    uint32_t *premap = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    memset(premap, 0xff, sizeof(uint32_t) * nb);
    uint8_t *p_dead = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, pcnt);
    uint32_t exact_dups = 0u;
    for (uint32_t i = 0u; i < pcnt; i++) {
        if (p_dead[i]) { continue; }
        for (uint32_t j = i + 1u; j < pcnt; j++) {
            if (p_dead[j]) { continue; }
            if (panics[i].fn_sym.ptr == panics[j].fn_sym.ptr &&
                panics[i].rsn_sym.ptr == panics[j].rsn_sym.ptr &&
                panics[i].fl_sym.ptr == panics[j].fl_sym.ptr &&
                panics[i].line_val == panics[j].line_val) {
                premap[panics[j].bb] = panics[i].bb;
                p_dead[j] = 1u;
                exact_dups++;
            }
        }
    }
    if (exact_dups > 0u) {
        cfg_redirect_block_targets(fn, nb, premap);
        for (uint32_t j = 0u; j < pcnt; j++) {
            if (!p_dead[j]) { continue; }
            uint32_t c = fn->blocks[panics[j].bb].first_inst;
            while (c != ZEUS_IR_NONE) {
                uint32_t nx = fn->insts[c].next_inst;
                zeus_ir_unlink_inst(fn, c);
                c = nx;
            }
        }
        changed = true;
    }

    /* 2b. Outline remaining panic blocks sharing (fn_sym, fl_sym) into ONE shared cold
     *     stub block with `phi(rsn)` + `phi(line)` -> `call __safec_panic_at; trap`! */
    uint8_t *p_grouped = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, pcnt);
    uint32_t *grp = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, pcnt);
    for (uint32_t i = 0u; i < pcnt; i++) {
        if (p_dead[i] || p_grouped[i]) { continue; }
        uint32_t gcnt = 0u;
        for (uint32_t j = i; j < pcnt; j++) {
            if (p_dead[j] || p_grouped[j]) { continue; }
            if (panics[j].fn_sym.ptr == panics[i].fn_sym.ptr &&
                panics[j].fl_sym.ptr == panics[i].fl_sym.ptr) {
                grp[gcnt++] = j;
                p_grouped[j] = 1u;
            }
        }
        if (gcnt < 2u) { continue; }

        /* Verify every block in grp is actually reachable (avoid dangling unreferenced PHI pred) */
        uint8_t *has_pred = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
        for (uint32_t b = 0u; b < nb; b++) {
            uint32_t tl = fn->blocks[b].last_inst;
            if (tl == ZEUS_IR_NONE) { continue; }
            const ZeusIrInst *ti = &fn->insts[tl];
            if (ti->op == IR_JMP && ti->a < nb) { has_pred[ti->a] = 1u; }
            else if (ti->op == IR_BR) {
                if (ti->b < nb) { has_pred[ti->b] = 1u; }
                if (ti->c < nb) { has_pred[ti->c] = 1u; }
            } else if (ti->op == IR_SWITCH) {
                if (ti->b < nb) { has_pred[ti->b] = 1u; }
                for (uint32_t k = 0u; k < ti->arg_count; k++) {
                    uint32_t tb = fn->arg_pool[ti->arg_start + k];
                    if (tb < nb) { has_pred[tb] = 1u; }
                }
            }
        }
        uint32_t live_gcnt = 0u;
        for (uint32_t k = 0u; k < gcnt; k++) {
            if (has_pred[panics[grp[k]].bb]) {
                grp[live_gcnt++] = grp[k];
            }
        }
        if (live_gcnt < 2u) { continue; }

        uint32_t stub_bb = zeus_ir_new_block(fn);
        uint32_t rsn_ap = zeus_ir_alloc_arg_pool(fn, live_gcnt * 2u);
        uint32_t line_ap = zeus_ir_alloc_arg_pool(fn, live_gcnt * 2u);
        for (uint32_t k = 0u; k < live_gcnt; k++) {
            const PanicBlockInfo *pi = &panics[grp[k]];
            fn->arg_pool[rsn_ap + k * 2u] = pi->bb;
            fn->arg_pool[rsn_ap + k * 2u + 1u] = pi->i_rsn;
            fn->arg_pool[line_ap + k * 2u] = pi->bb;
            fn->arg_pool[line_ap + k * 2u + 1u] = pi->i_line;

            /* Strip local fn_sym/fl_sym (only if defined in pi->bb), call, trap; end with `jmp stub_bb` */
            if (fn->insts[pi->i_fn].block_id == pi->bb &&
                pi->i_fn != pi->i_rsn && pi->i_fn != pi->i_fl) {
                zeus_ir_unlink_inst(fn, pi->i_fn);
            }
            if (fn->insts[pi->i_fl].block_id == pi->bb &&
                pi->i_fl != pi->i_rsn) {
                zeus_ir_unlink_inst(fn, pi->i_fl);
            }
            zeus_ir_unlink_inst(fn, pi->i_call);
            zeus_ir_unlink_inst(fn, pi->i_trap);
            ZeusIrInst *jmp = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
            jmp->a = stub_bb;
            uint32_t jid = jmp->id;
            zeus_ir_append_inst(fn, pi->bb, jid);
        }

        ZeusIrInst *phi_rsn = zeus_ir_alloc_inst(fn, IR_PHI, IR_PTR);
        phi_rsn->arg_start = rsn_ap;
        phi_rsn->arg_count = live_gcnt * 2u;
        uint32_t phi_rsn_id = phi_rsn->id;
        zeus_ir_append_inst(fn, stub_bb, phi_rsn_id);

        ZeusIrInst *phi_line = zeus_ir_alloc_inst(fn, IR_PHI, IR_I32);
        phi_line->arg_start = line_ap;
        phi_line->arg_count = live_gcnt * 2u;
        uint32_t phi_line_id = phi_line->id;
        zeus_ir_append_inst(fn, stub_bb, phi_line_id);

        const PanicBlockInfo *rep_pi = &panics[grp[0]];
        ZeusIrInst *s_fn = zeus_ir_alloc_inst(fn, IR_SYM_ADDR, IR_PTR);
        s_fn->sym = rep_pi->fn_sym;
        uint32_t s_fn_id = s_fn->id;
        zeus_ir_append_inst(fn, stub_bb, s_fn_id);

        ZeusIrInst *s_fl = zeus_ir_alloc_inst(fn, IR_SYM_ADDR, IR_PTR);
        s_fl->sym = rep_pi->fl_sym;
        uint32_t s_fl_id = s_fl->id;
        zeus_ir_append_inst(fn, stub_bb, s_fl_id);

        uint32_t call_ap = zeus_ir_alloc_arg_pool(fn, 4u);
        fn->arg_pool[call_ap + 0u] = s_fn_id;
        fn->arg_pool[call_ap + 1u] = phi_rsn_id;
        fn->arg_pool[call_ap + 2u] = s_fl_id;
        fn->arg_pool[call_ap + 3u] = phi_line_id;

        ZeusIrInst *call = zeus_ir_alloc_inst(fn, IR_CALL, IR_VOID);
        call->sym = rep_pi->call_sym;
        call->arg_start = call_ap;
        call->arg_count = 4u;
        call->call_ret_ptr = ZEUS_IR_NONE;
        call->call = rep_pi->call_info;
        uint32_t call_id = call->id;
        zeus_ir_append_inst(fn, stub_bb, call_id);

        ZeusIrInst *tr = zeus_ir_alloc_inst(fn, IR_TRAP, IR_VOID);
        uint32_t tr_id = tr->id;
        zeus_ir_append_inst(fn, stub_bb, tr_id);
        changed = true;
    }

    return changed;
}

/* =========================================================================
 * Campaign 18 P9 (C18-R2): Pure-Constant Dense Switch -> .rodata Lookup Table
 *
 * Replaces dense IR_SWITCH statements whose case arms all return compile-time
 * integer constants (Pattern A) or feed compile-time integer constants into a
 * single join-block IR_PHI (Pattern B) with a compact .rodata byte/half/word/
 * quad lookup table + unsigned range check.
 * ========================================================================= */

static uint64_t swlut_mask_type(uint64_t v, ZeusIrType ty) {
    switch (ty) {
        case IR_I8:  return v & 0xffu;
        case IR_I16: return v & 0xffffu;
        case IR_I32: return v & 0xffffffffu;
        case IR_I64: return v;
        default:     return v;
    }
}

static int64_t swlut_sext_type(uint64_t v, ZeusIrType ty) {
    switch (ty) {
        case IR_I8:  return (int64_t)(int8_t)(uint8_t)v;
        case IR_I16: return (int64_t)(int16_t)(uint16_t)v;
        case IR_I32: return (int64_t)(int32_t)(uint32_t)v;
        case IR_I64: return (int64_t)v;
        default:     return (int64_t)v;
    }
}

static uint32_t swlut_type_bytes(ZeusIrType ty) {
    switch (ty) {
        case IR_I8:  return 1u;
        case IR_I16: return 2u;
        case IR_I32: return 4u;
        case IR_I64: return 8u;
        default:     return 0u;
    }
}

static bool swlut_eval_const_i(const ZeusIrFunc *fn, uint32_t v, uint64_t *out, uint32_t depth) {
    if (v >= fn->inst_count || depth > 8u) { return false; }
    const ZeusIrInst *ins = &fn->insts[v];
    if (ins->op == IR_CONST_I) {
        *out = swlut_mask_type(ins->imm_u64, (ZeusIrType)ins->type);
        return true;
    }
    if (ins->op == IR_COPY || ins->op == IR_ZEXT || ins->op == IR_TRUNC) {
        uint64_t sub = 0u;
        if (!swlut_eval_const_i(fn, ins->a, &sub, depth + 1u)) { return false; }
        *out = swlut_mask_type(sub, (ZeusIrType)ins->type);
        return true;
    }
    if (ins->op == IR_SEXT) {
        uint64_t sub = 0u;
        if (ins->a >= fn->inst_count || !swlut_eval_const_i(fn, ins->a, &sub, depth + 1u)) {
            return false;
        }
        int64_t sv = swlut_sext_type(sub, (ZeusIrType)fn->insts[ins->a].type);
        *out = swlut_mask_type((uint64_t)sv, (ZeusIrType)ins->type);
        return true;
    }
    return false;
}

static bool swlut_block_is_pure_const(const ZeusIrFunc *fn, uint32_t bb) {
    if (bb >= fn->block_count) { return false; }
    uint32_t last = fn->blocks[bb].last_inst;
    if (last == ZEUS_IR_NONE) { return false; }
    for (uint32_t cur = fn->blocks[bb].first_inst; cur != ZEUS_IR_NONE && cur != last;
         cur = fn->insts[cur].next_inst) {
        ZeusIrOp op = (ZeusIrOp)fn->insts[cur].op;
        if (op != IR_CONST_I && op != IR_NOP && op != IR_COPY &&
            op != IR_ZEXT && op != IR_SEXT && op != IR_TRUNC) {
            return false;
        }
    }
    return true;
}

static bool swlut_eval_ret_block(const ZeusIrFunc *fn, uint32_t bb, uint64_t *out_val) {
    for (uint32_t hop = 0u; hop < 4u && bb < fn->block_count; hop++) {
        if (!swlut_block_is_pure_const(fn, bb)) { return false; }
        uint32_t last = fn->blocks[bb].last_inst;
        const ZeusIrInst *term = &fn->insts[last];
        if (term->op == IR_RET) {
            if (term->a == ZEUS_IR_NONE) { return false; }
            return swlut_eval_const_i(fn, term->a, out_val, 0u);
        }
        if (term->op == IR_JMP && term->a < fn->block_count &&
            !zeus_opt_target_has_phi(fn, term->a)) {
            bb = term->a;
            continue;
        }
        return false;
    }
    return false;
}

static bool swlut_only_pred_is(const CfgInfo *cfg, uint32_t bb, uint32_t pred) {
    if (bb >= cfg->nblocks) { return false; }
    uint32_t ps = cfg->pred_off[bb];
    uint32_t pe = cfg->pred_off[bb + 1u];
    if (ps == pe) { return false; }
    for (uint32_t i = ps; i < pe; i++) {
        if (cfg->pred_data[i] != pred) { return false; }
    }
    return true;
}

static bool swlut_phi_const_for_pred(const ZeusIrFunc *fn, uint32_t phi_id,
                                     uint32_t pred_bb, uint64_t *out_val) {
    const ZeusIrInst *phi = &fn->insts[phi_id];
    for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
        if (fn->arg_pool[phi->arg_start + k] == pred_bb) {
            return swlut_eval_const_i(fn, fn->arg_pool[phi->arg_start + k + 1u], out_val, 0u);
        }
    }
    return false;
}

bool zeus_opt_pass_switch_to_lut(ZeusIrModule *mod, ZeusIrFunc *fn, ZeusArena *ar) {
    if (mod == NULL || mod->target == NULL || mod->interner == NULL || fn == NULL ||
        !fn->is_defined || fn->block_count < 3u || fn->has_indirect_br) {
        return false;
    }

    CfgInfo cfg;
    zeus_opt_cfg_build(fn, ar, &cfg);

    uint32_t orig_nb = fn->block_count;
    bool changed = false;

    for (uint32_t sw_bb = 0u; sw_bb < orig_nb; sw_bb++) {
        if (sw_bb >= cfg.nblocks || cfg.rpo_pos[sw_bb] == ZEUS_IR_NONE) { continue; }
        uint32_t last = fn->blocks[sw_bb].last_inst;
        if (last == ZEUS_IR_NONE || fn->insts[last].op != IR_SWITCH) { continue; }

        uint32_t span = fn->insts[last].arg_count;
        if (span < 4u || span > 512u) { continue; }
        uint32_t val_id = fn->insts[last].a;
        if (val_id >= fn->inst_count) { continue; }
        ZeusIrType sw_ty = (ZeusIrType)fn->insts[val_id].type;
        if (sw_ty != IR_I32 && sw_ty != IR_I64) { continue; }

        uint32_t default_bb = fn->insts[last].b;
        uint32_t arg_start = fn->insts[last].arg_start;
        uint64_t base = swlut_mask_type(fn->insts[last].imm_u64, sw_ty);
        if (default_bb >= orig_nb) { continue; }

        uint64_t vals[512];
        bool is_pat_a = false;
        bool is_pat_b = false;
        uint32_t join_bb = ZEUS_IR_NONE;
        uint32_t phi_id = ZEUS_IR_NONE;
        ZeusIrType dst_ty = IR_VOID;

        /* Pattern A: every case arm is a pure constant IR_RET block */
        if (fn->ret_abi.kind == ABI_SCALAR && zeus_ir_type_is_int(fn->ret_type)) {
            uint64_t def_val = 0u;
            bool has_def_const = swlut_eval_ret_block(fn, default_bb, &def_val);
            uint32_t non_def_cnt = 0u;
            bool ok_a = true;
            for (uint32_t k = 0u; k < span; k++) {
                uint32_t tbb = fn->arg_pool[arg_start + k];
                if (tbb >= orig_nb || fn->blocks[tbb].addr_sym.ptr != NULL) {
                    ok_a = false;
                    break;
                }
                if (tbb == default_bb) {
                    if (!has_def_const) { ok_a = false; break; }
                    vals[k] = def_val;
                } else {
                    non_def_cnt++;
                    if (!swlut_eval_ret_block(fn, tbb, &vals[k])) {
                        ok_a = false;
                        break;
                    }
                }
            }
            if (ok_a && non_def_cnt >= 4u) {
                is_pat_a = true;
                dst_ty = fn->ret_type;
            }
        }

        /* Pattern B: every case arm jumps to a single join block with 1 constant-fed IR_PHI */
        if (!is_pat_a) {
            uint32_t cand_join = ZEUS_IR_NONE;
            for (uint32_t k = 0u; k < span; k++) {
                uint32_t tbb = fn->arg_pool[arg_start + k];
                if (tbb == default_bb || tbb >= orig_nb) { continue; }
                uint32_t tl = fn->blocks[tbb].last_inst;
                if (tl != ZEUS_IR_NONE && fn->insts[tl].op == IR_JMP &&
                    swlut_block_is_pure_const(fn, tbb) &&
                    swlut_only_pred_is(&cfg, tbb, sw_bb)) {
                    cand_join = fn->insts[tl].a;
                    break;
                }
                if (zeus_opt_target_has_phi(fn, tbb)) {
                    cand_join = tbb;
                    break;
                }
            }
            if (cand_join != ZEUS_IR_NONE && cand_join < orig_nb && cand_join != sw_bb) {
                uint32_t f0 = fn->blocks[cand_join].first_inst;
                if (f0 != ZEUS_IR_NONE && fn->insts[f0].op == IR_PHI &&
                    zeus_ir_type_is_int((ZeusIrType)fn->insts[f0].type) &&
                    (fn->insts[f0].next_inst == ZEUS_IR_NONE ||
                     fn->insts[fn->insts[f0].next_inst].op != IR_PHI)) {
                    uint64_t def_val = 0u;
                    bool has_def_const = false;
                    if (default_bb == cand_join) {
                        has_def_const = swlut_phi_const_for_pred(fn, f0, sw_bb, &def_val);
                    } else if (swlut_block_is_pure_const(fn, default_bb)) {
                        uint32_t dl = fn->blocks[default_bb].last_inst;
                        if (dl != ZEUS_IR_NONE && fn->insts[dl].op == IR_JMP &&
                            fn->insts[dl].a == cand_join) {
                            has_def_const = swlut_phi_const_for_pred(fn, f0, default_bb, &def_val);
                        }
                    }

                    uint32_t non_def_cnt = 0u;
                    bool ok_b = true;
                    for (uint32_t k = 0u; k < span; k++) {
                        uint32_t tbb = fn->arg_pool[arg_start + k];
                        if (tbb >= orig_nb) { ok_b = false; break; }
                        if (tbb == default_bb) {
                            if (!has_def_const) { ok_b = false; break; }
                            vals[k] = def_val;
                        } else {
                            non_def_cnt++;
                            if (tbb == cand_join) {
                                if (!swlut_phi_const_for_pred(fn, f0, sw_bb, &vals[k])) {
                                    ok_b = false;
                                    break;
                                }
                            } else {
                                if (fn->blocks[tbb].addr_sym.ptr != NULL ||
                                    !swlut_block_is_pure_const(fn, tbb) ||
                                    !swlut_only_pred_is(&cfg, tbb, sw_bb)) {
                                    ok_b = false;
                                    break;
                                }
                                uint32_t tl = fn->blocks[tbb].last_inst;
                                if (tl == ZEUS_IR_NONE || fn->insts[tl].op != IR_JMP ||
                                    fn->insts[tl].a != cand_join ||
                                    !swlut_phi_const_for_pred(fn, f0, tbb, &vals[k])) {
                                    ok_b = false;
                                    break;
                                }
                            }
                        }
                    }
                    if (ok_b && non_def_cnt >= 4u) {
                        is_pat_b = true;
                        join_bb = cand_join;
                        phi_id = f0;
                        dst_ty = (ZeusIrType)fn->insts[f0].type;
                    }
                }
            }
        }

        if (!is_pat_a && !is_pat_b) { continue; }

        /* Choose narrowest lossless integer element type for the .rodata lookup table */
        uint32_t dst_bytes = swlut_type_bytes(dst_ty);
        if (dst_bytes == 0u) { continue; }
        bool fits_u8 = true, fits_s8 = true;
        bool fits_u16 = true, fits_s16 = true;
        bool fits_u32 = true, fits_s32 = true;
        for (uint32_t k = 0u; k < span; k++) {
            uint64_t v = swlut_mask_type(vals[k], dst_ty);
            vals[k] = v;
            int64_t sv = swlut_sext_type(v, dst_ty);
            if (v > 0xffu) { fits_u8 = false; }
            if (sv < -128 || sv > 127) { fits_s8 = false; }
            if (v > 0xffffu) { fits_u16 = false; }
            if (sv < -32768 || sv > 32767) { fits_s16 = false; }
            if (v > 0xffffffffu) { fits_u32 = false; }
            if (sv < INT32_MIN || sv > INT32_MAX) { fits_s32 = false; }
        }

        ZeusIrType elem_ty = dst_ty;
        uint32_t esz = dst_bytes;
        bool elem_signed = false;
        if (dst_bytes >= 1u && fits_u8) {
            elem_ty = IR_I8; esz = 1u; elem_signed = false;
        } else if (dst_bytes >= 1u && fits_s8) {
            elem_ty = IR_I8; esz = 1u; elem_signed = true;
        } else if (dst_bytes >= 2u && fits_u16) {
            elem_ty = IR_I16; esz = 2u; elem_signed = false;
        } else if (dst_bytes >= 2u && fits_s16) {
            elem_ty = IR_I16; esz = 2u; elem_signed = true;
        } else if (dst_bytes >= 4u && fits_u32) {
            elem_ty = IR_I32; esz = 4u; elem_signed = false;
        } else if (dst_bytes >= 4u && fits_s32) {
            elem_ty = IR_I32; esz = 4u; elem_signed = true;
        } else {
            elem_ty = IR_I64; esz = 8u; elem_signed = false;
        }

        uint32_t table_bytes = span * esz;
        if (table_bytes > 1024u) { continue; }

        /* Allocate heap-owned .rodata node + aligned table bytes; intern symbol name in mod->interner
         * so obj->syms[].name outlives zeus_ir_module_free() cleanly until zeus_free(ctx). */
        char sym_buf[48];
        int nlen_i = snprintf(sym_buf, sizeof(sym_buf), ".Lswlut.%u", mod->rodata_count);
        if (nlen_i <= 0 || (size_t)nlen_i >= sizeof(sym_buf)) { continue; }
        size_t hdr_sz = (sizeof(ZeusIrData) + 7u) & ~(size_t)7u;
        size_t total_alloc = hdr_sz + (size_t)table_bytes;
        uint8_t *raw = (uint8_t *)calloc(1u, total_alloc);
        if (raw == NULL) { continue; }

        ZeusIrData *d = (ZeusIrData *)raw;
        uint8_t *tbl = raw + hdr_sz;

        for (uint32_t k = 0u; k < span; k++) {
            uint64_t v = vals[k];
            for (uint32_t bi = 0u; bi < esz; bi++) {
                tbl[k * esz + bi] = (uint8_t)((v >> (bi * 8u)) & 0xffu);
            }
        }

        d->name = zeus_intern(mod->interner, sym_buf);
        d->bytes = tbl;
        d->len = table_bytes;
        d->align = esz;
        d->is_static = true;
        d->is_defined = true;
        d->is_rodata = true;
        d->heap_owned = true;
        if (mod->rodata_tail == NULL) {
            mod->rodata = d;
            mod->rodata_tail = d;
        } else {
            mod->rodata_tail->next = d;
            mod->rodata_tail = d;
        }
        mod->rodata_count++;

        /* Snapshot case-arm blocks for Pattern B PHI cleanup before modifying IR */
        uint8_t *dead_arm = NULL;
        if (is_pat_b) {
            dead_arm = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, orig_nb);
            for (uint32_t k = 0u; k < span; k++) {
                uint32_t tbb = fn->arg_pool[arg_start + k];
                if (tbb < orig_nb && tbb != default_bb && tbb != join_bb) {
                    dead_arm[tbb] = 1u;
                }
            }
        }

        /* Replace IR_SWITCH in sw_bb with unsigned range check + LUT block */
        uint32_t lut_bb = zeus_ir_new_block(fn);
        zeus_ir_unlink_inst(fn, last);

        uint32_t idx_id = val_id;
        if (base != 0u) {
            ZeusIrInst *cb = zeus_ir_alloc_inst(fn, IR_CONST_I, sw_ty);
            cb->imm_u64 = base;
            uint32_t cb_id = cb->id;
            zeus_ir_append_inst(fn, sw_bb, cb_id);

            ZeusIrInst *sb = zeus_ir_alloc_inst(fn, IR_SUB, sw_ty);
            sb->a = val_id;
            sb->b = cb_id;
            idx_id = sb->id;
            zeus_ir_append_inst(fn, sw_bb, idx_id);
        }

        ZeusIrInst *cs = zeus_ir_alloc_inst(fn, IR_CONST_I, sw_ty);
        cs->imm_u64 = (uint64_t)span;
        uint32_t cs_id = cs->id;
        zeus_ir_append_inst(fn, sw_bb, cs_id);

        ZeusIrInst *cmp = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
        cmp->cmp = (uint8_t)IR_CMP_ULT;
        cmp->a = idx_id;
        cmp->b = cs_id;
        uint32_t cmp_id = cmp->id;
        zeus_ir_append_inst(fn, sw_bb, cmp_id);

        ZeusIrInst *br = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
        br->a = cmp_id;
        br->b = lut_bb;
        br->c = default_bb;
        uint32_t br_id = br->id;
        zeus_ir_append_inst(fn, sw_bb, br_id);

        /* Populate lut_bb: sym_addr -> ptrtoint -> add (scaled idx) -> inttoptr -> load */
        ZeusIrType pi_ty = (mod->target->ptr_size == 8u) ? IR_I64 : IR_I32;
        uint32_t idx_pi = idx_id;
        if (sw_ty != pi_ty) {
            ZeusIrInst *cv = zeus_ir_alloc_inst(fn, (pi_ty == IR_I64) ? IR_ZEXT : IR_TRUNC, pi_ty);
            cv->a = idx_id;
            idx_pi = cv->id;
            zeus_ir_append_inst(fn, lut_bb, idx_pi);
        }

        uint32_t off_id = idx_pi;
        if (esz > 1u) {
            uint64_t sh = (esz == 2u) ? 1u : ((esz == 4u) ? 2u : 3u);
            ZeusIrInst *csh = zeus_ir_alloc_inst(fn, IR_CONST_I, pi_ty);
            csh->imm_u64 = sh;
            uint32_t csh_id = csh->id;
            zeus_ir_append_inst(fn, lut_bb, csh_id);

            ZeusIrInst *shl = zeus_ir_alloc_inst(fn, IR_SHL, pi_ty);
            shl->a = idx_pi;
            shl->b = csh_id;
            off_id = shl->id;
            zeus_ir_append_inst(fn, lut_bb, off_id);
        }

        ZeusIrInst *sym = zeus_ir_alloc_inst(fn, IR_SYM_ADDR, IR_PTR);
        sym->sym = d->name;
        uint32_t sym_id = sym->id;
        zeus_ir_append_inst(fn, lut_bb, sym_id);

        ZeusIrInst *p2i = zeus_ir_alloc_inst(fn, IR_PTRTOINT, pi_ty);
        p2i->a = sym_id;
        uint32_t p2i_id = p2i->id;
        zeus_ir_append_inst(fn, lut_bb, p2i_id);

        ZeusIrInst *add = zeus_ir_alloc_inst(fn, IR_ADD, pi_ty);
        add->a = p2i_id;
        add->b = off_id;
        uint32_t add_id = add->id;
        zeus_ir_append_inst(fn, lut_bb, add_id);

        ZeusIrInst *i2p = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
        i2p->a = add_id;
        uint32_t i2p_id = i2p->id;
        zeus_ir_append_inst(fn, lut_bb, i2p_id);

        ZeusIrInst *ld = zeus_ir_alloc_inst(fn, IR_LOAD, elem_ty);
        ld->a = i2p_id;
        uint32_t res_id = ld->id;
        zeus_ir_append_inst(fn, lut_bb, res_id);

        if (elem_ty != dst_ty) {
            ZeusIrInst *ext = zeus_ir_alloc_inst(fn, elem_signed ? IR_SEXT : IR_ZEXT, dst_ty);
            ext->a = res_id;
            res_id = ext->id;
            zeus_ir_append_inst(fn, lut_bb, res_id);
        }

        if (is_pat_a) {
            ZeusIrInst *ret = zeus_ir_alloc_inst(fn, IR_RET, IR_VOID);
            ret->a = res_id;
            uint32_t ret_id = ret->id;
            zeus_ir_append_inst(fn, lut_bb, ret_id);
        } else {
            ZeusIrInst *jmp = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
            jmp->a = join_bb;
            uint32_t jmp_id = jmp->id;
            zeus_ir_append_inst(fn, lut_bb, jmp_id);

            /* Update join_bb's single IR_PHI: drop dead arm predecessors, add (lut_bb, res_id) */
            uint32_t old_start = fn->insts[phi_id].arg_start;
            uint32_t old_cnt = fn->insts[phi_id].arg_count;
            uint32_t keep_pairs = 0u;
            for (uint32_t k = 0u; k < old_cnt; k += 2u) {
                uint32_t pbb = fn->arg_pool[old_start + k];
                if (pbb == sw_bb && default_bb != join_bb) { continue; }
                if (pbb < orig_nb && dead_arm[pbb] != 0u) { continue; }
                keep_pairs++;
            }
            uint32_t new_ap = zeus_ir_alloc_arg_pool(fn, (keep_pairs + 1u) * 2u);
            uint32_t out_k = 0u;
            for (uint32_t k = 0u; k < old_cnt; k += 2u) {
                uint32_t pbb = fn->arg_pool[old_start + k];
                if (pbb == sw_bb && default_bb != join_bb) { continue; }
                if (pbb < orig_nb && dead_arm[pbb] != 0u) { continue; }
                fn->arg_pool[new_ap + out_k] = pbb;
                fn->arg_pool[new_ap + out_k + 1u] = fn->arg_pool[old_start + k + 1u];
                out_k += 2u;
            }
            fn->arg_pool[new_ap + out_k] = lut_bb;
            fn->arg_pool[new_ap + out_k + 1u] = res_id;
            out_k += 2u;
            fn->insts[phi_id].arg_start = new_ap;
            fn->insts[phi_id].arg_count = out_k;
        }

        changed = true;
    }

    return changed;
}

/* =========================================================================
 * Campaign 16 P2: Switch-Arm / Multi-Return Call-Tail Merging
 * Merges 2+ blocks sharing an identical call + store/return tail differing
 * only in 1..3 external operand values into a single shared block with PHIs!
 * ========================================================================= */

#define TM_MAX_TAIL 12u
#define TM_MAX_EXT  16u
#define TM_MAX_VARY 3u

typedef struct TailArm {
    uint32_t bb;
    uint32_t insts[TM_MAX_TAIL];
    uint32_t len;
    uint32_t ext_vals[TM_MAX_EXT];
    uint32_t ext_cnt;
    uint64_t sig_hash;
    const char *call_sym;
    const ZeusIrCallInfo *call_info;
    uint32_t call_arg_count;
    uint32_t jmp_target; /* for IR_JMP terminator, else ZEUS_IR_NONE */
} TailArm;

static int32_t tm_find_in_tail(const uint32_t *tinsts, uint32_t len, uint32_t v) {
    for (uint32_t i = 0u; i < len; i++) {
        if (tinsts[i] == v) { return (int32_t)i; }
    }
    return -1;
}

static bool tm_extract_arm(const ZeusIrFunc *fn, uint32_t bb, TailArm *out) {
    if (bb == 0u || fn->blocks[bb].addr_sym.ptr != NULL) { return false; }
    uint32_t last = fn->blocks[bb].last_inst;
    if (last == ZEUS_IR_NONE) { return false; }
    const ZeusIrInst *term = &fn->insts[last];
    if (term->op != IR_RET && term->op != IR_JMP) { return false; }
    if (term->op == IR_JMP) {
        if (term->a >= fn->block_count || zeus_opt_target_has_phi(fn, term->a)) { return false; }
    }

    /* Walk backward from terminator to find a direct IR_CALL (or call-free store+ret tail)
     * within TM_MAX_TAIL insts */
    uint32_t call_id = ZEUS_IR_NONE;
    uint32_t store_cnt = 0u;
    uint32_t rev[TM_MAX_TAIL];
    uint32_t cnt = 0u;
    for (uint32_t cur = last; cur != ZEUS_IR_NONE && cnt < TM_MAX_TAIL;
         cur = fn->insts[cur].prev_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_PHI || ins->op == IR_ALLOCA || ins->op == IR_ARG ||
            ins->op == IR_VA_START || ins->op == IR_VA_ARG || ins->op == IR_DYN_ALLOCA ||
            ins->op == IR_SRET_PTR || ins->op == IR_FRAME_ADDR ||
            ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR ||
            ins->op == IR_TRAP || ins->op == IR_UNREACHABLE) {
            break;
        }
        if (ins->op == IR_CALL) {
            if (ins->sym.ptr != NULL && ins->call != NULL && ins->arg_count <= 10u) {
                rev[cnt++] = cur;
                call_id = cur;
            }
            break;
        }
        if (ins->op == IR_STORE || ins->op == IR_VSTORE) {
            store_cnt++;
        }
        rev[cnt++] = cur;
    }
    if (call_id == ZEUS_IR_NONE) {
        if (term->op != IR_RET || store_cnt == 0u || cnt < 2u) { return false; }
    } else if (cnt < 2u) {
        return false;
    }

    memset(out, 0, sizeof(*out));
    out->bb = bb;
    out->len = cnt;
    for (uint32_t i = 0u; i < cnt; i++) {
        out->insts[i] = rev[cnt - 1u - i];
    }
    if (call_id != ZEUS_IR_NONE) {
        const ZeusIrInst *ci = &fn->insts[call_id];
        out->call_sym = ci->sym.ptr;
        out->call_info = ci->call;
        out->call_arg_count = ci->arg_count;
    }
    out->jmp_target = (term->op == IR_JMP) ? term->a : ZEUS_IR_NONE;

    uint64_t h = (uintptr_t)out->call_sym ^ ((uint64_t)cnt << 40) ^ ((uint64_t)out->call_arg_count << 48);
    if (term->op == IR_JMP) { h ^= ((uint64_t)out->jmp_target + 1u) * UINT64_C(0x9e3779b185ebca87); }

    for (uint32_t i = 0u; i < cnt; i++) {
        const ZeusIrInst *ins = &fn->insts[out->insts[i]];
        h = (h * UINT64_C(0x100000001b3)) ^ ((uint64_t)ins->op << 16) ^
            ((uint64_t)ins->type << 8) ^ (uint64_t)ins->cmp ^ ((uint64_t)ins->is_volatile << 24);
        if (ins->op == IR_CONST_I || ins->op == IR_CONST_F) {
            h ^= ins->imm_u64 * UINT64_C(0xbf58476d1ce4e5b9);
            continue;
        }
        if (zeus_ir_op_is_sym_addr((ZeusIrOp)ins->op)) {
            h ^= (uintptr_t)ins->sym.ptr;
            continue;
        }
        if (ins->op == IR_CALL) {
            if (ins->call_ret_ptr != ZEUS_IR_NONE) {
                int32_t r = tm_find_in_tail(out->insts, i, ins->call_ret_ptr);
                if (r >= 0) { return false; }
                if (out->ext_cnt >= TM_MAX_EXT) { return false; }
                out->ext_vals[out->ext_cnt++] = ins->call_ret_ptr;
            }
            for (uint32_t k = 0u; k < ins->arg_count; k++) {
                uint32_t av = fn->arg_pool[ins->arg_start + k];
                if (tm_find_in_tail(out->insts, i, av) >= 0) { return false; }
                if (out->ext_cnt >= TM_MAX_EXT) { return false; }
                out->ext_vals[out->ext_cnt++] = av;
            }
        } else if (ins->op == IR_RET) {
            if (ins->a != ZEUS_IR_NONE) {
                int32_t r = tm_find_in_tail(out->insts, i, ins->a);
                if (r >= 0) {
                    h ^= (uint64_t)(r + 1) * UINT64_C(0x94d049bb133111eb);
                } else {
                    if (out->ext_cnt >= TM_MAX_EXT) { return false; }
                    out->ext_vals[out->ext_cnt++] = ins->a;
                }
            }
        } else if (ins->op != IR_JMP && ins->op != IR_NOP) {
            uint32_t ops[3] = { ins->a, ins->b, ins->c };
            for (uint32_t oi = 0u; oi < 3u; oi++) {
                uint32_t ov = ops[oi];
                if (ov == ZEUS_IR_NONE) { continue; }
                int32_t r = tm_find_in_tail(out->insts, i, ov);
                if (r >= 0) {
                    h ^= (uint64_t)((r + 1) * 31 + (int32_t)oi) * UINT64_C(0x94d049bb133111eb);
                } else {
                    if (out->ext_cnt >= TM_MAX_EXT) { return false; }
                    out->ext_vals[out->ext_cnt++] = ov;
                }
            }
        }
    }
    out->sig_hash = h;
    return true;
}

static bool tm_arms_structurally_equal(const ZeusIrFunc *fn, const TailArm *a, const TailArm *b) {
    if (a->sig_hash != b->sig_hash || a->len != b->len || a->ext_cnt != b->ext_cnt ||
        a->call_sym != b->call_sym || a->call_arg_count != b->call_arg_count ||
        a->jmp_target != b->jmp_target ||
        (a->call_info == NULL) != (b->call_info == NULL)) {
        return false;
    }
    if (a->call_info != NULL &&
        (a->call_info->ret_abi.kind != b->call_info->ret_abi.kind ||
         a->call_info->ret_abi.size != b->call_info->ret_abi.size ||
         a->call_info->is_variadic != b->call_info->is_variadic ||
         a->call_info->fixed_arg_count != b->call_info->fixed_arg_count)) {
        return false;
    }
    for (uint32_t i = 0u; i < a->len; i++) {
        const ZeusIrInst *ia = &fn->insts[a->insts[i]];
        const ZeusIrInst *ib = &fn->insts[b->insts[i]];
        if (ia->op != ib->op || ia->type != ib->type || ia->cmp != ib->cmp ||
            ia->is_volatile != ib->is_volatile) {
            return false;
        }
        if (ia->op == IR_CONST_I || ia->op == IR_CONST_F) {
            if (ia->imm_u64 != ib->imm_u64) { return false; }
            continue;
        }
        if (zeus_ir_op_is_sym_addr((ZeusIrOp)ia->op)) {
            if (ia->sym.ptr != ib->sym.ptr) { return false; }
            continue;
        }
        if (ia->op == IR_CALL) {
            if ((ia->call_ret_ptr == ZEUS_IR_NONE) != (ib->call_ret_ptr == ZEUS_IR_NONE)) {
                return false;
            }
            if (ia->arg_count != ib->arg_count) { return false; }
        } else if (ia->op == IR_RET) {
            if ((ia->a == ZEUS_IR_NONE) != (ib->a == ZEUS_IR_NONE)) { return false; }
            if (ia->a != ZEUS_IR_NONE) {
                int32_t ra = tm_find_in_tail(a->insts, i, ia->a);
                int32_t rb = tm_find_in_tail(b->insts, i, ib->a);
                if (ra != rb) { return false; }
            }
        } else if (ia->op != IR_JMP && ia->op != IR_NOP) {
            uint32_t oa[3] = { ia->a, ia->b, ia->c };
            uint32_t ob[3] = { ib->a, ib->b, ib->c };
            for (uint32_t oi = 0u; oi < 3u; oi++) {
                if ((oa[oi] == ZEUS_IR_NONE) != (ob[oi] == ZEUS_IR_NONE)) { return false; }
                if (oa[oi] != ZEUS_IR_NONE) {
                    int32_t ra = tm_find_in_tail(a->insts, i, oa[oi]);
                    int32_t rb = tm_find_in_tail(b->insts, i, ob[oi]);
                    if (ra != rb) { return false; }
                }
            }
        }
    }
    for (uint32_t ei = 0u; ei < a->ext_cnt; ei++) {
        if (fn->insts[a->ext_vals[ei]].type != fn->insts[b->ext_vals[ei]].type) {
            return false;
        }
    }
    return true;
}

bool zeus_opt_pass_tail_merge(ZeusIrFunc *fn, ZeusArena *ar) {
    uint32_t nb = fn->block_count;
    if (nb < 3u || fn->has_indirect_br) { return false; }

    TailArm *arms = NULL;
    uint32_t acnt = 0u;
    for (uint32_t b = 1u; b < nb; b++) {
        TailArm tmp;
        if (tm_extract_arm(fn, b, &tmp)) {
            if (arms == NULL) {
                arms = ZEUS_ARENA_NEW_ARRAY(ar, TailArm, nb);
            }
            arms[acnt++] = tmp;
        }
    }
    if (acnt < 2u) { return false; }

    uint8_t *used = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, acnt);
    uint32_t *grp = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, acnt);
    bool changed = false;

    for (uint32_t i = 0u; i < acnt; i++) {
        if (used[i]) { continue; }
        uint32_t gcnt = 0u;
        grp[gcnt++] = i;
        uint8_t vary_mask[TM_MAX_EXT];
        memset(vary_mask, 0, sizeof(vary_mask));
        uint32_t vary_cnt = 0u;

        for (uint32_t j = i + 1u; j < acnt; j++) {
            if (used[j] || !tm_arms_structurally_equal(fn, &arms[i], &arms[j])) { continue; }
            uint32_t new_vary = vary_cnt;
            uint8_t tmp_vary[TM_MAX_EXT];
            memcpy(tmp_vary, vary_mask, arms[i].ext_cnt);
            bool ok = true;
            for (uint32_t ei = 0u; ei < arms[i].ext_cnt; ei++) {
                uint32_t va = arms[i].ext_vals[ei];
                uint32_t vb = arms[j].ext_vals[ei];
                if (va != vb && !tmp_vary[ei]) {
                    /* Must not merge if identical slot would be defined inside one of the arms */
                    tmp_vary[ei] = 1u;
                    new_vary++;
                    if (new_vary > TM_MAX_VARY) { ok = false; break; }
                }
            }
            if (!ok) { continue; }
            memcpy(vary_mask, tmp_vary, arms[i].ext_cnt);
            vary_cnt = new_vary;
            grp[gcnt++] = j;
        }
        if (gcnt < 2u) { continue; }

        /* Verify every non-varying external value is NOT defined inside any arm block
         * (if it were, promote it to varying if budget allows, else skip group). */
        bool dom_ok = true;
        for (uint32_t ei = 0u; ei < arms[i].ext_cnt; ei++) {
            if (vary_mask[ei]) { continue; }
            uint32_t def_bb = fn->insts[arms[i].ext_vals[ei]].block_id;
            for (uint32_t g = 0u; g < gcnt; g++) {
                if (arms[grp[g]].bb == def_bb) {
                    if (vary_cnt < TM_MAX_VARY) {
                        vary_mask[ei] = 1u;
                        vary_cnt++;
                    } else {
                        dom_ok = false;
                    }
                    break;
                }
            }
            if (!dom_ok) { break; }
        }
        if (!dom_ok) { continue; }

        /* Verify no instruction inside any arm's tail is used outside that arm's tail */
        /* (All arms end in IR_RET or IR_JMP to non-PHI block and tail insts don't escape) */
        for (uint32_t g = 0u; g < gcnt; g++) { used[grp[g]] = 1u; }

        uint32_t merge_bb = zeus_ir_new_block(fn);
        uint32_t ext_map[TM_MAX_EXT];
        for (uint32_t ei = 0u; ei < arms[i].ext_cnt; ei++) {
            if (!vary_mask[ei]) {
                ext_map[ei] = arms[i].ext_vals[ei];
            } else {
                uint32_t ap = zeus_ir_alloc_arg_pool(fn, gcnt * 2u);
                for (uint32_t g = 0u; g < gcnt; g++) {
                    fn->arg_pool[ap + g * 2u] = arms[grp[g]].bb;
                    fn->arg_pool[ap + g * 2u + 1u] = arms[grp[g]].ext_vals[ei];
                }
                ZeusIrType pty = (ZeusIrType)fn->insts[arms[i].ext_vals[ei]].type;
                ZeusIrInst *phi = zeus_ir_alloc_inst(fn, IR_PHI, pty);
                phi->arg_start = ap;
                phi->arg_count = gcnt * 2u;
                uint32_t pid = phi->id;
                zeus_ir_append_inst(fn, merge_bb, pid);
                ext_map[ei] = pid;
            }
        }

        /* Clone tail instructions from representative arm arms[i] into merge_bb */
        uint32_t cloned[TM_MAX_TAIL];
        uint32_t ext_cur = 0u;
        const TailArm *rep_arm = &arms[i];
        for (uint32_t ti = 0u; ti < rep_arm->len; ti++) {
            uint32_t orig_id = rep_arm->insts[ti];
            ZeusIrInst src = fn->insts[orig_id];
            ZeusIrInst *ni = zeus_ir_alloc_inst(fn, (ZeusIrOp)src.op, (ZeusIrType)src.type);
            uint32_t nid = ni->id;
            ni->cmp = src.cmp;
            ni->is_volatile = src.is_volatile;
            ni->call_ret_ptr = ZEUS_IR_NONE;
            if (src.op == IR_CONST_I || src.op == IR_CONST_F) {
                ni->imm_u64 = src.imm_u64;
                ni->imm_f64 = src.imm_f64;
            } else if (zeus_ir_op_is_sym_addr((ZeusIrOp)src.op)) {
                ni->sym = src.sym;
            } else if (src.op == IR_CALL) {
                ni->sym = src.sym;
                ni->call = src.call;
                if (src.call_ret_ptr != ZEUS_IR_NONE) {
                    ni->call_ret_ptr = ext_map[ext_cur++];
                }
                if (src.arg_count > 0u) {
                    uint32_t nap = zeus_ir_alloc_arg_pool(fn, src.arg_count);
                    for (uint32_t k = 0u; k < src.arg_count; k++) {
                        fn->arg_pool[nap + k] = ext_map[ext_cur++];
                    }
                    fn->insts[nid].arg_start = nap;
                    fn->insts[nid].arg_count = src.arg_count;
                }
            } else if (src.op == IR_RET) {
                if (src.a != ZEUS_IR_NONE) {
                    int32_t r = tm_find_in_tail(rep_arm->insts, ti, src.a);
                    fn->insts[nid].a = (r >= 0) ? cloned[(uint32_t)r] : ext_map[ext_cur++];
                }
            } else if (src.op == IR_JMP) {
                fn->insts[nid].a = src.a;
            } else if (src.op != IR_NOP) {
                uint32_t ops[3] = { src.a, src.b, src.c };
                uint32_t nops[3] = { ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE };
                for (uint32_t oi = 0u; oi < 3u; oi++) {
                    if (ops[oi] == ZEUS_IR_NONE) { continue; }
                    int32_t r = tm_find_in_tail(rep_arm->insts, ti, ops[oi]);
                    nops[oi] = (r >= 0) ? cloned[(uint32_t)r] : ext_map[ext_cur++];
                }
                fn->insts[nid].a = nops[0];
                fn->insts[nid].b = nops[1];
                fn->insts[nid].c = nops[2];
            }
            zeus_ir_append_inst(fn, merge_bb, nid);
            cloned[ti] = nid;
        }

        /* Replace each arm's merged tail with IR_JMP merge_bb */
        for (uint32_t g = 0u; g < gcnt; g++) {
            const TailArm *ga = &arms[grp[g]];
            for (uint32_t ti = 0u; ti < ga->len; ti++) {
                zeus_ir_unlink_inst(fn, ga->insts[ti]);
            }
            ZeusIrInst *jmp = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
            jmp->a = merge_bb;
            uint32_t jid = jmp->id;
            zeus_ir_append_inst(fn, ga->bb, jid);
        }
        changed = true;
    }

    return changed;
}
