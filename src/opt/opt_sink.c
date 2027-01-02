#include "opt/opt_internal.h"

/* =========================================================================
 * Pass 7b: Address-Mode Sinking (CodeGenPrepare for ARM64 [base, #off])
 * ========================================================================= */

static void sink_unlink_if_dead(ZeusIrFunc *fn, uint32_t *uses, uint32_t ninst, uint32_t id) {
    uint32_t stk[16];
    uint32_t top = 0u;
    if (id < ninst && uses[id] > 0u) {
        uses[id]--;
        if (uses[id] == 0u) { stk[top++] = id; }
    }
    while (top > 0u) {
        uint32_t u = stk[--top];
        const ZeusIrInst *ins = &fn->insts[u];
        if (ins->block_id == ZEUS_IR_NONE) { continue; }
        ZeusIrOp op = ins->op;
        if (op != IR_INTTOPTR && op != IR_ADD && op != IR_SUB &&
            op != IR_PTRTOINT && op != IR_CONST_I && op != IR_SHL &&
            op != IR_ZEXT && op != IR_SEXT) {
            continue;
        }
        uint32_t a = ins->a, b = ins->b;
        zeus_ir_unlink_inst(fn, u);
        if (op != IR_CONST_I) {
            if (a < ninst && uses[a] > 0u && --uses[a] == 0u && top < 16u) { stk[top++] = a; }
            if (b < ninst && uses[b] > 0u && --uses[b] == 0u && top < 16u) { stk[top++] = b; }
        }
    }
}

bool zeus_opt_pass_sink_addr(ZeusIrFunc *fn, ZeusArena *ar) {
    uint32_t ninst = fn->inst_count;
    if (ninst == 0u || fn->block_count == 0u) { return false; }

    /* Fast pre-check: require at least one LOAD/STORE/VLOAD/VSTORE whose pointer is IR_INTTOPTR */
    bool has_cand = false;
    for (uint32_t b = 0u; b < fn->block_count && !has_cand; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            ZeusIrOp op = fn->insts[cur].op;
            if ((op == IR_LOAD || op == IR_STORE || op == IR_VLOAD || op == IR_VSTORE) &&
                fn->insts[cur].a < ninst && fn->insts[fn->insts[cur].a].op == IR_INTTOPTR) {
                has_cand = true;
                break;
            }
        }
    }
    if (!has_cand) { return false; }

    uint32_t *uses = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
    uint8_t *is_backedge_phi_val = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst);
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                    if (v < ninst) {
                        uses[v]++;
                        if (fn->insts[v].block_id != ZEUS_IR_NONE && b <= fn->insts[v].block_id) {
                            is_backedge_phi_val[v] = 1u;
                        }
                    }
                }
            } else if (ins->op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < ninst) { uses[ins->a]++; }
                if (ins->call_ret_ptr < ninst) { uses[ins->call_ret_ptr]++; }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k];
                    if (v < ninst) { uses[v]++; }
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                if (ins->a < ninst) { uses[ins->a]++; }
            } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                       ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                       ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                       ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                if (ins->a < ninst) { uses[ins->a]++; }
                if (ins->b < ninst) { uses[ins->b]++; }
                if (ins->c < ninst) { uses[ins->c]++; }
            }
        }
    }

    bool changed = false;
    typedef struct VecBaseCache {
        uint32_t base_i64;
        uint32_t rem;
        uint32_t ptr_id;
    } VecBaseCache;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        VecBaseCache vbc[8];
        uint32_t vbc_cnt = 0u;
        uint32_t cur = fn->blocks[b].first_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t next = fn->insts[cur].next_inst;
            ZeusIrOp op = fn->insts[cur].op;
            if (op == IR_VLOAD || op == IR_VSTORE) {
                uint32_t ptr_id = fn->insts[cur].a;
                if (ptr_id < ninst && fn->insts[ptr_id].op == IR_INTTOPTR) {
                    int64_t cur_voff = (int64_t)fn->insts[cur].imm_u64;
                    if (cur_voff >= 0 && cur_voff <= 65520) {
                        uint32_t full_base = ZEUS_IR_NONE;
                        int64_t full_off = 0;
                        zeus_opt_decompose_ptr_offset(fn, ptr_id, &full_base, &full_off);

                        uint32_t pick_base = ZEUS_IR_NONE;
                        int64_t pick_tot = -1;
                        if (full_base != ptr_id && full_base < ninst &&
                            fn->insts[full_base].block_id != ZEUS_IR_NONE &&
                            fn->insts[full_base].type == IR_PTR &&
                            full_off >= -65536 && full_off <= 65536) {
                            int64_t ftot = cur_voff + full_off;
                            if (ftot >= 0 && ftot <= 65520 && (ftot & 15) == 0) {
                                pick_base = full_base;
                                pick_tot = ftot;
                            }
                        }
                        if (pick_base == ZEUS_IR_NONE) {
                            /* Check 1-step `inttoptr(add.i64(x, const_off))`: handles BOTH
                             * `x = ptrtoint(mid_ptr)` AND raw `x = base_i64` (e.g. `x[ib]` / `y[ib]`)!
                             * When `off` is non-16B-aligned (e.g. `y[ib].qs` at +4, +20, +36, ...),
                             * rebase onto a shared `inttoptr(base_i64 + (off & 15))` so all loads get
                             * 16B-aligned offsets (0, 16, 32, ...) unlocking ARM64 LDP/STP Q,Q! */
                            uint32_t aid = fn->insts[ptr_id].a;
                            if (aid < ninst && fn->insts[aid].op == IR_ADD &&
                                fn->insts[aid].type == IR_I64 &&
                                fn->insts[aid].a < ninst && fn->insts[aid].b < ninst) {
                                uint32_t m_base = ZEUS_IR_NONE, m_ci = ZEUS_IR_NONE;
                                if (fn->insts[fn->insts[aid].b].op == IR_CONST_I) {
                                    m_base = fn->insts[aid].a;
                                    m_ci = fn->insts[aid].b;
                                } else if (fn->insts[fn->insts[aid].a].op == IR_CONST_I) {
                                    m_base = fn->insts[aid].b;
                                    m_ci = fn->insts[aid].a;
                                }
                                if (m_base != ZEUS_IR_NONE && m_base < ninst &&
                                    fn->insts[m_base].block_id != ZEUS_IR_NONE) {
                                    int64_t mo = (int64_t)fn->insts[m_ci].imm_u64;
                                    if (mo >= -65536 && mo <= 65536) {
                                        int64_t mtot = cur_voff + mo;
                                        if (fn->insts[m_base].op == IR_PTRTOINT &&
                                            fn->insts[m_base].a < ninst &&
                                            fn->insts[fn->insts[m_base].a].block_id != ZEUS_IR_NONE &&
                                            fn->insts[fn->insts[m_base].a].type == IR_PTR &&
                                            mtot >= 0 && mtot <= 65520 && (mtot & 15) == 0) {
                                            pick_base = fn->insts[m_base].a;
                                            pick_tot = mtot;
                                        } else if (fn->insts[m_base].op != IR_PTRTOINT &&
                                                   mtot >= 0 && mtot <= 65520) {
                                            uint32_t rem = (uint32_t)(mtot & 15);
                                            int64_t aligned_tot = mtot - (int64_t)rem;
                                            /* Look up existing cached base pointer for (m_base, rem) */
                                            uint32_t cached_p = ZEUS_IR_NONE;
                                            for (uint32_t ci = 0u; ci < vbc_cnt; ci++) {
                                                if (vbc[ci].base_i64 == m_base && vbc[ci].rem == rem) {
                                                    cached_p = vbc[ci].ptr_id;
                                                    break;
                                                }
                                            }
                                            if (cached_p == ZEUS_IR_NONE && vbc_cnt < 8u) {
                                                /* Only synthesize a rebased pointer if rem == 0 OR
                                                 * another VLOAD/VSTORE in block b shares (m_base, rem) */
                                                bool worth_it = (rem == 0u);
                                                if (!worth_it) {
                                                    for (uint32_t sc = next; sc != ZEUS_IR_NONE;
                                                         sc = fn->insts[sc].next_inst) {
                                                        ZeusIrOp sop = (ZeusIrOp)fn->insts[sc].op;
                                                        if (sop != IR_VLOAD && sop != IR_VSTORE) { continue; }
                                                        uint32_t sp = fn->insts[sc].a;
                                                        if (sp >= ninst || fn->insts[sp].op != IR_INTTOPTR) { continue; }
                                                        uint32_t sa = fn->insts[sp].a;
                                                        if (sa >= ninst || fn->insts[sa].op != IR_ADD) { continue; }
                                                        uint32_t sb = ZEUS_IR_NONE, sci = ZEUS_IR_NONE;
                                                        if (fn->insts[sa].b < ninst && fn->insts[fn->insts[sa].b].op == IR_CONST_I) {
                                                            sb = fn->insts[sa].a; sci = fn->insts[sa].b;
                                                        } else if (fn->insts[sa].a < ninst && fn->insts[fn->insts[sa].a].op == IR_CONST_I) {
                                                            sb = fn->insts[sa].b; sci = fn->insts[sa].a;
                                                        }
                                                        if (sb == m_base && sci < ninst) {
                                                            int64_t so = (int64_t)fn->insts[sc].imm_u64 + (int64_t)fn->insts[sci].imm_u64;
                                                            if (so >= 0 && ((uint32_t)(so & 15)) == rem) {
                                                                worth_it = true;
                                                                break;
                                                            }
                                                        }
                                                    }
                                                }
                                                if (worth_it) {
                                                    /* Check if rem > 0 already equals ptr_id (when aligned_tot == 0) */
                                                    if (rem > 0u && aligned_tot == 0 && cur_voff == 0) {
                                                        cached_p = ptr_id;
                                                    } else {
                                                        uint32_t bsrc = m_base;
                                                        if (rem > 0u) {
                                                            ZeusIrInst *rc = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                                                            rc->imm_u64 = (uint64_t)rem;
                                                            uint32_t rc_id = rc->id;
                                                            zeus_ir_insert_before(fn, cur, rc_id);
                                                            ZeusIrInst *ra = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
                                                            ra->a = m_base;
                                                            ra->b = rc_id;
                                                            bsrc = ra->id;
                                                            zeus_ir_insert_before(fn, cur, bsrc);
                                                        }
                                                        ZeusIrInst *bp = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
                                                        bp->a = bsrc;
                                                        cached_p = bp->id;
                                                        zeus_ir_insert_before(fn, cur, cached_p);
                                                    }
                                                    vbc[vbc_cnt].base_i64 = m_base;
                                                    vbc[vbc_cnt].rem = rem;
                                                    vbc[vbc_cnt].ptr_id = cached_p;
                                                    vbc_cnt++;
                                                }
                                            }
                                            if (cached_p != ZEUS_IR_NONE) {
                                                pick_base = cached_p;
                                                pick_tot = aligned_tot;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if (pick_base == ZEUS_IR_NONE && full_base != ptr_id &&
                            full_base < ninst && fn->insts[full_base].block_id != ZEUS_IR_NONE &&
                            fn->insts[full_base].type == IR_PTR &&
                            full_off >= -65536 && full_off <= 65536) {
                            int64_t ftot = cur_voff + full_off;
                            if (ftot >= 0 && ftot <= 255) {
                                pick_base = full_base;
                                pick_tot = ftot;
                            }
                        }
                        if (pick_base != ZEUS_IR_NONE && pick_base != ptr_id) {
                            fn->insts[cur].a = pick_base;
                            fn->insts[cur].imm_u64 = (uint64_t)pick_tot;
                            if (pick_base < ninst) { uses[pick_base]++; }
                            sink_unlink_if_dead(fn, uses, ninst, ptr_id);
                            changed = true;
                        }
                    }
                }
                cur = next;
                continue;
            }
            if (op != IR_LOAD && op != IR_STORE) {
                cur = next;
                continue;
            }
            uint32_t ptr_id = fn->insts[cur].a;
            if (ptr_id >= ninst || fn->insts[ptr_id].op != IR_INTTOPTR) {
                cur = next;
                continue;
            }
            ZeusIrType mem_ty = (op == IR_LOAD) ? fn->insts[cur].type : fn->insts[fn->insts[cur].b].type;
            uint32_t bytes = (mem_ty == IR_I8) ? 1u
                             : (mem_ty == IR_I16 ? 2u
                                                 : ((mem_ty == IR_I32 || mem_ty == IR_F32) ? 4u : 8u));

            uint32_t base = ZEUS_IR_NONE;
            int64_t off = 0;
            zeus_opt_decompose_ptr_offset(fn, ptr_id, &base, &off);
            if (base >= ninst || fn->insts[base].block_id == ZEUS_IR_NONE ||
                fn->insts[base].type != IR_PTR) {
                cur = next;
                continue;
            }
            if (off == 0) {
                if (base != ptr_id) {
                    fn->insts[cur].a = base;
                    uses[base]++;
                    sink_unlink_if_dead(fn, uses, ninst, ptr_id);
                    changed = true;
                } else if (uses[ptr_id] == 1u && fn->insts[ptr_id].block_id == b) {
                    uint32_t aid = fn->insts[ptr_id].a;
                    if (aid < ninst && uses[aid] == 1u && fn->insts[aid].block_id == b &&
                        fn->insts[aid].op == IR_ADD && fn->insts[aid].type == IR_I64) {
                        uint32_t aa = fn->insts[aid].a;
                        uint32_t ab = fn->insts[aid].b;
                        uint32_t p2i_id = ZEUS_IR_NONE;
                        uint32_t off_id = ab;
                        if (aa < ninst && uses[aa] == 1u && fn->insts[aa].block_id == b &&
                            fn->insts[aa].op == IR_PTRTOINT) {
                            p2i_id = aa;
                            off_id = ab;
                        } else if (ab < ninst && uses[ab] == 1u && fn->insts[ab].block_id == b &&
                                   fn->insts[ab].op == IR_PTRTOINT) {
                            p2i_id = ab;
                            off_id = aa;
                        }
                        uint32_t shl_id = ZEUS_IR_NONE;
                        uint32_t ext_id = ZEUS_IR_NONE;
                        uint32_t req_sh = (bytes == 2u) ? 1u : (bytes == 4u ? 2u : (bytes == 8u ? 3u : 0u));
                        uint32_t o2 = off_id;
                        if (fn->insts[cur].prev_inst != ptr_id) {
                            if (req_sh > 0u && o2 < ninst && uses[o2] == 1u &&
                                fn->insts[o2].block_id == b && fn->insts[o2].op == IR_SHL &&
                                fn->insts[o2].b < ninst && fn->insts[fn->insts[o2].b].op == IR_CONST_I &&
                                fn->insts[fn->insts[o2].b].imm_u64 == req_sh) {
                                shl_id = o2;
                                o2 = fn->insts[o2].a;
                            }
                            if (o2 < ninst && uses[o2] == 1u && fn->insts[o2].block_id == b &&
                                (fn->insts[o2].op == IR_ZEXT || fn->insts[o2].op == IR_SEXT) &&
                                fn->insts[o2].a < ninst && fn->insts[fn->insts[o2].a].type == IR_I32) {
                                ext_id = o2;
                            }
                            bool can_sink = (req_sh == 0u || shl_id != ZEUS_IR_NONE) &&
                                            (op == IR_LOAD ||
                                             (fn->insts[cur].b != ptr_id && fn->insts[cur].b != aid &&
                                              fn->insts[cur].b != p2i_id && fn->insts[cur].b != shl_id &&
                                              fn->insts[cur].b != ext_id));
                            if (can_sink) {
                                uint32_t chain[6];
                                uint32_t nch = 0u;
                                if (ext_id != ZEUS_IR_NONE) { chain[nch++] = ext_id; }
                                if (shl_id != ZEUS_IR_NONE) { chain[nch++] = shl_id; }
                                if (p2i_id != ZEUS_IR_NONE) { chain[nch++] = p2i_id; }
                                chain[nch++] = aid;
                                chain[nch++] = ptr_id;
                                for (uint32_t ci = 0u; ci < nch; ci++) {
                                    zeus_ir_unlink_inst(fn, chain[ci]);
                                    zeus_ir_insert_before(fn, cur, chain[ci]);
                                }
                                changed = true;
                            }
                        }
                        /* Clone shared scaled index `shl(sext/zext(i32), req_sh)` (2..8 uses in
                         * block b, all feeding matching-width addr adds) right before each load/store
                         * so ARM64 [base, w_idx, sxtw #scale] and x86_64 SIB fold ALL uses cleanly
                         * with exact regalloc live ranges (e.g. K[i] & w[i], re[k] & im[k])! */
                        if (req_sh > 0u && shl_id == ZEUS_IR_NONE && o2 < ninst &&
                            uses[o2] >= 2u && uses[o2] <= 8u &&
                            fn->insts[o2].block_id == b && fn->insts[o2].op == IR_SHL &&
                            fn->insts[o2].type == IR_I64 &&
                            fn->insts[o2].b < ninst && fn->insts[fn->insts[o2].b].op == IR_CONST_I &&
                            fn->insts[fn->insts[o2].b].imm_u64 == req_sh &&
                            (op == IR_LOAD || fn->insts[cur].b != ptr_id)) {
                            uint32_t orig_shl = o2;
                            uint32_t orig_ext = fn->insts[orig_shl].a;
                            bool has_ext = (orig_ext < ninst && fn->insts[orig_ext].block_id == b &&
                                            (fn->insts[orig_ext].op == IR_SEXT ||
                                             fn->insts[orig_ext].op == IR_ZEXT) &&
                                            fn->insts[orig_ext].a < ninst &&
                                            fn->insts[fn->insts[orig_ext].a].type == IR_I32);
                            /* Verify every use of orig_shl in block b is an IR_ADD feeding
                             * single-use IR_INTTOPTR -> IR_LOAD/IR_STORE of matching width. */
                            uint32_t matched_uses = 0u;
                            for (uint32_t sc = fn->insts[orig_shl].next_inst; sc != ZEUS_IR_NONE;
                                 sc = fn->insts[sc].next_inst) {
                                const ZeusIrInst *si = &fn->insts[sc];
                                if (si->op == IR_ADD && si->type == IR_I64 &&
                                    (si->a == orig_shl || si->b == orig_shl) &&
                                    sc < ninst && uses[sc] == 1u) {
                                    uint32_t sn = si->next_inst;
                                    if (sn != ZEUS_IR_NONE && sn < ninst &&
                                        fn->insts[sn].op == IR_INTTOPTR &&
                                        fn->insts[sn].a == sc && uses[sn] == 1u) {
                                        /* Find the single load/store user of sn in block b */
                                        for (uint32_t mu = fn->insts[sn].next_inst;
                                             mu != ZEUS_IR_NONE; mu = fn->insts[mu].next_inst) {
                                            const ZeusIrInst *mi = &fn->insts[mu];
                                            if ((mi->op == IR_LOAD || mi->op == IR_STORE) &&
                                                mi->a == sn) {
                                                ZeusIrType mty = (mi->op == IR_LOAD)
                                                                     ? mi->type
                                                                     : fn->insts[mi->b].type;
                                                uint32_t mb = (mty == IR_I8) ? 1u
                                                              : (mty == IR_I16 ? 2u
                                                                 : ((mty == IR_I32 || mty == IR_F32)
                                                                        ? 4u : 8u));
                                                if (mb == bytes) { matched_uses++; }
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            if (matched_uses == uses[orig_shl]) {
                                uint32_t sh_src = orig_ext;
                                if (has_ext) {
                                    uint32_t idx_v = fn->insts[orig_ext].a;
                                    ZeusIrInst *ne = zeus_ir_alloc_inst(
                                        fn, (ZeusIrOp)fn->insts[orig_ext].op, IR_I64);
                                    ne->a = idx_v;
                                    sh_src = ne->id;
                                    zeus_ir_insert_before(fn, cur, sh_src);
                                    if (idx_v < ninst) { uses[idx_v]++; }
                                }
                                uint32_t sh_amt_v = fn->insts[orig_shl].b;
                                ZeusIrInst *ns = zeus_ir_alloc_inst(fn, IR_SHL, IR_I64);
                                ns->a = sh_src;
                                ns->b = sh_amt_v;
                                uint32_t new_shl = ns->id;
                                zeus_ir_insert_before(fn, cur, new_shl);
                                if (sh_amt_v < ninst) { uses[sh_amt_v]++; }
                                if (!has_ext && sh_src < ninst) { uses[sh_src]++; }
                                if (p2i_id != ZEUS_IR_NONE) {
                                    zeus_ir_unlink_inst(fn, p2i_id);
                                    zeus_ir_insert_before(fn, cur, p2i_id);
                                }
                                if (fn->insts[aid].a == orig_shl) { fn->insts[aid].a = new_shl; }
                                else { fn->insts[aid].b = new_shl; }
                                zeus_ir_unlink_inst(fn, aid);
                                zeus_ir_insert_before(fn, cur, aid);
                                zeus_ir_unlink_inst(fn, ptr_id);
                                zeus_ir_insert_before(fn, cur, ptr_id);
                                sink_unlink_if_dead(fn, uses, ninst, orig_shl);
                                changed = true;
                            }
                        }
                    }
                }
                cur = next;
                continue;
            }
            bool valid_uoff = (off >= 0 && (off % (int64_t)bytes) == 0 &&
                               off <= (int64_t)(4095u * bytes));
            bool valid_ldur = (off >= -256 && off <= 255);
            if (!valid_uoff && !valid_ldur) {
                cur = next;
                continue;
            }
            if (fn->insts[ptr_id].block_id == b && is_backedge_phi_val[ptr_id] != 0u) {
                cur = next;
                continue;
            }

            if (uses[ptr_id] == 1u && fn->insts[ptr_id].op == IR_INTTOPTR) {
                uint32_t aid = fn->insts[ptr_id].a;
                if (aid < ninst && uses[aid] == 1u &&
                    fn->insts[aid].op == IR_ADD && fn->insts[aid].type == IR_I64) {
                    uint32_t aa = fn->insts[aid].a;
                    uint32_t ab = fn->insts[aid].b;
                    if (aa < ninst && ab < ninst && fn->insts[ab].op == IR_CONST_I &&
                        fn->insts[ab].imm_u64 == (uint64_t)off &&
                        uses[aa] == 1u && fn->insts[aa].op == IR_PTRTOINT &&
                        fn->insts[aa].a == base) {
                        if (fn->insts[cur].prev_inst == ptr_id &&
                            fn->insts[ptr_id].prev_inst == aid &&
                            fn->insts[aid].prev_inst == aa) {
                            cur = next;
                            continue;
                        }
                        if (fn->insts[ptr_id].block_id == b &&
                            fn->insts[aid].block_id == b &&
                            fn->insts[aa].block_id == b &&
                            (op == IR_LOAD ||
                             (fn->insts[cur].b != ptr_id && fn->insts[cur].b != aid &&
                              fn->insts[cur].b != aa))) {
                            /* Move existing chain in-place (zero new instructions!) */
                            if (uses[ab] == 1u && fn->insts[ab].block_id == b) {
                                zeus_ir_unlink_inst(fn, ab);
                                zeus_ir_insert_before(fn, cur, ab);
                            }
                            zeus_ir_unlink_inst(fn, aa);
                            zeus_ir_insert_before(fn, cur, aa);
                            zeus_ir_unlink_inst(fn, aid);
                            zeus_ir_insert_before(fn, cur, aid);
                            zeus_ir_unlink_inst(fn, ptr_id);
                            zeus_ir_insert_before(fn, cur, ptr_id);
                            changed = true;
                            cur = next;
                            continue;
                        }
                    }
                }
            }

            ZeusIrInst *ci = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
            ci->imm_u64 = (uint64_t)off;
            uint32_t c_id = ci->id;
            zeus_ir_insert_before(fn, cur, c_id);

            ZeusIrInst *p2i = zeus_ir_alloc_inst(fn, IR_PTRTOINT, IR_I64);
            p2i->a = base;
            uint32_t p2i_id = p2i->id;
            zeus_ir_insert_before(fn, cur, p2i_id);

            ZeusIrInst *add = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
            add->a = p2i_id;
            add->b = c_id;
            uint32_t add_id = add->id;
            zeus_ir_insert_before(fn, cur, add_id);

            ZeusIrInst *i2p = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
            i2p->a = add_id;
            uint32_t i2p_id = i2p->id;
            zeus_ir_insert_before(fn, cur, i2p_id);

            fn->insts[cur].a = i2p_id;
            uses[base]++;
            sink_unlink_if_dead(fn, uses, ninst, ptr_id);
            changed = true;
            cur = next;
        }
    }

    /* Second sweep: when a shared `shl(sext/zext(i32), 1..3)` has 2..8 uses in the
     * same block and ALL of them are `IR_ADD` (e.g. in-place `re[k]` & `im[k]`
     * load+store address pairs), clone `ext + shl` right before each `IR_ADD` so
     * ARM64 `ADD Xd, Xn, Wm, SXTW/UXTW #sh` fuses every address calc into 1 inst! */
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t cur = fn->blocks[b].first_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t next = fn->insts[cur].next_inst;
            if (cur >= ninst || uses[cur] < 2u || uses[cur] > 8u) {
                cur = next;
                continue;
            }
            const ZeusIrInst *sh = &fn->insts[cur];
            if (sh->op != IR_SHL || sh->type != IR_I64 ||
                sh->b >= ninst || fn->insts[sh->b].op != IR_CONST_I ||
                fn->insts[sh->b].imm_u64 < 1u || fn->insts[sh->b].imm_u64 > 3u ||
                sh->a >= ninst) {
                cur = next;
                continue;
            }
            uint32_t ext_id = sh->a;
            const ZeusIrInst *ext = &fn->insts[ext_id];
            if (ext->block_id != b ||
                (ext->op != IR_SEXT && ext->op != IR_ZEXT) ||
                ext->a >= ninst || fn->insts[ext->a].type != IR_I32) {
                cur = next;
                continue;
            }
            uint32_t add_users[8];
            uint32_t nu = 0u;
            for (uint32_t u = sh->next_inst; u != ZEUS_IR_NONE; u = fn->insts[u].next_inst) {
                const ZeusIrInst *ui = &fn->insts[u];
                if (ui->op == IR_ADD && ui->type == IR_I64 &&
                    ((ui->a == cur && ui->b != cur) || (ui->b == cur && ui->a != cur))) {
                    if (nu < 8u) { add_users[nu++] = u; }
                }
            }
            if (nu == uses[cur]) {
                uint32_t idx32 = ext->a;
                ZeusIrOp ext_op = (ZeusIrOp)ext->op;
                uint32_t sh_amt_id = sh->b;
                for (uint32_t k = 0u; k < nu; k++) {
                    uint32_t aid = add_users[k];
                    ZeusIrInst *ne = zeus_ir_alloc_inst(fn, ext_op, IR_I64);
                    ne->a = idx32;
                    uint32_t ne_id = ne->id;
                    zeus_ir_insert_before(fn, aid, ne_id);
                    ZeusIrInst *ns = zeus_ir_alloc_inst(fn, IR_SHL, IR_I64);
                    ns->a = ne_id;
                    ns->b = sh_amt_id;
                    uint32_t ns_id = ns->id;
                    zeus_ir_insert_before(fn, aid, ns_id);
                    if (fn->insts[aid].a == cur) { fn->insts[aid].a = ns_id; }
                    else { fn->insts[aid].b = ns_id; }
                    if (idx32 < ninst) { uses[idx32]++; }
                    if (sh_amt_id < ninst) { uses[sh_amt_id]++; }
                }
                uses[cur] = 0u;
                zeus_ir_unlink_inst(fn, cur);
                sink_unlink_if_dead(fn, uses, ninst, ext_id);
                sink_unlink_if_dead(fn, uses, ninst, sh_amt_id);
                changed = true;
            }
            cur = next;
        }
    }

    return changed;
}

/* =========================================================================
 * Pass 7d: Same-Block Single-Use Pure-Op Sinking (CodeGenPrepare)
 * Sinks single-use pure shifts/extensions/muls/ands/cmps right before their
 * sole same-block fusable consumer so backend matchers fire without needing
 * non-adjacent regalloc interference checks.
 * ========================================================================= */

static bool sink_cand_ok(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *moved,
                         uint32_t b, uint32_t cur, uint32_t v, uint32_t max_dist) {
    if (v >= fn->inst_count || v == cur || moved[v] != 0u || uses[v] != 1u) { return false; }
    const ZeusIrInst *vins = &fn->insts[v];
    if (vins->block_id != b || vins->next_inst == cur) { return false; }
    /* Preserve already-adjacent LDR + SEXT -> LDRSB/LDRSH/LDRSW fusion */
    if (vins->op == IR_SEXT && vins->a < fn->inst_count &&
        fn->insts[vins->a].op == IR_LOAD && fn->insts[vins->a].next_inst == v) {
        return false;
    }
    if (max_dist != UINT32_MAX) {
        uint32_t d = 0u;
        for (uint32_t w = vins->next_inst; w != ZEUS_IR_NONE && w != cur;
             w = fn->insts[w].next_inst) {
            if (++d > max_dist) { return false; }
        }
    }
    return true;
}

bool zeus_opt_pass_sink_local_pure(ZeusIrFunc *fn, ZeusArena *ar) {
    uint32_t ninst = fn->inst_count;
    if (ninst == 0u || fn->block_count == 0u) { return false; }

    uint32_t *uses = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
    uint8_t *moved = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst);
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                    if (v < ninst) { uses[v]++; }
                }
            } else if (ins->op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < ninst) { uses[ins->a]++; }
                if (ins->call_ret_ptr < ninst) { uses[ins->call_ret_ptr]++; }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k];
                    if (v < ninst) { uses[v]++; }
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                if (ins->a < ninst) { uses[ins->a]++; }
            } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                       ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                       ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                       ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                if (ins->a < ninst) { uses[ins->a]++; }
                if (ins->b < ninst) { uses[ins->b]++; }
                if (ins->c < ninst) { uses[ins->c]++; }
            }
        }
    }

    bool changed = false;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t cur = fn->blocks[b].last_inst;
        while (cur != ZEUS_IR_NONE) {
            const ZeusIrInst *ins = &fn->insts[cur];
            uint32_t cands[2] = {ZEUS_IR_NONE, ZEUS_IR_NONE};
            uint32_t ncand = 0u;
            switch (ins->op) {
                case IR_ADD:
                case IR_SUB:
                case IR_AND:
                case IR_OR:
                case IR_XOR:
                case IR_MUL:
                case IR_ICMP:
                    cands[0] = ins->a;
                    cands[1] = ins->b;
                    ncand = 2u;
                    break;
                case IR_SHL:
                case IR_BR:
                case IR_SELECT:
                case IR_CAS:
                case IR_ATOMIC_LOAD:
                case IR_ATOMIC_STORE:
                case IR_ATOMIC_RMW:
                case IR_ATOMIC_LOAD16:
                case IR_ATOMIC_STORE16:
                case IR_ATOMIC_CAS16:
                case IR_CPUID:
                case IR_GS_LOAD:
                    cands[0] = ins->a;
                    ncand = 1u;
                    break;
                default:
                    break;
            }
            for (uint32_t ci = 0u; ci < ncand; ci++) {
                uint32_t v = cands[ci];
                if (v >= ninst) { continue; }
                const ZeusIrInst *vins = &fn->insts[v];
                uint32_t max_dist = 0u;
                bool ok = false;
                if (ins->op == IR_ADD || ins->op == IR_SUB) {
                    if ((vins->op == IR_SHL || vins->op == IR_LSHR || vins->op == IR_ASHR) &&
                        vins->b < ninst && fn->insts[vins->b].op == IR_CONST_I) {
                        ok = true;
                        max_dist = UINT32_MAX;
                    } else if (vins->op == IR_SEXT || vins->op == IR_ZEXT) {
                        ok = true;
                        max_dist = UINT32_MAX;
                    } else if (vins->op == IR_MUL) {
                        ok = true;
                        max_dist = 8u;
                    }
                } else if (ins->op == IR_AND || ins->op == IR_OR || ins->op == IR_XOR) {
                    if ((vins->op == IR_SHL || vins->op == IR_LSHR ||
                         vins->op == IR_ASHR || vins->op == IR_ROTR) &&
                        vins->b < ninst && fn->insts[vins->b].op == IR_CONST_I) {
                        ok = true;
                        max_dist = UINT32_MAX;
                    }
                } else if (ins->op == IR_SHL || ins->op == IR_MUL) {
                    if (vins->op == IR_SEXT || vins->op == IR_ZEXT) {
                        ok = true;
                        max_dist = UINT32_MAX;
                    }
                } else if (ins->op == IR_ICMP) {
                    if (vins->op == IR_AND && vins->b < ninst) {
                        ok = true;
                        max_dist = (fn->insts[vins->b].op == IR_CONST_I) ? UINT32_MAX : 8u;
                    } else if ((vins->op == IR_SHL || vins->op == IR_LSHR || vins->op == IR_ASHR) &&
                               vins->b < ninst && fn->insts[vins->b].op == IR_CONST_I) {
                        ok = true;
                        max_dist = UINT32_MAX;
                    }
                } else if (ins->op == IR_BR || ins->op == IR_SELECT) {
                    if (vins->op == IR_ICMP && vins->b < ninst) {
                        ok = true;
                        max_dist = (fn->insts[vins->b].op == IR_CONST_I) ? UINT32_MAX : 8u;
                    } else if (vins->op == IR_AND && vins->b < ninst &&
                               fn->insts[vins->b].op == IR_CONST_I) {
                        ok = true;
                        max_dist = UINT32_MAX;
                    }
                }
                if (ok && sink_cand_ok(fn, uses, moved, b, cur, v, max_dist)) {
                    zeus_ir_unlink_inst(fn, v);
                    zeus_ir_insert_before(fn, cur, v);
                    moved[v] = 1u;
                    changed = true;
                }
            }
            cur = fn->insts[cur].prev_inst;
        }
    }

    /* Clone multi-use or non-adjacent IR_ICMP(x, const) immediately before IR_BR so ARM64
     * always emits a single cbz/cbnz/cmp+b.cond instead of cmp+cset+cbz (and frees a register!). */
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t br_id = fn->blocks[b].last_inst;
        if (br_id == ZEUS_IR_NONE || fn->insts[br_id].op != IR_BR) { continue; }
        uint32_t cid = fn->insts[br_id].a;
        if (cid >= ninst) { continue; }
        const ZeusIrInst *ci = &fn->insts[cid];
        if (ci->op != IR_ICMP) { continue; }
        if (ci->b >= ninst || fn->insts[ci->b].op != IR_CONST_I) { continue; }
        if (uses[cid] == 1u && ci->block_id == b && ci->next_inst == br_id) { continue; }
        ZeusIrType orig_ty = ci->type;
        ZeusIrCmp orig_cmp = ci->cmp;
        uint32_t orig_a = ci->a;
        uint32_t orig_b = ci->b;
        ZeusIrInst *ni = zeus_ir_alloc_inst(fn, IR_ICMP, orig_ty);
        ni->cmp = (uint8_t)orig_cmp;
        ni->a = orig_a;
        ni->b = orig_b;
        uint32_t nid = ni->id;
        zeus_ir_insert_before(fn, br_id, nid);
        fn->insts[br_id].a = nid;
        if (uses[cid] > 0u) {
            uses[cid]--;
            if (uses[cid] == 0u) {
                zeus_ir_unlink_inst(fn, cid);
            }
        }
        changed = true;
    }
    return changed;
}

static bool is_sinkable_pure_op(ZeusIrOp op) {
    switch (op) {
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
        case IR_ZEXT:
        case IR_SEXT:
        case IR_TRUNC:
        case IR_PTRTOINT:
        case IR_INTTOPTR:
        case IR_CLZ:
        case IR_CTZ:
        case IR_BSWAP:
        case IR_CRC32:
            return true;
        default:
            return false;
    }
}

/* Sink single-use pure instructions across a branch into a 1-pred successor
 * (e.g. cold early-exit/mismatch split edges), strictly reducing hot-path work. */
bool zeus_opt_pass_sink_to_single_pred_succ(ZeusIrFunc *fn, ZeusArena *ar) {
    uint32_t ninst = fn->inst_count;
    uint32_t nbb = fn->block_count;
    if (ninst == 0u || nbb < 2u) { return false; }

    uint32_t *pred_cnt = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nbb);
    pred_cnt[0] = 1u;
    for (uint32_t b = 0u; b < nbb; b++) {
        uint32_t tl = fn->blocks[b].last_inst;
        if (tl == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *ti = &fn->insts[tl];
        if (ti->op == IR_JMP && ti->a < nbb) {
            pred_cnt[ti->a]++;
        } else if (ti->op == IR_BR) {
            if (ti->b < nbb) { pred_cnt[ti->b]++; }
            if (ti->c < nbb) { pred_cnt[ti->c]++; }
        } else if (ti->op == IR_SWITCH) {
            if (ti->b < nbb) { pred_cnt[ti->b]++; }
            for (uint32_t k = 0u; k < ti->arg_count; k++) {
                uint32_t tb = fn->arg_pool[ti->arg_start + k];
                if (tb < nbb) { pred_cnt[tb]++; }
            }
        } else if (ti->op == IR_INDIRECT_BR) {
            for (uint32_t k = 0u; k < ti->arg_count; k++) {
                uint32_t tb = fn->arg_pool[ti->arg_start + k];
                if (tb < nbb) { pred_cnt[tb]++; }
            }
        }
    }

    bool any_sink_br = false;
    for (uint32_t b = 0u; b < nbb; b++) {
        uint32_t tl = fn->blocks[b].last_inst;
        if (tl == ZEUS_IR_NONE || fn->insts[tl].op != IR_BR) { continue; }
        uint32_t s_t = fn->insts[tl].b;
        uint32_t s_f = fn->insts[tl].c;
        if (s_t == s_f) { continue; }
        if ((s_t < nbb && s_t != b && pred_cnt[s_t] == 1u && fn->blocks[s_t].last_inst != ZEUS_IR_NONE) ||
            (s_f < nbb && s_f != b && pred_cnt[s_f] == 1u && fn->blocks[s_f].last_inst != ZEUS_IR_NONE)) {
            any_sink_br = true;
            break;
        }
    }
    if (!any_sink_br) { return false; }

    uint32_t *uses = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
    uint32_t *use_bb = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
    for (uint32_t i = 0u; i < ninst; i++) { use_bb[i] = ZEUS_IR_NONE; }

    for (uint32_t b = 0u; b < nbb; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pb = fn->arg_pool[ins->arg_start + k];
                    uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                    if (v < ninst) { uses[v]++; use_bb[v] = pb; }
                }
            } else if (ins->op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < ninst) { uses[ins->a]++; use_bb[ins->a] = b; }
                if (ins->call_ret_ptr < ninst) { uses[ins->call_ret_ptr]++; use_bb[ins->call_ret_ptr] = b; }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k];
                    if (v < ninst) { uses[v]++; use_bb[v] = b; }
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                if (ins->a < ninst) { uses[ins->a]++; use_bb[ins->a] = b; }
            } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                       ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                       ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                       ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                if (ins->a < ninst) { uses[ins->a]++; use_bb[ins->a] = b; }
                if (ins->b < ninst) { uses[ins->b]++; use_bb[ins->b] = b; }
                if (ins->c < ninst) { uses[ins->c]++; use_bb[ins->c] = b; }
            }
        }
    }

    bool changed = false;
    for (uint32_t b = 0u; b < nbb; b++) {
        uint32_t tl = fn->blocks[b].last_inst;
        if (tl == ZEUS_IR_NONE || fn->insts[tl].op != IR_BR) { continue; }
        uint32_t s_t = fn->insts[tl].b;
        uint32_t s_f = fn->insts[tl].c;
        if (s_t == s_f) { continue; }
        bool t_ok = (s_t < nbb && s_t != b && pred_cnt[s_t] == 1u &&
                     fn->blocks[s_t].last_inst != ZEUS_IR_NONE);
        bool f_ok = (s_f < nbb && s_f != b && pred_cnt[s_f] == 1u &&
                     fn->blocks[s_f].last_inst != ZEUS_IR_NONE);
        /* Never sink into a self-loop backedge trampoline (IR_JMP b):
         * keeping it empty lets backend is_noop_trampoline eliminate the extra unconditional B! */
        if (t_ok) {
            uint32_t sf = fn->blocks[s_t].first_inst, sl = fn->blocks[s_t].last_inst;
            if (sf == sl && fn->insts[sl].op == IR_JMP && fn->insts[sl].a == b) { t_ok = false; }
        }
        if (f_ok) {
            uint32_t sf = fn->blocks[s_f].first_inst, sl = fn->blocks[s_f].last_inst;
            if (sf == sl && fn->insts[sl].op == IR_JMP && fn->insts[sl].a == b) { f_ok = false; }
        }
        if (!t_ok && !f_ok) { continue; }

        uint32_t cur = fn->insts[tl].prev_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t prev = fn->insts[cur].prev_inst;
            const ZeusIrInst *ins = &fn->insts[cur];
            if (uses[cur] == 1u && is_sinkable_pure_op(ins->op)) {
                uint32_t dst = use_bb[cur];
                if ((t_ok && dst == s_t) || (f_ok && dst == s_f)) {
                    uint32_t ins_pt = fn->blocks[dst].first_inst;
                    while (ins_pt != ZEUS_IR_NONE && fn->insts[ins_pt].op == IR_PHI) {
                        ins_pt = fn->insts[ins_pt].next_inst;
                    }
                    if (ins_pt != ZEUS_IR_NONE) {
                        uint32_t op_a = ins->a;
                        uint32_t op_b = ins->b;
                        zeus_ir_unlink_inst(fn, cur);
                        zeus_ir_insert_before(fn, ins_pt, cur);
                        if (op_a < ninst && uses[op_a] == 1u && use_bb[op_a] == b) {
                            use_bb[op_a] = dst;
                        }
                        if (op_b < ninst && uses[op_b] == 1u && use_bb[op_b] == b) {
                            use_bb[op_b] = dst;
                        }
                        changed = true;
                    }
                }
            }
            cur = prev;
        }
    }
    return changed;
}

/* =========================================================================
 * Pass 7e: Little/Big-Endian Byte-Load Coalescing (-O2)
 * Recognizes 2/4/8-byte contiguous byte-load OR/ADD trees (e.g. SQLite
 * FOUR_BYTE_UINT/get2byte, Monocypher load32_le/load64_le) with zero
 * intervening stores/calls and coalesces them to LDRH/LDR + optional REV.
 * ========================================================================= */

typedef struct ByteLoadTerm {
    uint32_t ld_id;
    uint32_t base;
    uint32_t dyn_idx;
    int64_t off;
    uint32_t byte_pos;
} ByteLoadTerm;

static void decompose_byte_load_ptr(const ZeusIrFunc *fn, uint32_t ptr,
                                    uint32_t *out_base, uint32_t *out_dyn_idx,
                                    int64_t *out_off) {
    zeus_opt_decompose_ptr_offset(fn, ptr, out_base, out_off);
    *out_dyn_idx = ZEUS_IR_NONE;
    if (*out_base >= fn->inst_count) { return; }
    const ZeusIrInst *i2p = &fn->insts[*out_base];
    if (i2p->op != IR_INTTOPTR || i2p->a >= fn->inst_count) { return; }
    const ZeusIrInst *add = &fn->insts[i2p->a];
    if (add->op != IR_ADD || add->a >= fn->inst_count || add->b >= fn->inst_count) { return; }
    uint32_t p2i_id = ZEUS_IR_NONE, idx_id = ZEUS_IR_NONE;
    if (fn->insts[add->a].op == IR_PTRTOINT) { p2i_id = add->a; idx_id = add->b; }
    else if (fn->insts[add->b].op == IR_PTRTOINT) { p2i_id = add->b; idx_id = add->a; }
    else { return; }
    /* Strip optional SEXT/ZEXT around shifted index: add(shl(i, k), c) with 0 <= c < (1<<k)
     * never overflows 32-bit int because the low k bits of shl(i, k) are all zero!
     * Check this BEFORE direct 64-bit dynamic index because idx_id is always IR_I64. */
    uint32_t inner = idx_id;
    bool stripped_ext = false;
    if (inner < fn->inst_count &&
        (fn->insts[inner].op == IR_SEXT || fn->insts[inner].op == IR_ZEXT)) {
        inner = fn->insts[inner].a;
        stripped_ext = true;
    }
    if (inner < fn->inst_count) {
        const ZeusIrInst *ii = &fn->insts[inner];
        if (ii->op == IR_SHL && ii->b < fn->inst_count && fn->insts[ii->b].op == IR_CONST_I &&
            fn->insts[ii->b].imm_u64 >= 2u && fn->insts[ii->b].imm_u64 <= 4u) {
            *out_base = fn->insts[p2i_id].a;
            *out_dyn_idx = inner;
            return;
        }
        if (ii->op == IR_ADD && ii->a < fn->inst_count && ii->b < fn->inst_count) {
            uint32_t shl_id = ZEUS_IR_NONE, c_id = ZEUS_IR_NONE;
            if (fn->insts[ii->a].op == IR_SHL && fn->insts[ii->b].op == IR_CONST_I) {
                shl_id = ii->a; c_id = ii->b;
            } else if (fn->insts[ii->b].op == IR_SHL && fn->insts[ii->a].op == IR_CONST_I) {
                shl_id = ii->b; c_id = ii->a;
            }
            if (shl_id != ZEUS_IR_NONE && fn->insts[shl_id].b < fn->inst_count &&
                fn->insts[fn->insts[shl_id].b].op == IR_CONST_I) {
                uint64_t sh = fn->insts[fn->insts[shl_id].b].imm_u64;
                uint64_t cv = fn->insts[c_id].imm_u64;
                if (sh >= 2u && sh <= 4u && cv < (UINT64_C(1) << sh)) {
                    *out_base = fn->insts[p2i_id].a;
                    *out_dyn_idx = shl_id;
                    *out_off += (int64_t)cv;
                    return;
                }
            }
        }
    }
    /* ZEUS-053.3: Direct 64-bit dynamic index `page + i` or `page + (i + c)` (e.g. dirty.c
     * 64-bit little-endian page fingerprinting) never has 32-bit wrap hazards. */
    if (!stripped_ext && fn->insts[idx_id].type == IR_I64) {
        const ZeusIrInst *i64 = &fn->insts[idx_id];
        if (i64->op == IR_ADD && i64->a < fn->inst_count && i64->b < fn->inst_count) {
            if (fn->insts[i64->b].op == IR_CONST_I) {
                *out_base = fn->insts[p2i_id].a;
                *out_dyn_idx = i64->a;
                *out_off += (int64_t)fn->insts[i64->b].imm_u64;
                return;
            }
            if (fn->insts[i64->a].op == IR_CONST_I) {
                *out_base = fn->insts[p2i_id].a;
                *out_dyn_idx = i64->b;
                *out_off += (int64_t)fn->insts[i64->a].imm_u64;
                return;
            }
        }
        *out_base = fn->insts[p2i_id].a;
        *out_dyn_idx = idx_id;
    }
}

static bool extract_byte_load_leaf(const ZeusIrFunc *fn, uint32_t b, uint32_t id,
                                   const uint32_t *inst_epoch, uint32_t orig_ninst,
                                   uint32_t cur_epoch, uint32_t shift_acc,
                                   ByteLoadTerm *out) {
    for (uint32_t depth = 0u; depth < 6u && id < fn->inst_count; depth++) {
        const ZeusIrInst *ins = &fn->insts[id];
        if (ins->op == IR_ZEXT && ins->a < fn->inst_count) {
            id = ins->a;
            continue;
        }
        if (ins->op == IR_SHL && ins->b < fn->inst_count &&
            fn->insts[ins->b].op == IR_CONST_I && ins->a < fn->inst_count) {
            uint32_t max_sh = (ins->type == IR_I64) ? 64u : 32u;
            uint32_t sh = (uint32_t)(fn->insts[ins->b].imm_u64 & (max_sh - 1u));
            if ((sh & 7u) != 0u || shift_acc + sh >= 64u) { return false; }
            /* Ensure shift did not overflow the narrow intermediate type */
            if (ins->type == IR_I32 && sh > 24u) { return false; }
            shift_acc += sh;
            id = ins->a;
            continue;
        }
        if (ins->op == IR_LOAD && ins->type == IR_I8 && !ins->is_volatile &&
            ins->block_id == b && id < orig_ninst && inst_epoch[id] == cur_epoch &&
            ins->a < fn->inst_count) {
            uint32_t base = ZEUS_IR_NONE;
            uint32_t dyn_idx = ZEUS_IR_NONE;
            int64_t off = 0;
            decompose_byte_load_ptr(fn, ins->a, &base, &dyn_idx, &off);
            if (base >= fn->inst_count) { return false; }
            out->ld_id = id;
            out->base = base;
            out->dyn_idx = dyn_idx;
            out->off = off;
            out->byte_pos = shift_acc >> 3;
            return true;
        }
        return false;
    }
    return false;
}

static bool flatten_byte_load_tree(const ZeusIrFunc *fn, uint32_t b, uint32_t id,
                                   ZeusIrType root_ty, const uint32_t *inst_epoch,
                                   uint32_t orig_ninst, uint32_t cur_epoch,
                                   uint32_t shift_acc, uint32_t depth,
                                   ByteLoadTerm *terms, uint32_t *nterms,
                                   uint32_t *nodes, uint32_t *nnodes) {
    if (depth > 10u || id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if ((ins->op == IR_OR || ins->op == IR_ADD) && ins->block_id == b &&
        (ins->type == root_ty || (root_ty == IR_I64 && ins->type == IR_I32))) {
        if (*nnodes < 16u) { nodes[(*nnodes)++] = id; }
        return flatten_byte_load_tree(fn, b, ins->a, root_ty, inst_epoch, orig_ninst,
                                      cur_epoch, shift_acc, depth + 1u, terms, nterms,
                                      nodes, nnodes) &&
               flatten_byte_load_tree(fn, b, ins->b, root_ty, inst_epoch, orig_ninst,
                                      cur_epoch, shift_acc, depth + 1u, terms, nterms,
                                      nodes, nnodes);
    }
    if (ins->op == IR_ZEXT && ins->type == IR_I64 && ins->a < fn->inst_count &&
        fn->insts[ins->a].type == IR_I32 &&
        (fn->insts[ins->a].op == IR_OR || fn->insts[ins->a].op == IR_ADD) &&
        fn->insts[ins->a].block_id == b) {
        if (*nnodes < 16u) { nodes[(*nnodes)++] = id; }
        return flatten_byte_load_tree(fn, b, ins->a, IR_I32, inst_epoch, orig_ninst,
                                      cur_epoch, shift_acc, depth + 1u, terms, nterms,
                                      nodes, nnodes);
    }
    if (*nterms >= 8u) { return false; }
    if (!extract_byte_load_leaf(fn, b, id, inst_epoch, orig_ninst, cur_epoch, shift_acc,
                                &terms[*nterms])) {
        return false;
    }
    (*nterms)++;
    return true;
}

static bool extract_u32_load_half(const ZeusIrFunc *fn, uint32_t b, uint32_t id,
                                  const uint32_t *inst_epoch, uint32_t orig_ninst,
                                  uint32_t cur_epoch, uint32_t *out_ld, uint32_t *out_base,
                                  int64_t *out_off, bool *out_be, bool *out_is_hi) {
    bool is_hi = false;
    if (id < fn->inst_count && fn->insts[id].op == IR_SHL && fn->insts[id].type == IR_I64 &&
        fn->insts[id].b < fn->inst_count && fn->insts[fn->insts[id].b].op == IR_CONST_I &&
        (fn->insts[fn->insts[id].b].imm_u64 & 63u) == 32u) {
        is_hi = true;
        id = fn->insts[id].a;
    }
    if (id < fn->inst_count && fn->insts[id].op == IR_ZEXT && fn->insts[id].type == IR_I64 &&
        fn->insts[id].a < fn->inst_count && fn->insts[fn->insts[id].a].type == IR_I32) {
        id = fn->insts[id].a;
    } else {
        return false;
    }
    if (id >= fn->inst_count || fn->insts[id].block_id != b) { return false; }
    bool is_be = false;
    uint32_t ld_id = id;
    if (fn->insts[id].op == IR_BSWAP && fn->insts[id].type == IR_I32) {
        is_be = true;
        if (id >= orig_ninst || inst_epoch[id] != cur_epoch) { return false; }
        ld_id = fn->insts[id].a;
        if (ld_id >= fn->inst_count || fn->insts[ld_id].op != IR_LOAD ||
            fn->insts[ld_id].type != IR_I32 || fn->insts[ld_id].is_volatile ||
            fn->insts[ld_id].block_id != b) {
            return false;
        }
        /* Ensure ld_id is either from same epoch or immediately precedes the bswap */
        if (ld_id < orig_ninst) {
            if (inst_epoch[ld_id] != cur_epoch) { return false; }
        } else if (fn->insts[ld_id].next_inst != id) {
            return false;
        }
    } else if (fn->insts[id].op == IR_LOAD && fn->insts[id].type == IR_I32 &&
               !fn->insts[id].is_volatile) {
        if (id >= orig_ninst || inst_epoch[id] != cur_epoch) { return false; }
    } else {
        return false;
    }
    uint32_t base = ZEUS_IR_NONE;
    int64_t off = 0;
    zeus_opt_decompose_ptr_offset(fn, fn->insts[ld_id].a, &base, &off);
    if (base >= fn->inst_count) { return false; }
    *out_ld = ld_id;
    *out_base = base;
    *out_off = off;
    *out_be = is_be;
    *out_is_hi = is_hi;
    return true;
}

bool zeus_opt_pass_coalesce_byte_loads(ZeusIrFunc *fn, ZeusArena *ar) {
    uint32_t orig_ninst = fn->inst_count;
    if (orig_ninst < 4u || fn->block_count == 0u) { return false; }

    /* Quick pre-scan: Pass A requires >=2 i8 loads + IR_SHL + i32/i64 OR/ADD;
     * Pass B requires >=2 i32 loads + IR_SHL + i64 OR/ADD in the same block! */
    bool has_cand = false;
    for (uint32_t b = 0u; b < fn->block_count && !has_cand; b++) {
        uint32_t ld8 = 0u, ld32 = 0u;
        bool has_shl = false;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            ZeusIrOp op = fn->insts[cur].op;
            if (op == IR_LOAD && !fn->insts[cur].is_volatile) {
                if (fn->insts[cur].type == IR_I8) { ld8++; }
                else if (fn->insts[cur].type == IR_I32) { ld32++; }
            } else if (op == IR_SHL) {
                has_shl = true;
            } else if (has_shl && (op == IR_OR || op == IR_ADD)) {
                ZeusIrType ty = fn->insts[cur].type;
                if ((ld8 >= 2u && (ty == IR_I32 || ty == IR_I64)) ||
                    (ld32 >= 2u && ty == IR_I64)) {
                    has_cand = true;
                    break;
                }
            }
        }
    }
    if (!has_cand) { return false; }

    uint32_t *inst_epoch = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
    uint8_t *consumed = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, orig_ninst);
    bool changed = false;

    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t epoch = 1u;
        uint32_t blk_ld8 = 0u, blk_ld32 = 0u;
        bool blk_has_shl = false;
        bool blk_has_or_add = false;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_STORE || ins->op == IR_VSTORE || ins->op == IR_CALL ||
                zeus_ir_op_is_atomic(ins->op) || ins->op == IR_DYN_ALLOCA ||
                ins->op == IR_VA_START || ins->op == IR_VA_ARG ||
                (ins->op == IR_LOAD && ins->is_volatile)) {
                epoch++;
            } else if (ins->op == IR_LOAD) {
                if (ins->type == IR_I8) { blk_ld8++; }
                else if (ins->type == IR_I32) { blk_ld32++; }
            } else if (ins->op == IR_SHL) {
                blk_has_shl = true;
            }
            if (cur < orig_ninst) { inst_epoch[cur] = epoch; }
            if ((ins->op == IR_OR || ins->op == IR_ADD) &&
                (ins->type == IR_I32 || ins->type == IR_I64)) {
                blk_has_or_add = true;
            }
        }
        if (!blk_has_or_add || !blk_has_shl || (blk_ld8 < 2u && blk_ld32 < 2u)) { continue; }

        /* Pass A (backward): coalesce 8-byte, 4-byte, or 2-byte contiguous byte loads */
        for (uint32_t cur = fn->blocks[b].last_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].prev_inst) {
            if (cur >= orig_ninst || consumed[cur]) { continue; }
            ZeusIrOp op = fn->insts[cur].op;
            ZeusIrType rty = fn->insts[cur].type;
            if ((op != IR_OR && op != IR_ADD) || (rty != IR_I32 && rty != IR_I64)) {
                continue;
            }
            ByteLoadTerm terms[8];
            uint32_t nterms = 0u;
            uint32_t nodes[16];
            uint32_t nnodes = 0u;
            uint32_t cur_epoch = inst_epoch[cur];
            if (!flatten_byte_load_tree(fn, b, cur, rty, inst_epoch, orig_ninst,
                                        cur_epoch, 0u, 0u, terms, &nterms, nodes, &nnodes)) {
                continue;
            }
            if (nterms != 2u && nterms != 4u && nterms != 8u) { continue; }
            if (nterms == 8u && rty != IR_I64) { continue; }
            if (nterms == 2u && rty != IR_I32) { continue; }

            uint32_t base = terms[0].base;
            uint32_t dyn_idx = terms[0].dyn_idx;
            int64_t min_off = terms[0].off;
            uint32_t min_ld = terms[0].ld_id;
            bool same_base = true;
            for (uint32_t i = 1u; i < nterms; i++) {
                if (terms[i].base != base || terms[i].dyn_idx != dyn_idx) { same_base = false; break; }
                if (terms[i].off < min_off) {
                    min_off = terms[i].off;
                    min_ld = terms[i].ld_id;
                }
            }
            if (!same_base) { continue; }

            uint32_t le_mask = 0u, be_mask = 0u;
            bool le_ok = true, be_ok = true;
            for (uint32_t i = 0u; i < nterms; i++) {
                int64_t rel = terms[i].off - min_off;
                if (rel < 0 || rel >= (int64_t)nterms) { le_ok = false; be_ok = false; break; }
                uint32_t bp = terms[i].byte_pos;
                if (bp >= nterms) { le_ok = false; be_ok = false; break; }
                if ((uint32_t)rel == bp) { le_mask |= (1u << bp); }
                else { le_ok = false; }
                if ((uint32_t)rel == (nterms - 1u - bp)) { be_mask |= (1u << bp); }
                else { be_ok = false; }
            }
            uint32_t full_mask = (1u << nterms) - 1u;
            bool is_le = le_ok && (le_mask == full_mask);
            bool is_be = !is_le && be_ok && (be_mask == full_mask);
            if (!is_le && !is_be) { continue; }

            uint32_t ptr_id = fn->insts[min_ld].a;
            ZeusIrType load_ty = (nterms == 2u) ? IR_I16 : (nterms == 4u ? IR_I32 : IR_I64);
            if (is_le && load_ty == rty) {
                fn->insts[cur].op = IR_LOAD;
                fn->insts[cur].a = ptr_id;
                fn->insts[cur].b = ZEUS_IR_NONE;
                fn->insts[cur].c = ZEUS_IR_NONE;
                fn->insts[cur].is_volatile = false;
            } else if (is_be && load_ty == rty) {
                ZeusIrInst *ld = zeus_ir_alloc_inst(fn, IR_LOAD, load_ty);
                ld->a = ptr_id;
                uint32_t ld_id = ld->id;
                zeus_ir_insert_before(fn, cur, ld_id);
                fn->insts[cur].op = IR_BSWAP;
                fn->insts[cur].a = ld_id;
                fn->insts[cur].b = ZEUS_IR_NONE;
                fn->insts[cur].c = ZEUS_IR_NONE;
            } else if (is_le && load_ty != rty) {
                ZeusIrInst *ld = zeus_ir_alloc_inst(fn, IR_LOAD, load_ty);
                ld->a = ptr_id;
                uint32_t ld_id = ld->id;
                zeus_ir_insert_before(fn, cur, ld_id);
                fn->insts[cur].op = IR_ZEXT;
                fn->insts[cur].a = ld_id;
                fn->insts[cur].b = ZEUS_IR_NONE;
                fn->insts[cur].c = ZEUS_IR_NONE;
            } else {
                ZeusIrInst *ld = zeus_ir_alloc_inst(fn, IR_LOAD, load_ty);
                ld->a = ptr_id;
                uint32_t ld_id = ld->id;
                zeus_ir_insert_before(fn, cur, ld_id);
                ZeusIrInst *bs = zeus_ir_alloc_inst(fn, IR_BSWAP, load_ty);
                bs->a = ld_id;
                uint32_t bs_id = bs->id;
                zeus_ir_insert_before(fn, cur, bs_id);
                fn->insts[cur].op = IR_ZEXT;
                fn->insts[cur].a = bs_id;
                fn->insts[cur].b = ZEUS_IR_NONE;
                fn->insts[cur].c = ZEUS_IR_NONE;
            }
            for (uint32_t ni = 0u; ni < nnodes; ni++) {
                if (nodes[ni] < orig_ninst) { consumed[nodes[ni]] = 1u; }
            }
            changed = true;
        }

        /* Pass B (forward): coalesce two contiguous 32-bit LE/BE loads into one 64-bit load */
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (cur >= orig_ninst) { continue; }
            const ZeusIrInst *ins = &fn->insts[cur];
            if ((ins->op != IR_OR && ins->op != IR_ADD) || ins->type != IR_I64) {
                continue;
            }
            uint32_t ld1 = 0u, ld2 = 0u, b1 = 0u, b2 = 0u;
            int64_t o1 = 0, o2 = 0;
            bool be1 = false, be2 = false, hi1 = false, hi2 = false;
            uint32_t cur_epoch = inst_epoch[cur];
            if (!extract_u32_load_half(fn, b, ins->a, inst_epoch, orig_ninst, cur_epoch,
                                       &ld1, &b1, &o1, &be1, &hi1) ||
                !extract_u32_load_half(fn, b, ins->b, inst_epoch, orig_ninst, cur_epoch,
                                       &ld2, &b2, &o2, &be2, &hi2)) {
                continue;
            }
            if (b1 != b2 || be1 != be2 || hi1 == hi2) { continue; }
            uint32_t ld_lo_half = hi1 ? ld2 : ld1;
            uint32_t ld_hi_half = hi1 ? ld1 : ld2;
            int64_t off_lo_half = hi1 ? o2 : o1;
            int64_t off_hi_half = hi1 ? o1 : o2;
            if (!be1 && off_hi_half == off_lo_half + 4) {
                /* 64-bit LE load at ld_lo_half->a */
                uint32_t ptr_id = fn->insts[ld_lo_half].a;
                fn->insts[cur].op = IR_LOAD;
                fn->insts[cur].a = ptr_id;
                fn->insts[cur].b = ZEUS_IR_NONE;
                fn->insts[cur].c = ZEUS_IR_NONE;
                fn->insts[cur].is_volatile = false;
                changed = true;
            } else if (be1 && off_lo_half == off_hi_half + 4) {
                /* 64-bit BE load at ld_hi_half->a + BSWAP64 */
                uint32_t ptr_id = fn->insts[ld_hi_half].a;
                ZeusIrInst *ld = zeus_ir_alloc_inst(fn, IR_LOAD, IR_I64);
                ld->a = ptr_id;
                uint32_t ld_id = ld->id;
                zeus_ir_insert_before(fn, cur, ld_id);
                fn->insts[cur].op = IR_BSWAP;
                fn->insts[cur].a = ld_id;
                fn->insts[cur].b = ZEUS_IR_NONE;
                fn->insts[cur].c = ZEUS_IR_NONE;
                changed = true;
            }
        }
    }
    return changed;
}

/* =========================================================================
 * Campaign 16 P7: Little-Endian / Big-Endian Contiguous Byte-Store Merging
 * (4x/8x consecutive `IR_STORE i8` -> single `IR_STORE i32` / `IR_STORE i64`)
 * ========================================================================= */

typedef struct ByteStoreItem {
    uint32_t st_id;
    uint32_t ptr_id;
    uint32_t base;
    uint32_t dyn_idx;
    int64_t off;
    bool is_const;
    uint8_t const_byte;
    uint32_t src_val;
    uint32_t byte_pos;
} ByteStoreItem;

static bool extract_byte_store_val(const ZeusIrFunc *fn, uint32_t val_id,
                                   bool *out_is_const, uint8_t *out_const_byte,
                                   uint32_t *out_src_val, uint32_t *out_byte_pos) {
    if (val_id >= fn->inst_count) { return false; }
    const ZeusIrInst *vi = &fn->insts[val_id];
    if (vi->op == IR_CONST_I) {
        *out_is_const = true;
        *out_const_byte = (uint8_t)(vi->imm_u64 & 0xffu);
        *out_src_val = ZEUS_IR_NONE;
        *out_byte_pos = 0u;
        return true;
    }
    *out_is_const = false;
    *out_const_byte = 0u;
    uint32_t cur = val_id;
    if (fn->insts[cur].op == IR_TRUNC && fn->insts[cur].type == IR_I8 &&
        fn->insts[cur].a < fn->inst_count) {
        cur = fn->insts[cur].a;
    }
    /* Strip optional `& 0xff` mask */
    if (fn->insts[cur].op == IR_AND && fn->insts[cur].b < fn->inst_count &&
        fn->insts[fn->insts[cur].b].op == IR_CONST_I &&
        (fn->insts[fn->insts[cur].b].imm_u64 & 0xffu) == 0xffu &&
        fn->insts[cur].a < fn->inst_count) {
        cur = fn->insts[cur].a;
    }
    /* Optional right shift by multiple of 8 */
    uint32_t sh = 0u;
    if ((fn->insts[cur].op == IR_LSHR || fn->insts[cur].op == IR_ASHR) &&
        fn->insts[cur].b < fn->inst_count && fn->insts[fn->insts[cur].b].op == IR_CONST_I &&
        fn->insts[cur].a < fn->inst_count) {
        uint32_t bits = (fn->insts[cur].type == IR_I64) ? 64u : 32u;
        uint64_t raw_sh = fn->insts[fn->insts[cur].b].imm_u64;
        if (raw_sh >= bits || (raw_sh & 7u) != 0u) { return false; }
        sh = (uint32_t)raw_sh;
        cur = fn->insts[cur].a;
    }
    ZeusIrType sty = (ZeusIrType)fn->insts[cur].type;
    if (sty != IR_I32 && sty != IR_I64) { return false; }
    *out_src_val = cur;
    *out_byte_pos = sh >> 3;
    return true;
}

static bool inst_breaks_byte_store_run(const ZeusIrInst *ins) {
    switch ((ZeusIrOp)ins->op) {
        case IR_LOAD:
        case IR_VLOAD:
        case IR_VSTORE:
        case IR_CALL:
        case IR_DYN_ALLOCA:
        case IR_VA_START:
        case IR_VA_ARG:
        case IR_TRAP:
        case IR_BR:
        case IR_JMP:
        case IR_SWITCH:
        case IR_INDIRECT_BR:
        case IR_RET:
        case IR_UNREACHABLE:
        case IR_FENCE:
        case IR_CPUID:
        case IR_GS_LOAD:
            return true;
        default:
            if (zeus_ir_op_is_atomic(ins->op)) { return true; }
            return false;
    }
}

static bool try_merge_byte_store_window(ZeusIrFunc *fn, const ByteStoreItem *items,
                                        uint32_t start, uint32_t n) {
    uint32_t base = items[start].base;
    uint32_t dyn_idx = items[start].dyn_idx;
    int64_t min_off = items[start].off;
    uint32_t min_ptr = items[start].ptr_id;
    bool all_const = true;
    bool all_scalar = true;
    uint32_t src_val = items[start].src_val;

    for (uint32_t i = 0u; i < n; i++) {
        const ByteStoreItem *it = &items[start + i];
        if (it->base != base || it->dyn_idx != dyn_idx) { return false; }
        if (it->off < min_off) {
            min_off = it->off;
            min_ptr = it->ptr_id;
        }
        if (!it->is_const) { all_const = false; }
        if (it->is_const || it->src_val != src_val) { all_scalar = false; }
    }
    if (!all_const && !all_scalar) { return false; }
    if (all_scalar && n == 8u && fn->insts[src_val].type != IR_I64) { return false; }

    uint32_t off_mask = 0u;
    uint64_t const_packed = 0u;
    bool le_ok = all_scalar;
    bool be_ok = all_scalar;
    uint32_t bp_mask = 0u;

    for (uint32_t i = 0u; i < n; i++) {
        const ByteStoreItem *it = &items[start + i];
        int64_t rel = it->off - min_off;
        if (rel < 0 || rel >= (int64_t)n) { return false; }
        uint32_t rbit = 1u << (uint32_t)rel;
        if ((off_mask & rbit) != 0u) { return false; }
        off_mask |= rbit;
        if (all_const) {
            const_packed |= ((uint64_t)it->const_byte << ((uint32_t)rel * 8u));
        } else {
            if (it->byte_pos >= n) { return false; }
            bp_mask |= (1u << it->byte_pos);
            if ((uint32_t)rel != it->byte_pos) { le_ok = false; }
            if ((uint32_t)rel != (n - 1u - it->byte_pos)) { be_ok = false; }
        }
    }
    uint32_t full_mask = (1u << n) - 1u;
    if (off_mask != full_mask) { return false; }
    if (all_scalar && (bp_mask != full_mask || (!le_ok && !be_ok))) { return false; }

    uint32_t last_st = items[start + n - 1u].st_id;
    ZeusIrType st_ty = (n == 8u) ? IR_I64 : IR_I32;
    uint32_t store_val = ZEUS_IR_NONE;

    if (all_const) {
        ZeusIrInst *ci = zeus_ir_alloc_inst(fn, IR_CONST_I, st_ty);
        ci->imm_u64 = const_packed;
        store_val = ci->id;
        zeus_ir_insert_before(fn, last_st, store_val);
    } else {
        store_val = src_val;
        if (n == 4u && fn->insts[store_val].type == IR_I64) {
            ZeusIrInst *tr = zeus_ir_alloc_inst(fn, IR_TRUNC, IR_I32);
            tr->a = store_val;
            store_val = tr->id;
            zeus_ir_insert_before(fn, last_st, store_val);
        }
        if (be_ok && !le_ok) {
            ZeusIrInst *bs = zeus_ir_alloc_inst(fn, IR_BSWAP, st_ty);
            bs->a = store_val;
            store_val = bs->id;
            zeus_ir_insert_before(fn, last_st, store_val);
        }
    }

    ZeusIrInst *nst = zeus_ir_alloc_inst(fn, IR_STORE, IR_VOID);
    nst->a = min_ptr;
    nst->b = store_val;
    nst->is_volatile = false;
    uint32_t nst_id = nst->id;
    zeus_ir_insert_before(fn, last_st, nst_id);

    for (uint32_t i = 0u; i < n; i++) {
        zeus_ir_unlink_inst(fn, items[start + i].st_id);
    }
    return true;
}

bool zeus_opt_pass_coalesce_byte_stores(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar) {
    (void)ar;
    if (fn == NULL || target == NULL || fn->block_count == 0u || fn->inst_count < 4u) {
        return false;
    }
    /* Only emit unaligned 32/64-bit little-endian stores on architectures supporting them natively */
    if (target->arch != ZEUS_ARCH_ARM64 && target->arch != ZEUS_ARCH_X86_64 &&
        !zeus_arch_is_wasm(target->arch)) {
        return false;
    }

    bool changed = false;
    ByteStoreItem run[32];

    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t run_cnt = 0u;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE; ) {
            uint32_t next = fn->insts[cur].next_inst;
            const ZeusIrInst *ins = &fn->insts[cur];
            bool is_i8_store = (ins->op == IR_STORE && !ins->is_volatile &&
                                ins->a < fn->inst_count && ins->b < fn->inst_count &&
                                fn->insts[ins->b].type == IR_I8);
            bool flush = false;
            if (is_i8_store) {
                uint32_t base = ZEUS_IR_NONE, dyn_idx = ZEUS_IR_NONE;
                int64_t off = 0;
                bool is_c = false;
                uint8_t cbyte = 0u;
                uint32_t sval = ZEUS_IR_NONE, bpos = 0u;
                decompose_byte_load_ptr(fn, ins->a, &base, &dyn_idx, &off);
                if (base < fn->inst_count &&
                    extract_byte_store_val(fn, ins->b, &is_c, &cbyte, &sval, &bpos)) {
                    if (run_cnt >= 32u) {
                        /* Flush current full buffer before starting new */
                        uint32_t i = 0u;
                        while (i < run_cnt) {
                            if (i + 8u <= run_cnt && try_merge_byte_store_window(fn, run, i, 8u)) {
                                changed = true; i += 8u;
                            } else if (i + 4u <= run_cnt && try_merge_byte_store_window(fn, run, i, 4u)) {
                                changed = true; i += 4u;
                            } else {
                                i++;
                            }
                        }
                        run_cnt = 0u;
                    }
                    run[run_cnt].st_id = cur;
                    run[run_cnt].ptr_id = ins->a;
                    run[run_cnt].base = base;
                    run[run_cnt].dyn_idx = dyn_idx;
                    run[run_cnt].off = off;
                    run[run_cnt].is_const = is_c;
                    run[run_cnt].const_byte = cbyte;
                    run[run_cnt].src_val = sval;
                    run[run_cnt].byte_pos = bpos;
                    run_cnt++;
                } else {
                    flush = true;
                }
            } else if (ins->op == IR_STORE || inst_breaks_byte_store_run(ins)) {
                flush = true;
            }
            if (flush || next == ZEUS_IR_NONE) {
                if (run_cnt >= 4u) {
                    uint32_t i = 0u;
                    while (i < run_cnt) {
                        if (i + 8u <= run_cnt && try_merge_byte_store_window(fn, run, i, 8u)) {
                            changed = true; i += 8u;
                        } else if (i + 4u <= run_cnt && try_merge_byte_store_window(fn, run, i, 4u)) {
                            changed = true; i += 4u;
                        } else {
                            i++;
                        }
                    }
                }
                run_cnt = 0u;
            }
            cur = next;
        }
    }
    return changed;
}

/* =========================================================================
 * Campaign 16 P6: Intra-Block Store/Load Adjacency Scheduling for ARM64 STP/LDP
 * Slides an eligible 4/8-byte IR_STORE past intervening pure ALU instructions
 * (e.g. `add x12, x0, #1`) so adjacent `[base, #off]` + `[base, #off+bytes]`
 * stores sit back-to-back and pair cleanly into ARM64 `stp`!
 * ========================================================================= */

static bool pair_is_pure_alu(ZeusIrOp op) {
    switch (op) {
        case IR_CONST_I:
        case IR_CONST_F:
        case IR_COPY:
        case IR_PTRTOINT:
        case IR_INTTOPTR:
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
        case IR_SEXT:
        case IR_ZEXT:
        case IR_TRUNC:
        case IR_NOP:
            return true;
        default:
            return false;
    }
}

static uint32_t pair_ir_bytes(ZeusIrType ty) {
    switch (ty) {
        case IR_I32:
        case IR_F32: return 4u;
        case IR_I64:
        case IR_F64:
        case IR_PTR: return 8u;
        default: return 0u;
    }
}

static bool pair_inst_is_addr_chain_of(const ZeusIrFunc *fn, uint32_t id, uint32_t ptr_id, uint32_t depth) {
    if (id == ptr_id) { return true; }
    if (depth >= 5u || ptr_id >= fn->inst_count) { return false; }
    const ZeusIrInst *p = &fn->insts[ptr_id];
    if (p->op == IR_INTTOPTR || p->op == IR_PTRTOINT || p->op == IR_COPY) {
        return pair_inst_is_addr_chain_of(fn, id, p->a, depth + 1u);
    }
    if (p->op == IR_ADD || p->op == IR_SUB) {
        return pair_inst_is_addr_chain_of(fn, id, p->a, depth + 1u) ||
               pair_inst_is_addr_chain_of(fn, id, p->b, depth + 1u);
    }
    return false;
}

static bool pair_is_addr_chain_op(ZeusIrOp op) {
    switch (op) {
        case IR_CONST_I:
        case IR_PTRTOINT:
        case IR_INTTOPTR:
        case IR_COPY:
        case IR_ADD:
        case IR_SUB:
            return true;
        default:
            return false;
    }
}

static uint32_t pair_find_addr_head(const ZeusIrFunc *fn, uint32_t b, uint32_t st_id) {
    /* Walk backward across pure address-calculation instructions immediately before st_id
     * that belong solely to st_id's base+imm address calculation, never stepping onto
     * IR_PHI / IR_ALLOCA / IR_ARG / IR_LOAD / IR_CALL or any non-addr-chain op. */
    uint32_t ptr_id = fn->insts[st_id].a;
    uint32_t head = st_id;
    uint32_t prev = fn->insts[st_id].prev_inst;
    for (uint32_t guard = 0u; guard < 6u && prev != ZEUS_IR_NONE; guard++) {
        const ZeusIrInst *pi = &fn->insts[prev];
        if (pi->block_id != b || !pair_is_addr_chain_op((ZeusIrOp)pi->op)) { break; }
        if (pair_inst_is_addr_chain_of(fn, prev, ptr_id, 0u)) {
            head = prev;
            prev = pi->prev_inst;
            continue;
        }
        break;
    }
    return head;
}

bool zeus_opt_pass_pair_mem_ops(ZeusIrFunc *fn, ZeusArena *ar) {
    (void)ar;
    if (fn == NULL || fn->block_count == 0u || fn->inst_count < 3u) { return false; }
    bool changed = false;

    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t cur = fn->blocks[b].first_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t next = fn->insts[cur].next_inst;
            const ZeusIrInst *s1 = &fn->insts[cur];
            if (s1->op != IR_STORE || s1->is_volatile ||
                s1->a >= fn->inst_count || s1->b >= fn->inst_count) {
                cur = next;
                continue;
            }
            ZeusIrType t1 = (ZeusIrType)fn->insts[s1->b].type;
            uint32_t b1_sz = pair_ir_bytes(t1);
            bool fp1 = zeus_ir_type_is_float(t1);
            if (b1_sz != 4u && b1_sz != 8u) {
                cur = next;
                continue;
            }
            uint32_t base1 = ZEUS_IR_NONE;
            int64_t off1 = 0;
            zeus_opt_decompose_ptr_offset(fn, s1->a, &base1, &off1);
            if (base1 >= fn->inst_count || off1 < 0 || (off1 & ((int64_t)b1_sz - 1)) != 0) {
                cur = next;
                continue;
            }
            /* Look ahead past pure ALU ops (up to 10 insts) for a matching adjacent IR_STORE */
            uint32_t pure_list[10];
            uint32_t pure_cnt = 0u;
            uint32_t match_st = ZEUS_IR_NONE;
            for (uint32_t w = next; w != ZEUS_IR_NONE && pure_cnt < 10u;
                 w = fn->insts[w].next_inst) {
                const ZeusIrInst *wi = &fn->insts[w];
                if (wi->op == IR_STORE) {
                    if (pure_cnt > 0u && !wi->is_volatile &&
                        wi->a < fn->inst_count && wi->b < fn->inst_count) {
                        ZeusIrType t2 = (ZeusIrType)fn->insts[wi->b].type;
                        if (pair_ir_bytes(t2) == b1_sz && zeus_ir_type_is_float(t2) == fp1) {
                            uint32_t base2 = ZEUS_IR_NONE;
                            int64_t off2 = 0;
                            zeus_opt_decompose_ptr_offset(fn, wi->a, &base2, &off2);
                            if (base2 == base1 && off2 >= 0 &&
                                (off2 == off1 + (int64_t)b1_sz || off1 == off2 + (int64_t)b1_sz)) {
                                int64_t lo_off = off1 < off2 ? off1 : off2;
                                int64_t max_off = (b1_sz == 8u) ? 504 : 252;
                                if (lo_off <= max_off) {
                                    match_st = w;
                                }
                            }
                        }
                    }
                    break;
                }
                if (!pair_is_pure_alu((ZeusIrOp)wi->op)) {
                    break;
                }
                pure_list[pure_cnt++] = w;
            }
            if (match_st != ZEUS_IR_NONE) {
                /* Hoist ONLY non-address-chain pure ALU producers (e.g. `add x12, x0, #1`)
                 * ABOVE s1's address calculation, keeping both s1's and s2's own address
                 * calculations immediately before their respective IR_STOREs so ARM64
                 * base+imm address fusion AND STP pairing BOTH fire! */
                uint32_t s2_ptr = fn->insts[match_st].a;
                uint32_t non_addr_cnt = 0u;
                bool can_hoist = true;
                for (uint32_t pi = 0u; pi < pure_cnt; pi++) {
                    if (!pair_inst_is_addr_chain_of(fn, pure_list[pi], s2_ptr, 0u)) {
                        non_addr_cnt++;
                    }
                }
                if (non_addr_cnt > 0u) {
                    /* Verify no non-addr op depends on a skipped s2 addr-chain op */
                    uint32_t insert_pt = pair_find_addr_head(fn, b, cur);
                    for (uint32_t pi = 0u; pi < pure_cnt && can_hoist; pi++) {
                        uint32_t pid = pure_list[pi];
                        if (pair_inst_is_addr_chain_of(fn, pid, s2_ptr, 0u)) { continue; }
                        const ZeusIrInst *pins = &fn->insts[pid];
                        for (uint32_t pj = 0u; pj < pi; pj++) {
                            if (pair_inst_is_addr_chain_of(fn, pure_list[pj], s2_ptr, 0u) &&
                                (pins->a == pure_list[pj] || pins->b == pure_list[pj] ||
                                 pins->c == pure_list[pj])) {
                                can_hoist = false;
                                break;
                            }
                        }
                    }
                    if (can_hoist) {
                        /* Never hoist a pure instruction above any instruction in [insert_pt .. cur)
                         * that it depends on, nor before any IR_PHI. */
                        for (uint32_t pi = 0u; pi < pure_cnt && insert_pt != cur; pi++) {
                            uint32_t pid = pure_list[pi];
                            if (pair_inst_is_addr_chain_of(fn, pid, s2_ptr, 0u)) { continue; }
                            const ZeusIrInst *pins = &fn->insts[pid];
                            for (uint32_t scan = insert_pt; scan != cur && scan != ZEUS_IR_NONE;
                                 scan = fn->insts[scan].next_inst) {
                                if (pins->a == scan || pins->b == scan || pins->c == scan) {
                                    insert_pt = fn->insts[scan].next_inst;
                                }
                            }
                        }
                        if (insert_pt == ZEUS_IR_NONE || fn->insts[insert_pt].op == IR_PHI) {
                            can_hoist = false;
                        }
                    }
                    if (can_hoist) {
                        uint32_t after_match = fn->insts[match_st].next_inst;
                        for (uint32_t pi = 0u; pi < pure_cnt; pi++) {
                            uint32_t pid = pure_list[pi];
                            if (pair_inst_is_addr_chain_of(fn, pid, s2_ptr, 0u)) { continue; }
                            zeus_ir_unlink_inst(fn, pid);
                            zeus_ir_insert_before(fn, insert_pt, pid);
                        }
                        changed = true;
                        cur = after_match;
                        continue;
                    }
                }
                /* Even if nothing to hoist (already separated only by s2's address calc),
                 * skip past match_st so we pair (s1, s2), (s3, s4), ... cleanly! */
                cur = fn->insts[match_st].next_inst;
                continue;
            }
            cur = next;
        }
    }

    /* Second sweep: pair adjacent same-base 16-byte-aligned IR_VLOADs separated by
     * pure non-memory/non-barrier ops (e.g. `vload [p,#0]; sdot; vload [p,#16]`)
     * by hoisting the second VLOAD right after the first -> ARM64 LDP Q,Q! */
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t cur = fn->blocks[b].first_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t next = fn->insts[cur].next_inst;
            const ZeusIrInst *v1 = &fn->insts[cur];
            if (v1->op != IR_VLOAD || v1->is_volatile) {
                cur = next;
                continue;
            }
            int64_t off1 = (int64_t)v1->imm_u64;
            if (off1 < -1024 || off1 > 1008 || (off1 & 15) != 0) {
                cur = next;
                continue;
            }
            if (next != ZEUS_IR_NONE && fn->insts[next].op == IR_VLOAD &&
                fn->insts[next].a == v1->a && (int64_t)fn->insts[next].imm_u64 == off1 + 16) {
                /* Already adjacent: skip past the pair so we pair (0,16), (32,48), ... */
                cur = fn->insts[next].next_inst;
                continue;
            }
            uint32_t match_v2 = ZEUS_IR_NONE;
            uint32_t steps = 0u;
            for (uint32_t w = next; w != ZEUS_IR_NONE && steps < 8u;
                 w = fn->insts[w].next_inst, steps++) {
                const ZeusIrInst *wi = &fn->insts[w];
                ZeusIrOp wop = (ZeusIrOp)wi->op;
                if (wop == IR_VLOAD) {
                    if (!wi->is_volatile && wi->a == v1->a && (int64_t)wi->imm_u64 == off1 + 16) {
                        match_v2 = w;
                        break;
                    }
                    continue;
                }
                if (wop == IR_STORE || wop == IR_VSTORE || wop == IR_CALL ||
                    zeus_ir_op_is_atomic(wop) || zeus_ir_op_is_terminator(wop) ||
                    wop == IR_LOAD || wop == IR_DYN_ALLOCA || wop == IR_VA_START ||
                    wop == IR_VA_ARG || wop == IR_PHI) {
                    break;
                }
            }
            if (match_v2 != ZEUS_IR_NONE) {
                zeus_ir_unlink_inst(fn, match_v2);
                zeus_ir_insert_before(fn, next, match_v2);
                changed = true;
                cur = next;
                continue;
            }
            cur = next;
        }
    }
    return changed;
}

/* =========================================================================
 * Module Optimization Driver
 * ========================================================================= */

/* =========================================================================
 * Pass 9: Small Constant-Size Memory Builtin Lowering (memset/memcpy/memmove)
 * ========================================================================= */

static uint32_t emit_ptr_offset_before(ZeusIrFunc *fn, uint32_t before_id,
                                       uint32_t base_ptr, uint32_t base_i64, uint64_t off) {
    if (off == 0u) { return base_ptr; }
    ZeusIrInst *co = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
    co->imm_u64 = off;
    uint32_t co_id = co->id;
    zeus_ir_insert_before(fn, before_id, co_id);

    ZeusIrInst *ad = zeus_ir_alloc_inst(fn, IR_ADD, IR_I64);
    ad->a = base_i64;
    ad->b = co_id;
    uint32_t ad_id = ad->id;
    zeus_ir_insert_before(fn, before_id, ad_id);

    ZeusIrInst *pt = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
    pt->a = ad_id;
    uint32_t pt_id = pt->id;
    zeus_ir_insert_before(fn, before_id, pt_id);
    return pt_id;
}

typedef struct RodataLookup {
    const ZeusIrData **buckets;
    uint32_t mask;
    bool built;
} RodataLookup;

static uint32_t rodata_str_hash(const char *s, uint32_t len) {
    uint32_t h = 2166136261u;
    for (uint32_t i = 0u; i < len; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

static void rodata_lookup_init(RodataLookup *rl, const ZeusIrModule *mod, ZeusArena *ar) {
    rl->buckets = NULL;
    rl->mask = 0u;
    rl->built = true;
    if (mod == NULL) { return; }
    uint32_t total = mod->rodata_count + mod->global_count;
    if (total == 0u) { return; }
    uint32_t cap = 16u;
    while (cap < total * 2u) { cap *= 2u; }
    rl->buckets = ZEUS_ARENA_NEW_ARRAY(ar, const ZeusIrData *, cap);
    rl->mask = cap - 1u;
    for (int pass = 0; pass < 2; pass++) {
        const ZeusIrData *d = (pass == 0) ? mod->rodata : mod->globals;
        for (; d != NULL; d = d->next) {
            if (!d->is_rodata || !d->is_defined || d->is_weak || d->is_tls ||
                d->relocs != NULL || d->bytes == NULL || d->name.ptr == NULL) {
                continue;
            }
            uint32_t idx = rodata_str_hash(d->name.ptr, d->name.len) & rl->mask;
            while (rl->buckets[idx] != NULL) { idx = (idx + 1u) & rl->mask; }
            rl->buckets[idx] = d;
        }
    }
}

static const ZeusIrData *rodata_lookup_find(const RodataLookup *rl, ZeusStr sym) {
    if (rl->buckets == NULL || sym.ptr == NULL) { return NULL; }
    uint32_t idx = rodata_str_hash(sym.ptr, sym.len) & rl->mask;
    while (rl->buckets[idx] != NULL) {
        const ZeusIrData *d = rl->buckets[idx];
        if (d->name.ptr == sym.ptr ||
            (d->name.len == sym.len && memcmp(d->name.ptr, sym.ptr, sym.len) == 0)) {
            return d;
        }
        idx = (idx + 1u) & rl->mask;
    }
    return NULL;
}

/* Try reading `step` little-endian bytes from an immutable .rodata symbol (optional +const off) */
static bool try_read_rodata_le(const RodataLookup *rl, const ZeusIrFunc *fn,
                               uint32_t ptr_id, uint64_t off, uint64_t step, uint64_t *out_val) {
    uint32_t base = ZEUS_IR_NONE;
    int64_t disp = 0;
    zeus_opt_decompose_ptr_offset(fn, ptr_id, &base, &disp);
    if (base >= fn->inst_count || disp < 0) { return false; }
    const ZeusIrInst *bi = &fn->insts[base];
    if (bi->op != IR_SYM_ADDR && bi->op != IR_GLOBAL_ADDR) { return false; }
    const ZeusIrData *d = rodata_lookup_find(rl, bi->sym);
    if (d == NULL || d->bytes == NULL) { return false; }
    uint64_t start = (uint64_t)disp + off;
    if (start < off || start + step < start || start + step > (uint64_t)d->len) {
        return false;
    }
    uint64_t v = 0u;
    for (uint64_t i = 0u; i < step; i++) {
        v |= ((uint64_t)d->bytes[start + i]) << (8u * i);
    }
    *out_val = v;
    return true;
}

static uint32_t emit_memcmp_chunk_val(const RodataLookup *rl, ZeusIrFunc *fn, uint32_t before_id,
                                      uint32_t ptr_id, uint32_t ptr_i64, uint64_t off,
                                      ZeusIrType lty, uint64_t step, ZeusIrType res_ty) {
    uint64_t cval = 0u;
    if (try_read_rodata_le(rl, fn, ptr_id, off, step, &cval)) {
        ZeusIrInst *ci = zeus_ir_alloc_inst(fn, IR_CONST_I, res_ty);
        ci->imm_u64 = cval;
        uint32_t cid = ci->id;
        zeus_ir_insert_before(fn, before_id, cid);
        return cid;
    }
    uint32_t p = emit_ptr_offset_before(fn, before_id, ptr_id, ptr_i64, off);
    ZeusIrInst *ld = zeus_ir_alloc_inst(fn, IR_LOAD, lty);
    ld->a = p;
    uint32_t lid = ld->id;
    zeus_ir_insert_before(fn, before_id, lid);
    if (lty != res_ty) {
        ZeusIrInst *zx = zeus_ir_alloc_inst(fn, IR_ZEXT, res_ty);
        zx->a = lid;
        uint32_t zid = zx->id;
        zeus_ir_insert_before(fn, before_id, zid);
        return zid;
    }
    return lid;
}

static bool is_memcmp_eq0_use(const ZeusIrFunc *fn, uint32_t user_id, uint32_t call_id) {
    const ZeusIrInst *u = &fn->insts[user_id];
    if (u->op == IR_BR) {
        return u->a == call_id;
    }
    if (u->op == IR_ICMP && (u->cmp == IR_CMP_EQ || u->cmp == IR_CMP_NE)) {
        if (u->a == call_id && u->b < fn->inst_count &&
            fn->insts[u->b].op == IR_CONST_I && fn->insts[u->b].imm_u64 == 0u) {
            return true;
        }
        if (u->b == call_id && u->a < fn->inst_count &&
            fn->insts[u->a].op == IR_CONST_I && fn->insts[u->a].imm_u64 == 0u) {
            return true;
        }
    }
    return false;
}

bool zeus_opt_pass_lower_mem_builtins(const ZeusIrModule *mod, ZeusIrFunc *fn, ZeusArena *ar,
                                    bool allow_memset, bool allow_memcpy,
                                    bool allow_memmove, bool allow_memcmp) {
    if (!allow_memset && !allow_memcpy && !allow_memmove && !allow_memcmp) { return false; }
    bool target_unaligned_le = (mod != NULL && mod->target != NULL &&
                                (mod->target->arch == ZEUS_ARCH_ARM64 ||
                                 mod->target->arch == ZEUS_ARCH_X86_64));
    uint8_t *memcmp_eq0 = NULL;
    uint32_t memcmp_eq0_cap = 0u;
    bool memcmp_checked = false;
    RodataLookup rodata_lu = { NULL, 0u, false };

    bool changed = false;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t cur = fn->blocks[b].first_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t next = fn->insts[cur].next_inst;
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_CALL || ins->sym.ptr == NULL ||
                ins->call->is_variadic || ins->call_ret_ptr != ZEUS_IR_NONE ||
                ins->arg_count != 3u) {
                cur = next;
                continue;
            }
            const char *nm = ins->sym.ptr;
            int kind = 0; /* 1=memset, 2=memcpy, 3=memmove, 4=memcmp/bcmp */
            if (ins->type == IR_PTR) {
                if (nm[0] == 'm') {
                    if (allow_memset && strcmp(nm, "memset") == 0) { kind = 1; }
                    else if (allow_memcpy && strcmp(nm, "memcpy") == 0) { kind = 2; }
                    else if (allow_memmove && strcmp(nm, "memmove") == 0) { kind = 3; }
                } else if (nm[0] == '_') {
                    if (allow_memset && strcmp(nm, "__builtin_memset") == 0) { kind = 1; }
                    else if (allow_memcpy && strcmp(nm, "__builtin_memcpy") == 0) { kind = 2; }
                    else if (allow_memmove && strcmp(nm, "__builtin_memmove") == 0) { kind = 3; }
                }
            } else if (ins->type == IR_I32 && allow_memcmp && target_unaligned_le) {
                if ((nm[0] == 'm' && strcmp(nm, "memcmp") == 0) ||
                    (nm[0] == 'b' && strcmp(nm, "bcmp") == 0) ||
                    (nm[0] == '_' && strcmp(nm, "__builtin_memcmp") == 0)) {
                    kind = 4;
                }
            }
            if (kind == 0) {
                cur = next;
                continue;
            }

            uint32_t a0 = fn->arg_pool[ins->arg_start + 0u];
            uint32_t a1 = fn->arg_pool[ins->arg_start + 1u];
            uint32_t a2 = fn->arg_pool[ins->arg_start + 2u];
            if (a0 >= fn->inst_count || a1 >= fn->inst_count || a2 >= fn->inst_count) {
                cur = next;
                continue;
            }
            if (fn->insts[a0].type != IR_PTR) {
                cur = next;
                continue;
            }
            if (kind == 4) {
                if (fn->insts[a1].type != IR_PTR || fn->insts[a2].op != IR_CONST_I) {
                    cur = next;
                    continue;
                }
                uint64_t len = fn->insts[a2].imm_u64;
                if (len == 0u || a0 == a1) {
                    ZeusIrInst *cm = &fn->insts[cur];
                    cm->op = IR_CONST_I;
                    cm->type = IR_I32;
                    cm->imm_u64 = 0u;
                    cm->a = ZEUS_IR_NONE; cm->b = ZEUS_IR_NONE; cm->c = ZEUS_IR_NONE;
                    cm->arg_start = 0u; cm->arg_count = 0u;
                    cm->sym.ptr = NULL; cm->sym.len = 0u;
                    cm->call_ret_ptr = ZEUS_IR_NONE; cm->call = NULL;
                    changed = true;
                    cur = next;
                    continue;
                }
                if (len > 16u) {
                    cur = next;
                    continue;
                }
                /* Lazily compute O(N) eq0-only use table once per function */
                if (!memcmp_checked) {
                    memcmp_checked = true;
                    memcmp_eq0_cap = fn->inst_count;
                    memcmp_eq0 = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, memcmp_eq0_cap);
                    uint8_t *has_use = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, memcmp_eq0_cap);
                    for (uint32_t bb = 0u; bb < fn->block_count; bb++) {
                        for (uint32_t ci = fn->blocks[bb].first_inst; ci != ZEUS_IR_NONE;
                             ci = fn->insts[ci].next_inst) {
                            const ZeusIrInst *ii = &fn->insts[ci];
                            if (ii->op == IR_CALL && ii->type == IR_I32 && ii->sym.ptr != NULL &&
                                ii->arg_count == 3u && !ii->call->is_variadic &&
                                ii->call_ret_ptr == ZEUS_IR_NONE &&
                                ((ii->sym.ptr[0] == 'm' && strcmp(ii->sym.ptr, "memcmp") == 0) ||
                                 (ii->sym.ptr[0] == 'b' && strcmp(ii->sym.ptr, "bcmp") == 0) ||
                                 (ii->sym.ptr[0] == '_' && strcmp(ii->sym.ptr, "__builtin_memcmp") == 0))) {
                                memcmp_eq0[ci] = 1u;
                            }
                        }
                    }
                    for (uint32_t bb = 0u; bb < fn->block_count; bb++) {
                        for (uint32_t ui = fn->blocks[bb].first_inst; ui != ZEUS_IR_NONE;
                             ui = fn->insts[ui].next_inst) {
                            const ZeusIrInst *u = &fn->insts[ui];
                            if (u->op == IR_PHI) {
                                for (uint32_t k = 0u; k < u->arg_count; k += 2u) {
                                    uint32_t v = fn->arg_pool[u->arg_start + k + 1u];
                                    if (v < memcmp_eq0_cap) { memcmp_eq0[v] = 0u; }
                                }
                            } else if (u->op == IR_CALL) {
                                if (u->sym.ptr == NULL && u->a < memcmp_eq0_cap) { memcmp_eq0[u->a] = 0u; }
                                if (u->call_ret_ptr < memcmp_eq0_cap) { memcmp_eq0[u->call_ret_ptr] = 0u; }
                                for (uint32_t k = 0u; k < u->arg_count; k++) {
                                    uint32_t v = fn->arg_pool[u->arg_start + k];
                                    if (v < memcmp_eq0_cap) { memcmp_eq0[v] = 0u; }
                                }
                            } else if (u->op == IR_BR || u->op == IR_SWITCH ||
                                       u->op == IR_INDIRECT_BR || u->op == IR_RET) {
                                if (u->a < memcmp_eq0_cap && memcmp_eq0[u->a]) {
                                    has_use[u->a] = 1u;
                                    if (!is_memcmp_eq0_use(fn, ui, u->a)) { memcmp_eq0[u->a] = 0u; }
                                }
                            } else if (u->op != IR_NOP && u->op != IR_CONST_I && u->op != IR_CONST_F &&
                                       u->op != IR_SYM_ADDR && u->op != IR_GLOBAL_ADDR &&
                                       u->op != IR_TLS_ADDR && u->op != IR_BLOCK_ADDR &&
                                       u->op != IR_ARG && u->op != IR_ALLOCA &&
                                       u->op != IR_FRAME_ADDR && u->op != IR_SRET_PTR &&
                                       u->op != IR_FENCE && u->op != IR_JMP &&
                                       u->op != IR_UNREACHABLE && u->op != IR_TRAP) {
                                uint32_t ops[3] = { u->a, u->b, u->c };
                                for (int oi = 0; oi < 3; oi++) {
                                    uint32_t v = ops[oi];
                                    if (v < memcmp_eq0_cap && memcmp_eq0[v]) {
                                        has_use[v] = 1u;
                                        if (!is_memcmp_eq0_use(fn, ui, v)) { memcmp_eq0[v] = 0u; }
                                    }
                                }
                            }
                        }
                    }
                    for (uint32_t ci = 0u; ci < memcmp_eq0_cap; ci++) {
                        if (memcmp_eq0[ci] && !has_use[ci]) { memcmp_eq0[ci] = 0u; }
                    }
                }
                if (cur >= memcmp_eq0_cap || !memcmp_eq0[cur]) {
                    cur = next;
                    continue;
                }
                if (!rodata_lu.built) {
                    rodata_lookup_init(&rodata_lu, mod, ar);
                }
                /* Emit 1 or 2 loads covering exact [0, len) bytes (zero OOB reads!) */
                uint32_t p0_i64 = ZEUS_IR_NONE, p1_i64 = ZEUS_IR_NONE;
                bool need_off = (len == 3u || (len >= 5u && len <= 7u) || len >= 9u);
                if (need_off) {
                    ZeusIrInst *i0 = zeus_ir_alloc_inst(fn, IR_PTRTOINT, IR_I64);
                    i0->a = a0; p0_i64 = i0->id;
                    zeus_ir_insert_before(fn, cur, p0_i64);
                    ZeusIrInst *i1 = zeus_ir_alloc_inst(fn, IR_PTRTOINT, IR_I64);
                    i1->a = a1; p1_i64 = i1->id;
                    zeus_ir_insert_before(fn, cur, p1_i64);
                }
                uint32_t res_id = ZEUS_IR_NONE;
                if (len <= 4u && len != 3u) {
                    ZeusIrType lty = (len == 1u) ? IR_I8 : (len == 2u ? IR_I16 : IR_I32);
                    uint32_t va = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a0, p0_i64, 0u, lty, len, IR_I32);
                    uint32_t vb = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a1, p1_i64, 0u, lty, len, IR_I32);
                    ZeusIrInst *xr = zeus_ir_alloc_inst(fn, IR_XOR, IR_I32);
                    xr->a = va; xr->b = vb;
                    res_id = xr->id;
                    zeus_ir_insert_before(fn, cur, res_id);
                } else if (len == 3u) {
                    uint32_t va0 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a0, p0_i64, 0u, IR_I16, 2u, IR_I32);
                    uint32_t vb0 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a1, p1_i64, 0u, IR_I16, 2u, IR_I32);
                    uint32_t va1 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a0, p0_i64, 2u, IR_I8, 1u, IR_I32);
                    uint32_t vb1 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a1, p1_i64, 2u, IR_I8, 1u, IR_I32);
                    ZeusIrInst *x0 = zeus_ir_alloc_inst(fn, IR_XOR, IR_I32);
                    x0->a = va0; x0->b = vb0; uint32_t x0_id = x0->id;
                    zeus_ir_insert_before(fn, cur, x0_id);
                    ZeusIrInst *x1 = zeus_ir_alloc_inst(fn, IR_XOR, IR_I32);
                    x1->a = va1; x1->b = vb1; uint32_t x1_id = x1->id;
                    zeus_ir_insert_before(fn, cur, x1_id);
                    ZeusIrInst *orr = zeus_ir_alloc_inst(fn, IR_OR, IR_I32);
                    orr->a = x0_id; orr->b = x1_id; res_id = orr->id;
                    zeus_ir_insert_before(fn, cur, res_id);
                } else if (len <= 7u) {
                    uint64_t off1 = len - 4u;
                    uint32_t va0 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a0, p0_i64, 0u, IR_I32, 4u, IR_I32);
                    uint32_t vb0 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a1, p1_i64, 0u, IR_I32, 4u, IR_I32);
                    uint32_t va1 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a0, p0_i64, off1, IR_I32, 4u, IR_I32);
                    uint32_t vb1 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a1, p1_i64, off1, IR_I32, 4u, IR_I32);
                    ZeusIrInst *x0 = zeus_ir_alloc_inst(fn, IR_XOR, IR_I32);
                    x0->a = va0; x0->b = vb0; uint32_t x0_id = x0->id;
                    zeus_ir_insert_before(fn, cur, x0_id);
                    ZeusIrInst *x1 = zeus_ir_alloc_inst(fn, IR_XOR, IR_I32);
                    x1->a = va1; x1->b = vb1; uint32_t x1_id = x1->id;
                    zeus_ir_insert_before(fn, cur, x1_id);
                    ZeusIrInst *orr = zeus_ir_alloc_inst(fn, IR_OR, IR_I32);
                    orr->a = x0_id; orr->b = x1_id; res_id = orr->id;
                    zeus_ir_insert_before(fn, cur, res_id);
                } else if (len == 8u) {
                    uint32_t va = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a0, p0_i64, 0u, IR_I64, 8u, IR_I64);
                    uint32_t vb = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a1, p1_i64, 0u, IR_I64, 8u, IR_I64);
                    ZeusIrInst *ic = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                    ic->cmp = (uint8_t)IR_CMP_NE;
                    ic->a = va; ic->b = vb;
                    res_id = ic->id;
                    zeus_ir_insert_before(fn, cur, res_id);
                } else {
                    uint64_t off1 = len - 8u;
                    uint32_t va0 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a0, p0_i64, 0u, IR_I64, 8u, IR_I64);
                    uint32_t vb0 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a1, p1_i64, 0u, IR_I64, 8u, IR_I64);
                    uint32_t va1 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a0, p0_i64, off1, IR_I64, 8u, IR_I64);
                    uint32_t vb1 = emit_memcmp_chunk_val(&rodata_lu, fn, cur, a1, p1_i64, off1, IR_I64, 8u, IR_I64);
                    ZeusIrInst *x0 = zeus_ir_alloc_inst(fn, IR_XOR, IR_I64);
                    x0->a = va0; x0->b = vb0; uint32_t x0_id = x0->id;
                    zeus_ir_insert_before(fn, cur, x0_id);
                    ZeusIrInst *x1 = zeus_ir_alloc_inst(fn, IR_XOR, IR_I64);
                    x1->a = va1; x1->b = vb1; uint32_t x1_id = x1->id;
                    zeus_ir_insert_before(fn, cur, x1_id);
                    ZeusIrInst *orr = zeus_ir_alloc_inst(fn, IR_OR, IR_I64);
                    orr->a = x0_id; orr->b = x1_id; uint32_t or_id = orr->id;
                    zeus_ir_insert_before(fn, cur, or_id);
                    ZeusIrInst *z0 = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                    z0->imm_u64 = 0u; uint32_t z0_id = z0->id;
                    zeus_ir_insert_before(fn, cur, z0_id);
                    ZeusIrInst *ic = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
                    ic->cmp = (uint8_t)IR_CMP_NE;
                    ic->a = or_id; ic->b = z0_id;
                    res_id = ic->id;
                    zeus_ir_insert_before(fn, cur, res_id);
                }
                ZeusIrInst *cm = &fn->insts[cur];
                cm->op = IR_COPY;
                cm->type = IR_I32;
                cm->a = res_id; cm->b = ZEUS_IR_NONE; cm->c = ZEUS_IR_NONE;
                cm->arg_start = 0u; cm->arg_count = 0u;
                cm->sym.ptr = NULL; cm->sym.len = 0u;
                cm->call_ret_ptr = ZEUS_IR_NONE; cm->call = NULL;
                changed = true;
                cur = next;
                continue;
            }
            /* Redundant self-copy memcpy(p, p, n) / memmove(p, p, n) -> p */
            if ((kind == 2 || kind == 3) && a0 == a1) {
                ZeusIrInst *call_mut = &fn->insts[cur];
                call_mut->op = IR_COPY;
                call_mut->type = IR_PTR;
                call_mut->a = a0;
                call_mut->b = ZEUS_IR_NONE;
                call_mut->c = ZEUS_IR_NONE;
                call_mut->arg_start = 0u;
                call_mut->arg_count = 0u;
                call_mut->sym.ptr = NULL;
                call_mut->sym.len = 0u;
                call_mut->call_ret_ptr = ZEUS_IR_NONE;
                call_mut->call = NULL;
                changed = true;
                cur = next;
                continue;
            }
            if (fn->insts[a2].op != IR_CONST_I) {
                cur = next;
                continue;
            }
            uint64_t len = fn->insts[a2].imm_u64;

            if (kind == 1) {
                if (fn->insts[a1].op != IR_CONST_I) {
                    cur = next;
                    continue;
                }
                uint8_t byte_v = (uint8_t)(fn->insts[a1].imm_u64 & 0xffu);
                uint64_t max_len = (byte_v == 0u) ? 128u : 64u;
                if (len > max_len) {
                    cur = next;
                    continue;
                }
                uint64_t fill64 = (uint64_t)byte_v * UINT64_C(0x0101010101010101);
                uint32_t base_i64 = ZEUS_IR_NONE;
                if (len > 8u || (len > 4u && len < 8u) || len == 3u) {
                    ZeusIrInst *p2i = zeus_ir_alloc_inst(fn, IR_PTRTOINT, IR_I64);
                    p2i->a = a0;
                    base_i64 = p2i->id;
                    zeus_ir_insert_before(fn, cur, base_i64);
                }
                uint32_t c64 = ZEUS_IR_NONE, c32 = ZEUS_IR_NONE, c16 = ZEUS_IR_NONE, c8 = ZEUS_IR_NONE;
                uint64_t off = 0u;
                while (off < len) {
                    uint64_t rem = len - off;
                    ZeusIrType sty = IR_I8;
                    uint64_t step = 1u;
                    uint32_t *cslot = &c8;
                    uint64_t cval = byte_v;
                    if (rem >= 8u) { sty = IR_I64; step = 8u; cslot = &c64; cval = fill64; }
                    else if (rem >= 4u) { sty = IR_I32; step = 4u; cslot = &c32; cval = (uint32_t)fill64; }
                    else if (rem >= 2u) { sty = IR_I16; step = 2u; cslot = &c16; cval = (uint16_t)fill64; }
                    if (*cslot == ZEUS_IR_NONE) {
                        ZeusIrInst *cv = zeus_ir_alloc_inst(fn, IR_CONST_I, sty);
                        cv->imm_u64 = cval;
                        *cslot = cv->id;
                        zeus_ir_insert_before(fn, cur, *cslot);
                    }
                    uint32_t ptr_id = emit_ptr_offset_before(fn, cur, a0, base_i64, off);
                    ZeusIrInst *st = zeus_ir_alloc_inst(fn, IR_STORE, IR_VOID);
                    st->a = ptr_id;
                    st->b = *cslot;
                    uint32_t st_id = st->id;
                    zeus_ir_insert_before(fn, cur, st_id);
                    off += step;
                }
            } else {
                if (fn->insts[a1].type != IR_PTR) {
                    cur = next;
                    continue;
                }
                uint64_t max_len = (kind == 2) ? 64u : 16u;
                if (len > max_len) {
                    cur = next;
                    continue;
                }
                uint32_t dst_i64 = ZEUS_IR_NONE;
                uint32_t src_i64 = ZEUS_IR_NONE;
                if (len > 8u || (len > 4u && len < 8u) || len == 3u) {
                    ZeusIrInst *dp = zeus_ir_alloc_inst(fn, IR_PTRTOINT, IR_I64);
                    dp->a = a0;
                    dst_i64 = dp->id;
                    zeus_ir_insert_before(fn, cur, dst_i64);
                    ZeusIrInst *sp = zeus_ir_alloc_inst(fn, IR_PTRTOINT, IR_I64);
                    sp->a = a1;
                    src_i64 = sp->id;
                    zeus_ir_insert_before(fn, cur, src_i64);
                }
                if (kind == 2) {
                    uint64_t off = 0u;
                    while (off < len) {
                        uint64_t rem = len - off;
                        ZeusIrType lty = IR_I8;
                        uint64_t step = 1u;
                        if (rem >= 8u) { lty = IR_I64; step = 8u; }
                        else if (rem >= 4u) { lty = IR_I32; step = 4u; }
                        else if (rem >= 2u) { lty = IR_I16; step = 2u; }
                        uint32_t sptr = emit_ptr_offset_before(fn, cur, a1, src_i64, off);
                        ZeusIrInst *ld = zeus_ir_alloc_inst(fn, IR_LOAD, lty);
                        ld->a = sptr;
                        uint32_t ld_id = ld->id;
                        zeus_ir_insert_before(fn, cur, ld_id);
                        uint32_t dptr = emit_ptr_offset_before(fn, cur, a0, dst_i64, off);
                        ZeusIrInst *st = zeus_ir_alloc_inst(fn, IR_STORE, IR_VOID);
                        st->a = dptr;
                        st->b = ld_id;
                        uint32_t st_id = st->id;
                        zeus_ir_insert_before(fn, cur, st_id);
                        off += step;
                    }
                } else {
                    /* memmove <= 16B: emit ALL loads first, then ALL stores (100% overlap-safe!) */
                    uint32_t ld_ids[4];
                    uint64_t ld_offs[4];
                    uint32_t nchunks = 0u;
                    uint64_t off = 0u;
                    while (off < len && nchunks < 4u) {
                        uint64_t rem = len - off;
                        ZeusIrType lty = IR_I8;
                        uint64_t step = 1u;
                        if (rem >= 8u) { lty = IR_I64; step = 8u; }
                        else if (rem >= 4u) { lty = IR_I32; step = 4u; }
                        else if (rem >= 2u) { lty = IR_I16; step = 2u; }
                        uint32_t sptr = emit_ptr_offset_before(fn, cur, a1, src_i64, off);
                        ZeusIrInst *ld = zeus_ir_alloc_inst(fn, IR_LOAD, lty);
                        ld->a = sptr;
                        uint32_t ld_id = ld->id;
                        zeus_ir_insert_before(fn, cur, ld_id);
                        ld_ids[nchunks] = ld_id;
                        ld_offs[nchunks] = off;
                        nchunks++;
                        off += step;
                    }
                    for (uint32_t ci = 0u; ci < nchunks; ci++) {
                        uint32_t dptr = emit_ptr_offset_before(fn, cur, a0, dst_i64, ld_offs[ci]);
                        ZeusIrInst *st = zeus_ir_alloc_inst(fn, IR_STORE, IR_VOID);
                        st->a = dptr;
                        st->b = ld_ids[ci];
                        uint32_t st_id = st->id;
                        zeus_ir_insert_before(fn, cur, st_id);
                    }
                }
            }

            /* Replace call with IR_COPY(dst) returning dst; DCE/constfold cleans unused copy */
            ZeusIrInst *call_mut = &fn->insts[cur];
            call_mut->op = IR_COPY;
            call_mut->type = IR_PTR;
            call_mut->a = a0;
            call_mut->b = ZEUS_IR_NONE;
            call_mut->c = ZEUS_IR_NONE;
            call_mut->arg_start = 0u;
            call_mut->arg_count = 0u;
            call_mut->sym.ptr = NULL;
            call_mut->sym.len = 0u;
            call_mut->call_ret_ptr = ZEUS_IR_NONE;
            call_mut->call = NULL;
            changed = true;
            cur = next;
        }
    }
    return changed;
}

