#include "opt/opt_internal.h"

/* =========================================================================
 * Pass 2: mem2reg (Promote Non-Address-Taken Allocas to Pure SSA + PHIs)
 * ========================================================================= */

typedef struct Mem2RegCtx {
    ZeusIrFunc *fn;
    ZeusArena *ar;
    const CfgInfo *cfg;
    uint32_t orig_insts;
    uint32_t phi_map_cap;
    uint32_t num_prom;
    uint32_t *alloca_to_slot;  /* inst_id -> 0..num_prom-1 or ZEUS_IR_NONE */
    uint32_t *phi_to_slot;     /* phi inst_id -> 0..num_prom-1 or ZEUS_IR_NONE */
    ZeusIrType *slot_types;
    uint32_t *zero_vals;       /* default zero value per slot */

    /* Rename stacks per slot + O(pushes) undo log (avoids O(blocks * allocas) copies) */
    uint32_t **stacks;
    uint32_t *stack_len;
    uint32_t *stack_cap;
    uint32_t *undo_slots;
    uint32_t undo_len;
    uint32_t undo_cap;

    uint32_t *rep;             /* value replacement table */
    uint32_t *succ_seen;       /* per-block deduplication stamp for IR_SWITCH */
    uint32_t succ_stamp;
} Mem2RegCtx;

static void m2r_push(Mem2RegCtx *ctx, uint32_t slot, uint32_t val) {
    if (ctx->stack_len[slot] >= ctx->stack_cap[slot]) {
        uint32_t nc = ctx->stack_cap[slot] != 0u ? ctx->stack_cap[slot] * 2u : 16u;
        uint32_t *n = ZEUS_ARENA_NEW_ARRAY(ctx->ar, uint32_t, nc);
        ZEUS_ASSERT(n != NULL);
        if (ctx->stack_len[slot] > 0u) {
            memcpy(n, ctx->stacks[slot], sizeof(uint32_t) * ctx->stack_len[slot]);
        }
        ctx->stacks[slot] = n;
        ctx->stack_cap[slot] = nc;
    }
    ctx->stacks[slot][ctx->stack_len[slot]++] = val;
    if (ctx->undo_len >= ctx->undo_cap) {
        uint32_t nc = ctx->undo_cap != 0u ? ctx->undo_cap * 2u : 256u;
        uint32_t *nu = ZEUS_ARENA_ALLOC_ARRAY(ctx->ar, uint32_t, nc);
        ZEUS_ASSERT(nu != NULL);
        if (ctx->undo_len > 0u) {
            memcpy(nu, ctx->undo_slots, sizeof(uint32_t) * ctx->undo_len);
        }
        ctx->undo_slots = nu;
        ctx->undo_cap = nc;
    }
    ctx->undo_slots[ctx->undo_len++] = slot;
}

static uint32_t m2r_top(Mem2RegCtx *ctx, uint32_t slot) {
    if (ctx->stack_len[slot] == 0u) {
        if (ctx->zero_vals[slot] == ZEUS_IR_NONE) {
            ZeusIrType zty = ctx->slot_types[slot];
            if (zeus_ir_type_is_vec(zty)) {
                ZeusIrType sty = IR_I32;
                ZeusIrOp sop = IR_CONST_I;
                if (zty == IR_V16I8 || zty == IR_V32I8) { sty = IR_I8; }
                else if (zty == IR_V8I16 || zty == IR_V16I16) { sty = IR_I16; }
                else if (zty == IR_V2I64 || zty == IR_V4I64) { sty = IR_I64; }
                else if (zty == IR_V4F32 || zty == IR_V8F32) { sty = IR_F32; sop = IR_CONST_F; }
                else if (zty == IR_V2F64 || zty == IR_V4F64) { sty = IR_F64; sop = IR_CONST_F; }
                ZeusIrInst *sz = zeus_ir_alloc_inst(ctx->fn, sop, sty);
                uint32_t sz_id = sz->id;
                ZeusIrInst *vs = zeus_ir_alloc_inst(ctx->fn, IR_VSPLAT, zty);
                vs->a = sz_id;
                uint32_t vs_id = vs->id;
                zeus_ir_prepend_inst(ctx->fn, 0u, vs_id);
                zeus_ir_prepend_inst(ctx->fn, 0u, sz_id);
                ctx->zero_vals[slot] = vs_id;
            } else {
                ZeusIrOp zop = zeus_ir_type_is_float(zty) ? IR_CONST_F : IR_CONST_I;
                ZeusIrInst *z = zeus_ir_alloc_inst(ctx->fn, zop, zty);
                uint32_t zid = z->id;
                zeus_ir_prepend_inst(ctx->fn, 0u, zid);
                ctx->zero_vals[slot] = zid;
            }
        }
        return ctx->zero_vals[slot];
    }
    return ctx->stacks[slot][ctx->stack_len[slot] - 1u];
}

static void m2r_rename_bb(Mem2RegCtx *ctx, uint32_t root_bb) {
    ZeusIrFunc *fn = ctx->fn;
    uint32_t nb = fn->block_count;
    typedef struct M2rFrame {
        uint32_t bb;
        uint32_t next_child;
        uint32_t undo_mark;
    } M2rFrame;
    M2rFrame *frames = ZEUS_ARENA_ALLOC_ARRAY(ctx->ar, M2rFrame, nb > 0u ? nb : 1u);
    ZEUS_ASSERT(frames != NULL);
    uint32_t sp = 0u;
    uint32_t enter_bb = root_bb;
    bool entering = true;

    for (;;) {
        if (entering) {
            uint32_t bb = enter_bb;
            uint32_t undo_mark = ctx->undo_len;

            uint32_t cur = fn->blocks[bb].first_inst;
            while (cur != ZEUS_IR_NONE) {
                uint32_t next = fn->insts[cur].next_inst;
                ZeusIrInst *ins = &fn->insts[cur];

                if (ins->op == IR_PHI && cur < ctx->phi_map_cap && ctx->phi_to_slot[cur] != ZEUS_IR_NONE) {
                    m2r_push(ctx, ctx->phi_to_slot[cur], cur);
                } else if ((ins->op == IR_LOAD || (ins->op == IR_VLOAD && ins->imm_u64 == 0u)) &&
                           ins->a < ctx->orig_insts &&
                           ctx->alloca_to_slot[ins->a] != ZEUS_IR_NONE) {
                    uint32_t slot = ctx->alloca_to_slot[ins->a];
                    ctx->rep[cur] = m2r_top(ctx, slot);
                    zeus_ir_unlink_inst(fn, cur);
                } else if ((ins->op == IR_STORE || (ins->op == IR_VSTORE && ins->imm_u64 == 0u)) &&
                           ins->a < ctx->orig_insts &&
                           ctx->alloca_to_slot[ins->a] != ZEUS_IR_NONE) {
                    uint32_t slot = ctx->alloca_to_slot[ins->a];
                    uint32_t val = resolve_rep(ctx->rep, ins->b);
                    m2r_push(ctx, slot, val);
                    zeus_ir_unlink_inst(fn, cur);
                } else {
                    zeus_opt_rewrite_inst_operands(fn, ins, ctx->rep);
                }

                cur = next;
            }

            /* Fill incoming edges on successor PHI nodes */
            uint32_t last = fn->blocks[bb].last_inst;
            if (last != ZEUS_IR_NONE) {
                uint32_t stamp = ++ctx->succ_stamp;
                uint32_t total = 0u;
                ZeusIrOp top = (ZeusIrOp)fn->insts[last].op;
                if (top == IR_JMP) { total = 1u; }
                else if (top == IR_BR) { total = 2u; }
                else if (top == IR_SWITCH) { total = 1u + fn->insts[last].arg_count; }
                else if (top == IR_INDIRECT_BR) { total = fn->insts[last].arg_count; }
                for (uint32_t s = 0u; s < total; s++) {
                    const ZeusIrInst *term = &fn->insts[last];
                    uint32_t sbb = ZEUS_IR_NONE;
                    if (top == IR_JMP) { sbb = term->a; }
                    else if (top == IR_BR) { sbb = (s == 0u) ? term->b : term->c; }
                    else if (top == IR_INDIRECT_BR) { sbb = fn->arg_pool[term->arg_start + s]; }
                    else { sbb = (s == 0u) ? term->b : fn->arg_pool[term->arg_start + s - 1u]; }
                    if (sbb >= fn->block_count || ctx->succ_seen[sbb] == stamp) { continue; }
                    ctx->succ_seen[sbb] = stamp;
                    for (uint32_t p = fn->blocks[sbb].first_inst; p != ZEUS_IR_NONE;
                         p = fn->insts[p].next_inst) {
                        if (fn->insts[p].op != IR_PHI) { break; }
                        uint32_t slot = ctx->phi_to_slot[p];
                        if (slot == ZEUS_IR_NONE) { continue; }
                        uint32_t val = m2r_top(ctx, slot);
                        /* Re-fetch after m2r_top (lazy zero alloc may realloc fn->insts) */
                        ZeusIrInst *phi = &fn->insts[p];
                        uint32_t pos = phi->arg_start + phi->arg_count;
                        fn->arg_pool[pos] = bb;
                        fn->arg_pool[pos + 1u] = val;
                        phi->arg_count += 2u;
                    }
                }
            }

            uint32_t first_child = ctx->cfg->dom_child[bb];
            if (first_child != ZEUS_IR_NONE) {
                frames[sp].bb = bb;
                frames[sp].next_child = ctx->cfg->dom_sibling[first_child];
                frames[sp].undo_mark = undo_mark;
                sp++;
                enter_bb = first_child;
                continue;
            }
            /* Leaf block: unwind only slots pushed in this block */
            while (ctx->undo_len > undo_mark) {
                uint32_t s = ctx->undo_slots[--ctx->undo_len];
                ctx->stack_len[s]--;
            }
            entering = false;
        } else {
            if (sp == 0u) { break; }
            uint32_t ch = frames[sp - 1u].next_child;
            if (ch != ZEUS_IR_NONE) {
                frames[sp - 1u].next_child = ctx->cfg->dom_sibling[ch];
                enter_bb = ch;
                entering = true;
            } else {
                uint32_t undo_mark = frames[sp - 1u].undo_mark;
                sp--;
                while (ctx->undo_len > undo_mark) {
                    uint32_t s = ctx->undo_slots[--ctx->undo_len];
                    ctx->stack_len[s]--;
                }
            }
        }
    }
}

/* =========================================================================
 * Pointer-Offset Decomposition & Disjoint Alias Helpers
 * ========================================================================= */

void zeus_opt_decompose_ptr_offset(const ZeusIrFunc *fn, uint32_t ptr,
                                 uint32_t *out_base, int64_t *out_off) {
    uint32_t cur = ptr;
    int64_t off = 0;
    for (int depth = 0; depth < 16; depth++) {
        if (cur >= fn->inst_count) { break; }
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op != IR_INTTOPTR || ins->a >= fn->inst_count) { break; }
        const ZeusIrInst *arith = &fn->insts[ins->a];
        if (arith->op == IR_PTRTOINT && arith->a < fn->inst_count) {
            cur = arith->a;
            continue;
        }
        if (arith->op == IR_ADD && arith->a < fn->inst_count && arith->b < fn->inst_count) {
            if (fn->insts[arith->a].op == IR_PTRTOINT && fn->insts[arith->b].op == IR_CONST_I) {
                int64_t c = (int64_t)fn->insts[arith->b].imm_u64;
                if (c < -1048576 || c > 1048576) { break; }
                off += c;
                cur = fn->insts[arith->a].a;
                continue;
            }
            if (fn->insts[arith->b].op == IR_PTRTOINT && fn->insts[arith->a].op == IR_CONST_I) {
                int64_t c = (int64_t)fn->insts[arith->a].imm_u64;
                if (c < -1048576 || c > 1048576) { break; }
                off += c;
                cur = fn->insts[arith->b].a;
                continue;
            }
        } else if (arith->op == IR_SUB && arith->a < fn->inst_count && arith->b < fn->inst_count) {
            if (fn->insts[arith->a].op == IR_PTRTOINT && fn->insts[arith->b].op == IR_CONST_I) {
                int64_t c = (int64_t)fn->insts[arith->b].imm_u64;
                if (c < -1048576 || c > 1048576) { break; }
                off -= c;
                cur = fn->insts[arith->a].a;
                continue;
            }
        }
        break;
    }
    *out_base = cur;
    *out_off = off;
}

static inline void aa_mark_escape(const ZeusIrFunc *fn, ZeusOptAliasInfo *aa,
                                  uint32_t v, bool ptr_arith_escape) {
    if (v >= aa->ninst) { return; }
    uint32_t u = aa->obj[v];
    if (u < aa->ninst && fn->insts[u].op == IR_ALLOCA) {
        aa->alloca_no_escape[u] = 0u;
        if (ptr_arith_escape) { aa->alloca_ptr_arith_escape[u] = 1u; }
    }
}

void zeus_opt_alias_build(const ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *cfg,
                          ZeusOptAliasInfo *out) {
    uint32_t ninst = fn->inst_count;
    out->ninst = ninst;
    if (ninst == 0u) {
        out->obj = NULL;
        out->alloca_no_escape = NULL;
        out->alloca_is_arg_slot = NULL;
        out->alloca_ptr_arith_escape = NULL;
        return;
    }
    out->obj = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
    memset(out->obj, 0xff, sizeof(uint32_t) * ninst);
    out->alloca_no_escape = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst);
    out->alloca_is_arg_slot = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst);
    out->alloca_ptr_arith_escape = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst);

    for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
        uint32_t b = cfg->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (cur >= ninst) { continue; }
            const ZeusIrInst *ins = &fn->insts[cur];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_ALLOCA) {
                if (!ins->is_volatile) {
                    out->obj[cur] = cur;
                    out->alloca_no_escape[cur] = 1u;
                }
                continue;
            }
            if (op == IR_ARG) {
                uint32_t pidx = (uint32_t)ins->imm_u64;
                if (pidx < fn->param_count && fn->param_abis[pidx].kind != ABI_SCALAR) {
                    if (ins->a < ninst && fn->insts[ins->a].op == IR_ALLOCA) {
                        /* By-value aggregate parameter stack slot is a private copy:
                         * mark it as an arg slot (for sroa/mem2reg/dse) WITHOUT marking it
                         * escaped, so non-escaped arg slots don't alias external pointers! */
                        out->alloca_is_arg_slot[ins->a] = 1u;
                    } else if (ins->a == ZEUS_IR_NONE &&
                               fn->param_abis[pidx].kind == ABI_STRUCT_INDIRECT) {
                        /* Campaign 18 P12: Read-only direct >16B struct param pointer */
                        out->obj[cur] = cur;
                    }
                } else if (ins->type == IR_PTR) {
                    out->obj[cur] = cur;
                }
                continue;
            }
            if (op == IR_GLOBAL_ADDR || op == IR_SYM_ADDR || op == IR_TLS_ADDR) {
                out->obj[cur] = cur;
                continue;
            }
            if (op == IR_CONST_I || op == IR_CONST_F || op == IR_BLOCK_ADDR ||
                op == IR_FRAME_ADDR || op == IR_SRET_PTR || op == IR_JMP || op == IR_UNREACHABLE ||
                op == IR_TRAP || op == IR_NOP) {
                continue;
            }
            if (op == IR_PTRTOINT || op == IR_INTTOPTR || op == IR_COPY) {
                if (ins->a < ninst) { out->obj[cur] = out->obj[ins->a]; }
                continue;
            }
            if (op == IR_ADD || op == IR_SUB) {
                uint32_t oa = (ins->a < ninst) ? out->obj[ins->a] : ZEUS_IR_NONE;
                uint32_t ob = (ins->b < ninst) ? out->obj[ins->b] : ZEUS_IR_NONE;
                if (oa != ZEUS_IR_NONE && ob == ZEUS_IR_NONE) {
                    out->obj[cur] = oa;
                } else if (op == IR_ADD && ob != ZEUS_IR_NONE && oa == ZEUS_IR_NONE) {
                    out->obj[cur] = ob;
                } else {
                    aa_mark_escape(fn, out, ins->a, true);
                    aa_mark_escape(fn, out, ins->b, true);
                }
                continue;
            }
            if (op == IR_LOAD || op == IR_VLOAD) {
                if (ins->is_volatile) {
                    aa_mark_escape(fn, out, ins->a, true);
                }
                continue;
            }
            if (op == IR_STORE || op == IR_VSTORE) {
                if (ins->is_volatile) {
                    aa_mark_escape(fn, out, ins->a, true);
                }
                aa_mark_escape(fn, out, ins->b, false);
                continue;
            }
            if (op == IR_ICMP) {
                /* Safe C bounds / pointer comparisons do not leak/escape addresses. */
                continue;
            }
            if (op == IR_CALL) {
                if (ins->sym.ptr == NULL) { aa_mark_escape(fn, out, ins->a, false); }
                if (ins->call_ret_ptr != ZEUS_IR_NONE) {
                    aa_mark_escape(fn, out, ins->call_ret_ptr, false);
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    aa_mark_escape(fn, out, fn->arg_pool[ins->arg_start + k], false);
                }
                continue;
            }
            if (op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    aa_mark_escape(fn, out, fn->arg_pool[ins->arg_start + k + 1u], true);
                }
                continue;
            }
            if (op == IR_BR || op == IR_SWITCH || op == IR_INDIRECT_BR || op == IR_RET) {
                aa_mark_escape(fn, out, ins->a, true);
                continue;
            }
            aa_mark_escape(fn, out, ins->a, true);
            aa_mark_escape(fn, out, ins->b, true);
            aa_mark_escape(fn, out, ins->c, true);
        }
    }

    /* Second pass over PHIs to catch loop-backedge derived pointers */
    for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
        uint32_t b = cfg->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_PHI) { break; }
            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                aa_mark_escape(fn, out, fn->arg_pool[ins->arg_start + k + 1u], true);
            }
        }
    }
}

bool zeus_opt_alias_disjoint(const ZeusOptAliasInfo *aa, const ZeusIrFunc *fn,
                             uint32_t b1, int64_t o1, int64_t s1,
                             uint32_t b2, int64_t o2, int64_t s2) {
    if (b1 == b2) {
        if (s1 <= 0 || s2 <= 0) { return false; }
        bool left = (o1 <= INT64_MAX - s1) && (o1 + s1 <= o2);
        bool right = (o2 <= INT64_MAX - s2) && (o2 + s2 <= o1);
        return left || right;
    }
    if (b1 >= fn->inst_count || b2 >= fn->inst_count) { return false; }
    uint32_t u1 = (aa != NULL && b1 < aa->ninst) ? aa->obj[b1] : b1;
    uint32_t u2 = (aa != NULL && b2 < aa->ninst) ? aa->obj[b2] : b2;
    if (u1 != ZEUS_IR_NONE && u1 == u2) { return false; }

    bool a1 = (u1 != ZEUS_IR_NONE && u1 < fn->inst_count &&
               fn->insts[u1].op == IR_ALLOCA && !fn->insts[u1].is_volatile);
    bool a2 = (u2 != ZEUS_IR_NONE && u2 < fn->inst_count &&
               fn->insts[u2].op == IR_ALLOCA && !fn->insts[u2].is_volatile);

    if (a1 && aa != NULL && u1 < aa->ninst && aa->alloca_no_escape[u1]) {
        /* Non-escaped local alloca (including private aggregate arg slot) cannot alias any
         * pointer not derived from it */
        return true;
    }
    if (a2 && aa != NULL && u2 < aa->ninst && aa->alloca_no_escape[u2]) {
        return true;
    }
    if (a1 && a2) {
        if (aa == NULL || (u1 < aa->ninst && u2 < aa->ninst &&
                           !aa->alloca_ptr_arith_escape[u1] &&
                           !aa->alloca_ptr_arith_escape[u2])) {
            return true;
        }
    }

    ZeusIrOp op1 = (u1 != ZEUS_IR_NONE && u1 < fn->inst_count) ? (ZeusIrOp)fn->insts[u1].op : IR_NOP;
    ZeusIrOp op2 = (u2 != ZEUS_IR_NONE && u2 < fn->inst_count) ? (ZeusIrOp)fn->insts[u2].op : IR_NOP;
    /* Campaign 18 P12: Promoted read-only ABI_STRUCT_INDIRECT arg points to a fresh non-escaping
     * caller temporary copy (AAPCS64 §6.8.2), disjoint from any other object/pointer. */
    bool ro_ind1 = (op1 == IR_ARG && fn->insts[u1].a == ZEUS_IR_NONE &&
                    fn->insts[u1].imm_u64 < fn->param_count &&
                    fn->param_abis[fn->insts[u1].imm_u64].kind == ABI_STRUCT_INDIRECT);
    bool ro_ind2 = (op2 == IR_ARG && fn->insts[u2].a == ZEUS_IR_NONE &&
                    fn->insts[u2].imm_u64 < fn->param_count &&
                    fn->param_abis[fn->insts[u2].imm_u64].kind == ABI_STRUCT_INDIRECT);
    if (ro_ind1 || ro_ind2) {
        return true;
    }
    bool g1 = (op1 == IR_GLOBAL_ADDR || op1 == IR_SYM_ADDR || op1 == IR_TLS_ADDR);
    bool g2 = (op2 == IR_GLOBAL_ADDR || op2 == IR_SYM_ADDR || op2 == IR_TLS_ADDR);
    bool arg1 = (op1 == IR_ARG && fn->insts[u1].type == IR_PTR);
    bool arg2 = (op2 == IR_ARG && fn->insts[u2].type == IR_PTR);

    if (a1 && (aa == NULL || (u1 < aa->ninst && !aa->alloca_ptr_arith_escape[u1])) &&
        (g2 || arg2)) {
        return true;
    }
    if (a2 && (aa == NULL || (u2 < aa->ninst && !aa->alloca_ptr_arith_escape[u2])) &&
        (g1 || arg1)) {
        return true;
    }
    if (g1 && g2) {
        return fn->insts[u1].sym.ptr != fn->insts[u2].sym.ptr;
    }
    return false;
}

bool zeus_opt_load_slots_disjoint(const ZeusIrFunc *fn, const ZeusTarget *target,
                                const ZeusOptAliasInfo *aa,
                                uint32_t b1, int64_t o1, ZeusIrType t1,
                                uint32_t b2, int64_t o2, ZeusIrType t2) {
    int64_t s1 = (int64_t)(zeus_ir_type_bits(t1, target) / 8u);
    int64_t s2 = (int64_t)(zeus_ir_type_bits(t2, target) / 8u);
    if (s1 <= 0) { s1 = 1; }
    if (s2 <= 0) { s2 = 1; }
    return zeus_opt_alias_disjoint(aa, fn, b1, o1, s1, b2, o2, s2);
}

/* =========================================================================
 * Pass 1a: sret NRVO & Direct Compound-Literal sret Construction (-O2)
 *
 * For ARM64 ABI_STRUCT_INDIRECT (>16B struct return via x8) functions,
 * replaces eligible local return allocas directly with IR_SRET_PTR so
 * compound-literal switch arms (e.g. _mtl_dxgi_to_pixel_format) and local
 * NRVO structs (e.g. _mvmm_esr_decode) construct directly into the caller's
 * x8 return buffer with 0 stack allocas and 0 final memcpy.
 *
 * Aliasing soundness (Csmith-safe): an alloca A is ONLY promoted to
 * IR_SRET_PTR when:
 *   - Case 1 (same-block tail): every store to A occurs in a single block B
 *     ending in `IR_RET A`, with NO calls and NO non-A memory loads/stores
 *     between the first store to A in B and `IR_RET A`; OR
 *   - Case 2 (whole-function NRVO): every `IR_RET` in the function returns A
 *     (or a Case-1 alloca), and the entire function contains NO calls and NO
 *     memory loads/stores to pointers other than non-escaping candidate allocas.
 * ========================================================================= */

bool zeus_opt_pass_sret_nrvo(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar,
                             const CfgInfo *cfg_in) {
    if (fn->ret_abi.kind != ABI_STRUCT_INDIRECT || fn->ret_abi.size == 0u ||
        target == NULL || target->arch != ZEUS_ARCH_ARM64 ||
        fn->block_count == 0u || fn->inst_count == 0u ||
        fn->has_indirect_br || fn->has_dyn_alloca) {
        return false;
    }
    /* Skip if already contains IR_SRET_PTR */
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        if (fn->insts[cur].op == IR_SRET_PTR) { return false; }
    }

    CfgInfo cfg_local;
    const CfgInfo *cfgp = cfg_in;
    if (cfgp == NULL) {
        zeus_opt_cfg_build(fn, ar, &cfg_local);
        cfgp = &cfg_local;
    }

    uint32_t orig_insts = fn->inst_count;
    int32_t *cand_idx = ZEUS_ARENA_ALLOC_ARRAY(ar, int32_t, orig_insts);
    for (uint32_t i = 0u; i < orig_insts; i++) { cand_idx[i] = -1; }

    uint32_t cand_cnt = 0u;
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_ALLOCA && !ins->is_volatile &&
            ins->imm_u64 == (uint64_t)fn->ret_abi.size) {
            cand_idx[cur] = (int32_t)cand_cnt++;
        }
    }
    if (cand_cnt == 0u) { return false; }

    typedef struct NrvoCand {
        uint32_t alloca_id;
        bool valid;
        bool has_ret;
        bool has_store;
        bool has_load;
        bool multi_store_bb;
        uint32_t store_bb;
        uint32_t first_store_inst;
        uint32_t ret_bb;
        uint32_t ret_cnt;
        bool has_external_after_first_store;
        bool ret_in_same_bb;
        bool is_case1;
        bool is_tail_sret_call;
        uint32_t tail_call_inst;
    } NrvoCand;

    NrvoCand *cands = ZEUS_ARENA_NEW_ARRAY(ar, NrvoCand, cand_cnt);
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        if (cand_idx[cur] >= 0) {
            NrvoCand *c = &cands[cand_idx[cur]];
            c->alloca_id = cur;
            c->valid = true;
            c->store_bb = ZEUS_IR_NONE;
            c->first_store_inst = ZEUS_IR_NONE;
            c->ret_bb = ZEUS_IR_NONE;
        }
    }

    int32_t *val_cand = ZEUS_ARENA_ALLOC_ARRAY(ar, int32_t, orig_insts);
    for (uint32_t i = 0u; i < orig_insts; i++) { val_cand[i] = cand_idx[i]; }

    bool fn_has_ext_mem_or_call = false;
    uint32_t total_rets = 0u;

    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_ALLOCA || op == IR_CONST_I || op == IR_CONST_F ||
                op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR || op == IR_TLS_ADDR ||
                op == IR_BLOCK_ADDR || op == IR_FRAME_ADDR || op == IR_SRET_PTR ||
                op == IR_JMP || op == IR_UNREACHABLE || op == IR_TRAP || op == IR_NOP) {
                continue;
            }
            if (op == IR_ARG) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    cands[val_cand[ins->a]].valid = false;
                }
                continue;
            }
            if (op == IR_PTRTOINT || op == IR_INTTOPTR || op == IR_COPY) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    val_cand[cur] = val_cand[ins->a];
                }
                continue;
            }
            if (op == IR_ADD || op == IR_SUB) {
                int32_t ca = (ins->a < orig_insts) ? val_cand[ins->a] : -1;
                int32_t cb = (ins->b < orig_insts) ? val_cand[ins->b] : -1;
                if (ca >= 0 && cb < 0 && fn->insts[ins->b].op == IR_CONST_I) {
                    val_cand[cur] = ca;
                    continue;
                }
                if (op == IR_ADD && cb >= 0 && ca < 0 && fn->insts[ins->a].op == IR_CONST_I) {
                    val_cand[cur] = cb;
                    continue;
                }
                if (ca >= 0) { cands[ca].valid = false; }
                if (cb >= 0) { cands[cb].valid = false; }
                continue;
            }
            if (op == IR_LOAD) {
                int32_t ca = (ins->a < orig_insts) ? val_cand[ins->a] : -1;
                if (ca >= 0) {
                    if (ins->is_volatile) { cands[ca].valid = false; }
                    else { cands[ca].has_load = true; }
                } else {
                    fn_has_ext_mem_or_call = true;
                }
                continue;
            }
            if (op == IR_STORE) {
                if (ins->b < orig_insts && val_cand[ins->b] >= 0) {
                    cands[val_cand[ins->b]].valid = false;
                }
                int32_t ca = (ins->a < orig_insts) ? val_cand[ins->a] : -1;
                if (ca >= 0) {
                    NrvoCand *c = &cands[ca];
                    if (ins->is_volatile) {
                        c->valid = false;
                    } else {
                        c->has_store = true;
                        if (c->store_bb == ZEUS_IR_NONE) {
                            c->store_bb = b;
                            c->first_store_inst = cur;
                        } else if (c->store_bb != b) {
                            c->multi_store_bb = true;
                        }
                    }
                } else {
                    fn_has_ext_mem_or_call = true;
                }
                continue;
            }
            if (op == IR_RET) {
                total_rets++;
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    int32_t ca = val_cand[ins->a];
                    /* Require returning base alloca directly (offset 0) */
                    uint32_t rbase = ZEUS_IR_NONE;
                    int64_t roff = 0;
                    zeus_opt_decompose_ptr_offset(fn, ins->a, &rbase, &roff);
                    if (rbase == cands[ca].alloca_id && roff == 0) {
                        cands[ca].has_ret = true;
                        cands[ca].ret_cnt++;
                        if (cands[ca].ret_bb == ZEUS_IR_NONE) { cands[ca].ret_bb = b; }
                        if (!cands[ca].multi_store_bb && cands[ca].store_bb == b) {
                            cands[ca].ret_in_same_bb = true;
                        }
                    } else {
                        cands[ca].valid = false;
                    }
                }
                continue;
            }
            if (op == IR_CALL) {
                fn_has_ext_mem_or_call = true;
                if (ins->call_ret_ptr < orig_insts && val_cand[ins->call_ret_ptr] >= 0) {
                    int32_t cr = val_cand[ins->call_ret_ptr];
                    NrvoCand *cc = &cands[cr];
                    /* Campaign 18 P10 (C18-R3): Tail-sret-call forwarding:
                     *   call @callee(..., ret_ptr=%A); ret %A
                     * Forward caller's IR_SRET_PTR directly into callee's x8! */
                    bool ok_tail_sret = (ins->call_ret_ptr == cc->alloca_id &&
                                         ins->call != NULL &&
                                         ins->call->ret_abi.kind == ABI_STRUCT_INDIRECT &&
                                         ins->call->ret_abi.size == fn->ret_abi.size &&
                                         !cc->is_tail_sret_call && !cc->has_store && !cc->has_load &&
                                         ins->next_inst != ZEUS_IR_NONE &&
                                         fn->insts[ins->next_inst].op == IR_RET &&
                                         fn->insts[ins->next_inst].a == cc->alloca_id);
                    if (ok_tail_sret) {
                        cc->is_tail_sret_call = true;
                        cc->tail_call_inst = cur;
                    } else {
                        cc->valid = false;
                    }
                }
                if (ins->sym.ptr == NULL && ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    cands[val_cand[ins->a]].valid = false;
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t av = fn->arg_pool[ins->arg_start + k];
                    if (av < orig_insts && val_cand[av] >= 0) { cands[val_cand[av]].valid = false; }
                }
                continue;
            }
            if (op == IR_VLOAD || op == IR_VSTORE || zeus_ir_op_is_atomic(op) ||
                op == IR_VA_START || op == IR_VA_ARG) {
                fn_has_ext_mem_or_call = true;
            }
            if (op == IR_BR || op == IR_SWITCH || op == IR_INDIRECT_BR) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    cands[val_cand[ins->a]].valid = false;
                }
                continue;
            }
            if (op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                    if (pv < orig_insts && val_cand[pv] >= 0) { cands[val_cand[pv]].valid = false; }
                }
                continue;
            }
            if (ins->a < orig_insts && val_cand[ins->a] >= 0) { cands[val_cand[ins->a]].valid = false; }
            if (ins->b < orig_insts && val_cand[ins->b] >= 0) { cands[val_cand[ins->b]].valid = false; }
            if (ins->c < orig_insts && val_cand[ins->c] >= 0) { cands[val_cand[ins->c]].valid = false; }
        }
    }

    /* Second pass on PHIs to catch loop-backedge escapes */
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_PHI) { break; }
            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                if (pv < orig_insts && val_cand[pv] >= 0) { cands[val_cand[pv]].valid = false; }
            }
        }
    }

    /* For Case-1 candidates (all stores in single block B ending in IR_RET A), verify no
     * external memory op or call occurs between first_store_inst and IR_RET A in B. */
    uint32_t case1_cnt = 0u;
    uint32_t tail_call_cnt = 0u;
    uint32_t case2_idx = ZEUS_IR_NONE;
    uint32_t case2_cands = 0u;
    for (uint32_t i = 0u; i < cand_cnt; i++) {
        NrvoCand *c = &cands[i];
        if (c->is_tail_sret_call) {
            if (c->valid && c->has_ret && c->ret_cnt == 1u && !c->has_store && !c->has_load) {
                tail_call_cnt++;
            } else {
                c->valid = false;
                c->is_tail_sret_call = false;
            }
            continue;
        }
        if (!c->valid || !c->has_ret || !c->has_store) {
            c->valid = false;
            continue;
        }
        if (!c->multi_store_bb && c->ret_in_same_bb && c->store_bb < fn->block_count) {
            uint32_t b = c->store_bb;
            uint32_t blast = fn->blocks[b].last_inst;
            bool ok1 = (blast != ZEUS_IR_NONE && fn->insts[blast].op == IR_RET &&
                        fn->insts[blast].a < orig_insts && val_cand[fn->insts[blast].a] == (int32_t)i);
            for (uint32_t cur = c->first_store_inst; ok1 && cur != ZEUS_IR_NONE && cur != blast;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                ZeusIrOp op = (ZeusIrOp)ins->op;
                if (op == IR_CALL || op == IR_VLOAD || op == IR_VSTORE ||
                    zeus_ir_op_is_atomic(op)) {
                    ok1 = false;
                } else if (op == IR_LOAD || op == IR_STORE) {
                    if (ins->a >= orig_insts || val_cand[ins->a] != (int32_t)i) {
                        ok1 = false;
                    }
                }
            }
            if (ok1) {
                c->is_case1 = true;
                case1_cnt++;
                continue;
            }
        }
        /* Campaign 16 P2 / Campaign 18 P10: Allow whole-function Case-2 sret NRVO alongside
         * disjoint Case-1 and Tail-sret-call returns, provided the Case-2 local never escapes
         * and EVERY IR_RET in the function returns a valid promoted sret candidate! */
        (void)fn_has_ext_mem_or_call;
        case2_idx = i;
        case2_cands++;
    }

    if (case2_cands > 1u) {
        for (uint32_t i = 0u; i < cand_cnt; i++) {
            if (cands[i].valid && !cands[i].is_case1 && !cands[i].is_tail_sret_call) {
                cands[i].valid = false;
            }
        }
        case2_idx = ZEUS_IR_NONE;
        case2_cands = 0u;
    } else if (case2_cands == 1u) {
        /* Verify every IR_RET in fn returns either Case-2, a valid Case-1, or a Tail-sret-call */
        uint32_t ret_matches = 0u;
        for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
            uint32_t b = cfgp->rpo[ri];
            uint32_t bl = fn->blocks[b].last_inst;
            if (bl != ZEUS_IR_NONE && fn->insts[bl].op == IR_RET &&
                fn->insts[bl].a < orig_insts && val_cand[fn->insts[bl].a] >= 0) {
                int32_t ci = val_cand[fn->insts[bl].a];
                if (cands[ci].valid) {
                    ret_matches++;
                }
            }
        }
        if (ret_matches != total_rets) {
            cands[case2_idx].valid = false;
            case2_cands = 0u;
        }
    }

    if (case1_cnt == 0u && tail_call_cnt == 0u && case2_cands == 0u) { return false; }

    /* Emit ONE IR_SRET_PTR at the top of bb0 and replace all promoted allocas with it! */
    ZeusIrInst *sp = zeus_ir_alloc_inst(fn, IR_SRET_PTR, IR_PTR);
    uint32_t sp_id = sp->id;
    zeus_ir_prepend_inst(fn, 0u, sp_id);

    uint32_t *rep = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, fn->inst_count);
    memset(rep, 0xff, sizeof(uint32_t) * fn->inst_count);
    for (uint32_t i = 0u; i < cand_cnt; i++) {
        if (!cands[i].valid) { continue; }
        rep[cands[i].alloca_id] = sp_id;
        zeus_ir_unlink_inst(fn, cands[i].alloca_id);
    }

    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            zeus_opt_rewrite_inst_operands(fn, &fn->insts[cur], rep);
        }
    }
    return true;
}

/* =========================================================================
 * Pass 1a-2: Campaign 18 P12 (C18-R5) Read-Only >16B Indirect Struct Param
 *            Copy Elision (ARM64 -O2)
 *
 * Per AAPCS64 §6.8.2, callers pass >16B by-value structs via a pointer to a
 * fresh temporary copy in x0..x7 (or on stack). When the callee never writes
 * to or escapes that parameter's local stack alloca, read fields directly
 * through the incoming IR_ARG pointer (ins->a = ZEUS_IR_NONE), eliminating
 * the callee stack slot and prologue memcpy completely!
 * ========================================================================= */

bool zeus_opt_pass_ro_indirect_params(ZeusIrFunc *fn, const ZeusTarget *target,
                                      ZeusArena *ar, const CfgInfo *cfg_in) {
    if (target == NULL || target->arch != ZEUS_ARCH_ARM64 ||
        fn->block_count == 0u || fn->inst_count == 0u || fn->param_count == 0u) {
        return false;
    }

    uint32_t orig_insts = fn->inst_count;
    uint32_t cand_arg[16];
    uint32_t cand_slot[16];
    uint8_t cand_ok[16];
    uint32_t cand_cnt = 0u;

    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE && cand_cnt < 16u;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op != IR_ARG) { continue; }
        uint32_t pidx = (uint32_t)ins->imm_u64;
        if (pidx >= fn->param_count || fn->param_abis[pidx].kind != ABI_STRUCT_INDIRECT) {
            continue;
        }
        uint32_t slot = ins->a;
        if (slot < orig_insts && fn->insts[slot].op == IR_ALLOCA &&
            !fn->insts[slot].is_volatile) {
            bool dup = false;
            for (uint32_t k = 0u; k < cand_cnt; k++) {
                if (cand_slot[k] == slot) { dup = true; break; }
            }
            if (!dup) {
                cand_arg[cand_cnt] = cur;
                cand_slot[cand_cnt] = slot;
                cand_ok[cand_cnt] = 1u;
                cand_cnt++;
            }
        }
    }
    if (cand_cnt == 0u) { return false; }

    CfgInfo cfg_local;
    const CfgInfo *cfgp = cfg_in;
    if (cfgp == NULL) {
        zeus_opt_cfg_build(fn, ar, &cfg_local);
        cfgp = &cfg_local;
    }

    int32_t *val_cand = ZEUS_ARENA_ALLOC_ARRAY(ar, int32_t, orig_insts);
    for (uint32_t i = 0u; i < orig_insts; i++) { val_cand[i] = -1; }
    for (uint32_t k = 0u; k < cand_cnt; k++) {
        val_cand[cand_slot[k]] = (int32_t)k;
    }

    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_ALLOCA || op == IR_CONST_I || op == IR_CONST_F ||
                op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR || op == IR_TLS_ADDR ||
                op == IR_BLOCK_ADDR || op == IR_FRAME_ADDR || op == IR_SRET_PTR ||
                op == IR_JMP || op == IR_UNREACHABLE || op == IR_TRAP || op == IR_NOP) {
                continue;
            }
            if (op == IR_ARG) {
                if (ins->imm_u64 < fn->param_count &&
                    fn->param_abis[ins->imm_u64].kind != ABI_SCALAR &&
                    ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    int32_t c = val_cand[ins->a];
                    if (cand_arg[c] != cur) { cand_ok[c] = 0u; }
                }
                continue;
            }
            if (op == IR_COPY || op == IR_PTRTOINT || op == IR_INTTOPTR) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    val_cand[cur] = val_cand[ins->a];
                }
                continue;
            }
            if (op == IR_ADD || op == IR_SUB) {
                int32_t ca = (ins->a < orig_insts) ? val_cand[ins->a] : -1;
                int32_t cb = (ins->b < orig_insts) ? val_cand[ins->b] : -1;
                if (ca >= 0 && cb < 0) {
                    val_cand[cur] = ca;
                } else if (op == IR_ADD && cb >= 0 && ca < 0) {
                    val_cand[cur] = cb;
                } else {
                    if (ca >= 0) { cand_ok[ca] = 0u; }
                    if (cb >= 0) { cand_ok[cb] = 0u; }
                }
                continue;
            }
            if (op == IR_LOAD || op == IR_VLOAD) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0 && ins->is_volatile) {
                    cand_ok[val_cand[ins->a]] = 0u;
                }
                continue;
            }
            if (op == IR_ICMP) {
                continue;
            }
            if (op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    cand_ok[val_cand[ins->a]] = 0u;
                }
                if (ins->call_ret_ptr < orig_insts && val_cand[ins->call_ret_ptr] >= 0) {
                    cand_ok[val_cand[ins->call_ret_ptr]] = 0u;
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t av = fn->arg_pool[ins->arg_start + k];
                    if (av < orig_insts && val_cand[av] >= 0) { cand_ok[val_cand[av]] = 0u; }
                }
                continue;
            }
            if (op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                    if (pv < orig_insts && val_cand[pv] >= 0) { cand_ok[val_cand[pv]] = 0u; }
                }
                continue;
            }
            /* Any store, return, branch, select, atomic, or other use disqualifies */
            if (ins->a < orig_insts && val_cand[ins->a] >= 0) { cand_ok[val_cand[ins->a]] = 0u; }
            if (ins->b < orig_insts && val_cand[ins->b] >= 0) { cand_ok[val_cand[ins->b]] = 0u; }
            if (ins->c < orig_insts && val_cand[ins->c] >= 0) { cand_ok[val_cand[ins->c]] = 0u; }
        }
    }

    /* Second pass on PHIs for loop-backedge escapes */
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_PHI) { break; }
            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                if (pv < orig_insts && val_cand[pv] >= 0) { cand_ok[val_cand[pv]] = 0u; }
            }
        }
    }

    bool any_ok = false;
    for (uint32_t k = 0u; k < cand_cnt; k++) {
        if (cand_ok[k] != 0u) { any_ok = true; break; }
    }
    if (!any_ok) { return false; }

    uint32_t *rep = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, orig_insts);
    memset(rep, 0xff, sizeof(uint32_t) * orig_insts);
    for (uint32_t k = 0u; k < cand_cnt; k++) {
        if (cand_ok[k] == 0u) { continue; }
        fn->insts[cand_arg[k]].a = ZEUS_IR_NONE;
        rep[cand_slot[k]] = cand_arg[k];
        zeus_ir_unlink_inst(fn, cand_slot[k]);
    }
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            zeus_opt_rewrite_inst_operands(fn, &fn->insts[cur], rep);
        }
    }
    return true;
}

/* =========================================================================
 * Pass 1a-3: Read-Only <= 16B Register-Struct Param Scalarization (ARM64 -O2)
 *
 * Per AAPCS64, <= 16B non-HFA composite arguments (ABI_STRUCT_REGS, e.g.
 * `{ const char *data; size_t len; }` slices/strings) arrive packed in 1-2
 * 64-bit GP registers (or 8-byte-padded stack slots). When a callee never
 * writes to or escapes the parameter's local stack alloca and only loads
 * integer/pointer fields wholly within word 0 [0..8) or word 1 [8..16),
 * scalarize the parameter into 1-2 direct i64 IR_ARG instructions (ins->a =
 * ZEUS_IR_NONE, ins->b = word_idx 0 or 1), eliminating the alloca, prologue
 * spills, and scratch16 buffer while unlocking shrink-wrapping!
 * ========================================================================= */

bool zeus_opt_pass_ro_struct_regs_params(ZeusIrFunc *fn, const ZeusTarget *target,
                                         ZeusArena *ar, const CfgInfo *cfg_in) {
    if (target == NULL || target->arch != ZEUS_ARCH_ARM64 ||
        fn->block_count == 0u || fn->inst_count == 0u || fn->param_count == 0u) {
        return false;
    }

    uint32_t orig_insts = fn->inst_count;
    uint32_t cand_arg[16];
    uint32_t cand_slot[16];
    uint32_t cand_size[16];
    uint8_t cand_ok[16];
    uint8_t cand_need_w1[16];
    uint32_t cand_cnt = 0u;

    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE && cand_cnt < 16u;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op != IR_ARG) { continue; }
        uint32_t pidx = (uint32_t)ins->imm_u64;
        if (pidx >= fn->param_count || fn->param_abis[pidx].kind != ABI_STRUCT_REGS) {
            continue;
        }
        uint32_t psz = fn->param_abis[pidx].size;
        if (psz == 0u || psz > 16u) { continue; }
        uint32_t slot = ins->a;
        if (slot < orig_insts && fn->insts[slot].op == IR_ALLOCA &&
            !fn->insts[slot].is_volatile) {
            bool dup = false;
            for (uint32_t k = 0u; k < cand_cnt; k++) {
                if (cand_slot[k] == slot) { dup = true; break; }
            }
            if (!dup) {
                cand_arg[cand_cnt] = cur;
                cand_slot[cand_cnt] = slot;
                cand_size[cand_cnt] = psz;
                cand_ok[cand_cnt] = 1u;
                cand_need_w1[cand_cnt] = 0u;
                cand_cnt++;
            }
        }
    }
    if (cand_cnt == 0u) { return false; }

    CfgInfo cfg_local;
    const CfgInfo *cfgp = cfg_in;
    if (cfgp == NULL) {
        zeus_opt_cfg_build(fn, ar, &cfg_local);
        cfgp = &cfg_local;
    }

    int32_t *val_cand = ZEUS_ARENA_ALLOC_ARRAY(ar, int32_t, orig_insts);
    int64_t *val_off = ZEUS_ARENA_NEW_ARRAY(ar, int64_t, orig_insts);
    for (uint32_t i = 0u; i < orig_insts; i++) { val_cand[i] = -1; }
    for (uint32_t k = 0u; k < cand_cnt; k++) {
        val_cand[cand_slot[k]] = (int32_t)k;
        val_off[cand_slot[k]] = 0;
    }

    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_ALLOCA || op == IR_CONST_I || op == IR_CONST_F ||
                op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR || op == IR_TLS_ADDR ||
                op == IR_BLOCK_ADDR || op == IR_FRAME_ADDR || op == IR_SRET_PTR ||
                op == IR_JMP || op == IR_UNREACHABLE || op == IR_TRAP || op == IR_NOP) {
                continue;
            }
            if (op == IR_ARG) {
                if (ins->imm_u64 < fn->param_count &&
                    fn->param_abis[ins->imm_u64].kind != ABI_SCALAR &&
                    ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    int32_t c = val_cand[ins->a];
                    if (cand_arg[c] != cur) { cand_ok[c] = 0u; }
                }
                continue;
            }
            if (op == IR_COPY || op == IR_PTRTOINT || op == IR_INTTOPTR) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    val_cand[cur] = val_cand[ins->a];
                    val_off[cur] = val_off[ins->a];
                }
                continue;
            }
            if (op == IR_ADD && ins->a < orig_insts && ins->b < orig_insts) {
                int32_t ca = val_cand[ins->a];
                int32_t cb = val_cand[ins->b];
                if (ca >= 0 && cb < 0 && fn->insts[ins->b].op == IR_CONST_I) {
                    int64_t d = (int64_t)fn->insts[ins->b].imm_u64;
                    if (d >= -64 && d <= 64) {
                        val_cand[cur] = ca;
                        val_off[cur] = val_off[ins->a] + d;
                        continue;
                    }
                } else if (cb >= 0 && ca < 0 && fn->insts[ins->a].op == IR_CONST_I) {
                    int64_t d = (int64_t)fn->insts[ins->a].imm_u64;
                    if (d >= -64 && d <= 64) {
                        val_cand[cur] = cb;
                        val_off[cur] = val_off[ins->b] + d;
                        continue;
                    }
                }
                if (ca >= 0) { cand_ok[ca] = 0u; }
                if (cb >= 0) { cand_ok[cb] = 0u; }
                continue;
            }
            if (op == IR_SUB && ins->a < orig_insts && ins->b < orig_insts) {
                int32_t ca = val_cand[ins->a];
                int32_t cb = val_cand[ins->b];
                if (ca >= 0 && cb < 0 && fn->insts[ins->b].op == IR_CONST_I) {
                    int64_t d = (int64_t)fn->insts[ins->b].imm_u64;
                    if (d >= -64 && d <= 64) {
                        val_cand[cur] = ca;
                        val_off[cur] = val_off[ins->a] - d;
                        continue;
                    }
                }
                if (ca >= 0) { cand_ok[ca] = 0u; }
                if (cb >= 0) { cand_ok[cb] = 0u; }
                continue;
            }
            if (op == IR_LOAD) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    int32_t c = val_cand[ins->a];
                    int64_t off = val_off[ins->a];
                    ZeusIrType lty = (ZeusIrType)ins->type;
                    uint32_t sz = (lty == IR_I8) ? 1u
                                  : (lty == IR_I16 ? 2u
                                                   : (lty == IR_I32 ? 4u
                                                                    : ((lty == IR_I64 || lty == IR_PTR) ? 8u : 0u)));
                    if (ins->is_volatile || sz == 0u || off < 0 ||
                        (uint64_t)off + (uint64_t)sz > (uint64_t)cand_size[c] ||
                        (off / 8) != ((off + (int64_t)sz - 1) / 8)) {
                        cand_ok[c] = 0u;
                    } else if (off >= 8) {
                        cand_need_w1[c] = 1u;
                    }
                }
                continue;
            }
            if (op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    cand_ok[val_cand[ins->a]] = 0u;
                }
                if (ins->call_ret_ptr < orig_insts && val_cand[ins->call_ret_ptr] >= 0) {
                    cand_ok[val_cand[ins->call_ret_ptr]] = 0u;
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t av = fn->arg_pool[ins->arg_start + k];
                    if (av < orig_insts && val_cand[av] >= 0) { cand_ok[val_cand[av]] = 0u; }
                }
                continue;
            }
            if (op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                    if (pv < orig_insts && val_cand[pv] >= 0) { cand_ok[val_cand[pv]] = 0u; }
                }
                continue;
            }
            if (op == IR_BR || op == IR_SWITCH || op == IR_INDIRECT_BR || op == IR_RET) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) { cand_ok[val_cand[ins->a]] = 0u; }
                continue;
            }
            /* Any store, icmp, select, vload, atomic, or other use disqualifies */
            if (ins->a < orig_insts && val_cand[ins->a] >= 0) { cand_ok[val_cand[ins->a]] = 0u; }
            bool uses_b = (op == IR_STORE || op == IR_VSTORE || op == IR_ICMP || op == IR_FCMP ||
                           op == IR_SELECT || op == IR_VSELECT || op == IR_CAS ||
                           op == IR_ATOMIC_STORE || op == IR_ATOMIC_RMW ||
                           op == IR_ATOMIC_LOAD16 || op == IR_ATOMIC_STORE16 ||
                           op == IR_ATOMIC_CAS16 || op == IR_CPUID || op == IR_VA_ARG ||
                           op == IR_MUL || op == IR_SDIV || op == IR_UDIV || op == IR_SREM ||
                           op == IR_UREM || op == IR_AND || op == IR_OR || op == IR_XOR ||
                           op == IR_SHL || op == IR_LSHR || op == IR_ASHR || op == IR_ROTR ||
                           op == IR_UMULH || op == IR_SMULH || op == IR_CRC32 ||
                           op == IR_FADD || op == IR_FSUB || op == IR_FMUL || op == IR_FDIV ||
                           op == IR_VADD || op == IR_VSUB || op == IR_VMUL || op == IR_VFDIV ||
                           op == IR_VAND || op == IR_VOR || op == IR_VXOR || op == IR_VSMIN ||
                           op == IR_VSMAX || op == IR_VUMIN || op == IR_VUMAX || op == IR_VCMP ||
                           op == IR_VPACK || op == IR_VSMUL_SUM || op == IR_VSHUFFLE ||
                           op == IR_VEXT || op == IR_VNEON);
            bool uses_c = (op == IR_SELECT || op == IR_VSELECT || op == IR_CAS ||
                           op == IR_ATOMIC_CAS16 || op == IR_CPUID || op == IR_VNEON);
            if (uses_b && ins->b < orig_insts && val_cand[ins->b] >= 0) {
                cand_ok[val_cand[ins->b]] = 0u;
            }
            if (uses_c && ins->c < orig_insts && val_cand[ins->c] >= 0) {
                cand_ok[val_cand[ins->c]] = 0u;
            }
        }
    }

    /* Second pass on PHIs for loop-backedge escapes */
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_PHI) { break; }
            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                if (pv < orig_insts && val_cand[pv] >= 0) { cand_ok[val_cand[pv]] = 0u; }
            }
        }
    }

    bool any_ok = false;
    for (uint32_t k = 0u; k < cand_cnt; k++) {
        if (cand_ok[k] != 0u) { any_ok = true; break; }
    }
    if (!any_ok) { return false; }

    /* Convert each qualifying IR_ARG to direct i64 word 0 (+ optional word 1) */
    uint32_t cand_w0[16];
    uint32_t cand_w1[16];
    for (uint32_t k = 0u; k < cand_cnt; k++) {
        cand_w0[k] = ZEUS_IR_NONE;
        cand_w1[k] = ZEUS_IR_NONE;
        if (cand_ok[k] == 0u) { continue; }
        uint32_t a0 = cand_arg[k];
        uint64_t pidx = fn->insts[a0].imm_u64;
        fn->insts[a0].type = IR_I64;
        fn->insts[a0].a = ZEUS_IR_NONE;
        fn->insts[a0].b = 0u;
        cand_w0[k] = a0;
        if (cand_need_w1[k] != 0u) {
            ZeusIrInst *a1 = zeus_ir_alloc_inst(fn, IR_ARG, IR_I64);
            a1->imm_u64 = pidx;
            a1->a = ZEUS_IR_NONE;
            a1->b = 1u;
            uint32_t a1_id = a1->id;
            uint32_t after = fn->insts[a0].next_inst;
            if (after != ZEUS_IR_NONE) {
                zeus_ir_insert_before(fn, after, a1_id);
            } else {
                zeus_ir_append_inst(fn, 0u, a1_id);
            }
            cand_w1[k] = a1_id;
        }
        zeus_ir_unlink_inst(fn, cand_slot[k]);
    }

    /* Replace every IR_LOAD from a scalarized parameter with bit extraction from word 0/1 */
    uint32_t *rep = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, orig_insts);
    memset(rep, 0xff, sizeof(uint32_t) * orig_insts);
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        uint32_t cur = fn->blocks[b].first_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t next = fn->insts[cur].next_inst;
            if (cur >= orig_insts) { cur = next; continue; }
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_LOAD && ins->a < orig_insts && val_cand[ins->a] >= 0) {
                int32_t c = val_cand[ins->a];
                if (cand_ok[c] != 0u) {
                    int64_t off = val_off[ins->a];
                    ZeusIrType lty = (ZeusIrType)ins->type;
                    uint32_t word_id = (off >= 8) ? cand_w1[c] : cand_w0[c];
                    uint32_t bit_sh = (uint32_t)((off & 7) * 8);
                    uint32_t cur_v = word_id;
                    if (bit_sh != 0u) {
                        ZeusIrInst *sc = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I64);
                        sc->imm_u64 = (uint64_t)bit_sh;
                        uint32_t sc_id = sc->id;
                        zeus_ir_insert_before(fn, cur, sc_id);

                        ZeusIrInst *sh = zeus_ir_alloc_inst(fn, IR_LSHR, IR_I64);
                        sh->a = cur_v;
                        sh->b = sc_id;
                        cur_v = sh->id;
                        zeus_ir_insert_before(fn, cur, cur_v);
                    }
                    if (lty == IR_PTR) {
                        ZeusIrInst *i2p = zeus_ir_alloc_inst(fn, IR_INTTOPTR, IR_PTR);
                        i2p->a = cur_v;
                        cur_v = i2p->id;
                        zeus_ir_insert_before(fn, cur, cur_v);
                    } else if (lty != IR_I64) {
                        ZeusIrInst *tr = zeus_ir_alloc_inst(fn, IR_TRUNC, lty);
                        tr->a = cur_v;
                        cur_v = tr->id;
                        zeus_ir_insert_before(fn, cur, cur_v);
                    }
                    rep[cur] = cur_v;
                    zeus_ir_unlink_inst(fn, cur);
                }
            }
            cur = next;
        }
    }

    uint32_t *full_rep = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, fn->inst_count);
    memset(full_rep, 0xff, sizeof(uint32_t) * fn->inst_count);
    memcpy(full_rep, rep, sizeof(uint32_t) * orig_insts);
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            zeus_opt_rewrite_inst_operands(fn, &fn->insts[cur], full_rep);
        }
    }
    /* Unlink now-dead derived pointer-arithmetic chains (ptrtoint/add/sub/inttoptr/copy)
     * that depended on the unlinked parameter alloca(s), keeping IR valid immediately! */
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t cur = fn->blocks[b].first_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t next = fn->insts[cur].next_inst;
            if (cur < orig_insts && val_cand[cur] >= 0 && cand_ok[val_cand[cur]] != 0u) {
                zeus_ir_unlink_inst(fn, cur);
            }
            cur = next;
        }
    }
    return true;
}

/* =========================================================================
 * Pass 1b: SROA (Scalar Replacement of Non-Escaping Local Aggregates, -O2)
 * ========================================================================= */

#define SROA_MAX_SLICES 32u
#define SROA_MAX_ZSTORES 32u

typedef struct SroaSlice {
    int64_t off;
    uint32_t size;
    ZeusIrType ty;
    uint32_t new_alloca;
} SroaSlice;

typedef struct SroaZeroStore {
    uint32_t inst_id;
    int64_t off;
    uint32_t size;
} SroaZeroStore;

typedef struct SroaCand {
    uint32_t alloca_id;
    uint64_t size;
    bool valid;
    uint32_t slice_cnt;
    SroaSlice slices[SROA_MAX_SLICES];
    uint32_t zstore_cnt;
    SroaZeroStore zstores[SROA_MAX_ZSTORES];
} SroaCand;

static bool sroa_record_access(SroaCand *c, int64_t off, uint32_t sz, ZeusIrType ty) {
    if (!c->valid || off < 0 || (uint64_t)off + (uint64_t)sz > c->size ||
        (sz != 1u && sz != 2u && sz != 4u && sz != 8u)) {
        c->valid = false;
        return false;
    }
    for (uint32_t i = 0u; i < c->slice_cnt; i++) {
        SroaSlice *s = &c->slices[i];
        if (s->off == off && s->size == sz && s->ty == ty) {
            return true;
        }
        /* Reject partial overlap or type punning on the same slice */
        if (off < s->off + (int64_t)s->size && s->off < off + (int64_t)sz) {
            c->valid = false;
            return false;
        }
    }
    if (c->slice_cnt >= SROA_MAX_SLICES) {
        c->valid = false;
        return false;
    }
    c->slices[c->slice_cnt].off = off;
    c->slices[c->slice_cnt].size = sz;
    c->slices[c->slice_cnt].ty = ty;
    c->slices[c->slice_cnt].new_alloca = ZEUS_IR_NONE;
    c->slice_cnt++;
    return true;
}

bool zeus_opt_pass_sroa(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar,
                      const CfgInfo *cfg_in) {
    if (fn->block_count == 0u || fn->inst_count == 0u) { return false; }
    CfgInfo cfg_local;
    const CfgInfo *cfgp = cfg_in;
    if (cfgp == NULL) {
        zeus_opt_cfg_build(fn, ar, &cfg_local);
        cfgp = &cfg_local;
    }

    uint32_t orig_insts = fn->inst_count;
    int32_t *cand_idx = ZEUS_ARENA_NEW_ARRAY(ar, int32_t, orig_insts);
    for (uint32_t i = 0u; i < orig_insts; i++) { cand_idx[i] = -1; }

    uint32_t cand_cnt = 0u;
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_ALLOCA && !ins->is_volatile &&
            ins->imm_u64 >= 4u && ins->imm_u64 <= 128u) {
            cand_cnt++;
        }
    }
    if (cand_cnt == 0u) { return false; }

    SroaCand *cands = ZEUS_ARENA_NEW_ARRAY(ar, SroaCand, cand_cnt);
    uint32_t ci = 0u;
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_ALLOCA && !ins->is_volatile &&
            ins->imm_u64 >= 4u && ins->imm_u64 <= 128u) {
            cand_idx[cur] = (int32_t)ci;
            cands[ci].alloca_id = cur;
            cands[ci].size = ins->imm_u64;
            cands[ci].valid = true;
            cands[ci].slice_cnt = 0u;
            cands[ci].zstore_cnt = 0u;
            ci++;
        }
    }

    /* Track every value derived from a candidate alloca via ptrtoint/add/sub(const)/inttoptr */
    int32_t *val_cand = ZEUS_ARENA_NEW_ARRAY(ar, int32_t, orig_insts);
    int64_t *val_off = ZEUS_ARENA_NEW_ARRAY(ar, int64_t, orig_insts);
    for (uint32_t i = 0u; i < orig_insts; i++) { val_cand[i] = cand_idx[i]; }

    /* Single RPO pass propagates derived pointers & validates all uses */
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_ALLOCA || ins->op == IR_CONST_I || ins->op == IR_CONST_F ||
                ins->op == IR_SYM_ADDR || ins->op == IR_GLOBAL_ADDR || ins->op == IR_TLS_ADDR ||
                ins->op == IR_FRAME_ADDR || ins->op == IR_SRET_PTR || ins->op == IR_JMP) {
                continue;
            }
            if (ins->op == IR_ARG) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    cands[val_cand[ins->a]].valid = false;
                }
                continue;
            }
            if (ins->op == IR_PTRTOINT || ins->op == IR_INTTOPTR || ins->op == IR_COPY) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    val_cand[cur] = val_cand[ins->a];
                    val_off[cur] = val_off[ins->a];
                }
                continue;
            }
            if (ins->op == IR_ADD && ins->a < orig_insts && ins->b < orig_insts) {
                int32_t ca = val_cand[ins->a];
                int32_t cb = val_cand[ins->b];
                if (ca >= 0 && cb < 0 && fn->insts[ins->b].op == IR_CONST_I) {
                    int64_t d = (int64_t)fn->insts[ins->b].imm_u64;
                    if (d >= -1048576 && d <= 1048576) {
                        val_cand[cur] = ca;
                        val_off[cur] = val_off[ins->a] + d;
                        continue;
                    }
                } else if (cb >= 0 && ca < 0 && fn->insts[ins->a].op == IR_CONST_I) {
                    int64_t d = (int64_t)fn->insts[ins->a].imm_u64;
                    if (d >= -1048576 && d <= 1048576) {
                        val_cand[cur] = cb;
                        val_off[cur] = val_off[ins->b] + d;
                        continue;
                    }
                }
                if (ca >= 0) { cands[ca].valid = false; }
                if (cb >= 0) { cands[cb].valid = false; }
                continue;
            }
            if (ins->op == IR_SUB && ins->a < orig_insts && ins->b < orig_insts) {
                int32_t ca = val_cand[ins->a];
                int32_t cb = val_cand[ins->b];
                if (ca >= 0 && cb < 0 && fn->insts[ins->b].op == IR_CONST_I) {
                    int64_t d = (int64_t)fn->insts[ins->b].imm_u64;
                    if (d >= -1048576 && d <= 1048576) {
                        val_cand[cur] = ca;
                        val_off[cur] = val_off[ins->a] - d;
                        continue;
                    }
                }
                if (ca >= 0) { cands[ca].valid = false; }
                if (cb >= 0) { cands[cb].valid = false; }
                continue;
            }
            if (ins->op == IR_LOAD) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    SroaCand *c = &cands[val_cand[ins->a]];
                    if (ins->is_volatile) {
                        c->valid = false;
                    } else {
                        uint32_t sz = (uint32_t)(zeus_ir_type_bits(ins->type, target) / 8u);
                        (void)sroa_record_access(c, val_off[ins->a], sz, ins->type);
                    }
                }
                continue;
            }
            if (ins->op == IR_STORE) {
                if (ins->b < orig_insts && val_cand[ins->b] >= 0) {
                    cands[val_cand[ins->b]].valid = false;
                }
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    SroaCand *c = &cands[val_cand[ins->a]];
                    if (ins->is_volatile) {
                        c->valid = false;
                    } else {
                        ZeusIrType vty = fn->insts[ins->b].type;
                        uint32_t sz = (uint32_t)(zeus_ir_type_bits(vty, target) / 8u);
                        int64_t soff = val_off[ins->a];
                        bool is_zero_fill = (ins->b < orig_insts &&
                                             fn->insts[ins->b].op == IR_CONST_I &&
                                             fn->insts[ins->b].imm_u64 == 0u &&
                                             (sz == 2u || sz == 4u || sz == 8u));
                        if (is_zero_fill && soff >= 0 &&
                            (uint64_t)soff + (uint64_t)sz <= c->size &&
                            c->zstore_cnt < SROA_MAX_ZSTORES) {
                            c->zstores[c->zstore_cnt].inst_id = cur;
                            c->zstores[c->zstore_cnt].off = soff;
                            c->zstores[c->zstore_cnt].size = sz;
                            c->zstore_cnt++;
                        } else {
                            (void)sroa_record_access(c, soff, sz, vty);
                        }
                    }
                }
                continue;
            }
            if (ins->op == IR_CALL) {
                if (ins->call_ret_ptr < orig_insts && val_cand[ins->call_ret_ptr] >= 0) {
                    cands[val_cand[ins->call_ret_ptr]].valid = false;
                }
                if (ins->sym.ptr == NULL && ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    cands[val_cand[ins->a]].valid = false;
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t arg = fn->arg_pool[ins->arg_start + k];
                    if (arg < orig_insts && val_cand[arg] >= 0) {
                        cands[val_cand[arg]].valid = false;
                    }
                }
                continue;
            }
            if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR) {
                if (ins->a < orig_insts && val_cand[ins->a] >= 0) {
                    cands[val_cand[ins->a]].valid = false;
                }
                continue;
            }
            if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                    if (pv < orig_insts && val_cand[pv] >= 0) {
                        cands[val_cand[pv]].valid = false;
                    }
                }
                continue;
            }
            /* Any other use (cmp, select, ret, etc.) counts as an escape */
            if (ins->a < orig_insts && val_cand[ins->a] >= 0) { cands[val_cand[ins->a]].valid = false; }
            if (ins->b < orig_insts && val_cand[ins->b] >= 0) { cands[val_cand[ins->b]].valid = false; }
            if (ins->c < orig_insts && val_cand[ins->c] >= 0) { cands[val_cand[ins->c]].valid = false; }
        }
    }

    /* Re-scan all PHIs after RPO so loop-backedge derived pointers are caught */
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_PHI) { break; }
            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                if (pv < orig_insts && val_cand[pv] >= 0) {
                    cands[val_cand[pv]].valid = false;
                }
            }
        }
    }

    /* Validate zero-fill stores: every zero-fill [zoff, zend) must NEVER partially overlap
     * a slice (each overlapping slice must be wholly contained in [zoff, zend))! */
    uint32_t promoted_cands = 0u;
    for (uint32_t i = 0u; i < cand_cnt; i++) {
        if (!cands[i].valid || cands[i].slice_cnt == 0u) {
            cands[i].valid = false;
            continue;
        }
        /* For 4..8B allocas, only split if there are >= 2 slices (1 slice is already mem2reg) */
        if (cands[i].size <= 8u && cands[i].slice_cnt < 2u) {
            cands[i].valid = false;
            continue;
        }
        bool z_ok = true;
        for (uint32_t z = 0u; z < cands[i].zstore_cnt && z_ok; z++) {
            int64_t z0 = cands[i].zstores[z].off;
            int64_t z1 = z0 + (int64_t)cands[i].zstores[z].size;
            for (uint32_t s = 0u; s < cands[i].slice_cnt; s++) {
                int64_t s0 = cands[i].slices[s].off;
                int64_t s1 = s0 + (int64_t)cands[i].slices[s].size;
                if (s0 < z1 && z0 < s1) {
                    /* Overlaps: slice must lie wholly within [z0, z1] */
                    if (s0 < z0 || s1 > z1) {
                        z_ok = false;
                        break;
                    }
                }
            }
        }
        if (!z_ok) {
            cands[i].valid = false;
            continue;
        }
        promoted_cands++;
        for (uint32_t s = 0u; s < cands[i].slice_cnt; s++) {
            ZeusIrInst *na = zeus_ir_alloc_inst(fn, IR_ALLOCA, IR_PTR);
            na->imm_u64 = cands[i].slices[s].size;
            na->a = cands[i].slices[s].size;
            uint32_t na_id = na->id;
            zeus_ir_insert_before(fn, cands[i].alloca_id, na_id);
            cands[i].slices[s].new_alloca = na_id;
        }
    }
    if (promoted_cands == 0u) { return false; }

    /* Rewrite zero-fill stores first (split into per-slice typed zero stores) */
    for (uint32_t i = 0u; i < cand_cnt; i++) {
        if (!cands[i].valid || cands[i].zstore_cnt == 0u) { continue; }
        SroaCand *c = &cands[i];
        for (uint32_t z = 0u; z < c->zstore_cnt; z++) {
            uint32_t zid = c->zstores[z].inst_id;
            int64_t z0 = c->zstores[z].off;
            int64_t z1 = z0 + (int64_t)c->zstores[z].size;
            for (uint32_t s = 0u; s < c->slice_cnt; s++) {
                int64_t s0 = c->slices[s].off;
                int64_t s1 = s0 + (int64_t)c->slices[s].size;
                if (s0 >= z0 && s1 <= z1) {
                    ZeusIrType sty = c->slices[s].ty;
                    ZeusIrOp zop = zeus_ir_type_is_float(sty) ? IR_CONST_F : IR_CONST_I;
                    ZeusIrInst *zv = zeus_ir_alloc_inst(fn, zop, sty);
                    uint32_t zv_id = zv->id;
                    zeus_ir_insert_before(fn, zid, zv_id);
                    ZeusIrInst *zs = zeus_ir_alloc_inst(fn, IR_STORE, IR_VOID);
                    zs->a = c->slices[s].new_alloca;
                    zs->b = zv_id;
                    uint32_t zs_id = zs->id;
                    zeus_ir_insert_before(fn, zid, zs_id);
                }
            }
            zeus_ir_unlink_inst(fn, zid);
        }
    }

    /* Rewrite all remaining loads and stores on promoted aggregates to their scalar slice allocas */
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (cur >= orig_insts) { continue; }
            ZeusIrInst *ins = &fn->insts[cur];
            if ((ins->op == IR_LOAD || ins->op == IR_STORE) &&
                ins->a < orig_insts && val_cand[ins->a] >= 0 &&
                cands[val_cand[ins->a]].valid) {
                SroaCand *c = &cands[val_cand[ins->a]];
                int64_t off = val_off[ins->a];
                for (uint32_t s = 0u; s < c->slice_cnt; s++) {
                    if (c->slices[s].off == off) {
                        ins->a = c->slices[s].new_alloca;
                        break;
                    }
                }
            }
        }
    }
    return true;
}

bool zeus_opt_pass_mem2reg(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar,
                         const CfgInfo *cfg_in) {
    if (fn->block_count == 0u || fn->inst_count == 0u) {
        return false;
    }
    CfgInfo cfg_local;
    const CfgInfo *cfgp = cfg_in;
    if (cfgp == NULL) {
        zeus_opt_cfg_build(fn, ar, &cfg_local);
        cfgp = &cfg_local;
    }
    const CfgInfo cfg = *cfgp;

    uint32_t orig_insts = fn->inst_count;
    uint32_t *alloca_to_cand = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, orig_insts);
    memset(alloca_to_cand, 0xff, sizeof(uint32_t) * orig_insts);

    /* 1. Candidate allocas in entry block */
    uint32_t cand_cnt = 0u;
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_ALLOCA && !ins->is_volatile &&
            (ins->imm_u64 == 1u || ins->imm_u64 == 2u || ins->imm_u64 == 4u ||
             ins->imm_u64 == 8u || ins->imm_u64 == 16u || ins->imm_u64 == 32u)) {
            alloca_to_cand[cur] = cand_cnt++;
        }
    }
    if (cand_cnt == 0u) { return false; }

    typedef struct DefNode {
        uint32_t bb;
        struct DefNode *next;
    } DefNode;

    uint32_t *cand_alloca = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, cand_cnt);
    uint8_t *cand_ok = ZEUS_ARENA_ALLOC_ARRAY(ar, uint8_t, cand_cnt);
    ZeusIrType *cand_type = ZEUS_ARENA_NEW_ARRAY(ar, ZeusIrType, cand_cnt);
    DefNode **cand_defs = ZEUS_ARENA_NEW_ARRAY(ar, DefNode *, cand_cnt);
    uint32_t *cand_last_bb = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, cand_cnt);
    memset(cand_ok, 1, cand_cnt);
    memset(cand_last_bb, 0xff, sizeof(uint32_t) * cand_cnt);
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        if (alloca_to_cand[cur] != ZEUS_IR_NONE) {
            cand_alloca[alloca_to_cand[cur]] = cur;
        }
    }

    /* 2. Reject escaping allocas AND collect per-candidate store blocks in ONE pass! */
    uint32_t nb = fn->block_count;
    bool any_non_entry_def = false;
    for (uint32_t i = 0u; i < cfg.rpo_count; i++) {
        uint32_t b = cfg.rpo[i];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_ARG && ins->a < orig_insts) {
                uint32_t cid = alloca_to_cand[ins->a];
                if (cid != ZEUS_IR_NONE) {
                    uint32_t pidx = (uint32_t)ins->imm_u64;
                    if (pidx < fn->param_count && fn->param_abis[pidx].kind != ABI_SCALAR) {
                        cand_ok[cid] = 0u;
                    }
                }
                continue;
            }
            if (ins->op == IR_LOAD || ins->op == IR_VLOAD) {
                if (ins->a < orig_insts) {
                    uint32_t cid = alloca_to_cand[ins->a];
                    if (cid != ZEUS_IR_NONE && cand_ok[cid]) {
                        if (ins->is_volatile || (ins->op == IR_VLOAD && ins->imm_u64 != 0u)) {
                            cand_ok[cid] = 0u;
                            continue;
                        }
                        uint64_t expected = fn->insts[ins->a].imm_u64;
                        uint64_t tbytes = zeus_ir_type_bits(ins->type, target) / 8u;
                        if (tbytes != expected ||
                            (cand_type[cid] != IR_VOID && cand_type[cid] != ins->type)) {
                            cand_ok[cid] = 0u;
                        } else {
                            cand_type[cid] = ins->type;
                        }
                    }
                }
                continue;
            }
            if (ins->op == IR_STORE || ins->op == IR_VSTORE) {
                if (ins->b < orig_insts) {
                    uint32_t bcid = alloca_to_cand[ins->b];
                    if (bcid != ZEUS_IR_NONE) { cand_ok[bcid] = 0u; }
                }
                if (ins->a < orig_insts) {
                    uint32_t cid = alloca_to_cand[ins->a];
                    if (cid != ZEUS_IR_NONE && cand_ok[cid]) {
                        if (ins->is_volatile || (ins->op == IR_VSTORE && ins->imm_u64 != 0u)) {
                            cand_ok[cid] = 0u;
                            continue;
                        }
                        ZeusIrType vty = fn->insts[ins->b].type;
                        uint64_t expected = fn->insts[ins->a].imm_u64;
                        uint64_t tbytes = zeus_ir_type_bits(vty, target) / 8u;
                        if (tbytes != expected ||
                            (cand_type[cid] != IR_VOID && cand_type[cid] != vty)) {
                            cand_ok[cid] = 0u;
                        } else {
                            cand_type[cid] = vty;
                            if (nb > 1u && cand_last_bb[cid] != b) {
                                cand_last_bb[cid] = b;
                                if (b != 0u) { any_non_entry_def = true; }
                                DefNode *dn = ZEUS_ARENA_ALLOC_ARRAY(ar, DefNode, 1u);
                                dn->bb = b;
                                dn->next = cand_defs[cid];
                                cand_defs[cid] = dn;
                            }
                        }
                    }
                }
                continue;
            }
            if (ins->op == IR_CALL) {
                if (ins->call_ret_ptr < orig_insts && alloca_to_cand[ins->call_ret_ptr] != ZEUS_IR_NONE) {
                    cand_ok[alloca_to_cand[ins->call_ret_ptr]] = 0u;
                }
                if (ins->sym.ptr == NULL && ins->a < orig_insts && alloca_to_cand[ins->a] != ZEUS_IR_NONE) {
                    cand_ok[alloca_to_cand[ins->a]] = 0u;
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t arg = fn->arg_pool[ins->arg_start + k];
                    if (arg < orig_insts && alloca_to_cand[arg] != ZEUS_IR_NONE) {
                        cand_ok[alloca_to_cand[arg]] = 0u;
                    }
                }
                continue;
            }
            if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t val = fn->arg_pool[ins->arg_start + k + 1u];
                    if (val < orig_insts && alloca_to_cand[val] != ZEUS_IR_NONE) {
                        cand_ok[alloca_to_cand[val]] = 0u;
                    }
                }
                continue;
            }
            if (ins->op != IR_JMP && ins->op != IR_BR && ins->op != IR_SWITCH &&
                ins->op != IR_INDIRECT_BR && ins->op != IR_ALLOCA && ins->op != IR_BLOCK_ADDR) {
                if (ins->a < orig_insts && alloca_to_cand[ins->a] != ZEUS_IR_NONE) { cand_ok[alloca_to_cand[ins->a]] = 0u; }
                if (ins->b < orig_insts && alloca_to_cand[ins->b] != ZEUS_IR_NONE) { cand_ok[alloca_to_cand[ins->b]] = 0u; }
                if (ins->c < orig_insts && alloca_to_cand[ins->c] != ZEUS_IR_NONE) { cand_ok[alloca_to_cand[ins->c]] = 0u; }
            }
        }
    }

    uint32_t num_prom = 0u;
    for (uint32_t c = 0u; c < cand_cnt; c++) {
        if (cand_ok[c] && cand_type[c] != IR_VOID) {
            num_prom++;
        } else {
            cand_ok[c] = 0u;
        }
    }
    if (num_prom == 0u) {
        return false;
    }

    /* Reuse alloca_to_cand in-place as alloca_to_slot! */
    uint32_t *alloca_to_slot = alloca_to_cand;
    uint32_t *slot_allocas = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, num_prom);
    ZeusIrType *slot_types = ZEUS_ARENA_ALLOC_ARRAY(ar, ZeusIrType, num_prom);
    uint32_t *zero_vals = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, num_prom);
    DefNode **slot_defs = ZEUS_ARENA_ALLOC_ARRAY(ar, DefNode *, num_prom);
    memset(zero_vals, 0xff, sizeof(uint32_t) * num_prom);
    uint32_t sidx = 0u;
    for (uint32_t c = 0u; c < cand_cnt; c++) {
        uint32_t aid = cand_alloca[c];
        if (cand_ok[c]) {
            alloca_to_slot[aid] = sidx;
            slot_allocas[sidx] = aid;
            slot_types[sidx] = cand_type[c];
            slot_defs[sidx] = cand_defs[c];
            sidx++;
        } else {
            alloca_to_slot[aid] = ZEUS_IR_NONE;
        }
    }

    /* 3-4. Dominance frontier & PHI insertion (skipped completely for single-block functions!) */
    uint32_t phi_map_cap = fn->inst_count + (nb > 1u ? (num_prom * 4u + 64u) : 16u);
    uint32_t *phi_to_slot = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, phi_map_cap);
    memset(phi_to_slot, 0xff, sizeof(uint32_t) * phi_map_cap);

    if (nb > 1u) {
        if (any_non_entry_def) {
        uint32_t **df = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t *, nb);
        uint32_t *df_len = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        uint32_t *df_cap = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        uint32_t *df_stamp = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);

        for (uint32_t i = 0u; i < cfg.rpo_count; i++) {
            uint32_t b = cfg.rpo[i];
            uint32_t pstart = cfg.pred_off[b];
            uint32_t pend = cfg.pred_off[b + 1u];
            if (pend - pstart < 2u) { continue; }
            uint32_t b_mark = i + 1u;
            for (uint32_t pi = pstart; pi < pend; pi++) {
                uint32_t runner = cfg.pred_data[pi];
                while (runner != cfg.idom[b] && runner != ZEUS_IR_NONE) {
                    if (df_stamp[runner] != b_mark) {
                        df_stamp[runner] = b_mark;
                        if (df_len[runner] >= df_cap[runner]) {
                            uint32_t nc = df_cap[runner] != 0u ? df_cap[runner] * 2u : 4u;
                            uint32_t *ndf = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nc);
                            if (df_len[runner] > 0u) {
                                memcpy(ndf, df[runner], sizeof(uint32_t) * df_len[runner]);
                            }
                            df[runner] = ndf;
                            df_cap[runner] = nc;
                        }
                        df[runner][df_len[runner]++] = b;
                    }
                    if (runner == cfg.idom[runner]) { break; }
                    runner = cfg.idom[runner];
                }
            }
        }

        uint32_t *has_phi_stamp = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        uint32_t *in_wl_stamp = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
        uint32_t *wl = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);

        for (uint32_t slot = 0u; slot < num_prom; slot++) {
            /* Entry-only store dominates entire function: zero PHIs needed! */
            if (slot_defs[slot] == NULL ||
                (slot_defs[slot]->bb == 0u && slot_defs[slot]->next == NULL)) {
                continue;
            }
            uint32_t stamp = slot + 1u;
            uint32_t wl_len = 0u;

            if (fn->has_indirect_br) {
                bool hits_addr_taken = false;
                uint32_t chk_stamp = num_prom + slot + 2u;
                for (DefNode *dn = slot_defs[slot]; dn != NULL; dn = dn->next) {
                    in_wl_stamp[dn->bb] = chk_stamp;
                    wl[wl_len++] = dn->bb;
                }
                while (wl_len > 0u && !hits_addr_taken) {
                    uint32_t b = wl[--wl_len];
                    for (uint32_t k = 0u; k < df_len[b]; k++) {
                        uint32_t y = df[b][k];
                        if (fn->blocks[y].addr_sym.ptr != NULL) {
                            hits_addr_taken = true;
                            break;
                        }
                        if (has_phi_stamp[y] != chk_stamp) {
                            has_phi_stamp[y] = chk_stamp;
                            if (in_wl_stamp[y] != chk_stamp) {
                                in_wl_stamp[y] = chk_stamp;
                                wl[wl_len++] = y;
                            }
                        }
                    }
                }
                if (hits_addr_taken) {
                    alloca_to_slot[slot_allocas[slot]] = ZEUS_IR_NONE;
                    continue;
                }
                wl_len = 0u;
            }

            for (DefNode *dn = slot_defs[slot]; dn != NULL; dn = dn->next) {
                uint32_t b = dn->bb;
                in_wl_stamp[b] = stamp;
                wl[wl_len++] = b;
            }

            while (wl_len > 0u) {
                uint32_t b = wl[--wl_len];
                for (uint32_t k = 0u; k < df_len[b]; k++) {
                    uint32_t y = df[b][k];
                    if (has_phi_stamp[y] != stamp) {
                        has_phi_stamp[y] = stamp;
                        uint32_t npreds = cfg.pred_off[y + 1u] - cfg.pred_off[y];
                        uint32_t pstart = zeus_ir_alloc_arg_pool(fn, npreds * 2u);
                        ZeusIrInst *phi = zeus_ir_alloc_inst(fn, IR_PHI, slot_types[slot]);
                        phi->arg_start = pstart;
                        phi->arg_count = 0u;
                        uint32_t pid = phi->id;
                        if (pid >= phi_map_cap) {
                            uint32_t next_cap = phi_map_cap * 2u;
                            while (next_cap <= pid) { next_cap *= 2u; }
                            uint32_t *next_map = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, next_cap);
                            memcpy(next_map, phi_to_slot, sizeof(uint32_t) * phi_map_cap);
                            memset(next_map + phi_map_cap, 0xff, sizeof(uint32_t) * (next_cap - phi_map_cap));
                            phi_to_slot = next_map;
                            phi_map_cap = next_cap;
                        }
                        phi_to_slot[pid] = slot;
                        zeus_ir_prepend_inst(fn, y, pid);

                        if (in_wl_stamp[y] != stamp) {
                            in_wl_stamp[y] = stamp;
                            wl[wl_len++] = y;
                        }
                    }
                }
            }
        }
        }
    }

    /* 5. Dominator-tree DFS renaming */
    Mem2RegCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fn = fn;
    ctx.ar = ar;
    ctx.cfg = &cfg;
    ctx.orig_insts = orig_insts;
    ctx.phi_map_cap = phi_map_cap;
    ctx.num_prom = num_prom;
    ctx.alloca_to_slot = alloca_to_slot;
    ctx.phi_to_slot = phi_to_slot;
    ctx.slot_types = slot_types;
    ctx.zero_vals = zero_vals;
    ctx.stacks = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t *, num_prom);
    ctx.stack_len = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, num_prom);
    ctx.stack_cap = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, num_prom);
    uint32_t rep_sz = fn->inst_count + num_prom * 2u + 16u;
    ctx.rep = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, rep_sz);
    memset(ctx.rep, 0xff, sizeof(uint32_t) * rep_sz);
    ctx.succ_seen = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    ctx.succ_stamp = 0u;

    /* Preserve -g debug variable SSA values for allocas promoted by mem2reg */
    if (fn->dbg_var_count > 0u) {
        for (uint32_t b = 0u; b < nb; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op != IR_STORE || ins->a >= orig_insts) { continue; }
                if (alloca_to_slot[ins->a] == ZEUS_IR_NONE) { continue; }
                for (uint32_t dv = 0u; dv < fn->dbg_var_count; dv++) {
                    if (fn->dbg_vars[dv].alloca_id == ins->a &&
                        fn->dbg_vars[dv].ssa_val == ZEUS_IR_NONE) {
                        fn->dbg_vars[dv].ssa_val = ins->b;
                    }
                }
            }
        }
    }

    m2r_rename_bb(&ctx, 0u);

    if (fn->dbg_var_count > 0u) {
        for (uint32_t dv = 0u; dv < fn->dbg_var_count; dv++) {
            if (fn->dbg_vars[dv].ssa_val < rep_sz) {
                fn->dbg_vars[dv].ssa_val = resolve_rep(ctx.rep, fn->dbg_vars[dv].ssa_val);
            }
        }
    }

    /* Rewrite pre-existing IR_PHI incoming values (e.g. loop backedges when mem2reg runs
     * post-inline in Stage 3 and replaces loads defined in blocks visited after the header!). */
    for (uint32_t b = 0u; b < nb; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_PHI) { break; }
            zeus_opt_rewrite_inst_operands(fn, ins, ctx.rep);
        }
    }

    /* Unlink promoted allocas */
    for (uint32_t slot = 0u; slot < num_prom; slot++) {
        if (alloca_to_slot[slot_allocas[slot]] != ZEUS_IR_NONE) {
            zeus_ir_unlink_inst(fn, slot_allocas[slot]);
        }
    }
    return true;
}

/* =========================================================================
 * Pass 5e: Intra-Block Redundant Load, Store-to-Load Forwarding & DSE (-O2)
 * ========================================================================= */

typedef struct LoadMemSlot {
    uint32_t ptr;
    uint32_t base;
    int64_t off;
    uint32_t idx;        /* Optional scaled dynamic index (e.g. w[i - 15]), or ZEUS_IR_NONE */
    uint8_t idx_ext;     /* 0=i64, 1=sext(i32), 2=zext(i32) */
    uint32_t idx_scale;  /* Element scale in bytes (1,2,4,8,16) when idx != ZEUS_IR_NONE */
    int64_t idx_off;     /* Signed element offset c in (idx + c) * scale */
    int64_t bytes;
    ZeusIrType ty;
    uint32_t val;
    uint32_t store_inst; /* ZEUS_IR_NONE if from load or already observed; else dead-store candidate */
} LoadMemSlot;

/* Decompose indexed address `base + (idx + c) * scale + byte_off` for cross-iteration
 * unrolled load elimination & store-to-load forwarding (e.g. SHA-256 w[i-15..i+3]). */
static void load_elim_decompose_ptr(const ZeusIrFunc *fn, uint32_t ptr,
                                    uint32_t *out_base, int64_t *out_off,
                                    uint32_t *out_idx, uint8_t *out_ext,
                                    uint32_t *out_scale, int64_t *out_idx_off) {
    uint32_t base = ptr;
    int64_t off = 0;
    if (ptr < fn->inst_count && fn->insts[ptr].op == IR_INTTOPTR) {
        zeus_opt_decompose_ptr_offset(fn, ptr, &base, &off);
    }
    *out_base = base;
    *out_off = off;
    *out_idx = ZEUS_IR_NONE;
    *out_ext = 0u;
    *out_scale = 0u;
    *out_idx_off = 0;

    if (base >= fn->inst_count || fn->insts[base].op != IR_INTTOPTR) { return; }
    uint32_t aid = fn->insts[base].a;
    if (aid >= fn->inst_count || fn->insts[aid].op != IR_ADD || fn->insts[aid].type != IR_I64) {
        return;
    }
    uint32_t aa = fn->insts[aid].a, ab = fn->insts[aid].b;
    uint32_t p2i = ZEUS_IR_NONE, dyn = ZEUS_IR_NONE;
    if (aa < fn->inst_count && fn->insts[aa].op == IR_PTRTOINT) { p2i = aa; dyn = ab; }
    else if (ab < fn->inst_count && fn->insts[ab].op == IR_PTRTOINT) { p2i = ab; dyn = aa; }
    else { return; }

    uint32_t scale = 1u;
    uint32_t cur = dyn;
    if (cur < fn->inst_count && fn->insts[cur].op == IR_SHL && fn->insts[cur].type == IR_I64 &&
        fn->insts[cur].b < fn->inst_count && fn->insts[fn->insts[cur].b].op == IR_CONST_I) {
        uint64_t sh = fn->insts[fn->insts[cur].b].imm_u64;
        if (sh >= 1u && sh <= 4u) {
            scale = 1u << (uint32_t)sh;
            cur = fn->insts[cur].a;
        }
    }
    uint8_t ext = 0u;
    if (cur < fn->inst_count &&
        (fn->insts[cur].op == IR_SEXT || fn->insts[cur].op == IR_ZEXT) &&
        fn->insts[cur].a < fn->inst_count && fn->insts[fn->insts[cur].a].type == IR_I32) {
        ext = (fn->insts[cur].op == IR_SEXT) ? 1u : 2u;
        cur = fn->insts[cur].a;
    }
    int64_t elem_off = 0;
    if (cur < fn->inst_count && (fn->insts[cur].op == IR_ADD || fn->insts[cur].op == IR_SUB)) {
        const ZeusIrInst *ai = &fn->insts[cur];
        bool is_sub = (ai->op == IR_SUB);
        if (ai->b < fn->inst_count && fn->insts[ai->b].op == IR_CONST_I) {
            int64_t c = (ext != 0u) ? (int64_t)(int32_t)fn->insts[ai->b].imm_u64
                                    : (int64_t)fn->insts[ai->b].imm_u64;
            if (c >= -1024 && c <= 1024) {
                elem_off = is_sub ? -c : c;
                cur = ai->a;
            }
        } else if (!is_sub && ai->a < fn->inst_count && fn->insts[ai->a].op == IR_CONST_I) {
            int64_t c = (ext != 0u) ? (int64_t)(int32_t)fn->insts[ai->a].imm_u64
                                    : (int64_t)fn->insts[ai->a].imm_u64;
            if (c >= -1024 && c <= 1024) {
                elem_off = c;
                cur = ai->b;
            }
        }
    }
    *out_base = fn->insts[p2i].a;
    *out_idx = cur;
    *out_ext = ext;
    *out_scale = scale;
    *out_idx_off = elem_off;
}

static bool load_elim_slots_same(const LoadMemSlot *s, uint32_t ptr,
                                 uint32_t base, int64_t off, uint32_t idx,
                                 uint8_t ext, uint32_t scale, int64_t idx_off) {
    if (s->ptr == ptr) { return true; }
    if (s->base != base || s->off != off) { return false; }
    if (s->idx == ZEUS_IR_NONE && idx == ZEUS_IR_NONE) { return true; }
    return s->idx != ZEUS_IR_NONE && s->idx == idx && s->idx_ext == ext &&
           s->idx_scale == scale && s->idx_off == idx_off;
}

static bool load_elim_slots_disjoint(const ZeusOptAliasInfo *aa, const ZeusIrFunc *fn,
                                     const LoadMemSlot *s,
                                     uint32_t base, int64_t off, uint32_t idx,
                                     uint8_t ext, uint32_t scale, int64_t idx_off,
                                     int64_t bytes) {
    if (s->idx != ZEUS_IR_NONE && idx != ZEUS_IR_NONE &&
        s->base == base && s->idx == idx && s->idx_ext == ext &&
        s->idx_scale == scale && s->off == off) {
        /* Same base + (idx + c)*scale: distinct constant c values with |c| <= 1024
         * and access size <= scale never overlap, even under 32-bit wraparound! */
        if (s->idx_off != idx_off && bytes <= (int64_t)scale && s->bytes <= (int64_t)scale) {
            return true;
        }
        return false;
    }
    if (s->idx == ZEUS_IR_NONE && idx == ZEUS_IR_NONE) {
        return zeus_opt_alias_disjoint(aa, fn, base, off, bytes,
                                       s->base, s->off, s->bytes);
    }
    /* One or both indexed: still disjoint if underlying objects are distinct (e.g. local alloca vs arg) */
    if (s->base != base) {
        return zeus_opt_alias_disjoint(aa, fn, base, 0, bytes,
                                       s->base, 0, s->bytes);
    }
    return false;
}

typedef struct LoadElimCtx {
    ZeusIrFunc *fn;
    const ZeusTarget *target;
    const CfgInfo *cfg;
    const ZeusOptAliasInfo *aa;
    ZeusArena *ar;
    uint32_t *rep;
    uint32_t rep_cap;
    const uint8_t *bb_writes_mem;
    uint32_t *vis_gen;
    uint32_t gen;
    bool changed;
} LoadElimCtx;

static void load_elim_ensure_rep(LoadElimCtx *ctx, uint32_t need) {
    if (need <= ctx->rep_cap) { return; }
    uint32_t ncap = ctx->rep_cap * 2u;
    while (ncap < need) { ncap *= 2u; }
    uint32_t *nrep = ZEUS_ARENA_ALLOC_ARRAY(ctx->ar, uint32_t, ncap);
    memcpy(nrep, ctx->rep, sizeof(uint32_t) * ctx->rep_cap);
    memset(nrep + ctx->rep_cap, 0xff, sizeof(uint32_t) * (ncap - ctx->rep_cap));
    ctx->rep = nrep;
    ctx->rep_cap = ncap;
}

static bool load_elim_idom_clean(LoadElimCtx *ctx, uint32_t b) {
    const CfgInfo *cfg = ctx->cfg;
    uint32_t pstart = cfg->pred_off[b];
    uint32_t pend = cfg->pred_off[b + 1u];
    if (pend <= pstart) { return false; }
    if (pend - pstart == 1u) { return true; }
    if (b == 0u) { return false; }
    uint32_t d = cfg->idom[b];
    if (d == ZEUS_IR_NONE) { return false; }

    ctx->gen++;
    uint32_t gen = ctx->gen;
    uint32_t q[64];
    uint32_t qh = 0u, qt = 0u;
    for (uint32_t pi = pstart; pi < pend; pi++) {
        uint32_t p = cfg->pred_data[pi];
        if (p == d) { continue; }
        if (ctx->vis_gen[p] != gen) {
            if (qt >= 64u) { return false; }
            ctx->vis_gen[p] = gen;
            q[qt++] = p;
        }
    }
    while (qh < qt) {
        uint32_t u = q[qh++];
        if (ctx->bb_writes_mem[u] != 0u || u == 0u) { return false; }
        uint32_t us = cfg->pred_off[u];
        uint32_t ue = cfg->pred_off[u + 1u];
        for (uint32_t pi = us; pi < ue; pi++) {
            uint32_t p = cfg->pred_data[pi];
            if (p == d) { continue; }
            if (ctx->vis_gen[p] != gen) {
                if (qt >= 64u) { return false; }
                ctx->vis_gen[p] = gen;
                q[qt++] = p;
            }
        }
    }
    return true;
}

static void load_elim_walk(LoadElimCtx *ctx, uint32_t b,
                           const LoadMemSlot *parent_slots, uint32_t parent_cnt, uint32_t depth) {
    ZeusIrFunc *fn = ctx->fn;
    LoadMemSlot slots[32];
    uint32_t slot_cnt = 0u;
    /* Inherit parent's live loads/stores when every path from idom(b) to b is
     * provably memory-write-free (single-pred fast path or bounded read-only diamond). */
    if (parent_cnt > 0u && load_elim_idom_clean(ctx, b)) {
        slot_cnt = parent_cnt <= 32u ? parent_cnt : 32u;
        memcpy(slots, parent_slots, sizeof(LoadMemSlot) * slot_cnt);
        /* Do not kill stores from parent blocks (other paths or exits may observe them) */
        for (uint32_t k = 0u; k < slot_cnt; k++) { slots[k].store_inst = ZEUS_IR_NONE; }
    }

    uint32_t cur = fn->blocks[b].first_inst;
    while (cur != ZEUS_IR_NONE) {
        uint32_t next = fn->insts[cur].next_inst;
        ZeusIrInst *ins = &fn->insts[cur];
        if (ctx->changed) {
            zeus_opt_rewrite_inst_operands(fn, ins, ctx->rep);
        }

        if (ins->op == IR_LOAD) {
            if (ins->is_volatile) {
                /* Volatile load: never eliminate, and conservatively invalidate cached loads */
                slot_cnt = 0u;
                cur = next;
                continue;
            }
            uint32_t ptr = ins->a;
            ZeusIrType ty = ins->type;
            int64_t lbytes = (int64_t)(zeus_ir_type_bits(ty, ctx->target) / 8u);
            if (lbytes <= 0) { lbytes = 1; }
            uint32_t base = ptr, idx = ZEUS_IR_NONE, scale = 0u;
            uint8_t ext = 0u;
            int64_t off = 0, idx_off = 0;
            load_elim_decompose_ptr(fn, ptr, &base, &off, &idx, &ext, &scale, &idx_off);
            uint32_t hit = ZEUS_IR_NONE;
            int sub_slot = -1;
            for (uint32_t k = 0u; k < slot_cnt; k++) {
                if (slots[k].ty == ty &&
                    load_elim_slots_same(&slots[k], ptr, base, off, idx, ext, scale, idx_off)) {
                    hit = slots[k].val;
                    break;
                }
                /* Little-endian sub-word forwarding from wider i64/i32 slot
                 * (e.g. 24-byte struct copy `str x14, [sp]` followed by `ldr w, [sp+4]`
                 * or `ldrb w, [sp+16]`!). */
                if (sub_slot < 0 && idx == ZEUS_IR_NONE && slots[k].idx == ZEUS_IR_NONE &&
                    slots[k].base == base &&
                    (slots[k].ty == IR_I64 || slots[k].ty == IR_I32) &&
                    (ty == IR_I8 || ty == IR_I16 || ty == IR_I32) &&
                    lbytes < slots[k].bytes &&
                    slots[k].off <= off && off + lbytes <= slots[k].off + slots[k].bytes) {
                    sub_slot = (int)k;
                }
            }
            if (hit != ZEUS_IR_NONE) {
                ctx->rep[cur] = hit;
                zeus_ir_unlink_inst(fn, cur);
                ctx->changed = true;
            } else if (sub_slot >= 0) {
                uint32_t sv = slots[sub_slot].val;
                if (ctx->changed && sv < ctx->rep_cap && ctx->rep[sv] != ZEUS_IR_NONE) {
                    sv = resolve_rep(ctx->rep, sv);
                }
                uint32_t sh_bits = (uint32_t)(off - slots[sub_slot].off) * 8u;
                ZeusIrType sty = slots[sub_slot].ty;
                uint32_t src_v = sv;
                if (sh_bits > 0u) {
                    ZeusIrInst *sc = zeus_ir_alloc_inst(fn, IR_CONST_I, sty);
                    sc->imm_u64 = sh_bits;
                    uint32_t sc_id = sc->id;
                    zeus_ir_insert_before(fn, cur, sc_id);

                    ZeusIrInst *sh = zeus_ir_alloc_inst(fn, IR_LSHR, sty);
                    sh->a = sv;
                    sh->b = sc_id;
                    src_v = sh->id;
                    zeus_ir_insert_before(fn, cur, src_v);
                    load_elim_ensure_rep(ctx, fn->inst_count + 4u);
                }
                /* Mutate IR_LOAD in-place into IR_TRUNC of extracted word so cur's ID stays valid
                 * and the wider store remains eligible for DSE if never otherwise observed! */
                ZeusIrInst *mut = &fn->insts[cur];
                mut->op = IR_TRUNC;
                mut->a = src_v;
                mut->b = ZEUS_IR_NONE;
                mut->c = ZEUS_IR_NONE;
                mut->is_volatile = false;
                ctx->changed = true;
            } else {
                /* Any pending store that may alias this load is now observed (not dead) */
                for (uint32_t k = 0u; k < slot_cnt; k++) {
                    if (slots[k].store_inst != ZEUS_IR_NONE &&
                        !load_elim_slots_disjoint(ctx->aa, fn, &slots[k], base, off, idx, ext,
                                                  scale, idx_off, lbytes)) {
                        slots[k].store_inst = ZEUS_IR_NONE;
                    }
                }
                if (slot_cnt == 32u) {
                    memmove(&slots[0], &slots[1], sizeof(LoadMemSlot) * 31u);
                    slot_cnt = 31u;
                }
                slots[slot_cnt].ptr = ptr;
                slots[slot_cnt].base = base;
                slots[slot_cnt].off = off;
                slots[slot_cnt].idx = idx;
                slots[slot_cnt].idx_ext = ext;
                slots[slot_cnt].idx_scale = scale;
                slots[slot_cnt].idx_off = idx_off;
                slots[slot_cnt].bytes = lbytes;
                slots[slot_cnt].ty = ty;
                slots[slot_cnt].val = cur;
                slots[slot_cnt].store_inst = ZEUS_IR_NONE;
                slot_cnt++;
            }
        } else if (ins->op == IR_STORE) {
            if (ins->is_volatile) {
                /* Volatile store: never eliminate, never forward, and invalidate cached slots */
                slot_cnt = 0u;
                cur = next;
                continue;
            }
            uint32_t ptr = ins->a;
            uint32_t val = ins->b;
            ZeusIrType vty = fn->insts[val].type;
            int64_t vbytes = (int64_t)(zeus_ir_type_bits(vty, ctx->target) / 8u);
            if (vbytes <= 0) { vbytes = 1; }
            uint32_t base = ptr, idx = ZEUS_IR_NONE, scale = 0u;
            uint8_t ext = 0u;
            int64_t off = 0, idx_off = 0;
            load_elim_decompose_ptr(fn, ptr, &base, &off, &idx, &ext, &scale, &idx_off);
            uint32_t w = 0u;
            for (uint32_t k = 0u; k < slot_cnt; k++) {
                if (slots[k].store_inst != ZEUS_IR_NONE &&
                    load_elim_slots_same(&slots[k], ptr, base, off, idx, ext, scale, idx_off) &&
                    slots[k].bytes == vbytes) {
                    /* Exact overwrite of an unobserved non-volatile store in the same block -> DSE! */
                    zeus_ir_unlink_inst(fn, slots[k].store_inst);
                    ctx->changed = true;
                    continue;
                }
                if (!load_elim_slots_same(&slots[k], ptr, base, off, idx, ext, scale, idx_off) &&
                    load_elim_slots_disjoint(ctx->aa, fn, &slots[k], base, off, idx, ext,
                                             scale, idx_off, vbytes)) {
                    slots[w++] = slots[k];
                }
            }
            slot_cnt = w;
            if (slot_cnt == 32u) {
                memmove(&slots[0], &slots[1], sizeof(LoadMemSlot) * 31u);
                slot_cnt = 31u;
            }
            slots[slot_cnt].ptr = ptr;
            slots[slot_cnt].base = base;
            slots[slot_cnt].off = off;
            slots[slot_cnt].idx = idx;
            slots[slot_cnt].idx_ext = ext;
            slots[slot_cnt].idx_scale = scale;
            slots[slot_cnt].idx_off = idx_off;
            slots[slot_cnt].bytes = vbytes;
            slots[slot_cnt].ty = vty;
            slots[slot_cnt].val = val;
            slots[slot_cnt].store_inst = ins->is_volatile ? ZEUS_IR_NONE : cur;
            slot_cnt++;
        } else if (ins->op == IR_VLOAD) {
            /* Vector load may observe any pending scalar store in this block */
            for (uint32_t k = 0u; k < slot_cnt; k++) {
                slots[k].store_inst = ZEUS_IR_NONE;
            }
        } else if (ins->op == IR_VSTORE || ins->op == IR_CALL || zeus_ir_op_is_atomic(ins->op) ||
                   ins->op == IR_DYN_ALLOCA || ins->op == IR_VA_START || ins->op == IR_VA_ARG) {
            slot_cnt = 0u;
        }
        cur = next;
    }

    for (uint32_t ch = ctx->cfg->dom_child[b]; ch != ZEUS_IR_NONE;
         ch = ctx->cfg->dom_sibling[ch]) {
        if (depth < 64u) {
            load_elim_walk(ctx, ch, slots, slot_cnt, depth + 1u);
        } else {
            load_elim_walk(ctx, ch, NULL, 0u, depth + 1u);
        }
    }
}

bool zeus_opt_pass_load_elim(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar,
                           const CfgInfo *cfg_in) {
    if (fn->block_count == 0u || fn->inst_count == 0u) { return false; }

    /* Fast pre-scan: require at least one non-volatile IR_LOAD or two IR_STOREs */
    uint32_t load_cnt = 0u, store_cnt = 0u;
    uint8_t *bb_writes = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, fn->block_count);
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint8_t w = 0u;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_LOAD) {
                if (ins->is_volatile) { w = 1u; }
                else { load_cnt++; }
            } else if (ins->op == IR_STORE) {
                w = 1u;
                store_cnt++;
            } else if (ins->op == IR_VSTORE || ins->op == IR_CALL ||
                       zeus_ir_op_is_atomic(ins->op) || ins->op == IR_DYN_ALLOCA ||
                       ins->op == IR_VA_START || ins->op == IR_VA_ARG) {
                w = 1u;
            }
        }
        bb_writes[b] = w;
    }
    if (load_cnt + store_cnt < 2u || (load_cnt == 0u && store_cnt < 2u)) { return false; }

    CfgInfo cfg_local;
    const CfgInfo *cfgp = cfg_in;
    if (cfgp == NULL) {
        zeus_opt_cfg_build(fn, ar, &cfg_local);
        cfgp = &cfg_local;
    }

    uint32_t rep_cap = fn->inst_count + 64u;
    uint32_t *rep = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, rep_cap);
    memset(rep, 0xff, sizeof(uint32_t) * rep_cap);
    uint32_t *vis_gen = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, fn->block_count);

    ZeusOptAliasInfo aa;
    zeus_opt_alias_build(fn, ar, cfgp, &aa);

    LoadElimCtx ctx;
    ctx.fn = fn;
    ctx.target = target;
    ctx.cfg = cfgp;
    ctx.aa = &aa;
    ctx.ar = ar;
    ctx.rep = rep;
    ctx.rep_cap = rep_cap;
    ctx.bb_writes_mem = bb_writes;
    ctx.vis_gen = vis_gen;
    ctx.gen = 0u;
    ctx.changed = false;

    if (cfgp->rpo_count > 0u) {
        load_elim_walk(&ctx, 0u, NULL, 0u, 0u);
    }
    if (ctx.changed && fn->block_count > 1u) {
        if (cfgp->rpo_count < fn->block_count) {
            zeus_opt_apply_replacements(fn, ctx.rep);
        } else {
            /* All blocks reachable: dominator-preorder walk already rewrote all non-PHI uses! */
            for (uint32_t b = 1u; b < fn->block_count; b++) {
                for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                     cur = fn->insts[cur].next_inst) {
                    ZeusIrInst *ins = &fn->insts[cur];
                    if (ins->op != IR_PHI) { break; }
                    zeus_opt_rewrite_inst_operands(fn, ins, ctx.rep);
                }
            }
        }
    }
    return ctx.changed;
}

/* =========================================================================
 * Pass 5f: Non-Escaping Local Alloca Dead-Store Elimination (Local DSE, -O2)
 * Eliminates stores to non-escaping local allocas that are never read anywhere
 * in the function, plus trailing stores to non-escaping allocas before IR_RET.
 * ========================================================================= */

bool zeus_opt_pass_local_dse(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *cfg_in) {
    if (fn->block_count == 0u || fn->inst_count == 0u || fn->inst_count > 4096u) { return false; }

    uint32_t alloca_cnt = 0u;
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_ALLOCA && !ins->is_volatile) {
            alloca_cnt++;
        }
    }
    if (alloca_cnt == 0u) { return false; }

    CfgInfo cfg_local;
    const CfgInfo *cfgp = cfg_in;
    if (cfgp == NULL) {
        zeus_opt_cfg_build(fn, ar, &cfg_local);
        cfgp = &cfg_local;
    }

    uint32_t ninst = fn->inst_count;
    int32_t *val_alloca = ZEUS_ARENA_ALLOC_ARRAY(ar, int32_t, ninst);
    for (uint32_t i = 0u; i < ninst; i++) { val_alloca[i] = -1; }

    uint32_t ai_idx = 0u;
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_ALLOCA && !ins->is_volatile) {
            val_alloca[cur] = (int32_t)ai_idx++;
        }
    }

    uint8_t *escaped = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, alloca_cnt);
    uint8_t *was_read = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, alloca_cnt);
    uint8_t *has_store = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, alloca_cnt);
    bool any_store = false;

    /* Single RPO pass propagates alloca provenance and detects reads/escapes. */
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_ALLOCA || op == IR_CONST_I || op == IR_CONST_F ||
                op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR || op == IR_TLS_ADDR || op == IR_BLOCK_ADDR ||
                op == IR_FRAME_ADDR || op == IR_SRET_PTR || op == IR_JMP || op == IR_UNREACHABLE || op == IR_TRAP || op == IR_NOP) {
                continue;
            }
            if (op == IR_PTRTOINT || op == IR_INTTOPTR || op == IR_COPY) {
                if (ins->a < ninst && val_alloca[ins->a] >= 0) {
                    val_alloca[cur] = val_alloca[ins->a];
                }
                continue;
            }
            if (op == IR_ADD || op == IR_SUB) {
                int32_t ca = (ins->a < ninst) ? val_alloca[ins->a] : -1;
                int32_t cb = (ins->b < ninst) ? val_alloca[ins->b] : -1;
                if (ca >= 0 && cb < 0) {
                    val_alloca[cur] = ca;
                } else if (op == IR_ADD && cb >= 0 && ca < 0) {
                    val_alloca[cur] = cb;
                } else {
                    if (ca >= 0) { escaped[ca] = 1u; }
                    if (cb >= 0) { escaped[cb] = 1u; }
                }
                continue;
            }
            if (op == IR_LOAD) {
                if (ins->a < ninst && val_alloca[ins->a] >= 0) {
                    int32_t c = val_alloca[ins->a];
                    was_read[c] = 1u;
                    if (ins->is_volatile) { escaped[c] = 1u; }
                }
                continue;
            }
            if (op == IR_VLOAD) {
                if (ins->a < ninst && val_alloca[ins->a] >= 0) {
                    int32_t c = val_alloca[ins->a];
                    was_read[c] = 1u;
                    escaped[c] = 1u;
                }
                continue;
            }
            if (op == IR_STORE) {
                if (ins->b < ninst && val_alloca[ins->b] >= 0) {
                    escaped[val_alloca[ins->b]] = 1u;
                }
                if (ins->a < ninst && val_alloca[ins->a] >= 0) {
                    int32_t c = val_alloca[ins->a];
                    if (ins->is_volatile) {
                        escaped[c] = 1u;
                    } else {
                        has_store[c] = 1u;
                        any_store = true;
                    }
                }
                continue;
            }
            if (op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                    if (v < ninst && val_alloca[v] >= 0) { escaped[val_alloca[v]] = 1u; }
                }
                continue;
            }
            if (op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < ninst && val_alloca[ins->a] >= 0) {
                    escaped[val_alloca[ins->a]] = 1u;
                }
                if (ins->call_ret_ptr < ninst && val_alloca[ins->call_ret_ptr] >= 0) {
                    escaped[val_alloca[ins->call_ret_ptr]] = 1u;
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k];
                    if (v < ninst && val_alloca[v] >= 0) { escaped[val_alloca[v]] = 1u; }
                }
                continue;
            }
            if (op == IR_ICMP) {
                /* Safe C bounds / pointer comparisons do not escape local allocas. */
                continue;
            }
            if (op == IR_ARG) {
                if (ins->imm_u64 < fn->param_count &&
                    fn->param_abis[ins->imm_u64].kind != ABI_SCALAR &&
                    ins->a < ninst && val_alloca[ins->a] >= 0) {
                    escaped[val_alloca[ins->a]] = 1u;
                }
                continue;
            }
            if (op == IR_BR || op == IR_SWITCH || op == IR_INDIRECT_BR || op == IR_RET) {
                if (ins->a < ninst && val_alloca[ins->a] >= 0) {
                    escaped[val_alloca[ins->a]] = 1u;
                }
                continue;
            }
            if (ins->a < ninst && val_alloca[ins->a] >= 0) { escaped[val_alloca[ins->a]] = 1u; }
            if (ins->b < ninst && val_alloca[ins->b] >= 0) { escaped[val_alloca[ins->b]] = 1u; }
            if (ins->c < ninst && val_alloca[ins->c] >= 0) { escaped[val_alloca[ins->c]] = 1u; }
        }
    }

    /* Re-scan all PHIs after RPO so loop-backedge derived pointers are marked escaped */
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_PHI) { break; }
            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                if (v < ninst && val_alloca[v] >= 0) {
                    escaped[val_alloca[v]] = 1u;
                }
            }
        }
    }

    if (!any_store) { return false; }

    bool any_unread = false;
    bool any_nonescaping = false;
    for (uint32_t i = 0u; i < alloca_cnt; i++) {
        if (has_store[i] && !escaped[i]) {
            any_nonescaping = true;
            if (!was_read[i]) { any_unread = true; }
        }
    }
    if (!any_nonescaping) { return false; }

    bool changed = false;

    /* 1. Kill every store to a non-escaping alloca that is never loaded anywhere. */
    if (any_unread) {
        for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
            uint32_t b = cfgp->rpo[ri];
            uint32_t cur = fn->blocks[b].first_inst;
            while (cur != ZEUS_IR_NONE) {
                uint32_t next = fn->insts[cur].next_inst;
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op == IR_STORE && !ins->is_volatile &&
                    ins->a < ninst && val_alloca[ins->a] >= 0) {
                    int32_t c = val_alloca[ins->a];
                    if (!escaped[c] && !was_read[c]) {
                        zeus_ir_unlink_inst(fn, cur);
                        changed = true;
                    }
                }
                cur = next;
            }
        }
    }

    /* 2. In any block ending with IR_RET, kill trailing stores to non-escaping allocas
     *    that have no subsequent load from the same alloca before the return. */
    uint8_t *seen_ld = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, alloca_cnt);
    for (uint32_t ri = 0u; ri < cfgp->rpo_count; ri++) {
        uint32_t b = cfgp->rpo[ri];
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE || fn->insts[last].op != IR_RET) { continue; }
        memset(seen_ld, 0, alloca_cnt);
        uint32_t cur = fn->insts[last].prev_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t prev = fn->insts[cur].prev_inst;
            const ZeusIrInst *ins = &fn->insts[cur];
            if ((ins->op == IR_LOAD || ins->op == IR_VLOAD) &&
                ins->a < ninst && val_alloca[ins->a] >= 0) {
                seen_ld[val_alloca[ins->a]] = 1u;
            } else if (ins->op == IR_STORE && !ins->is_volatile &&
                       ins->a < ninst && val_alloca[ins->a] >= 0) {
                int32_t c = val_alloca[ins->a];
                if (!escaped[c] && !seen_ld[c]) {
                    zeus_ir_unlink_inst(fn, cur);
                    changed = true;
                }
            }
            cur = prev;
        }
    }

    return changed;
}

/* =========================================================================
 * Pass 6: Dead Code Elimination (Worklist Mark & Sweep)
 * ========================================================================= */

static bool is_side_effecting(ZeusIrOp op) {
    switch (op) {
        case IR_STORE:
        case IR_VSTORE:
        case IR_CALL:
        case IR_CAS:
        case IR_ATOMIC_LOAD:
        case IR_ATOMIC_STORE:
        case IR_ATOMIC_RMW:
        case IR_ATOMIC_LOAD16:
        case IR_ATOMIC_STORE16:
        case IR_ATOMIC_CAS16:
        case IR_FENCE:
        case IR_CPUID:
        case IR_GS_LOAD:
        case IR_DYN_ALLOCA:
        case IR_VA_START:
        case IR_VA_ARG:
        case IR_JMP:
        case IR_BR:
        case IR_SWITCH:
        case IR_INDIRECT_BR:
        case IR_RET:
        case IR_UNREACHABLE:
        case IR_TRAP:
        case IR_ARG:
            return true;
        default:
            return false;
    }
}

static void dce_mark(uint8_t *live, uint32_t *wl, uint32_t *wl_len, uint32_t v, uint32_t ninst) {
    if (v < ninst && (live[v] & 1u) == 0u) {
        live[v] |= 1u;
        wl[(*wl_len)++] = v;
    }
}

bool zeus_opt_pass_dce(ZeusIrFunc *fn, ZeusArena *ar) {
    uint32_t ninst = fn->inst_count;
    if (ninst == 0u) { return false; }

    /* live[id] bit 0 = live, bit 1 = visited by reverse sweep */
    uint8_t *live = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst);
    uint32_t *wl = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, ninst);
    uint32_t wl_len = 0u;
    uint32_t total_insts = 0u;
    uint32_t live_cnt = 0u;

    /* Single reverse linear pass marks ~98% of live DAG instructions without worklist
     * push/pop overhead; only already-visited defs (bit 1 set) enter the worklist! */
#define DCE_MARK_REV(v_expr) do { \
    uint32_t _v = (v_expr); \
    if (_v < ninst && (live[_v] & 1u) == 0u) { \
        live[_v] |= 1u; \
        live_cnt++; \
        if ((live[_v] & 2u) != 0u) { \
            wl[wl_len++] = _v; \
        } \
    } \
} while (0)

    for (uint32_t bi = fn->block_count; bi > 0u; bi--) {
        uint32_t b = bi - 1u;
        for (uint32_t cur = fn->blocks[b].last_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].prev_inst) {
            total_insts++;
            live[cur] |= 2u;
            const ZeusIrInst *ins = &fn->insts[cur];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if ((live[cur] & 1u) == 0u) {
                if (is_side_effecting(op) || (op == IR_LOAD && ins->is_volatile)) {
                    live[cur] |= 1u;
                    live_cnt++;
                } else {
                    continue;
                }
            }
            if (op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    DCE_MARK_REV(fn->arg_pool[ins->arg_start + k + 1u]);
                }
            } else if (op == IR_CALL) {
                if (ins->sym.ptr == NULL) { DCE_MARK_REV(ins->a); }
                if (ins->call_ret_ptr != ZEUS_IR_NONE) { DCE_MARK_REV(ins->call_ret_ptr); }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    DCE_MARK_REV(fn->arg_pool[ins->arg_start + k]);
                }
            } else if (op == IR_ARG) {
                uint32_t pidx = (uint32_t)ins->imm_u64;
                if (pidx < fn->param_count && fn->param_abis[pidx].kind != ABI_SCALAR) {
                    DCE_MARK_REV(ins->a);
                }
            } else if (op == IR_BR || op == IR_SWITCH || op == IR_INDIRECT_BR || op == IR_RET) {
                DCE_MARK_REV(ins->a);
            } else if (op != IR_JMP && op != IR_ALLOCA && op != IR_CONST_I &&
                       op != IR_CONST_F && op != IR_SYM_ADDR &&
                       op != IR_GLOBAL_ADDR && op != IR_TLS_ADDR && op != IR_BLOCK_ADDR) {
                DCE_MARK_REV(ins->a);
                DCE_MARK_REV(ins->b);
                DCE_MARK_REV(ins->c);
            }
        }
    }
#undef DCE_MARK_REV

    while (wl_len > 0u) {
        uint32_t id = wl[--wl_len];
        const ZeusIrInst *ins = &fn->insts[id];
        uint32_t prev_wl = wl_len;
        if (ins->op == IR_PHI) {
            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                dce_mark(live, wl, &wl_len, fn->arg_pool[ins->arg_start + k + 1u], ninst);
            }
        } else if (ins->op == IR_CALL) {
            if (ins->sym.ptr == NULL) { dce_mark(live, wl, &wl_len, ins->a, ninst); }
            if (ins->call_ret_ptr != ZEUS_IR_NONE) { dce_mark(live, wl, &wl_len, ins->call_ret_ptr, ninst); }
            for (uint32_t k = 0u; k < ins->arg_count; k++) {
                dce_mark(live, wl, &wl_len, fn->arg_pool[ins->arg_start + k], ninst);
            }
        } else if (ins->op == IR_ARG) {
            uint32_t pidx = (uint32_t)ins->imm_u64;
            if (pidx < fn->param_count && fn->param_abis[pidx].kind != ABI_SCALAR) {
                dce_mark(live, wl, &wl_len, ins->a, ninst);
            }
        } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR) {
            dce_mark(live, wl, &wl_len, ins->a, ninst);
        } else if (ins->op == IR_RET) {
            dce_mark(live, wl, &wl_len, ins->a, ninst);
        } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_CONST_I &&
                   ins->op != IR_CONST_F && ins->op != IR_SYM_ADDR &&
                   ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
            dce_mark(live, wl, &wl_len, ins->a, ninst);
            dce_mark(live, wl, &wl_len, ins->b, ninst);
            dce_mark(live, wl, &wl_len, ins->c, ninst);
        }
        live_cnt += (wl_len - prev_wl);
    }

    if (live_cnt >= total_insts) { return false; }

    bool changed = false;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t cur = fn->blocks[b].first_inst;
        while (cur != ZEUS_IR_NONE) {
            uint32_t next = fn->insts[cur].next_inst;
            if ((live[cur] & 1u) == 0u) {
                zeus_ir_unlink_inst(fn, cur);
                changed = true;
            }
            cur = next;
        }
    }

    return changed;
}

