#include "opt/opt_internal.h"

/* =========================================================================
 * Pre-Regalloc SSA Live-Range Splitting Pass (-O2, Native Targets)
 *
 * Inserts split-barrier IR_COPY instructions (ins->cmp = 1u) that regalloc.c
 * respects during coalescing, eliminating whole-function call-poisoned spills
 * in call-free inner loops and around cold-call diamonds:
 *
 *   Pattern 1 (Loop-Preheader Split):
 *     A value v defined outside a call-free natural loop L crosses a real call
 *     somewhere outside L (e.g. wlen_re = cos(ang) across sin(ang) before the
 *     call-free butterfly loop in fft_radix2). Inserting `v_L = copy.split v`
 *     in L's unique preheader lets v_L stay in a caller-saved register inside L
 *     with zero inner-loop stack reloads.
 *
 *   Pattern 2 (Cold-Call Diamond Split):
 *     Inside a loop, an `if (cond) { cold_call(); }` diamond (split_bb ->
 *     cold_bb -> join_bb, split_bb -> join_bb) forces hot loop-carried values
 *     to cross the call. Splitting around cold_bb (copy before call, copy
 *     after call, join PHI in join_bb) lets the hot path keep the value in a
 *     caller-saved register with zero hot-path overhead while isolating the
 *     spill/reload strictly inside cold_bb.
 * ========================================================================= */

static bool split_is_inline_math(const ZeusIrInst *ins, const ZeusTarget *target) {
    if (ins->op != IR_CALL || ins->sym.ptr == NULL || ins->arg_count != 1u ||
        ins->call == NULL || ins->call->is_variadic ||
        ins->call->ret_abi.kind != ABI_SCALAR) {
        return false;
    }
    const char *s = ins->sym.ptr;
    if (ins->type == IR_F64) {
        if (strcmp(s, "fabs") == 0) { return true; }
        if (target != NULL && target->os == ZEUS_OS_DARWIN && strcmp(s, "sqrt") == 0) { return true; }
    } else if (ins->type == IR_F32) {
        if (strcmp(s, "fabsf") == 0) { return true; }
        if (target != NULL && target->os == ZEUS_OS_DARWIN && strcmp(s, "sqrtf") == 0) { return true; }
    } else if (ins->type == IR_I32 || ins->type == IR_I64) {
        if (strcmp(s, "abs") == 0 || strcmp(s, "labs") == 0 || strcmp(s, "llabs") == 0) {
            return true;
        }
    }
    return false;
}

static bool split_is_real_call(const ZeusIrInst *ins, const ZeusTarget *target) {
    if (ins->op == IR_TLS_ADDR) { return true; }
    if (ins->op != IR_CALL) { return false; }
    return !split_is_inline_math(ins, target);
}

static bool split_val_eligible(const ZeusIrFunc *fn, uint32_t v, const ZeusTarget *target) {
    if (v >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[v];
    if (ins->block_id == ZEUS_IR_NONE || ins->type == IR_VOID) { return false; }
    if (zeus_ir_type_is_vec((ZeusIrType)ins->type)) { return false; }
    switch ((ZeusIrOp)ins->op) {
        case IR_NOP:
        case IR_ALLOCA:
        case IR_SYM_ADDR:
        case IR_GLOBAL_ADDR:
        case IR_BLOCK_ADDR:
            return false;
        case IR_COPY:
            if (ins->cmp != 0u) { return false; }
            break;
        case IR_CONST_I: {
            int64_t sv = (int64_t)ins->imm_u64;
            if (target->arch == ZEUS_ARCH_X86_64) {
                if (ins->imm_u64 <= UINT32_MAX || (sv >= INT32_MIN && sv <= INT32_MAX)) {
                    return false;
                }
            } else {
                if (sv >= -2048 && sv <= 2047) { return false; }
            }
            break;
        }
        case IR_CONST_F:
            /* On x86_64, FP constants live in XMM regs (0 callee-saved on SysV!) so
             * splitting a call-poisoned FP constant (like -1.0 in fft_radix2) eliminates
             * stack reloads inside call-free inner loops! */
            if (target->arch != ZEUS_ARCH_X86_64) { return false; }
            break;
        case IR_PTRTOINT:
        case IR_INTTOPTR:
            /* Skip identity casts on allocas / rematerializable constants */
            if (ins->a < fn->inst_count) {
                ZeusIrOp sop = (ZeusIrOp)fn->insts[ins->a].op;
                if (sop == IR_ALLOCA || sop == IR_CONST_I) { return false; }
            }
            break;
        default:
            break;
    }
    return true;
}

static void split_collect_uses(const ZeusIrFunc *fn, uint32_t id, uint32_t out_ops[3],
                               uint32_t *out_n) {
    const ZeusIrInst *ins = &fn->insts[id];
    uint32_t n = 0u;
    ZeusIrOp op = (ZeusIrOp)ins->op;
    if (op == IR_NOP || op == IR_PHI || op == IR_ALLOCA || op == IR_JMP ||
        op == IR_CONST_I || op == IR_CONST_F || op == IR_SYM_ADDR ||
        op == IR_GLOBAL_ADDR || op == IR_TLS_ADDR || op == IR_BLOCK_ADDR ||
        op == IR_ARG || op == IR_UNREACHABLE || op == IR_TRAP || op == IR_FENCE) {
        *out_n = 0u;
        return;
    }
    if (op == IR_CALL) {
        if (ins->sym.ptr == NULL && ins->a < fn->inst_count) { out_ops[n++] = ins->a; }
        if (ins->call_ret_ptr < fn->inst_count) { out_ops[n++] = ins->call_ret_ptr; }
        *out_n = n;
        return;
    }
    if (op == IR_BR || op == IR_SWITCH || op == IR_INDIRECT_BR || op == IR_RET) {
        if (ins->a < fn->inst_count) { out_ops[n++] = ins->a; }
        *out_n = n;
        return;
    }
    if (ins->a < fn->inst_count) { out_ops[n++] = ins->a; }
    if (ins->b < fn->inst_count) { out_ops[n++] = ins->b; }
    if ((op == IR_SELECT || op == IR_VSELECT || op == IR_CAS || op == IR_ATOMIC_CAS16 ||
         op == IR_CPUID || op == IR_VSHA256 || op == IR_VNEON) && ins->c < fn->inst_count) {
        out_ops[n++] = ins->c;
    }
    *out_n = n;
}

static void split_rewrite_inst_uses(ZeusIrFunc *fn, uint32_t id, uint32_t old_v, uint32_t new_v) {
    ZeusIrInst *ins = &fn->insts[id];
    ZeusIrOp op = (ZeusIrOp)ins->op;
    if (op == IR_NOP || op == IR_PHI || op == IR_ALLOCA || op == IR_JMP ||
        op == IR_CONST_I || op == IR_CONST_F || op == IR_SYM_ADDR ||
        op == IR_GLOBAL_ADDR || op == IR_TLS_ADDR || op == IR_BLOCK_ADDR ||
        op == IR_ARG || op == IR_UNREACHABLE || op == IR_TRAP || op == IR_FENCE) {
        return;
    }
    if (op == IR_CALL) {
        if (ins->sym.ptr == NULL && ins->a == old_v) { ins->a = new_v; }
        if (ins->call_ret_ptr == old_v) { ins->call_ret_ptr = new_v; }
        for (uint32_t k = 0u; k < ins->arg_count; k++) {
            if (fn->arg_pool[ins->arg_start + k] == old_v) {
                fn->arg_pool[ins->arg_start + k] = new_v;
            }
        }
        return;
    }
    if (op == IR_BR || op == IR_SWITCH || op == IR_INDIRECT_BR || op == IR_RET) {
        if (ins->a == old_v) { ins->a = new_v; }
        return;
    }
    if (ins->a == old_v) { ins->a = new_v; }
    if (ins->b == old_v) { ins->b = new_v; }
    if ((op == IR_SELECT || op == IR_VSELECT || op == IR_CAS || op == IR_ATOMIC_CAS16 ||
         op == IR_CPUID || op == IR_VSHA256 || op == IR_VNEON) && ins->c == old_v) {
        ins->c = new_v;
    }
}

typedef struct SplitLoopInfo {
    uint32_t hdr;
    uint32_t pre;
    uint32_t size;
    uint8_t *in_loop;
    bool has_call;
} SplitLoopInfo;

static void split_get_succs(const ZeusIrFunc *fn, uint32_t b, uint32_t *out_s, uint32_t *out_cnt) {
    *out_cnt = 0u;
    uint32_t last = fn->blocks[b].last_inst;
    if (last == ZEUS_IR_NONE) { return; }
    const ZeusIrInst *ti = &fn->insts[last];
    if (ti->op == IR_JMP) {
        if (ti->a < fn->block_count) { out_s[(*out_cnt)++] = ti->a; }
    } else if (ti->op == IR_BR) {
        if (ti->b < fn->block_count) { out_s[(*out_cnt)++] = ti->b; }
        if (ti->c < fn->block_count && ti->c != ti->b) { out_s[(*out_cnt)++] = ti->c; }
    }
}

bool zeus_opt_pass_live_range_split(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar) {
    if (fn == NULL || target == NULL || !fn->is_defined) { return false; }
    if (target->arch != ZEUS_ARCH_X86_64 && target->arch != ZEUS_ARCH_ARM64 &&
        target->arch != ZEUS_ARCH_RISCV64) {
        return false;
    }
    uint32_t nb = fn->block_count;
    uint32_t orig_ninst = fn->inst_count;
    if (nb < 3u || nb > 4096u || orig_ninst == 0u || orig_ninst > 16384u) {
        return false;
    }

    /* Quick scan: does this function contain any real calls at all? */
    uint8_t *bb_has_call = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint32_t *bb_first_call = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t *bb_last_call = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t total_calls = 0u;
    for (uint32_t b = 0u; b < nb; b++) {
        bb_first_call[b] = ZEUS_IR_NONE;
        bb_last_call[b] = ZEUS_IR_NONE;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (split_is_real_call(&fn->insts[cur], target)) {
                bb_has_call[b] = 1u;
                if (bb_first_call[b] == ZEUS_IR_NONE) { bb_first_call[b] = cur; }
                bb_last_call[b] = cur;
                total_calls++;
            }
        }
    }
    if (total_calls == 0u) { return false; }

    CfgInfo cfg;
    zeus_opt_cfg_build(fn, ar, &cfg);

    /* 1. Discover natural loops via dominator backedges */
    uint8_t *is_hdr = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
    uint32_t hdr_cnt = 0u;
    for (uint32_t b = 0u; b < nb; b++) {
        if (cfg.rpo_pos[b] == ZEUS_IR_NONE) { continue; }
        uint32_t ps = cfg.pred_off[b], pe = cfg.pred_off[b + 1u];
        for (uint32_t pi = ps; pi < pe; pi++) {
            uint32_t pred = cfg.pred_data[pi];
            if (cfg_dominates(&cfg, b, pred)) {
                is_hdr[b] = 1u;
                hdr_cnt++;
                break;
            }
        }
    }
    if (hdr_cnt == 0u) { return false; }

    SplitLoopInfo *loops = ZEUS_ARENA_NEW_ARRAY(ar, SplitLoopInfo, hdr_cnt);
    uint32_t *bb_depth = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    uint32_t *bfs_q = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nb);
    uint32_t lcnt = 0u;
    for (uint32_t h = 0u; h < nb; h++) {
        if (!is_hdr[h]) { continue; }
        uint8_t *in_l = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, nb);
        in_l[h] = 1u;
        uint32_t qh = 0u, qt = 0u;
        uint32_t ps = cfg.pred_off[h], pe = cfg.pred_off[h + 1u];
        for (uint32_t pi = ps; pi < pe; pi++) {
            uint32_t pred = cfg.pred_data[pi];
            if (cfg_dominates(&cfg, h, pred) && !in_l[pred]) {
                in_l[pred] = 1u;
                bfs_q[qt++] = pred;
            }
        }
        while (qh < qt) {
            uint32_t x = bfs_q[qh++];
            uint32_t xps = cfg.pred_off[x], xpe = cfg.pred_off[x + 1u];
            for (uint32_t pi = xps; pi < xpe; pi++) {
                uint32_t p = cfg.pred_data[pi];
                if (cfg.rpo_pos[p] != ZEUS_IR_NONE && !in_l[p]) {
                    in_l[p] = 1u;
                    bfs_q[qt++] = p;
                }
            }
        }
        uint32_t lsz = 0u;
        bool lcall = false;
        for (uint32_t b = 0u; b < nb; b++) {
            if (in_l[b]) {
                lsz++;
                bb_depth[b]++;
                if (bb_has_call[b]) { lcall = true; }
            }
        }
        /* Find unique outside preheader ending in IR_JMP h */
        uint32_t pre = ZEUS_IR_NONE;
        uint32_t out_preds = 0u;
        for (uint32_t pi = ps; pi < pe; pi++) {
            uint32_t pred = cfg.pred_data[pi];
            if (!in_l[pred]) {
                out_preds++;
                pre = pred;
            }
        }
        if (out_preds != 1u || pre == ZEUS_IR_NONE ||
            fn->blocks[pre].last_inst == ZEUS_IR_NONE ||
            fn->insts[fn->blocks[pre].last_inst].op != IR_JMP ||
            fn->insts[fn->blocks[pre].last_inst].a != h) {
            pre = ZEUS_IR_NONE;
        }
        loops[lcnt].hdr = h;
        loops[lcnt].pre = pre;
        loops[lcnt].size = lsz;
        loops[lcnt].in_loop = in_l;
        loops[lcnt].has_call = lcall;
        lcnt++;
    }

    /* 2. Exact cross-block liveness & call-crossing analysis for eligible scalar values */
    uint32_t *val_to_g = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, orig_ninst);
    uint32_t *g_to_val = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, orig_ninst);
    for (uint32_t i = 0u; i < orig_ninst; i++) { val_to_g[i] = ZEUS_IR_NONE; }
    uint32_t g_cnt = 0u;

    for (uint32_t b = 0u; b < nb; b++) {
        if (cfg.rpo_pos[b] == ZEUS_IR_NONE) { continue; }
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                    if (pv < orig_ninst && val_to_g[pv] == ZEUS_IR_NONE &&
                        split_val_eligible(fn, pv, target)) {
                        val_to_g[pv] = g_cnt;
                        g_to_val[g_cnt++] = pv;
                    }
                }
                continue;
            }
            uint32_t ops[3], on = 0u;
            split_collect_uses(fn, cur, ops, &on);
            for (uint32_t oi = 0u; oi < on; oi++) {
                uint32_t u = ops[oi];
                if (u < orig_ninst && fn->insts[u].block_id != b &&
                    val_to_g[u] == ZEUS_IR_NONE && split_val_eligible(fn, u, target)) {
                    val_to_g[u] = g_cnt;
                    g_to_val[g_cnt++] = u;
                }
            }
            if (ins->op == IR_CALL) {
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t u = fn->arg_pool[ins->arg_start + k];
                    if (u < orig_ninst && fn->insts[u].block_id != b &&
                        val_to_g[u] == ZEUS_IR_NONE && split_val_eligible(fn, u, target)) {
                        val_to_g[u] = g_cnt;
                        g_to_val[g_cnt++] = u;
                    }
                }
            }
        }
    }
    if (g_cnt == 0u || g_cnt > 2048u) { return false; }

    uint32_t words = (g_cnt + 63u) >> 6;
    uint64_t *live_in = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, (size_t)nb * words);
    uint64_t *live_out = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, (size_t)nb * words);
    uint64_t *ue_use = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, (size_t)nb * words);
    uint64_t *b_def = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, (size_t)nb * words);
    uint64_t *after_call_use = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, (size_t)nb * words);
    uint8_t *val_crosses_call = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, orig_ninst);

    for (uint32_t b = 0u; b < nb; b++) {
        if (cfg.rpo_pos[b] == ZEUS_IR_NONE) { continue; }
        uint64_t *du = &ue_use[(size_t)b * words];
        uint64_t *dd = &b_def[(size_t)b * words];
        uint64_t *ac = &after_call_use[(size_t)b * words];
        bool seen_call = false;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_PHI) {
                if (cur < orig_ninst && val_to_g[cur] != ZEUS_IR_NONE) {
                    uint32_t gi = val_to_g[cur];
                    dd[gi >> 6] |= (UINT64_C(1) << (gi & 63u));
                }
                continue;
            }
            uint32_t ops[3], on = 0u;
            split_collect_uses(fn, cur, ops, &on);
            for (uint32_t oi = 0u; oi < on; oi++) {
                uint32_t u = ops[oi];
                if (u < orig_ninst && val_to_g[u] != ZEUS_IR_NONE) {
                    uint32_t gi = val_to_g[u];
                    if ((dd[gi >> 6] & (UINT64_C(1) << (gi & 63u))) == 0u) {
                        du[gi >> 6] |= (UINT64_C(1) << (gi & 63u));
                    }
                    if (seen_call) {
                        ac[gi >> 6] |= (UINT64_C(1) << (gi & 63u));
                    }
                }
            }
            if (ins->op == IR_CALL) {
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t u = fn->arg_pool[ins->arg_start + k];
                    if (u < orig_ninst && val_to_g[u] != ZEUS_IR_NONE) {
                        uint32_t gi = val_to_g[u];
                        if ((dd[gi >> 6] & (UINT64_C(1) << (gi & 63u))) == 0u) {
                            du[gi >> 6] |= (UINT64_C(1) << (gi & 63u));
                        }
                        if (seen_call) {
                            ac[gi >> 6] |= (UINT64_C(1) << (gi & 63u));
                        }
                    }
                }
            }
            if (split_is_real_call(ins, target)) {
                seen_call = true;
            }
            if (cur < orig_ninst && val_to_g[cur] != ZEUS_IR_NONE) {
                uint32_t gi = val_to_g[cur];
                dd[gi >> 6] |= (UINT64_C(1) << (gi & 63u));
            }
        }
    }

    /* Seed live_out from successor PHIs (incoming edge pred -> succ) */
    for (uint32_t b = 0u; b < nb; b++) {
        if (cfg.rpo_pos[b] == ZEUS_IR_NONE) { continue; }
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *phi = &fn->insts[cur];
            if (phi->op != IR_PHI) { break; }
            for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                uint32_t pbb = fn->arg_pool[phi->arg_start + k];
                uint32_t pv = fn->arg_pool[phi->arg_start + k + 1u];
                if (pbb < nb && pv < orig_ninst && val_to_g[pv] != ZEUS_IR_NONE) {
                    uint32_t gi = val_to_g[pv];
                    live_out[(size_t)pbb * words + (gi >> 6)] |= (UINT64_C(1) << (gi & 63u));
                }
            }
        }
    }

    /* Standard reverse-RPO liveness fixpoint (bounded to 32 passes) */
    for (uint32_t iter = 0u; iter < 32u; iter++) {
        bool ch = false;
        for (uint32_t ri = cfg.rpo_count; ri-- > 0u;) {
            uint32_t b = cfg.rpo[ri];
            uint64_t *lo = &live_out[(size_t)b * words];
            uint64_t *li = &live_in[(size_t)b * words];
            const uint64_t *du = &ue_use[(size_t)b * words];
            const uint64_t *dd = &b_def[(size_t)b * words];

            uint32_t last = fn->blocks[b].last_inst;
            if (last != ZEUS_IR_NONE) {
                const ZeusIrInst *ti = &fn->insts[last];
                if (ti->op == IR_JMP && ti->a < nb) {
                    const uint64_t *sli = &live_in[(size_t)ti->a * words];
                    for (uint32_t w = 0u; w < words; w++) { lo[w] |= sli[w]; }
                } else if (ti->op == IR_BR) {
                    if (ti->b < nb) {
                        const uint64_t *sli = &live_in[(size_t)ti->b * words];
                        for (uint32_t w = 0u; w < words; w++) { lo[w] |= sli[w]; }
                    }
                    if (ti->c < nb) {
                        const uint64_t *sli = &live_in[(size_t)ti->c * words];
                        for (uint32_t w = 0u; w < words; w++) { lo[w] |= sli[w]; }
                    }
                } else if (ti->op == IR_SWITCH) {
                    if (ti->b < nb) {
                        const uint64_t *sli = &live_in[(size_t)ti->b * words];
                        for (uint32_t w = 0u; w < words; w++) { lo[w] |= sli[w]; }
                    }
                    for (uint32_t k = 0u; k < ti->arg_count; k++) {
                        uint32_t sb = fn->arg_pool[ti->arg_start + k];
                        if (sb < nb) {
                            const uint64_t *sli = &live_in[(size_t)sb * words];
                            for (uint32_t w = 0u; w < words; w++) { lo[w] |= sli[w]; }
                        }
                    }
                }
            }
            for (uint32_t w = 0u; w < words; w++) {
                uint64_t nli = du[w] | (lo[w] & ~dd[w]);
                if (nli != li[w]) {
                    li[w] = nli;
                    ch = true;
                }
            }
        }
        if (!ch) { break; }
    }

    /* Mark exact call-crossing flags for every global value (and count GP call-crossers) */
    uint32_t *val_call_bb_cnt = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
    uint32_t *val_only_call_bb = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, orig_ninst);
    for (uint32_t i = 0u; i < orig_ninst; i++) { val_only_call_bb[i] = ZEUS_IR_NONE; }

    uint32_t max_gp_at_call = 0u;
    uint32_t max_fp_at_call = 0u;
    uint32_t *bb_gp_cross = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);
    uint32_t *bb_fp_cross = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, nb);

    for (uint32_t b = 0u; b < nb; b++) {
        if (!bb_has_call[b] || cfg.rpo_pos[b] == ZEUS_IR_NONE) { continue; }
        const uint64_t *li = &live_in[(size_t)b * words];
        const uint64_t *lo = &live_out[(size_t)b * words];
        const uint64_t *ac = &after_call_use[(size_t)b * words];
        uint32_t b_gp_cross = 0u;
        uint32_t b_fp_cross = 0u;
        /* Case A: live-in to b AND (live-out of b OR used after first call in b) */
        for (uint32_t w = 0u; w < words; w++) {
            uint64_t cross = li[w] & (lo[w] | ac[w]);
            while (cross != 0u) {
                uint32_t bit = 0u;
                while (((cross >> bit) & 1u) == 0u) { bit++; }
                cross &= ~(UINT64_C(1) << bit);
                uint32_t gi = (w << 6) + bit;
                if (gi < g_cnt) {
                    uint32_t v = g_to_val[gi];
                    val_crosses_call[v] = 1u;
                    val_call_bb_cnt[v]++;
                    val_only_call_bb[v] = b;
                    if (zeus_ir_type_is_float((ZeusIrType)fn->insts[v].type)) { b_fp_cross++; }
                    else { b_gp_cross++; }
                }
            }
        }
        /* Case B: defined in b BEFORE last call in b AND (live-out of b OR used after a call in b) */
        bool before_last_call = true;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (cur == bb_last_call[b]) {
                before_last_call = false;
                break;
            }
            if (cur < orig_ninst && val_to_g[cur] != ZEUS_IR_NONE) {
                uint32_t gi = val_to_g[cur];
                if (((lo[gi >> 6] | ac[gi >> 6]) & (UINT64_C(1) << (gi & 63u))) != 0u) {
                    if (val_only_call_bb[cur] != b) {
                        val_call_bb_cnt[cur]++;
                        val_only_call_bb[cur] = b;
                        if (zeus_ir_type_is_float((ZeusIrType)fn->insts[cur].type)) { b_fp_cross++; }
                        else { b_gp_cross++; }
                    }
                    val_crosses_call[cur] = 1u;
                }
            }
        }
        (void)before_last_call;
        bb_gp_cross[b] = b_gp_cross;
        bb_fp_cross[b] = b_fp_cross;
        if (b_gp_cross > max_gp_at_call) { max_gp_at_call = b_gp_cross; }
        if (b_fp_cross > max_fp_at_call) { max_fp_at_call = b_fp_cross; }
    }

    uint32_t callee_gp_budget = (target->arch == ZEUS_ARCH_X86_64)
                                    ? (target->abi == ZEUS_ABI_X86_64_WIN64 ? 7u : 5u)
                                    : (target->arch == ZEUS_ARCH_RISCV64 ? 11u : 10u);
    uint32_t callee_fp_budget = (target->arch == ZEUS_ARCH_X86_64)
                                    ? 0u
                                    : (target->arch == ZEUS_ARCH_RISCV64 ? 12u : 8u);
    bool need_fp_split = (max_fp_at_call > callee_fp_budget);
    bool need_gp_split = (max_gp_at_call > callee_gp_budget);

    bool changed = false;

    /* =====================================================================
     * Pattern 1: Loop-Preheader Split for Call-Poisoned Loop Invariants
     * ===================================================================== */
    if (need_fp_split || need_gp_split) {
        for (uint32_t li = 0u; li < lcnt; li++) {
            const SplitLoopInfo *L = &loops[li];
            if (L->has_call || L->pre == ZEUS_IR_NONE) { continue; }
            /* Skip if strictly inside an enclosing call-free loop that also has a preheader
             * (prefer splitting once at the outermost call-free loop preheader!) */
            bool enclosed_call_free = false;
            for (uint32_t oj = 0u; oj < lcnt; oj++) {
                if (oj == li || loops[oj].has_call || loops[oj].pre == ZEUS_IR_NONE) { continue; }
                if (loops[oj].size > L->size && loops[oj].in_loop[L->hdr]) {
                    enclosed_call_free = true;
                    break;
                }
            }
            if (enclosed_call_free) { continue; }

            /* Count uses inside L for every eligible call-poisoned value defined outside L */
            uint32_t *uses_in_l = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
            for (uint32_t b = 0u; b < nb; b++) {
                if (!L->in_loop[b]) { continue; }
                for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                     cur = fn->insts[cur].next_inst) {
                    const ZeusIrInst *ins = &fn->insts[cur];
                    if (ins->op == IR_PHI) {
                        for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                            uint32_t pbb = fn->arg_pool[ins->arg_start + k];
                            uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                            if ((b != L->hdr || pbb == L->pre || L->in_loop[pbb]) &&
                                pv < orig_ninst && val_crosses_call[pv] &&
                                !L->in_loop[fn->insts[pv].block_id]) {
                                uses_in_l[pv]++;
                            }
                        }
                        continue;
                    }
                    uint32_t ops[3], on = 0u;
                    split_collect_uses(fn, cur, ops, &on);
                    for (uint32_t oi = 0u; oi < on; oi++) {
                        uint32_t u = ops[oi];
                        if (u < orig_ninst && val_crosses_call[u] &&
                            !L->in_loop[fn->insts[u].block_id]) {
                            uses_in_l[u]++;
                        }
                    }
                }
            }

            /* Pick top FP (up to 4) and top GP (up to 3) candidates by use count inside L */
            uint32_t fp_cands[4], fp_cnt = 0u;
            uint32_t gp_cands[3], gp_cnt = 0u;
            for (uint32_t gi = 0u; gi < g_cnt; gi++) {
                uint32_t v = g_to_val[gi];
                if (uses_in_l[v] == 0u) { continue; }
                if (!cfg_dominates(&cfg, fn->insts[v].block_id, L->pre)) { continue; }
                bool is_fp = zeus_ir_type_is_float((ZeusIrType)fn->insts[v].type);
                if (is_fp) {
                    if (!need_fp_split) { continue; }
                    if (fp_cnt < 4u) {
                        fp_cands[fp_cnt++] = v;
                    } else {
                        uint32_t min_i = 0u;
                        for (uint32_t k = 1u; k < 4u; k++) {
                            if (uses_in_l[fp_cands[k]] < uses_in_l[fp_cands[min_i]]) { min_i = k; }
                        }
                        if (uses_in_l[v] > uses_in_l[fp_cands[min_i]]) { fp_cands[min_i] = v; }
                    }
                } else {
                    if (!need_gp_split) { continue; }
                    if (gp_cnt < 3u) {
                        gp_cands[gp_cnt++] = v;
                    } else {
                        uint32_t min_i = 0u;
                        for (uint32_t k = 1u; k < 3u; k++) {
                            if (uses_in_l[gp_cands[k]] < uses_in_l[gp_cands[min_i]]) { min_i = k; }
                        }
                        if (uses_in_l[v] > uses_in_l[gp_cands[min_i]]) { gp_cands[min_i] = v; }
                    }
                }
            }

            uint32_t all_cands[7], all_cnt = 0u;
            for (uint32_t k = 0u; k < fp_cnt; k++) { all_cands[all_cnt++] = fp_cands[k]; }
            for (uint32_t k = 0u; k < gp_cnt; k++) { all_cands[all_cnt++] = gp_cands[k]; }

            uint32_t pre_term = fn->blocks[L->pre].last_inst;
            for (uint32_t ci = 0u; ci < all_cnt; ci++) {
                uint32_t v = all_cands[ci];
                ZeusIrType vty = (ZeusIrType)fn->insts[v].type;
                ZeusIrInst *cp = zeus_ir_alloc_inst(fn, IR_COPY, vty);
                cp->a = v;
                cp->cmp = 1u; /* Split barrier: regalloc 4b must NOT re-coalesce with v! */
                uint32_t v_split = cp->id;
                zeus_ir_insert_before(fn, pre_term, v_split);

                for (uint32_t b = 0u; b < nb; b++) {
                    if (!L->in_loop[b]) { continue; }
                    for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                         cur = fn->insts[cur].next_inst) {
                        if (fn->insts[cur].op == IR_PHI) {
                            ZeusIrInst *phi = &fn->insts[cur];
                            for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                                uint32_t pbb = fn->arg_pool[phi->arg_start + k];
                                if ((b != L->hdr || pbb == L->pre || L->in_loop[pbb]) &&
                                    fn->arg_pool[phi->arg_start + k + 1u] == v) {
                                    fn->arg_pool[phi->arg_start + k + 1u] = v_split;
                                }
                            }
                        } else {
                            split_rewrite_inst_uses(fn, cur, v, v_split);
                        }
                    }
                }
                changed = true;
            }
        }
    }

    /* =====================================================================
     * Pattern 2: Cold-Call Diamond Split inside Loops
     *   split_bb (IR_BR) -> cold_bb (single-pred, has call, IR_JMP join_bb)
     *                    -> join_bb (2 preds: split_bb, cold_bb)
     * ===================================================================== */
    uint8_t *val_diamond_split = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, orig_ninst);
    for (uint32_t cold_bb = 0u; cold_bb < nb; cold_bb++) {
        if (!bb_has_call[cold_bb] || cfg.rpo_pos[cold_bb] == ZEUS_IR_NONE) { continue; }
        if (bb_depth[cold_bb] == 0u) { continue; }
        /* cold_bb must have 1 pred (split_bb) and 1 succ (join_bb) via IR_JMP */
        if (cfg.pred_off[cold_bb + 1u] - cfg.pred_off[cold_bb] != 1u) { continue; }
        uint32_t split_bb = cfg.pred_data[cfg.pred_off[cold_bb]];
        if (split_bb == cold_bb || bb_depth[split_bb] == 0u) { continue; }
        uint32_t cold_term = fn->blocks[cold_bb].last_inst;
        if (cold_term == ZEUS_IR_NONE || fn->insts[cold_term].op != IR_JMP) { continue; }
        uint32_t join_bb = fn->insts[cold_term].a;
        if (join_bb >= nb || join_bb == cold_bb || join_bb == split_bb) { continue; }
        /* split_bb must branch directly to {cold_bb, join_bb} */
        uint32_t split_term = fn->blocks[split_bb].last_inst;
        if (split_term == ZEUS_IR_NONE || fn->insts[split_term].op != IR_BR) { continue; }
        const ZeusIrInst *sbr = &fn->insts[split_term];
        if (!((sbr->b == cold_bb && sbr->c == join_bb) ||
              (sbr->c == cold_bb && sbr->b == join_bb))) {
            continue;
        }
        /* join_bb must have exactly 2 preds: {split_bb, cold_bb} */
        if (cfg.pred_off[join_bb + 1u] - cfg.pred_off[join_bb] != 2u) { continue; }
        uint32_t jp0 = cfg.pred_data[cfg.pred_off[join_bb]];
        uint32_t jp1 = cfg.pred_data[cfg.pred_off[join_bb] + 1u];
        if (!((jp0 == split_bb && jp1 == cold_bb) || (jp0 == cold_bb && jp1 == split_bb))) {
            continue;
        }
        /* Require actual callee-saved pressure across THIS cold_bb's call */
        bool cold_need_gp = (bb_gp_cross[cold_bb] > callee_gp_budget);
        bool cold_need_fp = (bb_fp_cross[cold_bb] > callee_fp_budget);
        if (!cold_need_fp && !cold_need_gp) { continue; }

        /* Collect values used inside cold_bb so we skip them cleanly */
        uint8_t *used_in_cold = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, orig_ninst);
        for (uint32_t cur = fn->blocks[cold_bb].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            uint32_t ops[3], on = 0u;
            split_collect_uses(fn, cur, ops, &on);
            for (uint32_t oi = 0u; oi < on; oi++) {
                if (ops[oi] < orig_ninst) { used_in_cold[ops[oi]] = 1u; }
            }
            if (fn->insts[cur].op == IR_CALL) {
                for (uint32_t k = 0u; k < fn->insts[cur].arg_count; k++) {
                    uint32_t u = fn->arg_pool[fn->insts[cur].arg_start + k];
                    if (u < orig_ninst) { used_in_cold[u] = 1u; }
                }
            }
        }

        uint32_t first_call = bb_first_call[cold_bb];
        if (first_call == ZEUS_IR_NONE) { continue; }

        uint32_t split_cnt = 0u;
        const uint64_t *j_li = &live_in[(size_t)join_bb * words];
        const uint64_t *c_li = &live_in[(size_t)cold_bb * words];
        for (uint32_t gi = 0u; gi < g_cnt && split_cnt < 4u; gi++) {
            uint32_t v = g_to_val[gi];
            if (val_diamond_split[v] || used_in_cold[v]) { continue; }
            /* Value must cross ONLY this single cold_bb call (so splitting completely
             * frees v from call-crossing on the hot path!) */
            if (val_call_bb_cnt[v] != 1u || val_only_call_bb[v] != cold_bb) { continue; }
            if ((c_li[gi >> 6] & (UINT64_C(1) << (gi & 63u))) == 0u ||
                (j_li[gi >> 6] & (UINT64_C(1) << (gi & 63u))) == 0u) {
                continue;
            }
            if (!cfg_dominates(&cfg, fn->insts[v].block_id, split_bb)) { continue; }
            bool is_fp = zeus_ir_type_is_float((ZeusIrType)fn->insts[v].type);
            if (is_fp ? !cold_need_fp : !cold_need_gp) { continue; }

            /* Check whether v is also referenced by any join_bb PHI incoming from cold_bb */
            ZeusIrType vty = (ZeusIrType)fn->insts[v].type;
            ZeusIrInst *sp = zeus_ir_alloc_inst(fn, IR_COPY, vty);
            sp->a = v;
            sp->cmp = 1u;
            uint32_t v_spill = sp->id;
            zeus_ir_insert_before(fn, first_call, v_spill);

            ZeusIrInst *rl = zeus_ir_alloc_inst(fn, IR_COPY, vty);
            rl->a = v_spill;
            rl->cmp = 1u;
            uint32_t v_reload = rl->id;
            zeus_ir_insert_before(fn, cold_term, v_reload);

            ZeusIrInst *jp = zeus_ir_alloc_inst(fn, IR_PHI, vty);
            uint32_t pa = zeus_ir_alloc_arg_pool(fn, 4u);
            fn->arg_pool[pa + 0u] = split_bb;
            fn->arg_pool[pa + 1u] = v;
            fn->arg_pool[pa + 2u] = cold_bb;
            fn->arg_pool[pa + 3u] = v_reload;
            jp->arg_start = pa;
            jp->arg_count = 4u;
            uint32_t v_join = jp->id;
            zeus_ir_prepend_inst(fn, join_bb, v_join);

            /* Rewrite any existing join_bb PHI reading v along cold_bb edge -> v_reload */
            for (uint32_t cur = fn->blocks[join_bb].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (cur == v_join) { continue; }
                ZeusIrInst *phi = &fn->insts[cur];
                if (phi->op != IR_PHI) { break; }
                for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                    if (fn->arg_pool[phi->arg_start + k] == cold_bb &&
                        fn->arg_pool[phi->arg_start + k + 1u] == v) {
                        fn->arg_pool[phi->arg_start + k + 1u] = v_reload;
                    }
                }
            }

            /* Rewrite all uses of v in blocks dominated by join_bb (including outgoing
             * PHI edges from blocks dominated by join_bb, such as loop backedges!). */
            for (uint32_t b = 0u; b < nb; b++) {
                if (cfg.rpo_pos[b] == ZEUS_IR_NONE) { continue; }
                bool dom_by_join = cfg_dominates(&cfg, join_bb, b);
                for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                     cur = fn->insts[cur].next_inst) {
                    if (cur == v_join) { continue; }
                    if (fn->insts[cur].op == IR_PHI) {
                        if (b == join_bb) { continue; }
                        ZeusIrInst *phi = &fn->insts[cur];
                        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
                            uint32_t pbb = fn->arg_pool[phi->arg_start + k];
                            if (pbb < nb && cfg_dominates(&cfg, join_bb, pbb) &&
                                fn->arg_pool[phi->arg_start + k + 1u] == v) {
                                fn->arg_pool[phi->arg_start + k + 1u] = v_join;
                            }
                        }
                    } else if (dom_by_join) {
                        split_rewrite_inst_uses(fn, cur, v, v_join);
                    }
                }
            }

            val_diamond_split[v] = 1u;
            split_cnt++;
            changed = true;
        }
    }

    (void)split_get_succs;
    return changed;
}
