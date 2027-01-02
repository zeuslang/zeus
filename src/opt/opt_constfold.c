#include "opt/opt_internal.h"

/* =========================================================================
 * Pass 3: Constant Folding, Algebraic Simplification & Trivial PHI Removal
 * ========================================================================= */

static uint64_t mask_int(uint64_t v, ZeusIrType ty) {
    switch (ty) {
        case IR_I8: return v & 0xffu;
        case IR_I16: return v & 0xffffu;
        case IR_I32: return v & 0xffffffffu;
        default: return v;
    }
}

static int64_t sext_int(uint64_t v, ZeusIrType ty) {
    switch (ty) {
        case IR_I8: return (int64_t)(int8_t)(v & 0xffu);
        case IR_I16: return (int64_t)(int16_t)(v & 0xffffu);
        case IR_I32: return (int64_t)(int32_t)(v & 0xffffffffu);
        default: return (int64_t)v;
    }
}

static uint64_t umulh64_u(uint64_t a, uint64_t b) {
    uint64_t a0 = a & UINT64_C(0xffffffff), a1 = a >> 32;
    uint64_t b0 = b & UINT64_C(0xffffffff), b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & UINT64_C(0xffffffff)) + (p10 & UINT64_C(0xffffffff));
    return p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
}

static uint64_t smulh64_u(uint64_t a, uint64_t b) {
    uint64_t hi = umulh64_u(a, b);
    if ((a >> 63) != 0u) { hi -= b; }
    if ((b >> 63) != 0u) { hi -= a; }
    return hi;
}

static bool is_pow2_and_log2(uint64_t v, uint32_t *out_shift) {
    if (v == 0u || (v & (v - 1u)) != 0u) {
        return false;
    }
    uint32_t s = 0u;
    while ((v >> s) > 1u) { s++; }
    *out_shift = s;
    return true;
}

static bool val_fits_unsigned_bits(const ZeusIrFunc *fn, uint32_t id, uint32_t bits, uint32_t depth) {
    if (id >= fn->inst_count || bits == 0u) { return false; }
    if (bits >= 64u) { return true; }
    const ZeusIrInst *ins = &fn->insts[id];
    uint64_t max_v = (UINT64_C(1) << bits) - 1u;
    switch (ins->op) {
        case IR_ICMP:
        case IR_FCMP:
            return true;
        case IR_CONST_I:
            return mask_int(ins->imm_u64, ins->type) <= max_v;
        case IR_LOAD:
            return (ins->type == IR_I8 && bits >= 8u) ||
                   (ins->type == IR_I16 && bits >= 16u) ||
                   (ins->type == IR_I32 && bits >= 32u);
        case IR_ZEXT:
            if (ins->a < fn->inst_count) {
                ZeusIrType st = fn->insts[ins->a].type;
                return (st == IR_I8 && bits >= 8u) ||
                       (st == IR_I16 && bits >= 16u) ||
                       (st == IR_I32 && bits >= 32u);
            }
            return false;
        case IR_AND:
            if (ins->b < fn->inst_count && fn->insts[ins->b].op == IR_CONST_I &&
                mask_int(fn->insts[ins->b].imm_u64, ins->type) <= max_v) {
                return true;
            }
            if (ins->a < fn->inst_count && fn->insts[ins->a].op == IR_CONST_I &&
                mask_int(fn->insts[ins->a].imm_u64, ins->type) <= max_v) {
                return true;
            }
            return false;
        case IR_OR:
        case IR_XOR:
            if (depth >= 3u) { return false; }
            return val_fits_unsigned_bits(fn, ins->a, bits, depth + 1u) &&
                   val_fits_unsigned_bits(fn, ins->b, bits, depth + 1u);
        case IR_SELECT:
            if (depth >= 3u) { return false; }
            return val_fits_unsigned_bits(fn, ins->b, bits, depth + 1u) &&
                   val_fits_unsigned_bits(fn, ins->c, bits, depth + 1u);
        case IR_PHI:
            if (depth >= 2u || ins->arg_count == 0u) { return false; }
            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                if (pv == id) { continue; }
                if (!val_fits_unsigned_bits(fn, pv, bits, depth + 1u)) {
                    return false;
                }
            }
            return true;
        default:
            return false;
    }
}

static uint32_t *cf_ensure_rep(ZeusArena *ar, uint32_t *rep, uint32_t ninst) {
    if (rep == NULL) {
        uint32_t sz = ninst > 0u ? ninst : 1u;
        rep = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, sz);
        memset(rep, 0xff, sizeof(uint32_t) * sz);
    }
    return rep;
}

bool zeus_opt_pass_reassoc(ZeusIrFunc *fn, ZeusArena *ar) {
    uint32_t ninst = fn->inst_count;
    if (ninst < 8u || fn->block_count == 0u) { return false; }

    /* Quick pre-check: require at least one block with >= 8 insts and ADD/XOR/OR */
    bool has_cand = false;
    for (uint32_t b = 0u; b < fn->block_count && !has_cand; b++) {
        uint32_t cnt = 0u;
        for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE; c = fn->insts[c].next_inst) {
            ZeusIrOp op = (ZeusIrOp)fn->insts[c].op;
            cnt++;
            if (cnt >= 8u && (op == IR_ADD || op == IR_XOR || op == IR_OR)) {
                has_cand = true;
                break;
            }
        }
    }
    if (!has_cand) { return false; }

    /* Compute global use counts so we never mutate or unlink an instruction used elsewhere */
    uint32_t *uses = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
    uint32_t *depth = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, ninst);
    uint8_t *done = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, ninst);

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
                if (ins->call_ret_ptr < ninst) { uses[ins->call_ret_ptr]++; }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k];
                    if (v < ninst) { uses[v]++; }
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                       ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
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
        /* 1. Compute intra-block critical-path depth (loads start early via OoO) */
        for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE; c = fn->insts[c].next_inst) {
            const ZeusIrInst *ins = &fn->insts[c];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_PHI || op == IR_ARG || op == IR_ALLOCA ||
                op == IR_CONST_I || op == IR_CONST_F ||
                op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR || op == IR_TLS_ADDR ||
                op == IR_BLOCK_ADDR || op == IR_NOP) {
                depth[c] = 0u;
            } else if (op == IR_LOAD) {
                depth[c] = 1u;
            } else if (op != IR_JMP && op != IR_BR && op != IR_SWITCH &&
                       op != IR_INDIRECT_BR && op != IR_RET && op != IR_STORE &&
                       op != IR_CALL && op != IR_UNREACHABLE && op != IR_TRAP) {
                uint32_t md = 0u;
                if (ins->a < ninst && fn->insts[ins->a].block_id == b && depth[ins->a] > md) {
                    md = depth[ins->a];
                }
                if (ins->b < ninst && fn->insts[ins->b].block_id == b && depth[ins->b] > md) {
                    md = depth[ins->b];
                }
                if (ins->c < ninst && fn->insts[ins->c].block_id == b && depth[ins->c] > md) {
                    md = depth[ins->c];
                }
                depth[c] = md + 1u;
            }
        }

        /* 2. Backward pass: distributive bitwise factoring & ADD tree-height reduction */
        for (uint32_t cur = fn->blocks[b].last_inst; cur != ZEUS_IR_NONE;) {
            ZeusIrInst *ins = &fn->insts[cur];
            if (done[cur]) {
                cur = ins->prev_inst;
                continue;
            }

            /* 2a. Distributive factoring: (C & X) op (C & Y) -> C & (X op Y) for op in {XOR, OR} */
            if ((ins->op == IR_XOR || ins->op == IR_OR) &&
                (ins->type == IR_I32 || ins->type == IR_I64) &&
                ins->a < ninst && ins->b < ninst && ins->a != ins->b &&
                uses[ins->a] == 1u && uses[ins->b] == 1u) {
                ZeusIrInst *la = &fn->insts[ins->a];
                ZeusIrInst *rb = &fn->insts[ins->b];
                if (la->op == IR_AND && rb->op == IR_AND &&
                    la->block_id == b && rb->block_id == b &&
                    la->type == ins->type && rb->type == ins->type) {
                    uint32_t common = ZEUS_IR_NONE, x = ZEUS_IR_NONE, y = ZEUS_IR_NONE;
                    if (la->a == rb->a) { common = la->a; x = la->b; y = rb->b; }
                    else if (la->a == rb->b) { common = la->a; x = la->b; y = rb->a; }
                    else if (la->b == rb->a) { common = la->b; x = la->a; y = rb->b; }
                    else if (la->b == rb->b) { common = la->b; x = la->a; y = rb->a; }
                    if (common != ZEUS_IR_NONE) {
                        uint32_t la_id = la->id;
                        uint32_t rb_id = rb->id;
                        ZeusIrOp orig_op = (ZeusIrOp)ins->op;
                        zeus_ir_unlink_inst(fn, rb_id);
                        zeus_ir_unlink_inst(fn, la_id);
                        fn->insts[la_id].op = (uint8_t)orig_op;
                        fn->insts[la_id].a = x;
                        fn->insts[la_id].b = y;
                        zeus_ir_insert_before(fn, cur, la_id);
                        ins->op = IR_AND;
                        ins->a = common;
                        ins->b = la_id;
                        done[la_id] = 1u;
                        done[rb_id] = 1u;
                        changed = true;
                        cur = ins->prev_inst;
                        continue;
                    }
                }
            }

            /* 2b. Critical-depth balanced tree-height reduction for integer IR_ADD chains (4..8 leaves) */
            if (ins->op == IR_ADD && (ins->type == IR_I32 || ins->type == IR_I64)) {
                ZeusIrType aty = (ZeusIrType)ins->type;
                uint32_t leaves[8];
                uint32_t leaf_d[8];
                uint32_t leaf_cnt = 0u;
                uint32_t nodes[8];
                uint32_t node_cnt = 0u;
                uint32_t stack[8];
                uint32_t sp = 0u;
                stack[sp++] = cur;
                nodes[node_cnt++] = cur;
                bool tree_ok = true;

                while (sp > 0u) {
                    uint32_t nid = stack[--sp];
                    const ZeusIrInst *ni = &fn->insts[nid];
                    uint32_t ops[2] = {ni->a, ni->b};
                    for (int k = 0; k < 2; k++) {
                        uint32_t ch = ops[k];
                        if (ch < ninst && !done[ch] && uses[ch] == 1u &&
                            fn->insts[ch].block_id == b && fn->insts[ch].op == IR_ADD &&
                            fn->insts[ch].type == aty && node_cnt < 7u && sp < 8u) {
                            /* Avoid expanding if total leaves would exceed 8 */
                            if (leaf_cnt + sp + 2u <= 8u) {
                                nodes[node_cnt++] = ch;
                                stack[sp++] = ch;
                                continue;
                            }
                        }
                        if (leaf_cnt >= 8u) { tree_ok = false; break; }
                        leaves[leaf_cnt] = ch;
                        leaf_d[leaf_cnt] = (ch < ninst && fn->insts[ch].block_id == b) ? depth[ch] : 0u;
                        leaf_cnt++;
                    }
                    if (!tree_ok) { break; }
                }

                if (tree_ok && leaf_cnt >= 4u && node_cnt == leaf_cnt - 1u) {
                    /* Build Huffman min-depth binary tree into temporary plan */
                    uint32_t pool_v[8];
                    uint32_t pool_d[8];
                    uint32_t pool_n = leaf_cnt;
                    for (uint32_t i = 0u; i < leaf_cnt; i++) {
                        pool_v[i] = leaves[i];
                        pool_d[i] = leaf_d[i];
                    }
                    uint32_t plan_a[7], plan_b[7], plan_id[7];
                    uint32_t plan_cnt = 0u;
                    uint32_t final_d = 0u;
                    while (pool_n > 1u) {
                        uint32_t i1 = 0u, i2 = 1u;
                        if (pool_d[i2] < pool_d[i1]) { uint32_t t = i1; i1 = i2; i2 = t; }
                        for (uint32_t i = 2u; i < pool_n; i++) {
                            if (pool_d[i] < pool_d[i1]) { i2 = i1; i1 = i; }
                            else if (pool_d[i] < pool_d[i2]) { i2 = i; }
                        }
                        uint32_t nid = (pool_n == 2u) ? cur : nodes[node_cnt - 1u - plan_cnt];
                        uint32_t dnew = (pool_d[i1] > pool_d[i2] ? pool_d[i1] : pool_d[i2]) + 1u;
                        plan_id[plan_cnt] = nid;
                        plan_a[plan_cnt] = pool_v[i1];
                        plan_b[plan_cnt] = pool_v[i2];
                        plan_cnt++;
                        final_d = dnew;
                        /* Replace i1 with combined node, remove i2 */
                        uint32_t lo = i1 < i2 ? i1 : i2;
                        uint32_t hi = i1 < i2 ? i2 : i1;
                        pool_v[lo] = nid;
                        pool_d[lo] = dnew;
                        pool_n--;
                        if (hi < pool_n) {
                            pool_v[hi] = pool_v[pool_n];
                            pool_d[hi] = pool_d[pool_n];
                        }
                    }

                    if (final_d < depth[cur]) {
                        for (uint32_t p = 0u; p < plan_cnt - 1u; p++) {
                            uint32_t nid = plan_id[p];
                            zeus_ir_unlink_inst(fn, nid);
                            fn->insts[nid].a = plan_a[p];
                            fn->insts[nid].b = plan_b[p];
                            zeus_ir_insert_before(fn, cur, nid);
                            done[nid] = 1u;
                        }
                        fn->insts[cur].a = plan_a[plan_cnt - 1u];
                        fn->insts[cur].b = plan_b[plan_cnt - 1u];
                        depth[cur] = final_d;
                        done[cur] = 1u;
                        changed = true;
                    }
                }
            }

            cur = fn->insts[cur].prev_inst;
        }
    }
    return changed;
}

bool zeus_opt_pass_const_fold_and_simplify(ZeusIrFunc *fn, ZeusArena *ar) {
    bool any_changed = false;
    int max_iters = (fn->inst_count > 2048u) ? 2 : 4;

    for (int iter = 0; iter < max_iters; iter++) {
        bool changed = false;
        bool has_reps = false;
        uint32_t ninst = fn->inst_count;
        uint32_t *rep = NULL;

        for (uint32_t b = 0u; b < fn->block_count; b++) {
            uint32_t cur = fn->blocks[b].first_inst;
            while (cur != ZEUS_IR_NONE) {
                uint32_t next = fn->insts[cur].next_inst;
                ZeusIrInst *ins = &fn->insts[cur];
                if (has_reps) {
                    zeus_opt_rewrite_inst_operands(fn, ins, rep);
                }

                /* Fast-skip non-foldable opcodes (LOAD/STORE/CALL/CONST/ALLOCA/ARG/JMP/RET/ADDR) */
                ZeusIrOp iop = (ZeusIrOp)ins->op;
                if (iop == IR_LOAD || iop == IR_STORE || iop == IR_CALL ||
                    zeus_ir_op_is_atomic(iop) ||
                    iop == IR_DYN_ALLOCA ||
                    iop == IR_CONST_I || iop == IR_CONST_F || iop == IR_ALLOCA ||
                    iop == IR_ARG || iop == IR_JMP || iop == IR_RET ||
                    iop == IR_SYM_ADDR || iop == IR_GLOBAL_ADDR || iop == IR_TLS_ADDR || iop == IR_BLOCK_ADDR ||
                    iop == IR_SWITCH || iop == IR_INDIRECT_BR || iop == IR_UNREACHABLE || iop == IR_TRAP ||
                    iop == IR_VA_START || iop == IR_VA_ARG || iop == IR_FRAME_ADDR || iop == IR_SRET_PTR ||
                    iop == IR_NOP) {
                    cur = next;
                    continue;
                }

                if (ins->op == IR_COPY) {
                    rep = cf_ensure_rep(ar, rep, ninst);
                    rep[cur] = ins->a;
                    has_reps = true;
                    zeus_ir_unlink_inst(fn, cur);
                    changed = true;
                    cur = next;
                    continue;
                }

                if (ins->op == IR_PHI) {
                    uint32_t unique = ZEUS_IR_NONE;
                    bool trivial = true;
                    bool all_const_i = true;
                    bool have_const_i = false;
                    uint64_t const_val = 0u;
                    uint32_t first_const_id = ZEUS_IR_NONE;
                    ZeusIrType phi_ty = ins->type;
                    for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                        uint32_t val = fn->arg_pool[ins->arg_start + k + 1u];
                        if (val == cur) { continue; }
                        if (unique == ZEUS_IR_NONE) { unique = val; }
                        else if (unique != val) { trivial = false; }
                        if (all_const_i) {
                            if (val < fn->inst_count && fn->insts[val].op == IR_CONST_I &&
                                fn->insts[val].type == phi_ty &&
                                fn->insts[val].block_id != ZEUS_IR_NONE) {
                                if (!have_const_i) {
                                    have_const_i = true;
                                    const_val = fn->insts[val].imm_u64;
                                    first_const_id = val;
                                } else if (fn->insts[val].imm_u64 != const_val) {
                                    all_const_i = false;
                                } else if (fn->insts[val].block_id == 0u) {
                                    first_const_id = val;
                                }
                            } else {
                                all_const_i = false;
                            }
                        }
                    }
                    if (trivial && unique != ZEUS_IR_NONE) {
                        rep = cf_ensure_rep(ar, rep, ninst);
                        rep[cur] = unique;
                        has_reps = true;
                        zeus_ir_unlink_inst(fn, cur);
                        changed = true;
                    } else if (all_const_i && have_const_i && fn->blocks[0].last_inst != ZEUS_IR_NONE) {
                        uint32_t cid = first_const_id;
                        if (fn->insts[cid].block_id != 0u) {
                            if (cid == next) { next = fn->insts[cid].next_inst; }
                            zeus_ir_unlink_inst(fn, cid);
                            zeus_ir_insert_before(fn, fn->blocks[0].last_inst, cid);
                        }
                        rep = cf_ensure_rep(ar, rep, ninst);
                        rep[cur] = cid;
                        has_reps = true;
                        zeus_ir_unlink_inst(fn, cur);
                        changed = true;
                    }
                    cur = next;
                    continue;
                }

                /* Binary integer constant folding & algebraic simplification */
                if (ins->op >= IR_ADD && ins->op <= IR_ROTR) {
                    ZeusIrInst *la = &fn->insts[ins->a];
                    ZeusIrInst *rb = &fn->insts[ins->b];
                    if (la->op == IR_CONST_I && rb->op == IR_CONST_I) {
                        uint64_t lu = mask_int(la->imm_u64, ins->type);
                        uint64_t ru = mask_int(rb->imm_u64, ins->type);
                        int64_t ls = sext_int(lu, ins->type);
                        int64_t rs = sext_int(ru, ins->type);
                        uint32_t sh_mask = (ins->type == IR_I64) ? 63u : 31u;
                        bool can_fold = true;
                        uint64_t res = 0u;
                        switch (ins->op) {
                            case IR_ADD: res = lu + ru; break;
                            case IR_SUB: res = lu - ru; break;
                            case IR_MUL: res = lu * ru; break;
                            case IR_UMULH: res = umulh64_u(lu, ru); break;
                            case IR_SMULH: res = smulh64_u(lu, ru); break;
                            case IR_SDIV:
                                if (rs == 0 || (ls == INT64_MIN && rs == -1)) { can_fold = false; }
                                else { res = (uint64_t)(ls / rs); }
                                break;
                            case IR_UDIV:
                                if (ru == 0u) { can_fold = false; }
                                else { res = lu / ru; }
                                break;
                            case IR_SREM:
                                if (rs == 0 || (ls == INT64_MIN && rs == -1)) { can_fold = false; }
                                else { res = (uint64_t)(ls % rs); }
                                break;
                            case IR_UREM:
                                if (ru == 0u) { can_fold = false; }
                                else { res = lu % ru; }
                                break;
                            case IR_AND: res = lu & ru; break;
                            case IR_OR: res = lu | ru; break;
                            case IR_XOR: res = lu ^ ru; break;
                            case IR_SHL: res = lu << (ru & sh_mask); break;
                            case IR_LSHR: res = lu >> (ru & sh_mask); break;
                            case IR_ASHR: res = (uint64_t)(ls >> (ru & sh_mask)); break;
                            case IR_ROTR: {
                                uint32_t rw = (ins->type == IR_I64) ? 64u : 32u;
                                uint32_t s = (uint32_t)(ru & (rw - 1u));
                                res = (s == 0u) ? lu : ((lu >> s) | (lu << (rw - s)));
                                break;
                            }
                            default: can_fold = false; break;
                        }
                        if (can_fold) {
                            ins->op = IR_CONST_I;
                            ins->imm_u64 = mask_int(res, ins->type);
                            ins->a = ZEUS_IR_NONE;
                            ins->b = ZEUS_IR_NONE;
                            changed = true;
                            cur = next;
                            continue;
                        }
                    }

                    /* Canonicalize commutative ops: move constant operand to RHS */
                    bool rb_c = (rb->op == IR_CONST_I);
                    bool la_c = (la->op == IR_CONST_I);
                    if (la_c && !rb_c &&
                        (ins->op == IR_ADD || ins->op == IR_MUL ||
                         ins->op == IR_UMULH || ins->op == IR_SMULH ||
                         ins->op == IR_AND || ins->op == IR_OR || ins->op == IR_XOR)) {
                        uint32_t tmp_id = ins->a;
                        ins->a = ins->b;
                        ins->b = tmp_id;
                        ZeusIrInst *tmp_p = la;
                        la = rb;
                        rb = tmp_p;
                        la_c = false;
                        rb_c = true;
                    }
                    uint64_t rv = rb_c ? mask_int(rb->imm_u64, ins->type) : 0u;
                    uint64_t lv = la_c ? mask_int(la->imm_u64, ins->type) : 0u;
                    uint32_t shift_k = 0u;

                    if (ins->op == IR_ADD) {
                        if (rb_c && rv == 0u) { rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->a; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true; }
                        else if (la_c && lv == 0u) { rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->b; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true; }
                        else if (rb_c && (ins->type == IR_I32 || ins->type == IR_I64) &&
                                 (la->op == IR_ADD || la->op == IR_SUB) && la->type == ins->type &&
                                 la->a < fn->inst_count && la->b < fn->inst_count &&
                                 fn->insts[la->b].op == IR_CONST_I) {
                            uint64_t c1 = mask_int(fn->insts[la->b].imm_u64, ins->type);
                            uint32_t base_x = la->a;
                            bool sub_res = false;
                            uint64_t comb = 0u;
                            if (la->op == IR_ADD) {
                                comb = mask_int(c1 + rv, ins->type);
                            } else if (rv >= c1) {
                                comb = mask_int(rv - c1, ins->type);
                            } else {
                                comb = mask_int(c1 - rv, ins->type);
                                sub_res = true;
                            }
                            if (comb == 0u) {
                                rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = base_x; has_reps = true;
                                zeus_ir_unlink_inst(fn, cur);
                            } else {
                                ZeusIrInst *nc = zeus_ir_alloc_inst(fn, IR_CONST_I, ins->type);
                                nc->imm_u64 = comb;
                                uint32_t cid = nc->id;
                                ins = &fn->insts[cur];
                                zeus_ir_insert_before(fn, cur, cid);
                                ins->op = sub_res ? IR_SUB : IR_ADD;
                                ins->a = base_x;
                                ins->b = cid;
                            }
                            changed = true;
                        }
                    } else if (ins->op == IR_SUB) {
                        if (rb_c && rv == 0u) { rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->a; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true; }
                        else if (ins->a == ins->b) { ins->op = IR_CONST_I; ins->imm_u64 = 0u; ins->a = ins->b = ZEUS_IR_NONE; changed = true; }
                        else if (rb_c && (ins->type == IR_I32 || ins->type == IR_I64) &&
                                 (la->op == IR_ADD || la->op == IR_SUB) && la->type == ins->type &&
                                 la->a < fn->inst_count && la->b < fn->inst_count &&
                                 fn->insts[la->b].op == IR_CONST_I) {
                            uint64_t c1 = mask_int(fn->insts[la->b].imm_u64, ins->type);
                            uint32_t base_x = la->a;
                            bool sub_res = true;
                            uint64_t comb = 0u;
                            if (la->op == IR_SUB) {
                                comb = mask_int(c1 + rv, ins->type);
                            } else if (c1 >= rv) {
                                comb = mask_int(c1 - rv, ins->type);
                                sub_res = false;
                            } else {
                                comb = mask_int(rv - c1, ins->type);
                            }
                            if (comb == 0u) {
                                rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = base_x; has_reps = true;
                                zeus_ir_unlink_inst(fn, cur);
                            } else {
                                ZeusIrInst *nc = zeus_ir_alloc_inst(fn, IR_CONST_I, ins->type);
                                nc->imm_u64 = comb;
                                uint32_t cid = nc->id;
                                ins = &fn->insts[cur];
                                zeus_ir_insert_before(fn, cur, cid);
                                ins->op = sub_res ? IR_SUB : IR_ADD;
                                ins->a = base_x;
                                ins->b = cid;
                            }
                            changed = true;
                        }
                    } else if (ins->op == IR_MUL) {
                        if ((rb_c && rv == 0u) || (la_c && lv == 0u)) {
                            ins->op = IR_CONST_I; ins->imm_u64 = 0u; ins->a = ins->b = ZEUS_IR_NONE; changed = true;
                        } else if (rb_c && rv == 1u) {
                            rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->a; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true;
                        } else if (la_c && lv == 1u) {
                            rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->b; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true;
                        } else if (rb_c && rv > 1u && is_pow2_and_log2(rv, &shift_k)) {
                            ZeusIrInst *sc = zeus_ir_alloc_inst(fn, IR_CONST_I, ins->type);
                            sc->imm_u64 = shift_k;
                            uint32_t sid = sc->id;
                            /* Re-fetch ins after possible realloc! */
                            ins = &fn->insts[cur];
                            zeus_ir_insert_before(fn, cur, sid);
                            ins->op = IR_SHL;
                            ins->b = sid;
                            changed = true;
                        }
                    } else if (ins->op == IR_UDIV && rb_c && rv > 0u) {
                        if (rv == 1u) { rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->a; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true; }
                        else if (is_pow2_and_log2(rv, &shift_k)) {
                            ZeusIrInst *sc = zeus_ir_alloc_inst(fn, IR_CONST_I, ins->type);
                            sc->imm_u64 = shift_k;
                            uint32_t sid = sc->id;
                            ins = &fn->insts[cur];
                            zeus_ir_insert_before(fn, cur, sid);
                            ins->op = IR_LSHR;
                            ins->b = sid;
                            changed = true;
                        }
                    } else if (ins->op == IR_UREM && rb_c && rv > 0u) {
                        if (rv == 1u) { ins->op = IR_CONST_I; ins->imm_u64 = 0u; ins->a = ins->b = ZEUS_IR_NONE; changed = true; }
                        else if (is_pow2_and_log2(rv, &shift_k)) {
                            ZeusIrInst *mc = zeus_ir_alloc_inst(fn, IR_CONST_I, ins->type);
                            mc->imm_u64 = rv - 1u;
                            uint32_t mid = mc->id;
                            ins = &fn->insts[cur];
                            zeus_ir_insert_before(fn, cur, mid);
                            ins->op = IR_AND;
                            ins->b = mid;
                            changed = true;
                        }
                    } else if ((ins->op == IR_SDIV || ins->op == IR_SREM) && rb_c && rv > 0u) {
                        if (rv == 1u) {
                            if (ins->op == IR_SDIV) {
                                rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->a; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true;
                            } else {
                                ins->op = IR_CONST_I; ins->imm_u64 = 0u; ins->a = ins->b = ZEUS_IR_NONE; changed = true;
                            }
                        } else if ((ins->type == IR_I32 || ins->type == IR_I64) &&
                                   is_pow2_and_log2(rv, &shift_k)) {
                            uint32_t bits = (ins->type == IR_I64) ? 64u : 32u;
                            uint64_t sign_bit = UINT64_C(1) << (bits - 1u);
                            bool lhs_nonneg = false;
                            if (la->op == IR_ICMP || la->op == IR_FCMP) {
                                lhs_nonneg = true;
                            } else if (la->op == IR_ZEXT && la->a < fn->inst_count &&
                                       zeus_ir_type_bits(fn->insts[la->a].type, NULL) < bits) {
                                lhs_nonneg = true;
                            } else if (la->op == IR_AND && la->b < fn->inst_count &&
                                       fn->insts[la->b].op == IR_CONST_I &&
                                       (fn->insts[la->b].imm_u64 & sign_bit) == 0u) {
                                lhs_nonneg = true;
                            } else if (la->op == IR_LSHR && la->b < fn->inst_count &&
                                       fn->insts[la->b].op == IR_CONST_I &&
                                       (fn->insts[la->b].imm_u64 & (bits - 1u)) >= 1u) {
                                lhs_nonneg = true;
                            }
                            if (lhs_nonneg && shift_k < bits - 1u) {
                                ZeusIrInst *nc = zeus_ir_alloc_inst(fn, IR_CONST_I, ins->type);
                                nc->imm_u64 = (ins->op == IR_SDIV) ? shift_k : (rv - 1u);
                                uint32_t nid = nc->id;
                                ins = &fn->insts[cur];
                                zeus_ir_insert_before(fn, cur, nid);
                                ins->op = (ins->op == IR_SDIV) ? IR_LSHR : IR_AND;
                                ins->b = nid;
                                changed = true;
                            }
                        }
                    } else if (ins->op == IR_AND) {
                        uint64_t all1 = mask_int(~UINT64_C(0), ins->type);
                        if ((rb_c && rv == 0u) || (la_c && lv == 0u)) {
                            ins->op = IR_CONST_I; ins->imm_u64 = 0u; ins->a = ins->b = ZEUS_IR_NONE; changed = true;
                        } else if (ins->a == ins->b || (rb_c && rv == all1) ||
                                   (rb_c && rv == 1u && val_fits_unsigned_bits(fn, ins->a, 1u, 0u))) {
                            rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->a; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true;
                        } else if ((la_c && lv == all1) ||
                                   (la_c && lv == 1u && val_fits_unsigned_bits(fn, ins->b, 1u, 0u))) {
                            rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->b; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true;
                        } else if (la->op == IR_ICMP && rb->op == IR_ICMP) {
                            /* Integer range check folding:
                             *   (x >= lo && x <= hi) -> (uint)(x - lo) <= (uint)(hi - lo) */
                            const ZeusIrInst *c_pair[2] = { la, rb };
                            uint32_t rx = ZEUS_IR_NONE;
                            ZeusIrType rty = IR_VOID;
                            bool have_lo = false, have_hi = false, r_signed = false;
                            int64_t slo = 0, shi = 0;
                            uint64_t ulo = 0u, uhi = 0u;
                            bool rok = true;
                            for (int ci = 0; ci < 2 && rok; ci++) {
                                const ZeusIrInst *cp = c_pair[ci];
                                uint32_t vx = ZEUS_IR_NONE;
                                uint64_t kc = 0u;
                                ZeusIrCmp pred = (ZeusIrCmp)cp->cmp;
                                if (cp->a < fn->inst_count && cp->b < fn->inst_count &&
                                    fn->insts[cp->b].op == IR_CONST_I) {
                                    vx = cp->a;
                                    kc = fn->insts[cp->b].imm_u64;
                                } else if (cp->a < fn->inst_count && cp->b < fn->inst_count &&
                                           fn->insts[cp->a].op == IR_CONST_I) {
                                    vx = cp->b;
                                    kc = fn->insts[cp->a].imm_u64;
                                    switch (pred) {
                                        case IR_CMP_SLT: pred = IR_CMP_SGT; break;
                                        case IR_CMP_SLE: pred = IR_CMP_SGE; break;
                                        case IR_CMP_SGT: pred = IR_CMP_SLT; break;
                                        case IR_CMP_SGE: pred = IR_CMP_SLE; break;
                                        case IR_CMP_ULT: pred = IR_CMP_UGT; break;
                                        case IR_CMP_ULE: pred = IR_CMP_UGE; break;
                                        case IR_CMP_UGT: pred = IR_CMP_ULT; break;
                                        case IR_CMP_UGE: pred = IR_CMP_ULE; break;
                                        default: rok = false; break;
                                    }
                                } else {
                                    rok = false;
                                    break;
                                }
                                ZeusIrType vty = (ZeusIrType)fn->insts[vx].type;
                                if (vty != IR_I32 && vty != IR_I64) { rok = false; break; }
                                if (ci == 0) {
                                    rx = vx;
                                    rty = vty;
                                    r_signed = (pred == IR_CMP_SLT || pred == IR_CMP_SLE ||
                                                pred == IR_CMP_SGT || pred == IR_CMP_SGE);
                                } else if (vx != rx || vty != rty) {
                                    rok = false;
                                    break;
                                }
                                bool is_s = (pred == IR_CMP_SLT || pred == IR_CMP_SLE ||
                                             pred == IR_CMP_SGT || pred == IR_CMP_SGE);
                                if (is_s != r_signed) { rok = false; break; }
                                if (r_signed) {
                                    int64_t sv = sext_int(kc, rty);
                                    int64_t smin = (rty == IR_I32) ? INT32_MIN : INT64_MIN;
                                    int64_t smax = (rty == IR_I32) ? INT32_MAX : INT64_MAX;
                                    if (pred == IR_CMP_SGE) { slo = sv; have_lo = true; }
                                    else if (pred == IR_CMP_SGT && sv < smax) { slo = sv + 1; have_lo = true; }
                                    else if (pred == IR_CMP_SLE) { shi = sv; have_hi = true; }
                                    else if (pred == IR_CMP_SLT && sv > smin) { shi = sv - 1; have_hi = true; }
                                    else { rok = false; }
                                } else {
                                    uint64_t uv = mask_int(kc, rty);
                                    uint64_t umax = mask_int(~UINT64_C(0), rty);
                                    if (pred == IR_CMP_UGE) { ulo = uv; have_lo = true; }
                                    else if (pred == IR_CMP_UGT && uv < umax) { ulo = uv + 1u; have_lo = true; }
                                    else if (pred == IR_CMP_ULE) { uhi = uv; have_hi = true; }
                                    else if (pred == IR_CMP_ULT && uv > 0u) { uhi = uv - 1u; have_hi = true; }
                                    else { rok = false; }
                                }
                            }
                            if (rok && have_lo && have_hi) {
                                uint64_t umax = mask_int(~UINT64_C(0), rty);
                                uint64_t base_lo = 0u, span = 0u;
                                bool valid_span = false;
                                if (r_signed && slo <= shi) {
                                    base_lo = mask_int((uint64_t)slo, rty);
                                    span = mask_int((uint64_t)shi - (uint64_t)slo, rty);
                                    valid_span = (span < umax);
                                } else if (!r_signed && ulo <= uhi) {
                                    base_lo = ulo;
                                    span = uhi - ulo;
                                    valid_span = (span < umax);
                                }
                                if (valid_span) {
                                    uint32_t lhs_id = rx;
                                    if (base_lo != 0u) {
                                        ZeusIrInst *cl = zeus_ir_alloc_inst(fn, IR_CONST_I, rty);
                                        cl->imm_u64 = base_lo;
                                        uint32_t cl_id = cl->id;
                                        zeus_ir_insert_before(fn, cur, cl_id);
                                        ZeusIrInst *sb = zeus_ir_alloc_inst(fn, IR_SUB, rty);
                                        sb->a = rx;
                                        sb->b = cl_id;
                                        lhs_id = sb->id;
                                        zeus_ir_insert_before(fn, cur, lhs_id);
                                    }
                                    ZeusIrInst *cs = zeus_ir_alloc_inst(fn, IR_CONST_I, rty);
                                    cs->imm_u64 = span;
                                    uint32_t cs_id = cs->id;
                                    zeus_ir_insert_before(fn, cur, cs_id);
                                    ins = &fn->insts[cur];
                                    ins->op = IR_ICMP;
                                    ins->cmp = (uint8_t)IR_CMP_ULE;
                                    ins->a = lhs_id;
                                    ins->b = cs_id;
                                    changed = true;
                                }
                            }
                        }
                    } else if (ins->op == IR_OR || ins->op == IR_XOR) {
                        uint64_t all1 = mask_int(~UINT64_C(0), ins->type);
                        if (rb_c && rv == 0u) { rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->a; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true; }
                        else if (la_c && lv == 0u) { rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->b; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true; }
                        else if (ins->op == IR_OR && ((la_c && lv == all1) || (rb_c && rv == all1))) {
                            ins->op = IR_CONST_I; ins->imm_u64 = all1; ins->a = ins->b = ZEUS_IR_NONE; changed = true;
                        } else if (ins->op == IR_OR &&
                                   ((la_c && lv == 1u && val_fits_unsigned_bits(fn, ins->b, 1u, 0u)) ||
                                    (rb_c && rv == 1u && val_fits_unsigned_bits(fn, ins->a, 1u, 0u)))) {
                            ins->op = IR_CONST_I; ins->imm_u64 = 1u; ins->a = ins->b = ZEUS_IR_NONE; changed = true;
                        } else if (ins->op == IR_OR && la->op == IR_ICMP && rb->op == IR_ICMP &&
                                   la->a == rb->a && la->b == rb->b &&
                                   ((la->cmp == IR_CMP_UGT && rb->cmp == IR_CMP_ULT) ||
                                    (la->cmp == IR_CMP_ULT && rb->cmp == IR_CMP_UGT) ||
                                    (la->cmp == IR_CMP_SGT && rb->cmp == IR_CMP_SLT) ||
                                    (la->cmp == IR_CMP_SLT && rb->cmp == IR_CMP_SGT))) {
                            ins->op = IR_ICMP;
                            ins->cmp = (uint8_t)IR_CMP_NE;
                            ins->a = la->a;
                            ins->b = la->b;
                            changed = true;
                        } else if (ins->op == IR_OR && la->op == IR_ICMP && rb->op == IR_ICMP &&
                                   la->cmp == IR_CMP_ULE && rb->cmp == IR_CMP_ULE &&
                                   la->a < fn->inst_count && la->b < fn->inst_count &&
                                   rb->a < fn->inst_count && rb->b < fn->inst_count &&
                                   fn->insts[la->b].op == IR_CONST_I &&
                                   fn->insts[rb->b].op == IR_CONST_I &&
                                   fn->insts[la->b].imm_u64 == fn->insts[rb->b].imm_u64 &&
                                   fn->insts[la->a].op == IR_SUB && fn->insts[rb->a].op == IR_SUB &&
                                   fn->insts[la->a].type == fn->insts[rb->a].type &&
                                   (fn->insts[la->a].type == IR_I32 || fn->insts[la->a].type == IR_I64) &&
                                   fn->insts[la->a].a == fn->insts[rb->a].a &&
                                   fn->insts[la->a].b < fn->inst_count && fn->insts[rb->a].b < fn->inst_count &&
                                   fn->insts[fn->insts[la->a].b].op == IR_CONST_I &&
                                   fn->insts[fn->insts[rb->a].b].op == IR_CONST_I) {
                            /* Power-of-2 bit-pair range merge:
                             *   ((x - A) <=u W) || ((x - B) <=u W) -> (((x | P) - (A | P)) <=u W)
                             * when P = A ^ B is a power of 2 and (A & (P-1)) + W < P
                             * (e.g. ASCII alpha `(c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')`)! */
                            ZeusIrType rty = (ZeusIrType)fn->insts[la->a].type;
                            uint32_t rx = fn->insts[la->a].a;
                            uint64_t a_c = mask_int(fn->insts[fn->insts[la->a].b].imm_u64, rty);
                            uint64_t b_c = mask_int(fn->insts[fn->insts[rb->a].b].imm_u64, rty);
                            uint64_t w_c = mask_int(fn->insts[la->b].imm_u64, rty);
                            uint64_t p_bit = a_c ^ b_c;
                            if (p_bit != 0u && (p_bit & (p_bit - 1u)) == 0u) {
                                uint64_t lo_a = ((a_c & p_bit) == 0u) ? a_c : b_c;
                                uint64_t hi_b = lo_a | p_bit;
                                if ((lo_a & (p_bit - 1u)) <= p_bit - 1u &&
                                    w_c < p_bit && (lo_a & (p_bit - 1u)) + w_c < p_bit) {
                                    uint32_t w_id = la->b;
                                    ZeusIrInst *cp = zeus_ir_alloc_inst(fn, IR_CONST_I, rty);
                                    cp->imm_u64 = p_bit;
                                    uint32_t cp_id = cp->id;
                                    zeus_ir_insert_before(fn, cur, cp_id);
                                    ZeusIrInst *or_i = zeus_ir_alloc_inst(fn, IR_OR, rty);
                                    or_i->a = rx;
                                    or_i->b = cp_id;
                                    uint32_t or_id = or_i->id;
                                    zeus_ir_insert_before(fn, cur, or_id);
                                    ZeusIrInst *ch = zeus_ir_alloc_inst(fn, IR_CONST_I, rty);
                                    ch->imm_u64 = hi_b;
                                    uint32_t ch_id = ch->id;
                                    zeus_ir_insert_before(fn, cur, ch_id);
                                    ZeusIrInst *sb = zeus_ir_alloc_inst(fn, IR_SUB, rty);
                                    sb->a = or_id;
                                    sb->b = ch_id;
                                    uint32_t sb_id = sb->id;
                                    zeus_ir_insert_before(fn, cur, sb_id);
                                    ins = &fn->insts[cur];
                                    ins->op = IR_ICMP;
                                    ins->cmp = (uint8_t)IR_CMP_ULE;
                                    ins->a = sb_id;
                                    ins->b = w_id;
                                    changed = true;
                                }
                            }
                        } else if (ins->a == ins->b) {
                            if (ins->op == IR_OR) {
                                rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->a; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true;
                            } else {
                                ins->op = IR_CONST_I; ins->imm_u64 = 0u; ins->a = ins->b = ZEUS_IR_NONE; changed = true;
                            }
                        } else if (ins->type == IR_I32 || ins->type == IR_I64) {
                            /* Recognize 32/64-bit rotate: (x >> k) |/^ (x << (W - k)) -> IR_ROTR */
                            const ZeusIrInst *rsh = NULL;
                            const ZeusIrInst *lsh = NULL;
                            if (la->op == IR_LSHR && rb->op == IR_SHL) { rsh = la; lsh = rb; }
                            else if (la->op == IR_SHL && rb->op == IR_LSHR) { lsh = la; rsh = rb; }
                            if (rsh != NULL && lsh != NULL &&
                                rsh->type == ins->type && lsh->type == ins->type &&
                                rsh->a == lsh->a) {
                                uint32_t rw = (ins->type == IR_I64) ? 64u : 32u;
                                uint32_t s1 = rsh->b;
                                uint32_t s2 = lsh->b;
                                uint32_t rot_amt = ZEUS_IR_NONE;
                                const ZeusIrInst *i1 = &fn->insts[s1];
                                const ZeusIrInst *i2 = &fn->insts[s2];
                                if (i1->op == IR_CONST_I && i2->op == IR_CONST_I) {
                                    uint64_t k1 = mask_int(i1->imm_u64, ins->type);
                                    uint64_t k2 = mask_int(i2->imm_u64, ins->type);
                                    if (k1 > 0u && k2 > 0u && k1 + k2 == rw) {
                                        rot_amt = s1;
                                    }
                                } else if (i2->op == IR_SUB && i2->b == s1 &&
                                           fn->insts[i2->a].op == IR_CONST_I &&
                                           mask_int(fn->insts[i2->a].imm_u64, ins->type) == rw) {
                                    rot_amt = s1;
                                } else if (i1->op == IR_SUB && i1->b == s2 &&
                                           fn->insts[i1->a].op == IR_CONST_I &&
                                           mask_int(fn->insts[i1->a].imm_u64, ins->type) == rw) {
                                    rot_amt = s1;
                                } else if (ins->op == IR_OR && i1->op == IR_AND && i2->op == IR_AND &&
                                           fn->insts[i1->b].op == IR_CONST_I &&
                                           fn->insts[i2->b].op == IR_CONST_I &&
                                           mask_int(fn->insts[i1->b].imm_u64, ins->type) == rw - 1u &&
                                           mask_int(fn->insts[i2->b].imm_u64, ins->type) == rw - 1u) {
                                    const ZeusIrInst *k2i = &fn->insts[i2->a];
                                    const ZeusIrInst *k1i = &fn->insts[i1->a];
                                    if ((k2i->op == IR_NEG && k2i->a == i1->a) ||
                                        (k2i->op == IR_SUB && k2i->b == i1->a &&
                                         fn->insts[k2i->a].op == IR_CONST_I &&
                                         (mask_int(fn->insts[k2i->a].imm_u64, ins->type) == 0u ||
                                          mask_int(fn->insts[k2i->a].imm_u64, ins->type) == rw))) {
                                        rot_amt = i1->a;
                                    } else if ((k1i->op == IR_NEG && k1i->a == i2->a) ||
                                               (k1i->op == IR_SUB && k1i->b == i2->a &&
                                                fn->insts[k1i->a].op == IR_CONST_I &&
                                                (mask_int(fn->insts[k1i->a].imm_u64, ins->type) == 0u ||
                                                 mask_int(fn->insts[k1i->a].imm_u64, ins->type) == rw))) {
                                        rot_amt = i1->a;
                                    }
                                }
                                if (rot_amt != ZEUS_IR_NONE) {
                                    ins->op = IR_ROTR;
                                    ins->a = rsh->a;
                                    ins->b = rot_amt;
                                    changed = true;
                                }
                            }
                        }
                    } else if ((ins->op == IR_SHL || ins->op == IR_LSHR ||
                                ins->op == IR_ASHR || ins->op == IR_ROTR) &&
                               rb_c && rv == 0u) {
                        rep = cf_ensure_rep(ar, rep, ninst); rep[cur] = ins->a; has_reps = true; zeus_ir_unlink_inst(fn, cur); changed = true;
                    }
                    cur = next;
                    continue;
                }

                /* Cancel round-trip pointer<->integer casts (`ptrtoint(inttoptr(x))` -> `x`
                 * and `inttoptr(ptrtoint(x))` -> `x`), exposing pointer-increment reassociation! */
                if ((ins->op == IR_PTRTOINT || ins->op == IR_INTTOPTR) &&
                    ins->a < fn->inst_count) {
                    const ZeusIrInst *src = &fn->insts[ins->a];
                    if (((ins->op == IR_PTRTOINT && src->op == IR_INTTOPTR) ||
                         (ins->op == IR_INTTOPTR && src->op == IR_PTRTOINT)) &&
                        src->a < fn->inst_count && fn->insts[src->a].type == ins->type) {
                        rep = cf_ensure_rep(ar, rep, ninst);
                        rep[cur] = src->a;
                        has_reps = true;
                        zeus_ir_unlink_inst(fn, cur);
                        changed = true;
                        cur = next;
                        continue;
                    }
                    if (src->op == IR_CONST_I) {
                        uint64_t cv = mask_int(src->imm_u64, src->type);
                        if (cv <= UINT32_MAX) {
                            ins->op = IR_CONST_I;
                            ins->imm_u64 = mask_int(cv, ins->type);
                            ins->a = ZEUS_IR_NONE;
                            changed = true;
                            cur = next;
                            continue;
                        }
                    }
                }

                /* Unary integer / bit-manipulation / conversion folding */
                if ((ins->op == IR_NEG || ins->op == IR_NOT || ins->op == IR_SEXT ||
                     ins->op == IR_ZEXT || ins->op == IR_TRUNC ||
                     ins->op == IR_CLZ || ins->op == IR_CTZ ||
                     ins->op == IR_BSWAP || ins->op == IR_POPCNT) &&
                    fn->insts[ins->a].op == IR_CONST_I) {
                    ZeusIrInst *src = &fn->insts[ins->a];
                    uint64_t v = mask_int(src->imm_u64, src->type);
                    uint64_t res = 0u;
                    if (ins->op == IR_NEG) { res = mask_int(0u - v, ins->type); }
                    else if (ins->op == IR_NOT) { res = mask_int(~v, ins->type); }
                    else if (ins->op == IR_SEXT) { res = mask_int((uint64_t)sext_int(v, src->type), ins->type); }
                    else if (ins->op == IR_ZEXT || ins->op == IR_TRUNC) { res = mask_int(v, ins->type); }
                    else if (ins->op == IR_CLZ) {
                        uint32_t bits = (src->type == IR_I64) ? 64u : 32u;
                        uint32_t c = 0u;
                        for (uint32_t bit = bits; bit > 0u; bit--) {
                            if ((v & (UINT64_C(1) << (bit - 1u))) != 0u) { break; }
                            c++;
                        }
                        res = c;
                    } else if (ins->op == IR_CTZ) {
                        uint32_t bits = (src->type == IR_I64) ? 64u : 32u;
                        uint32_t c = 0u;
                        for (uint32_t bit = 0u; bit < bits; bit++) {
                            if ((v & (UINT64_C(1) << bit)) != 0u) { break; }
                            c++;
                        }
                        res = c;
                    } else if (ins->op == IR_POPCNT) {
                        uint64_t x = v;
                        uint32_t c = 0u;
                        while (x != 0u) { x &= x - 1u; c++; }
                        res = c;
                    } else if (ins->op == IR_BSWAP) {
                        if (src->type == IR_I16) {
                            res = ((v & 0xffu) << 8) | ((v >> 8) & 0xffu);
                        } else if (src->type == IR_I32) {
                            res = ((v & 0x000000ffu) << 24) | ((v & 0x0000ff00u) << 8) |
                                  ((v & 0x00ff0000u) >> 8) | ((v & 0xff000000u) >> 24);
                        } else {
                            res = ((v & UINT64_C(0x00000000000000ff)) << 56) |
                                  ((v & UINT64_C(0x000000000000ff00)) << 40) |
                                  ((v & UINT64_C(0x0000000000ff0000)) << 24) |
                                  ((v & UINT64_C(0x00000000ff000000)) << 8) |
                                  ((v & UINT64_C(0x000000ff00000000)) >> 8) |
                                  ((v & UINT64_C(0x0000ff0000000000)) >> 24) |
                                  ((v & UINT64_C(0x00ff000000000000)) >> 40) |
                                  ((v & UINT64_C(0xff00000000000000)) >> 56);
                        }
                    }
                    ins->op = IR_CONST_I;
                    ins->imm_u64 = res;
                    ins->a = ZEUS_IR_NONE;
                    changed = true;
                    cur = next;
                    continue;
                }

                /* Cancel redundant `zext(trunc(x))` -> `x` when `x` already fits in trunc width
                 * (e.g. `bool` return from inlined helper: `zext(trunc(icmp))` -> `icmp`,
                 * unlocking direct `cmp + b.cond` fusion instead of `cset + uxtb + cbnz`!). */
                if (ins->op == IR_ZEXT && ins->a < fn->inst_count) {
                    const ZeusIrInst *tr = &fn->insts[ins->a];
                    if (tr->op == IR_TRUNC && tr->a < fn->inst_count &&
                        fn->insts[tr->a].type == ins->type) {
                        uint32_t tbits = (tr->type == IR_I8) ? 8u
                                       : ((tr->type == IR_I16) ? 16u
                                       : ((tr->type == IR_I32) ? 32u : 0u));
                        if (tbits > 0u && val_fits_unsigned_bits(fn, tr->a, tbits, 0u)) {
                            rep = cf_ensure_rep(ar, rep, ninst);
                            rep[cur] = tr->a;
                            has_reps = true;
                            zeus_ir_unlink_inst(fn, cur);
                            changed = true;
                            cur = next;
                            continue;
                        }
                    }
                }

                /* Non-negative 32-bit IR_SEXT -> IR_ZEXT (0-instruction no-op on ARM64!) */
                if (ins->op == IR_SEXT && ins->type == IR_I64 &&
                    fn->insts[ins->a].type == IR_I32) {
                    const ZeusIrInst *src = &fn->insts[ins->a];
                    bool non_neg = false;
                    if (src->op == IR_AND && src->b < fn->inst_count &&
                        fn->insts[src->b].op == IR_CONST_I &&
                        (fn->insts[src->b].imm_u64 & 0x80000000u) == 0u) {
                        non_neg = true;
                    } else if (src->op == IR_LSHR && src->b < fn->inst_count &&
                               fn->insts[src->b].op == IR_CONST_I &&
                               (fn->insts[src->b].imm_u64 & 31u) >= 1u) {
                        non_neg = true;
                    } else if (src->op == IR_ZEXT && src->a < fn->inst_count &&
                               (fn->insts[src->a].type == IR_I8 ||
                                fn->insts[src->a].type == IR_I16)) {
                        non_neg = true;
                    } else if (src->op == IR_ICMP || src->op == IR_FCMP) {
                        non_neg = true;
                    }
                    if (non_neg) {
                        ins->op = IR_ZEXT;
                        changed = true;
                    }
                }

                /* Unwrap `br (zext/sext(x)), T, F` -> `br x, T, F` (exposes cmp+br fusion
                 * on `__builtin_expect` / `likely` / `unlikely` which widen bool to long!) */
                if (ins->op == IR_BR && ins->a < fn->inst_count) {
                    const ZeusIrInst *ca = &fn->insts[ins->a];
                    if ((ca->op == IR_ZEXT || ca->op == IR_SEXT) && ca->a < fn->inst_count &&
                        (fn->insts[ca->a].type == IR_I32 || fn->insts[ca->a].type == IR_I64)) {
                        ins->a = ca->a;
                        changed = true;
                    }
                }

                /* Exact IEEE-754 strength reduction: `x / (+-2^k)` -> `x * (+-2^-k)` when both
                 * divisor and reciprocal are strictly normal powers of 2 (bit-exact for ALL
                 * IEEE-754 inputs including subnormals, +-0, +-Inf, NaN!). */
                if (ins->op == IR_FDIV && (ins->type == IR_F32 || ins->type == IR_F64) &&
                    ins->b < fn->inst_count && fn->insts[ins->b].op == IR_CONST_F) {
                    uint64_t cbits = fn->insts[ins->b].imm_u64;
                    bool is_exact_pow2 = false;
                    uint64_t rbits = 0u;
                    double rval = 0.0;
                    if (ins->type == IR_F64) {
                        uint64_t mant = cbits & ((UINT64_C(1) << 52) - 1u);
                        uint64_t exp = (cbits >> 52) & 0x7ffu;
                        if (mant == 0u && exp >= 2u && exp <= 2044u) {
                            rbits = (cbits & (UINT64_C(1) << 63)) | ((2046u - exp) << 52);
                            memcpy(&rval, &rbits, sizeof(rval));
                            is_exact_pow2 = true;
                        }
                    } else {
                        uint32_t fb = (uint32_t)cbits;
                        uint32_t mant = fb & 0x7fffffu;
                        uint32_t exp = (fb >> 23) & 0xffu;
                        if (mant == 0u && exp >= 2u && exp <= 252u) {
                            uint32_t rfb = (fb & 0x80000000u) | ((254u - exp) << 23);
                            float rf = 0.0f;
                            memcpy(&rf, &rfb, sizeof(rf));
                            rbits = (uint64_t)rfb;
                            rval = (double)rf;
                            is_exact_pow2 = true;
                        }
                    }
                    if (is_exact_pow2) {
                        ZeusIrType fty = (ZeusIrType)ins->type;
                        ZeusIrInst *rc = zeus_ir_alloc_inst(fn, IR_CONST_F, fty);
                        rc->imm_u64 = rbits;
                        rc->imm_f64 = rval;
                        uint32_t rcid = rc->id;
                        ins = &fn->insts[cur];
                        zeus_ir_insert_before(fn, cur, rcid);
                        ins->op = IR_FMUL;
                        ins->b = rcid;
                        changed = true;
                    }
                }

                /* Exact IEEE-754 strength reduction: `2.0 * x` / `x * 2.0` -> `x + x`
                 * (bit-exact for all finite values, +-0, subnormals, +-Inf, NaN; 2-cycle FADD vs 3-cycle FMUL!) */
                if (ins->op == IR_FMUL && (ins->type == IR_F32 || ins->type == IR_F64) &&
                    ins->a < fn->inst_count && ins->b < fn->inst_count) {
                    uint64_t two_bits = (ins->type == IR_F64)
                                            ? UINT64_C(0x4000000000000000)
                                            : UINT64_C(0x40000000);
                    if (fn->insts[ins->a].op == IR_CONST_F &&
                        fn->insts[ins->a].imm_u64 == two_bits) {
                        ins->op = IR_FADD;
                        ins->a = ins->b;
                        changed = true;
                    } else if (fn->insts[ins->b].op == IR_CONST_F &&
                               fn->insts[ins->b].imm_u64 == two_bits) {
                        ins->op = IR_FADD;
                        ins->b = ins->a;
                        changed = true;
                    }
                }

                /* ZEUS-053.2: Constant-condition and identical-arm IR_SELECT folding
                 * (eliminates dead 128-bit shift/select scaffolding around umulh in wymix). */
                if (ins->op == IR_SELECT && ins->a < fn->inst_count &&
                    ins->b < fn->inst_count && ins->c < fn->inst_count) {
                    if (fn->insts[ins->a].op == IR_CONST_I) {
                        uint64_t cv = mask_int(fn->insts[ins->a].imm_u64, fn->insts[ins->a].type);
                        rep = cf_ensure_rep(ar, rep, ninst);
                        rep[cur] = (cv != 0u) ? ins->b : ins->c;
                        has_reps = true;
                        zeus_ir_unlink_inst(fn, cur);
                        changed = true;
                        cur = next;
                        continue;
                    }
                    if (ins->b == ins->c) {
                        rep = cf_ensure_rep(ar, rep, ninst);
                        rep[cur] = ins->b;
                        has_reps = true;
                        zeus_ir_unlink_inst(fn, cur);
                        changed = true;
                        cur = next;
                        continue;
                    }
                }

                /* ZEUS-053.1: IR_BR on (x | nonzero_const) is always true — fold condition to 1
                 * so -Wsafec-always-trap diagnoses it and cfg_simplify removes dead fallthrough. */
                if (ins->op == IR_BR && ins->a < fn->inst_count &&
                    fn->insts[ins->a].op == IR_OR) {
                    const ZeusIrInst *ci = &fn->insts[ins->a];
                    bool always_nz = false;
                    if (ci->a < fn->inst_count && fn->insts[ci->a].op == IR_CONST_I &&
                        mask_int(fn->insts[ci->a].imm_u64, ci->type) != 0u) {
                        always_nz = true;
                    } else if (ci->b < fn->inst_count && fn->insts[ci->b].op == IR_CONST_I &&
                               mask_int(fn->insts[ci->b].imm_u64, ci->type) != 0u) {
                        always_nz = true;
                    }
                    if (always_nz) {
                        ZeusIrInst *one = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I32);
                        one->imm_u64 = 1u;
                        uint32_t oid = one->id;
                        ins = &fn->insts[cur];
                        zeus_ir_insert_before(fn, cur, oid);
                        ins->a = oid;
                        changed = true;
                        cur = next;
                        continue;
                    }
                }

                /* Canonicalize `icmp(const, non-const)` -> `icmp(non-const, const)` with swapped
                 * predicate so immediate folding, TBZ/TBNZ, and `== 0`/`!= 0` simplifications fire */
                if (ins->op == IR_ICMP && ins->a < fn->inst_count && ins->b < fn->inst_count &&
                    fn->insts[ins->a].op == IR_CONST_I && fn->insts[ins->b].op != IR_CONST_I) {
                    uint32_t tmp_op = ins->a;
                    ins->a = ins->b;
                    ins->b = tmp_op;
                    switch (ins->cmp) {
                        case IR_CMP_SLT: ins->cmp = IR_CMP_SGT; break;
                        case IR_CMP_SLE: ins->cmp = IR_CMP_SGE; break;
                        case IR_CMP_SGT: ins->cmp = IR_CMP_SLT; break;
                        case IR_CMP_SGE: ins->cmp = IR_CMP_SLE; break;
                        case IR_CMP_ULT: ins->cmp = IR_CMP_UGT; break;
                        case IR_CMP_ULE: ins->cmp = IR_CMP_UGE; break;
                        case IR_CMP_UGT: ins->cmp = IR_CMP_ULT; break;
                        case IR_CMP_UGE: ins->cmp = IR_CMP_ULE; break;
                        default: break;
                    }
                    changed = true;
                }

                /* Simplify redundant `icmp eq/ne (zext/sext(x)), 0`, `icmp eq/ne (trunc(x)), 0`
                 * when `x` is already narrow/boolean, and `icmp ne/eq (icmp/fcmp), 0` */
                if (ins->op == IR_ICMP && (ins->cmp == IR_CMP_NE || ins->cmp == IR_CMP_EQ) &&
                    fn->insts[ins->b].op == IR_CONST_I && fn->insts[ins->b].imm_u64 == 0u) {
                    const ZeusIrInst *lhs_i = &fn->insts[ins->a];
                    if ((lhs_i->op == IR_ZEXT || lhs_i->op == IR_SEXT) &&
                        lhs_i->a < fn->inst_count &&
                        (fn->insts[lhs_i->a].type == IR_I32 ||
                         fn->insts[lhs_i->a].type == IR_I64)) {
                        uint32_t inner_id = lhs_i->a;
                        ZeusIrType inner_ty = fn->insts[inner_id].type;
                        ZeusIrInst *z0 = zeus_ir_alloc_inst(fn, IR_CONST_I, inner_ty);
                        z0->imm_u64 = 0u;
                        uint32_t z0_id = z0->id;
                        ins = &fn->insts[cur];
                        zeus_ir_insert_before(fn, cur, z0_id);
                        ins->a = inner_id;
                        ins->b = z0_id;
                        lhs_i = &fn->insts[inner_id];
                        changed = true;
                    } else if (lhs_i->op == IR_TRUNC && lhs_i->a < fn->inst_count) {
                        uint32_t tbits = (lhs_i->type == IR_I8) ? 8u
                                       : ((lhs_i->type == IR_I16) ? 16u
                                       : ((lhs_i->type == IR_I32) ? 32u : 0u));
                        ZeusIrType inner_ty = fn->insts[lhs_i->a].type;
                        if (tbits > 0u && zeus_ir_type_is_int(inner_ty) &&
                            val_fits_unsigned_bits(fn, lhs_i->a, tbits, 0u)) {
                            uint32_t inner_id = lhs_i->a;
                            ZeusIrInst *z0 = zeus_ir_alloc_inst(fn, IR_CONST_I, inner_ty);
                            z0->imm_u64 = 0u;
                            uint32_t z0_id = z0->id;
                            ins = &fn->insts[cur];
                            zeus_ir_insert_before(fn, cur, z0_id);
                            ins->a = inner_id;
                            ins->b = z0_id;
                            lhs_i = &fn->insts[inner_id];
                            changed = true;
                        }
                    }
                    if (lhs_i->op == IR_XOR && lhs_i->a < fn->inst_count &&
                        lhs_i->b < fn->inst_count &&
                        fn->insts[lhs_i->a].type == fn->insts[lhs_i->b].type &&
                        (fn->insts[lhs_i->a].type == IR_I32 ||
                         fn->insts[lhs_i->a].type == IR_I64)) {
                        ins->a = lhs_i->a;
                        ins->b = lhs_i->b;
                        changed = true;
                        cur = next;
                        continue;
                    }
                    if (ins->cmp == IR_CMP_NE &&
                        (lhs_i->op == IR_ICMP || lhs_i->op == IR_FCMP)) {
                        rep = cf_ensure_rep(ar, rep, ninst);
                        rep[cur] = ins->a;
                        has_reps = true;
                        zeus_ir_unlink_inst(fn, cur);
                        changed = true;
                        cur = next;
                        continue;
                    }
                    if (ins->cmp == IR_CMP_NE && lhs_i->op == IR_PHI &&
                        lhs_i->type == ins->type && lhs_i->arg_count > 0u) {
                        bool all_bool = true;
                        for (uint32_t k = 0u; k < lhs_i->arg_count; k += 2u) {
                            uint32_t pv = fn->arg_pool[lhs_i->arg_start + k + 1u];
                            if (pv >= fn->inst_count) { all_bool = false; break; }
                            const ZeusIrInst *pi = &fn->insts[pv];
                            if (pi->op == IR_CONST_I && pi->imm_u64 <= 1u) { continue; }
                            if (pi->op == IR_ICMP || pi->op == IR_FCMP) { continue; }
                            all_bool = false;
                            break;
                        }
                        if (all_bool) {
                            rep = cf_ensure_rep(ar, rep, ninst);
                            rep[cur] = ins->a;
                            has_reps = true;
                            zeus_ir_unlink_inst(fn, cur);
                            changed = true;
                            cur = next;
                            continue;
                        }
                    }
                    if (ins->cmp == IR_CMP_EQ && lhs_i->op == IR_ICMP) {
                        ZeusIrCmp inv = lhs_i->cmp;
                        switch (lhs_i->cmp) {
                            case IR_CMP_EQ:  inv = IR_CMP_NE;  break;
                            case IR_CMP_NE:  inv = IR_CMP_EQ;  break;
                            case IR_CMP_SLT: inv = IR_CMP_SGE; break;
                            case IR_CMP_SLE: inv = IR_CMP_SGT; break;
                            case IR_CMP_SGT: inv = IR_CMP_SLE; break;
                            case IR_CMP_SGE: inv = IR_CMP_SLT; break;
                            case IR_CMP_ULT: inv = IR_CMP_UGE; break;
                            case IR_CMP_ULE: inv = IR_CMP_UGT; break;
                            case IR_CMP_UGT: inv = IR_CMP_ULE; break;
                            case IR_CMP_UGE: inv = IR_CMP_ULT; break;
                        }
                        ins->cmp = (uint8_t)inv;
                        ins->a = lhs_i->a;
                        ins->b = lhs_i->b;
                        changed = true;
                        cur = next;
                        continue;
                    }
                }

                /* ZEUS-041: Fold tautological self-compares (`x op x`, including identical
                 * PTRTOINT(p) op PTRTOINT(p) from Safe C slice base checks `p < lo`). */
                if (ins->op == IR_ICMP && ins->a < fn->inst_count && ins->b < fn->inst_count) {
                    bool same_val = (ins->a == ins->b);
                    if (!same_val && fn->insts[ins->a].op == IR_PTRTOINT &&
                        fn->insts[ins->b].op == IR_PTRTOINT &&
                        fn->insts[ins->a].a == fn->insts[ins->b].a &&
                        fn->insts[ins->a].a != ZEUS_IR_NONE) {
                        same_val = true;
                    }
                    if (same_val) {
                        bool r = (ins->cmp == IR_CMP_EQ || ins->cmp == IR_CMP_SLE ||
                                  ins->cmp == IR_CMP_SGE || ins->cmp == IR_CMP_ULE ||
                                  ins->cmp == IR_CMP_UGE);
                        ins->op = IR_CONST_I;
                        ins->imm_u64 = r ? 1u : 0u;
                        ins->a = ins->b = ZEUS_IR_NONE;
                        changed = true;
                        cur = next;
                        continue;
                    }
                    /* Stack addresses (IR_ALLOCA) are never NULL; symbols may be weak */
                    if ((ins->cmp == IR_CMP_EQ || ins->cmp == IR_CMP_NE) &&
                        fn->insts[ins->b].op == IR_CONST_I && fn->insts[ins->b].imm_u64 == 0u) {
                        uint32_t pv = ins->a;
                        if (fn->insts[pv].op == IR_PTRTOINT && fn->insts[pv].type == IR_I64 &&
                            fn->insts[pv].a < fn->inst_count) {
                            pv = fn->insts[pv].a;
                        }
                        if (fn->insts[pv].op == IR_ALLOCA) {
                            ins->op = IR_CONST_I;
                            ins->imm_u64 = (ins->cmp == IR_CMP_NE) ? 1u : 0u;
                            ins->a = ins->b = ZEUS_IR_NONE;
                            changed = true;
                            cur = next;
                            continue;
                        }
                    }
                    /* Exact modular identity: (x + c1) ==/!= (x + c2) -> const (c1 ==/!= c2) */
                    if (ins->cmp == IR_CMP_EQ || ins->cmp == IR_CMP_NE) {
                        const ZeusIrInst *ai = &fn->insts[ins->a];
                        const ZeusIrInst *bi = &fn->insts[ins->b];
                        uint32_t abase = ins->a, bbase = ins->b;
                        uint64_t aoff = 0u, boff = 0u;
                        if (ai->op == IR_ADD && ai->a < fn->inst_count && ai->b < fn->inst_count &&
                            fn->insts[ai->b].op == IR_CONST_I) {
                            abase = ai->a;
                            aoff = mask_int(fn->insts[ai->b].imm_u64, ai->type);
                        }
                        if (bi->op == IR_ADD && bi->a < fn->inst_count && bi->b < fn->inst_count &&
                            fn->insts[bi->b].op == IR_CONST_I) {
                            bbase = bi->a;
                            boff = mask_int(fn->insts[bi->b].imm_u64, bi->type);
                        }
                        if (abase == bbase) {
                            bool eq = (aoff == boff);
                            bool r = (ins->cmp == IR_CMP_EQ) ? eq : !eq;
                            ins->op = IR_CONST_I;
                            ins->imm_u64 = r ? 1u : 0u;
                            ins->a = ins->b = ZEUS_IR_NONE;
                            changed = true;
                            cur = next;
                            continue;
                        }
                    }
                    /* Safe C stack-slice bounds: for stack IR_ALLOCA `a` of size `sz`:
                     *   (p + c) <u p  (with c <= sz)  -> 0 (stack objects never wrap 64-bit address space)
                     *   (p + c1) >u (p + c2) (c1 <= c2 <= sz) -> 0 */
                    if (ins->cmp == IR_CMP_ULT || ins->cmp == IR_CMP_UGT) {
                        const ZeusIrInst *ai = &fn->insts[ins->a];
                        const ZeusIrInst *bi = &fn->insts[ins->b];
                        uint32_t abase = ins->a, bbase = ins->b;
                        uint64_t aoff = 0u, boff = 0u;
                        bool aok = true, bok = true;
                        if (ai->op == IR_ADD && ai->a < fn->inst_count && ai->b < fn->inst_count &&
                            fn->insts[ai->b].op == IR_CONST_I) {
                            abase = ai->a;
                            aoff = fn->insts[ai->b].imm_u64;
                        }
                        if (bi->op == IR_ADD && bi->a < fn->inst_count && bi->b < fn->inst_count &&
                            fn->insts[bi->b].op == IR_CONST_I) {
                            bbase = bi->a;
                            boff = fn->insts[bi->b].imm_u64;
                        }
                        if (abase < fn->inst_count && fn->insts[abase].op == IR_PTRTOINT &&
                            fn->insts[abase].a < fn->inst_count) {
                            abase = fn->insts[abase].a;
                        } else {
                            aok = false;
                        }
                        if (bbase < fn->inst_count && fn->insts[bbase].op == IR_PTRTOINT &&
                            fn->insts[bbase].a < fn->inst_count) {
                            bbase = fn->insts[bbase].a;
                        } else {
                            bok = false;
                        }
                        if (aok && bok && abase == bbase &&
                            fn->insts[abase].op == IR_ALLOCA) {
                            uint64_t asz = fn->insts[abase].imm_u64;
                            if (aoff <= asz && boff <= asz) {
                                bool r = (ins->cmp == IR_CMP_ULT) ? (aoff < boff) : (aoff > boff);
                                ins->op = IR_CONST_I;
                                ins->imm_u64 = r ? 1u : 0u;
                                ins->a = ins->b = ZEUS_IR_NONE;
                                changed = true;
                                cur = next;
                                continue;
                            }
                        }
                    }
                }

                /* ARM64 NEON FP16 peephole fusions:
                 *  - FCVTL(GET_HIGH(v)) -> FCVTL2(v)  (single fcvtl2 vD.4s, vN.8h)
                 *  - FCVTL(GET_LOW(v))  -> FCVTL(v)   (single fcvtl  vD.4s, vN.4h, drops fmov)
                 *  - GET_LANE(FCVTL(DUP64(h:i16, eb=2)), 0) -> SCALAR_F16_TO_F32(h) */
                if (ins->op == IR_VNEON && ins->cmp == IR_VNEON_FCVTL_F32_F16 &&
                    ins->a < fn->inst_count) {
                    const ZeusIrInst *sa = &fn->insts[ins->a];
                    if (sa->op == IR_VNEON && sa->cmp == IR_VNEON_GET_HIGH &&
                        sa->a < fn->inst_count && zeus_ir_type_is_vec128(fn->insts[sa->a].type)) {
                        ins->cmp = (uint8_t)IR_VNEON_FCVTL2_F32_F16;
                        ins->a = sa->a;
                        changed = true;
                        cur = next;
                        continue;
                    }
                    if (sa->op == IR_VNEON && sa->cmp == IR_VNEON_GET_LOW &&
                        sa->a < fn->inst_count && zeus_ir_type_is_vec128(fn->insts[sa->a].type)) {
                        ins->a = sa->a;
                        changed = true;
                        cur = next;
                        continue;
                    }
                }
                if (ins->op == IR_VNEON && ins->cmp == IR_VNEON_GET_LANE &&
                    ins->type == IR_F32 && ins->imm_u64 == 0u && ins->a < fn->inst_count) {
                    const ZeusIrInst *sa = &fn->insts[ins->a];
                    if (sa->op == IR_VNEON && sa->cmp == IR_VNEON_FCVTL_F32_F16 &&
                        sa->a < fn->inst_count) {
                        const ZeusIrInst *sb = &fn->insts[sa->a];
                        if (sb->op == IR_VNEON && sb->cmp == IR_VNEON_DUP64 &&
                            sb->imm_u64 == 2u && sb->a < fn->inst_count &&
                            fn->insts[sb->a].type == IR_I16) {
                            ins->cmp = (uint8_t)IR_VNEON_SCALAR_F16_TO_F32;
                            ins->a = sb->a;
                            ins->imm_u64 = 0u;
                            changed = true;
                            cur = next;
                            continue;
                        }
                    }
                }

                /* ICMP constant folding */
                if (ins->op == IR_ICMP && fn->insts[ins->a].op == IR_CONST_I &&
                    fn->insts[ins->b].op == IR_CONST_I) {
                    ZeusIrType cty = fn->insts[ins->a].type;
                    uint64_t lu = mask_int(fn->insts[ins->a].imm_u64, cty);
                    uint64_t ru = mask_int(fn->insts[ins->b].imm_u64, cty);
                    int64_t ls = sext_int(lu, cty);
                    int64_t rs = sext_int(ru, cty);
                    bool r = false;
                    switch (ins->cmp) {
                        case IR_CMP_EQ: r = (lu == ru); break;
                        case IR_CMP_NE: r = (lu != ru); break;
                        case IR_CMP_SLT: r = (ls < rs); break;
                        case IR_CMP_SLE: r = (ls <= rs); break;
                        case IR_CMP_SGT: r = (ls > rs); break;
                        case IR_CMP_SGE: r = (ls >= rs); break;
                        case IR_CMP_ULT: r = (lu < ru); break;
                        case IR_CMP_ULE: r = (lu <= ru); break;
                        case IR_CMP_UGT: r = (lu > ru); break;
                        case IR_CMP_UGE: r = (lu >= ru); break;
                    }
                    ins->op = IR_CONST_I;
                    ins->imm_u64 = r ? 1u : 0u;
                    ins->a = ins->b = ZEUS_IR_NONE;
                    changed = true;
                    cur = next;
                    continue;
                }

                /* Int->FP and FP->FP constant folding (unlocks IPCP exact pow2 fdiv->fmul!) */
                if ((ins->op == IR_SITOFP || ins->op == IR_UITOFP) &&
                    (ins->type == IR_F32 || ins->type == IR_F64) &&
                    ins->a < fn->inst_count && fn->insts[ins->a].op == IR_CONST_I) {
                    const ZeusIrInst *ai = &fn->insts[ins->a];
                    double out = 0.0;
                    if (ins->op == IR_SITOFP) {
                        int64_t sv = 0;
                        if (ai->type == IR_I8) { sv = (int64_t)(int8_t)ai->imm_u64; }
                        else if (ai->type == IR_I16) { sv = (int64_t)(int16_t)ai->imm_u64; }
                        else if (ai->type == IR_I32) { sv = (int64_t)(int32_t)ai->imm_u64; }
                        else { sv = (int64_t)ai->imm_u64; }
                        out = (ins->type == IR_F32) ? (double)(float)sv : (double)sv;
                    } else {
                        uint64_t uv = ai->imm_u64;
                        if (ai->type == IR_I8) { uv &= 0xffu; }
                        else if (ai->type == IR_I16) { uv &= 0xffffu; }
                        else if (ai->type == IR_I32) { uv &= 0xffffffffu; }
                        out = (ins->type == IR_F32) ? (double)(float)uv : (double)uv;
                    }
                    ins->op = IR_CONST_F;
                    ins->imm_f64 = out;
                    ins->imm_u64 = (ins->type == IR_F32)
                                       ? (uint64_t)zeus_f32_to_u32((float)out)
                                       : zeus_f64_to_u64(out);
                    ins->a = ins->b = ZEUS_IR_NONE;
                    changed = true;
                    cur = next;
                    continue;
                }
                if ((ins->op == IR_FEXT || ins->op == IR_FTRUNC) &&
                    (ins->type == IR_F32 || ins->type == IR_F64) &&
                    ins->a < fn->inst_count && fn->insts[ins->a].op == IR_CONST_F) {
                    double v = fn->insts[ins->a].imm_f64;
                    double out = (ins->type == IR_F32) ? (double)(float)v : v;
                    ins->op = IR_CONST_F;
                    ins->imm_f64 = out;
                    ins->imm_u64 = (ins->type == IR_F32)
                                       ? (uint64_t)zeus_f32_to_u32((float)out)
                                       : zeus_f64_to_u64(out);
                    ins->a = ins->b = ZEUS_IR_NONE;
                    changed = true;
                    cur = next;
                    continue;
                }

                /* FP constant folding (preserving exact float32 vs float64 rounding!) */
                if (ins->op >= IR_FADD && ins->op <= IR_FDIV &&
                    fn->insts[ins->a].op == IR_CONST_F && fn->insts[ins->b].op == IR_CONST_F) {
                    double l = fn->insts[ins->a].imm_f64;
                    double r = fn->insts[ins->b].imm_f64;
                    double out = 0.0;
                    if (ins->type == IR_F32) {
                        float lf = (float)l, rf = (float)r, rf_out = 0.0f;
                        if (ins->op == IR_FADD) { rf_out = lf + rf; }
                        else if (ins->op == IR_FSUB) { rf_out = lf - rf; }
                        else if (ins->op == IR_FMUL) { rf_out = lf * rf; }
                        else { rf_out = lf / rf; }
                        out = (double)rf_out;
                    } else {
                        if (ins->op == IR_FADD) { out = l + r; }
                        else if (ins->op == IR_FSUB) { out = l - r; }
                        else if (ins->op == IR_FMUL) { out = l * r; }
                        else { out = l / r; }
                    }
                    ins->op = IR_CONST_F;
                    ins->imm_f64 = out;
                    ins->imm_u64 = (ins->type == IR_F32)
                                       ? (uint64_t)zeus_f32_to_u32((float)out)
                                       : zeus_f64_to_u64(out);
                    ins->a = ins->b = ZEUS_IR_NONE;
                    changed = true;
                }

                cur = next;
            }
        }

        if (changed) {
            if (has_reps && fn->block_count > 1u) {
                /* Reallocate rep only if new insts were added during strength reduction */
                if (fn->inst_count > ninst) {
                    uint32_t *big = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, fn->inst_count);
                    memcpy(big, rep, sizeof(uint32_t) * ninst);
                    for (uint32_t i = ninst; i < fn->inst_count; i++) { big[i] = ZEUS_IR_NONE; }
                    rep = big;
                }
                zeus_opt_apply_replacements(fn, rep);
            }
            any_changed = true;
        } else {
            break;
        }
    }

    return any_changed;
}

/* =========================================================================
 * Pass 3b: Hardware CRC-32 Bitwise Chain Idiom Recognition (-O2, ARM64 +crc)
 *
 * Recognizes an 8-step reflected bitwise CRC-32 chain:
 *   s_{k} = (s_{k-1} & 1) ? ((s_{k-1} >> 1) ^ POLY) : (s_{k-1} >> 1)
 * for IEEE 802.3 (0xedb88320u -> crc32b) or Castagnoli (0x82f63b78u -> crc32cb),
 * replacing all 8 steps with a single hardware IR_CRC32 instruction (100%
 * bit-exact for all 2^32 inputs!).
 * ========================================================================= */

static bool match_crc32_bit_step(const ZeusIrFunc *fn, uint32_t id, uint32_t *out_prev,
                                 uint32_t *out_poly) {
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *sel = &fn->insts[id];
    if (sel->op != IR_SELECT || sel->type != IR_I32 ||
        sel->a >= fn->inst_count || sel->b >= fn->inst_count || sel->c >= fn->inst_count) {
        return false;
    }
    bool xor_is_true = false;
    uint32_t xid = ZEUS_IR_NONE, lid = ZEUS_IR_NONE;
    if (fn->insts[sel->b].op == IR_XOR && fn->insts[sel->c].op == IR_LSHR) {
        xor_is_true = true; xid = sel->b; lid = sel->c;
    } else if (fn->insts[sel->c].op == IR_XOR && fn->insts[sel->b].op == IR_LSHR) {
        xor_is_true = false; xid = sel->c; lid = sel->b;
    } else {
        return false;
    }
    const ZeusIrInst *li = &fn->insts[lid];
    const ZeusIrInst *xi = &fn->insts[xid];
    if (li->type != IR_I32 || li->a >= fn->inst_count || li->b >= fn->inst_count ||
        fn->insts[li->b].op != IR_CONST_I || (fn->insts[li->b].imm_u64 & 31u) != 1u) {
        return false;
    }
    uint32_t prev = li->a;
    uint32_t kid = ZEUS_IR_NONE;
    if (xi->a == lid) { kid = xi->b; }
    else if (xi->b == lid) { kid = xi->a; }
    else { return false; }
    if (kid >= fn->inst_count || fn->insts[kid].op != IR_CONST_I) { return false; }
    uint32_t poly = (uint32_t)fn->insts[kid].imm_u64;
    if (poly != 0xedb88320u && poly != 0x82f63b78u) { return false; }

    /* Verify condition tests `(prev & 1) != 0` (xor_is_true) or `(prev & 1) == 0` (!xor_is_true) */
    uint32_t cid = sel->a;
    bool want_nz = xor_is_true;
    const ZeusIrInst *ci = &fn->insts[cid];
    if (ci->op == IR_ICMP && (ci->cmp == IR_CMP_NE || ci->cmp == IR_CMP_EQ) &&
        ci->a < fn->inst_count && ci->b < fn->inst_count) {
        bool is_ne = (ci->cmp == IR_CMP_NE);
        uint32_t test_v = ZEUS_IR_NONE;
        if (fn->insts[ci->b].op == IR_CONST_I && fn->insts[ci->b].imm_u64 == 0u) {
            test_v = ci->a;
        } else if (fn->insts[ci->a].op == IR_CONST_I && fn->insts[ci->a].imm_u64 == 0u) {
            test_v = ci->b;
        } else {
            return false;
        }
        if (is_ne != want_nz) { return false; }
        cid = test_v;
        ci = &fn->insts[cid];
    } else if (!want_nz) {
        return false;
    }
    if (ci->op != IR_AND || ci->type != IR_I32 ||
        ci->a >= fn->inst_count || ci->b >= fn->inst_count) {
        return false;
    }
    if (!((ci->a == prev && fn->insts[ci->b].op == IR_CONST_I && (uint32_t)fn->insts[ci->b].imm_u64 == 1u) ||
          (ci->b == prev && fn->insts[ci->a].op == IR_CONST_I && (uint32_t)fn->insts[ci->a].imm_u64 == 1u))) {
        return false;
    }
    *out_prev = prev;
    *out_poly = poly;
    return true;
}

bool zeus_opt_pass_crc32_idiom(ZeusIrFunc *fn, const ZeusTarget *target, uint32_t target_features) {
    if (fn == NULL || target == NULL || target->arch != ZEUS_ARCH_ARM64) { return false; }
    bool has_crc = ((target_features & ZEUS_FEAT_ARM64_CRC32) != 0u) ||
                   (target->os == ZEUS_OS_DARWIN &&
                    (target_features & ZEUS_FEAT_ARM64_NO_CRC32) == 0u);
    if (!has_crc) { return false; }

    bool changed = false;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t cur = fn->blocks[b].last_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].prev_inst) {
            if (fn->insts[cur].op != IR_SELECT || fn->insts[cur].type != IR_I32) { continue; }
            uint32_t v = cur;
            uint32_t poly0 = 0u;
            bool ok = true;
            for (int step = 0; step < 8; step++) {
                uint32_t prev = ZEUS_IR_NONE, poly = 0u;
                if (!match_crc32_bit_step(fn, v, &prev, &poly)) { ok = false; break; }
                if (step == 0) { poly0 = poly; }
                else if (poly != poly0) { ok = false; break; }
                if (step < 7 && fn->insts[prev].block_id != b) { ok = false; break; }
                v = prev;
            }
            if (!ok) { continue; }

            /* Optional fusion: if v == (acc ^ byte) where byte is guaranteed 0..255,
             * emit crc32[c]b(acc, byte) directly; otherwise crc32[c]b(v, 0) is exact! */
            uint32_t acc = v;
            uint32_t dat = ZEUS_IR_NONE;
            if (v < fn->inst_count && fn->insts[v].op == IR_XOR && fn->insts[v].type == IR_I32 &&
                fn->insts[v].a < fn->inst_count && fn->insts[v].b < fn->inst_count) {
                uint32_t xa = fn->insts[v].a, xb = fn->insts[v].b;
                if (fn->insts[xb].op == IR_ZEXT && fn->insts[xb].a < fn->inst_count &&
                    fn->insts[fn->insts[xb].a].type == IR_I8) {
                    acc = xa; dat = xb;
                } else if (fn->insts[xa].op == IR_ZEXT && fn->insts[xa].a < fn->inst_count &&
                           fn->insts[fn->insts[xa].a].type == IR_I8) {
                    acc = xb; dat = xa;
                }
            }
            if (dat == ZEUS_IR_NONE) {
                ZeusIrInst *cz = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I32);
                cz->imm_u64 = 0u;
                dat = cz->id;
                zeus_ir_insert_before(fn, cur, dat);
            }
            ZeusIrInst *ci = &fn->insts[cur];
            ci->op = IR_CRC32;
            ci->type = IR_I32;
            ci->cmp = (poly0 == 0xedb88320u) ? 0u : 4u;
            ci->a = acc;
            ci->b = dat;
            ci->c = ZEUS_IR_NONE;
            changed = true;
        }
    }
    return changed;
}

/* =========================================================================
 * Pass 4: Scoped Dominator-Tree GVN / CSE
 * ========================================================================= */

#define GVN_BUCKETS 512u

typedef struct GvnEntry {
    ZeusIrOp op;
    ZeusIrType type;
    ZeusIrCmp cmp;
    uint32_t a;
    uint32_t b;
    uint64_t imm;
    const char *sym_ptr;
    uint32_t inst_id;
    uint32_t bucket;
    uint32_t prev_in_bucket;
} GvnEntry;

typedef struct GvnRelFact {
    uint32_t lo;
    uint32_t hi;
    bool strict; /* true: lo < hi (unsigned); false: lo <= hi (unsigned) */
} GvnRelFact;

typedef struct GvnCtx {
    ZeusIrFunc *fn;
    ZeusArena *ar;
    const CfgInfo *cfg;
    GvnEntry *stack;
    uint32_t stack_len;
    uint32_t stack_cap;
    uint32_t *head;
    uint32_t bucket_mask;
    uint32_t *rep;
    uint8_t *known_bool;    /* 0 = unknown, 1 = known 0, 2 = known 1 */
    uint8_t *known_nonnull; /* 1 = value (or ptrtoint/inttoptr root) proved != 0 */
    uint64_t *known_umin;   /* proven unsigned lower bound [known_umin[v], known_umax[v]] */
    uint64_t *known_umax;
    GvnRelFact rels[64];
    uint32_t rel_len;
    uint32_t orig_ninst;
    bool changed;
} GvnCtx;

static uint32_t gvn_unwrap_ptr_cast(const ZeusIrFunc *fn, uint32_t v) {
    for (uint32_t depth = 0u; depth < 8u && v < fn->inst_count; depth++) {
        const ZeusIrInst *ins = &fn->insts[v];
        if (((ins->op == IR_PTRTOINT && ins->type == IR_I64) ||
             ins->op == IR_INTTOPTR || ins->op == IR_COPY) &&
            ins->a < fn->inst_count) {
            v = ins->a;
            continue;
        }
        break;
    }
    return v;
}

static bool gvn_is_zero_const(const ZeusIrFunc *fn, uint32_t v) {
    uint32_t u = gvn_unwrap_ptr_cast(fn, v);
    return u < fn->inst_count && fn->insts[u].op == IR_CONST_I && fn->insts[u].imm_u64 == 0u;
}

static uint64_t gvn_type_umax(ZeusIrType ty) {
    switch (ty) {
        case IR_I8:  return 0xffu;
        case IR_I16: return 0xffffu;
        case IR_I32: return 0xffffffffu;
        case IR_I64:
        case IR_PTR: return UINT64_MAX;
        default:     return UINT64_MAX;
    }
}

static void gvn_eval_urange(const GvnCtx *ctx, uint32_t v, uint32_t depth,
                            uint64_t *out_min, uint64_t *out_max) {
    const ZeusIrFunc *fn = ctx->fn;
    if (v >= fn->inst_count) { *out_min = 0u; *out_max = UINT64_MAX; return; }
    const ZeusIrInst *ins = &fn->insts[v];
    uint64_t tmax = gvn_type_umax((ZeusIrType)ins->type);
    uint64_t lo = (v < ctx->orig_ninst) ? ctx->known_umin[v] : 0u;
    uint64_t hi = (v < ctx->orig_ninst && ctx->known_umax[v] < tmax) ? ctx->known_umax[v] : tmax;
    if (ins->op == IR_CONST_I) {
        uint64_t c = ins->imm_u64 & tmax;
        *out_min = c;
        *out_max = c;
        return;
    }
    if (depth >= 4u) {
        *out_min = lo;
        *out_max = hi;
        return;
    }
    if (ins->op == IR_COPY || (ins->op == IR_PTRTOINT && ins->type == IR_I64) ||
        ins->op == IR_INTTOPTR) {
        uint64_t alo = 0u, ahi = tmax;
        gvn_eval_urange(ctx, ins->a, depth + 1u, &alo, &ahi);
        if (alo > lo) { lo = alo; }
        if (ahi < hi) { hi = ahi; }
    } else if (ins->op == IR_ZEXT && ins->a < fn->inst_count) {
        uint64_t alo = 0u, ahi = UINT64_MAX;
        gvn_eval_urange(ctx, ins->a, depth + 1u, &alo, &ahi);
        if (alo > lo) { lo = alo; }
        if (ahi < hi) { hi = ahi; }
    } else if (ins->op == IR_AND && ins->b < fn->inst_count &&
               fn->insts[ins->b].op == IR_CONST_I) {
        uint64_t m = fn->insts[ins->b].imm_u64 & tmax;
        if (m < hi) { hi = m; }
    } else if (ins->op == IR_ADD && (ins->type == IR_I32 || ins->type == IR_I64)) {
        uint64_t alo = 0u, ahi = tmax, blo = 0u, bhi = tmax;
        gvn_eval_urange(ctx, ins->a, depth + 1u, &alo, &ahi);
        gvn_eval_urange(ctx, ins->b, depth + 1u, &blo, &bhi);
        if (ahi <= tmax - bhi) {
            uint64_t slo = alo + blo;
            uint64_t shi = ahi + bhi;
            if (slo > lo) { lo = slo; }
            if (shi < hi) { hi = shi; }
        }
    } else if (ins->op == IR_SUB && (ins->type == IR_I32 || ins->type == IR_I64)) {
        /* Campaign 18 P11 (C18-R4): Non-underflowing unsigned difference interval [alo-bhi, ahi-blo] */
        uint64_t alo = 0u, ahi = tmax, blo = 0u, bhi = tmax;
        gvn_eval_urange(ctx, ins->a, depth + 1u, &alo, &ahi);
        gvn_eval_urange(ctx, ins->b, depth + 1u, &blo, &bhi);
        if (alo >= bhi) {
            uint64_t dlo = alo - bhi;
            uint64_t dhi = ahi - blo;
            if (dlo > lo) { lo = dlo; }
            if (dhi < hi) { hi = dhi; }
        }
    } else if (ins->op == IR_SHL && (ins->type == IR_I32 || ins->type == IR_I64) &&
               ins->b < fn->inst_count && fn->insts[ins->b].op == IR_CONST_I) {
        uint32_t bits = (ins->type == IR_I32) ? 32u : 64u;
        uint32_t sh = (uint32_t)(fn->insts[ins->b].imm_u64 & (bits - 1u));
        uint64_t alo = 0u, ahi = tmax;
        gvn_eval_urange(ctx, ins->a, depth + 1u, &alo, &ahi);
        if (sh < bits && ahi <= (tmax >> sh)) {
            uint64_t slo = alo << sh;
            uint64_t shi = ahi << sh;
            if (slo > lo) { lo = slo; }
            if (shi < hi) { hi = shi; }
        }
    } else if (ins->op == IR_MUL && (ins->type == IR_I32 || ins->type == IR_I64) &&
               ins->b < fn->inst_count && fn->insts[ins->b].op == IR_CONST_I) {
        uint64_t k = fn->insts[ins->b].imm_u64 & tmax;
        uint64_t alo = 0u, ahi = tmax;
        gvn_eval_urange(ctx, ins->a, depth + 1u, &alo, &ahi);
        if (k == 0u) {
            lo = 0u;
            hi = 0u;
        } else if (ahi <= tmax / k) {
            uint64_t slo = alo * k;
            uint64_t shi = ahi * k;
            if (slo > lo) { lo = slo; }
            if (shi < hi) { hi = shi; }
        }
    }
    if (lo > hi) { lo = 0u; hi = tmax; }
    *out_min = lo;
    *out_max = hi;
}

static bool gvn_decompose_affine(const ZeusIrFunc *fn, uint32_t v, uint32_t depth,
                                 uint32_t *out_base, uint64_t *out_scale, uint64_t *out_off) {
    if (v >= fn->inst_count || depth > 4u) { return false; }
    const ZeusIrInst *ins = &fn->insts[v];
    if (ins->op == IR_ADD && (ins->type == IR_I32 || ins->type == IR_I64)) {
        uint64_t tmax = gvn_type_umax((ZeusIrType)ins->type);
        if (ins->b < fn->inst_count && fn->insts[ins->b].op == IR_CONST_I) {
            uint64_t c = fn->insts[ins->b].imm_u64 & tmax;
            if (gvn_decompose_affine(fn, ins->a, depth + 1u, out_base, out_scale, out_off)) {
                if (*out_off <= tmax - c) { *out_off += c; return true; }
                return false;
            }
            *out_base = ins->a;
            *out_scale = 1u;
            *out_off = c;
            return true;
        }
        if (ins->a < fn->inst_count && fn->insts[ins->a].op == IR_CONST_I) {
            uint64_t c = fn->insts[ins->a].imm_u64 & tmax;
            if (gvn_decompose_affine(fn, ins->b, depth + 1u, out_base, out_scale, out_off)) {
                if (*out_off <= tmax - c) { *out_off += c; return true; }
                return false;
            }
            *out_base = ins->b;
            *out_scale = 1u;
            *out_off = c;
            return true;
        }
        return false;
    }
    if (ins->op == IR_SHL && (ins->type == IR_I32 || ins->type == IR_I64) &&
        ins->b < fn->inst_count && fn->insts[ins->b].op == IR_CONST_I) {
        uint64_t sh = fn->insts[ins->b].imm_u64;
        if (sh > 0u && sh < 16u) {
            *out_base = ins->a;
            *out_scale = UINT64_C(1) << sh;
            *out_off = 0u;
            return true;
        }
    }
    if (ins->op == IR_MUL && (ins->type == IR_I32 || ins->type == IR_I64) &&
        ins->b < fn->inst_count && fn->insts[ins->b].op == IR_CONST_I) {
        uint64_t k = fn->insts[ins->b].imm_u64 & gvn_type_umax((ZeusIrType)ins->type);
        if (k > 0u && k <= 65536u) {
            *out_base = ins->a;
            *out_scale = k;
            *out_off = 0u;
            return true;
        }
    }
    return false;
}

static bool gvn_rel_proves_ule(const GvnCtx *ctx, uint32_t a, uint32_t b) {
    const ZeusIrFunc *fn = ctx->fn;
    for (uint32_t i = 0u; i < ctx->rel_len; i++) {
        if (ctx->rels[i].lo == a && ctx->rels[i].hi == b) { return true; }
    }
    uint32_t a_base = ZEUS_IR_NONE;
    uint64_t a_scale = 0u, a_off = 0u;
    if (!gvn_decompose_affine(fn, a, 0u, &a_base, &a_scale, &a_off) || a_scale == 0u) {
        return false;
    }
    uint64_t tmax = gvn_type_umax((ZeusIrType)fn->insts[a].type);
    if (a_off > tmax) { return false; }
    for (uint32_t i = 0u; i < ctx->rel_len; i++) {
        if (ctx->rels[i].hi != b) { continue; }
        uint32_t r_base = ZEUS_IR_NONE;
        uint64_t r_scale = 0u, r_off = 0u;
        if (!gvn_decompose_affine(fn, ctx->rels[i].lo, 0u, &r_base, &r_scale, &r_off)) {
            continue;
        }
        if (r_scale != a_scale || r_off > tmax) { continue; }
        uint64_t rmin = 0u, rmax = tmax;
        gvn_eval_urange(ctx, r_base, 0u, &rmin, &rmax);
        if (rmax > tmax / a_scale || rmax * a_scale > tmax - r_off) { continue; }
        for (uint32_t j = 0u; j < ctx->rel_len; j++) {
            if (ctx->rels[j].lo == a_base && ctx->rels[j].hi == r_base) {
                uint64_t max_allowed = ctx->rels[j].strict ? (r_off + a_scale) : r_off;
                if (a_off <= max_allowed) {
                    if (ctx->rels[j].strict) {
                        if (rmax > 0u && (rmax - 1u) * a_scale <= tmax - a_off) {
                            return true;
                        }
                    } else if (rmax * a_scale <= tmax - a_off) {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

static ZeusIrCmp gvn_invert_icmp(ZeusIrCmp c) {
    switch (c) {
        case IR_CMP_EQ:  return IR_CMP_NE;
        case IR_CMP_NE:  return IR_CMP_EQ;
        case IR_CMP_SLT: return IR_CMP_SGE;
        case IR_CMP_SGE: return IR_CMP_SLT;
        case IR_CMP_SLE: return IR_CMP_SGT;
        case IR_CMP_SGT: return IR_CMP_SLE;
        case IR_CMP_ULT: return IR_CMP_UGE;
        case IR_CMP_UGE: return IR_CMP_ULT;
        case IR_CMP_ULE: return IR_CMP_UGT;
        case IR_CMP_UGT: return IR_CMP_ULE;
    }
    return IR_CMP_NE;
}

static uint32_t gvn_hash(const GvnEntry *k, uint32_t mask) {
    uint64_t h = ((uint64_t)k->op * 2654435761ULL) ^ ((uint64_t)k->type << 7) ^
                 ((uint64_t)k->cmp << 13) ^ ((uint64_t)k->a * 0x9e3779b1ULL) ^
                 ((uint64_t)k->b * 0x85ebca77ULL) ^ k->imm ^ (uintptr_t)k->sym_ptr;
    return (uint32_t)((h ^ (h >> 17) ^ (h >> 33)) & mask);
}

bool zeus_opt_is_gvn_eligible(ZeusIrOp op) {
    switch (op) {
        case IR_CONST_I:
        case IR_CONST_F:
        case IR_SYM_ADDR:
        case IR_GLOBAL_ADDR:
        case IR_TLS_ADDR:
        case IR_ADD:
        case IR_SUB:
        case IR_MUL:
        case IR_UMULH:
        case IR_SMULH:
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

bool zeus_opt_is_safe_div_rem(const ZeusIrFunc *fn, const ZeusIrInst *ins) {
    if (ins->op != IR_SDIV && ins->op != IR_UDIV &&
        ins->op != IR_SREM && ins->op != IR_UREM) {
        return false;
    }
    if (ins->b >= fn->inst_count || fn->insts[ins->b].op != IR_CONST_I) {
        return false;
    }
    uint64_t d = mask_int(fn->insts[ins->b].imm_u64, ins->type);
    if (d == 0u) { return false; }
    if (ins->op == IR_SDIV || ins->op == IR_SREM) {
        if (sext_int(d, ins->type) == -1) { return false; }
    }
    return true;
}

static bool is_commutative_op(ZeusIrOp op, ZeusIrCmp cmp) {
    if (op == IR_ADD || op == IR_MUL || op == IR_UMULH || op == IR_SMULH ||
        op == IR_AND || op == IR_OR || op == IR_XOR ||
        op == IR_FADD || op == IR_FMUL) {
        return true;
    }
    if ((op == IR_ICMP || op == IR_FCMP) && (cmp == IR_CMP_EQ || cmp == IR_CMP_NE)) {
        return true;
    }
    return false;
}

static void gvn_walk(GvnCtx *ctx, uint32_t bb) {
    uint32_t mark = ctx->stack_len;
    ZeusIrFunc *fn = ctx->fn;

    uint32_t cur = fn->blocks[bb].first_inst;
    while (cur != ZEUS_IR_NONE) {
        uint32_t next = fn->insts[cur].next_inst;
        ZeusIrInst *ins = &fn->insts[cur];
        if (ctx->changed) {
            zeus_opt_rewrite_inst_operands(fn, ins, ctx->rep);
        }

        /* Propagate dominating branch condition truths into IR_SELECT and IR_BR */
        if (ins->op == IR_SELECT && ins->a < ctx->orig_ninst && ctx->known_bool[ins->a] != 0u) {
            uint32_t repl = (ctx->known_bool[ins->a] == 2u) ? ins->b : ins->c;
            ctx->rep[cur] = repl;
            zeus_ir_unlink_inst(fn, cur);
            ctx->changed = true;
            cur = next;
            continue;
        }
        if (ins->op == IR_BR && ins->a < ctx->orig_ninst && ctx->known_bool[ins->a] != 0u) {
            uint64_t kval = (ctx->known_bool[ins->a] == 2u) ? 1u : 0u;
            ZeusIrInst *ci = zeus_ir_alloc_inst(fn, IR_CONST_I, IR_I32);
            ci->imm_u64 = kval;
            uint32_t cid = ci->id;
            zeus_ir_insert_before(fn, cur, cid);
            fn->insts[cur].a = cid;
            ctx->changed = true;
            cur = next;
            continue;
        }

        /* Campaign 14: Fold duplicate null/zero checks across ptr vs ptrtoint and eq vs ne
         * (eliminates duplicate cbz/cmp pairs in Safe C hot paths!). */
        if (ins->op == IR_ICMP && ins->a < fn->inst_count && ins->b < fn->inst_count) {
            bool fold_hit = false;
            uint64_t fold_val = 0u;
            uint32_t nz_v = ZEUS_IR_NONE;
            bool is_zero_cmp = false;
            if (gvn_is_zero_const(fn, ins->b)) {
                nz_v = ins->a;
                is_zero_cmp = true;
            } else if (gvn_is_zero_const(fn, ins->a) &&
                       (ins->cmp == IR_CMP_EQ || ins->cmp == IR_CMP_NE || ins->cmp == IR_CMP_ULT)) {
                nz_v = ins->b;
                is_zero_cmp = true;
            }
            if (is_zero_cmp && nz_v < fn->inst_count) {
                uint32_t base_v = gvn_unwrap_ptr_cast(fn, nz_v);
                if ((nz_v < ctx->orig_ninst && ctx->known_nonnull[nz_v] != 0u) ||
                    (base_v < ctx->orig_ninst && ctx->known_nonnull[base_v] != 0u)) {
                    if (ins->cmp == IR_CMP_EQ) {
                        fold_hit = true;
                        fold_val = 0u;
                    } else if (ins->cmp == IR_CMP_NE ||
                               (ins->cmp == IR_CMP_UGT && nz_v == ins->a) ||
                               (ins->cmp == IR_CMP_ULT && nz_v == ins->b)) {
                        fold_hit = true;
                        fold_val = 1u;
                    }
                }
            }
            /* Campaign 16 P1: Unsigned interval & relational range propagation across dom tree */
            if (!fold_hit &&
                (ins->cmp == IR_CMP_ULT || ins->cmp == IR_CMP_ULE ||
                 ins->cmp == IR_CMP_UGT || ins->cmp == IR_CMP_UGE) &&
                (fn->insts[ins->a].type == IR_I32 || fn->insts[ins->a].type == IR_I64)) {
                uint64_t lmin = 0u, lmax = UINT64_MAX, rmin = 0u, rmax = UINT64_MAX;
                gvn_eval_urange(ctx, ins->a, 0u, &lmin, &lmax);
                gvn_eval_urange(ctx, ins->b, 0u, &rmin, &rmax);
                if (ins->cmp == IR_CMP_ULT) {
                    if (lmax < rmin) { fold_hit = true; fold_val = 1u; }
                    else if (lmin >= rmax || gvn_rel_proves_ule(ctx, ins->b, ins->a)) {
                        fold_hit = true; fold_val = 0u;
                    }
                } else if (ins->cmp == IR_CMP_ULE) {
                    if (lmax <= rmin || gvn_rel_proves_ule(ctx, ins->a, ins->b)) {
                        fold_hit = true; fold_val = 1u;
                    } else if (lmin > rmax) { fold_hit = true; fold_val = 0u; }
                } else if (ins->cmp == IR_CMP_UGT) {
                    if (lmin > rmax) { fold_hit = true; fold_val = 1u; }
                    else if (lmax <= rmin || gvn_rel_proves_ule(ctx, ins->a, ins->b)) {
                        fold_hit = true; fold_val = 0u;
                    }
                } else if (ins->cmp == IR_CMP_UGE) {
                    if (lmin >= rmax || gvn_rel_proves_ule(ctx, ins->b, ins->a)) {
                        fold_hit = true; fold_val = 1u;
                    } else if (lmax < rmin) { fold_hit = true; fold_val = 0u; }
                }
            }
            /* Also check if inverse ICMP is already dominating with known_bool! */
            if (!fold_hit) {
                GvnEntry ikey;
                ikey.op = IR_ICMP;
                ikey.type = ins->type;
                ikey.cmp = gvn_invert_icmp((ZeusIrCmp)ins->cmp);
                ikey.a = ins->a;
                ikey.b = ins->b;
                ikey.imm = 0u;
                ikey.sym_ptr = NULL;
                ikey.inst_id = ZEUS_IR_NONE;
                if (is_commutative_op(ikey.op, ikey.cmp) && ikey.a > ikey.b) {
                    uint32_t tmp = ikey.a;
                    ikey.a = ikey.b;
                    ikey.b = tmp;
                }
                uint32_t ibkt = gvn_hash(&ikey, ctx->bucket_mask);
                for (uint32_t idx = ctx->head[ibkt]; idx != ZEUS_IR_NONE;
                     idx = ctx->stack[idx].prev_in_bucket) {
                    const GvnEntry *e = &ctx->stack[idx];
                    if (e->op == ikey.op && e->type == ikey.type && e->cmp == ikey.cmp &&
                        e->a == ikey.a && e->b == ikey.b &&
                        e->inst_id < ctx->orig_ninst && ctx->known_bool[e->inst_id] != 0u) {
                        fold_hit = true;
                        fold_val = (ctx->known_bool[e->inst_id] == 2u) ? 0u : 1u;
                        break;
                    }
                }
            }
            if (fold_hit) {
                ins->op = IR_CONST_I;
                ins->type = IR_I32;
                ins->a = ZEUS_IR_NONE;
                ins->b = ZEUS_IR_NONE;
                ins->c = ZEUS_IR_NONE;
                ins->imm_u64 = fold_val;
                ctx->changed = true;
                cur = next;
                continue;
            }
        }

        if (zeus_opt_is_gvn_eligible(ins->op) || zeus_opt_is_safe_div_rem(fn, ins)) {
            GvnEntry key;
            key.op = ins->op;
            key.type = ins->type;
            key.cmp = (ins->op == IR_ICMP || ins->op == IR_FCMP || ins->op == IR_CRC32)
                          ? ins->cmp : IR_CMP_EQ;
            key.a = ins->a;
            key.b = ins->b;
            key.imm = (ins->op == IR_CONST_I || ins->op == IR_CONST_F) ? ins->imm_u64 : 0u;
            key.sym_ptr = zeus_ir_op_is_sym_addr((ZeusIrOp)ins->op) ? ins->sym.ptr : NULL;
            key.inst_id = cur;
            if (is_commutative_op(key.op, key.cmp) && key.a > key.b) {
                uint32_t tmp = key.a;
                key.a = key.b;
                key.b = tmp;
            }

            uint32_t bkt = gvn_hash(&key, ctx->bucket_mask);
            uint32_t found = ZEUS_IR_NONE;
            for (uint32_t idx = ctx->head[bkt]; idx != ZEUS_IR_NONE;
                 idx = ctx->stack[idx].prev_in_bucket) {
                const GvnEntry *e = &ctx->stack[idx];
                if (e->op == key.op && e->type == key.type && e->cmp == key.cmp &&
                    e->a == key.a && e->b == key.b && e->imm == key.imm &&
                    e->sym_ptr == key.sym_ptr) {
                    found = e->inst_id;
                    break;
                }
            }
            if (found != ZEUS_IR_NONE) {
                ctx->rep[cur] = found;
                zeus_ir_unlink_inst(fn, cur);
                ctx->changed = true;
            } else {
                if (ctx->stack_len >= ctx->stack_cap) {
                    uint32_t nc = ctx->stack_cap != 0u ? ctx->stack_cap * 2u : 64u;
                    GvnEntry *ns = ZEUS_ARENA_NEW_ARRAY(ctx->ar, GvnEntry, nc);
                    if (ctx->stack_len > 0u) {
                        memcpy(ns, ctx->stack, sizeof(GvnEntry) * ctx->stack_len);
                    }
                    ctx->stack = ns;
                    ctx->stack_cap = nc;
                }
                key.bucket = bkt;
                key.prev_in_bucket = ctx->head[bkt];
                ctx->head[bkt] = ctx->stack_len;
                ctx->stack[ctx->stack_len++] = key;
            }
        }

        cur = next;
    }

    uint32_t br_cond = ZEUS_IR_NONE;
    uint32_t br_t = ZEUS_IR_NONE;
    uint32_t br_f = ZEUS_IR_NONE;
    uint32_t last_id = fn->blocks[bb].last_inst;
    if (last_id != ZEUS_IR_NONE && fn->insts[last_id].op == IR_BR) {
        uint32_t ca = fn->insts[last_id].a;
        if (ca < ctx->orig_ninst && fn->insts[last_id].b != fn->insts[last_id].c) {
            br_cond = ca;
            br_t = fn->insts[last_id].b;
            br_f = fn->insts[last_id].c;
        }
    }

    for (uint32_t child = ctx->cfg->dom_child[bb]; child != ZEUS_IR_NONE;
         child = ctx->cfg->dom_sibling[child]) {
        uint8_t saved_kb = 0u;
        bool pushed_kb = false;
        uint32_t nn_id0 = ZEUS_IR_NONE, nn_id1 = ZEUS_IR_NONE;
        uint8_t saved_nn0 = 0u, saved_nn1 = 0u;
        uint32_t rng_id0 = ZEUS_IR_NONE, rng_id1 = ZEUS_IR_NONE;
        uint64_t saved_umin0 = 0u, saved_umax0 = UINT64_MAX;
        uint64_t saved_umin1 = 0u, saved_umax1 = UINT64_MAX;
        uint32_t saved_rel_len = ctx->rel_len;
        if (br_cond != ZEUS_IR_NONE && (child == br_t || child == br_f)) {
            uint32_t pcnt = ctx->cfg->pred_off[child + 1u] - ctx->cfg->pred_off[child];
            if (pcnt == 1u) {
                bool on_true = (child == br_t);
                saved_kb = ctx->known_bool[br_cond];
                ctx->known_bool[br_cond] = on_true ? 2u : 1u;
                pushed_kb = true;
                const ZeusIrInst *ci = &fn->insts[br_cond];
                uint32_t proved_nz = ZEUS_IR_NONE;
                if (ci->op == IR_ICMP && ci->a < fn->inst_count && ci->b < fn->inst_count) {
                    if (gvn_is_zero_const(fn, ci->b)) {
                        if ((ci->cmp == IR_CMP_EQ && !on_true) ||
                            ((ci->cmp == IR_CMP_NE || ci->cmp == IR_CMP_UGT) && on_true)) {
                            proved_nz = ci->a;
                        }
                    } else if (gvn_is_zero_const(fn, ci->a)) {
                        if ((ci->cmp == IR_CMP_EQ && !on_true) ||
                            ((ci->cmp == IR_CMP_NE || ci->cmp == IR_CMP_ULT) && on_true)) {
                            proved_nz = ci->b;
                        }
                    }
                    ZeusIrCmp eff_cmp = on_true ? (ZeusIrCmp)ci->cmp : gvn_invert_icmp((ZeusIrCmp)ci->cmp);
                    if ((eff_cmp == IR_CMP_ULT || eff_cmp == IR_CMP_ULE ||
                         eff_cmp == IR_CMP_UGT || eff_cmp == IR_CMP_UGE) &&
                        (fn->insts[ci->a].type == IR_I32 || fn->insts[ci->a].type == IR_I64)) {
                        uint32_t lo_v = (eff_cmp == IR_CMP_ULT || eff_cmp == IR_CMP_ULE) ? ci->a : ci->b;
                        uint32_t hi_v = (eff_cmp == IR_CMP_ULT || eff_cmp == IR_CMP_ULE) ? ci->b : ci->a;
                        bool strict = (eff_cmp == IR_CMP_ULT || eff_cmp == IR_CMP_UGT);
                        uint64_t lmin = 0u, lmax = UINT64_MAX, hmin = 0u, hmax = UINT64_MAX;
                        gvn_eval_urange(ctx, lo_v, 0u, &lmin, &lmax);
                        gvn_eval_urange(ctx, hi_v, 0u, &hmin, &hmax);
                        if (lo_v < ctx->orig_ninst && fn->insts[lo_v].op != IR_CONST_I) {
                            uint64_t new_hi = strict ? (hmax > 0u ? hmax - 1u : 0u) : hmax;
                            if (new_hi < ctx->known_umax[lo_v]) {
                                rng_id0 = lo_v;
                                saved_umin0 = ctx->known_umin[lo_v];
                                saved_umax0 = ctx->known_umax[lo_v];
                                ctx->known_umax[lo_v] = new_hi;
                            }
                        }
                        if (hi_v < ctx->orig_ninst && fn->insts[hi_v].op != IR_CONST_I) {
                            uint64_t new_lo = strict ? (lmin < UINT64_MAX ? lmin + 1u : UINT64_MAX) : lmin;
                            if (new_lo > ctx->known_umin[hi_v]) {
                                rng_id1 = hi_v;
                                saved_umin1 = ctx->known_umin[hi_v];
                                saved_umax1 = ctx->known_umax[hi_v];
                                ctx->known_umin[hi_v] = new_lo;
                            }
                        }
                        if (ctx->rel_len < 64u && fn->insts[lo_v].op != IR_CONST_I &&
                            fn->insts[hi_v].op != IR_CONST_I) {
                            ctx->rels[ctx->rel_len].lo = lo_v;
                            ctx->rels[ctx->rel_len].hi = hi_v;
                            ctx->rels[ctx->rel_len].strict = strict;
                            ctx->rel_len++;
                        }
                    }
                } else if (on_true && (ci->type == IR_PTR || ci->type == IR_I64 || ci->type == IR_I32)) {
                    proved_nz = br_cond;
                }
                if (proved_nz < fn->inst_count) {
                    uint32_t base_nz = gvn_unwrap_ptr_cast(fn, proved_nz);
                    if (proved_nz < ctx->orig_ninst) {
                        nn_id0 = proved_nz;
                        saved_nn0 = ctx->known_nonnull[nn_id0];
                        ctx->known_nonnull[nn_id0] = 1u;
                    }
                    if (base_nz < ctx->orig_ninst && base_nz != nn_id0) {
                        nn_id1 = base_nz;
                        saved_nn1 = ctx->known_nonnull[nn_id1];
                        ctx->known_nonnull[nn_id1] = 1u;
                    }
                }
            }
        }
        gvn_walk(ctx, child);
        ctx->rel_len = saved_rel_len;
        if (rng_id1 != ZEUS_IR_NONE) {
            ctx->known_umin[rng_id1] = saved_umin1;
            ctx->known_umax[rng_id1] = saved_umax1;
        }
        if (rng_id0 != ZEUS_IR_NONE) {
            ctx->known_umin[rng_id0] = saved_umin0;
            ctx->known_umax[rng_id0] = saved_umax0;
        }
        if (nn_id1 != ZEUS_IR_NONE) { ctx->known_nonnull[nn_id1] = saved_nn1; }
        if (nn_id0 != ZEUS_IR_NONE) { ctx->known_nonnull[nn_id0] = saved_nn0; }
        if (pushed_kb) {
            ctx->known_bool[br_cond] = saved_kb;
        }
    }

    while (ctx->stack_len > mark) {
        ctx->stack_len--;
        const GvnEntry *e = &ctx->stack[ctx->stack_len];
        ctx->head[e->bucket] = e->prev_in_bucket;
    }
}

bool zeus_opt_pass_gvn_cse(ZeusIrFunc *fn, ZeusArena *ar, const CfgInfo *cfg_in) {
    if (fn->block_count == 0u || fn->inst_count == 0u) { return false; }
    CfgInfo cfg_local;
    const CfgInfo *cfgp = cfg_in;
    if (cfgp == NULL) {
        zeus_opt_cfg_build(fn, ar, &cfg_local);
        cfgp = &cfg_local;
    }

    GvnCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fn = fn;
    ctx.ar = ar;
    ctx.cfg = cfgp;
    uint32_t nbuckets = GVN_BUCKETS;
    while (nbuckets < (1u << 18) && nbuckets < fn->inst_count * 2u) {
        nbuckets *= 2u;
    }
    ctx.bucket_mask = nbuckets - 1u;
    ctx.head = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, nbuckets);
    memset(ctx.head, 0xff, sizeof(uint32_t) * nbuckets);
    ctx.orig_ninst = fn->inst_count;
    ctx.rep = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, fn->inst_count);
    memset(ctx.rep, 0xff, sizeof(uint32_t) * fn->inst_count);
    ctx.known_bool = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, fn->inst_count);
    ctx.known_nonnull = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, fn->inst_count);
    ctx.known_umin = ZEUS_ARENA_NEW_ARRAY(ar, uint64_t, fn->inst_count);
    ctx.known_umax = ZEUS_ARENA_ALLOC_ARRAY(ar, uint64_t, fn->inst_count);
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        ctx.known_umax[i] = UINT64_MAX;
    }
    ctx.stack_cap = fn->inst_count > 64u ? fn->inst_count : 64u;
    ctx.stack = ZEUS_ARENA_ALLOC_ARRAY(ar, GvnEntry, ctx.stack_cap);

    gvn_walk(&ctx, 0u);
    if (ctx.changed && fn->block_count > 1u) {
        if (fn->inst_count > ctx.orig_ninst) {
            uint32_t *nrep = ZEUS_ARENA_ALLOC_ARRAY(ar, uint32_t, fn->inst_count);
            memcpy(nrep, ctx.rep, sizeof(uint32_t) * ctx.orig_ninst);
            memset(nrep + ctx.orig_ninst, 0xff, sizeof(uint32_t) * (fn->inst_count - ctx.orig_ninst));
            ctx.rep = nrep;
        }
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

