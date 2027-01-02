#include "backend/x86_64/x86_64_internal.h"

bool zeus_x64_val_already_zext64(const ZeusIrFunc *fn, uint32_t id, ZeusIrType src_ty,
                                   uint32_t vis[6], uint32_t vis_cnt) {
    if (id >= fn->inst_count) { return false; }
    for (uint32_t k = 0u; k < vis_cnt; k++) {
        if (vis[k] == id) { return true; }
    }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_LOAD &&
        (ins->type == IR_I8 || ins->type == IR_I16 || ins->type == IR_I32)) {
        return true;
    }
    if (ins->op == IR_TRUNC &&
        (ins->type == IR_I8 || ins->type == IR_I16 || ins->type == IR_I32)) {
        return true;
    }
    if (src_ty == IR_I32 && ins->type == IR_I32) {
        switch (ins->op) {
            case IR_ADD: case IR_SUB: case IR_MUL: case IR_UMULH: case IR_SMULH:
            case IR_SDIV: case IR_UDIV: case IR_SREM: case IR_UREM:
            case IR_AND: case IR_OR: case IR_XOR:
            case IR_SHL: case IR_LSHR: case IR_ASHR: case IR_ROTR:
            case IR_ICMP: case IR_FCMP: case IR_SELECT:
            case IR_SEXT: case IR_ZEXT: case IR_TRUNC:
            case IR_CLZ: case IR_CTZ: case IR_POPCNT: case IR_BSWAP:
            case IR_FPTOSI: case IR_FPTOUI:
                return true;
            default: break;
        }
    }
    uint64_t max_v = (src_ty == IR_I8) ? 0xffu : ((src_ty == IR_I16) ? 0xffffu : UINT32_MAX);
    if (ins->op == IR_CONST_I && ins->imm_u64 <= max_v) { return true; }
    if (ins->op == IR_PHI && ins->arg_count > 0u && vis_cnt < 6u) {
        vis[vis_cnt] = id;
        for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
            uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
            if (!zeus_x64_val_already_zext64(fn, pv, src_ty, vis, vis_cnt + 1u)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

bool zeus_x64_is_remat_inttoptr_const(const ZeusIrFunc *fn, uint32_t id, uint64_t *out_v) {
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_INTTOPTR && ins->a < fn->inst_count && fn->insts[ins->a].op == IR_CONST_I) {
        uint64_t cv = fn->insts[ins->a].imm_u64;
        int64_t sv = (int64_t)cv;
        if (cv <= UINT32_MAX || (sv >= INT32_MIN && sv <= INT32_MAX)) {
            if (out_v != NULL) { *out_v = cv; }
            return true;
        }
    }
    return false;
}


bool zeus_x64_is_imm32_val(const ZeusIrFunc *fn, uint32_t id, bool is64, int32_t *out_imm) {
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_INTTOPTR && ins->a < fn->inst_count && fn->insts[ins->a].op == IR_CONST_I) {
        ins = &fn->insts[ins->a];
    }
    if (ins->op != IR_CONST_I) { return false; }
    if (!is64) {
        *out_imm = (int32_t)(uint32_t)ins->imm_u64;
        return true;
    }
    int64_t sv = (int64_t)ins->imm_u64;
    if (sv >= INT32_MIN && sv <= INT32_MAX) {
        *out_imm = (int32_t)sv;
        return true;
    }
    return false;
}


bool zeus_x64_is_spilled_gp(const X64FnGen *g, uint32_t id) {
    if (id >= g->fn->inst_count) { return false; }
    if (eff_val_reg(g, id) >= 0 || g->val_off[id] <= 0) { return false; }
    const ZeusIrInst *ins = &g->fn->insts[id];
    ZeusIrOp op = (ZeusIrOp)ins->op;
    /* Rematerialized PTRTOINT(ALLOCA) and INTTOPTR(CONST_I) are never stored to val_off! */
    if (op == IR_PTRTOINT && ins->a < g->fn->inst_count &&
        g->fn->insts[ins->a].op == IR_ALLOCA) {
        return false;
    }
    if (zeus_x64_is_remat_inttoptr_const(g->fn, id, NULL)) {
        return false;
    }
    return op != IR_ALLOCA && op != IR_CONST_I && op != IR_CONST_F &&
           op != IR_SYM_ADDR && op != IR_GLOBAL_ADDR && op != IR_TLS_ADDR &&
           op != IR_BLOCK_ADDR;
}

bool zeus_x64_const_fits_store_imm(const ZeusIrFunc *fn, uint32_t id, uint32_t bytes,
                                     int32_t *out_imm) {
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_INTTOPTR && ins->a < fn->inst_count && fn->insts[ins->a].op == IR_CONST_I) {
        ins = &fn->insts[ins->a];
    }
    if (ins->op != IR_CONST_I) { return false; }
    if (bytes <= 4u) {
        *out_imm = (int32_t)(uint32_t)ins->imm_u64;
        return true;
    }
    int64_t sv = (int64_t)ins->imm_u64;
    if (sv >= INT32_MIN && sv <= INT32_MAX) {
        *out_imm = (int32_t)sv;
        return true;
    }
    return false;
}


bool zeus_x64_is_fused_cmp(const X64FnGen *g, uint32_t cmp_id, uint32_t br_id) {
    if (cmp_id >= g->fn->inst_count || g->use_cnt[cmp_id] != 1u) { return false; }
    const ZeusIrInst *ci = &g->fn->insts[cmp_id];
    if (ci->next_inst != br_id) { return false; }
    if (ci->op == IR_ICMP) { return true; }
    if (ci->op == IR_FCMP) {
        ZeusIrCmp c = (ZeusIrCmp)ci->cmp;
        return c != IR_CMP_EQ && c != IR_CMP_NE;
    }
    return false;
}


/* Match [base + disp32] from a single-use adjacent INTTOPTR(ADD(PTRTOINT(base), imm32)) chain */
bool zeus_x64_match_mem_addr(const X64FnGen *g, uint32_t mem_id, uint32_t ptr_id,
                               uint32_t *out_base_id, int32_t *out_disp,
                               bool *out_is_rbp_alloca) {
    const ZeusIrFunc *fn = g->fn;
    uint32_t n = fn->inst_count;
    *out_is_rbp_alloca = false;
    *out_base_id = ptr_id;
    *out_disp = 0;
    if (ptr_id >= n) { return false; }
    const ZeusIrInst *pi = &fn->insts[ptr_id];
    if (pi->op == IR_ALLOCA && pi->a <= 16u) {
        *out_is_rbp_alloca = true;
        *out_disp = -g->alloca_off[ptr_id];
        return true;
    }
    if (g->opt_level == ZEUS_OPT_O0 || pi->op != IR_INTTOPTR || g->use_cnt[ptr_id] != 1u ||
        pi->next_inst != mem_id) {
        return false;
    }
    uint32_t add_id = pi->a;
    if (add_id >= n) { return false; }
    const ZeusIrInst *ai = &fn->insts[add_id];
    if ((ai->op != IR_ADD && ai->op != IR_SUB) || g->use_cnt[add_id] != 1u ||
        ai->next_inst != ptr_id) {
        return false;
    }
    uint32_t base_op = ai->a;
    int32_t disp = 0;
    if (zeus_x64_is_imm32_val(fn, ai->b, true, &disp)) {
        if (ai->op == IR_SUB) {
            if (disp == INT32_MIN) { return false; }
            disp = -disp;
        }
    } else if (ai->op == IR_ADD && zeus_x64_is_imm32_val(fn, ai->a, true, &disp)) {
        base_op = ai->b;
    } else {
        return false;
    }
    if (base_op >= n) { return false; }
    const ZeusIrInst *bi = &fn->insts[base_op];
    if (bi->op == IR_PTRTOINT && bi->a < n) {
        uint32_t real_base = bi->a;
        if (fn->insts[real_base].op == IR_ALLOCA && fn->insts[real_base].a <= 16u) {
            int64_t tot = -(int64_t)g->alloca_off[real_base] + (int64_t)disp;
            if (tot >= INT32_MIN && tot <= INT32_MAX) {
                *out_is_rbp_alloca = true;
                *out_disp = (int32_t)tot;
                return true;
            }
        }
        /* Only unwrap PTRTOINT to its input when single-use & immediately adjacent;
         * otherwise base_op itself is the live SSA value (and already shares reg if aliased)! */
        if (g->use_cnt[base_op] == 1u && bi->next_inst == add_id) {
            *out_base_id = real_base;
            *out_disp = disp;
            return true;
        }
    }
    *out_base_id = base_op;
    *out_disp = disp;
    return true;
}


bool zeus_x64_match_sib_addr(const X64FnGen *g, uint32_t mem_id, uint32_t ptr_id,
                               X64SibMatch *out) {
    const ZeusIrFunc *fn = g->fn;
    uint32_t n = fn->inst_count;
    if (g->opt_level == ZEUS_OPT_O0 || ptr_id >= n) { return false; }
    const ZeusIrInst *pi = &fn->insts[ptr_id];
    if (pi->op != IR_INTTOPTR || g->use_cnt[ptr_id] != 1u || pi->next_inst != mem_id) {
        return false;
    }
    uint32_t add_id = pi->a;
    if (add_id >= n) { return false; }
    const ZeusIrInst *ai = &fn->insts[add_id];
    if ((ai->op != IR_ADD && ai->op != IR_SUB) || ai->type != IR_I64 ||
        g->use_cnt[add_id] != 1u || ai->next_inst != ptr_id) {
        return false;
    }

    uint32_t fused[6];
    uint32_t fcnt = 0u;
    fused[fcnt++] = ptr_id;
    fused[fcnt++] = add_id;

    int32_t disp = 0;
    uint32_t inner_add_id = add_id;
    int32_t outer_imm = 0;
    /* Optional outer +disp / -disp: add(add(base, idx*scale), imm32) */
    if (zeus_x64_is_imm32_val(fn, ai->b, true, &outer_imm) && ai->a < n &&
        fn->insts[ai->a].op == IR_ADD && fn->insts[ai->a].type == IR_I64 &&
        g->use_cnt[ai->a] == 1u) {
        uint32_t nxt = fn->insts[ai->a].next_inst;
        if (nxt != add_id && nxt < n && fn->insts[nxt].op == IR_CONST_I) {
            nxt = fn->insts[nxt].next_inst;
        }
        if (nxt == add_id && !(ai->op == IR_SUB && outer_imm == INT32_MIN)) {
            disp = (ai->op == IR_SUB) ? -outer_imm : outer_imm;
            inner_add_id = ai->a;
            ai = &fn->insts[inner_add_id];
            fused[fcnt++] = inner_add_id;
        }
    } else if (ai->op == IR_ADD && zeus_x64_is_imm32_val(fn, ai->a, true, &outer_imm) && ai->b < n &&
               fn->insts[ai->b].op == IR_ADD && fn->insts[ai->b].type == IR_I64 &&
               g->use_cnt[ai->b] == 1u) {
        uint32_t nxt = fn->insts[ai->b].next_inst;
        if (nxt != add_id && nxt < n && fn->insts[nxt].op == IR_CONST_I) {
            nxt = fn->insts[nxt].next_inst;
        }
        if (nxt == add_id) {
            disp = outer_imm;
            inner_add_id = ai->b;
            ai = &fn->insts[inner_add_id];
            fused[fcnt++] = inner_add_id;
        }
    }

    if (ai->op != IR_ADD) { return false; }
    uint32_t aa = ai->a, ab = ai->b;
    if (aa >= n || ab >= n) { return false; }

    /* Identify which side is base vs index/shifted-index.
     * Supports BOTH PTRTOINT(base) + idx AND LICM-hoisted IR_I64 base + idx! */
    uint32_t p2i_id = ZEUS_IR_NONE;
    uint32_t base_id = aa;
    uint32_t off_id = ab;
    if (fn->insts[aa].op == IR_PTRTOINT && fn->insts[aa].a < n) {
        p2i_id = aa;
        base_id = aa;
        off_id = ab;
    } else if (fn->insts[ab].op == IR_PTRTOINT && fn->insts[ab].a < n) {
        p2i_id = ab;
        base_id = ab;
        off_id = aa;
    } else if (fn->insts[aa].type == IR_I64 && fn->insts[ab].type == IR_I64 &&
               fn->insts[aa].op != IR_CONST_I && fn->insts[ab].op != IR_CONST_I) {
        if (fn->insts[aa].op == IR_SHL && fn->insts[ab].op != IR_SHL) {
            base_id = ab;
            off_id = aa;
        } else {
            base_id = aa;
            off_id = ab;
        }
    } else {
        return false;
    }

    uint32_t expected_prev = inner_add_id;
    bool is_rbp_alloca = false;
    if (p2i_id != ZEUS_IR_NONE && g->use_cnt[p2i_id] == 1u &&
        fn->insts[p2i_id].next_inst == expected_prev) {
        base_id = fn->insts[p2i_id].a;
        fused[fcnt++] = p2i_id;
        expected_prev = p2i_id;
        if (fn->insts[base_id].op == IR_ALLOCA && fn->insts[base_id].a <= 16u) {
            int64_t tot = -(int64_t)g->alloca_off[base_id] + (int64_t)disp;
            if (tot >= INT32_MIN && tot <= INT32_MAX) {
                is_rbp_alloca = true;
                disp = (int32_t)tot;
            }
        }
    }

    uint32_t idx_id = off_id;
    uint8_t scale = 0u;
    const ZeusIrInst *oi = &fn->insts[off_id];
    /* Also allow off_id = ADD(SHL(idx, 1..3), imm32) when outer disp == 0 */
    if (disp == 0 && (oi->op == IR_ADD || oi->op == IR_SUB) && oi->type == IR_I64 &&
        g->use_cnt[off_id] == 1u && fcnt < 5u) {
        int32_t oimm = 0;
        uint32_t sub_shl = ZEUS_IR_NONE;
        if (zeus_x64_is_imm32_val(fn, oi->b, true, &oimm) && !(oi->op == IR_SUB && oimm == INT32_MIN)) {
            sub_shl = oi->a;
            if (oi->op == IR_SUB) { oimm = -oimm; }
        } else if (oi->op == IR_ADD && zeus_x64_is_imm32_val(fn, oi->a, true, &oimm)) {
            sub_shl = oi->b;
        }
        if (sub_shl < n) {
            uint32_t nxt = oi->next_inst;
            if (nxt != expected_prev && nxt < n && fn->insts[nxt].op == IR_CONST_I) {
                nxt = fn->insts[nxt].next_inst;
            }
            if (nxt == expected_prev) {
                disp = oimm;
                fused[fcnt++] = off_id;
                expected_prev = off_id;
                off_id = sub_shl;
                idx_id = sub_shl;
                oi = &fn->insts[off_id];
            }
        }
    }

    if (oi->op == IR_SHL && oi->type == IR_I64 && g->use_cnt[off_id] == 1u &&
        oi->b < n && fn->insts[oi->b].op == IR_CONST_I &&
        fn->insts[oi->b].imm_u64 >= 1u && fn->insts[oi->b].imm_u64 <= 3u &&
        oi->a < n && fn->insts[oi->a].type == IR_I64) {
        uint32_t nxt = oi->next_inst;
        if (nxt != expected_prev && nxt < n && fn->insts[nxt].op == IR_CONST_I) {
            nxt = fn->insts[nxt].next_inst;
        }
        if (nxt == expected_prev && fcnt < 6u) {
            scale = (uint8_t)fn->insts[oi->b].imm_u64;
            idx_id = oi->a;
            fused[fcnt++] = off_id;
        }
    }

    if (fn->insts[idx_id].type != IR_I64 || fn->insts[idx_id].op == IR_CONST_I ||
        fn->insts[idx_id].op == IR_ALLOCA) {
        return false;
    }
    if (fn->insts[mem_id].op == IR_STORE) {
        uint32_t sv = fn->insts[mem_id].b;
        for (uint32_t k = 0u; k < fcnt; k++) {
            if (sv == fused[k]) { return false; }
        }
    }

    out->base_id = base_id;
    out->idx_id = idx_id;
    out->scale_shift = scale;
    out->disp = disp;
    out->is_rbp_alloca = is_rbp_alloca;
    out->fused_cnt = fcnt;
    for (uint32_t k = 0u; k < fcnt; k++) { out->fused[k] = fused[k]; }
    return true;
}

/* Match general scaled-index LEA: ADD(base, SHL(idx, 1..3)) or ADD(ADD(base, SHL(idx, 1..3)), imm32) */
bool zeus_x64_match_lea_sib_add(const X64FnGen *g, uint32_t add_id,
                                  uint32_t *out_base, uint32_t *out_idx,
                                  uint8_t *out_scale, int32_t *out_disp,
                                  uint32_t out_fused[2], uint32_t *out_fcnt) {
    const ZeusIrFunc *fn = g->fn;
    uint32_t n = fn->inst_count;
    if (g->opt_level == ZEUS_OPT_O0 || add_id >= n) { return false; }
    const ZeusIrInst *ai = &fn->insts[add_id];
    ZeusIrType ty = (ZeusIrType)ai->type;
    if ((ai->op != IR_ADD && ai->op != IR_SUB) || (ty != IR_I32 && ty != IR_I64)) {
        return false;
    }
    uint32_t fcnt = 0u;
    int32_t disp = 0;
    uint32_t core_id = add_id;
    int32_t imm = 0;
    bool is64 = (ty == IR_I64);
    if (zeus_x64_is_imm32_val(fn, ai->b, is64, &imm) && ai->a < n &&
        fn->insts[ai->a].op == IR_ADD && fn->insts[ai->a].type == ty &&
        g->use_cnt[ai->a] == 1u && g->skip_inst[ai->a] == 0u &&
        !(ai->op == IR_SUB && imm == INT32_MIN)) {
        uint32_t nxt = fn->insts[ai->a].next_inst;
        if (nxt != add_id && nxt < n && fn->insts[nxt].op == IR_CONST_I) {
            nxt = fn->insts[nxt].next_inst;
        }
        if (nxt == add_id) {
            disp = (ai->op == IR_SUB) ? -imm : imm;
            core_id = ai->a;
            ai = &fn->insts[core_id];
            out_fused[fcnt++] = core_id;
        }
    }
    if (ai->op != IR_ADD || ai->a >= n || ai->b >= n) { return false; }
    for (int side = 0; side < 2; side++) {
        uint32_t shl_id = (side == 0) ? ai->b : ai->a;
        uint32_t base_id = (side == 0) ? ai->a : ai->b;
        if (fn->insts[base_id].op == IR_CONST_I) { continue; }
        const ZeusIrInst *si = &fn->insts[shl_id];
        if (si->op == IR_SHL && si->type == ty && g->use_cnt[shl_id] == 1u &&
            g->skip_inst[shl_id] == 0u && si->a < n && si->b < n &&
            fn->insts[si->b].op == IR_CONST_I &&
            fn->insts[si->b].imm_u64 >= 1u && fn->insts[si->b].imm_u64 <= 3u &&
            fn->insts[si->a].type == ty && fn->insts[si->a].op != IR_CONST_I) {
            uint32_t nxt = si->next_inst;
            if (nxt != core_id && nxt < n && fn->insts[nxt].op == IR_CONST_I) {
                nxt = fn->insts[nxt].next_inst;
            }
            if (nxt == core_id) {
                out_fused[fcnt++] = shl_id;
                *out_base = base_id;
                *out_idx = si->a;
                *out_scale = (uint8_t)fn->insts[si->b].imm_u64;
                *out_disp = disp;
                *out_fcnt = fcnt;
                return true;
            }
        }
    }
    return false;
}

bool zeus_x64_reg_is_callee_saved(int8_t reg, bool is_fp, bool is_win) {
    if (reg < 0) { return false; }
    if (is_fp) {
        return is_win && reg >= 6;
    }
    if (reg == (int8_t)X64_RBX || reg == (int8_t)X64_R12 || reg == (int8_t)X64_R13 ||
        reg == (int8_t)X64_R14 || reg == (int8_t)X64_R15) {
        return true;
    }
    return is_win && (reg == (int8_t)X64_RSI || reg == (int8_t)X64_RDI);
}

bool zeus_x64_bb_starts_with_phi(const ZeusIrFunc *fn, uint32_t bb) {
    uint32_t f = fn->blocks[bb].first_inst;
    return f != ZEUS_IR_NONE && fn->insts[f].op == IR_PHI;
}

bool zeus_x64_block_is_frameless_safe(const X64FnGen *g, uint32_t bb,
                                        uint32_t deferred_arg_mask,
                                        uint32_t def_gp_mask, uint32_t def_fp_mask,
                                        bool is_ret_bb) {
    const ZeusIrFunc *fn = g->fn;
    uint32_t last = fn->blocks[bb].last_inst;
    if (last == ZEUS_IR_NONE) { return false; }
    if (is_ret_bb && fn->insts[last].op != IR_RET) { return false; }
    for (uint32_t cur = fn->blocks[bb].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        ZeusIrOp op = (ZeusIrOp)ins->op;
        if (op == IR_NOP || op == IR_CONST_I || op == IR_CONST_F) { continue; }
        if (op == IR_ARG) { continue; }
        if (op == IR_CALL || op == IR_ALLOCA || op == IR_DYN_ALLOCA ||
            op == IR_VA_START || op == IR_VA_ARG || op == IR_FRAME_ADDR || op == IR_SRET_PTR ||
            op == IR_PHI || op == IR_SWITCH || op == IR_INDIRECT_BR ||
            op == IR_ATOMIC_LOAD16 || op == IR_ATOMIC_STORE16 || op == IR_ATOMIC_CAS16 ||
            op == IR_CPUID || op == IR_GS_LOAD ||
            op == IR_TLS_ADDR) {
            return false;
        }
        /* Reject implicit fixed-register / scratch clobbers of deferred incoming arg regs */
        if ((def_gp_mask & (1u << X64_RDX)) != 0u &&
            (op == IR_SDIV || op == IR_UDIV || op == IR_SREM || op == IR_UREM ||
             op == IR_UMULH || op == IR_SMULH)) {
            return false;
        }
        if ((def_gp_mask & (1u << X64_RCX)) != 0u &&
            (op == IR_SHL || op == IR_LSHR || op == IR_ASHR || op == IR_ROTR) &&
            (ins->b >= fn->inst_count || fn->insts[ins->b].op != IR_CONST_I)) {
            return false;
        }
        if ((def_fp_mask & ((1u << X64_XMM0) | (1u << X64_XMM1))) != 0u &&
            (zeus_ir_type_is_float((ZeusIrType)ins->type) ||
             zeus_ir_type_is_vec((ZeusIrType)ins->type) ||
             op == IR_FCMP || op == IR_VSTORE || op == IR_FPTOSI || op == IR_FPTOUI ||
             (ins->a < fn->inst_count &&
              (zeus_ir_type_is_float((ZeusIrType)fn->insts[ins->a].type) ||
               zeus_ir_type_is_vec((ZeusIrType)fn->insts[ins->a].type))) ||
             (ins->b < fn->inst_count &&
              (zeus_ir_type_is_float((ZeusIrType)fn->insts[ins->b].type) ||
               zeus_ir_type_is_vec((ZeusIrType)fn->insts[ins->b].type))))) {
            return false;
        }
        /* Check destination does not touch stack or callee-saved or deferred incoming arg regs */
        if (ins->type != IR_VOID && g->skip_inst[cur] != 1u) {
            bool is_fp = zeus_ir_type_is_float((ZeusIrType)ins->type) ||
                         zeus_ir_type_is_vec((ZeusIrType)ins->type);
            int8_t r = is_fp ? g->val_xmm[cur] : g->val_reg[cur];
            bool fused_cmp = ((op == IR_ICMP || op == IR_FCMP) &&
                              ins->next_inst != ZEUS_IR_NONE &&
                              fn->insts[ins->next_inst].op == IR_BR &&
                              fn->insts[ins->next_inst].a == cur &&
                              g->use_cnt[cur] == 1u);
            if (!fused_cmp) {
                if (r < 0 || zeus_x64_reg_is_callee_saved(r, is_fp, g->is_win)) { return false; }
                if (is_fp && ((def_fp_mask & (1u << (uint32_t)r)) != 0u)) { return false; }
                if (!is_fp && ((def_gp_mask & (1u << (uint32_t)r)) != 0u)) { return false; }
            }
        }
        /* Check operands do not touch stack or callee-saved regs (unless deferred IR_ARG) */
        uint32_t ops[3] = {
            ins->a, ins->b,
            (op == IR_SELECT || op == IR_VSELECT || op == IR_CAS || op == IR_ATOMIC_CAS16 ||
             op == IR_CPUID) ? ins->c : ZEUS_IR_NONE
        };
        if (op == IR_JMP) { ops[0] = ZEUS_IR_NONE; }
        else if (op == IR_BR) { ops[1] = ZEUS_IR_NONE; }
        for (int k = 0; k < 3; k++) {
            uint32_t oid = ops[k];
            if (oid >= fn->inst_count) { continue; }
            const ZeusIrInst *oi = &fn->insts[oid];
            if (oi->op == IR_CONST_I || oi->op == IR_CONST_F) { continue; }
            if (oi->op == IR_ALLOCA) { return false; }
            if (oi->op == IR_ARG) {
                uint32_t aidx = (uint32_t)oi->imm_u64;
                if (aidx < 32u && (deferred_arg_mask & (1u << aidx)) != 0u) {
                    continue;
                }
            }
            bool o_fp = zeus_ir_type_is_float((ZeusIrType)oi->type) ||
                        zeus_ir_type_is_vec((ZeusIrType)oi->type);
            int8_t or_ = o_fp ? g->val_xmm[oid] : g->val_reg[oid];
            if (or_ < 0 || zeus_x64_reg_is_callee_saved(or_, o_fp, g->is_win)) {
                return false;
            }
        }
    }
    return true;
}


bool zeus_x64_premark_fusions(X64FnGen *g, bool has_ra) {
    const ZeusIrFunc *fn = g->fn;
    const ZeusTarget *target = g->target;
    ZeusOptLevel opt_level = g->opt_level;
    uint16_t inline_math_mask = g->inline_math_mask;
    bool is_win = g->is_win;
    ZeusObjImage *obj = g->obj;
    uint32_t ninst = fn->inst_count > 0u ? fn->inst_count : 1u;
    /* Pre-mark folded [base+disp32], SIB [base+idx*scale], fused ICMP+SELECT, and FMA3 */
    if (opt_level >= ZEUS_OPT_O1) {
        for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
            for (uint32_t cur = fn->blocks[bi].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op == IR_LOAD || ins->op == IR_STORE) {
                    uint32_t base_id = ZEUS_IR_NONE;
                    int32_t disp = 0;
                    bool is_rbp = false;
                    X64SibMatch sm;
                    if (zeus_x64_match_mem_addr(g, cur, ins->a, &base_id, &disp, &is_rbp) &&
                        ins->a < fn->inst_count && fn->insts[ins->a].op == IR_INTTOPTR) {
                        uint32_t p = ins->a;
                        uint32_t a = fn->insts[p].a;
                        g->skip_inst[p] = 1u;
                        g->skip_inst[a] = 1u;
                    } else if (zeus_x64_match_sib_addr(g, cur, ins->a, &sm)) {
                        for (uint32_t k = 0u; k < sm.fused_cnt; k++) {
                            g->skip_inst[sm.fused[k]] = 1u;
                        }
                        g->skip_inst[cur] = 4u; /* SIB load/store */
                    }
                } else if (ins->op == IR_ICMP && g->skip_inst[cur] == 0u && g->use_cnt[cur] >= 1u) {
                    ZeusIrType oty = (ins->a < fn->inst_count) ? (ZeusIrType)fn->insts[ins->a].type : IR_VOID;
                    int32_t imm_dummy = 0;
                    bool imm_b = zeus_x64_is_imm32_val(fn, ins->b, ir_type_is_64(oty), &imm_dummy);
                    if ((oty == IR_I32 || oty == IR_I64 || oty == IR_PTR) &&
                        (g->val_reg[ins->a] >= 0 || g->val_reg[ins->b] >= 0 || imm_b)) {
                        uint32_t p = ins->next_inst;
                        bool skipped_any = false;
                        bool walk_ok = true;
                        while (p != ZEUS_IR_NONE &&
                               !(fn->insts[p].op == IR_SELECT && fn->insts[p].a == cur)) {
                            const ZeusIrInst *pi = &fn->insts[p];
                            ZeusIrOp pop = (ZeusIrOp)pi->op;
                            if (pi->a == cur || pi->b == cur || pi->c == cur ||
                                g->skip_inst[p] != 0u ||
                                g->val_reg[ins->a] < 0 || (!imm_b && g->val_reg[ins->b] < 0)) {
                                walk_ok = false;
                                break;
                            }
                            if (pop != IR_ADD && pop != IR_SUB && pop != IR_MUL &&
                                pop != IR_AND && pop != IR_OR && pop != IR_XOR &&
                                pop != IR_SHL && pop != IR_LSHR && pop != IR_ASHR &&
                                pop != IR_NEG && pop != IR_NOT && pop != IR_SEXT &&
                                pop != IR_ZEXT && pop != IR_TRUNC && pop != IR_PTRTOINT &&
                                pop != IR_INTTOPTR && pop != IR_COPY) {
                                walk_ok = false;
                                break;
                            }
                            if (g->val_reg[p] >= 0 &&
                                (g->val_reg[p] == g->val_reg[ins->a] ||
                                 (!imm_b && g->val_reg[p] == g->val_reg[ins->b]))) {
                                walk_ok = false;
                                break;
                            }
                            skipped_any = true;
                            p = pi->next_inst;
                        }
                        if (walk_ok && p != ZEUS_IR_NONE && g->skip_inst[p] == 0u) {
                            uint32_t first_sel = p;
                            uint32_t sel_cnt = 1u;
                            uint32_t s = fn->insts[first_sel].next_inst;
                            while (s != ZEUS_IR_NONE && fn->insts[s].op == IR_SELECT &&
                                   fn->insts[s].a == cur && g->skip_inst[s] == 0u) {
                                if (g->val_reg[s] < 0 || g->val_reg[fn->insts[s].b] < 0 ||
                                    g->val_reg[fn->insts[s].c] < 0) {
                                    break;
                                }
                                sel_cnt++;
                                s = fn->insts[s].next_inst;
                            }
                            if (sel_cnt == g->use_cnt[cur]) {
                                g->skip_inst[cur] = 1u;
                                g->skip_inst[first_sel] = 2u; /* Fused ICMP + CMOVcc */
                                /* Also fold single-use preceding IR_AND(x, mask32) when comparing == 0 / != 0 */
                                if (sel_cnt == 1u && imm_b && imm_dummy == 0 &&
                                    (ins->cmp == IR_CMP_EQ || ins->cmp == IR_CMP_NE) &&
                                    ins->a < fn->inst_count && g->use_cnt[ins->a] == 1u &&
                                    g->skip_inst[ins->a] == 0u && fn->insts[ins->a].op == IR_AND) {
                                    const ZeusIrInst *ai = &fn->insts[ins->a];
                                    uint32_t anxt = ai->next_inst;
                                    if (anxt != cur && anxt < fn->inst_count &&
                                        fn->insts[anxt].op == IR_CONST_I) {
                                        anxt = fn->insts[anxt].next_inst;
                                    }
                                    if (anxt == cur && (ai->type == IR_I32 || ai->type == IR_I64)) {
                                        uint32_t cid = ZEUS_IR_NONE;
                                        if (ai->b < fn->inst_count && fn->insts[ai->b].op == IR_CONST_I) {
                                            cid = ai->b;
                                        } else if (ai->a < fn->inst_count && fn->insts[ai->a].op == IR_CONST_I) {
                                            cid = ai->a;
                                        }
                                        if (cid != ZEUS_IR_NONE &&
                                            (ai->type == IR_I32 || fn->insts[cid].imm_u64 <= UINT32_MAX)) {
                                            g->skip_inst[ins->a] = 1u;
                                        }
                                    }
                                }
                                uint32_t s2 = fn->insts[first_sel].next_inst;
                                for (uint32_t k = 1u; k < sel_cnt; k++) {
                                    g->skip_inst[s2] = 6u; /* Reuse CMP flags for adjacent CMOVcc */
                                    s2 = fn->insts[s2].next_inst;
                                }
                            }
                        }
                        (void)skipped_any;
                    }
                } else if ((obj->target_features & ZEUS_FEAT_FMA) != 0u &&
                           (obj->target_features & ZEUS_FEAT_NO_FP_CONTRACT) == 0u &&
                           (ins->op == IR_FADD ||
                            (ins->op == IR_VADD &&
                             (ins->type == IR_V4F32 || ins->type == IR_V2F64 ||
                              ins->type == IR_V8F32 || ins->type == IR_V4F64)))) {
                    uint32_t prev = ins->prev_inst;
                    ZeusIrOp req_mul = (ins->op == IR_FADD) ? IR_FMUL : IR_VMUL;
                    if (prev != ZEUS_IR_NONE && g->use_cnt[prev] == 1u && g->skip_inst[prev] == 0u &&
                        fn->insts[prev].op == req_mul && fn->insts[prev].type == ins->type &&
                        ((ins->a == prev && ins->b != prev) || (ins->b == prev && ins->a != prev))) {
                        g->skip_inst[prev] = 1u;
                        g->skip_inst[cur] = 3u; /* Fused FMA3 vfmadd231* */
                    }
                }
            }
        }
        /* Sub-pass 1b: fuse signed ADD/SUB overflow idiom directly into ADD/SUB + JO/JNO */
        for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
            uint32_t cur = fn->blocks[bi].last_inst;
            if (cur == ZEUS_IR_NONE || g->skip_inst[cur] != 0u) { continue; }
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_BR || ins->a >= fn->inst_count) { continue; }
            uint32_t ov_id = ins->a;
            const ZeusIrInst *ovi = &fn->insts[ov_id];
            if (ovi->op != IR_ICMP || ovi->block_id != bi || ovi->cmp != IR_CMP_SLT ||
                g->use_cnt[ov_id] != 1u || g->skip_inst[ov_id] != 0u ||
                ovi->b >= fn->inst_count || fn->insts[ovi->b].op != IR_CONST_I ||
                fn->insts[ovi->b].imm_u64 != 0u) {
                continue;
            }
            uint32_t top_id = ovi->a;
            uint32_t res_id = ZEUS_IR_NONE;
            uint32_t x1_id = ZEUS_IR_NONE, x2_id = ZEUS_IR_NONE, both_id = ZEUS_IR_NONE;
            if (top_id < fn->inst_count && fn->insts[top_id].block_id == bi &&
                g->use_cnt[top_id] == 1u && g->skip_inst[top_id] == 0u &&
                fn->insts[top_id].op == IR_AND) {
                both_id = top_id;
                x1_id = fn->insts[both_id].a;
                x2_id = fn->insts[both_id].b;
                if (x1_id < fn->inst_count && x2_id < fn->inst_count && x1_id != x2_id &&
                    fn->insts[x1_id].block_id == bi && fn->insts[x2_id].block_id == bi &&
                    fn->insts[x1_id].op == IR_XOR && fn->insts[x2_id].op == IR_XOR &&
                    g->use_cnt[x1_id] == 1u && g->use_cnt[x2_id] == 1u &&
                    g->skip_inst[x1_id] == 0u && g->skip_inst[x2_id] == 0u) {
                    uint32_t cands[4] = {
                        fn->insts[x1_id].a, fn->insts[x1_id].b,
                        fn->insts[x2_id].a, fn->insts[x2_id].b
                    };
                    for (int ci = 0; ci < 4; ci++) {
                        uint32_t cid = cands[ci];
                        if (cid >= fn->inst_count || fn->insts[cid].block_id != bi ||
                            g->skip_inst[cid] != 0u) { continue; }
                        const ZeusIrInst *ri = &fn->insts[cid];
                        if ((ri->op != IR_ADD && ri->op != IR_SUB) ||
                            (ri->type != IR_I32 && ri->type != IR_I64)) { continue; }
                        uint32_t lhs = ri->a, rhs = ri->b;
                        const ZeusIrInst *xi1 = &fn->insts[x1_id];
                        const ZeusIrInst *xi2 = &fn->insts[x2_id];
                        bool ok_pair = false;
                        if (ri->op == IR_ADD) {
                            bool m1a = (xi1->a == cid && xi1->b == lhs) || (xi1->b == cid && xi1->a == lhs);
                            bool m2b = (xi2->a == cid && xi2->b == rhs) || (xi2->b == cid && xi2->a == rhs);
                            bool m1b = (xi1->a == cid && xi1->b == rhs) || (xi1->b == cid && xi1->a == rhs);
                            bool m2a = (xi2->a == cid && xi2->b == lhs) || (xi2->b == cid && xi2->a == lhs);
                            ok_pair = (m1a && m2b) || (m1b && m2a);
                        } else {
                            bool m1a = (xi1->a == lhs && xi1->b == rhs) || (xi1->b == lhs && xi1->a == rhs);
                            bool m2b = (xi2->a == lhs && xi2->b == cid) || (xi2->b == lhs && xi2->a == cid);
                            bool m1b = (xi1->a == lhs && xi1->b == cid) || (xi1->b == lhs && xi1->a == cid);
                            bool m2a = (xi2->a == lhs && xi2->b == rhs) || (xi2->b == lhs && xi2->a == rhs);
                            ok_pair = (m1a && m2b) || (m1b && m2a);
                        }
                        if (ok_pair) { res_id = cid; break; }
                    }
                }
            } else if (top_id < fn->inst_count && fn->insts[top_id].block_id == bi &&
                       g->use_cnt[top_id] == 1u && g->skip_inst[top_id] == 0u &&
                       fn->insts[top_id].op == IR_XOR) {
                x1_id = top_id;
                uint32_t cands[2] = { fn->insts[x1_id].a, fn->insts[x1_id].b };
                for (int ci = 0; ci < 2; ci++) {
                    uint32_t cid = cands[ci];
                    uint32_t oth = cands[1 - ci];
                    if (cid < fn->inst_count && fn->insts[cid].block_id == bi &&
                        g->skip_inst[cid] == 0u && fn->insts[cid].op == IR_ADD &&
                        (fn->insts[cid].type == IR_I32 || fn->insts[cid].type == IR_I64) &&
                        fn->insts[cid].a == oth && fn->insts[cid].b == oth) {
                        res_id = cid;
                        break;
                    }
                }
            }
            if (res_id != ZEUS_IR_NONE) {
                bool clean = true;
                uint32_t w = fn->insts[res_id].next_inst;
                while (w != ZEUS_IR_NONE && w != cur) {
                    if (w != x1_id && w != x2_id && w != both_id && w != ov_id &&
                        fn->insts[w].op != IR_CONST_I && fn->insts[w].op != IR_NOP) {
                        clean = false;
                        break;
                    }
                    w = fn->insts[w].next_inst;
                }
                if (clean && w == cur) {
                    if (x1_id != ZEUS_IR_NONE) { g->skip_inst[x1_id] = 1u; }
                    if (x2_id != ZEUS_IR_NONE) { g->skip_inst[x2_id] = 1u; }
                    if (both_id != ZEUS_IR_NONE) { g->skip_inst[both_id] = 1u; }
                    g->skip_inst[ov_id] = 1u;
                    g->skip_inst[res_id] = 10u; /* Fused ADD/SUB setting OF */
                    g->skip_inst[cur] = 11u;    /* Fused JO/JNO */
                }
            }
        }
        /* Second sub-pass: fold remaining scaled-index ADD/SUB into single LEA [base+idx*scale+disp] */
        for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
            for (uint32_t cur = fn->blocks[bi].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (g->skip_inst[cur] != 0u) { continue; }
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op != IR_ADD && ins->op != IR_SUB) { continue; }
                uint32_t lb = 0u, li = 0u, lfused[2] = {0u, 0u}, lfcnt = 0u;
                uint8_t lsc = 0u;
                int32_t ldisp = 0;
                if (zeus_x64_match_lea_sib_add(g, cur, &lb, &li, &lsc, &ldisp, lfused, &lfcnt)) {
                    for (uint32_t k = 0u; k < lfcnt; k++) {
                        g->skip_inst[lfused[k]] = 1u;
                    }
                    g->skip_inst[cur] = 5u; /* Fused LEA [base + idx*scale + disp] */
                }
            }
        }
        /* Third sub-pass: fuse single-use IR_AND(x, mask32) + adjacent IR_SELECT -> TEST + CMOV */
        for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
            for (uint32_t cur = fn->blocks[bi].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op != IR_SELECT || g->skip_inst[cur] != 0u) { continue; }
                uint32_t aid = ins->a;
                if (aid >= fn->inst_count || g->skip_inst[aid] != 0u || g->use_cnt[aid] != 1u) {
                    continue;
                }
                const ZeusIrInst *ai = &fn->insts[aid];
                if (ai->op != IR_AND || ai->next_inst != cur) { continue; }
                if (ai->type != IR_I32 && ai->type != IR_I64) { continue; }
                uint32_t c_id = ZEUS_IR_NONE;
                if (ai->b < fn->inst_count && fn->insts[ai->b].op == IR_CONST_I) {
                    c_id = ai->b;
                } else if (ai->a < fn->inst_count && fn->insts[ai->a].op == IR_CONST_I) {
                    c_id = ai->a;
                }
                if (c_id != ZEUS_IR_NONE &&
                    (ai->type == IR_I32 || fn->insts[c_id].imm_u64 <= UINT32_MAX)) {
                    g->skip_inst[aid] = 1u;
                    g->skip_inst[cur] = 7u; /* Fused TEST imm32 + CMOV */
                }
            }
        }
        /* Fourth sub-pass: safe intra-block multi-use SIB folding for load/store pairs
         * sharing a common base+idx*scale address (including shared shl(idx, 1..3) across
         * parallel arrays like re[k] / im[k] in FFT butterflies!). */
        if (opt_level >= ZEUS_OPT_O2 && has_ra && fn->inst_count <= 4096u) {
            /* 4a: Shared IR_SHL(idx, 1..3) feeding 1..4 ADD(base_m, shl) -> INTTOPTR -> LOAD/STORE groups */
            for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
                for (uint32_t shl_id = fn->blocks[bi].first_inst; shl_id != ZEUS_IR_NONE;
                     shl_id = fn->insts[shl_id].next_inst) {
                    if (g->skip_inst[shl_id] != 0u) { continue; }
                    const ZeusIrInst *si = &fn->insts[shl_id];
                    if (si->op != IR_SHL || si->type != IR_I64 ||
                        g->use_cnt[shl_id] < 1u || g->use_cnt[shl_id] > 4u ||
                        si->a >= fn->inst_count || si->b >= fn->inst_count ||
                        fn->insts[si->b].op != IR_CONST_I ||
                        fn->insts[si->b].imm_u64 < 1u || fn->insts[si->b].imm_u64 > 3u) {
                        continue;
                    }
                    uint32_t idx_id = si->a;
                    uint8_t scale = (uint8_t)fn->insts[si->b].imm_u64;
                    if (fn->insts[idx_id].type != IR_I64 || fn->insts[idx_id].op == IR_CONST_I ||
                        fn->insts[idx_id].op == IR_ALLOCA) {
                        continue;
                    }
                    int8_t ri = eff_val_reg(g, idx_id);
                    if (ri < 0 || (uint32_t)ri == X64_RSP) { continue; }

                    uint32_t adds[4], ptrs[4], bases[4];
                    int8_t rbs[4];
                    uint32_t gcnt = 0u;
                    uint32_t mems[16], mem_grp[16];
                    uint32_t mcnt = 0u;
                    uint32_t last_u = ZEUS_IR_NONE;
                    uint32_t shl_seen = 0u;
                    bool group_ok = true;

                    /* Collect all ADD(base, shl) users of shl_id in block bi */
                    for (uint32_t k = si->next_inst; k != ZEUS_IR_NONE;
                         k = fn->insts[k].next_inst) {
                        const ZeusIrInst *ki = &fn->insts[k];
                        bool uses_shl = (ki->a == shl_id || ki->b == shl_id ||
                                         ((ki->op == IR_SELECT || ki->op == IR_VSELECT ||
                                           ki->op == IR_CAS || ki->op == IR_ATOMIC_CAS16 ||
                                           ki->op == IR_CPUID) && ki->c == shl_id));
                        if (!uses_shl && ki->op == IR_CALL) {
                            if (ki->call_ret_ptr == shl_id) { uses_shl = true; }
                            for (uint32_t m = 0u; m < ki->arg_count; m++) {
                                if (fn->arg_pool[ki->arg_start + m] == shl_id) { uses_shl = true; }
                            }
                        }
                        if (!uses_shl) { continue; }
                        shl_seen++;
                        if (ki->op != IR_ADD || ki->type != IR_I64 || g->skip_inst[k] != 0u ||
                            g->use_cnt[k] != 1u || gcnt >= 4u) {
                            group_ok = false; break;
                        }
                        uint32_t base_id = (ki->a == shl_id) ? ki->b : ki->a;
                        if (base_id == shl_id || base_id >= fn->inst_count) {
                            group_ok = false; break;
                        }
                        int8_t rb = eff_val_reg(g, base_id);
                        if (rb < 0) { group_ok = false; break; }
                        /* Find sole INTTOPTR user of ADD k in block bi */
                        uint32_t pid = ZEUS_IR_NONE;
                        for (uint32_t p = ki->next_inst; p != ZEUS_IR_NONE;
                             p = fn->insts[p].next_inst) {
                            const ZeusIrInst *pi = &fn->insts[p];
                            if (pi->op == IR_INTTOPTR && pi->a == k && g->skip_inst[p] == 0u) {
                                pid = p;
                                break;
                            }
                        }
                        if (pid == ZEUS_IR_NONE || g->use_cnt[pid] < 1u || g->use_cnt[pid] > 4u) {
                            group_ok = false; break;
                        }
                        adds[gcnt] = k;
                        ptrs[gcnt] = pid;
                        bases[gcnt] = base_id;
                        rbs[gcnt] = rb;
                        gcnt++;
                    }
                    if (!group_ok || shl_seen != g->use_cnt[shl_id] || gcnt == 0u) { continue; }

                    /* Verify all users of every ptrs[gi] are IR_LOAD / IR_STORE address ops in bi */
                    for (uint32_t gi = 0u; gi < gcnt && group_ok; gi++) {
                        uint32_t pid = ptrs[gi];
                        uint32_t pseen = 0u;
                        for (uint32_t k = fn->insts[pid].next_inst; k != ZEUS_IR_NONE;
                             k = fn->insts[k].next_inst) {
                            const ZeusIrInst *ki = &fn->insts[k];
                            bool u_addr = false;
                            if (ki->op == IR_LOAD && ki->a == pid) {
                                u_addr = true;
                            } else if (ki->op == IR_STORE && ki->a == pid && ki->b != pid) {
                                u_addr = true;
                            } else if (ki->a == pid || ki->b == pid ||
                                       ((ki->op == IR_SELECT || ki->op == IR_VSELECT ||
                                         ki->op == IR_CAS || ki->op == IR_ATOMIC_CAS16 ||
                                         ki->op == IR_CPUID) && ki->c == pid)) {
                                group_ok = false; break;
                            } else if (ki->op == IR_CALL) {
                                if (ki->call_ret_ptr == pid) { group_ok = false; break; }
                                for (uint32_t m = 0u; m < ki->arg_count; m++) {
                                    if (fn->arg_pool[ki->arg_start + m] == pid) {
                                        group_ok = false; break;
                                    }
                                }
                                if (!group_ok) { break; }
                            }
                            if (u_addr) {
                                if (g->skip_inst[k] != 0u || mcnt >= 16u) {
                                    group_ok = false; break;
                                }
                                mems[mcnt] = k;
                                mem_grp[mcnt] = gi;
                                mcnt++;
                                pseen++;
                            }
                        }
                        if (pseen != g->use_cnt[pid]) { group_ok = false; }
                    }
                    if (!group_ok || mcnt == 0u) { continue; }

                    /* Find last memory op in block order */
                    for (uint32_t k = si->next_inst; k != ZEUS_IR_NONE;
                         k = fn->insts[k].next_inst) {
                        for (uint32_t m = 0u; m < mcnt; m++) {
                            if (mems[m] == k) { last_u = k; break; }
                        }
                    }
                    if (last_u == ZEUS_IR_NONE) { continue; }

                    /* Verify ri and every rbs[gi] are untouched from def(idx)/shl through last_u */
                    uint32_t scan_from = (fn->insts[idx_id].block_id == bi)
                                             ? fn->insts[idx_id].next_inst
                                             : si->next_inst;
                    bool regs_safe = true;
                    for (uint32_t k = scan_from; k != ZEUS_IR_NONE && k != last_u;
                         k = fn->insts[k].next_inst) {
                        bool is_cand = (k == shl_id || g->skip_inst[k] == 1u);
                        for (uint32_t gi = 0u; gi < gcnt && !is_cand; gi++) {
                            if (k == adds[gi] || k == ptrs[gi]) { is_cand = true; }
                        }
                        if (is_cand) { continue; }
                        const ZeusIrInst *ki = &fn->insts[k];
                        ZeusIrOp kop = (ZeusIrOp)ki->op;
                        if (kop == IR_TLS_ADDR ||
                            (kop == IR_CALL &&
                             zeus_match_inline_math_call(fn, ki, target, inline_math_mask) == 0)) {
                            if (!zeus_x64_reg_is_callee_saved(ri, false, is_win)) {
                                regs_safe = false; break;
                            }
                            for (uint32_t gi = 0u; gi < gcnt; gi++) {
                                if (!zeus_x64_reg_is_callee_saved(rbs[gi], false, is_win)) {
                                    regs_safe = false; break;
                                }
                            }
                            if (!regs_safe) { break; }
                        }
                        if (kop == IR_SDIV || kop == IR_SREM || kop == IR_UDIV ||
                            kop == IR_UREM || kop == IR_UMULH || kop == IR_SMULH) {
                            if ((uint32_t)ri == X64_RDX) { regs_safe = false; break; }
                            for (uint32_t gi = 0u; gi < gcnt; gi++) {
                                if ((uint32_t)rbs[gi] == X64_RDX) { regs_safe = false; break; }
                            }
                            if (!regs_safe) { break; }
                        }
                        if (kop == IR_VA_ARG ||
                            ((kop == IR_SHL || kop == IR_LSHR || kop == IR_ASHR || kop == IR_ROTR) &&
                             (ki->b >= fn->inst_count || fn->insts[ki->b].op != IR_CONST_I))) {
                            if ((uint32_t)ri == X64_RCX) { regs_safe = false; break; }
                            for (uint32_t gi = 0u; gi < gcnt; gi++) {
                                if ((uint32_t)rbs[gi] == X64_RCX) { regs_safe = false; break; }
                            }
                            if (!regs_safe) { break; }
                        }
                        if (ki->type != IR_VOID &&
                            !zeus_ir_type_is_float((ZeusIrType)ki->type) &&
                            !zeus_ir_type_is_vec((ZeusIrType)ki->type) &&
                            g->val_reg[k] >= 0) {
                            if (g->val_reg[k] == ri) { regs_safe = false; break; }
                            for (uint32_t gi = 0u; gi < gcnt; gi++) {
                                if (g->val_reg[k] == rbs[gi]) { regs_safe = false; break; }
                            }
                            if (!regs_safe) { break; }
                        }
                    }
                    if (!regs_safe) { continue; }
                    if (g->sib_slots == NULL) {
                        g->sib_slots = (X64SibSlot *)calloc(ninst, sizeof(X64SibSlot));
                        if (g->sib_slots == NULL) { return false; }
                    }
                    g->skip_inst[shl_id] = 1u;
                    for (uint32_t gi = 0u; gi < gcnt; gi++) {
                        g->skip_inst[adds[gi]] = 1u;
                        g->skip_inst[ptrs[gi]] = 1u;
                    }
                    for (uint32_t m = 0u; m < mcnt; m++) {
                        uint32_t gi = mem_grp[m];
                        g->skip_inst[mems[m]] = 8u;
                        g->sib_slots[mems[m]].base_id = bases[gi];
                        g->sib_slots[mems[m]].idx_id = idx_id;
                        g->sib_slots[mems[m]].disp = 0;
                        g->sib_slots[mems[m]].scale_shift = scale;
                        g->sib_slots[mems[m]].is_rbp_alloca = 0u;
                    }
                }
            }
            /* 4b: Remaining unshifted multi-use INTTOPTR(ADD(base, idx)) -> LOAD/STORE pairs */
            for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
                for (uint32_t cur = fn->blocks[bi].first_inst; cur != ZEUS_IR_NONE;
                     cur = fn->insts[cur].next_inst) {
                    if (g->skip_inst[cur] != 0u) { continue; }
                    const ZeusIrInst *pi = &fn->insts[cur];
                    if (pi->op != IR_INTTOPTR || g->use_cnt[cur] < 2u || g->use_cnt[cur] > 4u) {
                        continue;
                    }
                    uint32_t add_id = pi->a;
                    if (add_id >= fn->inst_count || g->skip_inst[add_id] != 0u ||
                        g->use_cnt[add_id] != 1u) {
                        continue;
                    }
                    const ZeusIrInst *ai = &fn->insts[add_id];
                    if (ai->op != IR_ADD || ai->type != IR_I64 || ai->block_id != bi) {
                        continue;
                    }
                    /* Identify base and optional SHL(idx, 1..3) */
                    uint32_t aa = ai->a, ab = ai->b;
                    if (aa >= fn->inst_count || ab >= fn->inst_count) { continue; }
                    uint32_t base_id = aa, off_id = ab;
                    if (fn->insts[aa].op == IR_SHL && fn->insts[ab].op != IR_SHL) {
                        base_id = ab; off_id = aa;
                    } else if (fn->insts[ab].op == IR_PTRTOINT && fn->insts[aa].op != IR_PTRTOINT) {
                        base_id = ab; off_id = aa;
                    }
                    int8_t rb = eff_val_reg(g, base_id);
                    if (rb < 0) { continue; }
                    uint32_t idx_id = off_id;
                    uint8_t scale = 0u;
                    uint32_t shl_id = ZEUS_IR_NONE;
                    const ZeusIrInst *oi = &fn->insts[off_id];
                    if (oi->op == IR_SHL && oi->type == IR_I64 && oi->block_id == bi &&
                        oi->a < fn->inst_count && oi->b < fn->inst_count &&
                        fn->insts[oi->b].op == IR_CONST_I &&
                        fn->insts[oi->b].imm_u64 >= 1u && fn->insts[oi->b].imm_u64 <= 3u &&
                        fn->insts[oi->a].type == IR_I64) {
                        shl_id = off_id;
                        idx_id = oi->a;
                        scale = (uint8_t)fn->insts[oi->b].imm_u64;
                    }
                    if (fn->insts[idx_id].type != IR_I64 ||
                        fn->insts[idx_id].op == IR_CONST_I ||
                        fn->insts[idx_id].op == IR_ALLOCA) {
                        continue;
                    }
                    int8_t ri = eff_val_reg(g, idx_id);
                    if (ri < 0 || (uint32_t)ri == X64_RSP) { continue; }
                    /* Verify ALL uses of cur are IR_LOAD/IR_STORE address operands in block bi */
                    uint32_t users[4];
                    uint32_t ucnt = 0u;
                    uint32_t last_u = ZEUS_IR_NONE;
                    bool all_mem = true;
                    for (uint32_t k = pi->next_inst; k != ZEUS_IR_NONE;
                         k = fn->insts[k].next_inst) {
                        const ZeusIrInst *ki = &fn->insts[k];
                        bool uses_cur = false;
                        if (ki->op == IR_LOAD && ki->a == cur) {
                            uses_cur = true;
                        } else if (ki->op == IR_STORE && ki->a == cur && ki->b != cur) {
                            uses_cur = true;
                        } else if (ki->a == cur || ki->b == cur ||
                                   ((ki->op == IR_SELECT || ki->op == IR_VSELECT ||
                                     ki->op == IR_CAS || ki->op == IR_ATOMIC_CAS16 ||
                                     ki->op == IR_CPUID) && ki->c == cur)) {
                            all_mem = false;
                            break;
                        } else if (ki->op == IR_CALL) {
                            if (ki->call_ret_ptr == cur) { all_mem = false; break; }
                            for (uint32_t m = 0u; m < ki->arg_count; m++) {
                                if (fn->arg_pool[ki->arg_start + m] == cur) {
                                    all_mem = false; break;
                                }
                            }
                            if (!all_mem) { break; }
                        }
                        if (uses_cur) {
                            if (g->skip_inst[k] != 0u || ucnt >= 4u) {
                                all_mem = false;
                                break;
                            }
                            users[ucnt++] = k;
                            last_u = k;
                        }
                    }
                    if (!all_mem || ucnt != g->use_cnt[cur] || last_u == ZEUS_IR_NONE) { continue; }
                    /* Check whether shl_id (if any) can also be skipped (if sole remaining user) */
                    bool skip_shl = (shl_id != ZEUS_IR_NONE && g->use_cnt[shl_id] == 1u);
                    /* Verify rb and ri are never overwritten between def and last_u */
                    uint32_t scan_from = (shl_id != ZEUS_IR_NONE && fn->insts[idx_id].block_id == bi)
                                             ? fn->insts[idx_id].next_inst
                                             : fn->insts[add_id].next_inst;
                    bool regs_safe = true;
                    for (uint32_t k = scan_from; k != ZEUS_IR_NONE && k != last_u;
                         k = fn->insts[k].next_inst) {
                        if (k == cur || k == add_id || (skip_shl && k == shl_id) ||
                            g->skip_inst[k] == 1u) {
                            continue;
                        }
                        const ZeusIrInst *ki = &fn->insts[k];
                        ZeusIrOp kop = (ZeusIrOp)ki->op;
                        if (kop == IR_TLS_ADDR ||
                            (kop == IR_CALL &&
                             zeus_match_inline_math_call(fn, ki, target, inline_math_mask) == 0)) {
                            if (!zeus_x64_reg_is_callee_saved(rb, false, is_win) ||
                                !zeus_x64_reg_is_callee_saved(ri, false, is_win)) {
                                regs_safe = false;
                                break;
                            }
                        }
                        if ((kop == IR_SDIV || kop == IR_SREM || kop == IR_UDIV ||
                             kop == IR_UREM || kop == IR_UMULH || kop == IR_SMULH) &&
                            ((uint32_t)rb == X64_RDX || (uint32_t)ri == X64_RDX)) {
                            regs_safe = false;
                            break;
                        }
                        if ((kop == IR_VA_ARG ||
                             ((kop == IR_SHL || kop == IR_LSHR || kop == IR_ASHR || kop == IR_ROTR) &&
                              (ki->b >= fn->inst_count || fn->insts[ki->b].op != IR_CONST_I))) &&
                            ((uint32_t)rb == X64_RCX || (uint32_t)ri == X64_RCX)) {
                            regs_safe = false;
                            break;
                        }
                        if (ki->type != IR_VOID &&
                            !zeus_ir_type_is_float((ZeusIrType)ki->type) &&
                            !zeus_ir_type_is_vec((ZeusIrType)ki->type) &&
                            (g->val_reg[k] == rb || g->val_reg[k] == ri)) {
                            regs_safe = false;
                            break;
                        }
                    }
                    if (!regs_safe) { continue; }
                    if (g->sib_slots == NULL) {
                        g->sib_slots = (X64SibSlot *)calloc(ninst, sizeof(X64SibSlot));
                        if (g->sib_slots == NULL) { return false; }
                    }
                    g->skip_inst[cur] = 1u;
                    g->skip_inst[add_id] = 1u;
                    if (skip_shl) { g->skip_inst[shl_id] = 1u; }
                    for (uint32_t u = 0u; u < ucnt; u++) {
                        g->skip_inst[users[u]] = 8u;
                        g->sib_slots[users[u]].base_id = base_id;
                        g->sib_slots[users[u]].idx_id = idx_id;
                        g->sib_slots[users[u]].disp = 0;
                        g->sib_slots[users[u]].scale_shift = scale;
                        g->sib_slots[users[u]].is_rbp_alloca = 0u;
                    }
                }
            }
        }
    }

    return true;
}
