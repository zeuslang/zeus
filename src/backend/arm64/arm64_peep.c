#include "backend/arm64/arm64_internal.h"

Arm64Cond zeus_a64_map_icmp_cond(ZeusIrCmp cmp) {
    switch (cmp) {
        case IR_CMP_EQ: return ARM64_COND_EQ;
        case IR_CMP_NE: return ARM64_COND_NE;
        case IR_CMP_SLT: return ARM64_COND_LT;
        case IR_CMP_SLE: return ARM64_COND_LE;
        case IR_CMP_SGT: return ARM64_COND_GT;
        case IR_CMP_SGE: return ARM64_COND_GE;
        case IR_CMP_ULT: return ARM64_COND_CC;
        case IR_CMP_ULE: return ARM64_COND_LS;
        case IR_CMP_UGT: return ARM64_COND_HI;
        case IR_CMP_UGE: return ARM64_COND_CS;
    }
    return ARM64_COND_EQ;
}

Arm64Cond zeus_a64_map_fcmp_cond(ZeusIrCmp cmp) {
    switch (cmp) {
        case IR_CMP_EQ: return ARM64_COND_EQ;
        case IR_CMP_NE: return ARM64_COND_NE;
        case IR_CMP_SLT:
        case IR_CMP_ULT: return ARM64_COND_MI;
        case IR_CMP_SLE:
        case IR_CMP_ULE: return ARM64_COND_LS;
        case IR_CMP_SGT:
        case IR_CMP_UGT: return ARM64_COND_GT;
        case IR_CMP_SGE:
        case IR_CMP_UGE: return ARM64_COND_GE;
    }
    return ARM64_COND_EQ;
}

/* ---------- Register-Aware Value Accessors ---------- */


void zeus_a64_compute_use_counts(const ZeusIrFunc *fn, uint32_t *uses) {
    uint32_t n = fn->inst_count;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k + 1u];
                    if (v < n) { uses[v]++; }
                }
            } else if (ins->op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < n) { uses[ins->a]++; }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t v = fn->arg_pool[ins->arg_start + k];
                    if (v < n) { uses[v]++; }
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                if (ins->a < n) { uses[ins->a]++; }
            } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                       ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                       ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                       ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                if (ins->a < n) { uses[ins->a]++; }
                if (ins->b < n) { uses[ins->b]++; }
                if (ins->c < n) { uses[ins->c]++; }
            }
        }
    }
}

bool zeus_a64_can_fold_imm12(const ZeusIrFunc *fn, uint32_t val_id, uint32_t *out_imm) {
    val_id = zeus_a64_arm64_noop_alias(fn, val_id);
    if (val_id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[val_id];
    if (ins->op != IR_CONST_I || ins->imm_u64 > 0xfffu) { return false; }
    *out_imm = (uint32_t)ins->imm_u64;
    return true;
}

bool zeus_a64_can_fold_neg_imm12(const ZeusIrFunc *fn, uint32_t val_id, bool op64,
                               uint32_t *out_imm) {
    val_id = zeus_a64_arm64_noop_alias(fn, val_id);
    if (val_id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[val_id];
    if (ins->op != IR_CONST_I) { return false; }
    if (op64) {
        uint64_t neg = 0u - ins->imm_u64;
        if (neg >= 1u && neg <= 0xfffu) {
            *out_imm = (uint32_t)neg;
            return true;
        }
    } else {
        uint32_t neg = 0u - (uint32_t)ins->imm_u64;
        if (neg >= 1u && neg <= 0xfffu) {
            *out_imm = neg;
            return true;
        }
    }
    return false;
}

static bool ir_val_is_narrow_uext_rec(const ZeusIrFunc *fn, uint32_t id, ZeusIrType op_ty,
                                      uint32_t depth) {
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    uint64_t max_v = (op_ty == IR_I8) ? 0xffu : 0xffffu;
    if (ins->op == IR_LOAD) {
        return (ins->type == IR_I8) || (op_ty == IR_I16 && ins->type == IR_I16);
    }
    if (ins->op == IR_ICMP || ins->op == IR_FCMP) { return true; }
    if (ins->op == IR_CONST_I) { return ins->imm_u64 <= max_v; }
    if (ins->op == IR_ZEXT && ins->a < fn->inst_count &&
        (fn->insts[ins->a].type == IR_I8 ||
         (op_ty == IR_I16 && fn->insts[ins->a].type == IR_I16))) {
        return true;
    }
    if (ins->op == IR_AND && ins->b < fn->inst_count &&
        fn->insts[ins->b].op == IR_CONST_I && fn->insts[ins->b].imm_u64 <= max_v) {
        return true;
    }
    if (ins->op == IR_PHI && ins->arg_count > 0u && depth < 3u) {
        for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
            uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
            if (pv == id) { continue; }
            if (!ir_val_is_narrow_uext_rec(fn, pv, op_ty, depth + 1u)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

bool zeus_a64_ir_val_is_narrow_uext(const ZeusIrFunc *fn, uint32_t id, ZeusIrType op_ty) {
    return ir_val_is_narrow_uext_rec(fn, id, op_ty, 0u);
}

ZeusIrCmp zeus_a64_swap_ir_cmp(ZeusIrCmp cmp) {
    switch (cmp) {
        case IR_CMP_SLT: return IR_CMP_SGT;
        case IR_CMP_SLE: return IR_CMP_SGE;
        case IR_CMP_SGT: return IR_CMP_SLT;
        case IR_CMP_SGE: return IR_CMP_SLE;
        case IR_CMP_ULT: return IR_CMP_UGT;
        case IR_CMP_ULE: return IR_CMP_UGE;
        case IR_CMP_UGT: return IR_CMP_ULT;
        case IR_CMP_UGE: return IR_CMP_ULE;
        default: return cmp;
    }
}

bool zeus_a64_match_shifted_cmp(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                              uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_sh_id,
                              uint32_t *out_rn, uint32_t *out_rm, uint32_t *out_stype,
                              uint32_t *out_shift, bool *out_swapped) {
    const ZeusIrInst *ins = &fn->insts[cur];
    if (ins->op != IR_ICMP || ins->a >= fn->inst_count || ins->b >= fn->inst_count) {
        return false;
    }
    ZeusIrType op_ty = fn->insts[ins->a].type;
    if (op_ty != IR_I32 && op_ty != IR_I64) { return false; }

    uint32_t prev = ins->prev_inst;
    for (uint32_t guard = 0u; guard < 4u && prev != ZEUS_IR_NONE; guard++) {
        if (prev == ins->b || prev == ins->a) { break; }
        const ZeusIrInst *pi = &fn->insts[prev];
        if (pi->op == IR_CONST_I || pi->op == IR_CONST_F || pi->op == IR_NOP ||
            ((pi->op == IR_PTRTOINT || pi->op == IR_INTTOPTR) &&
             zeus_a64_arm64_noop_alias(fn, prev) != prev)) {
            prev = pi->prev_inst;
            continue;
        }
        break;
    }
    if (prev == ZEUS_IR_NONE || uses[prev] != 1u || skip[prev] != expect_fused_skip) {
        return false;
    }
    const ZeusIrInst *pins = &fn->insts[prev];
    uint32_t stype = 0u;
    if (pins->op == IR_SHL) { stype = 0u; }
    else if (pins->op == IR_LSHR) { stype = 1u; }
    else if (pins->op == IR_ASHR) { stype = 2u; }
    else { return false; }

    if (pins->type != op_ty ||
        pins->b >= fn->inst_count || fn->insts[pins->b].op != IR_CONST_I) {
        return false;
    }
    uint32_t max_sh = (op_ty == IR_I64) ? 64u : 32u;
    uint32_t sh = (uint32_t)(fn->insts[pins->b].imm_u64 & (max_sh - 1u));
    if (sh == 0u || sh >= max_sh) { return false; }

    if (ins->b == prev && ins->a != prev && fn->insts[ins->a].op != IR_CONST_I) {
        *out_sh_id = prev;
        *out_rn = ins->a;
        *out_rm = pins->a;
        *out_stype = stype;
        *out_shift = sh;
        *out_swapped = false;
        return true;
    }
    if (ins->a == prev && ins->b != prev && fn->insts[ins->b].op != IR_CONST_I) {
        *out_sh_id = prev;
        *out_rn = ins->b;
        *out_rm = pins->a;
        *out_stype = stype;
        *out_shift = sh;
        *out_swapped = true;
        return true;
    }
    return false;
}

typedef struct MagicU {
    uint64_t m;
    uint32_t s;
    bool add;
} MagicU;

/* Hacker's Delight 2nd ed., Fig. 10-2: exact unsigned division by constant d >= 3
 * (non-power-of-2) for W = 32 or W = 64 using strict ISO C11 uint64_t arithmetic. */
static MagicU compute_magic_u(uint32_t bits, uint64_t d) {
    uint64_t mask = (bits == 64u) ? UINT64_MAX : (uint64_t)UINT32_MAX;
    uint64_t two_w_1 = UINT64_C(1) << (bits - 1u);
    uint64_t rem_2w = ((mask - d) + 1u) % d;
    uint64_t nc = mask - rem_2w;
    uint32_t p = bits - 1u;
    uint64_t q1 = two_w_1 / nc;
    uint64_t r1 = two_w_1 - q1 * nc;
    uint64_t q2 = (two_w_1 - 1u) / d;
    uint64_t r2 = (two_w_1 - 1u) - q2 * d;
    bool add = false;
    uint64_t delta = 0u;
    do {
        p++;
        if (r1 >= nc - r1) {
            q1 = ((q1 << 1) + 1u) & mask;
            r1 = ((r1 << 1) - nc) & mask;
        } else {
            q1 = (q1 << 1) & mask;
            r1 = (r1 << 1) & mask;
        }
        if (r2 + 1u >= d - r2) {
            if (q2 >= two_w_1 - 1u) { add = true; }
            q2 = ((q2 << 1) + 1u) & mask;
            r2 = ((r2 << 1) + 1u - d) & mask;
        } else {
            if (q2 >= two_w_1) { add = true; }
            q2 = (q2 << 1) & mask;
            r2 = ((r2 << 1) + 1u) & mask;
        }
        delta = d - 1u - r2;
    } while (p < 2u * bits && (q1 < delta || (q1 == delta && r1 == 0u)));
    MagicU res;
    res.m = (q2 + 1u) & mask;
    res.s = p - bits;
    res.add = add;
    return res;
}

bool zeus_a64_emit_udiv_const(Arm64FnGen *g, bool sf64, uint32_t rd, uint32_t r_lhs, uint64_t d) {
    ZeusObjImage *obj = g->obj;
    MagicU mu = compute_magic_u(sf64 ? 64u : 32u, d);
    if (!arm64_emit_mov_imm64(&obj->text, ARM64_X10, mu.m)) { return false; }
    if (sf64) {
        if (!emit32(obj, arm64_umulh(ARM64_X11, r_lhs, ARM64_X10))) { return false; }
        if (mu.add) {
            if (!emit32(obj, arm64_sub_reg(true, ARM64_X10, r_lhs, ARM64_X11)) ||
                !emit32(obj, arm64_add_shifted(true, ARM64_X11, ARM64_X11, ARM64_X10, 1u, 1u))) {
                return false;
            }
            uint32_t sh = mu.s - 1u;
            if (sh > 0u) {
                return emit32(obj, arm64_lsr_imm(true, rd, ARM64_X11, sh));
            }
            return (rd == ARM64_X11) ? true : emit32(obj, arm64_mov_reg(true, rd, ARM64_X11));
        }
        if (mu.s > 0u) {
            return emit32(obj, arm64_lsr_imm(true, rd, ARM64_X11, mu.s));
        }
        return (rd == ARM64_X11) ? true : emit32(obj, arm64_mov_reg(true, rd, ARM64_X11));
    }
    if (!emit32(obj, arm64_umaddl(ARM64_X11, r_lhs, ARM64_X10, ARM64_XZR))) { return false; }
    if (!mu.add) {
        return emit32(obj, arm64_lsr_imm(true, rd, ARM64_X11, 32u + mu.s));
    }
    if (!emit32(obj, arm64_lsr_imm(true, ARM64_X11, ARM64_X11, 32u)) ||
        !emit32(obj, arm64_sub_reg(false, ARM64_X10, r_lhs, ARM64_X11)) ||
        !emit32(obj, arm64_add_shifted(false, ARM64_X11, ARM64_X11, ARM64_X10, 1u, 1u))) {
        return false;
    }
    uint32_t sh = mu.s - 1u;
    if (sh > 0u) {
        return emit32(obj, arm64_lsr_imm(false, rd, ARM64_X11, sh));
    }
    return (rd == ARM64_X11) ? true : emit32(obj, arm64_mov_reg(false, rd, ARM64_X11));
}

static bool emit_cmp_word(Arm64FnGen *g, uint32_t cmp_word) {
    if (g->ft_cmp_valid && g->obj->text.len == g->ft_cmp_end_off &&
        cmp_word == g->ft_cmp_word) {
        g->last_emitted_cmp_word = cmp_word;
        return true;
    }
    /* Peephole: fuse adjacent `SUB rd, rn, rm/#imm; CMP rn, rm/#imm` -> `SUBS rd, rn, rm/#imm`
     * when rd != rn (and rd != rm for register form) so flags reflect the pre-write operands. */
    if (g->opt_level >= ZEUS_OPT_O1 && g->obj->text.len >= 4u &&
        g->obj->text.len > g->last_label_off) {
        uint32_t prev_w = zeus_read_le32(g->obj->text.data + g->obj->text.len - 4u);
        uint32_t rd = prev_w & 31u;
        uint32_t rn = (prev_w >> 5) & 31u;
        uint32_t rm = (prev_w >> 16) & 31u;
        bool is_sub_reg = ((prev_w & 0x7f200000u) == 0x4b000000u) && rd != 31u && rd != rn && rd != rm;
        bool is_sub_imm = ((prev_w & 0x7f800000u) == 0x51000000u) && rd != 31u && rn != 31u && rd != rn;
        if ((is_sub_reg || is_sub_imm) && (prev_w | 0x2000001fu) == cmp_word) {
            if (!zeus_buf_patch_le32(&g->obj->text, g->obj->text.len - 4u, prev_w | 0x20000000u)) {
                return false;
            }
            g->last_emitted_cmp_word = cmp_word;
            return true;
        }
    }
    g->last_emitted_cmp_word = cmp_word;
    return emit32(g->obj, cmp_word);
}

bool zeus_a64_emit_icmp_flags(Arm64FnGen *g, const ZeusIrInst *cmp_ins, Arm64Cond *out_cond) {
    const ZeusIrFunc *fn = g->fn;
    ZeusIrType op_ty = fn->insts[cmp_ins->a].type;
    bool op64 = ir_type_is_64(op_ty);
    g->last_emitted_cmp_word = 0u;
    if (out_cond != NULL) { *out_cond = zeus_a64_map_icmp_cond(cmp_ins->cmp); }

    if (g->opt_level >= ZEUS_OPT_O1) {
        uint32_t sh_id = ZEUS_IR_NONE, rn_id = 0u, rm_id = 0u, stype = 0u, sh = 0u;
        bool swapped = false;
        if (zeus_a64_match_shifted_cmp(fn, g->use_count, g->skip_inst, cmp_ins->id, 1u,
                              &sh_id, &rn_id, &rm_id, &stype, &sh, &swapped)) {
            uint32_t r_rn = ARM64_X9, r_rm = ARM64_X10;
            if (!get_gp_operand(g, rn_id, ARM64_X9, &r_rn) ||
                !get_gp_operand(g, rm_id, ARM64_X10, &r_rm)) {
                return false;
            }
            if (out_cond != NULL && swapped) {
                *out_cond = zeus_a64_map_icmp_cond(zeus_a64_swap_ir_cmp(cmp_ins->cmp));
            }
            return emit_cmp_word(g, arm64_cmp_shifted(op64, r_rn, r_rm, stype, sh));
        }
    }

    uint32_t r_lhs = ARM64_X9;
    if (!get_gp_operand(g, cmp_ins->a, ARM64_X9, &r_lhs)) { return false; }

    bool is_signed_cmp = (cmp_ins->cmp == IR_CMP_SLT || cmp_ins->cmp == IR_CMP_SLE ||
                          cmp_ins->cmp == IR_CMP_SGT || cmp_ins->cmp == IR_CMP_SGE);
    if (op_ty == IR_I8 || op_ty == IR_I16) {
        bool lhs_already_uext = (!is_signed_cmp && zeus_a64_ir_val_is_narrow_uext(fn, cmp_ins->a, op_ty));
        uint32_t imm12 = 0u;
        uint32_t max_imm = (op_ty == IR_I8) ? 0xffu : 0xfffu;
        if (g->opt_level >= ZEUS_OPT_O1 && !is_signed_cmp &&
            zeus_a64_can_fold_imm12(fn, cmp_ins->b, &imm12) && imm12 <= max_imm) {
            uint32_t cmp_l = r_lhs;
            if (!lhs_already_uext) {
                uint32_t ext1 = (op_ty == IR_I8) ? arm64_uxtb(ARM64_X9, r_lhs)
                                                 : arm64_uxth(ARM64_X9, r_lhs);
                if (!emit32(g->obj, ext1)) { return false; }
                cmp_l = ARM64_X9;
            }
            return emit_cmp_word(g, arm64_cmp_imm(false, cmp_l, imm12));
        }
        uint32_t r_rhs = ARM64_X10;
        if (!get_gp_operand(g, cmp_ins->b, ARM64_X10, &r_rhs)) { return false; }
        bool rhs_already_uext = (!is_signed_cmp && zeus_a64_ir_val_is_narrow_uext(fn, cmp_ins->b, op_ty));
        uint32_t cmp_l = ARM64_X9;
        if (lhs_already_uext) {
            cmp_l = r_lhs;
        } else {
            uint32_t ext1 = (op_ty == IR_I8)
                                ? (is_signed_cmp ? arm64_sxtb(false, ARM64_X9, r_lhs)
                                                 : arm64_uxtb(ARM64_X9, r_lhs))
                                : (is_signed_cmp ? arm64_sxth(false, ARM64_X9, r_lhs)
                                                 : arm64_uxth(ARM64_X9, r_lhs));
            if (!emit32(g->obj, ext1)) { return false; }
        }
        uint32_t cmp_r = ARM64_X10;
        if (rhs_already_uext) {
            cmp_r = r_rhs;
        } else {
            uint32_t ext2 = (op_ty == IR_I8)
                                ? (is_signed_cmp ? arm64_sxtb(false, ARM64_X10, r_rhs)
                                                 : arm64_uxtb(ARM64_X10, r_rhs))
                                : (is_signed_cmp ? arm64_sxth(false, ARM64_X10, r_rhs)
                                                 : arm64_uxth(ARM64_X10, r_rhs));
            if (!emit32(g->obj, ext2)) { return false; }
        }
        return emit_cmp_word(g, arm64_cmp_reg(false, cmp_l, cmp_r));
    }

    uint32_t imm12 = 0u;
    if (zeus_a64_can_fold_imm12(fn, cmp_ins->b, &imm12)) {
        return emit_cmp_word(g, arm64_cmp_imm(op64, r_lhs, imm12));
    }
    if (cmp_ins->b < fn->inst_count && fn->insts[cmp_ins->b].op == IR_CONST_I) {
        uint64_t cv = op64 ? fn->insts[cmp_ins->b].imm_u64 : (uint32_t)fn->insts[cmp_ins->b].imm_u64;
        if (cv > 0xfffu && (cv & 0xfffu) == 0u && (cv >> 12) <= 0xfffu) {
            return emit_cmp_word(g, arm64_cmp_imm_sh(op64, r_lhs, (uint32_t)(cv >> 12), true));
        }
    }
    if (zeus_a64_can_fold_neg_imm12(fn, cmp_ins->b, op64, &imm12)) {
        return emit_cmp_word(g, arm64_cmn_imm(op64, r_lhs, imm12));
    }
    uint32_t r_rhs = ARM64_X10;
    if (!get_gp_operand(g, cmp_ins->b, ARM64_X10, &r_rhs)) { return false; }
    return emit_cmp_word(g, arm64_cmp_reg(op64, r_lhs, r_rhs));
}

static uint32_t tbz_prev_non_const(const ZeusIrFunc *fn, uint32_t id) {
    uint32_t p = fn->insts[id].prev_inst;
    while (p != ZEUS_IR_NONE &&
           (fn->insts[p].op == IR_CONST_I || fn->insts[p].op == IR_CONST_F ||
            fn->insts[p].op == IR_NOP)) {
        p = fn->insts[p].prev_inst;
    }
    return p;
}

uint32_t zeus_a64_tbz_next_non_const(const ZeusIrFunc *fn, uint32_t id) {
    uint32_t n = fn->insts[id].next_inst;
    while (n != ZEUS_IR_NONE &&
           (fn->insts[n].op == IR_CONST_I || fn->insts[n].op == IR_CONST_F ||
            fn->insts[n].op == IR_NOP)) {
        n = fn->insts[n].next_inst;
    }
    return n;
}

bool zeus_a64_match_tbz_branch(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                             uint32_t br_id, uint32_t *out_val, uint32_t *out_bit, bool *out_nz,
                             uint32_t *out_fused_id) {
    if (fn->inst_count >= 2000u) { return false; }
    const ZeusIrInst *br = &fn->insts[br_id];
    if (br->op != IR_BR || br->prev_inst == ZEUS_IR_NONE) { return false; }
    uint32_t cmp_id = tbz_prev_non_const(fn, br_id);
    if (cmp_id == ZEUS_IR_NONE || cmp_id != br->a || uses[cmp_id] != 1u) { return false; }
    const ZeusIrInst *cmp = &fn->insts[cmp_id];

    /* Pattern 0: Direct single-bit test `br (x & (1 << k)), T, F` -> TBNZ x, #k */
    if (cmp->op == IR_AND && skip[cmp_id] == 0u) {
        uint32_t val_id = ZEUS_IR_NONE;
        uint64_t mask = 0u;
        if (fn->insts[cmp->b].op == IR_CONST_I) {
            val_id = cmp->a;
            mask = fn->insts[cmp->b].imm_u64;
        } else if (fn->insts[cmp->a].op == IR_CONST_I) {
            val_id = cmp->b;
            mask = fn->insts[cmp->a].imm_u64;
        }
        if (val_id != ZEUS_IR_NONE && mask != 0u && (mask & (mask - 1u)) == 0u) {
            uint32_t bit = 0u;
            while ((mask >> bit) > 1u) { bit++; }
            uint32_t max_bits = ir_type_is_64(cmp->type) ? 64u : 32u;
            if (bit < max_bits) {
                if (out_val) { *out_val = val_id; }
                if (out_bit) { *out_bit = bit; }
                if (out_nz) { *out_nz = true; }
                if (out_fused_id) { *out_fused_id = cmp_id; }
                return true;
            }
        }
        return false;
    }

    if (cmp->op != IR_ICMP || cmp_id != br->prev_inst) { return false; }

    /* Pattern 1: Sign-bit test `x < 0` / `x >= 0` -> TBNZ/TBZ x, #sign_bit
     * (including `(signed char)b < 0` / `>= 0` skipping single-use non-fused SEXT!) */
    if ((cmp->cmp == IR_CMP_SLT || cmp->cmp == IR_CMP_SGE) &&
        cmp->b < fn->inst_count && fn->insts[cmp->b].op == IR_CONST_I &&
        fn->insts[cmp->b].imm_u64 == 0u && cmp->a < fn->inst_count) {
        uint32_t lhs_id = cmp->a;
        const ZeusIrInst *lhs = &fn->insts[lhs_id];
        bool nz = (cmp->cmp == IR_CMP_SLT);
        if (lhs->op == IR_SEXT && lhs_id == tbz_prev_non_const(fn, cmp_id) && uses[lhs_id] == 1u &&
            skip[lhs_id] == 0u && lhs->a < fn->inst_count &&
            (fn->insts[lhs->a].type == IR_I8 || fn->insts[lhs->a].type == IR_I16)) {
            uint32_t bit = (fn->insts[lhs->a].type == IR_I8) ? 7u : 15u;
            if (out_val) { *out_val = lhs->a; }
            if (out_bit) { *out_bit = bit; }
            if (out_nz) { *out_nz = nz; }
            if (out_fused_id) { *out_fused_id = lhs_id; }
            return true;
        }
        if (lhs->type == IR_I8 || lhs->type == IR_I16 ||
            lhs->type == IR_I32 || lhs->type == IR_I64) {
            uint32_t bit = (lhs->type == IR_I8) ? 7u
                         : (lhs->type == IR_I16) ? 15u
                         : (lhs->type == IR_I32) ? 31u : 63u;
            if (out_val) { *out_val = lhs_id; }
            if (out_bit) { *out_bit = bit; }
            if (out_nz) { *out_nz = nz; }
            if (out_fused_id) { *out_fused_id = ZEUS_IR_NONE; }
            return true;
        }
    }

    /* Pattern 1b: Narrow unsigned [0..255] high-bit test (e.g. SQLite varint `c < 0x80` / `>= 0x80`) */
    if (cmp->a < fn->inst_count && cmp->b < fn->inst_count &&
        fn->insts[cmp->b].op == IR_CONST_I) {
        uint64_t imm = fn->insts[cmp->b].imm_u64;
        ZeusIrType lty = fn->insts[cmp->a].type;
        bool is_signed_c = (cmp->cmp == IR_CMP_SLT || cmp->cmp == IR_CMP_SLE ||
                            cmp->cmp == IR_CMP_SGT || cmp->cmp == IR_CMP_SGE);
        if ((lty != IR_I8 || !is_signed_c) &&
            zeus_a64_ir_val_is_narrow_uext(fn, cmp->a, IR_I8)) {
            bool matched_b7 = false, nz_b7 = false;
            if ((cmp->cmp == IR_CMP_SLT || cmp->cmp == IR_CMP_ULT) && imm == 128u) {
                matched_b7 = true; nz_b7 = false;
            } else if ((cmp->cmp == IR_CMP_SGE || cmp->cmp == IR_CMP_UGE) && imm == 128u) {
                matched_b7 = true; nz_b7 = true;
            } else if ((cmp->cmp == IR_CMP_SLE || cmp->cmp == IR_CMP_ULE) && imm == 127u) {
                matched_b7 = true; nz_b7 = false;
            } else if ((cmp->cmp == IR_CMP_SGT || cmp->cmp == IR_CMP_UGT) && imm == 127u) {
                matched_b7 = true; nz_b7 = true;
            }
            if (matched_b7) {
                if (out_val) { *out_val = cmp->a; }
                if (out_bit) { *out_bit = 7u; }
                if (out_nz) { *out_nz = nz_b7; }
                if (out_fused_id) { *out_fused_id = ZEUS_IR_NONE; }
                return true;
            }
        }
    }

    /* Pattern 2: Single-bit test `(x & (1 << k)) ==/!= 0` -> TBZ/TBNZ x, #k */
    if (cmp->cmp != IR_CMP_EQ && cmp->cmp != IR_CMP_NE) { return false; }
    uint32_t and_id = tbz_prev_non_const(fn, cmp_id);
    if (and_id == ZEUS_IR_NONE || uses[and_id] != 1u || skip[and_id] != 0u) { return false; }
    uint32_t zero_id = ZEUS_IR_NONE;
    if (cmp->a == and_id) { zero_id = cmp->b; }
    else if (cmp->b == and_id) { zero_id = cmp->a; }
    else { return false; }
    if (fn->insts[zero_id].op != IR_CONST_I || fn->insts[zero_id].imm_u64 != 0u) { return false; }
    const ZeusIrInst *and_ins = &fn->insts[and_id];
    if (and_ins->op != IR_AND) { return false; }
    uint32_t val_id = ZEUS_IR_NONE;
    uint64_t mask = 0u;
    if (fn->insts[and_ins->b].op == IR_CONST_I) {
        val_id = and_ins->a;
        mask = fn->insts[and_ins->b].imm_u64;
    } else if (fn->insts[and_ins->a].op == IR_CONST_I) {
        val_id = and_ins->b;
        mask = fn->insts[and_ins->a].imm_u64;
    } else {
        return false;
    }
    if (mask == 0u || (mask & (mask - 1u)) != 0u) { return false; }
    uint32_t bit = 0u;
    while ((mask >> bit) > 1u) { bit++; }
    uint32_t max_bits = ir_type_is_64(and_ins->type) ? 64u : 32u;
    if (bit >= max_bits) { return false; }
    if (out_val) { *out_val = val_id; }
    if (out_bit) { *out_bit = bit; }
    if (out_nz) { *out_nz = (cmp->cmp == IR_CMP_NE); }
    if (out_fused_id) { *out_fused_id = and_id; }
    return true;
}

bool zeus_a64_match_tst_icmp(const ZeusIrFunc *fn, const uint32_t *uses, uint32_t cmp_id,
                           uint32_t *out_and_id, uint32_t *out_val_id,
                           uint32_t *out_n, uint32_t *out_immr, uint32_t *out_imms,
                           bool *out_sf64) {
    const ZeusIrInst *cmp = &fn->insts[cmp_id];
    if (cmp->op != IR_ICMP || (cmp->cmp != IR_CMP_EQ && cmp->cmp != IR_CMP_NE)) { return false; }
    if (cmp->prev_inst == ZEUS_IR_NONE) { return false; }
    uint32_t and_id = cmp->prev_inst;
    if (uses[and_id] != 1u) { return false; }
    uint32_t zero_id = ZEUS_IR_NONE;
    if (cmp->a == and_id) { zero_id = cmp->b; }
    else if (cmp->b == and_id) { zero_id = cmp->a; }
    else { return false; }
    if (fn->insts[zero_id].op != IR_CONST_I || fn->insts[zero_id].imm_u64 != 0u) { return false; }
    const ZeusIrInst *and_ins = &fn->insts[and_id];
    if (and_ins->op != IR_AND) { return false; }
    uint32_t val_id = ZEUS_IR_NONE;
    uint64_t mask = 0u;
    if (fn->insts[and_ins->b].op == IR_CONST_I) {
        val_id = and_ins->a;
        mask = fn->insts[and_ins->b].imm_u64;
    } else if (fn->insts[and_ins->a].op == IR_CONST_I) {
        val_id = and_ins->b;
        mask = fn->insts[and_ins->a].imm_u64;
    } else {
        return false;
    }
    bool sf64 = ir_type_is_64(and_ins->type);
    uint32_t n = 0u, immr = 0u, imms = 0u;
    if (!arm64_encode_bitmask_run(sf64, mask, &n, &immr, &imms)) { return false; }
    if (out_and_id) { *out_and_id = and_id; }
    if (out_val_id) { *out_val_id = val_id; }
    if (out_n) { *out_n = n; }
    if (out_immr) { *out_immr = immr; }
    if (out_imms) { *out_imms = imms; }
    if (out_sf64) { *out_sf64 = sf64; }
    return true;
}

/* NZCV 4-bit immediate (N=8,Z=4,C=2,V=1) that makes `cond` evaluate to FALSE. */
uint32_t zeus_a64_arm64_cond_false_nzcv(Arm64Cond cond) {
    switch (cond) {
        case ARM64_COND_EQ: return 0u; /* Z=0 */
        case ARM64_COND_NE: return 4u; /* Z=1 */
        case ARM64_COND_CS: return 0u; /* C=0 */
        case ARM64_COND_CC: return 2u; /* C=1 */
        case ARM64_COND_HI: return 0u; /* C=0,Z=0 */
        case ARM64_COND_LS: return 2u; /* C=1,Z=0 */
        case ARM64_COND_GE: return 8u; /* N=1,V=0 */
        case ARM64_COND_LT: return 0u; /* N=0,V=0 */
        case ARM64_COND_GT: return 4u; /* Z=1 */
        case ARM64_COND_LE: return 0u; /* Z=0,N=0,V=0 */
        default:            return 0u;
    }
}

bool zeus_a64_bb_starts_with_phi(const ZeusIrFunc *fn, uint32_t bb) {
    if (bb >= fn->block_count) { return false; }
    uint32_t f = fn->blocks[bb].first_inst;
    return f != ZEUS_IR_NONE && fn->insts[f].op == IR_PHI;
}

const ZeusIrInst *zeus_a64_match_ccmp_mid_block(const Arm64FnGen *g, uint32_t m,
                                             const ZeusIrInst **out_br) {
    const ZeusIrFunc *fn = g->fn;
    uint32_t last = fn->blocks[m].last_inst;
    if (last == ZEUS_IR_NONE || fn->insts[last].op != IR_BR) { return NULL; }
    const ZeusIrInst *mbr = &fn->insts[last];
    uint32_t cmp_id = ZEUS_IR_NONE;
    for (uint32_t c = fn->blocks[m].first_inst; c != last; c = fn->insts[c].next_inst) {
        if (c == ZEUS_IR_NONE) { return NULL; }
        const ZeusIrInst *ci = &fn->insts[c];
        if (ci->op == IR_NOP || ci->op == IR_CONST_I) { continue; }
        if (g->alias != NULL && g->alias[c] != c) { continue; }
        if (ci->op == IR_ICMP && cmp_id == ZEUS_IR_NONE) {
            cmp_id = c;
            continue;
        }
        return NULL;
    }
    if (cmp_id == ZEUS_IR_NONE || mbr->a != cmp_id || g->use_count[cmp_id] != 1u) {
        return NULL;
    }
    const ZeusIrInst *cmp2 = &fn->insts[cmp_id];
    ZeusIrType ty2 = fn->insts[cmp2->a].type;
    if (ty2 != IR_I32 && ty2 != IR_I64 && ty2 != IR_PTR) { return NULL; }
    uint32_t a2 = resolve_alias(g, cmp2->a);
    uint32_t b2 = resolve_alias(g, cmp2->b);
    if (fn->insts[a2].block_id == m && fn->insts[a2].op != IR_CONST_I) { return NULL; }
    if (fn->insts[b2].block_id == m && fn->insts[b2].op != IR_CONST_I) { return NULL; }
    /* Any IR_CONST_I defined inside skipped block m must ONLY be used by cmp2 inside m */
    for (uint32_t c = fn->blocks[m].first_inst; c != last; c = fn->insts[c].next_inst) {
        if (fn->insts[c].op == IR_CONST_I) {
            uint32_t expected_uses = (a2 == c ? 1u : 0u) + (b2 == c ? 1u : 0u);
            if (g->use_count[c] != expected_uses) { return NULL; }
        }
    }
    *out_br = mbr;
    return cmp2;
}

bool zeus_a64_match_tst_branch(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                             uint32_t br_id, uint8_t expect_and_skip, uint32_t *out_and_id,
                             uint32_t *out_val_id, uint32_t *out_n, uint32_t *out_immr,
                             uint32_t *out_imms, bool *out_sf64, bool *out_invert) {
    const ZeusIrInst *br = &fn->insts[br_id];
    if (br->op != IR_BR || br->prev_inst == ZEUS_IR_NONE) { return false; }
    uint32_t prev = tbz_prev_non_const(fn, br_id);
    if (prev == ZEUS_IR_NONE || prev != br->a || uses[prev] != 1u) { return false; }
    const ZeusIrInst *pins = &fn->insts[prev];
    uint32_t and_id = ZEUS_IR_NONE;
    bool invert = false;
    if (pins->op == IR_AND && skip[prev] == expect_and_skip) {
        and_id = prev;
        invert = false;
    } else if (pins->op == IR_ICMP && prev == br->prev_inst &&
               (pins->cmp == IR_CMP_EQ || pins->cmp == IR_CMP_NE)) {
        uint32_t cid_and = ZEUS_IR_NONE;
        if (!zeus_a64_match_tst_icmp(fn, uses, prev, &cid_and, out_val_id, out_n, out_immr, out_imms,
                            out_sf64)) {
            return false;
        }
        if (skip[cid_and] != expect_and_skip) { return false; }
        if (out_and_id) { *out_and_id = cid_and; }
        if (out_invert) { *out_invert = (pins->cmp == IR_CMP_EQ); }
        return true;
    } else {
        return false;
    }
    const ZeusIrInst *and_ins = &fn->insts[and_id];
    uint32_t val_id = ZEUS_IR_NONE;
    uint64_t mask = 0u;
    if (fn->insts[and_ins->b].op == IR_CONST_I) {
        val_id = and_ins->a;
        mask = fn->insts[and_ins->b].imm_u64;
    } else if (fn->insts[and_ins->a].op == IR_CONST_I) {
        val_id = and_ins->b;
        mask = fn->insts[and_ins->a].imm_u64;
    } else {
        return false;
    }
    bool sf64 = ir_type_is_64(and_ins->type);
    uint32_t n = 0u, immr = 0u, imms = 0u;
    if (!arm64_encode_bitmask_run(sf64, mask, &n, &immr, &imms)) { return false; }
    if (out_and_id) { *out_and_id = and_id; }
    if (out_val_id) { *out_val_id = val_id; }
    if (out_n) { *out_n = n; }
    if (out_immr) { *out_immr = immr; }
    if (out_imms) { *out_imms = imms; }
    if (out_sf64) { *out_sf64 = sf64; }
    if (out_invert) { *out_invert = invert; }
    return true;
}

bool zeus_a64_op_preserves_nzcv(ZeusIrOp op) {
    switch (op) {
        case IR_NOP:
        case IR_CONST_I:
        case IR_COPY:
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
        case IR_POPCNT:
        case IR_FRAME_ADDR:
        case IR_SRET_PTR:
        case IR_SEXT:
        case IR_ZEXT:
        case IR_TRUNC:
        case IR_PTRTOINT:
        case IR_INTTOPTR:
        case IR_CONST_F:
        case IR_FADD:
        case IR_FSUB:
        case IR_FMUL:
        case IR_FDIV:
        case IR_FNEG:
        case IR_FEXT:
        case IR_FTRUNC:
        case IR_SITOFP:
        case IR_UITOFP:
        case IR_FPTOSI:
        case IR_FPTOUI:
            return true;
        default:
            return false;
    }
}

static bool is_single_inst_const_i(const ZeusIrInst *ins) {
    if (ins->op != IR_CONST_I) { return false; }
    return ins->imm_u64 <= 0xffffu || ~ins->imm_u64 <= 0xffffu ||
           (!ir_type_is_64(ins->type) && (~(uint32_t)ins->imm_u64) <= 0xffffu);
}

static uint32_t prev_non_remat(const ZeusIrFunc *fn, uint32_t id) {
    uint32_t p = fn->insts[id].prev_inst;
    while (p != ZEUS_IR_NONE && is_single_inst_const_i(&fn->insts[p])) {
        p = fn->insts[p].prev_inst;
    }
    return p;
}

/* Match contiguous address-plus-constant-offset right before mem_id:
 *   [ptrtoint(base) ->] add/sub(base, const_imm) -> inttoptr -> mem_id
 * or direct IR_ALLOCA -> [SP, #alloca_off]. Supports both unsigned scaled offsets
 * (LDR/STR [base, #uimm]) and signed unscaled 9-bit offsets (LDUR/STUR [base, #simm9]). */
bool zeus_a64_match_base_imm_addr(const Arm64FnGen *g, uint32_t cur_bb, uint32_t mem_id,
                                uint32_t ptr_id, uint32_t bytes, BaseImmAddrMatch *out) {
    const ZeusIrFunc *fn = g->fn;
    if (ptr_id >= fn->inst_count || bytes == 0u) { return false; }
    const ZeusIrInst *ptr_ins = &fn->insts[ptr_id];

    if (ptr_ins->op == IR_ALLOCA) {
        if (ptr_ins->a > 16u) { return false; }
        uint32_t off = g->alloca_off[ptr_id];
        if (off != UINT32_MAX && (off % bytes) == 0u && (off / bytes) <= 4095u) {
            out->is_sp = true;
            out->is_unscaled = false;
            out->base_id = ZEUS_IR_NONE;
            out->imm = off;
            out->simm9 = 0;
            out->fused_cnt = 0u;
            return true;
        }
        return false;
    }

    if (g->use_count[ptr_id] != 1u || prev_non_remat(fn, mem_id) != ptr_id) { return false; }
    if (ptr_ins->op != IR_INTTOPTR || ptr_ins->block_id != cur_bb) { return false; }

    uint32_t add_id = ptr_ins->a;
    if (add_id >= fn->inst_count || g->use_count[add_id] != 1u ||
        prev_non_remat(fn, ptr_id) != add_id) {
        return false;
    }
    const ZeusIrInst *add = &fn->insts[add_id];
    if ((add->op != IR_ADD && add->op != IR_SUB) || add->type != IR_I64 ||
        add->block_id != cur_bb) {
        return false;
    }

    uint32_t base_id = ZEUS_IR_NONE;
    int64_t soff = 0;
    if (add->op == IR_ADD) {
        if (add->b < fn->inst_count && fn->insts[add->b].op == IR_CONST_I) {
            base_id = add->a;
            soff = (int64_t)fn->insts[add->b].imm_u64;
        } else if (add->a < fn->inst_count && fn->insts[add->a].op == IR_CONST_I) {
            base_id = add->b;
            soff = (int64_t)fn->insts[add->a].imm_u64;
        } else {
            return false;
        }
    } else {
        /* IR_SUB: base - const_imm */
        if (add->b < fn->inst_count && fn->insts[add->b].op == IR_CONST_I) {
            base_id = add->a;
            uint64_t sub_u = fn->insts[add->b].imm_u64;
            if (sub_u > 256u) { return false; }
            soff = -(int64_t)sub_u;
        } else {
            return false;
        }
    }

    bool use_unscaled = false;
    if (soff >= 0 && (uint64_t)soff <= 4095u * (uint64_t)bytes &&
        ((uint64_t)soff % (uint64_t)bytes) == 0u) {
        use_unscaled = false;
    } else if (soff >= -256 && soff <= 255) {
        use_unscaled = true;
    } else {
        return false;
    }

    out->is_sp = false;
    out->is_unscaled = use_unscaled;
    out->imm = use_unscaled ? 0u : (uint32_t)soff;
    out->simm9 = use_unscaled ? (int32_t)soff : 0;
    out->fused_cnt = 0u;
    out->fused[out->fused_cnt++] = ptr_id;
    out->fused[out->fused_cnt++] = add_id;

    if (base_id < fn->inst_count && g->use_count[base_id] == 1u &&
        prev_non_remat(fn, add_id) == base_id &&
        fn->insts[base_id].op == IR_PTRTOINT && fn->insts[base_id].block_id == cur_bb) {
        out->fused[out->fused_cnt++] = base_id;
        out->base_id = fn->insts[base_id].a;
    } else {
        out->base_id = base_id;
    }
    if (!use_unscaled && out->base_id < fn->inst_count &&
        fn->insts[out->base_id].op == IR_ALLOCA && fn->insts[out->base_id].a <= 16u &&
        g->alloca_off[out->base_id] != UINT32_MAX) {
        uint64_t total_off = (uint64_t)g->alloca_off[out->base_id] + (uint64_t)soff;
        if ((total_off % (uint64_t)bytes) == 0u && total_off <= 4095u * (uint64_t)bytes) {
            out->is_sp = true;
            out->is_unscaled = false;
            out->base_id = ZEUS_IR_NONE;
            out->imm = (uint32_t)total_off;
        }
    }
    return true;
}

bool zeus_a64_match_indexed_addr(const ZeusIrFunc *fn, const uint32_t *uses, uint32_t cur_bb,
                                uint32_t mem_id, uint32_t ptr_id, uint32_t bytes,
                                IndexedAddrMatch *out) {
    if (ptr_id >= fn->inst_count || uses[ptr_id] != 1u) { return false; }
    if (prev_non_remat(fn, mem_id) != ptr_id) { return false; }
    const ZeusIrInst *i2p = &fn->insts[ptr_id];
    if (i2p->op != IR_INTTOPTR || i2p->block_id != cur_bb) { return false; }

    uint32_t add_id = i2p->a;
    if (add_id >= fn->inst_count || uses[add_id] != 1u || prev_non_remat(fn, ptr_id) != add_id) {
        return false;
    }
    const ZeusIrInst *add = &fn->insts[add_id];
    if (add->op != IR_ADD || add->type != IR_I64 || add->block_id != cur_bb) { return false; }

    uint32_t req_shift = 0u;
    if (bytes == 2u) { req_shift = 1u; }
    else if (bytes == 4u) { req_shift = 2u; }
    else if (bytes == 8u) { req_shift = 3u; }
    else if (bytes != 1u) { return false; }

    out->fused_cnt = 0u;
    out->fused[out->fused_cnt++] = ptr_id;
    out->fused[out->fused_cnt++] = add_id;

    uint32_t base_id = add->a;
    uint32_t off_id = add->b;
    uint32_t cur_prev = prev_non_remat(fn, add_id);

    /* Fuse optional adjacent single-use IR_PTRTOINT sitting right before add */
    if (cur_prev != ZEUS_IR_NONE && cur_prev < fn->inst_count && uses[cur_prev] == 1u &&
        fn->insts[cur_prev].op == IR_PTRTOINT && fn->insts[cur_prev].block_id == cur_bb) {
        if (base_id == cur_prev) {
            out->fused[out->fused_cnt++] = cur_prev;
            base_id = fn->insts[cur_prev].a;
            cur_prev = prev_non_remat(fn, cur_prev);
        } else if (off_id == cur_prev) {
            out->fused[out->fused_cnt++] = cur_prev;
            off_id = fn->insts[cur_prev].a;
            cur_prev = prev_non_remat(fn, cur_prev);
        }
    }

    if (req_shift == 0u) {
        if (off_id < fn->inst_count && uses[off_id] == 1u && cur_prev == off_id &&
            fn->insts[off_id].op == IR_SEXT && fn->insts[off_id].block_id == cur_bb &&
            fn->insts[fn->insts[off_id].a].type == IR_I32) {
            out->fused[out->fused_cnt++] = off_id;
            out->base_id = base_id;
            out->idx_id = fn->insts[off_id].a;
            out->option = 6u; /* SXTW */
            out->scale = false;
            return true;
        }
        if (base_id < fn->inst_count && uses[base_id] == 1u && cur_prev == base_id &&
            fn->insts[base_id].op == IR_SEXT && fn->insts[base_id].block_id == cur_bb &&
            fn->insts[fn->insts[base_id].a].type == IR_I32) {
            out->fused[out->fused_cnt++] = base_id;
            out->base_id = off_id;
            out->idx_id = fn->insts[base_id].a;
            out->option = 6u; /* SXTW */
            out->scale = false;
            return true;
        }
        out->base_id = base_id;
        out->idx_id = off_id;
        out->option = 3u; /* LSL #0 */
        out->scale = false;
        return true;
    }

    /* bytes in {2, 4, 8}: require contiguous shl(x, req_shift) right before add (or p2i) */
    uint32_t shl_id = ZEUS_IR_NONE;
    if (off_id < fn->inst_count && uses[off_id] == 1u && cur_prev == off_id &&
        fn->insts[off_id].op == IR_SHL && fn->insts[off_id].block_id == cur_bb &&
        fn->insts[fn->insts[off_id].b].op == IR_CONST_I &&
        fn->insts[fn->insts[off_id].b].imm_u64 == req_shift) {
        shl_id = off_id;
        out->base_id = base_id;
    } else if (base_id < fn->inst_count && uses[base_id] == 1u && cur_prev == base_id &&
               fn->insts[base_id].op == IR_SHL && fn->insts[base_id].block_id == cur_bb &&
               fn->insts[fn->insts[base_id].b].op == IR_CONST_I &&
               fn->insts[fn->insts[base_id].b].imm_u64 == req_shift) {
        shl_id = base_id;
        out->base_id = off_id;
    } else {
        /* Unscaled register-offset load/store: LDR/STR [base, off] (LSL #0) */
        out->base_id = base_id;
        out->idx_id = off_id;
        out->option = 3u;
        out->scale = false;
        return true;
    }

    out->fused[out->fused_cnt++] = shl_id;
    uint32_t x_id = fn->insts[shl_id].a;
    if (x_id < fn->inst_count && uses[x_id] == 1u && prev_non_remat(fn, shl_id) == x_id &&
        fn->insts[x_id].op == IR_SEXT && fn->insts[x_id].block_id == cur_bb &&
        fn->insts[fn->insts[x_id].a].type == IR_I32) {
        out->fused[out->fused_cnt++] = x_id;
        out->idx_id = fn->insts[x_id].a;
        out->option = 6u; /* SXTW */
        out->scale = true;
        return true;
    }
    out->idx_id = x_id;
    out->option = 3u; /* LSL #req_shift */
    out->scale = true;
    return true;
}

bool zeus_a64_match_madd_sub(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                           uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_mul,
                           uint32_t *out_ma, uint32_t *out_mb, uint32_t *out_acc) {
    const ZeusIrInst *ins = &fn->insts[cur];
    if ((ins->op != IR_ADD && ins->op != IR_SUB) ||
        (ins->type != IR_I32 && ins->type != IR_I64)) {
        return false;
    }
    uint32_t prev = ins->prev_inst;
    if (prev == ZEUS_IR_NONE || uses[prev] != 1u || skip[prev] != expect_fused_skip) {
        return false;
    }
    const ZeusIrInst *pins = &fn->insts[prev];
    if (pins->op != IR_MUL || pins->type != ins->type) {
        return false;
    }
    if (ins->b == prev && ins->a != prev) {
        *out_mul = prev;
        *out_ma = pins->a;
        *out_mb = pins->b;
        *out_acc = ins->a;
        return true;
    }
    if (ins->op == IR_ADD && ins->a == prev && ins->b != prev) {
        *out_mul = prev;
        *out_ma = pins->a;
        *out_mb = pins->b;
        *out_acc = ins->b;
        return true;
    }
    return false;
}

bool zeus_a64_match_fmadd_fmsub(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                              uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_mul,
                              uint32_t *out_ma, uint32_t *out_mb, uint32_t *out_acc) {
    const ZeusIrInst *ins = &fn->insts[cur];
    if ((ins->op != IR_FADD && ins->op != IR_FSUB) ||
        (ins->type != IR_F32 && ins->type != IR_F64)) {
        return false;
    }
    uint32_t prev = ins->prev_inst;
    if (prev == ZEUS_IR_NONE || uses[prev] != 1u || skip[prev] != expect_fused_skip) {
        return false;
    }
    const ZeusIrInst *pins = &fn->insts[prev];
    if (pins->op != IR_FMUL || pins->type != ins->type) {
        return false;
    }
    if (ins->b == prev && ins->a != prev) {
        *out_mul = prev;
        *out_ma = pins->a;
        *out_mb = pins->b;
        *out_acc = ins->a;
        return true;
    }
    if (ins->op == IR_FADD && ins->a == prev && ins->b != prev) {
        *out_mul = prev;
        *out_ma = pins->a;
        *out_mb = pins->b;
        *out_acc = ins->b;
        return true;
    }
    return false;
}

bool zeus_a64_match_vmla(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                        uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_mul,
                        uint32_t *out_ma, uint32_t *out_mb, uint32_t *out_acc) {
    const ZeusIrInst *ins = &fn->insts[cur];
    if (ins->op != IR_VADD ||
        (ins->type != IR_V4I32 && ins->type != IR_V4F32 && ins->type != IR_V2F64)) {
        return false;
    }
    uint32_t prev = ins->prev_inst;
    if (prev == ZEUS_IR_NONE || uses[prev] != 1u || skip[prev] != expect_fused_skip) {
        return false;
    }
    const ZeusIrInst *pins = &fn->insts[prev];
    if (pins->op != IR_VMUL || pins->type != ins->type) {
        return false;
    }
    if (ins->b == prev && ins->a != prev) {
        *out_mul = prev;
        *out_ma = pins->a;
        *out_mb = pins->b;
        *out_acc = ins->a;
        return true;
    }
    if (ins->a == prev && ins->b != prev) {
        *out_mul = prev;
        *out_ma = pins->a;
        *out_mb = pins->b;
        *out_acc = ins->b;
        return true;
    }
    return false;
}

bool zeus_a64_match_vsmlal(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                          uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_mul,
                          uint32_t *out_ma, uint32_t *out_mb, uint32_t *out_acc) {
    const ZeusIrInst *ins = &fn->insts[cur];
    if (ins->op != IR_VADD || ins->type != IR_V2I64) { return false; }
    uint32_t prev = ins->prev_inst;
    if (prev == ZEUS_IR_NONE || uses[prev] != 1u || skip[prev] != expect_fused_skip) {
        return false;
    }
    const ZeusIrInst *pins = &fn->insts[prev];
    if (pins->op != IR_VSMUL_SUM || pins->type != IR_V2I64) { return false; }
    if (ins->b == prev && ins->a != prev) {
        *out_mul = prev; *out_ma = pins->a; *out_mb = pins->b; *out_acc = ins->a;
        return true;
    }
    if (ins->a == prev && ins->b != prev) {
        *out_mul = prev; *out_ma = pins->a; *out_mb = pins->b; *out_acc = ins->b;
        return true;
    }
    return false;
}

bool zeus_a64_match_vsadalp(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                           uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_lp,
                           uint32_t *out_src, uint32_t *out_acc) {
    const ZeusIrInst *ins = &fn->insts[cur];
    if (ins->op != IR_VADD || ins->type != IR_V2I64) { return false; }
    uint32_t prev = ins->prev_inst;
    if (prev == ZEUS_IR_NONE || uses[prev] != 1u || skip[prev] != expect_fused_skip) {
        return false;
    }
    const ZeusIrInst *pins = &fn->insts[prev];
    if (pins->op != IR_VSADDLP || pins->type != IR_V2I64) { return false; }
    if (ins->b == prev && ins->a != prev) {
        *out_lp = prev; *out_src = pins->a; *out_acc = ins->a;
        return true;
    }
    if (ins->a == prev && ins->b != prev) {
        *out_lp = prev; *out_src = pins->a; *out_acc = ins->b;
        return true;
    }
    return false;
}

static bool is_zero_cost_between(const ZeusIrFunc *fn, uint32_t id) {
    if (zeus_a64_arm64_noop_alias(fn, id) != id) { return true; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_CONST_I &&
        (ins->imm_u64 <= 0xffffu || ~ins->imm_u64 <= 0xffffu ||
         (ins->type != IR_I64 && ins->type != IR_PTR && (~(uint32_t)ins->imm_u64) <= 0xffffu))) {
        return true;
    }
    return false;
}

bool zeus_a64_match_ext_add_sub(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                              uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_sh_id,
                              uint32_t *out_ext_id, uint32_t *out_rn, uint32_t *out_rm,
                              bool *out_signed, uint32_t *out_shift) {
    const ZeusIrInst *ins = &fn->insts[cur];
    if ((ins->op != IR_ADD && ins->op != IR_SUB) || ins->type != IR_I64) {
        return false;
    }
    bool comm = (ins->op == IR_ADD);
    uint32_t prev = ins->prev_inst;
    for (uint32_t guard = 0u; guard < 4u && prev != ZEUS_IR_NONE; guard++) {
        if (prev == ins->b || (comm && prev == ins->a)) { break; }
        if (is_zero_cost_between(fn, prev)) {
            prev = fn->insts[prev].prev_inst;
            continue;
        }
        break;
    }
    if (prev == ZEUS_IR_NONE || uses[prev] != 1u || skip[prev] != expect_fused_skip) {
        return false;
    }
    uint32_t rn = ZEUS_IR_NONE;
    if (ins->b == prev && ins->a != prev) { rn = ins->a; }
    else if (comm && ins->a == prev && ins->b != prev) { rn = ins->b; }
    else { return false; }

    const ZeusIrInst *pins = &fn->insts[prev];
    if (pins->op == IR_SHL && pins->type == IR_I64 &&
        pins->b < fn->inst_count && fn->insts[pins->b].op == IR_CONST_I) {
        uint64_t sh = fn->insts[pins->b].imm_u64 & 63u;
        if (sh < 1u || sh > 4u) { return false; }
        uint32_t eprev = pins->prev_inst;
        for (uint32_t guard = 0u; guard < 4u && eprev != ZEUS_IR_NONE; guard++) {
            if (eprev == pins->a) { break; }
            if (is_zero_cost_between(fn, eprev)) {
                eprev = fn->insts[eprev].prev_inst;
                continue;
            }
            break;
        }
        if (eprev != pins->a || eprev >= fn->inst_count ||
            uses[eprev] != 1u || skip[eprev] != expect_fused_skip) {
            return false;
        }
        const ZeusIrInst *eins = &fn->insts[eprev];
        if ((eins->op != IR_SEXT && eins->op != IR_ZEXT) ||
            eins->a >= fn->inst_count || fn->insts[eins->a].type != IR_I32) {
            return false;
        }
        *out_sh_id = prev;
        *out_ext_id = eprev;
        *out_rn = rn;
        *out_rm = eins->a;
        *out_signed = (eins->op == IR_SEXT);
        *out_shift = (uint32_t)sh;
        return true;
    }
    if ((pins->op == IR_SEXT || pins->op == IR_ZEXT) &&
        pins->a < fn->inst_count && fn->insts[pins->a].type == IR_I32) {
        *out_sh_id = ZEUS_IR_NONE;
        *out_ext_id = prev;
        *out_rn = rn;
        *out_rm = pins->a;
        *out_signed = (pins->op == IR_SEXT);
        *out_shift = 0u;
        return true;
    }
    return false;
}

bool zeus_a64_match_shifted_alu(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                              uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_sh_id,
                              uint32_t *out_rn, uint32_t *out_rm, uint32_t *out_stype,
                              uint32_t *out_shift) {
    const ZeusIrInst *ins = &fn->insts[cur];
    bool is_addsub = (ins->op == IR_ADD || ins->op == IR_SUB);
    bool is_logic = (ins->op == IR_AND || ins->op == IR_OR || ins->op == IR_XOR);
    if ((!is_addsub && !is_logic) || (ins->type != IR_I32 && ins->type != IR_I64)) {
        return false;
    }
    bool comm = (ins->op != IR_SUB);
    uint32_t prev = ins->prev_inst;
    for (uint32_t guard = 0u; guard < 4u && prev != ZEUS_IR_NONE; guard++) {
        if (prev == ins->b || (comm && prev == ins->a)) { break; }
        if (is_zero_cost_between(fn, prev)) {
            prev = fn->insts[prev].prev_inst;
            continue;
        }
        break;
    }
    if (prev == ZEUS_IR_NONE || uses[prev] != 1u || skip[prev] != expect_fused_skip) {
        return false;
    }
    const ZeusIrInst *pins = &fn->insts[prev];
    uint32_t stype = 0u;
    if (pins->op == IR_SHL) { stype = 0u; }
    else if (pins->op == IR_LSHR) { stype = 1u; }
    else if (pins->op == IR_ASHR) { stype = 2u; }
    else if (pins->op == IR_ROTR && is_logic) { stype = 3u; }
    else { return false; }

    if (pins->type != ins->type ||
        pins->b >= fn->inst_count || fn->insts[pins->b].op != IR_CONST_I) {
        return false;
    }
    uint32_t max_sh = (ins->type == IR_I64) ? 64u : 32u;
    uint32_t sh = (uint32_t)(fn->insts[pins->b].imm_u64 & (max_sh - 1u));
    if (sh == 0u || sh >= max_sh) {
        return false;
    }
    if (ins->b == prev && ins->a != prev) {
        *out_sh_id = prev;
        *out_rn = ins->a;
        *out_rm = pins->a;
        *out_stype = stype;
        *out_shift = sh;
        return true;
    }
    if (comm && ins->a == prev && ins->b != prev) {
        *out_sh_id = prev;
        *out_rn = ins->b;
        *out_rm = pins->a;
        *out_stype = stype;
        *out_shift = sh;
        return true;
    }
    return false;
}

bool zeus_a64_match_widening_mul(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                               uint32_t mul_id, uint8_t expect_ext_skip, bool *out_signed,
                               uint32_t *out_wa, uint32_t *out_wb,
                               uint32_t *out_skip_a, uint32_t *out_skip_b) {
    const ZeusIrInst *ins = &fn->insts[mul_id];
    if (ins->op != IR_MUL || ins->type != IR_I64) { return false; }
    if (ins->a >= fn->inst_count || ins->b >= fn->inst_count) { return false; }
    const ZeusIrInst *ea = &fn->insts[ins->a];
    const ZeusIrInst *eb = &fn->insts[ins->b];
    bool is_signed = false;
    if (ea->op == IR_SEXT && eb->op == IR_SEXT &&
        ea->a < fn->inst_count && eb->a < fn->inst_count &&
        fn->insts[ea->a].type == IR_I32 && fn->insts[eb->a].type == IR_I32) {
        is_signed = true;
    } else if (ea->op == IR_ZEXT && eb->op == IR_ZEXT &&
               ea->a < fn->inst_count && eb->a < fn->inst_count &&
               fn->insts[ea->a].type == IR_I32 && fn->insts[eb->a].type == IR_I32) {
        is_signed = false;
    } else {
        return false;
    }

    uint32_t skip_a = ZEUS_IR_NONE, skip_b = ZEUS_IR_NONE;
    uint32_t wa = ins->a, wb = ins->b;
    /* Only skip single-use SEXT/ZEXT when immediately preceding mul_id (no intervening writes) */
    uint32_t prev = ins->prev_inst;
    for (uint32_t guard = 0u; guard < 6u && prev != ZEUS_IR_NONE; guard++) {
        if (prev == ins->a && ins->a != ins->b && uses[prev] == 1u &&
            skip[prev] == expect_ext_skip) {
            skip_a = prev;
            wa = ea->a;
            prev = fn->insts[prev].prev_inst;
            continue;
        }
        if (prev == ins->b && ins->a != ins->b && uses[prev] == 1u &&
            skip[prev] == expect_ext_skip) {
            skip_b = prev;
            wb = eb->a;
            prev = fn->insts[prev].prev_inst;
            continue;
        }
        if (is_zero_cost_between(fn, prev)) {
            prev = fn->insts[prev].prev_inst;
            continue;
        }
        break;
    }
    *out_signed = is_signed;
    *out_wa = wa;
    *out_wb = wb;
    *out_skip_a = skip_a;
    *out_skip_b = skip_b;
    return true;
}

bool zeus_a64_match_ubfx(const ZeusIrFunc *fn, const uint32_t *uses, const uint8_t *skip,
                       uint32_t cur, uint8_t expect_fused_skip, uint32_t *out_lshr,
                       uint32_t *out_src, uint32_t *out_lsb, uint32_t *out_width) {
    const ZeusIrInst *ins = &fn->insts[cur];
    if (ins->op != IR_AND || (ins->type != IR_I32 && ins->type != IR_I64)) {
        return false;
    }
    if (ins->b >= fn->inst_count || fn->insts[ins->b].op != IR_CONST_I) {
        return false;
    }
    uint32_t reg_bits = (ins->type == IR_I64) ? 64u : 32u;
    uint64_t mask = fn->insts[ins->b].imm_u64;
    if (reg_bits == 32u) { mask &= UINT32_MAX; }
    if (mask == 0u || (mask & (mask + 1u)) != 0u) {
        return false;
    }
    uint32_t width = 0u;
    uint64_t tmp = mask;
    while ((tmp & 1u) != 0u) {
        tmp >>= 1;
        width++;
    }
    if (width == 0u || width >= reg_bits) { return false; }

    uint32_t prev = ins->prev_inst;
    for (uint32_t guard = 0u; guard < 4u && prev != ZEUS_IR_NONE; guard++) {
        if (prev == ins->a) { break; }
        if (is_zero_cost_between(fn, prev)) {
            prev = fn->insts[prev].prev_inst;
            continue;
        }
        break;
    }
    if (prev == ZEUS_IR_NONE || prev != ins->a || uses[prev] != 1u ||
        skip[prev] != expect_fused_skip) {
        return false;
    }
    const ZeusIrInst *pins = &fn->insts[prev];
    if ((pins->op != IR_LSHR && pins->op != IR_ASHR) || pins->type != ins->type ||
        pins->b >= fn->inst_count || fn->insts[pins->b].op != IR_CONST_I) {
        return false;
    }
    uint32_t lsb = (uint32_t)(fn->insts[pins->b].imm_u64 & (reg_bits - 1u));
    if (lsb == 0u || lsb + width > reg_bits) {
        return false;
    }
    *out_lshr = prev;
    *out_src = pins->a;
    *out_lsb = lsb;
    *out_width = width;
    return true;
}

bool zeus_a64_is_x0_targetable_gp_op(ZeusIrOp op) {
    switch (op) {
        case IR_ADD:
        case IR_SUB:
        case IR_MUL:
        case IR_UMULH:
        case IR_SMULH:
        case IR_SDIV:
        case IR_UDIV:
        case IR_SREM:
        case IR_UREM:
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
        case IR_POPCNT:
        case IR_FRAME_ADDR:
        case IR_SRET_PTR:
        case IR_LOAD:
        case IR_SEXT:
        case IR_ZEXT:
        case IR_TRUNC:
        case IR_SELECT:
        case IR_SYM_ADDR:
        case IR_GLOBAL_ADDR:
        case IR_TLS_ADDR:
        case IR_CALL:
            return true;
        default:
            return false;
    }
}

bool zeus_a64_arm64_val_is_zext(const ZeusIrFunc *fn, uint32_t id) {
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_LOAD || ins->op == IR_TRUNC) {
        return ins->type == IR_I8 || ins->type == IR_I16 || ins->type == IR_I32;
    }
    if (ins->type != IR_I32) { return false; }
    switch (ins->op) {
        case IR_ADD:
        case IR_SUB:
        case IR_MUL:
        case IR_UMULH:
        case IR_SMULH:
        case IR_SDIV:
        case IR_UDIV:
        case IR_SREM:
        case IR_UREM:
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
        case IR_POPCNT:
        case IR_FRAME_ADDR:
        case IR_SRET_PTR:
        case IR_ICMP:
        case IR_FCMP:
        case IR_SELECT:
        case IR_ZEXT:
        case IR_SEXT:
        case IR_FPTOSI:
        case IR_FPTOUI:
            return true;
        default:
            return false;
    }
}

bool zeus_a64_extract_mem64_base_off(const Arm64FnGen *g, uint32_t bb, uint32_t mem_id,
                                   uint32_t ptr_id, uint32_t bytes, bool *out_is_sp,
                                   uint32_t *out_base_id, uint32_t *out_imm) {
    BaseImmAddrMatch bm;
    if (zeus_a64_match_base_imm_addr(g, bb, mem_id, ptr_id, bytes, &bm) && !bm.is_unscaled) {
        *out_is_sp = bm.is_sp;
        *out_base_id = bm.base_id;
        *out_imm = bm.imm;
        return true;
    }
    IndexedAddrMatch im;
    if (zeus_a64_match_indexed_addr(g->fn, g->use_count, bb, mem_id, ptr_id, bytes, &im)) {
        return false;
    }
    if (ptr_id < g->fn->inst_count && g->skip_inst[ptr_id] == 0u) {
        *out_is_sp = false;
        *out_base_id = ptr_id;
        *out_imm = 0u;
        return true;
    }
    return false;
}

bool zeus_a64_mem_bases_equal(const ZeusIrFunc *fn, uint32_t b1, uint32_t b2) {
    if (b1 == b2) { return true; }
    if (b1 < fn->inst_count && fn->insts[b1].op == IR_PTRTOINT && fn->insts[b1].a == b2) {
        return true;
    }
    if (b2 < fn->inst_count && fn->insts[b2].op == IR_PTRTOINT && fn->insts[b2].a == b1) {
        return true;
    }
    return false;
}

uint32_t zeus_a64_next_emitted_inst(const Arm64FnGen *g, uint32_t id) {
    uint32_t nxt = g->fn->insts[id].next_inst;
    while (nxt != ZEUS_IR_NONE) {
        if (g->skip_inst[nxt] == 1u) {
            nxt = g->fn->insts[nxt].next_inst;
            continue;
        }
        const ZeusIrInst *ni = &g->fn->insts[nxt];
        if (is_single_inst_const_i(ni) && (!g->use_regalloc || g->ra.reg[nxt] < 0)) {
            nxt = ni->next_inst;
            continue;
        }
        break;
    }
    return nxt;
}

bool zeus_a64_inst_directly_uses(const ZeusIrFunc *fn, uint32_t inst_id, uint32_t val) {
    const ZeusIrInst *ins = &fn->insts[inst_id];
    switch (ins->op) {
        case IR_NOP:
        case IR_CONST_I:
        case IR_CONST_F:
        case IR_SYM_ADDR:
        case IR_GLOBAL_ADDR:
        case IR_TLS_ADDR:
        case IR_BLOCK_ADDR:
        case IR_ARG:
        case IR_ALLOCA:
        case IR_JMP:
        case IR_UNREACHABLE:
        case IR_TRAP:
            return false;
        case IR_BR:
        case IR_SWITCH:
        case IR_INDIRECT_BR:
        case IR_RET:
            return ins->a == val;
        case IR_PHI:
            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                if (fn->arg_pool[ins->arg_start + k + 1u] == val) { return true; }
            }
            return false;
        case IR_CALL:
            if (ins->sym.ptr == NULL && ins->a == val) { return true; }
            if (ins->call_ret_ptr == val) { return true; }
            for (uint32_t k = 0u; k < ins->arg_count; k++) {
                if (fn->arg_pool[ins->arg_start + k] == val) { return true; }
            }
            return false;
        default:
            return ins->a == val || ins->b == val || ins->c == val;
    }
}

static bool ptr_is_base_minus_2(const ZeusIrFunc *fn, uint32_t ptr_id, uint32_t base_ptr) {
    if (ptr_id >= fn->inst_count || fn->insts[ptr_id].op != IR_INTTOPTR) { return false; }
    uint32_t aid = fn->insts[ptr_id].a;
    if (aid >= fn->inst_count) { return false; }
    const ZeusIrInst *a = &fn->insts[aid];
    if (a->op == IR_ADD && a->type == IR_I64 && a->a < fn->inst_count && a->b < fn->inst_count) {
        if (fn->insts[a->a].op == IR_PTRTOINT && fn->insts[a->a].a == base_ptr &&
            fn->insts[a->b].op == IR_CONST_I && fn->insts[a->b].imm_u64 == (uint64_t)(int64_t)-2) {
            return true;
        }
    } else if (a->op == IR_SUB && a->type == IR_I64 && a->a < fn->inst_count && a->b < fn->inst_count) {
        if (fn->insts[a->a].op == IR_PTRTOINT && fn->insts[a->a].a == base_ptr &&
            fn->insts[a->b].op == IR_CONST_I && fn->insts[a->b].imm_u64 == 2u) {
            return true;
        }
    }
    return false;
}

static bool inst_in_ptr_minus_2(const ZeusIrFunc *fn, uint32_t id, uint32_t ptr_id) {
    if (id == ptr_id) { return true; }
    if (ptr_id >= fn->inst_count) { return false; }
    uint32_t aid = fn->insts[ptr_id].a;
    if (id == aid) { return true; }
    if (aid >= fn->inst_count) { return false; }
    return id == fn->insts[aid].a || id == fn->insts[aid].b;
}

static bool val_used_outside_pair(const ZeusIrFunc *fn, uint32_t v, uint32_t b1, uint32_t b2) {
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        if (b == b1 || b == b2) { continue; }
        for (uint32_t c = fn->blocks[b].first_inst; c != ZEUS_IR_NONE; c = fn->insts[c].next_inst) {
            const ZeusIrInst *ins = &fn->insts[c];
            if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    if (fn->arg_pool[ins->arg_start + k + 1u] == v) { return true; }
                }
            } else if (ins->op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a == v) { return true; }
                if (ins->call_ret_ptr == v) { return true; }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    if (fn->arg_pool[ins->arg_start + k] == v) { return true; }
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                if (ins->a == v) { return true; }
            } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                       ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                       ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                       ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                if (ins->a == v || ins->b == v || ins->c == v) { return true; }
            }
        }
    }
    return false;
}

/* Vectorize backward uint16_t saturating-subtract loops (`m = *--p; *p = m >= k ? m - k : 0;`)
 * using ARM64 NEON 128-bit `LDP Q / UQSUB.8H / STP Q` (16 elements / 32 bytes per iteration!),
 * falling straight through into the scalar loop for the < 16 remainder. */
bool zeus_a64_try_emit_neon_sat_sub_u16_loop(Arm64FnGen *g, uint32_t b) {
    const ZeusIrFunc *fn = g->fn;
    uint32_t ptr_phi = ZEUS_IR_NONE, cnt_phi = ZEUS_IR_NONE;
    uint32_t phi_cnt = 0u;
    uint32_t cur = fn->blocks[b].first_inst;
    while (cur != ZEUS_IR_NONE && fn->insts[cur].op == IR_PHI) {
        const ZeusIrInst *p = &fn->insts[cur];
        if (p->arg_count != 4u) { return false; }
        if (p->type == IR_PTR && ptr_phi == ZEUS_IR_NONE) { ptr_phi = cur; }
        else if (p->type == IR_I32 && cnt_phi == ZEUS_IR_NONE) { cnt_phi = cur; }
        else { return false; }
        phi_cnt++;
        cur = p->next_inst;
    }
    if (phi_cnt != 2u || ptr_phi == ZEUS_IR_NONE || cnt_phi == ZEUS_IR_NONE) { return false; }
    uint32_t body_first = cur;

    uint32_t last = fn->blocks[b].last_inst;
    if (last == ZEUS_IR_NONE || fn->insts[last].op != IR_BR) { return false; }
    uint32_t br_cond = fn->insts[last].a;
    uint32_t br_t = fn->insts[last].b;
    uint32_t br_f = fn->insts[last].c;
    if (br_cond >= fn->inst_count || fn->insts[br_cond].op != IR_ICMP) { return false; }
    const ZeusIrInst *bci = &fn->insts[br_cond];
    if (bci->block_id != b || (bci->cmp != IR_CMP_EQ && bci->cmp != IR_CMP_NE)) { return false; }
    if (bci->b >= fn->inst_count || fn->insts[bci->b].op != IR_CONST_I ||
        fn->insts[bci->b].imm_u64 != 0u) {
        return false;
    }
    uint32_t cnt_next = bci->a;
    if (cnt_next >= fn->inst_count || fn->insts[cnt_next].block_id != b ||
        fn->insts[cnt_next].op != IR_SUB || fn->insts[cnt_next].type != IR_I32 ||
        fn->insts[cnt_next].a != cnt_phi || fn->insts[cnt_next].b >= fn->inst_count ||
        fn->insts[fn->insts[cnt_next].b].op != IR_CONST_I ||
        fn->insts[fn->insts[cnt_next].b].imm_u64 != 1u) {
        return false;
    }
    uint32_t exit_bb = (bci->cmp == IR_CMP_EQ) ? br_t : br_f;
    uint32_t latch_bb = (bci->cmp == IR_CMP_EQ) ? br_f : br_t;
    if (exit_bb == b || latch_bb == b || exit_bb == latch_bb ||
        exit_bb >= fn->block_count || latch_bb >= fn->block_count) {
        return false;
    }
    /* Exit block must have no PHIs so cbz jumps directly without PHI moves */
    if (fn->blocks[exit_bb].first_inst != ZEUS_IR_NONE &&
        fn->insts[fn->blocks[exit_bb].first_inst].op == IR_PHI) {
        return false;
    }
    /* Verify latch_bb is a pure ptr_phi - 2 trampoline jumping back to b */
    uint32_t llast = fn->blocks[latch_bb].last_inst;
    if (llast == ZEUS_IR_NONE || fn->insts[llast].op != IR_JMP || fn->insts[llast].a != b) {
        return false;
    }
    uint32_t ptr_next = ZEUS_IR_NONE;
    const ZeusIrInst *pp = &fn->insts[ptr_phi];
    for (uint32_t k = 0u; k < 4u; k += 2u) {
        if (fn->arg_pool[pp->arg_start + k] == latch_bb) {
            ptr_next = fn->arg_pool[pp->arg_start + k + 1u];
        }
    }
    uint32_t cnt_in_latch = ZEUS_IR_NONE;
    const ZeusIrInst *cp = &fn->insts[cnt_phi];
    for (uint32_t k = 0u; k < 4u; k += 2u) {
        if (fn->arg_pool[cp->arg_start + k] == latch_bb) {
            cnt_in_latch = fn->arg_pool[cp->arg_start + k + 1u];
        }
    }
    if (cnt_in_latch != cnt_next || ptr_next == ZEUS_IR_NONE ||
        !ptr_is_base_minus_2(fn, ptr_next, ptr_phi)) {
        return false;
    }
    for (uint32_t lc = fn->blocks[latch_bb].first_inst; lc != llast; lc = fn->insts[lc].next_inst) {
        if ((!inst_in_ptr_minus_2(fn, lc, ptr_next) && fn->insts[lc].op != IR_NOP) ||
            val_used_outside_pair(fn, lc, b, latch_bb)) {
            return false;
        }
    }

    /* Scan body of b: exactly one i16 load [ptr-2] and one i16 store [ptr-2] of sat_sub(zext(ld), k) */
    uint32_t ld_id = ZEUS_IR_NONE, st_id = ZEUS_IR_NONE;
    for (uint32_t c = body_first; c != last; c = fn->insts[c].next_inst) {
        const ZeusIrInst *ins = &fn->insts[c];
        if (ins->op == IR_LOAD) {
            if (ld_id != ZEUS_IR_NONE || ins->type != IR_I16 || ins->is_volatile ||
                !ptr_is_base_minus_2(fn, ins->a, ptr_phi)) {
                return false;
            }
            ld_id = c;
        } else if (ins->op == IR_STORE) {
            if (st_id != ZEUS_IR_NONE || ins->is_volatile ||
                !ptr_is_base_minus_2(fn, ins->a, ptr_phi)) {
                return false;
            }
            st_id = c;
        }
    }
    if (ld_id == ZEUS_IR_NONE || st_id == ZEUS_IR_NONE) { return false; }

    /* Verify stored value == trunc.i16(select(cmp(zext(ld), k), sub(zext(ld), k), 0)) */
    uint32_t sv = fn->insts[st_id].b;
    if (sv >= fn->inst_count || fn->insts[sv].op != IR_TRUNC || fn->insts[sv].type != IR_I16) {
        return false;
    }
    uint32_t sel_id = fn->insts[sv].a;
    if (sel_id >= fn->inst_count || fn->insts[sel_id].op != IR_SELECT ||
        fn->insts[sel_id].type != IR_I32) {
        return false;
    }
    const ZeusIrInst *sel = &fn->insts[sel_id];
    if (sel->a >= fn->inst_count || fn->insts[sel->a].op != IR_ICMP) { return false; }
    const ZeusIrInst *scmp = &fn->insts[sel->a];
    uint32_t sub_id = ZEUS_IR_NONE, zero_id = ZEUS_IR_NONE;
    if (scmp->cmp == IR_CMP_UGE || scmp->cmp == IR_CMP_UGT) {
        sub_id = sel->b; zero_id = sel->c;
    } else if (scmp->cmp == IR_CMP_ULT || scmp->cmp == IR_CMP_ULE) {
        zero_id = sel->b; sub_id = sel->c;
    } else {
        return false;
    }
    if (zero_id >= fn->inst_count || fn->insts[zero_id].op != IR_CONST_I ||
        fn->insts[zero_id].imm_u64 != 0u) {
        return false;
    }
    if (sub_id >= fn->inst_count || fn->insts[sub_id].op != IR_SUB ||
        fn->insts[sub_id].type != IR_I32) {
        return false;
    }
    uint32_t z_id = fn->insts[sub_id].a;
    uint32_t k_id = fn->insts[sub_id].b;
    if (scmp->a != z_id || scmp->b != k_id) { return false; }
    if (z_id >= fn->inst_count || fn->insts[z_id].op != IR_ZEXT ||
        fn->insts[z_id].type != IR_I32 || fn->insts[z_id].a != ld_id) {
        return false;
    }
    if (k_id >= fn->inst_count || fn->insts[k_id].block_id == b ||
        fn->insts[k_id].block_id == latch_bb) {
        return false;
    }

    /* Whitelist every instruction in b: reject any unrecognized op or live-out value */
    uint32_t ld_addr = fn->insts[ld_id].a;
    uint32_t st_addr = fn->insts[st_id].a;
    uint32_t cnt_one_id = fn->insts[cnt_next].b;
    uint32_t br_zero_id = bci->b;
    for (uint32_t c = body_first; c != last; c = fn->insts[c].next_inst) {
        bool allowed = (c == ld_id || c == st_id || c == z_id || c == sub_id ||
                        c == sel->a || c == zero_id || c == sel_id || c == sv ||
                        c == cnt_next || c == cnt_one_id || c == br_cond || c == br_zero_id ||
                        inst_in_ptr_minus_2(fn, c, ld_addr) ||
                        inst_in_ptr_minus_2(fn, c, st_addr) ||
                        inst_in_ptr_minus_2(fn, c, ptr_next) ||
                        fn->insts[c].op == IR_NOP);
        if (!allowed || val_used_outside_pair(fn, c, b, latch_bb)) {
            return false;
        }
    }

    int8_t rp = val_reg(g, ptr_phi);
    int8_t rc = val_reg(g, cnt_phi);
    int8_t rk = val_reg(g, k_id);
    if (rp < 0 || rc < 0 || rk < 0 || rp == rc || rp == rk || rc == rk) { return false; }
    if (val_used_outside_pair(fn, ptr_phi, b, latch_bb) ||
        val_used_outside_pair(fn, cnt_phi, b, latch_bb) ||
        val_used_outside_pair(fn, ptr_next, b, latch_bb) ||
        val_used_outside_pair(fn, cnt_next, b, latch_bb)) {
        return false;
    }

    /* Emit 16-element (32-byte) NEON UQSUB.8H loop right before scalar tail!
     * Uses scratch W9 and caller-saved V0/V1/V2 (safe: !fn_has_fp guarantees zero live FP regs). */
    ZeusObjImage *obj = g->obj;
    uint32_t r_ptr = (uint32_t)rp;
    uint32_t r_cnt = (uint32_t)rc;
    uint32_t r_k = (uint32_t)rk;

    /* Clamp 32-bit unsigned k to 65535 into W9 so wsize >= 65536 saturates all uint16_t to 0 */
    if (!emit32(obj, arm64_cmp_imm(false, r_cnt, 16u))) { return false; }
    size_t skip_neon_off = obj->text.len;
    if (!emit32(obj, arm64_b_cond(ARM64_COND_CC, 0))) { return false; }
    if (!emit32(obj, arm64_movz(false, ARM64_X9, 0xffffu, 0u)) ||
        !emit32(obj, arm64_cmp_reg(false, r_k, ARM64_X9)) ||
        !emit32(obj, arm64_csel(false, ARM64_X9, ARM64_X9, r_k, ARM64_COND_HI)) ||
        !emit32(obj, arm64_dup_8h(0u, ARM64_X9))) {
        return false;
    }
    size_t neon_loop_off = obj->text.len;
    if (!emit32(obj, arm64_ldp_q_off(1u, 2u, r_ptr, -32)) ||
        !emit32(obj, arm64_uqsub_8h(1u, 1u, 0u)) ||
        !emit32(obj, arm64_uqsub_8h(2u, 2u, 0u)) ||
        !emit32(obj, arm64_stp_q_off(1u, 2u, r_ptr, -32)) ||
        !emit32(obj, arm64_sub_imm(true, r_ptr, r_ptr, 32u, false)) ||
        !emit32(obj, arm64_sub_imm(false, r_cnt, r_cnt, 16u, false)) ||
        !emit32(obj, arm64_cmp_imm(false, r_cnt, 16u))) {
        return false;
    }
    int32_t back_delta = (int32_t)(((int64_t)neon_loop_off - (int64_t)obj->text.len) / 4);
    if (!emit32(obj, arm64_b_cond(ARM64_COND_CS, back_delta))) { return false; }
    /* Use cbnz +2; b exit_tgt (BFIX_B, +/-128 MiB) so skip_neon_off never spans an expandable fixup */
    if (!emit32(obj, arm64_cbnz(false, r_cnt, 2))) { return false; }
    size_t done_b_off = obj->text.len;
    uint32_t exit_tgt = resolve_bb_target(g, exit_bb);
    if (!emit32(obj, arm64_b(0)) ||
        !zeus_a64_add_branch_fix(g, done_b_off, exit_tgt, BFIX_B, 0u, ARM64_COND_AL)) {
        return false;
    }
    int32_t skip_delta = (int32_t)(((int64_t)obj->text.len - (int64_t)skip_neon_off) / 4);
    if (!zeus_buf_patch_le32(&obj->text, skip_neon_off, arm64_b_cond(ARM64_COND_CC, skip_delta))) {
        return false;
    }
    g->last_label_off = obj->text.len;
    return true;
}

