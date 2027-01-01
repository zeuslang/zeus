#include "opt/opt_internal.h"

/* =========================================================================
 * Pass 12: Counted-Loop Auto-Vectorizer (128-bit SIMD IR -> NEON/SSE2/SIMD128)
 * ========================================================================= */

static uint32_t vec_emit_const_i(ZeusIrFunc *fn, uint32_t bb, ZeusIrType ty, uint64_t val) {
    ZeusIrInst *ins = zeus_ir_alloc_inst(fn, IR_CONST_I, ty);
    ins->imm_u64 = val;
    uint32_t id = ins->id;
    zeus_ir_append_inst(fn, bb, id);
    return id;
}

static uint32_t vec_emit_bin(ZeusIrFunc *fn, uint32_t bb, ZeusIrOp op, ZeusIrType ty,
                             uint32_t a, uint32_t b) {
    ZeusIrInst *ins = zeus_ir_alloc_inst(fn, op, ty);
    ins->a = a;
    ins->b = b;
    uint32_t id = ins->id;
    zeus_ir_append_inst(fn, bb, id);
    return id;
}

static uint32_t vec_emit_un(ZeusIrFunc *fn, uint32_t bb, ZeusIrOp op, ZeusIrType ty, uint32_t a) {
    ZeusIrInst *ins = zeus_ir_alloc_inst(fn, op, ty);
    ins->a = a;
    uint32_t id = ins->id;
    zeus_ir_append_inst(fn, bb, id);
    return id;
}

static uint32_t vec_emit_icmp(ZeusIrFunc *fn, uint32_t bb, ZeusIrCmp cmp, uint32_t a, uint32_t b) {
    ZeusIrInst *ins = zeus_ir_alloc_inst(fn, IR_ICMP, IR_I32);
    ins->cmp = (uint8_t)cmp;
    ins->a = a;
    ins->b = b;
    uint32_t id = ins->id;
    zeus_ir_append_inst(fn, bb, id);
    return id;
}

static uint32_t vec_emit_phi2(ZeusIrFunc *fn, uint32_t bb, ZeusIrType ty,
                              uint32_t b0, uint32_t v0, uint32_t b1, uint32_t v1) {
    uint32_t arg_start = zeus_ir_alloc_arg_pool(fn, 4u);
    fn->arg_pool[arg_start + 0u] = b0;
    fn->arg_pool[arg_start + 1u] = v0;
    fn->arg_pool[arg_start + 2u] = b1;
    fn->arg_pool[arg_start + 3u] = v1;
    ZeusIrInst *ins = zeus_ir_alloc_inst(fn, IR_PHI, ty);
    ins->arg_start = arg_start;
    ins->arg_count = 4u;
    uint32_t id = ins->id;
    zeus_ir_prepend_inst(fn, bb, id);
    return id;
}

static bool vec_match_iv_ext(const ZeusIrFunc *fn, uint32_t id, uint32_t iv_phi) {
    if (id == iv_phi) { return true; }
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    return (ins->op == IR_SEXT || ins->op == IR_ZEXT) && ins->a == iv_phi;
}

static bool vec_match_unit_stride_addr(const ZeusIrFunc *fn, uint32_t ptr_id,
                                       uint32_t hdr_bb, uint32_t iv_phi,
                                       uint32_t elem_bytes, ZeusIrType ptr_int_ty,
                                       uint32_t *out_base) {
    if (ptr_id >= fn->inst_count) { return false; }
    const ZeusIrInst *pi = &fn->insts[ptr_id];
    if (pi->op != IR_INTTOPTR || pi->a >= fn->inst_count) { return false; }
    const ZeusIrInst *add = &fn->insts[pi->a];
    if (add->op != IR_ADD || add->a >= fn->inst_count || add->b >= fn->inst_count) { return false; }

    for (int swap = 0; swap < 2; swap++) {
        uint32_t b_id = (swap == 0) ? add->a : add->b;
        uint32_t o_id = (swap == 0) ? add->b : add->a;
        const ZeusIrInst *bi = &fn->insts[b_id];
        uint32_t base = ZEUS_IR_NONE;
        if (bi->op == IR_PTRTOINT && bi->a < fn->inst_count) {
            base = bi->a;
            if (fn->insts[base].block_id == hdr_bb) { continue; } /* must be loop-invariant */
        } else if (bi->type == ptr_int_ty && bi->block_id != hdr_bb && bi->op != IR_CONST_I) {
            /* Loop-invariant integer base address (e.g. `ptrtoint(in) + outer_i` in nested loops) */
            base = b_id;
        } else {
            continue;
        }

        if (elem_bytes == 1u) {
            if (vec_match_iv_ext(fn, o_id, iv_phi)) {
                *out_base = base;
                return true;
            }
        } else {
            uint32_t log2_eb = (elem_bytes == 2u) ? 1u : ((elem_bytes == 4u) ? 2u : 3u);
            const ZeusIrInst *oi = &fn->insts[o_id];
            if (oi->op == IR_SHL && oi->b < fn->inst_count &&
                fn->insts[oi->b].op == IR_CONST_I && fn->insts[oi->b].imm_u64 == log2_eb &&
                vec_match_iv_ext(fn, oi->a, iv_phi)) {
                *out_base = base;
                return true;
            }
            if (oi->op == IR_MUL) {
                if (oi->b < fn->inst_count && fn->insts[oi->b].op == IR_CONST_I &&
                    fn->insts[oi->b].imm_u64 == elem_bytes && vec_match_iv_ext(fn, oi->a, iv_phi)) {
                    *out_base = base;
                    return true;
                }
                if (oi->a < fn->inst_count && fn->insts[oi->a].op == IR_CONST_I &&
                    fn->insts[oi->a].imm_u64 == elem_bytes && vec_match_iv_ext(fn, oi->b, iv_phi)) {
                    *out_base = base;
                    return true;
                }
            }
        }
    }
    return false;
}

static bool vec_val_is_supported(const ZeusIrFunc *fn, uint32_t id, uint32_t hdr_bb,
                                 ZeusIrType elem_ty, uint32_t iv_phi, uint32_t elem_bytes,
                                 const uint8_t *is_unit_load, uint32_t depth) {
    if (depth > 24u || id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->block_id != hdr_bb) {
        /* Loop-invariant scalar (must match elem_ty, or i32 for promoted i8/i16) */
        if (ins->type == elem_ty) { return true; }
        if ((elem_ty == IR_I8 || elem_ty == IR_I16) && ins->type == IR_I32) { return true; }
        return false;
    }
    if (is_unit_load[id] != 0u) { return true; }
    if (ins->op == IR_CONST_I || ins->op == IR_CONST_F) {
        return (ins->type == elem_ty) ||
               ((elem_ty == IR_I8 || elem_ty == IR_I16) && ins->type == IR_I32);
    }
    if (elem_ty == IR_I8 || elem_ty == IR_I16) {
        if ((ins->op == IR_ZEXT || ins->op == IR_SEXT) && ins->type == IR_I32 &&
            ins->a < fn->inst_count && fn->insts[ins->a].type == elem_ty) {
            return vec_val_is_supported(fn, ins->a, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u);
        }
        if (ins->op == IR_TRUNC && ins->type == elem_ty &&
            ins->a < fn->inst_count && fn->insts[ins->a].type == IR_I32) {
            return vec_val_is_supported(fn, ins->a, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u);
        }
        bool allow_mul = (elem_ty == IR_I16);
        if ((ins->op == IR_ADD || ins->op == IR_SUB || (allow_mul && ins->op == IR_MUL) ||
             ins->op == IR_AND || ins->op == IR_OR || ins->op == IR_XOR) && ins->type == IR_I32) {
            return vec_val_is_supported(fn, ins->a, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u) &&
                   vec_val_is_supported(fn, ins->b, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u);
        }
        return false;
    }
    if (elem_ty == IR_I32) {
        if ((ins->op == IR_ADD || ins->op == IR_SUB || ins->op == IR_MUL ||
             ins->op == IR_AND || ins->op == IR_OR || ins->op == IR_XOR) && ins->type == IR_I32) {
            return vec_val_is_supported(fn, ins->a, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u) &&
                   vec_val_is_supported(fn, ins->b, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u);
        }
        if (ins->op == IR_SELECT && ins->type == IR_I32 &&
            ins->a < fn->inst_count && fn->insts[ins->a].block_id == hdr_bb &&
            fn->insts[ins->a].op == IR_ICMP &&
            fn->insts[ins->a].a < fn->inst_count && fn->insts[fn->insts[ins->a].a].type == IR_I32) {
            const ZeusIrInst *ci = &fn->insts[ins->a];
            return vec_val_is_supported(fn, ci->a, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u) &&
                   vec_val_is_supported(fn, ci->b, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u) &&
                   vec_val_is_supported(fn, ins->b, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u) &&
                   vec_val_is_supported(fn, ins->c, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u);
        }
        return false;
    }
    if (elem_ty == IR_F32 || elem_ty == IR_F64) {
        if ((ins->op == IR_FADD || ins->op == IR_FSUB || ins->op == IR_FMUL || ins->op == IR_FDIV) &&
            ins->type == elem_ty) {
            return vec_val_is_supported(fn, ins->a, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u) &&
                   vec_val_is_supported(fn, ins->b, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u);
        }
        if (ins->op == IR_SELECT && ins->type == elem_ty &&
            ins->a < fn->inst_count && fn->insts[ins->a].block_id == hdr_bb &&
            fn->insts[ins->a].op == IR_FCMP &&
            fn->insts[ins->a].a < fn->inst_count && fn->insts[fn->insts[ins->a].a].type == elem_ty) {
            const ZeusIrInst *ci = &fn->insts[ins->a];
            return vec_val_is_supported(fn, ci->a, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u) &&
                   vec_val_is_supported(fn, ci->b, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u) &&
                   vec_val_is_supported(fn, ins->b, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u) &&
                   vec_val_is_supported(fn, ins->c, hdr_bb, elem_ty, iv_phi, elem_bytes, is_unit_load, depth + 1u);
        }
        return false;
    }
    return false;
}

typedef struct VecEmitCtx {
    ZeusIrFunc *fn;
    uint32_t hdr_bb;
    uint32_t vec_pre_bb;
    uint32_t vec_bb;
    ZeusIrType elem_ty;
    ZeusIrType vec_ty;
    uint32_t orig_ninst;
    uint32_t byte_off;       /* 0u for unroll half 0, 16u for unroll half 1 */
    uint32_t *splat_map;     /* orig invariant/const id -> IR_VSPLAT in vec_pre_bb (shared) */
    uint32_t *val_map;       /* orig inst id -> vectorized inst id for current half */
    uint32_t *load_base;     /* orig load inst id -> base ptr id */
    uint32_t *base_ids;      /* unique base ptr ids */
    uint32_t *base_vptr;     /* unique base -> pointer PHI id in vec_bb */
    uint32_t base_cnt;
} VecEmitCtx;

static bool vec_bases_statically_disjoint(const ZeusIrFunc *fn, const ZeusOptAliasInfo *aa,
                                          uint32_t b1, uint32_t b2) {
    if (b1 == b2 || b1 >= fn->inst_count || b2 >= fn->inst_count) { return false; }
    if (fn->insts[b1].type != IR_PTR || fn->insts[b2].type != IR_PTR) { return false; }
    return zeus_opt_alias_disjoint(aa, fn, b1, 0, 1, b2, 0, 1);
}

static uint32_t vec_lower_expr(VecEmitCtx *vc, uint32_t id) {
    ZeusIrFunc *fn = vc->fn;
    ZeusIrOp op = (ZeusIrOp)fn->insts[id].op;
    ZeusIrType ty = (ZeusIrType)fn->insts[id].type;
    uint32_t blk = fn->insts[id].block_id;
    uint32_t a = fn->insts[id].a;
    uint32_t b = fn->insts[id].b;
    uint64_t imm_u = fn->insts[id].imm_u64;
    double imm_f = fn->insts[id].imm_f64;

    if (blk != vc->hdr_bb) {
        /* Loop-invariant scalar: splat once in vec_pre_bb and reuse across unrolled halves! */
        if (id < vc->orig_ninst && vc->splat_map[id] != ZEUS_IR_NONE) {
            return vc->splat_map[id];
        }
        uint32_t sp = vec_emit_un(fn, vc->vec_pre_bb, IR_VSPLAT, vc->vec_ty, id);
        if (id < vc->orig_ninst) { vc->splat_map[id] = sp; }
        return sp;
    }
    if (op == IR_CONST_I || op == IR_CONST_F) {
        if (id < vc->orig_ninst && vc->splat_map[id] != ZEUS_IR_NONE) {
            return vc->splat_map[id];
        }
        ZeusIrInst *ci = zeus_ir_alloc_inst(fn, op, ty);
        ci->imm_u64 = imm_u;
        ci->imm_f64 = imm_f;
        uint32_t cid = ci->id;
        zeus_ir_append_inst(fn, vc->vec_pre_bb, cid);
        uint32_t sp = vec_emit_un(fn, vc->vec_pre_bb, IR_VSPLAT, vc->vec_ty, cid);
        if (id < vc->orig_ninst) { vc->splat_map[id] = sp; }
        return sp;
    }
    if (id < vc->orig_ninst && vc->val_map[id] != ZEUS_IR_NONE) {
        return vc->val_map[id];
    }
    if (op == IR_LOAD) {
        uint32_t base = vc->load_base[id];
        uint32_t vptr = ZEUS_IR_NONE;
        for (uint32_t bi = 0u; bi < vc->base_cnt; bi++) {
            if (vc->base_ids[bi] == base) { vptr = vc->base_vptr[bi]; break; }
        }
        ZEUS_ASSERT(vptr != ZEUS_IR_NONE);
        ZeusIrInst *vl = zeus_ir_alloc_inst(fn, IR_VLOAD, vc->vec_ty);
        vl->a = vptr;
        vl->imm_u64 = vc->byte_off;
        uint32_t vl_id = vl->id;
        zeus_ir_append_inst(fn, vc->vec_bb, vl_id);
        if (id < vc->orig_ninst) { vc->val_map[id] = vl_id; }
        return vl_id;
    }
    if ((vc->elem_ty == IR_I8 || vc->elem_ty == IR_I16) &&
        (op == IR_ZEXT || op == IR_SEXT || op == IR_TRUNC)) {
        uint32_t va = vec_lower_expr(vc, a);
        if (id < vc->orig_ninst) { vc->val_map[id] = va; }
        return va;
    }
    if (op == IR_SELECT) {
        uint32_t c_id = fn->insts[id].c;
        uint32_t cmp_a = fn->insts[a].a;
        uint32_t cmp_b = fn->insts[a].b;
        uint8_t cmp_k = fn->insts[a].cmp;
        uint32_t vca = vec_lower_expr(vc, cmp_a);
        uint32_t vcb = vec_lower_expr(vc, cmp_b);
        ZeusIrType mask_ty = (vc->vec_ty == IR_V2F64) ? IR_V2I64
                           : (vc->vec_ty == IR_V4F64) ? IR_V4I64
                           : ((vc->vec_ty == IR_V8I32 || vc->vec_ty == IR_V8F32) ? IR_V8I32 : IR_V4I32);
        ZeusIrInst *vcmp = zeus_ir_alloc_inst(fn, IR_VCMP, mask_ty);
        vcmp->cmp = cmp_k;
        vcmp->a = vca;
        vcmp->b = vcb;
        uint32_t vm_id = vcmp->id;
        zeus_ir_append_inst(fn, vc->vec_bb, vm_id);
        uint32_t vt = vec_lower_expr(vc, b);
        uint32_t vf = vec_lower_expr(vc, c_id);
        ZeusIrInst *vsel = zeus_ir_alloc_inst(fn, IR_VSELECT, vc->vec_ty);
        vsel->a = vm_id;
        vsel->b = vt;
        vsel->c = vf;
        uint32_t res = vsel->id;
        zeus_ir_append_inst(fn, vc->vec_bb, res);
        if (id < vc->orig_ninst) { vc->val_map[id] = res; }
        return res;
    }
    /* For ADD/FADD(MUL/FMUL(...), other), emit 'other' first so IR_VMUL immediately precedes
     * IR_VADD — enabling ARM64 NEON MLA/FMLA and x86_64 FMA3 fusion! */
    bool mul_first = (op == IR_ADD || op == IR_FADD) &&
                     a < vc->orig_ninst && fn->insts[a].block_id == vc->hdr_bb &&
                     (fn->insts[a].op == IR_MUL || fn->insts[a].op == IR_FMUL) &&
                     !(b < vc->orig_ninst && fn->insts[b].block_id == vc->hdr_bb &&
                       (fn->insts[b].op == IR_MUL || fn->insts[b].op == IR_FMUL));
    uint32_t va = ZEUS_IR_NONE, vb = ZEUS_IR_NONE;
    if (mul_first) {
        vb = vec_lower_expr(vc, b);
        va = vec_lower_expr(vc, a);
    } else {
        va = vec_lower_expr(vc, a);
        vb = vec_lower_expr(vc, b);
    }
    ZeusIrOp vop = IR_VADD;
    if (op == IR_ADD || op == IR_FADD) { vop = IR_VADD; }
    else if (op == IR_SUB || op == IR_FSUB) { vop = IR_VSUB; }
    else if (op == IR_MUL || op == IR_FMUL) { vop = IR_VMUL; }
    else if (op == IR_FDIV) { vop = IR_VFDIV; }
    else if (op == IR_AND) { vop = IR_VAND; }
    else if (op == IR_OR) { vop = IR_VOR; }
    else if (op == IR_XOR) { vop = IR_VXOR; }
    uint32_t res = vec_emit_bin(fn, vc->vec_bb, vop, vc->vec_ty, va, vb);
    if (id < vc->orig_ninst) { vc->val_map[id] = res; }
    return res;
}

static bool vec_match_iv_delta(const ZeusIrFunc *fn, uint32_t id, uint32_t iv_phi,
                               int64_t *out_delta) {
    if (id == iv_phi) {
        *out_delta = 0;
        return true;
    }
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_SEXT || ins->op == IR_ZEXT) {
        return vec_match_iv_delta(fn, ins->a, iv_phi, out_delta);
    }
    if (ins->op == IR_ADD && ins->a < fn->inst_count && ins->b < fn->inst_count) {
        if (ins->a == iv_phi && fn->insts[ins->b].op == IR_CONST_I) {
            int64_t d = (int64_t)fn->insts[ins->b].imm_u64;
            if (d >= -16 && d <= 16) { *out_delta = d; return true; }
        }
        if (ins->b == iv_phi && fn->insts[ins->a].op == IR_CONST_I) {
            int64_t d = (int64_t)fn->insts[ins->a].imm_u64;
            if (d >= -16 && d <= 16) { *out_delta = d; return true; }
        }
    }
    if (ins->op == IR_SUB && ins->a == iv_phi && ins->b < fn->inst_count &&
        fn->insts[ins->b].op == IR_CONST_I) {
        int64_t d = (int64_t)fn->insts[ins->b].imm_u64;
        if (d >= -16 && d <= 16) { *out_delta = -d; return true; }
    }
    return false;
}

static bool vec_match_offset_stride_i32_addr(const ZeusIrFunc *fn, uint32_t ptr_id,
                                             uint32_t hdr_bb, uint32_t body_bb,
                                             uint32_t iv_phi, uint32_t *out_base,
                                             int32_t *out_delta) {
    if (ptr_id >= fn->inst_count) { return false; }
    const ZeusIrInst *pi = &fn->insts[ptr_id];
    if (pi->op != IR_INTTOPTR || pi->a >= fn->inst_count) { return false; }
    const ZeusIrInst *add = &fn->insts[pi->a];
    if (add->op != IR_ADD || add->a >= fn->inst_count || add->b >= fn->inst_count) { return false; }

    for (int swap = 0; swap < 2; swap++) {
        uint32_t b_id = (swap == 0) ? add->a : add->b;
        uint32_t o_id = (swap == 0) ? add->b : add->a;
        const ZeusIrInst *bi = &fn->insts[b_id];
        if (bi->op != IR_PTRTOINT || bi->a >= fn->inst_count) { continue; }
        uint32_t base = bi->a;
        uint32_t bblk = fn->insts[base].block_id;
        if (bblk == hdr_bb || bblk == body_bb) { continue; }

        int64_t byte_bias = 0;
        const ZeusIrInst *oi = &fn->insts[o_id];
        if (oi->op == IR_ADD && oi->a < fn->inst_count && oi->b < fn->inst_count) {
            if (fn->insts[oi->b].op == IR_CONST_I) {
                byte_bias = (int64_t)fn->insts[oi->b].imm_u64;
                oi = &fn->insts[oi->a];
            } else if (fn->insts[oi->a].op == IR_CONST_I) {
                byte_bias = (int64_t)fn->insts[oi->a].imm_u64;
                oi = &fn->insts[oi->b];
            }
        }
        if ((byte_bias % 4) != 0 || byte_bias < -64 || byte_bias > 64) { continue; }

        int64_t d = 0;
        bool ok = false;
        if (oi->op == IR_SHL && oi->b < fn->inst_count &&
            fn->insts[oi->b].op == IR_CONST_I && fn->insts[oi->b].imm_u64 == 2u &&
            vec_match_iv_delta(fn, oi->a, iv_phi, &d)) {
            ok = true;
        } else if (oi->op == IR_MUL) {
            if (oi->b < fn->inst_count && fn->insts[oi->b].op == IR_CONST_I &&
                fn->insts[oi->b].imm_u64 == 4u && vec_match_iv_delta(fn, oi->a, iv_phi, &d)) {
                ok = true;
            } else if (oi->a < fn->inst_count && fn->insts[oi->a].op == IR_CONST_I &&
                       fn->insts[oi->a].imm_u64 == 4u && vec_match_iv_delta(fn, oi->b, iv_phi, &d)) {
                ok = true;
            }
        }
        if (ok) {
            int64_t total_d = d + (byte_bias / 4);
            if (total_d >= -16 && total_d <= 16) {
                *out_base = base;
                *out_delta = (int32_t)total_d;
                return true;
            }
        }
    }
    return false;
}

typedef enum WidenTermKind {
    WTERM_LOAD = 0,       /* sext.i64(load.i32) -> VSADDLP */
    WTERM_LOAD_X2,        /* shl(sext(load.i32), 1) or mul(sext(load.i32), 2) -> 2x VSADDLP */
    WTERM_MUL_LOADS,      /* mul.i64(sext(load_a), sext(load_b)) -> VSMUL_SUM */
    WTERM_MUL_INV         /* mul.i64(sext(load_a), inv_i32_or_const) -> VSMUL_SUM(vload, vsplat) */
} WidenTermKind;

typedef struct WidenTerm {
    WidenTermKind kind;
    uint32_t load_a;
    uint32_t load_b;
    uint32_t inv_val;
    bool inv_is_const;
    int32_t inv_const;
} WidenTerm;

static bool vec_collect_widen_add_leaves(const ZeusIrFunc *fn, uint32_t id, uint32_t body_bb,
                                         uint32_t acc_phi, uint32_t *acc_hits,
                                         uint32_t *leaves, uint32_t *leaf_cnt, uint32_t depth) {
    if (depth > 16u || id >= fn->inst_count) { return false; }
    if (id == acc_phi) {
        (*acc_hits)++;
        return true;
    }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->block_id == body_bb && ins->op == IR_ADD && ins->type == IR_I64) {
        return vec_collect_widen_add_leaves(fn, ins->a, body_bb, acc_phi, acc_hits,
                                            leaves, leaf_cnt, depth + 1u) &&
               vec_collect_widen_add_leaves(fn, ins->b, body_bb, acc_phi, acc_hits,
                                            leaves, leaf_cnt, depth + 1u);
    }
    if (*leaf_cnt >= 8u) { return false; }
    leaves[(*leaf_cnt)++] = id;
    return true;
}

static bool vec_match_sext_load_i32(const ZeusIrFunc *fn, uint32_t id, uint32_t body_bb,
                                    const uint8_t *is_load, uint32_t orig_ninst,
                                    uint32_t *out_load) {
    if (id >= orig_ninst) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->block_id == body_bb && ins->op == IR_SEXT && ins->type == IR_I64 &&
        ins->a < orig_ninst && is_load[ins->a] != 0u) {
        *out_load = ins->a;
        return true;
    }
    return false;
}

static bool vec_match_widen_term(const ZeusIrFunc *fn, uint32_t id, uint32_t hdr_bb,
                                 uint32_t body_bb, const uint8_t *is_load,
                                 uint32_t orig_ninst, WidenTerm *out) {
    if (id >= orig_ninst) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->block_id != body_bb || ins->type != IR_I64) { return false; }

    uint32_t la = ZEUS_IR_NONE, lb = ZEUS_IR_NONE;
    if (vec_match_sext_load_i32(fn, id, body_bb, is_load, orig_ninst, &la)) {
        out->kind = WTERM_LOAD;
        out->load_a = la;
        out->load_b = ZEUS_IR_NONE;
        out->inv_val = ZEUS_IR_NONE;
        out->inv_is_const = false;
        out->inv_const = 0;
        return true;
    }
    if (ins->op == IR_SHL && ins->b < orig_ninst &&
        fn->insts[ins->b].op == IR_CONST_I && fn->insts[ins->b].imm_u64 == 1u &&
        vec_match_sext_load_i32(fn, ins->a, body_bb, is_load, orig_ninst, &la)) {
        out->kind = WTERM_LOAD_X2;
        out->load_a = la;
        out->load_b = ZEUS_IR_NONE;
        out->inv_val = ZEUS_IR_NONE;
        out->inv_is_const = false;
        out->inv_const = 0;
        return true;
    }
    if (ins->op == IR_MUL) {
        if (vec_match_sext_load_i32(fn, ins->a, body_bb, is_load, orig_ninst, &la) &&
            vec_match_sext_load_i32(fn, ins->b, body_bb, is_load, orig_ninst, &lb)) {
            out->kind = WTERM_MUL_LOADS;
            out->load_a = la;
            out->load_b = lb;
            out->inv_val = ZEUS_IR_NONE;
            out->inv_is_const = false;
            out->inv_const = 0;
            return true;
        }
        for (int swap = 0; swap < 2; swap++) {
            uint32_t x_id = (swap == 0) ? ins->a : ins->b;
            uint32_t c_id = (swap == 0) ? ins->b : ins->a;
            if (!vec_match_sext_load_i32(fn, x_id, body_bb, is_load, orig_ninst, &la)) {
                continue;
            }
            if (c_id >= orig_ninst) { continue; }
            const ZeusIrInst *ci = &fn->insts[c_id];
            if (ci->op == IR_CONST_I) {
                int64_t cv = (int64_t)ci->imm_u64;
                if (cv == 2) {
                    out->kind = WTERM_LOAD_X2;
                    out->load_a = la;
                    out->load_b = ZEUS_IR_NONE;
                    out->inv_val = ZEUS_IR_NONE;
                    out->inv_is_const = false;
                    out->inv_const = 0;
                    return true;
                }
                if (cv >= INT32_MIN && cv <= INT32_MAX) {
                    out->kind = WTERM_MUL_INV;
                    out->load_a = la;
                    out->load_b = ZEUS_IR_NONE;
                    out->inv_val = ZEUS_IR_NONE;
                    out->inv_is_const = true;
                    out->inv_const = (int32_t)cv;
                    return true;
                }
            } else if (ci->op == IR_SEXT && ci->a < orig_ninst &&
                       fn->insts[ci->a].type == IR_I32 &&
                       fn->insts[ci->a].block_id != hdr_bb &&
                       fn->insts[ci->a].block_id != body_bb) {
                out->kind = WTERM_MUL_INV;
                out->load_a = la;
                out->load_b = ZEUS_IR_NONE;
                out->inv_val = ci->a;
                out->inv_is_const = false;
                out->inv_const = 0;
                return true;
            }
        }
    }
    return false;
}

static bool vec_try_widening_i32_to_i64(ZeusIrFunc *fn, uint32_t hdr, uint32_t orig_nbb,
                                        const uint32_t *pred_cnt, ZeusIrType ptr_int_ty,
                                        ZeusArena *ar) {
    /* Recognize 1-block rotated (dot_kernel) OR 2-block top-tested (stencil_kernel)
     * i32 -> i64 widening additive reduction loops. */
    uint32_t phis[3];
    uint32_t nphi = 0u;
    for (uint32_t cur = fn->blocks[hdr].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        if (fn->insts[cur].op != IR_PHI) { break; }
        if (nphi < 3u) { phis[nphi] = cur; }
        nphi++;
    }
    if (nphi != 2u || pred_cnt[hdr] != 2u) { return false; }

    uint32_t br_id = fn->blocks[hdr].last_inst;
    if (br_id == ZEUS_IR_NONE || fn->insts[br_id].op != IR_BR) { return false; }
    uint32_t cond_id = fn->insts[br_id].a;
    uint32_t br_t = fn->insts[br_id].b;
    uint32_t br_f = fn->insts[br_id].c;
    if (cond_id >= fn->inst_count || fn->insts[cond_id].op != IR_ICMP ||
        fn->insts[cond_id].block_id != hdr) {
        return false;
    }
    if (fn->insts[phis[0]].arg_count != 4u || fn->insts[phis[1]].arg_count != 4u) {
        return false;
    }

    uint32_t p0 = fn->arg_pool[fn->insts[phis[0]].arg_start + 0u];
    uint32_t p1 = fn->arg_pool[fn->insts[phis[0]].arg_start + 2u];
    uint32_t pre_bb = ZEUS_IR_NONE, latch_bb = ZEUS_IR_NONE, exit_bb = ZEUS_IR_NONE;
    if (br_t == p1 && br_f != p0 && br_f != p1 && br_f != hdr) {
        pre_bb = p0; latch_bb = p1; exit_bb = br_f;
    } else if (br_t == p0 && br_f != p0 && br_f != p1 && br_f != hdr) {
        pre_bb = p1; latch_bb = p0; exit_bb = br_f;
    } else {
        return false;
    }
    if (pre_bb >= orig_nbb || latch_bb >= orig_nbb || exit_bb >= orig_nbb) { return false; }
    if (pre_bb == hdr || pre_bb == latch_bb) { return false; }

    uint32_t pre_last = fn->blocks[pre_bb].last_inst;
    bool pre_is_br = false;
    if (pre_last == ZEUS_IR_NONE) { return false; }
    if (fn->insts[pre_last].op == IR_JMP) {
        if (fn->insts[pre_last].a != hdr) { return false; }
    } else if (fn->insts[pre_last].op == IR_BR) {
        bool tb = (fn->insts[pre_last].b == hdr);
        bool fb = (fn->insts[pre_last].c == hdr);
        if (tb == fb) { return false; }
        pre_is_br = true;
    } else {
        return false;
    }

    bool is_top_tested = false;
    uint32_t body_bb = hdr;
    if (latch_bb != hdr) {
        uint32_t lfirst = fn->blocks[latch_bb].first_inst;
        uint32_t llast = fn->blocks[latch_bb].last_inst;
        if (lfirst == ZEUS_IR_NONE || fn->insts[llast].op != IR_JMP || fn->insts[llast].a != hdr) {
            return false;
        }
        if (lfirst != llast) {
            /* Top-tested 2-block loop: hdr tests condition, latch_bb is the loop body! */
            if (pred_cnt[latch_bb] != 1u) { return false; }
            is_top_tested = true;
            body_bb = latch_bb;
        }
    }

    /* Identify iv_phi (i32/i64) and acc_phi (i64) */
    uint32_t iv_phi = ZEUS_IR_NONE, iv_init = ZEUS_IR_NONE, iv_next = ZEUS_IR_NONE;
    uint32_t acc_phi = ZEUS_IR_NONE, acc_init = ZEUS_IR_NONE, acc_next = ZEUS_IR_NONE;
    uint32_t limit_id = ZEUS_IR_NONE;
    bool is_signed_cmp = false;
    int64_t c_cmp = 0;

    for (uint32_t pi = 0u; pi < 2u; pi++) {
        uint32_t pid = phis[pi];
        const ZeusIrInst *phi = &fn->insts[pid];
        uint32_t v_pre = ZEUS_IR_NONE, v_lat = ZEUS_IR_NONE;
        for (uint32_t k = 0u; k < 4u; k += 2u) {
            uint32_t pb = fn->arg_pool[phi->arg_start + k];
            uint32_t pv = fn->arg_pool[phi->arg_start + k + 1u];
            if (pb == pre_bb) { v_pre = pv; }
            else if (pb == latch_bb) { v_lat = pv; }
        }
        if (v_pre == ZEUS_IR_NONE || v_lat == ZEUS_IR_NONE) { continue; }
        if ((phi->type == IR_I32 || phi->type == IR_I64) &&
            v_lat < fn->inst_count && fn->insts[v_lat].op == IR_ADD &&
            (fn->insts[v_lat].block_id == hdr || fn->insts[v_lat].block_id == body_bb) &&
            ((fn->insts[v_lat].a == pid && fn->insts[v_lat].b < fn->inst_count &&
              fn->insts[fn->insts[v_lat].b].op == IR_CONST_I &&
              fn->insts[fn->insts[v_lat].b].imm_u64 == 1u) ||
             (fn->insts[v_lat].b == pid && fn->insts[v_lat].a < fn->inst_count &&
              fn->insts[fn->insts[v_lat].a].op == IR_CONST_I &&
              fn->insts[fn->insts[v_lat].a].imm_u64 == 1u))) {
            const ZeusIrInst *ci = &fn->insts[cond_id];
            bool match_next = false, match_cur = false;
            if (ci->a == v_lat && (ci->cmp == IR_CMP_SLT || ci->cmp == IR_CMP_ULT)) {
                match_next = true; limit_id = ci->b; is_signed_cmp = (ci->cmp == IR_CMP_SLT);
            } else if (ci->b == v_lat && (ci->cmp == IR_CMP_SGT || ci->cmp == IR_CMP_UGT)) {
                match_next = true; limit_id = ci->a; is_signed_cmp = (ci->cmp == IR_CMP_SGT);
            } else if (is_top_tested && ci->a == pid && (ci->cmp == IR_CMP_SLT || ci->cmp == IR_CMP_ULT)) {
                match_cur = true; limit_id = ci->b; is_signed_cmp = (ci->cmp == IR_CMP_SLT);
            } else if (is_top_tested && ci->b == pid && (ci->cmp == IR_CMP_SGT || ci->cmp == IR_CMP_UGT)) {
                match_cur = true; limit_id = ci->a; is_signed_cmp = (ci->cmp == IR_CMP_SGT);
            }
            if (match_next || match_cur) {
                iv_phi = pid;
                iv_init = v_pre;
                iv_next = v_lat;
                c_cmp = (is_top_tested && match_next) ? 1 : 0;
                break;
            }
        }
    }
    if (iv_phi == ZEUS_IR_NONE || limit_id >= fn->inst_count ||
        fn->insts[limit_id].block_id == hdr || fn->insts[limit_id].block_id == body_bb ||
        fn->insts[iv_init].block_id == hdr || fn->insts[iv_init].block_id == body_bb) {
        return false;
    }
    if (fn->insts[iv_init].op != IR_CONST_I) { return false; }
    uint64_t c_init_u = fn->insts[iv_init].imm_u64;
    if (c_init_u > 16u) { return false; }
    int64_t c_init = (int64_t)c_init_u;

    acc_phi = (phis[0] == iv_phi) ? phis[1] : phis[0];
    if (fn->insts[acc_phi].type != IR_I64) { return false; }
    for (uint32_t k = 0u; k < 4u; k += 2u) {
        uint32_t pb = fn->arg_pool[fn->insts[acc_phi].arg_start + k];
        uint32_t pv = fn->arg_pool[fn->insts[acc_phi].arg_start + k + 1u];
        if (pb == pre_bb) { acc_init = pv; }
        else if (pb == latch_bb) { acc_next = pv; }
    }
    if (acc_init == ZEUS_IR_NONE || acc_next == ZEUS_IR_NONE ||
        fn->insts[acc_init].block_id == hdr || fn->insts[acc_init].block_id == body_bb ||
        fn->insts[acc_next].block_id != body_bb) {
        return false;
    }

    /* For top-tested loops, verify hdr contains ONLY PHIs, optional iv_next/const, cond, br */
    if (is_top_tested) {
        for (uint32_t cur = fn->blocks[hdr].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            ZeusIrOp op = (ZeusIrOp)fn->insts[cur].op;
            if (op == IR_PHI || cur == iv_next || cur == cond_id || cur == br_id ||
                op == IR_CONST_I) {
                continue;
            }
            return false;
        }
    } else {
        /* Rotated loop: validate exit_bb PHIs just like standard vectorization */
        bool exit_has_phi = (fn->blocks[exit_bb].first_inst != ZEUS_IR_NONE &&
                             fn->insts[fn->blocks[exit_bb].first_inst].op == IR_PHI);
        if (!exit_has_phi) {
            if (pred_cnt[exit_bb] != 1u) { return false; }
        } else {
            for (uint32_t pc = fn->blocks[exit_bb].first_inst; pc != ZEUS_IR_NONE;
                 pc = fn->insts[pc].next_inst) {
                const ZeusIrInst *ep = &fn->insts[pc];
                if (ep->op != IR_PHI) { break; }
                bool found_hdr = false;
                for (uint32_t k = 0u; k < ep->arg_count; k += 2u) {
                    if (fn->arg_pool[ep->arg_start + k] == hdr) { found_hdr = true; break; }
                }
                if (!found_hdr) { return false; }
            }
        }
    }

    /* Scan body_bb: collect unit-stride i32 loads with constant element deltas */
    uint32_t orig_ninst = fn->inst_count;
    uint8_t *is_load = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, orig_ninst);
    uint32_t *load_base = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
    int32_t *load_delta = ZEUS_ARENA_NEW_ARRAY(ar, int32_t, orig_ninst);
    uint32_t base_ids[8];
    int32_t base_min_delta[8];
    uint32_t base_cnt = 0u;
    uint32_t load_cnt = 0u;
    uint32_t acc_phi_uses = 0u;

    for (uint32_t cur = fn->blocks[body_bb].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        ZeusIrOp op = (ZeusIrOp)ins->op;
        if (op == IR_PHI || cur == br_id || op == IR_JMP) { continue; }
        if (op == IR_CALL || zeus_ir_op_is_atomic(op) || op == IR_ALLOCA || op == IR_DYN_ALLOCA ||
            op == IR_VA_START || op == IR_VA_ARG || op == IR_STORE ||
            op == IR_SDIV || op == IR_UDIV || op == IR_SREM || op == IR_UREM ||
            op == IR_FDIV || op == IR_VSTORE || op == IR_VLOAD || op == IR_TRAP ||
            ins->is_volatile) {
            return false;
        }
        if (ins->a == acc_phi || ins->b == acc_phi || ins->c == acc_phi) {
            acc_phi_uses++;
        }
        if (op == IR_LOAD) {
            if (ins->type != IR_I32) { return false; }
            uint32_t lb = ZEUS_IR_NONE;
            int32_t ld = 0;
            if (!vec_match_offset_stride_i32_addr(fn, ins->a, hdr, body_bb, iv_phi, &lb, &ld)) {
                return false;
            }
            /* Soundness: i + delta must never wrap below 0 or above limit */
            if (c_init + (int64_t)ld < 0 || (int64_t)ld > c_cmp) {
                return false;
            }
            is_load[cur] = 1u;
            load_base[cur] = lb;
            load_delta[cur] = ld;
            load_cnt++;
            uint32_t bi = 0u;
            for (; bi < base_cnt; bi++) {
                if (base_ids[bi] == lb) {
                    if (ld < base_min_delta[bi]) { base_min_delta[bi] = ld; }
                    break;
                }
            }
            if (bi == base_cnt) {
                if (base_cnt >= 8u) { return false; }
                base_ids[base_cnt] = lb;
                base_min_delta[base_cnt] = ld;
                base_cnt++;
            }
        }
    }
    if (load_cnt == 0u || acc_phi_uses != 1u) { return false; }

    /* Flatten additive reduction tree and match every widening term */
    uint32_t acc_hits = 0u;
    uint32_t leaf_ids[8];
    uint32_t leaf_cnt = 0u;
    if (!vec_collect_widen_add_leaves(fn, acc_next, body_bb, acc_phi, &acc_hits,
                                      leaf_ids, &leaf_cnt, 0u) ||
        acc_hits != 1u || leaf_cnt == 0u) {
        return false;
    }
    WidenTerm terms[8];
    for (uint32_t ti = 0u; ti < leaf_cnt; ti++) {
        if (!vec_match_widen_term(fn, leaf_ids[ti], hdr, body_bb, is_load, orig_ninst, &terms[ti])) {
            return false;
        }
    }

    /* Ensure no loop-internal value escapes outside {hdr, body_bb} except allowed exit value */
    uint32_t allowed_ext = is_top_tested ? acc_phi : acc_next;
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        if (b == hdr || b == body_bb) { continue; }
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                    if (pv < orig_ninst && pv != allowed_ext &&
                        (fn->insts[pv].block_id == hdr || fn->insts[pv].block_id == body_bb)) {
                        return false;
                    }
                }
            } else if (ins->op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < orig_ninst && ins->a != allowed_ext &&
                    (fn->insts[ins->a].block_id == hdr || fn->insts[ins->a].block_id == body_bb)) {
                    return false;
                }
                if (ins->call_ret_ptr < orig_ninst && ins->call_ret_ptr != allowed_ext &&
                    (fn->insts[ins->call_ret_ptr].block_id == hdr ||
                     fn->insts[ins->call_ret_ptr].block_id == body_bb)) {
                    return false;
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t av = fn->arg_pool[ins->arg_start + k];
                    if (av < orig_ninst && av != allowed_ext &&
                        (fn->insts[av].block_id == hdr || fn->insts[av].block_id == body_bb)) {
                        return false;
                    }
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                       ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                if (ins->a < orig_ninst && ins->a != allowed_ext &&
                    (fn->insts[ins->a].block_id == hdr || fn->insts[ins->a].block_id == body_bb)) {
                    return false;
                }
            } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                       ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                       ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                       ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                uint32_t ops[3] = { ins->a, ins->b, ins->c };
                for (uint32_t oi = 0u; oi < 3u; oi++) {
                    if (ops[oi] < orig_ninst && ops[oi] != allowed_ext &&
                        (fn->insts[ops[oi]].block_id == hdr ||
                         fn->insts[ops[oi]].block_id == body_bb)) {
                        return false;
                    }
                }
            }
        }
    }

    /* Emit 4x-unrolled (vl4 = 16 ints = 64 bytes/iter) widening V4I32 -> V2I64 loop
     * with 4 independent accumulators to saturate NEON/SSE/WASM execution pipes! */
    ZeusIrType iv_ty = (ZeusIrType)fn->insts[iv_phi].type;
    const uint32_t vl4 = 16u;

    if (pre_is_br) {
        uint32_t guard_bb = zeus_ir_new_block(fn);
        if (fn->insts[pre_last].b == hdr) { fn->insts[pre_last].b = guard_bb; }
        else { fn->insts[pre_last].c = guard_bb; }
        for (uint32_t pc = fn->blocks[hdr].first_inst; pc != ZEUS_IR_NONE;
             pc = fn->insts[pc].next_inst) {
            ZeusIrInst *hp = &fn->insts[pc];
            if (hp->op != IR_PHI) { break; }
            for (uint32_t k = 0u; k < hp->arg_count; k += 2u) {
                if (fn->arg_pool[hp->arg_start + k] == pre_bb) {
                    fn->arg_pool[hp->arg_start + k] = guard_bb;
                }
            }
        }
        pre_bb = guard_bb;
    } else {
        zeus_ir_unlink_inst(fn, pre_last);
    }

    uint32_t vec_pre_bb = zeus_ir_new_block(fn);
    uint32_t vec_bb = zeus_ir_new_block(fn);
    uint32_t vec_exit_bb = zeus_ir_new_block(fn);

    /* Guard: limit >= c_init + c_cmp + 16 */
    uint64_t min_limit = (uint64_t)(c_init + c_cmp) + (uint64_t)vl4;
    uint32_t c_min_lim = vec_emit_const_i(fn, pre_bb, iv_ty, min_limit);
    uint32_t guard = vec_emit_icmp(fn, pre_bb, is_signed_cmp ? IR_CMP_SGE : IR_CMP_UGE,
                                   limit_id, c_min_lim);
    {
        ZeusIrInst *pbr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
        pbr->a = guard;
        pbr->b = vec_pre_bb;
        pbr->c = hdr;
        zeus_ir_append_inst(fn, pre_bb, pbr->id);
    }

    /* vec_pre_bb: compute v_iv_end, v_zero_acc (V2I64), base initial pointers, invariant splats */
    uint32_t trip = limit_id;
    if (c_init + c_cmp > 0) {
        uint32_t c_sub = vec_emit_const_i(fn, vec_pre_bb, iv_ty, (uint64_t)(c_init + c_cmp));
        trip = vec_emit_bin(fn, vec_pre_bb, IR_SUB, iv_ty, limit_id, c_sub);
    }
    uint64_t mask_v = (iv_ty == IR_I32) ? (uint64_t)(uint32_t)(~(vl4 - 1u))
                                        : ~(uint64_t)(vl4 - 1u);
    uint32_t c_mask = vec_emit_const_i(fn, vec_pre_bb, iv_ty, mask_v);
    uint32_t vec_trips = vec_emit_bin(fn, vec_pre_bb, IR_AND, iv_ty, trip, c_mask);
    uint32_t c_iv_init = vec_emit_const_i(fn, vec_pre_bb, iv_ty, c_init_u);
    uint32_t v_iv_end = (c_init > 0)
                            ? vec_emit_bin(fn, vec_pre_bb, IR_ADD, iv_ty, vec_trips, c_iv_init)
                            : vec_trips;
    uint32_t c_zero64 = vec_emit_const_i(fn, vec_pre_bb, IR_I64, 0u);
    uint32_t v_zero_acc = vec_emit_un(fn, vec_pre_bb, IR_VSPLAT, IR_V2I64, c_zero64);

    uint32_t base_init_ptr[8];
    for (uint32_t bi = 0u; bi < base_cnt; bi++) {
        int64_t start_elem = c_init + (int64_t)base_min_delta[bi]; /* >= 0 guaranteed */
        if (start_elem == 0) {
            base_init_ptr[bi] = base_ids[bi];
        } else {
            uint32_t pi = vec_emit_un(fn, vec_pre_bb, IR_PTRTOINT, ptr_int_ty, base_ids[bi]);
            uint32_t c_bo = vec_emit_const_i(fn, vec_pre_bb, ptr_int_ty, (uint64_t)start_elem * 4u);
            uint32_t pa = vec_emit_bin(fn, vec_pre_bb, IR_ADD, ptr_int_ty, pi, c_bo);
            base_init_ptr[bi] = vec_emit_un(fn, vec_pre_bb, IR_INTTOPTR, IR_PTR, pa);
        }
    }
    uint32_t term_splat[8];
    for (uint32_t ti = 0u; ti < leaf_cnt; ti++) {
        term_splat[ti] = ZEUS_IR_NONE;
        if (terms[ti].kind == WTERM_MUL_INV) {
            uint32_t sv = terms[ti].inv_is_const
                              ? vec_emit_const_i(fn, vec_pre_bb, IR_I32, (uint64_t)(uint32_t)terms[ti].inv_const)
                              : terms[ti].inv_val;
            term_splat[ti] = vec_emit_un(fn, vec_pre_bb, IR_VSPLAT, IR_V4I32, sv);
        }
    }
    {
        ZeusIrInst *pj = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
        pj->a = vec_bb;
        zeus_ir_append_inst(fn, vec_pre_bb, pj->id);
    }

    /* vec_bb PHIs */
    uint32_t v_iv = vec_emit_phi2(fn, vec_bb, iv_ty, vec_pre_bb, c_iv_init, vec_bb, c_iv_init);
    uint32_t base_vptr[8];
    for (uint32_t bi = 0u; bi < base_cnt; bi++) {
        base_vptr[bi] = vec_emit_phi2(fn, vec_bb, IR_PTR,
                                      vec_pre_bb, base_init_ptr[bi], vec_bb, base_init_ptr[bi]);
    }
    uint32_t v_accs[4];
    for (uint32_t u = 0u; u < 4u; u++) {
        v_accs[u] = vec_emit_phi2(fn, vec_bb, IR_V2I64, vec_pre_bb, v_zero_acc, vec_bb, v_zero_acc);
    }

    /* Emit 4 unrolled chunks (offsets 0, 16, 32, 48 -> v_accs[0..3]) */
    uint32_t acc_nexts[4] = { v_accs[0], v_accs[1], v_accs[2], v_accs[3] };
    for (uint32_t half = 0u; half < 4u; half++) {
        uint64_t half_off = (uint64_t)half * 16u;
        uint32_t cur_acc = acc_nexts[half];
        uint32_t cached_b[16];
        uint64_t cached_off[16];
        uint32_t cached_v[16];
        uint32_t cached_cnt = 0u;

        /* When multiple additive terms exist (e.g. sliding stencil), reduce them off
         * cur_acc's dependency chain first, then add once into cur_acc (1-cycle critical path!). */
        uint32_t local_sum = ZEUS_IR_NONE;
        bool use_local_sum = (leaf_cnt > 1u);

        for (uint32_t ti = 0u; ti < leaf_cnt; ti++) {
            const WidenTerm *wt = &terms[ti];
            uint32_t vla = ZEUS_IR_NONE;
            {
                uint32_t lb = load_base[wt->load_a];
                uint32_t bi = 0u;
                while (bi < base_cnt && base_ids[bi] != lb) { bi++; }
                uint64_t loff = half_off + (uint64_t)(load_delta[wt->load_a] - base_min_delta[bi]) * 4u;
                for (uint32_t ci = 0u; ci < cached_cnt; ci++) {
                    if (cached_b[ci] == bi && cached_off[ci] == loff) {
                        vla = cached_v[ci]; break;
                    }
                }
                if (vla == ZEUS_IR_NONE) {
                    ZeusIrInst *vl = zeus_ir_alloc_inst(fn, IR_VLOAD, IR_V4I32);
                    vl->a = base_vptr[bi];
                    vl->imm_u64 = loff;
                    vla = vl->id;
                    zeus_ir_append_inst(fn, vec_bb, vla);
                    if (cached_cnt < 16u) {
                        cached_b[cached_cnt] = bi;
                        cached_off[cached_cnt] = loff;
                        cached_v[cached_cnt] = vla;
                        cached_cnt++;
                    }
                }
            }

            if (wt->kind == WTERM_LOAD) {
                uint32_t lp = vec_emit_un(fn, vec_bb, IR_VSADDLP, IR_V2I64, vla);
                if (use_local_sum) {
                    local_sum = (local_sum == ZEUS_IR_NONE)
                                    ? lp
                                    : vec_emit_bin(fn, vec_bb, IR_VADD, IR_V2I64, local_sum, lp);
                } else {
                    cur_acc = vec_emit_bin(fn, vec_bb, IR_VADD, IR_V2I64, cur_acc, lp);
                }
            } else if (wt->kind == WTERM_LOAD_X2) {
                uint32_t lp = vec_emit_un(fn, vec_bb, IR_VSADDLP, IR_V2I64, vla);
                uint32_t lp2 = vec_emit_bin(fn, vec_bb, IR_VADD, IR_V2I64, lp, lp);
                if (use_local_sum) {
                    local_sum = (local_sum == ZEUS_IR_NONE)
                                    ? lp2
                                    : vec_emit_bin(fn, vec_bb, IR_VADD, IR_V2I64, local_sum, lp2);
                } else {
                    cur_acc = vec_emit_bin(fn, vec_bb, IR_VADD, IR_V2I64, cur_acc, lp2);
                }
            } else if (wt->kind == WTERM_MUL_LOADS) {
                uint32_t vlb = ZEUS_IR_NONE;
                uint32_t lb = load_base[wt->load_b];
                uint32_t bi = 0u;
                while (bi < base_cnt && base_ids[bi] != lb) { bi++; }
                uint64_t loff = half_off + (uint64_t)(load_delta[wt->load_b] - base_min_delta[bi]) * 4u;
                for (uint32_t ci = 0u; ci < cached_cnt; ci++) {
                    if (cached_b[ci] == bi && cached_off[ci] == loff) {
                        vlb = cached_v[ci]; break;
                    }
                }
                if (vlb == ZEUS_IR_NONE) {
                    ZeusIrInst *vl = zeus_ir_alloc_inst(fn, IR_VLOAD, IR_V4I32);
                    vl->a = base_vptr[bi];
                    vl->imm_u64 = loff;
                    vlb = vl->id;
                    zeus_ir_append_inst(fn, vec_bb, vlb);
                    if (cached_cnt < 16u) {
                        cached_b[cached_cnt] = bi;
                        cached_off[cached_cnt] = loff;
                        cached_v[cached_cnt] = vlb;
                        cached_cnt++;
                    }
                }
                uint32_t prod = vec_emit_bin(fn, vec_bb, IR_VSMUL_SUM, IR_V2I64, vla, vlb);
                if (use_local_sum) {
                    local_sum = (local_sum == ZEUS_IR_NONE)
                                    ? prod
                                    : vec_emit_bin(fn, vec_bb, IR_VADD, IR_V2I64, local_sum, prod);
                } else {
                    cur_acc = vec_emit_bin(fn, vec_bb, IR_VADD, IR_V2I64, cur_acc, prod);
                }
            } else { /* WTERM_MUL_INV */
                uint32_t prod = vec_emit_bin(fn, vec_bb, IR_VSMUL_SUM, IR_V2I64, vla, term_splat[ti]);
                if (use_local_sum) {
                    local_sum = (local_sum == ZEUS_IR_NONE)
                                    ? prod
                                    : vec_emit_bin(fn, vec_bb, IR_VADD, IR_V2I64, local_sum, prod);
                } else {
                    cur_acc = vec_emit_bin(fn, vec_bb, IR_VADD, IR_V2I64, cur_acc, prod);
                }
            }
        }
        if (use_local_sum && local_sum != ZEUS_IR_NONE) {
            cur_acc = vec_emit_bin(fn, vec_bb, IR_VADD, IR_V2I64, cur_acc, local_sum);
        }
        acc_nexts[half] = cur_acc;
    }
    for (uint32_t u = 0u; u < 4u; u++) {
        fn->arg_pool[fn->insts[v_accs[u]].arg_start + 3u] = acc_nexts[u];
    }

    /* Advance pointer PHIs by +64 bytes and v_iv by +16 */
    uint32_t c_64 = vec_emit_const_i(fn, vec_bb, ptr_int_ty, 64u);
    for (uint32_t bi = 0u; bi < base_cnt; bi++) {
        uint32_t pi = vec_emit_un(fn, vec_bb, IR_PTRTOINT, ptr_int_ty, base_vptr[bi]);
        uint32_t pnext_i = vec_emit_bin(fn, vec_bb, IR_ADD, ptr_int_ty, pi, c_64);
        uint32_t pnext = vec_emit_un(fn, vec_bb, IR_INTTOPTR, IR_PTR, pnext_i);
        fn->arg_pool[fn->insts[base_vptr[bi]].arg_start + 3u] = pnext;
    }
    uint32_t c_vl4_step = vec_emit_const_i(fn, vec_bb, iv_ty, vl4);
    uint32_t v_iv_next = vec_emit_bin(fn, vec_bb, IR_ADD, iv_ty, v_iv, c_vl4_step);
    fn->arg_pool[fn->insts[v_iv].arg_start + 3u] = v_iv_next;

    uint32_t v_cond = vec_emit_icmp(fn, vec_bb, is_signed_cmp ? IR_CMP_SLT : IR_CMP_ULT,
                                    v_iv_next, v_iv_end);
    {
        ZeusIrInst *vbr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
        vbr->a = v_cond;
        vbr->b = vec_bb;
        vbr->c = vec_exit_bb;
        zeus_ir_append_inst(fn, vec_bb, vbr->id);
    }

    /* vec_exit_bb: merge 4 V2I64 accumulators in a balanced tree, reduce to i64, add acc_init */
    uint32_t v_m01 = vec_emit_bin(fn, vec_exit_bb, IR_VADD, IR_V2I64, acc_nexts[0], acc_nexts[1]);
    uint32_t v_m23 = vec_emit_bin(fn, vec_exit_bb, IR_VADD, IR_V2I64, acc_nexts[2], acc_nexts[3]);
    uint32_t v_merged = vec_emit_bin(fn, vec_exit_bb, IR_VADD, IR_V2I64, v_m01, v_m23);
    uint32_t red = vec_emit_un(fn, vec_exit_bb, IR_VREDUCE_ADD, IR_I64, v_merged);
    uint32_t acc_after = vec_emit_bin(fn, vec_exit_bb, IR_ADD, IR_I64, acc_init, red);

    /* Add 3rd incoming edge from vec_exit_bb to hdr PHIs */
    {
        uint32_t old_as = fn->insts[iv_phi].arg_start;
        uint32_t new_as = zeus_ir_alloc_arg_pool(fn, 6u);
        for (uint32_t k = 0u; k < 4u; k++) { fn->arg_pool[new_as + k] = fn->arg_pool[old_as + k]; }
        fn->arg_pool[new_as + 4u] = vec_exit_bb;
        fn->arg_pool[new_as + 5u] = v_iv_next;
        fn->insts[iv_phi].arg_start = new_as;
        fn->insts[iv_phi].arg_count = 6u;
    }
    {
        uint32_t old_as = fn->insts[acc_phi].arg_start;
        uint32_t new_as = zeus_ir_alloc_arg_pool(fn, 6u);
        for (uint32_t k = 0u; k < 4u; k++) { fn->arg_pool[new_as + k] = fn->arg_pool[old_as + k]; }
        fn->arg_pool[new_as + 4u] = vec_exit_bb;
        fn->arg_pool[new_as + 5u] = acc_after;
        fn->insts[acc_phi].arg_start = new_as;
        fn->insts[acc_phi].arg_count = 6u;
    }

    if (is_top_tested) {
        /* Jump directly to hdr so hdr checks v_iv_next + c_cmp < limit for tail or exit */
        ZeusIrInst *ej = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
        ej->a = hdr;
        zeus_ir_append_inst(fn, vec_exit_bb, ej->id);
        return true;
    }

    /* Rotated loop: branch to hdr on remainder, else exit_bb */
    uint32_t has_rem = vec_emit_icmp(fn, vec_exit_bb, is_signed_cmp ? IR_CMP_SLT : IR_CMP_ULT,
                                     v_iv_next, limit_id);
    {
        ZeusIrInst *ebr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
        ebr->a = has_rem;
        ebr->b = hdr;
        ebr->c = exit_bb;
        zeus_ir_append_inst(fn, vec_exit_bb, ebr->id);
    }

    bool exit_had_phi = (fn->blocks[exit_bb].first_inst != ZEUS_IR_NONE &&
                         fn->insts[fn->blocks[exit_bb].first_inst].op == IR_PHI);
    if (exit_had_phi) {
        for (uint32_t pc = fn->blocks[exit_bb].first_inst; pc != ZEUS_IR_NONE;
             pc = fn->insts[pc].next_inst) {
            if (fn->insts[pc].op != IR_PHI) { break; }
            uint32_t old_as = fn->insts[pc].arg_start;
            uint32_t old_ac = fn->insts[pc].arg_count;
            uint32_t hdr_val = ZEUS_IR_NONE;
            for (uint32_t k = 0u; k < old_ac; k += 2u) {
                if (fn->arg_pool[old_as + k] == hdr) {
                    hdr_val = fn->arg_pool[old_as + k + 1u];
                    break;
                }
            }
            uint32_t new_val = (hdr_val == acc_next) ? acc_after : hdr_val;
            uint32_t new_as = zeus_ir_alloc_arg_pool(fn, old_ac + 2u);
            for (uint32_t k = 0u; k < old_ac; k++) {
                fn->arg_pool[new_as + k] = fn->arg_pool[old_as + k];
            }
            fn->arg_pool[new_as + old_ac + 0u] = vec_exit_bb;
            fn->arg_pool[new_as + old_ac + 1u] = new_val;
            fn->insts[pc].arg_start = new_as;
            fn->insts[pc].arg_count = old_ac + 2u;
        }
    } else {
        uint32_t final_acc = vec_emit_phi2(fn, exit_bb, IR_I64,
                                           hdr, acc_next, vec_exit_bb, acc_after);
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            if (b == hdr) { continue; }
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (cur == final_acc) { continue; }
                ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op == IR_PHI) {
                    for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                        if (fn->arg_pool[ins->arg_start + k + 1u] == acc_next) {
                            fn->arg_pool[ins->arg_start + k + 1u] = final_acc;
                        }
                    }
                } else if (ins->op == IR_CALL) {
                    if (ins->sym.ptr == NULL && ins->a == acc_next) { ins->a = final_acc; }
                    if (ins->call_ret_ptr == acc_next) { ins->call_ret_ptr = final_acc; }
                    for (uint32_t k = 0u; k < ins->arg_count; k++) {
                        if (fn->arg_pool[ins->arg_start + k] == acc_next) {
                            fn->arg_pool[ins->arg_start + k] = final_acc;
                        }
                    }
                } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                           ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                    if (ins->a == acc_next) { ins->a = final_acc; }
                } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                           ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                           ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                           ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                    if (ins->a == acc_next) { ins->a = final_acc; }
                    if (ins->b == acc_next) { ins->b = final_acc; }
                    if (ins->c == acc_next) { ins->c = final_acc; }
                }
            }
        }
    }
    return true;
}

/* =========================================================================
 * Pass 12a: Predicated Outer-Loop Vectorizer (2x V2F64 = 4 lanes in parallel)
 * Matches counted outer loops wrapping an early-exit bounded f64 inner loop
 * with additive iteration-count reduction (e.g., Mandelbrot / convergence loops).
 * ========================================================================= */

static bool outer_in_region(uint32_t blk, uint32_t hdr, uint32_t inner_hdr,
                            uint32_t inner_body, uint32_t inner_latch,
                            uint32_t early_bb, uint32_t norm_bb,
                            uint32_t join_bb, uint32_t outer_latch) {
    return blk == hdr || blk == inner_hdr || blk == inner_body ||
           blk == inner_latch || blk == early_bb || blk == norm_bb ||
           blk == join_bb || blk == outer_latch;
}

static uint32_t outer_emit_f64_vec(ZeusIrFunc *fn, uint32_t target_bb, uint32_t pre_bb,
                                   uint32_t orig_ninst, uint32_t id,
                                   uint32_t *splat_map, uint32_t *vmap,
                                   uint32_t hdr, uint32_t inner_hdr, uint32_t inner_body) {
    if (id < orig_ninst && vmap[id] != ZEUS_IR_NONE) {
        return vmap[id];
    }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->block_id != hdr && ins->block_id != inner_hdr && ins->block_id != inner_body) {
        if (id < orig_ninst && splat_map[id] != ZEUS_IR_NONE) { return splat_map[id]; }
        uint32_t sp = vec_emit_un(fn, pre_bb, IR_VSPLAT, IR_V2F64, id);
        if (id < orig_ninst) { splat_map[id] = sp; }
        return sp;
    }
    if (ins->op == IR_CONST_F) {
        if (id < orig_ninst && splat_map[id] != ZEUS_IR_NONE) { return splat_map[id]; }
        ZeusIrInst *cf = zeus_ir_alloc_inst(fn, IR_CONST_F, IR_F64);
        cf->imm_u64 = ins->imm_u64;
        cf->imm_f64 = ins->imm_f64;
        uint32_t cid = cf->id;
        zeus_ir_append_inst(fn, pre_bb, cid);
        uint32_t sp = vec_emit_un(fn, pre_bb, IR_VSPLAT, IR_V2F64, cid);
        if (id < orig_ninst) { splat_map[id] = sp; }
        return sp;
    }
    ZeusIrOp op = (ZeusIrOp)ins->op;
    uint32_t a = ins->a;
    uint32_t b = ins->b;
    uint32_t va = outer_emit_f64_vec(fn, target_bb, pre_bb, orig_ninst, a, splat_map, vmap,
                                     hdr, inner_hdr, inner_body);
    uint32_t vb = outer_emit_f64_vec(fn, target_bb, pre_bb, orig_ninst, b, splat_map, vmap,
                                     hdr, inner_hdr, inner_body);
    ZeusIrOp vop = (op == IR_FADD) ? IR_VADD
                : (op == IR_FSUB) ? IR_VSUB
                : (op == IR_FMUL) ? IR_VMUL : IR_VFDIV;
    uint32_t res = vec_emit_bin(fn, target_bb, vop, IR_V2F64, va, vb);
    if (id < orig_ninst) { vmap[id] = res; }
    return res;
}

static bool vec_try_predicated_outer_f64_loop(ZeusIrFunc *fn, uint32_t hdr, uint32_t orig_nbb,
                                              const uint32_t *pred_cnt, ZeusArena *ar) {
    /* 1. Match outer header: 2 PHIs (iv_phi, acc_phi), pure prologue, ends in jmp inner_hdr */
    if (pred_cnt[hdr] != 2u) { return false; }
    uint32_t phis[3];
    uint32_t nphi = 0u;
    for (uint32_t cur = fn->blocks[hdr].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        if (fn->insts[cur].op != IR_PHI) { break; }
        if (nphi < 3u) { phis[nphi] = cur; }
        nphi++;
    }
    if (nphi != 2u) { return false; }
    uint32_t hdr_last = fn->blocks[hdr].last_inst;
    if (hdr_last == ZEUS_IR_NONE || fn->insts[hdr_last].op != IR_JMP) { return false; }
    uint32_t inner_hdr = fn->insts[hdr_last].a;
    if (inner_hdr >= orig_nbb || inner_hdr == hdr || pred_cnt[inner_hdr] != 2u) { return false; }

    /* Identify pre_bb and outer_latch from hdr's PHI edges */
    const ZeusIrInst *p0i = &fn->insts[phis[0]];
    if (p0i->arg_count != 4u) { return false; }
    uint32_t e0 = fn->arg_pool[p0i->arg_start + 0u];
    uint32_t e1 = fn->arg_pool[p0i->arg_start + 2u];
    if (e0 >= orig_nbb || e1 >= orig_nbb || e0 == e1) { return false; }
    /* Pick pre_bb = block with smaller index (or non-backedge) */
    uint32_t pre_bb = (e0 < hdr) ? e0 : e1;
    uint32_t outer_latch = (pre_bb == e0) ? e1 : e0;
    if (pre_bb == hdr || outer_latch == hdr || pre_bb >= hdr) { return false; }

    uint32_t pre_last = fn->blocks[pre_bb].last_inst;
    bool pre_is_br = false;
    if (pre_last == ZEUS_IR_NONE) { return false; }
    if (fn->insts[pre_last].op == IR_JMP) {
        if (fn->insts[pre_last].a != hdr) { return false; }
    } else if (fn->insts[pre_last].op == IR_BR) {
        bool tb = (fn->insts[pre_last].b == hdr);
        bool fb = (fn->insts[pre_last].c == hdr);
        if (tb == fb) { return false; }
        pre_is_br = true;
    } else {
        return false;
    }

    /* 2. Match inner_hdr: 1..4 f64 state PHIs + 1 i32 iter PHI, pure f64 + fcmp + br */
    uint32_t fstate_phi[4], fstate_init[4], fstate_next[4];
    uint32_t n_fstate = 0u;
    uint32_t iter_phi = ZEUS_IR_NONE, iter_init = ZEUS_IR_NONE, iter_next_phi = ZEUS_IR_NONE;
    uint32_t inner_latch = ZEUS_IR_NONE;
    for (uint32_t cur = fn->blocks[inner_hdr].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *pi = &fn->insts[cur];
        if (pi->op != IR_PHI) { break; }
        if (pi->arg_count != 4u) { return false; }
        uint32_t b0 = fn->arg_pool[pi->arg_start + 0u];
        uint32_t v0 = fn->arg_pool[pi->arg_start + 1u];
        uint32_t b1 = fn->arg_pool[pi->arg_start + 2u];
        uint32_t v1 = fn->arg_pool[pi->arg_start + 3u];
        uint32_t v_hdr = ZEUS_IR_NONE, v_lat = ZEUS_IR_NONE, b_lat = ZEUS_IR_NONE;
        if (b0 == hdr) { v_hdr = v0; b_lat = b1; v_lat = v1; }
        else if (b1 == hdr) { v_hdr = v1; b_lat = b0; v_lat = v0; }
        else { return false; }
        if (inner_latch == ZEUS_IR_NONE) { inner_latch = b_lat; }
        else if (inner_latch != b_lat) { return false; }

        if (pi->type == IR_F64) {
            if (n_fstate >= 4u) { return false; }
            fstate_phi[n_fstate] = cur;
            fstate_init[n_fstate] = v_hdr;
            fstate_next[n_fstate] = v_lat;
            n_fstate++;
        } else if (pi->type == IR_I32) {
            if (iter_phi != ZEUS_IR_NONE) { return false; }
            iter_phi = cur;
            iter_init = v_hdr;
            iter_next_phi = v_lat;
        } else {
            return false;
        }
    }
    if (n_fstate == 0u || iter_phi == ZEUS_IR_NONE || inner_latch >= orig_nbb) { return false; }
    if (iter_init >= fn->inst_count || fn->insts[iter_init].op != IR_CONST_I ||
        fn->insts[iter_init].imm_u64 != 0u) {
        return false;
    }

    uint32_t ih_br = fn->blocks[inner_hdr].last_inst;
    if (ih_br == ZEUS_IR_NONE || fn->insts[ih_br].op != IR_BR) { return false; }
    uint32_t exit_fcmp = fn->insts[ih_br].a;
    if (exit_fcmp >= fn->inst_count || fn->insts[exit_fcmp].op != IR_FCMP ||
        fn->insts[exit_fcmp].block_id != inner_hdr) {
        return false;
    }
    if (fn->insts[exit_fcmp].a >= fn->inst_count ||
        fn->insts[fn->insts[exit_fcmp].a].type != IR_F64) {
        return false;
    }
    uint32_t ih_t = fn->insts[ih_br].b;
    uint32_t ih_f = fn->insts[ih_br].c;
    if (ih_t >= orig_nbb || ih_f >= orig_nbb || ih_t == ih_f) { return false; }

    /* Identify inner_body vs early_bb: inner_body defines iter_next_phi! */
    if (iter_next_phi >= fn->inst_count) { return false; }
    uint32_t inner_body = fn->insts[iter_next_phi].block_id;
    bool exit_on_true = false;
    uint32_t early_bb = ZEUS_IR_NONE;
    if (inner_body == ih_f) { exit_on_true = true; early_bb = ih_t; }
    else if (inner_body == ih_t) { exit_on_true = false; early_bb = ih_f; }
    else { return false; }
    if (pred_cnt[inner_body] != 1u) { return false; }

    /* Verify inner_body ends with iter_next = iter_phi + 1; icmp slt/ult iter_next, max_iter; br */
    const ZeusIrInst *in_ins = &fn->insts[iter_next_phi];
    if (in_ins->op != IR_ADD || in_ins->type != IR_I32) { return false; }
    bool step1 = (in_ins->a == iter_phi && in_ins->b < fn->inst_count &&
                  fn->insts[in_ins->b].op == IR_CONST_I && fn->insts[in_ins->b].imm_u64 == 1u) ||
                 (in_ins->b == iter_phi && in_ins->a < fn->inst_count &&
                  fn->insts[in_ins->a].op == IR_CONST_I && fn->insts[in_ins->a].imm_u64 == 1u);
    if (!step1) { return false; }

    uint32_t ib_br = fn->blocks[inner_body].last_inst;
    if (ib_br == ZEUS_IR_NONE || fn->insts[ib_br].op != IR_BR) { return false; }
    uint32_t ic_id = fn->insts[ib_br].a;
    if (ic_id >= fn->inst_count || fn->insts[ic_id].op != IR_ICMP ||
        fn->insts[ic_id].block_id != inner_body) {
        return false;
    }
    const ZeusIrInst *ic = &fn->insts[ic_id];
    uint32_t max_iter_id = ZEUS_IR_NONE;
    bool iter_signed = false;
    if (ic->a == iter_next_phi && (ic->cmp == IR_CMP_SLT || ic->cmp == IR_CMP_ULT)) {
        max_iter_id = ic->b; iter_signed = (ic->cmp == IR_CMP_SLT);
    } else if (ic->b == iter_next_phi && (ic->cmp == IR_CMP_SGT || ic->cmp == IR_CMP_UGT)) {
        max_iter_id = ic->a; iter_signed = (ic->cmp == IR_CMP_SGT);
    } else {
        return false;
    }
    uint32_t ib_t = fn->insts[ib_br].b;
    uint32_t ib_f = fn->insts[ib_br].c;
    bool ib_loops_back = (inner_latch == inner_body) ? (ib_t == inner_hdr) : (ib_t == inner_latch);
    if (!ib_loops_back || ib_f >= orig_nbb) { return false; }
    if (inner_latch != inner_body) {
        uint32_t lf = fn->blocks[inner_latch].first_inst;
        if (lf == ZEUS_IR_NONE || lf != fn->blocks[inner_latch].last_inst ||
            fn->insts[lf].op != IR_JMP || fn->insts[lf].a != inner_hdr ||
            pred_cnt[inner_latch] != 1u) {
            return false;
        }
    }
    uint32_t norm_bb = ib_f;

    /* Locate join_bb reached by both early_bb and norm_bb (either directly or via empty jmp) */
    uint32_t early_pred = early_bb, norm_pred = norm_bb;
    uint32_t join_bb = early_bb;
    if (fn->blocks[early_bb].first_inst != ZEUS_IR_NONE &&
        fn->blocks[early_bb].first_inst == fn->blocks[early_bb].last_inst &&
        fn->insts[fn->blocks[early_bb].first_inst].op == IR_JMP) {
        join_bb = fn->insts[fn->blocks[early_bb].first_inst].a;
    } else {
        early_pred = inner_hdr;
    }
    if (join_bb >= orig_nbb) { return false; }
    if (norm_bb != join_bb) {
        uint32_t nf = fn->blocks[norm_bb].first_inst;
        if (nf == ZEUS_IR_NONE || nf != fn->blocks[norm_bb].last_inst ||
            fn->insts[nf].op != IR_JMP || fn->insts[nf].a != join_bb) {
            return false;
        }
    } else {
        norm_pred = inner_body;
    }
    if (pred_cnt[join_bb] != 2u) { return false; }

    /* 3. Match join_bb: final_iter PHI + acc_next = acc_phi + final_iter + iv_next = iv_phi + 1 + br */
    uint32_t fi_phi = fn->blocks[join_bb].first_inst;
    if (fi_phi == ZEUS_IR_NONE || fn->insts[fi_phi].op != IR_PHI ||
        fn->insts[fi_phi].type != IR_I32 || fn->insts[fi_phi].arg_count != 4u) {
        return false;
    }
    if (fn->insts[fi_phi].next_inst != ZEUS_IR_NONE &&
        fn->insts[fn->insts[fi_phi].next_inst].op == IR_PHI) {
        return false;
    }
    uint32_t fi_norm = ZEUS_IR_NONE, fi_early = ZEUS_IR_NONE;
    for (uint32_t k = 0u; k < 4u; k += 2u) {
        uint32_t pb = fn->arg_pool[fn->insts[fi_phi].arg_start + k];
        uint32_t pv = fn->arg_pool[fn->insts[fi_phi].arg_start + k + 1u];
        if (pb == norm_pred) { fi_norm = pv; }
        else if (pb == early_pred) { fi_early = pv; }
    }
    if (fi_norm != iter_next_phi || fi_early != iter_phi) { return false; }

    uint32_t jb_br = fn->blocks[join_bb].last_inst;
    if (jb_br == ZEUS_IR_NONE || fn->insts[jb_br].op != IR_BR) { return false; }
    uint32_t oc_id = fn->insts[jb_br].a;
    if (oc_id >= fn->inst_count || fn->insts[oc_id].op != IR_ICMP ||
        fn->insts[oc_id].block_id != join_bb) {
        return false;
    }
    uint32_t jb_t = fn->insts[jb_br].b;
    uint32_t jb_f = fn->insts[jb_br].c;
    bool jb_loops_back = (outer_latch == join_bb) ? (jb_t == hdr) : (jb_t == outer_latch);
    if (!jb_loops_back || jb_f >= orig_nbb) { return false; }
    uint32_t outer_exit = jb_f;
    if (outer_latch != join_bb) {
        uint32_t olf = fn->blocks[outer_latch].first_inst;
        if (olf == ZEUS_IR_NONE || olf != fn->blocks[outer_latch].last_inst ||
            fn->insts[olf].op != IR_JMP || fn->insts[olf].a != hdr ||
            pred_cnt[outer_latch] != 1u) {
            return false;
        }
    }

    /* Match iv_phi and acc_phi in hdr */
    uint32_t iv_phi = ZEUS_IR_NONE, iv_init = ZEUS_IR_NONE, iv_next = ZEUS_IR_NONE;
    uint32_t acc_phi = ZEUS_IR_NONE, acc_init = ZEUS_IR_NONE, acc_next = ZEUS_IR_NONE;
    uint32_t limit_id = ZEUS_IR_NONE;
    bool iv_signed = false;
    for (uint32_t pi = 0u; pi < 2u; pi++) {
        uint32_t pid = phis[pi];
        const ZeusIrInst *phi = &fn->insts[pid];
        if (phi->arg_count != 4u) { return false; }
        uint32_t vp = ZEUS_IR_NONE, vl = ZEUS_IR_NONE;
        for (uint32_t k = 0u; k < 4u; k += 2u) {
            uint32_t pb = fn->arg_pool[phi->arg_start + k];
            uint32_t pv = fn->arg_pool[phi->arg_start + k + 1u];
            if (pb == pre_bb) { vp = pv; }
            else if (pb == outer_latch) { vl = pv; }
        }
        if (vp == ZEUS_IR_NONE || vl == ZEUS_IR_NONE || vl >= fn->inst_count) { return false; }
        const ZeusIrInst *vli = &fn->insts[vl];
        if (vli->block_id != join_bb || vli->op != IR_ADD) { return false; }
        if ((phi->type == IR_I32 || phi->type == IR_I64) &&
            ((vli->a == pid && vli->b < fn->inst_count &&
              fn->insts[vli->b].op == IR_CONST_I && fn->insts[vli->b].imm_u64 == 1u) ||
             (vli->b == pid && vli->a < fn->inst_count &&
              fn->insts[vli->a].op == IR_CONST_I && fn->insts[vli->a].imm_u64 == 1u))) {
            const ZeusIrInst *oci = &fn->insts[oc_id];
            if (oci->a == vl && (oci->cmp == IR_CMP_SLT || oci->cmp == IR_CMP_ULT)) {
                iv_phi = pid; iv_init = vp; iv_next = vl;
                limit_id = oci->b; iv_signed = (oci->cmp == IR_CMP_SLT);
            } else if (oci->b == vl && (oci->cmp == IR_CMP_SGT || oci->cmp == IR_CMP_UGT)) {
                iv_phi = pid; iv_init = vp; iv_next = vl;
                limit_id = oci->a; iv_signed = (oci->cmp == IR_CMP_SGT);
            }
        } else if ((phi->type == IR_I32 || phi->type == IR_I64) &&
                   ((vli->a == pid && vli->b == fi_phi) || (vli->b == pid && vli->a == fi_phi))) {
            acc_phi = pid; acc_init = vp; acc_next = vl;
        }
    }
    if (iv_phi == ZEUS_IR_NONE || acc_phi == ZEUS_IR_NONE || limit_id >= fn->inst_count ||
        max_iter_id >= fn->inst_count) {
        return false;
    }
    if (fn->insts[iv_init].op != IR_CONST_I || fn->insts[iv_init].imm_u64 != 0u) {
        return false;
    }
    /* Ensure limit, max_iter, acc_init, fstate_init are invariant outside the region */
    if (outer_in_region(fn->insts[limit_id].block_id, hdr, inner_hdr, inner_body, inner_latch,
                        early_bb, norm_bb, join_bb, outer_latch) ||
        outer_in_region(fn->insts[max_iter_id].block_id, hdr, inner_hdr, inner_body, inner_latch,
                        early_bb, norm_bb, join_bb, outer_latch) ||
        outer_in_region(fn->insts[acc_init].block_id, hdr, inner_hdr, inner_body, inner_latch,
                        early_bb, norm_bb, join_bb, outer_latch)) {
        return false;
    }
    for (uint32_t k = 0u; k < n_fstate; k++) {
        if (fstate_init[k] >= fn->inst_count || fstate_next[k] >= fn->inst_count ||
            outer_in_region(fn->insts[fstate_init[k]].block_id, hdr, inner_hdr, inner_body,
                            inner_latch, early_bb, norm_bb, join_bb, outer_latch) ||
            fn->insts[fstate_next[k]].block_id != inner_body) {
            return false;
        }
    }

    /* 4. Validate every instruction in hdr, inner_hdr, inner_body, join_bb is pure & supported */
    uint32_t orig_ninst = fn->inst_count;
    uint32_t hdr_insts[32];
    uint32_t hdr_icnt = 0u;
    for (uint32_t cur = fn->blocks[hdr].first_inst; cur != hdr_last;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_PHI) { continue; }
        if (ins->op != IR_SITOFP && ins->op != IR_UITOFP &&
            ins->op != IR_FADD && ins->op != IR_FSUB && ins->op != IR_FMUL &&
            ins->op != IR_FDIV && ins->op != IR_FNEG &&
            ins->op != IR_ADD && ins->op != IR_SUB &&
            ins->op != IR_CONST_I && ins->op != IR_CONST_F) {
            return false;
        }
        if (ins->op != IR_CONST_I && ins->op != IR_CONST_F) {
            uint32_t ops[2] = { ins->a, ins->b };
            for (int oi = 0; oi < 2; oi++) {
                uint32_t opnd = ops[oi];
                if (opnd == ZEUS_IR_NONE) { continue; }
                if (opnd >= orig_ninst || opnd == acc_phi) { return false; }
                if (opnd == iv_phi) { continue; }
                bool in_prev_hdr = false;
                for (uint32_t pj = 0u; pj < hdr_icnt; pj++) {
                    if (hdr_insts[pj] == opnd) { in_prev_hdr = true; break; }
                }
                if (in_prev_hdr) { continue; }
                uint32_t obb = fn->insts[opnd].block_id;
                if (obb == ZEUS_IR_NONE ||
                    outer_in_region(obb, hdr, inner_hdr, inner_body, inner_latch,
                                    early_bb, norm_bb, join_bb, outer_latch)) {
                    return false;
                }
            }
        }
        if (hdr_icnt >= 32u) { return false; }
        hdr_insts[hdr_icnt++] = cur;
    }
    for (uint32_t cur = fn->blocks[inner_hdr].first_inst; cur != ih_br;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_PHI || cur == exit_fcmp) { continue; }
        if (ins->op == IR_CONST_F && ins->type == IR_F64) { continue; }
        if ((ins->op == IR_FADD || ins->op == IR_FSUB || ins->op == IR_FMUL || ins->op == IR_FDIV) &&
            ins->type == IR_F64) {
            continue;
        }
        return false;
    }
    for (uint32_t cur = fn->blocks[inner_body].first_inst; cur != ib_br;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (cur == iter_next_phi || cur == ic_id || ins->op == IR_CONST_I) { continue; }
        if (ins->op == IR_CONST_F && ins->type == IR_F64) { continue; }
        if ((ins->op == IR_FADD || ins->op == IR_FSUB || ins->op == IR_FMUL || ins->op == IR_FDIV) &&
            ins->type == IR_F64) {
            continue;
        }
        return false;
    }
    for (uint32_t cur = fn->blocks[join_bb].first_inst; cur != jb_br;
         cur = fn->insts[cur].next_inst) {
        if (cur != fi_phi && cur != acc_next && cur != iv_next && cur != oc_id &&
            fn->insts[cur].op != IR_CONST_I) {
            return false;
        }
    }

    /* Check outer_exit PHIs (if any) and verify zero external uses except acc_next */
    bool exit_has_phi = (fn->blocks[outer_exit].first_inst != ZEUS_IR_NONE &&
                         fn->insts[fn->blocks[outer_exit].first_inst].op == IR_PHI);
    if (!exit_has_phi) {
        if (pred_cnt[outer_exit] != 1u) { return false; }
    } else {
        for (uint32_t pc = fn->blocks[outer_exit].first_inst; pc != ZEUS_IR_NONE;
             pc = fn->insts[pc].next_inst) {
            const ZeusIrInst *ep = &fn->insts[pc];
            if (ep->op != IR_PHI) { break; }
            bool found = false;
            for (uint32_t k = 0u; k < ep->arg_count; k += 2u) {
                if (fn->arg_pool[ep->arg_start + k] == join_bb) { found = true; break; }
            }
            if (!found) { return false; }
        }
    }

    /* Track which hdr f64 values are referenced by inner_hdr/inner_body */
    uint8_t *hdr_used_in_inner = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, orig_ninst);
    for (uint32_t bi = 0u; bi < 2u; bi++) {
        uint32_t bb = (bi == 0u) ? inner_hdr : inner_body;
        for (uint32_t cur = fn->blocks[bb].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_PHI || ins->op == IR_BR || ins->op == IR_JMP ||
                ins->op == IR_CONST_I || ins->op == IR_CONST_F) { continue; }
            uint32_t ops[2] = { ins->a, ins->b };
            for (int k = 0; k < 2; k++) {
                if (ops[k] < orig_ninst && fn->insts[ops[k]].block_id == hdr) {
                    if (ops[k] == acc_phi || ops[k] == iv_phi ||
                        fn->insts[ops[k]].op == IR_PHI || fn->insts[ops[k]].type != IR_F64) {
                        return false;
                    }
                    hdr_used_in_inner[ops[k]] = 1u;
                }
            }
        }
    }

    /* Verify no non-constant instruction inside region is used outside region (except acc_next).
     * Constants defined in the region and used outside are hoisted to pre_bb so dominance holds. */
    uint32_t hoist_consts[16];
    uint32_t hoist_cnt = 0u;
    for (uint32_t b = 0u; b < orig_nbb; b++) {
        if (outer_in_region(b, hdr, inner_hdr, inner_body, inner_latch,
                            early_bb, norm_bb, join_bb, outer_latch)) {
            continue;
        }
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            uint32_t bad_id = ZEUS_IR_NONE;
            uint32_t check_ids[8];
            uint32_t nchk = 0u;
            if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                    if (pv < orig_ninst && pv != acc_next &&
                        outer_in_region(fn->insts[pv].block_id, hdr, inner_hdr, inner_body,
                                        inner_latch, early_bb, norm_bb, join_bb, outer_latch)) {
                        if (fn->insts[pv].op == IR_CONST_I || fn->insts[pv].op == IR_CONST_F) {
                            if (nchk < 8u) { check_ids[nchk++] = pv; } else { bad_id = pv; }
                        } else {
                            bad_id = pv;
                        }
                    }
                }
            } else if (ins->op == IR_CALL) {
                if (ins->sym.ptr == NULL && ins->a < orig_ninst && ins->a != acc_next &&
                    outer_in_region(fn->insts[ins->a].block_id, hdr, inner_hdr, inner_body,
                                    inner_latch, early_bb, norm_bb, join_bb, outer_latch)) {
                    bad_id = ins->a;
                }
                if (ins->call_ret_ptr < orig_ninst && ins->call_ret_ptr != acc_next &&
                    outer_in_region(fn->insts[ins->call_ret_ptr].block_id, hdr, inner_hdr, inner_body,
                                    inner_latch, early_bb, norm_bb, join_bb, outer_latch)) {
                    bad_id = ins->call_ret_ptr;
                }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t av = fn->arg_pool[ins->arg_start + k];
                    if (av < orig_ninst && av != acc_next &&
                        outer_in_region(fn->insts[av].block_id, hdr, inner_hdr, inner_body,
                                        inner_latch, early_bb, norm_bb, join_bb, outer_latch)) {
                        if (fn->insts[av].op == IR_CONST_I || fn->insts[av].op == IR_CONST_F) {
                            if (nchk < 8u) { check_ids[nchk++] = av; } else { bad_id = av; }
                        } else {
                            bad_id = av;
                        }
                    }
                }
            } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                       ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                if (ins->a < orig_ninst && ins->a != acc_next &&
                    outer_in_region(fn->insts[ins->a].block_id, hdr, inner_hdr, inner_body,
                                    inner_latch, early_bb, norm_bb, join_bb, outer_latch)) {
                    if (fn->insts[ins->a].op == IR_CONST_I || fn->insts[ins->a].op == IR_CONST_F) {
                        check_ids[nchk++] = ins->a;
                    } else {
                        bad_id = ins->a;
                    }
                }
            } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                       ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                       ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                       ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                uint32_t ops[3] = { ins->a, ins->b, ins->c };
                for (int k = 0; k < 3; k++) {
                    if (ops[k] < orig_ninst && ops[k] != acc_next &&
                        outer_in_region(fn->insts[ops[k]].block_id, hdr, inner_hdr, inner_body,
                                        inner_latch, early_bb, norm_bb, join_bb, outer_latch)) {
                        if (fn->insts[ops[k]].op == IR_CONST_I || fn->insts[ops[k]].op == IR_CONST_F) {
                            if (nchk < 8u) { check_ids[nchk++] = ops[k]; } else { bad_id = ops[k]; }
                        } else {
                            bad_id = ops[k];
                        }
                    }
                }
            }
            if (bad_id != ZEUS_IR_NONE) { return false; }
            for (uint32_t ci = 0u; ci < nchk; ci++) {
                bool dup = false;
                for (uint32_t hj = 0u; hj < hoist_cnt; hj++) {
                    if (hoist_consts[hj] == check_ids[ci]) { dup = true; break; }
                }
                if (!dup) {
                    if (hoist_cnt >= 16u) { return false; }
                    hoist_consts[hoist_cnt++] = check_ids[ci];
                }
            }
        }
    }

    /* 5. Emit 4-lane (2x V2F64) predicated vectorized outer+inner loop! */
    ZeusIrType iv_ty = (ZeusIrType)fn->insts[iv_phi].type;
    ZeusIrType acc_ty = (ZeusIrType)fn->insts[acc_phi].type;

    if (pre_is_br) {
        uint32_t guard_bb = zeus_ir_new_block(fn);
        if (fn->insts[pre_last].b == hdr) { fn->insts[pre_last].b = guard_bb; }
        else { fn->insts[pre_last].c = guard_bb; }
        for (uint32_t pc = fn->blocks[hdr].first_inst; pc != ZEUS_IR_NONE;
             pc = fn->insts[pc].next_inst) {
            ZeusIrInst *hp = &fn->insts[pc];
            if (hp->op != IR_PHI) { break; }
            for (uint32_t k = 0u; k < hp->arg_count; k += 2u) {
                if (fn->arg_pool[hp->arg_start + k] == pre_bb) {
                    fn->arg_pool[hp->arg_start + k] = guard_bb;
                }
            }
        }
        pre_bb = guard_bb;
    } else {
        zeus_ir_unlink_inst(fn, pre_last);
    }
    /* Move any externally-used region constants into pre_bb so they dominate v_exit & outer_exit */
    for (uint32_t hj = 0u; hj < hoist_cnt; hj++) {
        uint32_t cid = hoist_consts[hj];
        zeus_ir_unlink_inst(fn, cid);
        zeus_ir_append_inst(fn, pre_bb, cid);
    }

    uint32_t v_pre = zeus_ir_new_block(fn);
    uint32_t v_outer = zeus_ir_new_block(fn);
    uint32_t v_inner = zeus_ir_new_block(fn);
    uint32_t v_ibody = zeus_ir_new_block(fn);
    uint32_t v_idone = zeus_ir_new_block(fn);
    uint32_t v_exit = zeus_ir_new_block(fn);

    /* Guard: limit >= 4 && max_iter > 0 */
    uint32_t c_4 = vec_emit_const_i(fn, pre_bb, iv_ty, 4u);
    uint32_t g_lim = vec_emit_icmp(fn, pre_bb, iv_signed ? IR_CMP_SGE : IR_CMP_UGE, limit_id, c_4);
    uint32_t c_0i = vec_emit_const_i(fn, pre_bb, IR_I32, 0u);
    uint32_t g_mi = vec_emit_icmp(fn, pre_bb, iter_signed ? IR_CMP_SGT : IR_CMP_UGT, max_iter_id, c_0i);
    uint32_t guard = vec_emit_bin(fn, pre_bb, IR_AND, IR_I32, g_lim, g_mi);
    {
        ZeusIrInst *pbr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
        pbr->a = guard;
        pbr->b = v_pre;
        pbr->c = hdr;
        zeus_ir_append_inst(fn, pre_bb, pbr->id);
    }

    /* v_pre: vec_end = limit & ~3, shared vector constants & initial fstate splats */
    uint64_t mask4 = (iv_ty == IR_I32) ? (uint64_t)(uint32_t)(~3u) : ~UINT64_C(3);
    uint32_t c_mask4 = vec_emit_const_i(fn, v_pre, iv_ty, mask4);
    uint32_t vec_end = vec_emit_bin(fn, v_pre, IR_AND, iv_ty, limit_id, c_mask4);
    uint32_t c_iv0 = vec_emit_const_i(fn, v_pre, iv_ty, 0u);
    uint32_t c_zero64 = vec_emit_const_i(fn, v_pre, IR_I64, 0u);
    uint32_t c_all1_64 = vec_emit_const_i(fn, v_pre, IR_I64, UINT64_MAX);
    uint32_t v_zero_i = vec_emit_un(fn, v_pre, IR_VSPLAT, IR_V2I64, c_zero64);
    uint32_t v_all1 = vec_emit_un(fn, v_pre, IR_VSPLAT, IR_V2I64, c_all1_64);
    uint32_t c_iter0 = vec_emit_const_i(fn, v_pre, IR_I32, 0u);

    uint32_t *splat_map = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
    for (uint32_t i = 0u; i < orig_ninst; i++) { splat_map[i] = ZEUS_IR_NONE; }
    uint32_t vf_init[4];
    for (uint32_t k = 0u; k < n_fstate; k++) {
        uint32_t fi = fstate_init[k];
        if (splat_map[fi] == ZEUS_IR_NONE) {
            splat_map[fi] = vec_emit_un(fn, v_pre, IR_VSPLAT, IR_V2F64, fi);
        }
        vf_init[k] = splat_map[fi];
    }

    /* v_outer: PHIs + clone hdr prologue for 4 lanes & pack into (lo, hi) V2F64 pairs */
    uint32_t v_iv = vec_emit_phi2(fn, v_outer, iv_ty, v_pre, c_iv0, v_idone, c_iv0);
    uint32_t v_acc = vec_emit_phi2(fn, v_outer, acc_ty, v_pre, acc_init, v_idone, acc_init);

    uint32_t lane_iv[4];
    lane_iv[0] = v_iv;
    for (uint32_t ln = 1u; ln < 4u; ln++) {
        uint32_t cl = vec_emit_const_i(fn, v_outer, iv_ty, ln);
        lane_iv[ln] = vec_emit_bin(fn, v_outer, IR_ADD, iv_ty, v_iv, cl);
    }

    uint32_t *vmap_lo = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
    uint32_t *vmap_hi = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
    for (uint32_t i = 0u; i < orig_ninst; i++) {
        vmap_lo[i] = ZEUS_IR_NONE;
        vmap_hi[i] = ZEUS_IR_NONE;
    }

    uint32_t lane_val[4][32];
    for (uint32_t ln = 0u; ln < 4u; ln++) {
        for (uint32_t hi = 0u; hi < hdr_icnt; hi++) {
            uint32_t sid = hdr_insts[hi];
            const ZeusIrInst *sins = &fn->insts[sid];
            ZeusIrOp sop = (ZeusIrOp)sins->op;
            ZeusIrType sty = (ZeusIrType)sins->type;
            uint32_t sa = sins->a, sb = sins->b;
            uint64_t simm_u = sins->imm_u64;
            double simm_f = sins->imm_f64;
            ZeusIrInst *ni = zeus_ir_alloc_inst(fn, sop, sty);
            uint32_t nid = ni->id;
            ni->imm_u64 = simm_u;
            ni->imm_f64 = simm_f;
            if (sop != IR_CONST_I && sop != IR_CONST_F) {
                uint32_t ma = sa;
                if (sa == iv_phi) { ma = lane_iv[ln]; }
                else {
                    for (uint32_t pj = 0u; pj < hi; pj++) {
                        if (hdr_insts[pj] == sa) { ma = lane_val[ln][pj]; break; }
                    }
                }
                ni->a = ma;
                if (sb != ZEUS_IR_NONE) {
                    uint32_t mb = sb;
                    if (sb == iv_phi) { mb = lane_iv[ln]; }
                    else {
                        for (uint32_t pj = 0u; pj < hi; pj++) {
                            if (hdr_insts[pj] == sb) { mb = lane_val[ln][pj]; break; }
                        }
                    }
                    ni->b = mb;
                }
            }
            zeus_ir_append_inst(fn, v_outer, nid);
            lane_val[ln][hi] = nid;
        }
    }
    for (uint32_t hi = 0u; hi < hdr_icnt; hi++) {
        uint32_t sid = hdr_insts[hi];
        if (hdr_used_in_inner[sid] != 0u) {
            vmap_lo[sid] = vec_emit_bin(fn, v_outer, IR_VPACK, IR_V2F64,
                                        lane_val[0][hi], lane_val[1][hi]);
            vmap_hi[sid] = vec_emit_bin(fn, v_outer, IR_VPACK, IR_V2F64,
                                        lane_val[2][hi], lane_val[3][hi]);
        }
    }
    {
        ZeusIrInst *oj = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
        oj->a = v_inner;
        zeus_ir_append_inst(fn, v_outer, oj->id);
    }

    /* v_inner: state PHIs (lo+hi), mask PHIs, iter_count PHIs, scalar iter PHI */
    uint32_t vs_lo[4], vs_hi[4];
    for (uint32_t k = 0u; k < n_fstate; k++) {
        vs_lo[k] = vec_emit_phi2(fn, v_inner, IR_V2F64, v_outer, vf_init[k], v_ibody, vf_init[k]);
        vs_hi[k] = vec_emit_phi2(fn, v_inner, IR_V2F64, v_outer, vf_init[k], v_ibody, vf_init[k]);
        vmap_lo[fstate_phi[k]] = vs_lo[k];
        vmap_hi[fstate_phi[k]] = vs_hi[k];
    }
    uint32_t vm_lo = vec_emit_phi2(fn, v_inner, IR_V2I64, v_outer, v_all1, v_ibody, v_all1);
    uint32_t vm_hi = vec_emit_phi2(fn, v_inner, IR_V2I64, v_outer, v_all1, v_ibody, v_all1);
    uint32_t vic_lo = vec_emit_phi2(fn, v_inner, IR_V2I64, v_outer, v_zero_i, v_ibody, v_zero_i);
    uint32_t vic_hi = vec_emit_phi2(fn, v_inner, IR_V2I64, v_outer, v_zero_i, v_ibody, v_zero_i);
    uint32_t v_iter = vec_emit_phi2(fn, v_inner, IR_I32, v_outer, c_iter0, v_ibody, c_iter0);

    /* Evaluate inner_hdr early-exit comparison for lo & hi halves */
    uint32_t fc_a = fn->insts[exit_fcmp].a;
    uint32_t fc_b = fn->insts[exit_fcmp].b;
    uint8_t fc_cmp = fn->insts[exit_fcmp].cmp;

    uint32_t vfa_lo = outer_emit_f64_vec(fn, v_inner, v_pre, orig_ninst, fc_a, splat_map, vmap_lo,
                                         hdr, inner_hdr, inner_body);
    uint32_t vfb_lo = outer_emit_f64_vec(fn, v_inner, v_pre, orig_ninst, fc_b, splat_map, vmap_lo,
                                         hdr, inner_hdr, inner_body);
    ZeusIrInst *vc_lo = zeus_ir_alloc_inst(fn, IR_VCMP, IR_V2I64);
    vc_lo->cmp = fc_cmp; vc_lo->a = vfa_lo; vc_lo->b = vfb_lo;
    uint32_t vc_lo_id = vc_lo->id;
    zeus_ir_append_inst(fn, v_inner, vc_lo_id);

    uint32_t vfa_hi = outer_emit_f64_vec(fn, v_inner, v_pre, orig_ninst, fc_a, splat_map, vmap_hi,
                                         hdr, inner_hdr, inner_body);
    uint32_t vfb_hi = outer_emit_f64_vec(fn, v_inner, v_pre, orig_ninst, fc_b, splat_map, vmap_hi,
                                         hdr, inner_hdr, inner_body);
    ZeusIrInst *vc_hi = zeus_ir_alloc_inst(fn, IR_VCMP, IR_V2I64);
    vc_hi->cmp = fc_cmp; vc_hi->a = vfa_hi; vc_hi->b = vfb_hi;
    uint32_t vc_hi_id = vc_hi->id;
    zeus_ir_append_inst(fn, v_inner, vc_hi_id);

    uint32_t vm_lo_next = ZEUS_IR_NONE, vm_hi_next = ZEUS_IR_NONE;
    if (exit_on_true) {
        ZeusIrInst *s0 = zeus_ir_alloc_inst(fn, IR_VSELECT, IR_V2I64);
        s0->a = vc_lo_id; s0->b = v_zero_i; s0->c = vm_lo;
        vm_lo_next = s0->id;
        zeus_ir_append_inst(fn, v_inner, vm_lo_next);
        ZeusIrInst *s1 = zeus_ir_alloc_inst(fn, IR_VSELECT, IR_V2I64);
        s1->a = vc_hi_id; s1->b = v_zero_i; s1->c = vm_hi;
        vm_hi_next = s1->id;
        zeus_ir_append_inst(fn, v_inner, vm_hi_next);
    } else {
        vm_lo_next = vec_emit_bin(fn, v_inner, IR_VAND, IR_V2I64, vm_lo, vc_lo_id);
        vm_hi_next = vec_emit_bin(fn, v_inner, IR_VAND, IR_V2I64, vm_hi, vc_hi_id);
    }
    uint32_t vic_lo_next = vec_emit_bin(fn, v_inner, IR_VSUB, IR_V2I64, vic_lo, vm_lo_next);
    uint32_t vic_hi_next = vec_emit_bin(fn, v_inner, IR_VSUB, IR_V2I64, vic_hi, vm_hi_next);
    uint32_t v_any = vec_emit_bin(fn, v_inner, IR_VOR, IR_V2I64, vm_lo_next, vm_hi_next);
    uint32_t any_mask = vec_emit_un(fn, v_inner, IR_VMOVMASK, IR_I32, v_any);
    {
        ZeusIrInst *ibr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
        ibr->a = any_mask;
        ibr->b = v_ibody;
        ibr->c = v_idone;
        zeus_ir_append_inst(fn, v_inner, ibr->id);
    }

    /* v_ibody: update FP states in reverse order so expressions that still read earlier
     * fstate_phi[0] (e.g. zi = 2*zr*zi + cy) finish BEFORE fstate_phi[0]'s next value
     * (e.g. zr = zr2 - zi2 + cx) is defined — enabling 100% PHI coalescing! */
    uint32_t vs_lo_next[4], vs_hi_next[4];
    for (uint32_t k = n_fstate; k-- > 0u;) {
        vs_lo_next[k] = outer_emit_f64_vec(fn, v_ibody, v_pre, orig_ninst, fstate_next[k],
                                           splat_map, vmap_lo, hdr, inner_hdr, inner_body);
        vs_hi_next[k] = outer_emit_f64_vec(fn, v_ibody, v_pre, orig_ninst, fstate_next[k],
                                           splat_map, vmap_hi, hdr, inner_hdr, inner_body);
    }
    for (uint32_t k = 0u; k < n_fstate; k++) {
        fn->arg_pool[fn->insts[vs_lo[k]].arg_start + 3u] = vs_lo_next[k];
        fn->arg_pool[fn->insts[vs_hi[k]].arg_start + 3u] = vs_hi_next[k];
    }
    fn->arg_pool[fn->insts[vm_lo].arg_start + 3u] = vm_lo_next;
    fn->arg_pool[fn->insts[vm_hi].arg_start + 3u] = vm_hi_next;
    fn->arg_pool[fn->insts[vic_lo].arg_start + 3u] = vic_lo_next;
    fn->arg_pool[fn->insts[vic_hi].arg_start + 3u] = vic_hi_next;

    uint32_t c_1i = vec_emit_const_i(fn, v_ibody, IR_I32, 1u);
    uint32_t v_iter_next = vec_emit_bin(fn, v_ibody, IR_ADD, IR_I32, v_iter, c_1i);
    fn->arg_pool[fn->insts[v_iter].arg_start + 3u] = v_iter_next;
    uint32_t iter_cont = vec_emit_icmp(fn, v_ibody, iter_signed ? IR_CMP_SLT : IR_CMP_ULT,
                                       v_iter_next, max_iter_id);
    {
        ZeusIrInst *bbr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
        bbr->a = iter_cont;
        bbr->b = v_inner;
        bbr->c = v_idone;
        zeus_ir_append_inst(fn, v_ibody, bbr->id);
    }

    /* Finish v_pre jump now that all splats have been emitted into v_pre */
    {
        ZeusIrInst *pj = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
        pj->a = v_outer;
        zeus_ir_append_inst(fn, v_pre, pj->id);
    }

    /* v_idone: sum 4 lane iteration counts into v_acc, step v_iv += 4, loop while < vec_end */
    uint32_t vic_sum = vec_emit_bin(fn, v_idone, IR_VADD, IR_V2I64, vic_lo_next, vic_hi_next);
    uint32_t sum64 = vec_emit_un(fn, v_idone, IR_VREDUCE_ADD, IR_I64, vic_sum);
    uint32_t sum_acc = (acc_ty == IR_I32) ? vec_emit_un(fn, v_idone, IR_TRUNC, IR_I32, sum64) : sum64;
    uint32_t v_acc_next = vec_emit_bin(fn, v_idone, IR_ADD, acc_ty, v_acc, sum_acc);
    uint32_t c_step4 = vec_emit_const_i(fn, v_idone, iv_ty, 4u);
    uint32_t v_iv_next = vec_emit_bin(fn, v_idone, IR_ADD, iv_ty, v_iv, c_step4);
    fn->arg_pool[fn->insts[v_acc].arg_start + 3u] = v_acc_next;
    fn->arg_pool[fn->insts[v_iv].arg_start + 3u] = v_iv_next;
    uint32_t o_cont = vec_emit_icmp(fn, v_idone, iv_signed ? IR_CMP_SLT : IR_CMP_ULT,
                                    v_iv_next, vec_end);
    {
        ZeusIrInst *dbr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
        dbr->a = o_cont;
        dbr->b = v_outer;
        dbr->c = v_exit;
        zeus_ir_append_inst(fn, v_idone, dbr->id);
    }

    /* v_exit: branch to scalar tail hdr if vec_end < limit, else outer_exit */
    uint32_t has_rem = vec_emit_icmp(fn, v_exit, iv_signed ? IR_CMP_SLT : IR_CMP_ULT,
                                     vec_end, limit_id);
    {
        ZeusIrInst *ebr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
        ebr->a = has_rem;
        ebr->b = hdr;
        ebr->c = outer_exit;
        zeus_ir_append_inst(fn, v_exit, ebr->id);
    }

    /* Update hdr PHIs (3rd edge from v_exit) */
    {
        uint32_t oas = fn->insts[iv_phi].arg_start;
        uint32_t nas = zeus_ir_alloc_arg_pool(fn, 6u);
        for (uint32_t k = 0u; k < 4u; k++) { fn->arg_pool[nas + k] = fn->arg_pool[oas + k]; }
        fn->arg_pool[nas + 4u] = v_exit;
        fn->arg_pool[nas + 5u] = vec_end;
        fn->insts[iv_phi].arg_start = nas;
        fn->insts[iv_phi].arg_count = 6u;
    }
    {
        uint32_t oas = fn->insts[acc_phi].arg_start;
        uint32_t nas = zeus_ir_alloc_arg_pool(fn, 6u);
        for (uint32_t k = 0u; k < 4u; k++) { fn->arg_pool[nas + k] = fn->arg_pool[oas + k]; }
        fn->arg_pool[nas + 4u] = v_exit;
        fn->arg_pool[nas + 5u] = v_acc_next;
        fn->insts[acc_phi].arg_start = nas;
        fn->insts[acc_phi].arg_count = 6u;
    }

    /* Update outer_exit PHIs or create final_acc PHI and rewrite external uses of acc_next */
    if (exit_has_phi) {
        for (uint32_t pc = fn->blocks[outer_exit].first_inst; pc != ZEUS_IR_NONE;
             pc = fn->insts[pc].next_inst) {
            if (fn->insts[pc].op != IR_PHI) { break; }
            uint32_t oas = fn->insts[pc].arg_start;
            uint32_t oac = fn->insts[pc].arg_count;
            uint32_t jval = ZEUS_IR_NONE;
            for (uint32_t k = 0u; k < oac; k += 2u) {
                if (fn->arg_pool[oas + k] == join_bb) {
                    jval = fn->arg_pool[oas + k + 1u]; break;
                }
            }
            uint32_t nval = (jval == acc_next) ? v_acc_next : jval;
            uint32_t nas = zeus_ir_alloc_arg_pool(fn, oac + 2u);
            for (uint32_t k = 0u; k < oac; k++) { fn->arg_pool[nas + k] = fn->arg_pool[oas + k]; }
            fn->arg_pool[nas + oac + 0u] = v_exit;
            fn->arg_pool[nas + oac + 1u] = nval;
            fn->insts[pc].arg_start = nas;
            fn->insts[pc].arg_count = oac + 2u;
        }
    } else {
        uint32_t final_acc = vec_emit_phi2(fn, outer_exit, acc_ty,
                                           join_bb, acc_next, v_exit, v_acc_next);
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            if (outer_in_region(b, hdr, inner_hdr, inner_body, inner_latch,
                                early_bb, norm_bb, join_bb, outer_latch) ||
                b == v_pre || b == v_outer || b == v_inner || b == v_ibody ||
                b == v_idone || b == v_exit) {
                continue;
            }
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (cur == final_acc) { continue; }
                ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op == IR_PHI) {
                    for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                        if (fn->arg_pool[ins->arg_start + k + 1u] == acc_next) {
                            fn->arg_pool[ins->arg_start + k + 1u] = final_acc;
                        }
                    }
                } else if (ins->op == IR_CALL) {
                    if (ins->sym.ptr == NULL && ins->a == acc_next) { ins->a = final_acc; }
                    if (ins->call_ret_ptr == acc_next) { ins->call_ret_ptr = final_acc; }
                    for (uint32_t k = 0u; k < ins->arg_count; k++) {
                        if (fn->arg_pool[ins->arg_start + k] == acc_next) {
                            fn->arg_pool[ins->arg_start + k] = final_acc;
                        }
                    }
                } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                           ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                    if (ins->a == acc_next) { ins->a = final_acc; }
                } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                           ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                           ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                           ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                    if (ins->a == acc_next) { ins->a = final_acc; }
                    if (ins->b == acc_next) { ins->b = final_acc; }
                    if (ins->c == acc_next) { ins->c = final_acc; }
                }
            }
        }
    }
    return true;
}

bool zeus_opt_pass_auto_vectorize(ZeusIrFunc *fn, const ZeusTarget *target,
                                  uint32_t target_features, ZeusArena *ar) {
    if (fn == NULL || !fn->is_defined || fn->block_count < 3u || fn->has_indirect_br) {
        return false;
    }
    bool changed = false;
    uint32_t orig_nbb = fn->block_count;
    ZeusIrType ptr_int_ty = (target != NULL && target->ptr_size == 4u) ? IR_I32 : IR_I64;

    /* Count predecessors of every original block to validate preheader & exit shapes */
    uint32_t *pred_cnt = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_nbb);
    pred_cnt[0] = 1u;
    for (uint32_t b = 0u; b < orig_nbb; b++) {
        uint32_t tl = fn->blocks[b].last_inst;
        if (tl == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *ti = &fn->insts[tl];
        if (ti->op == IR_JMP && ti->a < orig_nbb) { pred_cnt[ti->a]++; }
        else if (ti->op == IR_BR) {
            if (ti->b < orig_nbb) { pred_cnt[ti->b]++; }
            if (ti->c < orig_nbb) { pred_cnt[ti->c]++; }
        } else if (ti->op == IR_SWITCH) {
            if (ti->b < orig_nbb) { pred_cnt[ti->b]++; }
            for (uint32_t k = 0u; k < ti->arg_count; k++) {
                uint32_t tb = fn->arg_pool[ti->arg_start + k];
                if (tb < orig_nbb) { pred_cnt[tb]++; }
            }
        }
    }

    ZeusOptAliasInfo vec_aa;
    bool vec_aa_built = false;

    for (uint32_t hdr = 1u; hdr < orig_nbb; hdr++) {
        if (vec_try_widening_i32_to_i64(fn, hdr, orig_nbb, pred_cnt, ptr_int_ty, ar)) {
            changed = true;
            continue;
        }
        if (vec_try_predicated_outer_f64_loop(fn, hdr, orig_nbb, pred_cnt, ar)) {
            changed = true;
            continue;
        }
        /* 1. Validate canonical rotated loop header with 1 (iv) or 2 (iv + i32 acc) PHIs */
        uint32_t phis[3];
        uint32_t nphi = 0u;
        for (uint32_t cur = fn->blocks[hdr].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (fn->insts[cur].op != IR_PHI) { break; }
            if (nphi < 3u) { phis[nphi] = cur; }
            nphi++;
        }
        if (nphi == 0u || nphi > 2u || pred_cnt[hdr] != 2u) { continue; }

        uint32_t br_id = fn->blocks[hdr].last_inst;
        if (br_id == ZEUS_IR_NONE || fn->insts[br_id].op != IR_BR) { continue; }
        uint32_t cond_id = fn->insts[br_id].a;
        uint32_t br_t = fn->insts[br_id].b;
        uint32_t br_f = fn->insts[br_id].c;
        if (cond_id >= fn->inst_count || fn->insts[cond_id].op != IR_ICMP) { continue; }
        if (fn->insts[cond_id].block_id != hdr) { continue; }

        /* Identify preheader and latch (either self-loop latch_bb == hdr OR pure jmp hdr latch) */
        if (fn->insts[phis[0]].arg_count != 4u) { continue; }
        uint32_t p0 = fn->arg_pool[fn->insts[phis[0]].arg_start + 0u];
        uint32_t p1 = fn->arg_pool[fn->insts[phis[0]].arg_start + 2u];
        uint32_t pre_bb = ZEUS_IR_NONE, latch_bb = ZEUS_IR_NONE, exit_bb = ZEUS_IR_NONE;
        if (br_t == p1 && br_f != p0 && br_f != p1 && br_f != hdr) {
            pre_bb = p0; latch_bb = p1; exit_bb = br_f;
        } else if (br_t == p0 && br_f != p0 && br_f != p1 && br_f != hdr) {
            pre_bb = p1; latch_bb = p0; exit_bb = br_f;
        } else {
            continue;
        }
        if (pre_bb >= orig_nbb || latch_bb >= orig_nbb || exit_bb >= orig_nbb) { continue; }
        if (pre_bb == hdr || pre_bb == latch_bb) { continue; }

        /* Preheader must end with unconditional jmp hdr OR a 2-way br with one edge == hdr;
         * if separate latch, must be pure jmp hdr. */
        uint32_t pre_last = fn->blocks[pre_bb].last_inst;
        bool pre_is_br = false;
        if (pre_last == ZEUS_IR_NONE) { continue; }
        if (fn->insts[pre_last].op == IR_JMP) {
            if (fn->insts[pre_last].a != hdr) { continue; }
        } else if (fn->insts[pre_last].op == IR_BR) {
            bool tb = (fn->insts[pre_last].b == hdr);
            bool fb = (fn->insts[pre_last].c == hdr);
            if (tb == fb) { continue; }
            pre_is_br = true;
        } else {
            continue;
        }
        if (latch_bb != hdr) {
            uint32_t lfirst = fn->blocks[latch_bb].first_inst;
            uint32_t llast = fn->blocks[latch_bb].last_inst;
            if (lfirst == ZEUS_IR_NONE || lfirst != llast ||
                fn->insts[lfirst].op != IR_JMP || fn->insts[lfirst].a != hdr) {
                continue;
            }
        }

        /* 2. Match induction variable PHI (iv_next = iv + 1; icmp slt/ult iv_next, limit) */
        typedef enum VecRedKind {
            VRED_NONE = 0,
            VRED_ADD,
            VRED_AND,
            VRED_OR,
            VRED_XOR,
            VRED_SMIN,
            VRED_SMAX,
            VRED_UMIN,
            VRED_UMAX
        } VecRedKind;
        VecRedKind red_kind = VRED_NONE;
        uint32_t red_expr = ZEUS_IR_NONE;
        uint32_t iv_phi = ZEUS_IR_NONE, iv_init = ZEUS_IR_NONE;
        uint32_t acc_phi = ZEUS_IR_NONE, acc_init = ZEUS_IR_NONE, acc_next = ZEUS_IR_NONE;
        uint32_t limit_id = ZEUS_IR_NONE;
        bool is_signed_cmp = false;

        for (uint32_t pi = 0u; pi < nphi; pi++) {
            uint32_t pid = phis[pi];
            const ZeusIrInst *phi = &fn->insts[pid];
            if (phi->arg_count != 4u) { continue; }
            uint32_t v_pre = ZEUS_IR_NONE, v_lat = ZEUS_IR_NONE;
            for (uint32_t k = 0u; k < 4u; k += 2u) {
                uint32_t pb = fn->arg_pool[phi->arg_start + k];
                uint32_t pv = fn->arg_pool[phi->arg_start + k + 1u];
                if (pb == pre_bb) { v_pre = pv; }
                else if (pb == latch_bb) { v_lat = pv; }
            }
            if (v_pre == ZEUS_IR_NONE || v_lat == ZEUS_IR_NONE) { continue; }
            if ((phi->type == IR_I32 || phi->type == IR_I64) &&
                v_lat < fn->inst_count && fn->insts[v_lat].op == IR_ADD &&
                fn->insts[v_lat].block_id == hdr &&
                ((fn->insts[v_lat].a == pid && fn->insts[v_lat].b < fn->inst_count &&
                  fn->insts[fn->insts[v_lat].b].op == IR_CONST_I &&
                  fn->insts[fn->insts[v_lat].b].imm_u64 == 1u) ||
                 (fn->insts[v_lat].b == pid && fn->insts[v_lat].a < fn->inst_count &&
                  fn->insts[fn->insts[v_lat].a].op == IR_CONST_I &&
                  fn->insts[fn->insts[v_lat].a].imm_u64 == 1u))) {
                const ZeusIrInst *ci = &fn->insts[cond_id];
                if (ci->a == v_lat && (ci->cmp == IR_CMP_SLT || ci->cmp == IR_CMP_ULT)) {
                    iv_phi = pid; iv_init = v_pre;
                    limit_id = ci->b; is_signed_cmp = (ci->cmp == IR_CMP_SLT);
                } else if (ci->b == v_lat && (ci->cmp == IR_CMP_SGT || ci->cmp == IR_CMP_UGT)) {
                    iv_phi = pid; iv_init = v_pre;
                    limit_id = ci->a; is_signed_cmp = (ci->cmp == IR_CMP_SGT);
                }
            }
        }
        if (iv_phi == ZEUS_IR_NONE || limit_id >= fn->inst_count ||
            fn->insts[limit_id].block_id == hdr || fn->insts[iv_init].block_id == hdr) {
            continue;
        }
        /* Require iv_init to be const 0 (covers canonical C loops cleanly with 0 overflow risk) */
        if (fn->insts[iv_init].op != IR_CONST_I || fn->insts[iv_init].imm_u64 != 0u) {
            continue;
        }

        if (nphi == 2u) {
            acc_phi = (phis[0] == iv_phi) ? phis[1] : phis[0];
            const ZeusIrInst *aphi = &fn->insts[acc_phi];
            ZeusIrType aty = (ZeusIrType)aphi->type;
            if ((aty != IR_I32 && aty != IR_F32 && aty != IR_F64) || aphi->arg_count != 4u) {
                continue;
            }
            for (uint32_t k = 0u; k < 4u; k += 2u) {
                uint32_t pb = fn->arg_pool[aphi->arg_start + k];
                uint32_t pv = fn->arg_pool[aphi->arg_start + k + 1u];
                if (pb == pre_bb) { acc_init = pv; }
                else if (pb == latch_bb) { acc_next = pv; }
            }
            if (acc_init == ZEUS_IR_NONE || acc_next == ZEUS_IR_NONE ||
                fn->insts[acc_init].block_id == hdr ||
                fn->insts[acc_next].block_id != hdr) {
                continue;
            }
            const ZeusIrInst *an = &fn->insts[acc_next];
            if (aty == IR_F32 || aty == IR_F64) {
                if (an->op == IR_FADD && (an->a == acc_phi || an->b == acc_phi)) {
                    red_kind = VRED_ADD;
                    red_expr = (an->a == acc_phi) ? an->b : an->a;
                }
            } else { /* IR_I32 */
                if ((an->op == IR_ADD || an->op == IR_AND || an->op == IR_OR || an->op == IR_XOR) &&
                    (an->a == acc_phi || an->b == acc_phi)) {
                    red_kind = (an->op == IR_ADD) ? VRED_ADD
                             : (an->op == IR_AND) ? VRED_AND
                             : (an->op == IR_OR)  ? VRED_OR : VRED_XOR;
                    red_expr = (an->a == acc_phi) ? an->b : an->a;
                } else if (an->op == IR_SELECT && an->a < fn->inst_count &&
                           fn->insts[an->a].block_id == hdr &&
                           fn->insts[an->a].op == IR_ICMP &&
                           ((an->b == acc_phi && an->c != acc_phi) ||
                            (an->c == acc_phi && an->b != acc_phi))) {
                    const ZeusIrInst *ci = &fn->insts[an->a];
                    uint32_t expr = (an->b == acc_phi) ? an->c : an->b;
                    bool pick_expr_on_true = (an->b == expr);
                    bool cmp_expr_lhs = (ci->a == expr && ci->b == acc_phi);
                    bool cmp_acc_lhs = (ci->a == acc_phi && ci->b == expr);
                    if (cmp_expr_lhs || cmp_acc_lhs) {
                        /* Normalize: want_lt_picks_expr = true iff expr < acc picks expr (min) */
                        bool flip = (!pick_expr_on_true) ^ cmp_acc_lhs;
                        ZeusIrCmp cc = (ZeusIrCmp)ci->cmp;
                        if (cc == IR_CMP_SLT || cc == IR_CMP_SLE) {
                            red_kind = flip ? VRED_SMAX : VRED_SMIN;
                            red_expr = expr;
                        } else if (cc == IR_CMP_SGT || cc == IR_CMP_SGE) {
                            red_kind = flip ? VRED_SMIN : VRED_SMAX;
                            red_expr = expr;
                        } else if (cc == IR_CMP_ULT || cc == IR_CMP_ULE) {
                            red_kind = flip ? VRED_UMAX : VRED_UMIN;
                            red_expr = expr;
                        } else if (cc == IR_CMP_UGT || cc == IR_CMP_UGE) {
                            red_kind = flip ? VRED_UMIN : VRED_UMAX;
                            red_expr = expr;
                        }
                    }
                }
            }
            if (red_kind == VRED_NONE || red_expr == ZEUS_IR_NONE) {
                continue;
            }
            /* Reduction exit block: either single-pred without PHIs, OR every PHI in exit_bb
             * has a valid incoming pair from hdr (which we extend with vec_exit_bb). */
            bool exit_has_phi = (fn->blocks[exit_bb].first_inst != ZEUS_IR_NONE &&
                                 fn->insts[fn->blocks[exit_bb].first_inst].op == IR_PHI);
            if (!exit_has_phi) {
                if (pred_cnt[exit_bb] != 1u) { continue; }
            } else {
                bool phis_ok = true;
                for (uint32_t pc = fn->blocks[exit_bb].first_inst; pc != ZEUS_IR_NONE;
                     pc = fn->insts[pc].next_inst) {
                    const ZeusIrInst *ep = &fn->insts[pc];
                    if (ep->op != IR_PHI) { break; }
                    bool found_hdr = false;
                    for (uint32_t k = 0u; k < ep->arg_count; k += 2u) {
                        if (fn->arg_pool[ep->arg_start + k] == hdr) { found_hdr = true; break; }
                    }
                    if (!found_hdr) { phis_ok = false; break; }
                }
                if (!phis_ok) { continue; }
            }
        } else {
            /* Store loop: if exit_bb has PHIs, verify every PHI has an incoming pair from hdr */
            for (uint32_t pc = fn->blocks[exit_bb].first_inst; pc != ZEUS_IR_NONE;
                 pc = fn->insts[pc].next_inst) {
                const ZeusIrInst *ep = &fn->insts[pc];
                if (ep->op != IR_PHI) { break; }
                bool found_hdr = false;
                for (uint32_t k = 0u; k < ep->arg_count; k += 2u) {
                    if (fn->arg_pool[ep->arg_start + k] == hdr) { found_hdr = true; break; }
                }
                if (!found_hdr) {
                    iv_phi = ZEUS_IR_NONE;
                    break;
                }
            }
            if (iv_phi == ZEUS_IR_NONE) { continue; }
        }

        /* 3. Inspect body instructions: collect unit-stride loads, 1..4 stores (if !acc_phi),
         *    verify zero forbidden ops and zero external uses (except acc_next). */
        uint32_t orig_ninst = fn->inst_count;
        uint8_t *is_unit_load = ZEUS_ARENA_NEW_ARRAY(ar, uint8_t, orig_ninst);
        uint32_t *load_base = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
        uint32_t base_ids[16];
        uint32_t base_cnt = 0u;
        ZeusIrType elem_ty = IR_VOID;
        uint32_t elem_bytes = 0u;
        uint32_t store_ids[4] = {ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE};
        uint32_t dst_bases[4] = {ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE};
        uint32_t store_cnt = 0u;
        uint32_t load_cnt = 0u;
        uint32_t acc_phi_uses = 0u;
        bool body_ok = true;

        for (uint32_t cur = fn->blocks[hdr].first_inst; cur != ZEUS_IR_NONE && body_ok;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_PHI || cur == br_id) { continue; }
            if (op == IR_CALL || zeus_ir_op_is_atomic(op) || op == IR_ALLOCA || op == IR_DYN_ALLOCA || op == IR_VA_START || op == IR_VA_ARG ||
                op == IR_SDIV || op == IR_UDIV || op == IR_SREM || op == IR_UREM ||
                op == IR_VSTORE || op == IR_VLOAD || ins->is_volatile) {
                body_ok = false; break;
            }
            if (acc_phi != ZEUS_IR_NONE && (ins->a == acc_phi || ins->b == acc_phi || ins->c == acc_phi)) {
                acc_phi_uses++;
            }
            if (op == IR_LOAD) {
                ZeusIrType lty = (ZeusIrType)ins->type;
                uint32_t eb = (lty == IR_I8) ? 1u
                            : (lty == IR_I16) ? 2u
                            : ((lty == IR_I32 || lty == IR_F32) ? 4u : (lty == IR_F64 ? 8u : 0u));
                if (eb == 0u || (elem_ty != IR_VOID && elem_ty != lty)) {
                    body_ok = false; break;
                }
                uint32_t lb = ZEUS_IR_NONE;
                if (!vec_match_unit_stride_addr(fn, ins->a, hdr, iv_phi, eb, ptr_int_ty, &lb)) {
                    body_ok = false; break;
                }
                elem_ty = lty;
                elem_bytes = eb;
                is_unit_load[cur] = 1u;
                load_base[cur] = lb;
                load_cnt++;
                bool seen = false;
                for (uint32_t bi = 0u; bi < base_cnt; bi++) {
                    if (base_ids[bi] == lb) { seen = true; break; }
                }
                if (!seen) {
                    if (base_cnt >= 16u) { body_ok = false; break; }
                    base_ids[base_cnt++] = lb;
                }
            } else if (op == IR_STORE) {
                if (acc_phi != ZEUS_IR_NONE || store_cnt >= 4u) {
                    body_ok = false; break;
                }
                ZeusIrType sty = (ins->b < orig_ninst) ? (ZeusIrType)fn->insts[ins->b].type : IR_VOID;
                uint32_t eb = (sty == IR_I8) ? 1u
                            : (sty == IR_I16) ? 2u
                            : ((sty == IR_I32 || sty == IR_F32) ? 4u : (sty == IR_F64 ? 8u : 0u));
                if (eb == 0u || (elem_ty != IR_VOID && elem_ty != sty)) {
                    body_ok = false; break;
                }
                uint32_t db = ZEUS_IR_NONE;
                if (!vec_match_unit_stride_addr(fn, ins->a, hdr, iv_phi, eb, ptr_int_ty, &db)) {
                    body_ok = false; break;
                }
                /* Require distinct destination bases across multi-store loops */
                for (uint32_t si = 0u; si < store_cnt; si++) {
                    if (dst_bases[si] == db) { body_ok = false; break; }
                }
                if (!body_ok) { break; }
                elem_ty = sty;
                elem_bytes = eb;
                store_ids[store_cnt] = cur;
                dst_bases[store_cnt] = db;
                store_cnt++;
                bool seen = false;
                for (uint32_t bi = 0u; bi < base_cnt; bi++) {
                    if (base_ids[bi] == db) { seen = true; break; }
                }
                if (!seen) {
                    if (base_cnt >= 16u) { body_ok = false; break; }
                    base_ids[base_cnt++] = db;
                }
            }
        }
        if (!body_ok || load_cnt == 0u || elem_ty == IR_VOID) { continue; }
        uint32_t expected_acc_uses = (red_kind >= VRED_SMIN) ? 2u : 1u;
        if (acc_phi != ZEUS_IR_NONE &&
            ((ZeusIrType)fn->insts[acc_phi].type != elem_ty || acc_phi_uses != expected_acc_uses)) {
            continue;
        }
        if (acc_phi == ZEUS_IR_NONE && store_cnt == 0u) { continue; }

        bool exprs_ok = true;
        if (acc_phi != ZEUS_IR_NONE) {
            exprs_ok = vec_val_is_supported(fn, red_expr, hdr, elem_ty, iv_phi, elem_bytes, is_unit_load, 0u);
        } else {
            for (uint32_t si = 0u; si < store_cnt; si++) {
                if (!vec_val_is_supported(fn, fn->insts[store_ids[si]].b, hdr, elem_ty,
                                          iv_phi, elem_bytes, is_unit_load, 0u)) {
                    exprs_ok = false; break;
                }
            }
        }
        if (!exprs_ok) { continue; }

        /* Ensure no instruction defined inside hdr is used outside hdr (except acc_next) */
        bool ext_use_bad = false;
        for (uint32_t b = 0u; b < fn->block_count && !ext_use_bad; b++) {
            if (b == hdr) { continue; }
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op == IR_PHI) {
                    for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                        uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                        if (pv < orig_ninst && fn->insts[pv].block_id == hdr && pv != acc_next) {
                            ext_use_bad = true; break;
                        }
                    }
                } else if (ins->op == IR_CALL) {
                    if (ins->sym.ptr == NULL && ins->a < orig_ninst &&
                        fn->insts[ins->a].block_id == hdr && ins->a != acc_next) { ext_use_bad = true; }
                    if (ins->call_ret_ptr < orig_ninst &&
                        fn->insts[ins->call_ret_ptr].block_id == hdr &&
                        ins->call_ret_ptr != acc_next) { ext_use_bad = true; }
                    for (uint32_t k = 0u; k < ins->arg_count; k++) {
                        uint32_t av = fn->arg_pool[ins->arg_start + k];
                        if (av < orig_ninst && fn->insts[av].block_id == hdr && av != acc_next) {
                            ext_use_bad = true; break;
                        }
                    }
                } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                           ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                    if (ins->a < orig_ninst && fn->insts[ins->a].block_id == hdr &&
                        ins->a != acc_next) { ext_use_bad = true; }
                } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                           ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                           ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR &&
                           ins->op != IR_BLOCK_ADDR) {
                    uint32_t ops[3] = { ins->a, ins->b, ins->c };
                    for (uint32_t oi = 0u; oi < 3u; oi++) {
                        if (ops[oi] < orig_ninst && fn->insts[ops[oi]].block_id == hdr &&
                            ops[oi] != acc_next) { ext_use_bad = true; }
                    }
                }
            }
        }
        if (ext_use_bad) { continue; }

        /* 4. Emit 2x or 4x-unrolled vectorized preheader, SIMD loop body (independent
         *    accumulators for reductions), alias guard, and scalar epilogue! */
        ZeusIrType iv_ty = (ZeusIrType)fn->insts[iv_phi].type;
        bool use_avx2 = (target->arch == ZEUS_ARCH_X86_64 &&
                         (target_features & ZEUS_FEAT_AVX2) != 0u);
        uint32_t vec_bytes = use_avx2 ? 32u : 16u;
        ZeusIrType vec_ty;
        if (use_avx2) {
            vec_ty = (elem_ty == IR_I8)  ? IR_V32I8
                   : (elem_ty == IR_I16) ? IR_V16I16
                   : (elem_ty == IR_I32) ? IR_V8I32
                   : (elem_ty == IR_F32) ? IR_V8F32 : IR_V4F64;
        } else {
            vec_ty = (elem_ty == IR_I8)  ? IR_V16I8
                   : (elem_ty == IR_I16) ? IR_V8I16
                   : (elem_ty == IR_I32) ? IR_V4I32
                   : (elem_ty == IR_F32) ? IR_V4F32 : IR_V2F64;
        }
        uint32_t vl = vec_bytes / elem_bytes;   /* 128b: 16/8/4/2; 256b AVX2: 32/16/8/4 */
        uint32_t uf = (target->arch == ZEUS_ARCH_ARM64 && base_cnt <= 3u) ? 4u : 2u;
        if (uf == 4u && fn->insts[limit_id].op == IR_CONST_I &&
            fn->insts[limit_id].imm_u64 < (uint64_t)vl * 4u) {
            uf = 2u;
        }
        uint32_t vl2 = vl * uf;           /* Elements per vector iteration */
        uint32_t byte_step = vec_bytes * uf;
        uint32_t log2_eb = (elem_bytes == 1u) ? 0u
                         : (elem_bytes == 2u) ? 1u
                         : ((elem_bytes == 4u) ? 2u : 3u);

        if (pre_is_br) {
            /* Split pre_bb -> hdr edge into a dedicated guard_bb preheader */
            uint32_t guard_bb = zeus_ir_new_block(fn);
            if (fn->insts[pre_last].b == hdr) { fn->insts[pre_last].b = guard_bb; }
            else { fn->insts[pre_last].c = guard_bb; }
            for (uint32_t pc = fn->blocks[hdr].first_inst; pc != ZEUS_IR_NONE;
                 pc = fn->insts[pc].next_inst) {
                ZeusIrInst *hp = &fn->insts[pc];
                if (hp->op != IR_PHI) { break; }
                for (uint32_t k = 0u; k < hp->arg_count; k += 2u) {
                    if (fn->arg_pool[hp->arg_start + k] == pre_bb) {
                        fn->arg_pool[hp->arg_start + k] = guard_bb;
                    }
                }
            }
            pre_bb = guard_bb;
        } else {
            zeus_ir_unlink_inst(fn, pre_last);
        }

        uint32_t vec_pre_bb = zeus_ir_new_block(fn);
        uint32_t vec_bb = zeus_ir_new_block(fn);
        uint32_t vec_exit_bb = zeus_ir_new_block(fn);

        /* Rewrite pre_bb terminator: check limit >= uf*VL && runtime non-overlap alias guards */
        uint32_t c_vl2 = vec_emit_const_i(fn, pre_bb, iv_ty, vl2);
        uint32_t guard = vec_emit_icmp(fn, pre_bb, is_signed_cmp ? IR_CMP_SGE : IR_CMP_UGE,
                                       limit_id, c_vl2);

        if (store_cnt > 0u && base_cnt > 1u) {
            if (!vec_aa_built) {
                CfgInfo vec_cfg;
                zeus_opt_cfg_build(fn, ar, &vec_cfg);
                zeus_opt_alias_build(fn, ar, &vec_cfg, &vec_aa);
                vec_aa_built = true;
            }
            bool need_alias_chk = false;
            for (uint32_t si = 0u; si < store_cnt && !need_alias_chk; si++) {
                for (uint32_t bi = 0u; bi < base_cnt; bi++) {
                    if (base_ids[bi] != dst_bases[si] &&
                        !vec_bases_statically_disjoint(fn, &vec_aa, dst_bases[si], base_ids[bi])) {
                        need_alias_chk = true;
                        break;
                    }
                }
            }
            if (need_alias_chk) {
                /* Runtime alias check: for each (dst_bases[si], other_base), require non-overlap
                 * (or exact identity when single-store: dst == src). */
                uint32_t lim_p = limit_id;
                if (iv_ty != ptr_int_ty) {
                    lim_p = vec_emit_un(fn, pre_bb,
                                        (iv_ty == IR_I32 && ptr_int_ty == IR_I64)
                                            ? (is_signed_cmp ? IR_SEXT : IR_ZEXT)
                                            : IR_TRUNC,
                                        ptr_int_ty, limit_id);
                }
                uint32_t span = lim_p;
                if (log2_eb > 0u) {
                    uint32_t c_sh = vec_emit_const_i(fn, pre_bb, ptr_int_ty, log2_eb);
                    span = vec_emit_bin(fn, pre_bb, IR_SHL, ptr_int_ty, lim_p, c_sh);
                }
                uint32_t base_pints[16];
                for (uint32_t bi = 0u; bi < base_cnt; bi++) {
                    base_pints[bi] = (fn->insts[base_ids[bi]].type == IR_PTR)
                                         ? vec_emit_un(fn, pre_bb, IR_PTRTOINT, ptr_int_ty, base_ids[bi])
                                         : base_ids[bi];
                }
                for (uint32_t si = 0u; si < store_cnt; si++) {
                    uint32_t d_bi = 0u;
                    for (uint32_t bi = 0u; bi < base_cnt; bi++) {
                        if (base_ids[bi] == dst_bases[si]) { d_bi = bi; break; }
                    }
                    uint32_t d_int = base_pints[d_bi];
                    for (uint32_t bi = 0u; bi < base_cnt; bi++) {
                        if (base_ids[bi] == dst_bases[si] ||
                            vec_bases_statically_disjoint(fn, &vec_aa, dst_bases[si], base_ids[bi])) {
                            continue;
                        }
                        /* Avoid duplicate pairwise checks between two destination bases */
                        bool other_is_earlier_dst = false;
                        for (uint32_t sj = 0u; sj < si; sj++) {
                            if (dst_bases[sj] == base_ids[bi]) { other_is_earlier_dst = true; break; }
                        }
                        if (other_is_earlier_dst) { continue; }
                        uint32_t s_int = base_pints[bi];
                        uint32_t diff1 = vec_emit_bin(fn, pre_bb, IR_SUB, ptr_int_ty, d_int, s_int);
                        uint32_t diff2 = vec_emit_bin(fn, pre_bb, IR_SUB, ptr_int_ty, s_int, d_int);
                        uint32_t ok1 = vec_emit_icmp(fn, pre_bb, IR_CMP_UGE, diff1, span);
                        uint32_t ok2 = vec_emit_icmp(fn, pre_bb, IR_CMP_UGE, diff2, span);
                        uint32_t safe = vec_emit_bin(fn, pre_bb, IR_AND, IR_I32, ok1, ok2);
                        if (store_cnt == 1u) {
                            uint32_t same = vec_emit_icmp(fn, pre_bb, IR_CMP_EQ, d_int, s_int);
                            safe = vec_emit_bin(fn, pre_bb, IR_OR, IR_I32, same, safe);
                        }
                        guard = vec_emit_bin(fn, pre_bb, IR_AND, IR_I32, guard, safe);
                    }
                }
            }
        }
        {
            ZeusIrInst *pbr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
            pbr->a = guard;
            pbr->b = vec_pre_bb;
            pbr->c = hdr;
            zeus_ir_append_inst(fn, pre_bb, pbr->id);
        }

        /* vec_pre_bb: vec_end = limit & ~(uf*VL - 1); base0_end = base_ids[0] + vec_end * eb */
        uint64_t mask_v = (iv_ty == IR_I32) ? (uint64_t)(uint32_t)(~(vl2 - 1u))
                                            : ~(uint64_t)(vl2 - 1u);
        uint32_t c_mask = vec_emit_const_i(fn, vec_pre_bb, iv_ty, mask_v);
        uint32_t vec_end = vec_emit_bin(fn, vec_pre_bb, IR_AND, iv_ty, limit_id, c_mask);
        uint32_t vec_end_p = vec_end;
        if (iv_ty != ptr_int_ty) {
            vec_end_p = vec_emit_un(fn, vec_pre_bb,
                                    (iv_ty == IR_I32 && ptr_int_ty == IR_I64)
                                        ? (is_signed_cmp ? IR_SEXT : IR_ZEXT)
                                        : IR_TRUNC,
                                    ptr_int_ty, vec_end);
        }
        uint32_t vec_span_bytes = vec_end_p;
        if (log2_eb > 0u) {
            uint32_t c_shb = vec_emit_const_i(fn, vec_pre_bb, ptr_int_ty, log2_eb);
            vec_span_bytes = vec_emit_bin(fn, vec_pre_bb, IR_SHL, ptr_int_ty, vec_end_p, c_shb);
        }
        uint32_t base0_p0 = (fn->insts[base_ids[0]].type == IR_PTR)
                                ? vec_emit_un(fn, vec_pre_bb, IR_PTRTOINT, ptr_int_ty, base_ids[0])
                                : base_ids[0];
        uint32_t base0_end = vec_emit_bin(fn, vec_pre_bb, IR_ADD, ptr_int_ty, base0_p0, vec_span_bytes);

        uint32_t v_zero_acc = ZEUS_IR_NONE;
        ZeusIrOp red_vop = IR_VADD;
        ZeusIrOp red_rop = IR_VREDUCE_ADD;
        bool red_idempotent = false;
        if (acc_phi != ZEUS_IR_NONE) {
            if (red_kind == VRED_ADD) {
                red_vop = IR_VADD; red_rop = IR_VREDUCE_ADD; red_idempotent = false;
            } else if (red_kind == VRED_XOR) {
                red_vop = IR_VXOR; red_rop = IR_VREDUCE_XOR; red_idempotent = false;
            } else if (red_kind == VRED_AND) {
                red_vop = IR_VAND; red_rop = IR_VREDUCE_AND; red_idempotent = true;
            } else if (red_kind == VRED_OR) {
                red_vop = IR_VOR; red_rop = IR_VREDUCE_OR; red_idempotent = true;
            } else if (red_kind == VRED_SMIN) {
                red_vop = IR_VSMIN; red_rop = IR_VREDUCE_SMIN; red_idempotent = true;
            } else if (red_kind == VRED_SMAX) {
                red_vop = IR_VSMAX; red_rop = IR_VREDUCE_SMAX; red_idempotent = true;
            } else if (red_kind == VRED_UMIN) {
                red_vop = IR_VUMIN; red_rop = IR_VREDUCE_UMIN; red_idempotent = true;
            } else { /* VRED_UMAX */
                red_vop = IR_VUMAX; red_rop = IR_VREDUCE_UMAX; red_idempotent = true;
            }
            uint32_t z_scalar = ZEUS_IR_NONE;
            if (red_idempotent) {
                /* Associative + commutative + idempotent: splat acc_init directly! */
                z_scalar = acc_init;
            } else if (elem_ty == IR_I32) {
                z_scalar = vec_emit_const_i(fn, vec_pre_bb, IR_I32, 0u);
            } else {
                ZeusIrInst *zf = zeus_ir_alloc_inst(fn, IR_CONST_F, elem_ty);
                zf->imm_u64 = 0u;
                zf->imm_f64 = 0.0;
                z_scalar = zf->id;
                zeus_ir_append_inst(fn, vec_pre_bb, z_scalar);
            }
            v_zero_acc = vec_emit_un(fn, vec_pre_bb, IR_VSPLAT, vec_ty, z_scalar);
        }

        /* vec_bb PHIs: pointer PHIs for every base array, and uf reduction accs (no v_iv needed!) */
        uint32_t base_vptr[16];
        for (uint32_t bi = 0u; bi < base_cnt; bi++) {
            uint32_t init_ptr = (fn->insts[base_ids[bi]].type == IR_PTR)
                                    ? base_ids[bi]
                                    : vec_emit_un(fn, vec_pre_bb, IR_INTTOPTR, IR_PTR, base_ids[bi]);
            base_vptr[bi] = vec_emit_phi2(fn, vec_bb, IR_PTR,
                                          vec_pre_bb, init_ptr, vec_bb, init_ptr);
        }
        uint32_t v_acc[4] = {ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE};
        if (acc_phi != ZEUS_IR_NONE) {
            for (uint32_t u = 0u; u < uf; u++) {
                v_acc[u] = vec_emit_phi2(fn, vec_bb, vec_ty, vec_pre_bb, v_zero_acc, vec_bb, v_zero_acc);
            }
        }

        uint32_t *splat_map = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
        uint32_t *val_map = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
        for (uint32_t i = 0u; i < orig_ninst; i++) {
            splat_map[i] = ZEUS_IR_NONE;
            val_map[i] = ZEUS_IR_NONE;
        }
        VecEmitCtx vc;
        vc.fn = fn;
        vc.hdr_bb = hdr;
        vc.vec_pre_bb = vec_pre_bb;
        vc.vec_bb = vec_bb;
        vc.elem_ty = elem_ty;
        vc.vec_ty = vec_ty;
        vc.orig_ninst = orig_ninst;
        vc.byte_off = 0u;
        vc.splat_map = splat_map;
        vc.val_map = val_map;
        vc.load_base = load_base;
        vc.base_ids = base_ids;
        vc.base_vptr = base_vptr;
        vc.base_cnt = base_cnt;

        uint32_t dst_vps[4] = {ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE};
        if (acc_phi == ZEUS_IR_NONE) {
            for (uint32_t si = 0u; si < store_cnt; si++) {
                for (uint32_t bi = 0u; bi < base_cnt; bi++) {
                    if (base_ids[bi] == dst_bases[si]) { dst_vps[si] = base_vptr[bi]; break; }
                }
                ZEUS_ASSERT(dst_vps[si] != ZEUS_IR_NONE);
            }
        }

        /* Emit uf unrolled vector lanes in pairs (p, p+1) with adjacent VLOADs & VSTOREs
         * so ARM64 fuses them into 256-bit LDP Q,Q and STP Q,Q! */
        uint32_t *val_map1 = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
        uint32_t v_acc_next[4] = {ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE};
        for (uint32_t p = 0u; p < uf; p += 2u) {
            for (uint32_t i = 0u; i < orig_ninst; i++) {
                val_map[i] = ZEUS_IR_NONE;
                val_map1[i] = ZEUS_IR_NONE;
            }
            /* Pre-emit adjacent VLOAD pairs per unit-stride load so ARM64 pairs them into LDP Q,Q */
            for (uint32_t cur_ld = fn->blocks[hdr].first_inst; cur_ld != ZEUS_IR_NONE;
                 cur_ld = fn->insts[cur_ld].next_inst) {
                if (cur_ld >= orig_ninst || is_unit_load[cur_ld] == 0u) { continue; }
                uint32_t base = load_base[cur_ld];
                uint32_t vptr = ZEUS_IR_NONE;
                for (uint32_t bi = 0u; bi < base_cnt; bi++) {
                    if (base_ids[bi] == base) { vptr = base_vptr[bi]; break; }
                }
                ZEUS_ASSERT(vptr != ZEUS_IR_NONE);
                ZeusIrInst *vl0 = zeus_ir_alloc_inst(fn, IR_VLOAD, vec_ty);
                vl0->a = vptr;
                vl0->imm_u64 = p * vec_bytes;
                uint32_t vl0_id = vl0->id;
                zeus_ir_append_inst(fn, vec_bb, vl0_id);
                val_map[cur_ld] = vl0_id;

                ZeusIrInst *vl1 = zeus_ir_alloc_inst(fn, IR_VLOAD, vec_ty);
                vl1->a = vptr;
                vl1->imm_u64 = (p + 1u) * vec_bytes;
                uint32_t vl1_id = vl1->id;
                zeus_ir_append_inst(fn, vec_bb, vl1_id);
                val_map1[cur_ld] = vl1_id;
            }

            if (acc_phi != ZEUS_IR_NONE) {
                /* Emit each lane's expr immediately before its accumulator update so
                 * ARM64 fuses adjacent IR_VMUL + IR_VADD into single-insn MLA / FMLA! */
                vc.val_map = val_map;
                vc.byte_off = p * vec_bytes;
                uint32_t v_res0 = vec_lower_expr(&vc, red_expr);
                v_acc_next[p] = vec_emit_bin(fn, vec_bb, red_vop, vec_ty, v_acc[p], v_res0);
                fn->arg_pool[fn->insts[v_acc[p]].arg_start + 3u] = v_acc_next[p];

                vc.val_map = val_map1;
                vc.byte_off = (p + 1u) * vec_bytes;
                uint32_t v_res1 = vec_lower_expr(&vc, red_expr);
                v_acc_next[p + 1u] = vec_emit_bin(fn, vec_bb, red_vop, vec_ty, v_acc[p + 1u], v_res1);
                fn->arg_pool[fn->insts[v_acc[p + 1u]].arg_start + 3u] = v_acc_next[p + 1u];
            } else {
                for (uint32_t si = 0u; si < store_cnt; si++) {
                    uint32_t st_expr = fn->insts[store_ids[si]].b;
                    vc.val_map = val_map;
                    vc.byte_off = p * vec_bytes;
                    uint32_t v_res0 = vec_lower_expr(&vc, st_expr);

                    vc.val_map = val_map1;
                    vc.byte_off = (p + 1u) * vec_bytes;
                    uint32_t v_res1 = vec_lower_expr(&vc, st_expr);

                    ZeusIrInst *vst0 = zeus_ir_alloc_inst(fn, IR_VSTORE, IR_VOID);
                    vst0->a = dst_vps[si];
                    vst0->b = v_res0;
                    vst0->imm_u64 = p * vec_bytes;
                    zeus_ir_append_inst(fn, vec_bb, vst0->id);

                    ZeusIrInst *vst1 = zeus_ir_alloc_inst(fn, IR_VSTORE, IR_VOID);
                    vst1->a = dst_vps[si];
                    vst1->b = v_res1;
                    vst1->imm_u64 = (p + 1u) * vec_bytes;
                    zeus_ir_append_inst(fn, vec_bb, vst1->id);
                }
            }
        }

        /* Finish vec_pre_bb with jmp vec_bb (after all splats were appended to vec_pre_bb!) */
        {
            ZeusIrInst *pj = zeus_ir_alloc_inst(fn, IR_JMP, IR_VOID);
            pj->a = vec_bb;
            zeus_ir_append_inst(fn, vec_pre_bb, pj->id);
        }

        /* Advance pointer PHIs by +byte_step bytes and compare base_vptr[0] != base0_end */
        uint32_t c_bstep = vec_emit_const_i(fn, vec_bb, ptr_int_ty, byte_step);
        uint32_t pnext0_i = ZEUS_IR_NONE;
        for (uint32_t bi = 0u; bi < base_cnt; bi++) {
            uint32_t pi = vec_emit_un(fn, vec_bb, IR_PTRTOINT, ptr_int_ty, base_vptr[bi]);
            uint32_t pnext_i = vec_emit_bin(fn, vec_bb, IR_ADD, ptr_int_ty, pi, c_bstep);
            if (bi == 0u) { pnext0_i = pnext_i; }
            uint32_t pnext = vec_emit_un(fn, vec_bb, IR_INTTOPTR, IR_PTR, pnext_i);
            fn->arg_pool[fn->insts[base_vptr[bi]].arg_start + 3u] = pnext;
        }

        uint32_t v_cond = vec_emit_icmp(fn, vec_bb, IR_CMP_NE, pnext0_i, base0_end);
        {
            ZeusIrInst *vbr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
            vbr->a = v_cond;
            vbr->b = vec_bb;
            vbr->c = vec_exit_bb;
            zeus_ir_append_inst(fn, vec_bb, vbr->id);
        }

        /* vec_exit_bb: balanced merge of uf accumulators + reduce, then branch to scalar tail or exit */
        uint32_t acc_after = ZEUS_IR_NONE;
        if (acc_phi != ZEUS_IR_NONE) {
            uint32_t v_merged = vec_emit_bin(fn, vec_exit_bb, red_vop, vec_ty,
                                             v_acc_next[0], v_acc_next[1]);
            if (uf == 4u) {
                uint32_t v_m23 = vec_emit_bin(fn, vec_exit_bb, red_vop, vec_ty,
                                              v_acc_next[2], v_acc_next[3]);
                v_merged = vec_emit_bin(fn, vec_exit_bb, red_vop, vec_ty, v_merged, v_m23);
            }
            uint32_t red = vec_emit_un(fn, vec_exit_bb, red_rop, elem_ty, v_merged);
            if (red_idempotent) {
                acc_after = red;
            } else {
                ZeusIrOp comb_op = (red_kind == VRED_XOR) ? IR_XOR
                                : ((elem_ty == IR_I32) ? IR_ADD : IR_FADD);
                acc_after = vec_emit_bin(fn, vec_exit_bb, comb_op, elem_ty, acc_init, red);
            }
        }
        uint32_t has_rem = vec_emit_icmp(fn, vec_exit_bb, is_signed_cmp ? IR_CMP_SLT : IR_CMP_ULT,
                                         vec_end, limit_id);
        {
            ZeusIrInst *ebr = zeus_ir_alloc_inst(fn, IR_BR, IR_VOID);
            ebr->a = has_rem;
            ebr->b = hdr;
            ebr->c = exit_bb;
            zeus_ir_append_inst(fn, vec_exit_bb, ebr->id);
        }

        /* Update hdr PHIs to accept 3rd incoming edge from vec_exit_bb */
        {
            uint32_t old_as = fn->insts[iv_phi].arg_start;
            uint32_t new_as = zeus_ir_alloc_arg_pool(fn, 6u);
            for (uint32_t k = 0u; k < 4u; k++) {
                fn->arg_pool[new_as + k] = fn->arg_pool[old_as + k];
            }
            fn->arg_pool[new_as + 4u] = vec_exit_bb;
            fn->arg_pool[new_as + 5u] = vec_end;
            fn->insts[iv_phi].arg_start = new_as;
            fn->insts[iv_phi].arg_count = 6u;
        }
        bool exit_had_phi = (fn->blocks[exit_bb].first_inst != ZEUS_IR_NONE &&
                             fn->insts[fn->blocks[exit_bb].first_inst].op == IR_PHI);
        if (exit_had_phi) {
            /* Extend existing exit_bb PHIs with incoming edge from vec_exit_bb */
            for (uint32_t pc = fn->blocks[exit_bb].first_inst; pc != ZEUS_IR_NONE;
                 pc = fn->insts[pc].next_inst) {
                if (fn->insts[pc].op != IR_PHI) { break; }
                uint32_t old_as = fn->insts[pc].arg_start;
                uint32_t old_ac = fn->insts[pc].arg_count;
                uint32_t hdr_val = ZEUS_IR_NONE;
                for (uint32_t k = 0u; k < old_ac; k += 2u) {
                    if (fn->arg_pool[old_as + k] == hdr) {
                        hdr_val = fn->arg_pool[old_as + k + 1u];
                        break;
                    }
                }
                uint32_t new_val = (acc_phi != ZEUS_IR_NONE && hdr_val == acc_next) ? acc_after : hdr_val;
                uint32_t new_as = zeus_ir_alloc_arg_pool(fn, old_ac + 2u);
                for (uint32_t k = 0u; k < old_ac; k++) {
                    fn->arg_pool[new_as + k] = fn->arg_pool[old_as + k];
                }
                fn->arg_pool[new_as + old_ac + 0u] = vec_exit_bb;
                fn->arg_pool[new_as + old_ac + 1u] = new_val;
                fn->insts[pc].arg_start = new_as;
                fn->insts[pc].arg_count = old_ac + 2u;
            }
        }
        if (acc_phi != ZEUS_IR_NONE) {
            uint32_t old_as = fn->insts[acc_phi].arg_start;
            uint32_t new_as = zeus_ir_alloc_arg_pool(fn, 6u);
            for (uint32_t k = 0u; k < 4u; k++) {
                fn->arg_pool[new_as + k] = fn->arg_pool[old_as + k];
            }
            fn->arg_pool[new_as + 4u] = vec_exit_bb;
            fn->arg_pool[new_as + 5u] = acc_after;
            fn->insts[acc_phi].arg_start = new_as;
            fn->insts[acc_phi].arg_count = 6u;

            if (!exit_had_phi) {
                /* Merge reduction result at exit_bb and rewrite all external uses of acc_next */
                uint32_t final_acc = vec_emit_phi2(fn, exit_bb, elem_ty,
                                                   hdr, acc_next, vec_exit_bb, acc_after);
                for (uint32_t b = 0u; b < fn->block_count; b++) {
                    if (b == hdr) { continue; }
                    for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                         cur = fn->insts[cur].next_inst) {
                        if (cur == final_acc) { continue; }
                        ZeusIrInst *ins = &fn->insts[cur];
                        if (ins->op == IR_PHI) {
                            for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                                if (fn->arg_pool[ins->arg_start + k + 1u] == acc_next) {
                                    fn->arg_pool[ins->arg_start + k + 1u] = final_acc;
                                }
                            }
                        } else if (ins->op == IR_CALL) {
                            if (ins->sym.ptr == NULL && ins->a == acc_next) { ins->a = final_acc; }
                            if (ins->call_ret_ptr == acc_next) { ins->call_ret_ptr = final_acc; }
                            for (uint32_t k = 0u; k < ins->arg_count; k++) {
                                if (fn->arg_pool[ins->arg_start + k] == acc_next) {
                                    fn->arg_pool[ins->arg_start + k] = final_acc;
                                }
                            }
                        } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                                   ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                            if (ins->a == acc_next) { ins->a = final_acc; }
                        } else if (ins->op != IR_JMP && ins->op != IR_ALLOCA && ins->op != IR_ARG &&
                                   ins->op != IR_CONST_I && ins->op != IR_CONST_F &&
                                   ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR && ins->op != IR_TLS_ADDR &&
                                   ins->op != IR_BLOCK_ADDR) {
                            if (ins->a == acc_next) { ins->a = final_acc; }
                            if (ins->b == acc_next) { ins->b = final_acc; }
                            if (ins->c == acc_next) { ins->c = final_acc; }
                        }
                    }
                }
            }
        }

        changed = true;
    }

    return changed;
}

/* =========================================================================
 * Pass 12b: 4-Wide Straight-Line (SLP) Vectorizer (IR_I32/IR_F32 x4, IR_F64 x2)
 * Recognizes contiguous scalar store groups fed by isomorphic load/op/splat
 * trees within a single basic block and replaces them with 128-bit SIMD ops.
 * ========================================================================= */

typedef struct SlpCtx {
    ZeusIrFunc *fn;
    const ZeusTarget *target;
    const ZeusOptAliasInfo *aa;
    uint32_t bb;
    ZeusIrType elem_ty;
    ZeusIrType vec_ty;
    uint32_t vl;
    uint32_t eb;
    uint32_t dst_base;
    int64_t dst_off0;
    uint32_t first_st_pos;
    uint32_t last_st_pos;
    uint32_t last_st_id;
    const uint32_t *inst_pos;
    const uint32_t *inst_epoch;
    uint32_t cur_epoch;
    uint32_t orig_ninst;
    uint32_t st_ids[4];
    bool has_work; /* true if tree has >= 1 vector load or vector arithmetic op */
} SlpCtx;

static bool slp_ranges_strictly_disjoint(const ZeusIrFunc *fn, const ZeusOptAliasInfo *aa,
                                         uint32_t b1, int64_t o1, int64_t sz1,
                                         uint32_t b2, int64_t o2, int64_t sz2) {
    return zeus_opt_alias_disjoint(aa, fn, b1, o1, sz1, b2, o2, sz2);
}

static bool slp_bases_disjoint_16(const ZeusIrFunc *fn, const ZeusOptAliasInfo *aa,
                                  uint32_t b1, int64_t o1,
                                  uint32_t b2, int64_t o2) {
    if (b1 == b2 && o1 == o2) { return true; }
    return slp_ranges_strictly_disjoint(fn, aa, b1, o1, 16, b2, o2, 16);
}

static bool slp_is_group_store(const uint32_t *st_ids, uint32_t vl, uint32_t id) {
    for (uint32_t k = 0u; k < vl; k++) {
        if (st_ids[k] == id) { return true; }
    }
    return false;
}

static bool slp_is_vec_binop(ZeusIrType elem_ty, ZeusIrOp op) {
    if (elem_ty == IR_I32) {
        return op == IR_ADD || op == IR_SUB || op == IR_MUL ||
               op == IR_AND || op == IR_OR || op == IR_XOR;
    }
    return op == IR_FADD || op == IR_FSUB || op == IR_FMUL;
}

static bool slp_all_same_scalar(const ZeusIrFunc *fn, const uint32_t *lanes, uint32_t vl) {
    uint32_t v0 = lanes[0];
    if (v0 >= fn->inst_count) { return false; }
    const ZeusIrInst *i0 = &fn->insts[v0];
    for (uint32_t k = 1u; k < vl; k++) {
        uint32_t vk = lanes[k];
        if (vk == v0) { continue; }
        if (vk >= fn->inst_count) { return false; }
        const ZeusIrInst *ik = &fn->insts[vk];
        if (i0->op == IR_CONST_I && ik->op == IR_CONST_I && i0->imm_u64 == ik->imm_u64) {
            continue;
        }
        if (i0->op == IR_CONST_F && ik->op == IR_CONST_F && i0->imm_u64 == ik->imm_u64) {
            continue;
        }
        return false;
    }
    return true;
}

static bool slp_match_tree(SlpCtx *sc, const uint32_t *lanes, uint32_t depth) {
    if (depth > 4u) { return false; }
    const ZeusIrFunc *fn = sc->fn;
    uint32_t vl = sc->vl;
    for (uint32_t k = 0u; k < vl; k++) {
        if (lanes[k] >= sc->orig_ninst || fn->insts[lanes[k]].type != sc->elem_ty) {
            return false;
        }
    }
    /* Case 1: Uniform scalar/constant splat */
    if (slp_all_same_scalar(fn, lanes, vl)) {
        return true;
    }
    /* Case 2: Contiguous vectorizable loads in the same block & epoch */
    ZeusIrOp op0 = (ZeusIrOp)fn->insts[lanes[0]].op;
    if (op0 == IR_LOAD) {
        uint32_t src_base = ZEUS_IR_NONE;
        int64_t src_off0 = 0;
        bool all_before_first_st = true;
        uint32_t earliest_ld_id = lanes[0];
        uint32_t earliest_ld_pos = sc->inst_pos[lanes[0]];
        for (uint32_t k = 0u; k < vl; k++) {
            const ZeusIrInst *ins = &fn->insts[lanes[k]];
            if (ins->op != IR_LOAD || ins->is_volatile || ins->block_id != sc->bb ||
                sc->inst_epoch[lanes[k]] != sc->cur_epoch) {
                return false;
            }
            if (sc->inst_pos[lanes[k]] < earliest_ld_pos) {
                earliest_ld_pos = sc->inst_pos[lanes[k]];
                earliest_ld_id = lanes[k];
            }
            if (sc->inst_pos[lanes[k]] >= sc->first_st_pos) {
                all_before_first_st = false;
            }
            uint32_t lb = ZEUS_IR_NONE;
            int64_t lo = 0;
            zeus_opt_decompose_ptr_offset(fn, ins->a, &lb, &lo);
            if (lb >= sc->orig_ninst) { return false; }
            if (k == 0u) {
                src_base = lb;
                src_off0 = lo;
            } else if (lb != src_base || lo != src_off0 + (int64_t)(k * sc->eb)) {
                return false;
            }
        }
        if (!all_before_first_st &&
            !slp_bases_disjoint_16(fn, sc->aa, sc->dst_base, sc->dst_off0, src_base, src_off0)) {
            return false;
        }
        /* Because IR_VLOAD is emitted right before sc->last_st_id, ensure no non-group
         * store, vstore, or memory barrier between earliest_ld_id and sc->last_st_id
         * can alias [src_base + src_off0, +16). */
        uint32_t scan = fn->insts[earliest_ld_id].next_inst;
        while (scan != ZEUS_IR_NONE && scan != sc->last_st_id) {
            if (!slp_is_group_store(sc->st_ids, vl, scan)) {
                const ZeusIrInst *si = &fn->insts[scan];
                if (si->is_volatile || si->op == IR_CALL || zeus_ir_op_is_atomic(si->op) ||
                    si->op == IR_DYN_ALLOCA || si->op == IR_VA_START || si->op == IR_VA_ARG) {
                    return false;
                }
                if (si->op == IR_STORE) {
                    uint32_t sb = ZEUS_IR_NONE;
                    int64_t so = 0;
                    zeus_opt_decompose_ptr_offset(fn, si->a, &sb, &so);
                    int64_t sbytes = (si->b < fn->inst_count)
                                         ? (int64_t)(zeus_ir_type_bits(fn->insts[si->b].type, sc->target) / 8u)
                                         : 0;
                    if (sbytes <= 0) { sbytes = 1; }
                    if (sb >= fn->inst_count ||
                        !slp_ranges_strictly_disjoint(fn, sc->aa, src_base, src_off0, 16, sb, so, sbytes)) {
                        return false;
                    }
                } else if (si->op == IR_VSTORE) {
                    uint32_t sb = ZEUS_IR_NONE;
                    int64_t so = 0;
                    zeus_opt_decompose_ptr_offset(fn, si->a, &sb, &so);
                    if (sb >= fn->inst_count ||
                        !slp_ranges_strictly_disjoint(fn, sc->aa, src_base, src_off0, 16, sb, so, 16)) {
                        return false;
                    }
                }
            }
            scan = fn->insts[scan].next_inst;
        }
        if (scan != sc->last_st_id) { return false; }
        sc->has_work = true;
        return true;
    }
    /* Case 3: Isomorphic vectorizable binary op */
    if (slp_is_vec_binop(sc->elem_ty, op0)) {
        uint32_t lhs[4], rhs[4];
        for (uint32_t k = 0u; k < vl; k++) {
            const ZeusIrInst *ins = &fn->insts[lanes[k]];
            if (ins->op != op0 || ins->block_id != sc->bb) { return false; }
            lhs[k] = ins->a;
            rhs[k] = ins->b;
        }
        sc->has_work = true;
        return slp_match_tree(sc, lhs, depth + 1u) && slp_match_tree(sc, rhs, depth + 1u);
    }
    return false;
}

static uint32_t slp_emit_tree(SlpCtx *sc, const uint32_t *lanes) {
    ZeusIrFunc *fn = sc->fn;
    if (slp_all_same_scalar(fn, lanes, sc->vl)) {
        ZeusIrInst *sp = zeus_ir_alloc_inst(fn, IR_VSPLAT, sc->vec_ty);
        sp->a = lanes[0];
        uint32_t sid = sp->id;
        zeus_ir_insert_before(fn, sc->last_st_id, sid);
        return sid;
    }
    ZeusIrOp op0 = (ZeusIrOp)fn->insts[lanes[0]].op;
    if (op0 == IR_LOAD) {
        uint32_t ptr0 = fn->insts[lanes[0]].a;
        ZeusIrInst *vl = zeus_ir_alloc_inst(fn, IR_VLOAD, sc->vec_ty);
        vl->a = ptr0;
        vl->imm_u64 = 0u;
        uint32_t vid = vl->id;
        zeus_ir_insert_before(fn, sc->last_st_id, vid);
        return vid;
    }
    uint32_t lhs[4], rhs[4];
    for (uint32_t k = 0u; k < sc->vl; k++) {
        lhs[k] = fn->insts[lanes[k]].a;
        rhs[k] = fn->insts[lanes[k]].b;
    }
    uint32_t va = slp_emit_tree(sc, lhs);
    uint32_t vb = slp_emit_tree(sc, rhs);
    ZeusIrOp vop = IR_VADD;
    if (op0 == IR_ADD || op0 == IR_FADD) { vop = IR_VADD; }
    else if (op0 == IR_SUB || op0 == IR_FSUB) { vop = IR_VSUB; }
    else if (op0 == IR_MUL || op0 == IR_FMUL) { vop = IR_VMUL; }
    else if (op0 == IR_AND) { vop = IR_VAND; }
    else if (op0 == IR_OR) { vop = IR_VOR; }
    else if (op0 == IR_XOR) { vop = IR_VXOR; }
    ZeusIrInst *vi = zeus_ir_alloc_inst(fn, vop, sc->vec_ty);
    vi->a = va;
    vi->b = vb;
    uint32_t vid = vi->id;
    zeus_ir_insert_before(fn, sc->last_st_id, vid);
    return vid;
}

typedef struct SlpStoreCand {
    uint32_t id;
    uint32_t base;
    int64_t off;
    uint32_t pos;
    uint32_t epoch;
    ZeusIrType ty;
    bool used;
} SlpStoreCand;

bool zeus_opt_pass_slp_vectorize(ZeusIrFunc *fn, const ZeusTarget *target, ZeusArena *ar) {
    uint32_t orig_ninst = fn->inst_count;
    if (fn == NULL || !fn->is_defined || fn->block_count == 0u ||
        orig_ninst < 8u || orig_ninst > 1024u) {
        return false;
    }

    /* Fast pre-scan: require a block with >= 4 i32/f32 stores or >= 2 f64 stores */
    bool has_cand = false;
    for (uint32_t b = 0u; b < fn->block_count && !has_cand; b++) {
        uint32_t s32 = 0u, sf32 = 0u, sf64 = 0u;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_STORE && !ins->is_volatile && ins->b < orig_ninst) {
                ZeusIrType sty = (ZeusIrType)fn->insts[ins->b].type;
                if (sty == IR_I32) { if (++s32 >= 4u) { has_cand = true; break; } }
                else if (sty == IR_F32) { if (++sf32 >= 4u) { has_cand = true; break; } }
                else if (sty == IR_F64) { if (++sf64 >= 2u) { has_cand = true; break; } }
            }
        }
    }
    if (!has_cand) { return false; }

    CfgInfo slp_cfg;
    ZeusOptAliasInfo slp_aa;
    zeus_opt_cfg_build(fn, ar, &slp_cfg);
    zeus_opt_alias_build(fn, ar, &slp_cfg, &slp_aa);

    uint32_t *inst_pos = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
    uint32_t *inst_epoch = ZEUS_ARENA_NEW_ARRAY(ar, uint32_t, orig_ninst);
    bool changed = false;

    for (uint32_t b = 0u; b < fn->block_count; b++) {
        SlpStoreCand cands[64];
        uint32_t ncand = 0u;
        uint32_t epoch = 1u;
        uint32_t pos = 0u;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (cur >= orig_ninst) { continue; }
            const ZeusIrInst *ins = &fn->insts[cur];
            pos++;
            inst_pos[cur] = pos;
            if (ins->op == IR_CALL || zeus_ir_op_is_atomic(ins->op) || ins->op == IR_DYN_ALLOCA ||
                ins->op == IR_VA_START || ins->op == IR_VA_ARG ||
                ins->op == IR_VSTORE || ins->op == IR_VLOAD || ins->is_volatile) {
                epoch++;
                inst_epoch[cur] = epoch;
                continue;
            }
            if (ins->op == IR_STORE) {
                inst_epoch[cur] = epoch;
                ZeusIrType sty = (ins->b < orig_ninst) ? (ZeusIrType)fn->insts[ins->b].type : IR_VOID;
                if ((sty == IR_I32 || sty == IR_F32 || sty == IR_F64) && ncand < 64u) {
                    uint32_t sb = ZEUS_IR_NONE;
                    int64_t so = 0;
                    zeus_opt_decompose_ptr_offset(fn, ins->a, &sb, &so);
                    if (sb < orig_ninst) {
                        cands[ncand].id = cur;
                        cands[ncand].base = sb;
                        cands[ncand].off = so;
                        cands[ncand].pos = pos;
                        cands[ncand].epoch = epoch;
                        cands[ncand].ty = sty;
                        cands[ncand].used = false;
                        ncand++;
                    } else {
                        epoch++;
                    }
                } else {
                    epoch++;
                }
            } else {
                inst_epoch[cur] = epoch;
            }
        }
        if (ncand < 2u) { continue; }

        for (uint32_t i = 0u; i < ncand; i++) {
            if (cands[i].used) { continue; }
            ZeusIrType ty = cands[i].ty;
            uint32_t eb = (ty == IR_F64) ? 8u : 4u;
            uint32_t vl = 16u / eb;
            if (i + vl > ncand) { continue; }

            /* Match vl consecutive stores in cands[i..i+vl-1] (no unrelated intervening stores!) */
            uint32_t base = cands[i].base;
            uint32_t ep = cands[i].epoch;
            int64_t min_off = cands[i].off;
            bool grp_ok = true;
            for (uint32_t k = 1u; k < vl; k++) {
                if (cands[i + k].used || cands[i + k].ty != ty ||
                    cands[i + k].base != base || cands[i + k].epoch != ep) {
                    grp_ok = false; break;
                }
                if (cands[i + k].off < min_off) { min_off = cands[i + k].off; }
            }
            if (!grp_ok) { continue; }

            uint32_t lane_st[4] = { ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE };
            uint32_t lane_val[4] = { ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE };
            for (uint32_t k = 0u; k < vl; k++) {
                int64_t rel = cands[i + k].off - min_off;
                if (rel < 0 || (rel % (int64_t)eb) != 0) { grp_ok = false; break; }
                uint32_t lane = (uint32_t)(rel / (int64_t)eb);
                if (lane >= vl || lane_st[lane] != ZEUS_IR_NONE) { grp_ok = false; break; }
                lane_st[lane] = cands[i + k].id;
                lane_val[lane] = fn->insts[cands[i + k].id].b;
            }
            if (!grp_ok) { continue; }

            /* Verify no intervening IR_LOAD/IR_VLOAD/store/barrier between first_st_id
             * and last_st_id can observe any earlier store in lane_st[0..vl-1] being sunk. */
            uint32_t first_st_id = cands[i].id;
            uint32_t last_st_id = cands[i + vl - 1u].id;
            uint32_t scan = fn->insts[first_st_id].next_inst;
            while (scan != ZEUS_IR_NONE && scan != last_st_id && grp_ok) {
                if (!slp_is_group_store(lane_st, vl, scan)) {
                    const ZeusIrInst *si = &fn->insts[scan];
                    if (si->is_volatile || si->op == IR_STORE || si->op == IR_VSTORE ||
                        si->op == IR_CALL || zeus_ir_op_is_atomic(si->op) ||
                        si->op == IR_DYN_ALLOCA || si->op == IR_VA_START || si->op == IR_VA_ARG) {
                        grp_ok = false;
                        break;
                    }
                    if (si->op == IR_LOAD) {
                        if (scan >= orig_ninst) { grp_ok = false; break; }
                        uint32_t lb = ZEUS_IR_NONE;
                        int64_t lo = 0;
                        zeus_opt_decompose_ptr_offset(fn, si->a, &lb, &lo);
                        int64_t lbytes = (int64_t)(zeus_ir_type_bits(si->type, target) / 8u);
                        if (lbytes <= 0) { lbytes = 1; }
                        if (lb >= fn->inst_count) { grp_ok = false; break; }
                        for (uint32_t k = 0u; k < vl; k++) {
                            if (inst_pos[lane_st[k]] < inst_pos[scan]) {
                                if (!slp_ranges_strictly_disjoint(
                                        fn, &slp_aa, base, min_off + (int64_t)(k * eb), (int64_t)eb,
                                        lb, lo, lbytes)) {
                                    grp_ok = false;
                                    break;
                                }
                            }
                        }
                    } else if (si->op == IR_VLOAD) {
                        uint32_t lb = ZEUS_IR_NONE;
                        int64_t lo = 0;
                        zeus_opt_decompose_ptr_offset(fn, si->a, &lb, &lo);
                        if (lb >= fn->inst_count ||
                            !slp_ranges_strictly_disjoint(fn, &slp_aa, base, min_off, 16, lb, lo, 16)) {
                            grp_ok = false;
                            break;
                        }
                    }
                }
                scan = fn->insts[scan].next_inst;
            }
            if (!grp_ok || scan != last_st_id) { continue; }

            SlpCtx sc;
            sc.fn = fn;
            sc.target = target;
            sc.aa = &slp_aa;
            sc.bb = b;
            sc.elem_ty = ty;
            sc.vec_ty = (ty == IR_I32) ? IR_V4I32 : (ty == IR_F32 ? IR_V4F32 : IR_V2F64);
            sc.vl = vl;
            sc.eb = eb;
            sc.dst_base = base;
            sc.dst_off0 = min_off;
            sc.first_st_pos = cands[i].pos;
            sc.last_st_pos = cands[i + vl - 1u].pos;
            sc.last_st_id = cands[i + vl - 1u].id;
            sc.inst_pos = inst_pos;
            sc.inst_epoch = inst_epoch;
            sc.cur_epoch = ep;
            sc.orig_ninst = orig_ninst;
            sc.has_work = false;
            for (uint32_t k = 0u; k < vl; k++) { sc.st_ids[k] = lane_st[k]; }

            if (!slp_match_tree(&sc, lane_val, 0u) || !sc.has_work) {
                continue;
            }

            uint32_t vres = slp_emit_tree(&sc, lane_val);
            uint32_t dst_ptr0 = fn->insts[lane_st[0]].a;
            ZeusIrInst *vst = zeus_ir_alloc_inst(fn, IR_VSTORE, IR_VOID);
            vst->a = dst_ptr0;
            vst->b = vres;
            vst->imm_u64 = 0u;
            uint32_t vst_id = vst->id;
            zeus_ir_insert_before(fn, sc.last_st_id, vst_id);

            for (uint32_t k = 0u; k < vl; k++) {
                zeus_ir_unlink_inst(fn, lane_st[k]);
                cands[i + k].used = true;
            }
            changed = true;
            i += vl - 1u;
        }
    }
    return changed;
}

