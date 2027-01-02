#include "backend/arm64/arm64_internal.h"


void zeus_a64_cg_pool_free(Arm64CgPool *p) {
    free(p->val_off);
    free(p->alloca_off);
    free(p->use_count);
    free(p->skip_inst);
    free(p->bb_offsets);
    free(p->fixes);
    free(p->param_locs);
    zeus_arena_free(&p->ra_arena);
    memset(p, 0, sizeof(*p));
}

bool zeus_a64_cg_pool_ensure(Arm64CgPool *p, uint32_t ninst, uint32_t nbb, uint32_t nparam) {
    if (ninst > p->inst_cap) {
        uint32_t cap = p->inst_cap != 0u ? p->inst_cap : 128u;
        while (cap < ninst) { cap *= 2u; }
        free(p->val_off);
        free(p->alloca_off);
        free(p->use_count);
        free(p->skip_inst);
        p->inst_cap = 0u;
        p->val_off = (uint32_t *)malloc(sizeof(uint32_t) * cap);
        p->alloca_off = (uint32_t *)malloc(sizeof(uint32_t) * cap);
        p->use_count = (uint32_t *)malloc(sizeof(uint32_t) * cap);
        p->skip_inst = (uint8_t *)malloc(cap);
        if (!p->val_off || !p->alloca_off || !p->use_count || !p->skip_inst) { return false; }
        p->inst_cap = cap;
    }
    if (nbb > p->bb_cap) {
        uint32_t cap = p->bb_cap != 0u ? p->bb_cap : 32u;
        while (cap < nbb) { cap *= 2u; }
        free(p->bb_offsets);
        p->bb_cap = 0u;
        p->bb_offsets = (size_t *)malloc(sizeof(size_t) * cap);
        if (!p->bb_offsets) { return false; }
        p->bb_cap = cap;
    }
    if (nparam > p->param_cap) {
        uint32_t cap = p->param_cap != 0u ? p->param_cap : 16u;
        while (cap < nparam) { cap *= 2u; }
        free(p->param_locs);
        p->param_cap = 0u;
        p->param_locs = (ArgLoc *)malloc(sizeof(ArgLoc) * cap);
        if (!p->param_locs) { return false; }
        p->param_cap = cap;
    }
    if (ninst > 0u) {
        memset(p->val_off, 0xff, sizeof(uint32_t) * ninst);
        memset(p->alloca_off, 0xff, sizeof(uint32_t) * ninst);
        memset(p->use_count, 0, sizeof(uint32_t) * ninst);
        memset(p->skip_inst, 0, ninst);
    }
    if (nparam > 0u) {
        memset(p->param_locs, 0, sizeof(ArgLoc) * nparam);
    }
    return true;
}

bool zeus_a64_add_branch_fix_bit(Arm64FnGen *g, size_t code_offset, uint32_t target_bb,
                                BranchFixKind kind, uint32_t reg, uint32_t bit, Arm64Cond cond) {
    if (g->fix_count >= g->fix_cap) {
        size_t next_cap = g->fix_cap != 0u ? g->fix_cap * 2u : 32u;
        BranchFix *next = (BranchFix *)realloc(g->fixes, sizeof(BranchFix) * next_cap);
        if (next == NULL) {
            return false;
        }
        g->fixes = next;
        g->fix_cap = next_cap;
    }
    BranchFix *f = &g->fixes[g->fix_count++];
    f->code_offset = code_offset;
    f->base_offset = 0u;
    f->target_bb = target_bb;
    f->kind = kind;
    f->reg = reg;
    f->bit = bit;
    f->cond = cond;
    return true;
}

bool zeus_a64_add_jtable_fix(Arm64FnGen *g, size_t entry_offset, size_t table_base, uint32_t target_bb) {
    if (!zeus_a64_add_branch_fix_bit(g, entry_offset, target_bb, BFIX_JTABLE32, 0u, 0u, ARM64_COND_AL)) {
        return false;
    }
    g->fixes[g->fix_count - 1u].base_offset = table_base;
    return true;
}

bool zeus_a64_add_branch_fix(Arm64FnGen *g, size_t code_offset, uint32_t target_bb,
                           BranchFixKind kind, uint32_t reg, Arm64Cond cond) {
    return zeus_a64_add_branch_fix_bit(g, code_offset, target_bb, kind, reg, 0u, cond);
}

/* Shared ARM64 argument locator for both callers (IR_CALL) and callees (prologue). */
uint32_t zeus_a64_compute_arg_locs_ex(const ZeusTarget *target, const ZeusAbiType *abis,
                                    uint32_t arg_count, bool is_variadic, uint32_t fixed_count,
                                    ArgLoc *out_locs, uint32_t *out_ngr, uint32_t *out_nsr) {
    uint32_t ngr = 0u;
    uint32_t nsr = 0u;
    uint32_t stack_off = 0u;

    for (uint32_t i = 0u; i < arg_count; i++) {
        const ZeusAbiType *a = &abis[i];
        bool is_var_arg = is_variadic && (i >= fixed_count);
        bool force_stack = is_var_arg && target->varargs_on_stack;
        ArgLoc loc;
        memset(&loc, 0, sizeof(loc));

        if (a->kind == ABI_SCALAR) {
            bool is_fp = zeus_ir_type_is_float(a->scalar_ty) &&
                         !(target->abi == ZEUS_ABI_ARM64_WIN64 && is_var_arg);
            uint32_t sz = ir_type_bytes(a->scalar_ty);
            if (!force_stack && is_fp && nsr < 8u) {
                loc.kind = ARG_FP_REG;
                loc.reg_idx = nsr++;
                loc.reg_count = 1u;
                loc.size = sz;
                loc.is_f64 = (a->scalar_ty == IR_F64);
            } else if (!force_stack && !is_fp && ngr < 8u) {
                loc.kind = ARG_GP_REG;
                loc.reg_idx = ngr++;
                loc.reg_count = 1u;
                loc.size = sz;
            } else {
                uint32_t slot_align = (target->varargs_on_stack && !is_var_arg) ? sz : 8u;
                uint32_t slot_step = (target->varargs_on_stack && !is_var_arg) ? sz : 8u;
                if (slot_align < 1u) { slot_align = 1u; }
                stack_off = align_u32(stack_off, slot_align);
                loc.kind = ARG_STACK_SCALAR;
                loc.stack_off = stack_off;
                loc.size = is_var_arg ? 8u : sz;
                loc.is_f64 = (a->scalar_ty == IR_F64);
                stack_off += slot_step;
            }
        } else if (a->kind == ABI_STRUCT_HFA &&
                   !(target->abi == ZEUS_ABI_ARM64_WIN64 && is_var_arg)) {
            uint32_t cnt = a->hfa_count;
            uint32_t elem_sz = a->hfa_is_f128 ? 16u : (a->hfa_is_f64 ? 8u : 4u);
            if (!force_stack && nsr + cnt <= 8u) {
                loc.kind = ARG_FP_REG;
                loc.reg_idx = nsr;
                loc.reg_count = cnt;
                loc.size = a->size;
                loc.is_f64 = a->hfa_is_f64;
                loc.is_f128 = a->hfa_is_f128;
                nsr += cnt;
            } else {
                if (!force_stack) { nsr = 8u; }
                uint32_t al = a->hfa_is_f128 ? 16u : ((target->varargs_on_stack && !is_var_arg) ? elem_sz : 8u);
                stack_off = align_u32(stack_off, al);
                loc.kind = ARG_STACK_MEM;
                loc.stack_off = stack_off;
                loc.size = a->size;
                stack_off += (target->varargs_on_stack && !is_var_arg)
                                 ? a->size
                                 : align_u32(a->size, 8u);
            }
        } else if (a->kind == ABI_STRUCT_REGS ||
                   (a->kind == ABI_STRUCT_HFA && target->abi == ZEUS_ABI_ARM64_WIN64 &&
                    is_var_arg && a->size <= 16u)) {
            uint32_t nregs = a->size <= 8u ? 1u : 2u;
            /* AAPCS64 Rule C.8 (Linux & Windows ARM64): 16-byte aligned composite arguments
             * round NGRN up to the next even register. Apple Darwin ARM64 omits this rounding. */
            if (!force_stack && target->abi != ZEUS_ABI_ARM64_DARWIN &&
                a->align >= 16u && (ngr & 1u) != 0u) {
                ngr++;
            }
            if (!force_stack && ngr + nregs <= 8u) {
                loc.kind = ARG_GP_REG;
                loc.reg_idx = ngr;
                loc.reg_count = nregs;
                loc.size = a->size;
                ngr += nregs;
            } else {
                if (!force_stack) { ngr = 8u; }
                /* Even on Apple Darwin ARM64, non-HFA composite arguments on the stack
                 * are always rounded up to at least 8-byte alignment and 8-byte size
                 * (only fundamental scalars and HFAs pack sub-8-byte on the stack). */
                uint32_t al = a->align > 0u ? a->align : 1u;
                if (al < 8u) { al = 8u; }
                stack_off = align_u32(stack_off, al);
                loc.kind = ARG_STACK_MEM;
                loc.stack_off = stack_off;
                loc.size = a->size;
                stack_off += align_u32(a->size, 8u);
            }
        } else {
            if (!force_stack && ngr < 8u) {
                loc.kind = ARG_GP_PTR;
                loc.reg_idx = ngr++;
                loc.reg_count = 1u;
                loc.size = a->size;
            } else {
                stack_off = align_u32(stack_off, 8u);
                loc.kind = ARG_STACK_PTR;
                loc.stack_off = stack_off;
                loc.size = a->size;
                stack_off += 8u;
            }
        }

        if (out_locs != NULL) {
            out_locs[i] = loc;
        }
    }

    if (out_ngr != NULL) { *out_ngr = ngr; }
    if (out_nsr != NULL) { *out_nsr = nsr; }
    return stack_off;
}

uint32_t zeus_a64_compute_arg_locs(const ZeusTarget *target, const ZeusAbiType *abis,
                                 uint32_t arg_count, bool is_variadic, uint32_t fixed_count,
                                 ArgLoc *out_locs) {
    return zeus_a64_compute_arg_locs_ex(target, abis, arg_count, is_variadic, fixed_count,
                               out_locs, NULL, NULL);
}

/* Darwin ARM64 ABI requires callers (for register args) and callees (for return values)
 * to sign-extend signed sub-32-bit integers and zero-extend unsigned sub-32-bit integers
 * to 32 bits. Safe and compliant on all ARM64 ABIs. */
bool zeus_a64_emit_abi_extend_narrow(ZeusObjImage *obj, ZeusIrType ty, bool is_signed, uint32_t reg) {
    if (ty == IR_I8) {
        return emit32(obj, is_signed ? arm64_sxtb(false, reg, reg) : arm64_uxtb(reg, reg));
    }
    if (ty == IR_I16) {
        return emit32(obj, is_signed ? arm64_sxth(false, reg, reg) : arm64_uxth(reg, reg));
    }
    return true;
}

/* Scratch helpers use ONLY x16/x17 so x12..x15 and x19..x28 are NEVER clobbered! */
bool zeus_a64_emit_reg_add_imm(ZeusObjImage *obj, uint32_t rd, uint32_t rn, uint32_t off, bool is_sub) {
    if (off == 0u) {
        if (rd != rn) {
            return emit32(obj, (rd == ARM64_SP || rn == ARM64_SP)
                                   ? arm64_mov_sp(rd, rn)
                                   : arm64_mov_reg(true, rd, rn));
        }
        return true;
    }
    if (off <= 0xfffu) {
        return emit32(obj, is_sub ? arm64_sub_imm(true, rd, rn, off, false)
                                  : arm64_add_imm(true, rd, rn, off, false));
    }
    if (!arm64_emit_mov_imm64(&obj->text, ARM64_X16, (uint64_t)off)) {
        return false;
    }
    uint32_t base_r = rn;
    if (rn == ARM64_SP) {
        if (!emit32(obj, arm64_mov_sp(ARM64_X17, ARM64_SP))) { return false; }
        base_r = ARM64_X17;
    }
    uint32_t dest_r = (rd == ARM64_SP) ? ARM64_X17 : rd;
    if (!emit32(obj, is_sub ? arm64_sub_reg(true, dest_r, base_r, ARM64_X16)
                            : arm64_add_reg(true, dest_r, base_r, ARM64_X16))) {
        return false;
    }
    if (rd == ARM64_SP) {
        return emit32(obj, arm64_mov_sp(ARM64_SP, ARM64_X17));
    }
    return true;
}

bool zeus_a64_emit_load_base(ZeusObjImage *obj, uint32_t bytes, uint32_t rt, uint32_t base, uint32_t off) {
    uint32_t max_uoff = 0xfffu * bytes;
    if ((off & (bytes - 1u)) == 0u && off <= max_uoff) {
        return emit32(obj, arm64_ldr_uoff(bytes, rt, base, off));
    }
    if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X16, base, off, false)) {
        return false;
    }
    return emit32(obj, arm64_ldr_uoff(bytes, rt, ARM64_X16, 0u));
}

bool zeus_a64_emit_store_base(ZeusObjImage *obj, uint32_t bytes, uint32_t rt, uint32_t base, uint32_t off) {
    uint32_t max_uoff = 0xfffu * bytes;
    if ((off & (bytes - 1u)) == 0u && off <= max_uoff) {
        return emit32(obj, arm64_str_uoff(bytes, rt, base, off));
    }
    if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X16, base, off, false)) {
        return false;
    }
    return emit32(obj, arm64_str_uoff(bytes, rt, ARM64_X16, 0u));
}

bool zeus_a64_emit_load_sp64(ZeusObjImage *obj, uint32_t rt, uint32_t sp_off) {
    return zeus_a64_emit_load_base(obj, 8u, rt, ARM64_SP, sp_off);
}

bool zeus_a64_emit_store_sp64(ZeusObjImage *obj, uint32_t rt, uint32_t sp_off) {
    return zeus_a64_emit_store_base(obj, 8u, rt, ARM64_SP, sp_off);
}

static bool emit_load_fp_sp(ZeusObjImage *obj, bool is_f64, uint32_t vt, uint32_t sp_off) {
    uint32_t bytes = is_f64 ? 8u : 4u;
    if ((sp_off & (bytes - 1u)) == 0u && sp_off <= 0xfffu * bytes) {
        return emit32(obj, arm64_ldr_fp_uoff(is_f64, vt, ARM64_SP, sp_off));
    }
    if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X16, ARM64_SP, sp_off, false)) { return false; }
    return emit32(obj, arm64_ldr_fp_uoff(is_f64, vt, ARM64_X16, 0u));
}

static bool emit_store_fp_sp(ZeusObjImage *obj, bool is_f64, uint32_t vt, uint32_t sp_off) {
    uint32_t bytes = is_f64 ? 8u : 4u;
    if ((sp_off & (bytes - 1u)) == 0u && sp_off <= 0xfffu * bytes) {
        return emit32(obj, arm64_str_fp_uoff(is_f64, vt, ARM64_SP, sp_off));
    }
    if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X16, ARM64_SP, sp_off, false)) { return false; }
    return emit32(obj, arm64_str_fp_uoff(is_f64, vt, ARM64_X16, 0u));
}

/* Copy exact `size` bytes from [src_reg] to [dst_reg] using ONLY x16/x17. */
bool zeus_a64_emit_memcpy_regs(ZeusObjImage *obj, uint32_t dst_reg, uint32_t src_reg, uint32_t size) {
    uint32_t off = 0u;
    if (size > 64u) {
        uint32_t bulk = size & ~7u;
        if (!emit32(obj, arm64_movz(true, ARM64_X16, (uint16_t)(bulk & 0xffffu), 0u))) { return false; }
        if ((bulk >> 16) != 0u &&
            !emit32(obj, arm64_movk(true, ARM64_X16, (uint16_t)((bulk >> 16) & 0xffffu), 1u))) {
            return false;
        }
        size_t loop_pc = obj->text.len;
        if (!emit32(obj, arm64_sub_imm(true, ARM64_X16, ARM64_X16, 8u, false)) ||
            !emit32(obj, arm64_ldr_reg(8u, ARM64_X17, src_reg, ARM64_X16, 3u, false)) ||
            !emit32(obj, arm64_str_reg(8u, ARM64_X17, dst_reg, ARM64_X16, 3u, false))) {
            return false;
        }
        int32_t rel_insns = (int32_t)(((int64_t)loop_pc - (int64_t)obj->text.len) / 4);
        if (!emit32(obj, arm64_cbnz(true, ARM64_X16, rel_insns))) { return false; }
        off = bulk;
    }
    while (off + 8u <= size) {
        if (!zeus_a64_emit_load_base(obj, 8u, ARM64_X17, src_reg, off) ||
            !zeus_a64_emit_store_base(obj, 8u, ARM64_X17, dst_reg, off)) {
            return false;
        }
        off += 8u;
    }
    while (off + 4u <= size) {
        if (!zeus_a64_emit_load_base(obj, 4u, ARM64_X17, src_reg, off) ||
            !zeus_a64_emit_store_base(obj, 4u, ARM64_X17, dst_reg, off)) {
            return false;
        }
        off += 4u;
    }
    while (off < size) {
        if (!zeus_a64_emit_load_base(obj, 1u, ARM64_X17, src_reg, off) ||
            !zeus_a64_emit_store_base(obj, 1u, ARM64_X17, dst_reg, off)) {
            return false;
        }
        off++;
    }
    return true;
}

static bool arm64_val_already_zext64(const ZeusIrFunc *fn, uint32_t id, ZeusIrType src_ty,
                                     uint32_t *vis, uint32_t vis_cnt) {
    if (id >= fn->inst_count) { return false; }
    for (uint32_t i = 0u; i < vis_cnt; i++) {
        if (vis[i] == id) { return true; }
    }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->op == IR_LOAD &&
        (ins->type == IR_I8 || ins->type == IR_I16 || ins->type == IR_I32)) {
        return true;
    }
    if (src_ty == IR_I16 && ins->type == IR_I16 && ins->op == IR_BSWAP) {
        return true;
    }
    if (src_ty == IR_I32 && ins->type == IR_I32) {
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
            case IR_ICMP:
            case IR_FCMP:
            case IR_SELECT:
            case IR_SEXT:
            case IR_ZEXT:
            case IR_TRUNC:
            case IR_CLZ:
            case IR_CTZ:
            case IR_POPCNT:
            case IR_BSWAP:
            case IR_FPTOSI:
            case IR_FPTOUI:
                return true;
            default:
                break;
        }
    }
    uint64_t max_v = (src_ty == IR_I8) ? 0xffu : ((src_ty == IR_I16) ? 0xffffu : UINT32_MAX);
    if (ins->op == IR_CONST_I && ins->imm_u64 <= max_v) {
        return true;
    }
    if (ins->op == IR_PHI && ins->arg_count > 0u && vis_cnt < 6u) {
        vis[vis_cnt] = id;
        for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
            uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
            if (!arm64_val_already_zext64(fn, pv, src_ty, vis, vis_cnt + 1u)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

uint32_t zeus_a64_arm64_noop_alias(const ZeusIrFunc *fn, uint32_t v) {
    for (uint32_t guard = 0u; guard < 16u && v < fn->inst_count; guard++) {
        const ZeusIrInst *ins = &fn->insts[v];
        if (((ins->op == IR_PTRTOINT && ins->type == IR_I64 &&
              ins->a < fn->inst_count && fn->insts[ins->a].type == IR_PTR) ||
             (ins->op == IR_INTTOPTR && ins->type == IR_PTR &&
              ins->a < fn->inst_count && fn->insts[ins->a].type == IR_I64)) &&
            fn->insts[ins->a].op != IR_ALLOCA) {
            v = ins->a;
            continue;
        }
        /* ARM64 LDRB/LDRH/LDR W (and PHI cycles of them) already zero-extend all 64 bits */
        if (ins->op == IR_ZEXT && ins->a < fn->inst_count &&
            (fn->insts[ins->a].type == IR_I8 || fn->insts[ins->a].type == IR_I16 ||
             fn->insts[ins->a].type == IR_I32)) {
            uint32_t vis[6];
            if (arm64_val_already_zext64(fn, ins->a, fn->insts[ins->a].type, vis, 0u)) {
                v = ins->a;
                continue;
            }
        }
        break;
    }
    return v;
}

bool zeus_a64_emit_load_val(Arm64FnGen *g, uint32_t val_id, uint32_t reg) {
    val_id = resolve_alias(g, val_id);
    ZEUS_ASSERT(val_id < g->fn->inst_count);
    const ZeusIrInst *ins = &g->fn->insts[val_id];
    int8_t r = val_reg_resolved(g, val_id);
    if (r >= 0) {
        if (zeus_ir_type_is_float(ins->type)) {
            return emit32(g->obj, arm64_fmov_fp_to_gp(ins->type == IR_F64, reg, (uint32_t)r));
        }
        if ((uint32_t)r != reg) {
            return emit32(g->obj, arm64_mov_reg(true, reg, (uint32_t)r));
        }
        return true;
    }
    ZeusIrOp op = (ZeusIrOp)ins->op;
    if (op == IR_ALLOCA) {
        if (ins->a > 16u && (ins->a & (ins->a - 1u)) == 0u) {
            uint64_t mask = ~(uint64_t)(ins->a - 1u);
            uint32_t n = 0u, immr = 0u, imms = 0u;
            if (arm64_encode_bitmask_run(true, mask, &n, &immr, &imms)) {
                return zeus_a64_emit_reg_add_imm(g->obj, reg, g->fp_base,
                                        g->alloca_off[val_id] + (ins->a - 1u), false) &&
                       emit32(g->obj, arm64_and_imm_raw(true, reg, reg, n, immr, imms));
            }
        }
        return zeus_a64_emit_reg_add_imm(g->obj, reg, g->fp_base, g->alloca_off[val_id], false);
    }
    if (g->use_regalloc &&
        (op == IR_CONST_I || op == IR_CONST_F || op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR)) {
        if (op == IR_SYM_ADDR) {
            uint32_t sym_idx = zeus_obj_intern_sym(g->obj, ins->sym);
            size_t adrp_off = g->obj->text.len;
            if (!emit32(g->obj, arm64_adrp(reg, 0)) ||
                !zeus_obj_add_reloc(g->obj, ZEUS_SEC_TEXT, adrp_off, sym_idx,
                                   ZEUS_RELOC_ARM64_ADRP21, 0)) {
                return false;
            }
            size_t add_off = g->obj->text.len;
            return emit32(g->obj, arm64_add_imm(true, reg, reg, 0u, false)) &&
                   zeus_obj_add_reloc(g->obj, ZEUS_SEC_TEXT, add_off, sym_idx,
                                     ZEUS_RELOC_ARM64_ADD_LO12, 0);
        }
        if (op == IR_GLOBAL_ADDR) {
            uint32_t sym_idx = zeus_obj_intern_sym(g->obj, ins->sym);
            size_t adrp_off = g->obj->text.len;
            if (!emit32(g->obj, arm64_adrp(reg, 0)) ||
                !zeus_obj_add_reloc(g->obj, ZEUS_SEC_TEXT, adrp_off, sym_idx,
                                   ZEUS_RELOC_ARM64_GOT_ADRP, 0)) {
                return false;
            }
            size_t ldr_off = g->obj->text.len;
            return emit32(g->obj, arm64_ldr_uoff(8u, reg, reg, 0u)) &&
                   zeus_obj_add_reloc(g->obj, ZEUS_SEC_TEXT, ldr_off, sym_idx,
                                     ZEUS_RELOC_ARM64_GOT_LD64, 0);
        }
        if (op == IR_CONST_I && !ir_type_is_64(ins->type) &&
            (~(uint32_t)ins->imm_u64) <= 0xffffu) {
            return emit32(g->obj, arm64_movn(false, reg, (uint16_t)(~(uint32_t)ins->imm_u64), 0u));
        }
        return arm64_emit_mov_imm64(&g->obj->text, reg, ins->imm_u64);
    }
    /* Peephole: elide adjacent `STR Xreg, [SP, #off]; LDR Xreg, [SP, #off]` and
     * forward `STR Xsrc, [SP, #off]; LDR Xreg, [SP, #off]` -> `MOV Xreg, Xsrc`. */
    uint32_t sp_off = g->val_off[val_id];
    if (g->obj->text.len >= 4u && g->obj->text.len > g->last_label_off &&
        (sp_off & 7u) == 0u && sp_off <= 0xfffu * 8u) {
        uint32_t prev_w = zeus_read_le32(g->obj->text.data + g->obj->text.len - 4u);
        if ((prev_w & ~31u) == arm64_str_uoff(8u, 0u, g->fp_base, sp_off)) {
            uint32_t src_reg = prev_w & 31u;
            if (src_reg == reg) {
                return true;
            }
            return emit32(g->obj, arm64_mov_reg(true, reg, src_reg));
        }
    }
    return zeus_a64_emit_load_base(g->obj, 8u, reg, g->fp_base, sp_off);
}

bool zeus_a64_emit_load_val_fp(Arm64FnGen *g, uint32_t val_id, bool is_f64, uint32_t vreg) {
    int8_t r = val_reg(g, val_id);
    if (r >= 0 && zeus_ir_type_is_float(g->fn->insts[val_id].type)) {
        if ((uint32_t)r != vreg) {
            return emit32(g->obj, arm64_fmov_reg(is_f64, vreg, (uint32_t)r));
        }
        return true;
    }
    if (is_remat_const(g, val_id) &&
        (g->fn->insts[val_id].op == IR_CONST_F || g->fn->insts[val_id].op == IR_CONST_I) &&
        g->fn->insts[val_id].imm_u64 == 0u) {
        return emit32(g->obj, arm64_fmov_gp_to_fp(is_f64, vreg, ARM64_XZR));
    }
    if (!zeus_a64_emit_load_val(g, val_id, ARM64_X9)) {
        return false;
    }
    return emit32(g->obj, arm64_fmov_gp_to_fp(is_f64, vreg, ARM64_X9));
}

bool zeus_a64_emit_store_val_fp(Arm64FnGen *g, uint32_t val_id, bool is_f64, uint32_t vreg) {
    int8_t r = val_reg(g, val_id);
    if (r >= 0) {
        if ((uint32_t)r != vreg) {
            return emit32(g->obj, arm64_fmov_reg(is_f64, (uint32_t)r, vreg));
        }
        return true;
    }
    if (!emit32(g->obj, arm64_fmov_fp_to_gp(is_f64, ARM64_X9, vreg))) {
        return false;
    }
    return zeus_a64_emit_store_base(g->obj, 8u, ARM64_X9, g->fp_base, g->val_off[val_id]);
}

bool zeus_a64_emit_load_val_vec(Arm64FnGen *g, uint32_t val_id, uint32_t vreg) {
    int8_t r = val_reg(g, val_id);
    if (r >= 0) {
        if ((uint32_t)r != vreg) {
            return emit32(g->obj, arm64_vec_mov(vreg, (uint32_t)r));
        }
        return true;
    }
    uint32_t off = g->val_off[val_id];
    if (off <= 65520u && (off & 15u) == 0u) {
        return emit32(g->obj, arm64_ldr_q_uoff(vreg, g->fp_base, off));
    }
    return zeus_a64_emit_reg_add_imm(g->obj, ARM64_X16, g->fp_base, off, false) &&
           emit32(g->obj, arm64_ldr_q_uoff(vreg, ARM64_X16, 0u));
}

bool zeus_a64_emit_store_val_vec(Arm64FnGen *g, uint32_t val_id, uint32_t vreg) {
    int8_t r = val_reg(g, val_id);
    if (r >= 0) {
        if ((uint32_t)r != vreg) {
            return emit32(g->obj, arm64_vec_mov((uint32_t)r, vreg));
        }
        return true;
    }
    uint32_t off = g->val_off[val_id];
    if (off <= 65520u && (off & 15u) == 0u) {
        return emit32(g->obj, arm64_str_q_uoff(vreg, g->fp_base, off));
    }
    return zeus_a64_emit_reg_add_imm(g->obj, ARM64_X16, g->fp_base, off, false) &&
           emit32(g->obj, arm64_str_q_uoff(vreg, ARM64_X16, 0u));
}

bool zeus_a64_emit_epilogue_only(Arm64FnGen *g) {
    ZeusObjImage *obj = g->obj;
    if (g->is_frameless) {
        return true;
    }
    if (g->fn->has_dyn_alloca) {
        if (!emit32(obj, arm64_mov_sp(ARM64_SP, 28u))) { return false; }
    }
    if (g->omit_fp_lr) {
        bool post_pair = (g->saved_gp_cnt >= 2u && g->save_area_off == 0u &&
                          g->frame_size > 0u && g->frame_size <= 504u);
        uint32_t i = post_pair ? 2u : 0u;
        uint32_t soff = g->save_area_off + (post_pair ? 16u : 0u);
        while (i + 1u < g->saved_gp_cnt && soff <= 504u) {
            if (!emit32(obj, arm64_ldp_off(g->saved_gp[i], g->saved_gp[i + 1u],
                                           ARM64_SP, (int32_t)soff))) {
                return false;
            }
            soff += 16u;
            i += 2u;
        }
        for (; i < g->saved_gp_cnt; i++) {
            if (!zeus_a64_emit_load_sp64(obj, g->saved_gp[i], soff)) { return false; }
            soff += 8u;
        }
        for (uint32_t fi = 0u; fi < g->saved_fp_cnt; fi++) {
            if (!emit_load_fp_sp(obj, true, g->saved_fp[fi], soff)) { return false; }
            soff += 8u;
        }
        if (post_pair) {
            return emit32(obj, arm64_ldp_post(g->saved_gp[0], g->saved_gp[1],
                                              ARM64_SP, (int32_t)g->frame_size));
        }
        if (g->frame_size > 0u &&
            !zeus_a64_emit_reg_add_imm(obj, ARM64_SP, ARM64_SP, g->frame_size, false)) {
            return false;
        }
        return true;
    }
    uint32_t soff = g->save_area_off;
    uint32_t i = 0u;
    while (i + 1u < g->saved_gp_cnt && soff <= 504u) {
        if (!emit32(obj, arm64_ldp_off(g->saved_gp[i], g->saved_gp[i + 1u],
                                       ARM64_SP, (int32_t)soff))) {
            return false;
        }
        soff += 16u;
        i += 2u;
    }
    for (; i < g->saved_gp_cnt; i++) {
        if (!zeus_a64_emit_load_sp64(obj, g->saved_gp[i], soff)) { return false; }
        soff += 8u;
    }
    for (uint32_t fi = 0u; fi < g->saved_fp_cnt; fi++) {
        if (!emit_load_fp_sp(obj, true, g->saved_fp[fi], soff)) { return false; }
        soff += 8u;
    }
    if (g->fast_frame) {
        int32_t total_frame = (int32_t)(16u + g->frame_size);
        return emit32(obj, arm64_ldp_post(ARM64_FP, ARM64_LR, ARM64_SP, total_frame));
    }
    if (g->frame_size > 0u && !emit32(obj, arm64_mov_sp(ARM64_SP, ARM64_FP))) {
        return false;
    }
    if (!emit32(obj, arm64_ldp_post(ARM64_FP, ARM64_LR, ARM64_SP, 16))) {
        return false;
    }
    if (g->win_va_home) {
        return emit32(obj, arm64_add_imm(true, ARM64_SP, ARM64_SP, 64u, false));
    }
    return true;
}

bool zeus_a64_emit_prologue_body(Arm64FnGen *g, bool needs_sret) {
    ZeusObjImage *obj = g->obj;
    if (g->is_frameless) {
        return true;
    }
    if (g->omit_fp_lr) {
        bool pre_pair = (g->saved_gp_cnt >= 2u && g->save_area_off == 0u &&
                         g->frame_size > 0u && g->frame_size <= 504u);
        uint32_t i = 0u;
        uint32_t soff = g->save_area_off;
        if (pre_pair) {
            if (!emit32(obj, arm64_stp_pre(g->saved_gp[0], g->saved_gp[1],
                                           ARM64_SP, -(int32_t)g->frame_size))) {
                return false;
            }
            i = 2u;
            soff += 16u;
        } else if (g->frame_size > 0u &&
                   !zeus_a64_emit_reg_add_imm(obj, ARM64_SP, ARM64_SP, g->frame_size, true)) {
            return false;
        }
        while (i + 1u < g->saved_gp_cnt && soff <= 504u) {
            if (!emit32(obj, arm64_stp_off(g->saved_gp[i], g->saved_gp[i + 1u],
                                           ARM64_SP, (int32_t)soff))) {
                return false;
            }
            soff += 16u;
            i += 2u;
        }
        for (; i < g->saved_gp_cnt; i++) {
            if (!zeus_a64_emit_store_sp64(obj, g->saved_gp[i], soff)) { return false; }
            soff += 8u;
        }
        for (uint32_t fi = 0u; fi < g->saved_fp_cnt; fi++) {
            if (!emit_store_fp_sp(obj, true, g->saved_fp[fi], soff)) { return false; }
            soff += 8u;
        }
        if (needs_sret && !zeus_a64_emit_store_sp64(obj, ARM64_X8, g->sret_off)) {
            return false;
        }
        return true;
    }
    if (g->fast_frame) {
        int32_t total_frame = (int32_t)(16u + g->frame_size);
        if (!emit32(obj, arm64_stp_pre(ARM64_FP, ARM64_LR, ARM64_SP, -total_frame)) ||
            !emit32(obj, arm64_mov_sp(ARM64_FP, ARM64_SP))) {
            return false;
        }
    } else {
        if (g->win_va_home) {
            if (!emit32(obj, arm64_sub_imm(true, ARM64_SP, ARM64_SP, 64u, false))) {
                return false;
            }
            for (uint32_t r = g->va_fixed_ngr; r < 8u; r++) {
                if (!emit32(obj, arm64_str_uoff(8u, r, ARM64_SP, r * 8u))) {
                    return false;
                }
            }
        }
        if (!emit32(obj, arm64_stp_pre(ARM64_FP, ARM64_LR, ARM64_SP, -16)) ||
            !emit32(obj, arm64_mov_sp(ARM64_FP, ARM64_SP))) {
            return false;
        }
        bool sp_adjusted = false;
        if (g->frame_size >= 4096u) {
            if (g->target->needs_chkstk) {
                uint32_t words16 = g->frame_size / 16u;
                static const char k_chk_win[] = "__chkstk";
                ZeusStr chk_sym = { k_chk_win, 8u, zeus_hash_bytes_inline(k_chk_win, 8u) };
                uint32_t sidx = zeus_obj_intern_sym(obj, chk_sym);
                if (!arm64_emit_mov_imm64(&obj->text, ARM64_X15, (uint64_t)words16)) { return false; }
                size_t bl_off = obj->text.len;
                if (!emit32(obj, arm64_bl(0)) ||
                    !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, bl_off, sidx, ZEUS_RELOC_ARM64_CALL26, 0)) {
                    return false;
                }
            } else if (g->target->os == ZEUS_OS_DARWIN) {
                /* Darwin ARM64 stack probe: x9 = byte size, bl ___chkstk_darwin (preserves sp & arg regs) */
                static const char k_chk_darwin[] = "__chkstk_darwin";
                ZeusStr chk_sym = { k_chk_darwin, 15u, zeus_hash_bytes_inline(k_chk_darwin, 15u) };
                uint32_t sidx = zeus_obj_intern_sym(obj, chk_sym);
                if (!arm64_emit_mov_imm64(&obj->text, ARM64_X9, (uint64_t)g->frame_size)) { return false; }
                size_t bl_off = obj->text.len;
                if (!emit32(obj, arm64_bl(0)) ||
                    !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, bl_off, sidx, ZEUS_RELOC_ARM64_CALL26, 0)) {
                    return false;
                }
            } else if (g->target->os == ZEUS_OS_LINUX) {
                /* Linux ARM64 inline 4 KiB stack-probe loop (preserves x0..x8 & v0..v7; uses x9 scratch) */
                uint32_t pages_bytes = g->frame_size & ~4095u;
                uint32_t rem_bytes = g->frame_size & 4095u;
                if (!arm64_emit_mov_imm64(&obj->text, ARM64_X9, (uint64_t)pages_bytes) ||
                    !emit32(obj, arm64_sub_imm(true, ARM64_SP, ARM64_SP, 1u, true)) ||
                    !emit32(obj, arm64_str_uoff(8u, ARM64_XZR, ARM64_SP, 0u)) ||
                    !emit32(obj, arm64_sub_imm(true, ARM64_X9, ARM64_X9, 1u, true)) ||
                    !emit32(obj, arm64_cmp_imm_sh(true, ARM64_X9, 1u, true)) ||
                    !emit32(obj, arm64_b_cond(ARM64_COND_CS, -4))) {
                    return false;
                }
                if (rem_bytes > 0u) {
                    if (!emit32(obj, arm64_sub_imm(true, ARM64_SP, ARM64_SP, rem_bytes, false)) ||
                        !emit32(obj, arm64_str_uoff(8u, ARM64_XZR, ARM64_SP, 0u))) {
                        return false;
                    }
                }
                sp_adjusted = true;
            }
        }
        if (!sp_adjusted && g->frame_size > 0u &&
            !zeus_a64_emit_reg_add_imm(obj, ARM64_SP, ARM64_SP, g->frame_size, true)) {
            return false;
        }
    }
    uint32_t soff = g->save_area_off;
    uint32_t i = 0u;
    while (i + 1u < g->saved_gp_cnt && soff <= 504u) {
        if (!emit32(obj, arm64_stp_off(g->saved_gp[i], g->saved_gp[i + 1u],
                                       ARM64_SP, (int32_t)soff))) {
            return false;
        }
        soff += 16u;
        i += 2u;
    }
    for (; i < g->saved_gp_cnt; i++) {
        if (!zeus_a64_emit_store_sp64(obj, g->saved_gp[i], soff)) { return false; }
        soff += 8u;
    }
    for (uint32_t fi = 0u; fi < g->saved_fp_cnt; fi++) {
        if (!emit_store_fp_sp(obj, true, g->saved_fp[fi], soff)) { return false; }
        soff += 8u;
    }
    if (needs_sret && !zeus_a64_emit_store_sp64(obj, ARM64_X8, g->sret_off)) {
        return false;
    }
    if (g->fn->has_dyn_alloca) {
        if (!emit32(obj, arm64_mov_sp(28u, ARM64_SP))) { return false; }
    }
    return true;
}

bool zeus_a64_is_tail_call_inst(const Arm64FnGen *g, uint32_t cur, uint32_t out_stack_bytes) {
    const ZeusIrFunc *fn = g->fn;
    if (g->opt_level < ZEUS_OPT_O2 || g->has_live_allocas || g->has_setjmp ||
        fn->has_dyn_alloca || out_stack_bytes != 0u) {
        return false;
    }
    const ZeusIrInst *ins = &fn->insts[cur];
    if (ins->op != IR_CALL || ins->call->is_variadic || ins->next_inst == ZEUS_IR_NONE) {
        return false;
    }
    const ZeusIrInst *ret = &fn->insts[ins->next_inst];
    if (ret->op != IR_RET) { return false; }
    if (fn->ret_type == IR_VOID && ret->a == ZEUS_IR_NONE &&
        (ins->type == IR_VOID || ins->call->ret_abi.kind == ABI_SCALAR)) {
        return true;
    }
    if (ins->call->ret_abi.kind == ABI_SCALAR && fn->ret_abi.kind == ABI_SCALAR &&
        ret->a == cur && ins->type == fn->ret_type &&
        ((fn->ret_type != IR_I8 && fn->ret_type != IR_I16) ||
         ins->call->ret_abi.is_signed == fn->ret_abi.is_signed)) {
        return true;
    }
    /* Campaign 18 P10 (C18-R3): Sibling tail-call forwarding for ABI_STRUCT_INDIRECT
     * when callee writes directly into caller's IR_SRET_PTR (x8) and immediately returns it! */
    if (ins->call->ret_abi.kind == ABI_STRUCT_INDIRECT &&
        fn->ret_abi.kind == ABI_STRUCT_INDIRECT &&
        ins->call->ret_abi.size == fn->ret_abi.size &&
        g->sret_inst_id != ZEUS_IR_NONE &&
        ins->call_ret_ptr != ZEUS_IR_NONE &&
        resolve_alias(g, ins->call_ret_ptr) == g->sret_inst_id &&
        resolve_alias(g, ret->a) == g->sret_inst_id) {
        return true;
    }
    return false;
}

bool zeus_a64_reg_is_callee_saved_arm64(int8_t r, bool is_fp) {
    if (r < 0) { return false; }
    if (is_fp) { return r >= 8 && r <= 15; }
    return r >= 19 && r <= 28;
}

bool zeus_a64_block_is_frameless_safe(const Arm64FnGen *g, uint32_t bb,
                                    uint32_t deferred_arg_mask,
                                    uint32_t deferred_gp_mask, uint32_t deferred_fp_mask,
                                    bool require_ret) {
    const ZeusIrFunc *fn = g->fn;
    uint32_t last = fn->blocks[bb].last_inst;
    if (last == ZEUS_IR_NONE) { return false; }
    if (require_ret && fn->insts[last].op != IR_RET) { return false; }
    for (uint32_t cur = fn->blocks[bb].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op == IR_PHI || ins->op == IR_CALL || ins->op == IR_ALLOCA ||
            ins->op == IR_VA_START || ins->op == IR_VA_ARG ||
            ins->op == IR_TLS_ADDR || ins->op == IR_DYN_ALLOCA) {
            return false;
        }
        if (ins->op == IR_ARG) { continue; }
        /* Reject implicit v0..v2 scratch clobbers (IR_POPCNT / FP / SIMD) of deferred FP args */
        if ((deferred_fp_mask & ((1u << 0u) | (1u << 1u) | (1u << 2u))) != 0u &&
            (ins->op == IR_POPCNT || ins->op == IR_FCMP || ins->op == IR_VSTORE ||
             ins->op == IR_FPTOSI || ins->op == IR_FPTOUI ||
             zeus_ir_type_is_float(ins->type) || zeus_ir_type_is_vec(ins->type) ||
             (ins->a < fn->inst_count &&
              (zeus_ir_type_is_float(fn->insts[ins->a].type) ||
               zeus_ir_type_is_vec(fn->insts[ins->a].type))) ||
             (ins->b < fn->inst_count &&
              (zeus_ir_type_is_float(fn->insts[ins->b].type) ||
               zeus_ir_type_is_vec(fn->insts[ins->b].type))))) {
            return false;
        }
        if (ins->type != IR_VOID && zeus_a64_arm64_noop_alias(fn, cur) == cur &&
            !is_remat_const(g, cur) && g->skip_inst[cur] != 1u && g->skip_inst[cur] != 2u) {
            bool fused_cmp = ((ins->op == IR_ICMP || ins->op == IR_FCMP) &&
                              g->use_count[cur] == 1u && ins->next_inst != ZEUS_IR_NONE &&
                              fn->insts[ins->next_inst].op == IR_BR &&
                              fn->insts[ins->next_inst].a == cur);
            if (!fused_cmp) {
                int8_t r = val_reg(g, cur);
                bool fp = zeus_ir_type_is_float(ins->type) || zeus_ir_type_is_vec(ins->type);
                if (r < 0 || zeus_a64_reg_is_callee_saved_arm64(r, fp)) { return false; }
                if (!fp && (deferred_gp_mask & (1u << (uint32_t)r)) != 0u) { return false; }
                if (fp && (deferred_fp_mask & (1u << (uint32_t)r)) != 0u) { return false; }
            }
        }
        uint32_t ops[3] = {ins->a, ins->b, ins->c};
        uint32_t nop = (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR || ins->op == IR_RET) ? 1u
                     : (ins->op == IR_JMP || ins->op == IR_CONST_I || ins->op == IR_CONST_F ||
                        ins->op == IR_SYM_ADDR || ins->op == IR_GLOBAL_ADDR || ins->op == IR_BLOCK_ADDR) ? 0u : 3u;
        for (uint32_t oi = 0u; oi < nop; oi++) {
            uint32_t v = ops[oi];
            if (v >= fn->inst_count) { continue; }
            v = resolve_alias(g, v);
            const ZeusIrInst *vi = &fn->insts[v];
            if (vi->op == IR_ALLOCA) { return false; }
            if (is_remat_const(g, v)) { continue; }
            if (vi->op == IR_ARG && g->shrink_param_locs != NULL) {
                uint32_t aidx = (uint32_t)vi->imm_u64;
                if (aidx < fn->param_count) {
                    const ArgLoc *al = &g->shrink_param_locs[aidx];
                    bool afp = (al->kind == ARG_FP_REG);
                    uint32_t woff = (fn->param_abis[aidx].kind == ABI_STRUCT_REGS &&
                                     vi->a == ZEUS_IR_NONE)
                                        ? vi->b
                                        : 0u;
                    uint32_t dbit = afp ? (8u + al->reg_idx) : (al->reg_idx + woff);
                    if (dbit < 32u && (deferred_arg_mask & (1u << dbit)) != 0u) {
                        continue;
                    }
                }
            }
            int8_t vr = val_reg(g, v);
            bool vfp = zeus_ir_type_is_float(vi->type) || zeus_ir_type_is_vec(vi->type);
            if (vr < 0 || zeus_a64_reg_is_callee_saved_arm64(vr, vfp)) { return false; }
        }
    }
    return true;
}

/* ---------- Parallel PHI Move Resolver (Cycle-Safe!) ---------- */

typedef struct PhiMove {
    uint32_t dst_id;
    uint32_t src_id;
    int8_t dst_reg;
    int8_t src_reg;
    bool is_fp;
    bool is_f64;
    bool is_vec;
    bool done;
} PhiMove;

static bool phi_move_reads_dst(const Arm64FnGen *g, const PhiMove *reader, const PhiMove *writer) {
    if (writer->dst_reg >= 0) {
        return reader->src_reg == writer->dst_reg;
    }
    return reader->src_reg < 0 && spilled_same_slot(g, reader->src_id, writer->dst_id);
}

static bool emit_phi_single_move(Arm64FnGen *g, const PhiMove *mv, bool is_fp) {
    if (mv->dst_reg >= 0) {
        uint32_t dr = (uint32_t)mv->dst_reg;
        if (is_fp) {
            if (mv->is_vec) {
                if (mv->src_reg >= 0) {
                    return emit32(g->obj, arm64_vec_mov(dr, (uint32_t)mv->src_reg));
                }
                return zeus_a64_emit_load_val_vec(g, mv->src_id, dr);
            }
            if (mv->src_reg >= 0) {
                return emit32(g->obj, arm64_fmov_reg(mv->is_f64, dr, (uint32_t)mv->src_reg));
            }
            return zeus_a64_emit_load_val_fp(g, mv->src_id, mv->is_f64, dr);
        }
        if (mv->src_reg >= 0) {
            return emit32(g->obj, arm64_mov_reg(true, dr, (uint32_t)mv->src_reg));
        }
        return zeus_a64_emit_load_val(g, mv->src_id, dr);
    }
    /* Spilled destination */
    if (is_fp) {
        if (mv->is_vec) {
            uint32_t sr = 0u;
            if (mv->src_reg >= 0) {
                sr = (uint32_t)mv->src_reg;
            } else if (!zeus_a64_emit_load_val_vec(g, mv->src_id, 0u)) {
                return false;
            }
            return zeus_a64_emit_store_val_vec(g, mv->dst_id, sr);
        }
        if (mv->dst_reg < 0 && mv->src_reg < 0) {
            /* Spilled-to-spilled FP copy: move raw 64-bit bits via X9 (2 insts vs 4!) */
            return zeus_a64_emit_load_val(g, mv->src_id, ARM64_X9) &&
                   emit_store_val(g, mv->dst_id, ARM64_X9);
        }
        uint32_t sr = 0u;
        if (mv->src_reg >= 0) {
            sr = (uint32_t)mv->src_reg;
        } else if (!zeus_a64_emit_load_val_fp(g, mv->src_id, mv->is_f64, 0u)) {
            return false;
        }
        return zeus_a64_emit_store_val_fp(g, mv->dst_id, mv->is_f64, sr);
    }
    uint32_t sr = ARM64_X9;
    if (mv->src_reg >= 0) {
        sr = (uint32_t)mv->src_reg;
    } else if (!zeus_a64_emit_load_val(g, mv->src_id, ARM64_X9)) {
        return false;
    }
    return emit_store_val(g, mv->dst_id, sr);
}

static bool emit_phi_class_moves(Arm64FnGen *g, PhiMove *moves, uint32_t cnt, bool is_fp) {
    /* Unified parallel-copy resolver handling register, spilled-stack, and mixed chains/cycles */
    for (;;) {
        uint32_t pending = 0u;
        bool progress = false;

        for (uint32_t i = 0u; i < cnt; i++) {
            if (moves[i].done || moves[i].is_fp != is_fp) { continue; }
            if ((moves[i].dst_reg >= 0 && moves[i].src_reg == moves[i].dst_reg) ||
                (moves[i].dst_reg < 0 && moves[i].src_reg < 0 &&
                 spilled_same_slot(g, moves[i].src_id, moves[i].dst_id))) {
                moves[i].done = true;
                progress = true;
                continue;
            }
            pending++;

            bool dst_is_read = false;
            for (uint32_t j = 0u; j < cnt; j++) {
                if (i == j || moves[j].done || moves[j].is_fp != is_fp) { continue; }
                if (phi_move_reads_dst(g, &moves[j], &moves[i])) {
                    dst_is_read = true;
                    break;
                }
            }
            if (!dst_is_read) {
                if (!emit_phi_single_move(g, &moves[i], is_fp)) { return false; }
                moves[i].done = true;
                progress = true;
            }
        }

        if (pending == 0u) {
            break;
        }
        if (!progress) {
            /* Pure cycle (register-only, stack-only, or mixed): save one source into scratch
             * (X11 for GP, V1 for FP — never clobbered by zeus_a64_emit_load_val/emit_store_val). */
            int8_t scratch = is_fp ? 1 : (int8_t)ARM64_X11;
            for (uint32_t i = 0u; i < cnt; i++) {
                if (moves[i].done || moves[i].is_fp != is_fp) { continue; }
                int8_t saved_r = moves[i].src_reg;
                uint32_t saved_id = moves[i].src_id;
                if (is_fp) {
                    if (moves[i].is_vec) {
                        if (saved_r >= 0) {
                            if (!emit32(g->obj, arm64_vec_mov((uint32_t)scratch, (uint32_t)saved_r))) {
                                return false;
                            }
                        } else if (!zeus_a64_emit_load_val_vec(g, saved_id, (uint32_t)scratch)) {
                            return false;
                        }
                    } else if (saved_r >= 0) {
                        if (!emit32(g->obj, arm64_fmov_reg(moves[i].is_f64, (uint32_t)scratch,
                                                           (uint32_t)saved_r))) {
                            return false;
                        }
                    } else if (!zeus_a64_emit_load_val_fp(g, saved_id, moves[i].is_f64, (uint32_t)scratch)) {
                        return false;
                    }
                } else {
                    if (saved_r >= 0) {
                        if (!emit32(g->obj, arm64_mov_reg(true, (uint32_t)scratch,
                                                          (uint32_t)saved_r))) {
                            return false;
                        }
                    } else if (!zeus_a64_emit_load_val(g, saved_id, (uint32_t)scratch)) {
                        return false;
                    }
                }
                /* Redirect all pending moves reading this location to read scratch */
                for (uint32_t j = 0u; j < cnt; j++) {
                    if (moves[j].done || moves[j].is_fp != is_fp) { continue; }
                    if (saved_r >= 0) {
                        if (moves[j].src_reg == saved_r) {
                            moves[j].src_reg = scratch;
                        }
                    } else {
                        if (moves[j].src_reg < 0 && spilled_same_slot(g, moves[j].src_id, saved_id)) {
                            moves[j].src_reg = scratch;
                        }
                    }
                }
                break;
            }
        }
    }
    return true;
}

bool zeus_a64_emit_phi_moves(Arm64FnGen *g, uint32_t from_bb, uint32_t to_bb) {
    const ZeusIrFunc *fn = g->fn;
    uint32_t first = fn->blocks[to_bb].first_inst;
    if (first == ZEUS_IR_NONE || fn->insts[first].op != IR_PHI) {
        return true;
    }

    uint32_t count = 0u;
    for (uint32_t p = first; p != ZEUS_IR_NONE && fn->insts[p].op == IR_PHI;
         p = fn->insts[p].next_inst) {
        count++;
    }
    if (count == 0u) { return true; }

    PhiMove stack_moves[32];
    PhiMove *moves = count <= 32u ? stack_moves : (PhiMove *)calloc(count, sizeof(PhiMove));
    if (moves == NULL) { return false; }
    if (count <= 32u) { memset(stack_moves, 0, sizeof(PhiMove) * count); }
    uint32_t m = 0u;
    for (uint32_t p = first; p != ZEUS_IR_NONE && fn->insts[p].op == IR_PHI;
         p = fn->insts[p].next_inst) {
        const ZeusIrInst *phi = &fn->insts[p];
        uint32_t src_id = ZEUS_IR_NONE;
        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
            if (fn->arg_pool[phi->arg_start + k] == from_bb) {
                src_id = fn->arg_pool[phi->arg_start + k + 1u];
                break;
            }
        }
        if (src_id == ZEUS_IR_NONE) { continue; }
        src_id = resolve_alias(g, src_id);
        if (src_id == p) { continue; }
        moves[m].dst_id = p;
        moves[m].src_id = src_id;
        moves[m].dst_reg = val_reg(g, p);
        moves[m].src_reg = val_reg(g, src_id);
        moves[m].is_vec = zeus_ir_type_is_vec(phi->type);
        moves[m].is_fp = zeus_ir_type_is_float(phi->type) || moves[m].is_vec;
        moves[m].is_f64 = (phi->type == IR_F64);
        m++;
    }

    bool ok = emit_phi_class_moves(g, moves, m, false) &&
              emit_phi_class_moves(g, moves, m, true);
    if (moves != stack_moves) { free(moves); }
    return ok;
}

bool zeus_a64_phi_moves_are_noop(const Arm64FnGen *g, uint32_t from_bb, uint32_t to_bb) {
    const ZeusIrFunc *fn = g->fn;
    uint32_t first = fn->blocks[to_bb].first_inst;
    for (uint32_t p = first; p != ZEUS_IR_NONE && fn->insts[p].op == IR_PHI;
         p = fn->insts[p].next_inst) {
        const ZeusIrInst *phi = &fn->insts[p];
        uint32_t src_id = ZEUS_IR_NONE;
        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
            if (fn->arg_pool[phi->arg_start + k] == from_bb) {
                src_id = fn->arg_pool[phi->arg_start + k + 1u];
                break;
            }
        }
        if (src_id == ZEUS_IR_NONE) { continue; }
        src_id = resolve_alias(g, src_id);
        if (src_id == p) { continue; }
        int8_t dr = val_reg(g, p);
        int8_t sr = val_reg(g, src_id);
        if (dr >= 0) {
            if (dr != sr) { return false; }
        } else {
            if (sr >= 0 || !spilled_same_slot(g, p, src_id)) { return false; }
        }
    }
    return true;
}


bool zeus_a64_emit_inst_va_call(Arm64FnGen *g, uint32_t b, uint32_t cur) {
    (void)b;
    const ZeusIrFunc *fn = g->fn;
    const ZeusTarget *target = g->target;
    ZeusObjImage *obj = g->obj;
    const ZeusIrInst *ins = &fn->insts[cur];
    switch (ins->op) {
                case IR_VA_START: {
                    uint32_t r_ap = ARM64_X9;
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_ap) ||
                        !zeus_a64_emit_reg_add_imm(obj, ARM64_X10, ARM64_FP, g->va_start_caller_off, false) ||
                        !emit32(obj, arm64_str_uoff(8u, ARM64_X10, r_ap, 0u))) {
                        return false;
                    }
                    if (target->abi == ZEUS_ABI_ARM64_LINUX) {
                        uint32_t gr_top = g->va_gr_base_off + 64u;
                        uint32_t vr_top = g->va_vr_base_off + 128u;
                        int32_t gr_offs = -8 * (int32_t)(8u - g->va_fixed_ngr);
                        int32_t vr_offs = -16 * (int32_t)(8u - g->va_fixed_nvr);
                        if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X10, g->fp_base, gr_top, false) ||
                            !emit32(obj, arm64_str_uoff(8u, ARM64_X10, r_ap, 8u)) ||
                            !zeus_a64_emit_reg_add_imm(obj, ARM64_X10, g->fp_base, vr_top, false) ||
                            !emit32(obj, arm64_str_uoff(8u, ARM64_X10, r_ap, 16u)) ||
                            !arm64_emit_mov_imm64(&obj->text, ARM64_X10, (uint64_t)(uint32_t)gr_offs) ||
                            !emit32(obj, arm64_str_uoff(4u, ARM64_X10, r_ap, 24u)) ||
                            !arm64_emit_mov_imm64(&obj->text, ARM64_X10, (uint64_t)(uint32_t)vr_offs) ||
                            !emit32(obj, arm64_str_uoff(4u, ARM64_X10, r_ap, 28u))) {
                            return false;
                        }
                    }
                    break;
                }

                case IR_VA_ARG: {
                    bool is_byval = (ins->imm_u64 & (UINT64_C(1) << 63)) != 0u;
                    uint32_t hfa_ek = (uint32_t)((ins->imm_u64 >> 61) & 3u);
                    uint32_t hfa_cnt = (uint32_t)((ins->imm_u64 >> 58) & 7u);
                    uint64_t raw_sz = ins->imm_u64 & UINT64_C(0x00ffffffffffffff);
                    uint32_t step = align_u32((uint32_t)(raw_sz > 0u ? raw_sz : 8u), 8u);
                    uint32_t load_sz = ir_type_bytes(ins->type);
                    if (target->abi == ZEUS_ABI_ARM64_LINUX) {
                        bool is_fp = (hfa_ek != 0u) || (!is_byval && zeus_ir_type_is_float(ins->type));
                        uint32_t reg_step = is_fp ? ((hfa_cnt > 0u ? hfa_cnt : 1u) * 16u) : step;
                        uint32_t offs_field = is_fp ? 28u : 24u;
                        uint32_t top_field = is_fp ? 16u : 8u;
                        if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X9) ||
                            !emit32(obj, arm64_ldrs_uoff(4u, true, ARM64_X10, ARM64_X9, offs_field)) ||
                            !emit32(obj, arm64_cmp_imm(false, ARM64_X10, 0u))) {
                            return false;
                        }
                        size_t br_ge_pos = obj->text.len;
                        if (!emit32(obj, arm64_b_cond(ARM64_COND_GE, 0)) ||
                            !emit32(obj, arm64_add_imm(false, ARM64_X11, ARM64_X10, reg_step, false)) ||
                            !emit32(obj, arm64_str_uoff(4u, ARM64_X11, ARM64_X9, offs_field)) ||
                            !emit32(obj, arm64_cmp_imm(false, ARM64_X11, 0u))) {
                            return false;
                        }
                        size_t br_gt_pos = obj->text.len;
                        if (!emit32(obj, arm64_b_cond(ARM64_COND_GT, 0)) ||
                            !emit32(obj, arm64_ldr_uoff(8u, ARM64_X11, ARM64_X9, top_field)) ||
                            !emit32(obj, arm64_add_reg(true, ARM64_X10, ARM64_X11, ARM64_X10))) {
                            return false;
                        }
                        if (hfa_cnt >= 2u && (hfa_ek == 1u || hfa_ek == 2u) && ins->b != ZEUS_IR_NONE) {
                            /* Pack 16B-strided VR save slots into contiguous HFA temp slot */
                            uint32_t esz = (hfa_ek == 2u) ? 8u : 4u;
                            if (!zeus_a64_emit_load_val(g, ins->b, ARM64_X11)) { return false; }
                            for (uint32_t k = 0u; k < hfa_cnt; k++) {
                                if (!emit32(obj, arm64_ldr_uoff(esz, ARM64_X16, ARM64_X10, k * 16u)) ||
                                    !emit32(obj, arm64_str_uoff(esz, ARM64_X16, ARM64_X11, k * esz))) {
                                    return false;
                                }
                            }
                            if (!emit32(obj, arm64_mov_reg(true, ARM64_X10, ARM64_X11))) {
                                return false;
                            }
                        }
                        size_t br_done_pos = obj->text.len;
                        if (!emit32(obj, arm64_b(0))) { return false; }

                        /* on_stack: */
                        size_t on_stack_pos = obj->text.len;
                        zeus_write_le32(obj->text.data + br_ge_pos,
                                       arm64_b_cond(ARM64_COND_GE,
                                                    (int32_t)((on_stack_pos - br_ge_pos) / 4u)));
                        zeus_write_le32(obj->text.data + br_gt_pos,
                                       arm64_b_cond(ARM64_COND_GT,
                                                    (int32_t)((on_stack_pos - br_gt_pos) / 4u)));
                        if (!emit32(obj, arm64_ldr_uoff(8u, ARM64_X10, ARM64_X9, 0u))) {
                            return false;
                        }
                        if (hfa_ek == 3u) {
                            /* 16-byte stack alignment for 128-bit long double / HFA3x */
                            uint32_t bn = 0u, bimr = 0u, bims = 0u;
                            bool ok_bm = arm64_encode_bitmask_run(true, ~UINT64_C(15), &bn, &bimr, &bims);
                            ZEUS_ASSERT(ok_bm);
                            if (!emit32(obj, arm64_add_imm(true, ARM64_X10, ARM64_X10, 15u, false)) ||
                                !emit32(obj, arm64_and_imm_raw(true, ARM64_X10, ARM64_X10, bn, bimr, bims))) {
                                return false;
                            }
                        }
                        if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X11, ARM64_X10, step, false) ||
                            !emit32(obj, arm64_str_uoff(8u, ARM64_X11, ARM64_X9, 0u))) {
                            return false;
                        }

                        /* done_addr: x10 points to argument value */
                        size_t done_pos = obj->text.len;
                        zeus_write_le32(obj->text.data + br_done_pos,
                                       arm64_b((int32_t)((done_pos - br_done_pos) / 4u)));
                        if (is_byval) {
                            if (!emit32(obj, arm64_mov_reg(true, ARM64_X11, ARM64_X10))) {
                                return false;
                            }
                        } else {
                            if (!emit32(obj, arm64_ldr_uoff(load_sz, ARM64_X11, ARM64_X10, 0u))) {
                                return false;
                            }
                        }
                        if (!emit_store_val(g, cur, ARM64_X11)) { return false; }
                        break;
                    }
                    if (target->abi == ZEUS_ABI_ARM64_WIN64 && is_byval &&
                        hfa_ek != 0u && raw_sz > 16u) {
                        /* Windows ARM64 passes >16B variadic HFAs by hidden 8-byte pointer */
                        is_byval = false;
                        step = 8u;
                    }
                    uint32_t r_ap = ARM64_X9;
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_ap) ||
                        !emit32(obj, arm64_ldr_uoff(8u, ARM64_X10, r_ap, 0u))) {
                        return false;
                    }
                    if (is_byval) {
                        /* Aggregate stored inline in vararg stack area: return current ap ptr */
                        if (!emit32(obj, arm64_mov_reg(true, ARM64_X11, ARM64_X10))) { return false; }
                    } else {
                        if (!emit32(obj, arm64_ldr_uoff(load_sz, ARM64_X11, ARM64_X10, 0u))) {
                            return false;
                        }
                    }
                    if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X10, ARM64_X10, step, false) ||
                        !emit32(obj, arm64_str_uoff(8u, ARM64_X10, r_ap, 0u)) ||
                        !emit_store_val(g, cur, ARM64_X11)) {
                        return false;
                    }
                    break;
                }

                case IR_CALL: {
                    uint32_t n = ins->arg_count;
                    /* Inline Linux ARM64 syscall: x8=num, x0..x5=a0..a5, svc #0, result in x0 */
                    if (ins->sym.ptr != NULL && n == 7u &&
                        strcmp(ins->sym.ptr, "__zeus_inline_syscall") == 0) {
                        if (!zeus_a64_emit_load_val(g, fn->arg_pool[ins->arg_start + 0u], ARM64_X8)) {
                            return false;
                        }
                        for (uint32_t si = 0u; si < 6u; si++) {
                            if (!zeus_a64_emit_load_val(g, fn->arg_pool[ins->arg_start + 1u + si], si)) {
                                return false;
                            }
                        }
                        if (!emit32(obj, 0xd4000001u) || /* svc #0 */
                            !emit_store_val(g, cur, ARM64_X0)) {
                            return false;
                        }
                        break;
                    }
                    /* Inline IEEE-754 hardware FP math intrinsics (fabs/sqrt/floor/ceil/trunc/round)
                     * and integer abs/labs/llabs */
                    if (g->opt_level >= ZEUS_OPT_O1 && g->inline_math_mask != 0u) {
                        int mkind = zeus_match_inline_math_call(fn, ins, target, g->inline_math_mask);
                        if (mkind == 1 || mkind == 2 || (mkind >= 4 && mkind <= 7)) {
                            uint32_t a0 = fn->arg_pool[ins->arg_start];
                            bool is_f64 = (ins->type == IR_F64);
                            uint32_t vs = 0u;
                            uint32_t vd = get_fp_dst(g, cur, 0u);
                            if (!get_fp_operand(g, a0, is_f64, 0u, &vs)) { return false; }
                            uint32_t w = 0u;
                            switch (mkind) {
                                case 1: w = arm64_fabs(is_f64, vd, vs); break;
                                case 2: w = arm64_fsqrt(is_f64, vd, vs); break;
                                case 4: w = arm64_frintm(is_f64, vd, vs); break;
                                case 5: w = arm64_frintp(is_f64, vd, vs); break;
                                case 6: w = arm64_frintz(is_f64, vd, vs); break;
                                case 7: w = arm64_frinta(is_f64, vd, vs); break;
                                default: break;
                            }
                            if (!emit32(obj, w) ||
                                !zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) {
                                return false;
                            }
                            break;
                        }
                        if (mkind == 3) {
                            uint32_t a0 = fn->arg_pool[ins->arg_start];
                            bool a64 = (ins->type == IR_I64);
                            uint32_t rs = ARM64_X9;
                            uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                            if (!get_gp_operand(g, a0, ARM64_X9, &rs) ||
                                !emit32(obj, arm64_cmp_imm(a64, rs, 0u)) ||
                                !emit32(obj, arm64_csneg(a64, rd, rs, rs, ARM64_COND_GE)) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                            break;
                        }
                    }
                    ArgLoc clocs_buf[16];
                    ArgLoc *clocs = (n == 0u) ? NULL
                                    : (n <= 16u ? clocs_buf
                                                : (ArgLoc *)calloc(n, sizeof(ArgLoc)));
                    if (n > 16u && clocs == NULL) { return false; }
                    uint32_t call_stack_bytes = 0u;
                    if (n > 0u) {
                        call_stack_bytes = zeus_a64_compute_arg_locs(target, ins->call->arg_abis, n,
                                                            ins->call->is_variadic,
                                                            ins->call->fixed_arg_count, clocs);
                    }
                    bool do_tail = zeus_a64_is_tail_call_inst(g, cur, call_stack_bytes);

                    /* Pass 1: stack args */
                    if (call_stack_bytes > 0u) {
                        for (uint32_t i = 0u; i < n; i++) {
                            uint32_t arg_id = fn->arg_pool[ins->arg_start + i];
                            const ArgLoc *al = &clocs[i];
                            if (al->kind == ARG_STACK_SCALAR || al->kind == ARG_STACK_PTR) {
                                if (!zeus_a64_emit_load_val(g, arg_id, ARM64_X9) ||
                                    !zeus_a64_emit_store_base(obj, al->kind == ARG_STACK_PTR ? 8u : al->size,
                                                     ARM64_X9, ARM64_SP, al->stack_off)) {
                                    if (clocs != clocs_buf) { free(clocs); }
                                    return false;
                                }
                            } else if (al->kind == ARG_STACK_MEM) {
                                if (!zeus_a64_emit_load_val(g, arg_id, ARM64_X9) ||
                                    !zeus_a64_emit_reg_add_imm(obj, ARM64_X10, ARM64_SP, al->stack_off, false) ||
                                    !zeus_a64_emit_memcpy_regs(obj, ARM64_X10, ARM64_X9, al->size)) {
                                    if (clocs != clocs_buf) { free(clocs); }
                                    return false;
                                }
                            }
                        }
                    }

                    /* Pass 2: FP register args (v0..v7 — disjoint from v8..v31 allocated regs!) */
                    for (uint32_t i = 0u; i < n; i++) {
                        const ArgLoc *al = &clocs[i];
                        if (al->kind != ARG_FP_REG) { continue; }
                        uint32_t arg_id = fn->arg_pool[ins->arg_start + i];
                        if (ins->call->arg_abis[i].kind == ABI_SCALAR) {
                            if (!zeus_a64_emit_load_val_fp(g, arg_id, al->is_f64, al->reg_idx)) {
                                if (clocs != clocs_buf) { free(clocs); }
                                return false;
                            }
                        } else {
                            if (!zeus_a64_emit_load_val(g, arg_id, ARM64_X9)) {
                                if (clocs != clocs_buf) { free(clocs); }
                                return false;
                            }
                            uint32_t esz = al->is_f128 ? 16u : (al->is_f64 ? 8u : 4u);
                            for (uint32_t k = 0u; k < al->reg_count; k++) {
                                uint32_t w = al->is_f128
                                                 ? arm64_ldr_q_uoff(al->reg_idx + k, ARM64_X9, k * esz)
                                                 : arm64_ldr_fp_uoff(al->is_f64, al->reg_idx + k,
                                                                     ARM64_X9, k * esz);
                                if (!emit32(obj, w)) {
                                    if (clocs != clocs_buf) { free(clocs); }
                                    return false;
                                }
                            }
                        }
                    }

                    /* Pass 3: GP register args (x0..x7 — disjoint from x12..x15, x19..x28!) */
                    for (uint32_t i = 0u; i < n; i++) {
                        const ArgLoc *al = &clocs[i];
                        if (al->kind == ARG_GP_REG) {
                            uint32_t arg_id = fn->arg_pool[ins->arg_start + i];
                            if (ins->call->arg_abis[i].kind == ABI_SCALAR) {
                                ZeusIrType aty = (ZeusIrType)ins->call->arg_abis[i].scalar_ty;
                                bool asig = ins->call->arg_abis[i].is_signed;
                                bool skip_ext = (g->opt_level >= ZEUS_OPT_O1 && !asig &&
                                                 (aty == IR_I8 || aty == IR_I16) &&
                                                 zeus_a64_ir_val_is_narrow_uext(fn, arg_id, aty));
                                if (!zeus_a64_emit_load_val(g, arg_id, al->reg_idx) ||
                                    (!skip_ext &&
                                     !zeus_a64_emit_abi_extend_narrow(obj, aty, asig, al->reg_idx))) {
                                    if (clocs != clocs_buf) { free(clocs); }
                                    return false;
                                }
                            } else {
                                uint32_t asz = al->size;
                                if (g->opt_level >= ZEUS_OPT_O1 &&
                                    (asz == 1u || asz == 2u || asz == 4u ||
                                     asz == 8u || asz == 12u || asz == 16u)) {
                                    if (!zeus_a64_emit_load_val(g, arg_id, ARM64_X9)) {
                                        if (clocs != clocs_buf) { free(clocs); }
                                        return false;
                                    }
                                    bool ok_ld = true;
                                    if (asz == 16u) {
                                        ok_ld = emit32(obj, arm64_ldp_off(al->reg_idx, al->reg_idx + 1u, ARM64_X9, 0));
                                    } else if (asz == 12u) {
                                        ok_ld = emit32(obj, arm64_ldr_uoff(8u, al->reg_idx, ARM64_X9, 0u)) &&
                                                emit32(obj, arm64_ldr_uoff(4u, al->reg_idx + 1u, ARM64_X9, 8u));
                                    } else {
                                        ok_ld = emit32(obj, arm64_ldr_uoff(asz, al->reg_idx, ARM64_X9, 0u));
                                    }
                                    if (!ok_ld) {
                                        if (clocs != clocs_buf) { free(clocs); }
                                        return false;
                                    }
                                } else {
                                    if (!zeus_a64_emit_load_val(g, arg_id, ARM64_X9) ||
                                        !zeus_a64_emit_reg_add_imm(obj, ARM64_X10, g->fp_base, g->scratch16_off, false) ||
                                        !zeus_a64_emit_memcpy_regs(obj, ARM64_X10, ARM64_X9, al->size) ||
                                        !zeus_a64_emit_load_base(obj, 8u, al->reg_idx, g->fp_base, g->scratch16_off)) {
                                        if (clocs != clocs_buf) { free(clocs); }
                                        return false;
                                    }
                                    if (al->reg_count > 1u &&
                                        !zeus_a64_emit_load_base(obj, 8u, al->reg_idx + 1u, g->fp_base, g->scratch16_off + 8u)) {
                                        if (clocs != clocs_buf) { free(clocs); }
                                        return false;
                                    }
                                }
                            }
                        } else if (al->kind == ARG_GP_PTR) {
                            uint32_t arg_id = fn->arg_pool[ins->arg_start + i];
                            if (!zeus_a64_emit_load_val(g, arg_id, al->reg_idx)) {
                                if (clocs != clocs_buf) { free(clocs); }
                                return false;
                            }
                        }
                    }
                    if (clocs != clocs_buf) { free(clocs); }

                    if (do_tail) {
                        /* Tail-call optimization: load sret (if ABI_STRUCT_INDIRECT) into X8 and
                         * indirect target (if any) into X9 BEFORE restoring callee-saved regs,
                         * tear down frame, then B / BR X9! */
                        if (ins->call->ret_abi.kind == ABI_STRUCT_INDIRECT) {
                            ZEUS_ASSERT(ins->call_ret_ptr != ZEUS_IR_NONE);
                            if (!zeus_a64_emit_load_val(g, ins->call_ret_ptr, ARM64_X8)) {
                                return false;
                            }
                        }
                        if (ins->sym.ptr == NULL) {
                            if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X9)) { return false; }
                        }
                        if (!zeus_a64_emit_epilogue_only(g)) { return false; }
                        if (ins->sym.ptr != NULL) {
                            uint32_t sym_idx = zeus_obj_intern_sym(obj, ins->sym);
                            size_t b_off = obj->text.len;
                            if (!emit32(obj, arm64_b(0)) ||
                                !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, b_off, sym_idx,
                                                   ZEUS_RELOC_ARM64_CALL26, 0)) {
                                return false;
                            }
                        } else {
                            if (!emit32(obj, arm64_br(ARM64_X9))) { return false; }
                        }
                        g->skip_inst[ins->next_inst] = 1u; /* Skip fused IR_RET */
                        break;
                    }

                    if (ins->call->ret_abi.kind == ABI_STRUCT_INDIRECT) {
                        ZEUS_ASSERT(ins->call_ret_ptr != ZEUS_IR_NONE);
                        if (!zeus_a64_emit_load_val(g, ins->call_ret_ptr, ARM64_X8)) { return false; }
                    }

                    if (ins->sym.ptr != NULL) {
                        uint32_t sym_idx = zeus_obj_intern_sym(obj, ins->sym);
                        size_t bl_off = obj->text.len;
                        if (!emit32(obj, arm64_bl(0)) ||
                            !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, bl_off, sym_idx,
                                               ZEUS_RELOC_ARM64_CALL26, 0)) {
                            return false;
                        }
                    } else {
                        int8_t fn_r = val_reg(g, ins->a);
                        uint32_t r_fn = (fn_r >= 0) ? (uint32_t)fn_r : ARM64_X16;
                        if (fn_r < 0 && !zeus_a64_emit_load_val(g, ins->a, ARM64_X16)) {
                            return false;
                        }
                        if (!emit32(obj, arm64_blr(r_fn))) {
                            return false;
                        }
                    }

                    if (ins->call->ret_abi.kind == ABI_SCALAR) {
                        if (ins->type != IR_VOID &&
                            (g->opt_level == ZEUS_OPT_O0 || g->use_count[cur] > 0u)) {
                            if (zeus_ir_type_is_float(ins->type)) {
                                if (!zeus_a64_emit_store_val_fp(g, cur, ins->type == IR_F64, 0u)) {
                                    return false;
                                }
                            } else {
                                if (!emit_store_val(g, cur, ARM64_X0)) { return false; }
                            }
                        }
                    } else if (ins->call->ret_abi.kind == ABI_STRUCT_REGS) {
                        uint32_t csz = ins->call->ret_abi.size;
                        if (g->opt_level >= ZEUS_OPT_O1 && (csz == 8u || csz == 16u)) {
                            if (!zeus_a64_emit_load_val(g, ins->call_ret_ptr, ARM64_X9)) {
                                return false;
                            }
                            if (csz == 16u) {
                                if (!emit32(obj, arm64_stp_off(ARM64_X0, ARM64_X1, ARM64_X9, 0))) {
                                    return false;
                                }
                            } else {
                                if (!emit32(obj, arm64_str_uoff(8u, ARM64_X0, ARM64_X9, 0u))) {
                                    return false;
                                }
                            }
                        } else {
                            if (!zeus_a64_emit_store_base(obj, 8u, ARM64_X0, g->fp_base, g->scratch16_off)) {
                                return false;
                            }
                            if (csz > 8u &&
                                !zeus_a64_emit_store_base(obj, 8u, ARM64_X1, g->fp_base, g->scratch16_off + 8u)) {
                                return false;
                            }
                            if (!zeus_a64_emit_load_val(g, ins->call_ret_ptr, ARM64_X9) ||
                                !zeus_a64_emit_reg_add_imm(obj, ARM64_X10, g->fp_base, g->scratch16_off, false) ||
                                !zeus_a64_emit_memcpy_regs(obj, ARM64_X9, ARM64_X10, csz)) {
                                return false;
                            }
                        }
                    } else if (ins->call->ret_abi.kind == ABI_STRUCT_HFA) {
                        if (!zeus_a64_emit_load_val(g, ins->call_ret_ptr, ARM64_X9)) { return false; }
                        bool is_q = ins->call->ret_abi.hfa_is_f128;
                        uint32_t esz = is_q ? 16u : (ins->call->ret_abi.hfa_is_f64 ? 8u : 4u);
                        for (uint32_t k = 0u; k < ins->call->ret_abi.hfa_count; k++) {
                            uint32_t w = is_q ? arm64_str_q_uoff(k, ARM64_X9, k * esz)
                                              : arm64_str_fp_uoff(ins->call->ret_abi.hfa_is_f64, k,
                                                                  ARM64_X9, k * esz);
                            if (!emit32(obj, w)) {
                                return false;
                            }
                        }
                    }
                    break;
                }
        default: break;
    }
    return true;
}
