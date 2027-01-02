#include "ir/ir.h"
#include "core/zeus_core.h"

#include <stdlib.h>
#include <string.h>

static bool verify_val(const ZeusIrFunc *fn, uint32_t val, ZeusDiagList *diags, const char *ctx) {
    if (val >= fn->inst_count) {
        ZeusSourceLoc loc = {fn->name.ptr, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "IR verify error in '%s': %s references invalid value %%%u",
                       fn->name.ptr, ctx, val);
        return false;
    }
    if (fn->insts[val].block_id == ZEUS_IR_NONE) {
        ZeusSourceLoc loc = {fn->name.ptr, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "IR verify error in '%s': %s references unlinked value %%%u",
                       fn->name.ptr, ctx, val);
        return false;
    }
    if (fn->insts[val].type == IR_VOID) {
        ZeusSourceLoc loc = {fn->name.ptr, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "IR verify error in '%s': %s uses void value %%%u",
                       fn->name.ptr, ctx, val);
        return false;
    }
    return true;
}

static uint32_t verify_int_bits(ZeusIrType ty) {
    switch (ty) {
        case IR_I8: return 8u;
        case IR_I16: return 16u;
        case IR_I32: return 32u;
        case IR_I64: return 64u;
        default: return 0u;
    }
}

static bool verify_block_ref(const ZeusIrFunc *fn, uint32_t bb_id, ZeusDiagList *diags) {
    if (bb_id >= fn->block_count) {
        ZeusSourceLoc loc = {fn->name.ptr, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "IR verify error in '%s': branch targets invalid block bb%u",
                       fn->name.ptr, bb_id);
        return false;
    }
    return true;
}

bool zeus_ir_verify_func(const ZeusIrFunc *fn, ZeusDiagList *diags) {
    ZEUS_ASSERT(fn != NULL && diags != NULL);
    if (!fn->is_defined) {
        return true;
    }
    bool ok = true;
    ZeusSourceLoc loc = {fn->name.ptr, 0u, 0u, 0u, 0u};
    if (fn->block_count == 0u) {
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "IR verify error in '%s': defined function has no basic blocks",
                       fn->name.ptr);
        return false;
    }

        for (uint32_t b = 0u; b < fn->block_count; b++) {
            const ZeusIrBlock *bb = &fn->blocks[b];
            if (bb->first_inst == ZEUS_IR_NONE) {
                /* Unreachable blocks cleared by cfg_simplify may be empty if not entry */
                if (b == 0u) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "IR verify error in '%s': entry bb0 is empty", fn->name.ptr);
                    ok = false;
                }
                continue;
            }

            bool seen_non_phi = false;
            uint32_t cur = bb->first_inst;
            uint32_t prev = ZEUS_IR_NONE;
            uint32_t visited = 0u;
            while (cur != ZEUS_IR_NONE) {
                if (cur >= fn->inst_count || visited > fn->inst_count) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "IR verify error in '%s': corrupted instruction list in bb%u",
                                   fn->name.ptr, b);
                    return false;
                }
                visited++;
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->block_id != b) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "IR verify error in '%s': %%%u block_id mismatch",
                                   fn->name.ptr, cur);
                    ok = false;
                }
                if (ins->prev_inst != prev) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "IR verify error in '%s': %%%u prev_inst=%u expected %u in bb%u",
                                   fn->name.ptr, cur, ins->prev_inst, prev, b);
                    ok = false;
                }

                bool is_term = zeus_ir_op_is_terminator(ins->op);
                bool is_last = (ins->next_inst == ZEUS_IR_NONE);
                if (ins->op == IR_PHI) {
                    if (seen_non_phi) {
                        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                       "IR verify error in '%s': phi %%%u after non-phi in bb%u",
                                       fn->name.ptr, cur, b);
                        ok = false;
                    }
                } else {
                    seen_non_phi = true;
                }
                if (is_term && !is_last) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "IR verify error in '%s': terminator %%%u not at end of bb%u",
                                   fn->name.ptr, cur, b);
                    ok = false;
                }
                if (is_last && !is_term) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "IR verify error in '%s': bb%u does not end with a terminator",
                                   fn->name.ptr, b);
                    ok = false;
                }
                if (is_last && bb->last_inst != cur) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "IR verify error in '%s': bb%u last_inst mismatch",
                                   fn->name.ptr, b);
                    ok = false;
                }

                switch (ins->op) {
                    case IR_ALLOCA:
                        if (b != 0u || ins->type != IR_PTR) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': alloca %%%u must be ptr in bb0 (in bb%u)",
                                           fn->name.ptr, cur, b);
                            ok = false;
                        }
                        break;
                    case IR_ARG:
                        if (b != 0u || ins->imm_u64 >= (uint64_t)fn->param_count) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': arg %%%u index %llu out of bounds (param_count=%u) or not in bb0 (bb%u)",
                                           fn->name.ptr, cur, (unsigned long long)ins->imm_u64,
                                           fn->param_count, b);
                            ok = false;
                        } else if (ins->a != ZEUS_IR_NONE) {
                            if (!verify_val(fn, ins->a, diags, "arg alloca slot") ||
                                fn->insts[ins->a].op != IR_ALLOCA) {
                                zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                               "IR verify error in '%s': arg %%%u slot %%%u is not an alloca",
                                               fn->name.ptr, cur, ins->a);
                                ok = false;
                            }
                        }
                        break;
                    case IR_LOAD:
                        if (!verify_val(fn, ins->a, diags, "load ptr") ||
                            fn->insts[ins->a].type != IR_PTR) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': load %%%u expects ptr operand",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_STORE:
                        if (ins->type != IR_VOID ||
                            !verify_val(fn, ins->a, diags, "store ptr") ||
                            !verify_val(fn, ins->b, diags, "store val") ||
                            fn->insts[ins->a].type != IR_PTR) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': store %%%u invalid operands or non-void type",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_ADD:
                    case IR_SUB:
                        if (!verify_val(fn, ins->a, diags, "add/sub lhs") ||
                            !verify_val(fn, ins->b, diags, "add/sub rhs") ||
                            (!zeus_ir_type_is_int((ZeusIrType)ins->type) && ins->type != IR_PTR) ||
                            fn->insts[ins->a].type != ins->type ||
                            fn->insts[ins->b].type != ins->type) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': int/ptr binop %%%u type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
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
                        if (!verify_val(fn, ins->a, diags, "int binop lhs") ||
                            !verify_val(fn, ins->b, diags, "int binop rhs") ||
                            !zeus_ir_type_is_int((ZeusIrType)ins->type) ||
                            fn->insts[ins->a].type != ins->type ||
                            fn->insts[ins->b].type != ins->type) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': int binop %%%u type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_FADD:
                    case IR_FSUB:
                    case IR_FMUL:
                    case IR_FDIV:
                        if (!verify_val(fn, ins->a, diags, "fp binop lhs") ||
                            !verify_val(fn, ins->b, diags, "fp binop rhs") ||
                            !zeus_ir_type_is_float((ZeusIrType)ins->type) ||
                            fn->insts[ins->a].type != ins->type ||
                            fn->insts[ins->b].type != ins->type) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': fp binop %%%u type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_ICMP:
                        if (!verify_val(fn, ins->a, diags, "icmp lhs") ||
                            !verify_val(fn, ins->b, diags, "icmp rhs") ||
                            !zeus_ir_type_is_int((ZeusIrType)ins->type) ||
                            (!zeus_ir_type_is_int((ZeusIrType)fn->insts[ins->a].type) &&
                             fn->insts[ins->a].type != IR_PTR) ||
                            fn->insts[ins->a].type != fn->insts[ins->b].type) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': icmp %%%u operand/result type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_FCMP:
                        if (!verify_val(fn, ins->a, diags, "fcmp lhs") ||
                            !verify_val(fn, ins->b, diags, "fcmp rhs") ||
                            !zeus_ir_type_is_int((ZeusIrType)ins->type) ||
                            !zeus_ir_type_is_float((ZeusIrType)fn->insts[ins->a].type) ||
                            fn->insts[ins->a].type != fn->insts[ins->b].type) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': fcmp %%%u operand/result type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_NEG:
                    case IR_NOT:
                    case IR_BSWAP:
                        if (!verify_val(fn, ins->a, diags, "int unary operand") ||
                            !zeus_ir_type_is_int((ZeusIrType)ins->type) ||
                            fn->insts[ins->a].type != ins->type) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': int unary %%%u type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_FNEG:
                        if (!verify_val(fn, ins->a, diags, "fp unary operand") ||
                            !zeus_ir_type_is_float((ZeusIrType)ins->type) ||
                            fn->insts[ins->a].type != ins->type) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': fneg %%%u type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_CLZ:
                    case IR_CTZ:
                    case IR_POPCNT:
                        if (!verify_val(fn, ins->a, diags, "bitcnt operand") ||
                            ins->type != IR_I32 ||
                            (fn->insts[ins->a].type != IR_I32 && fn->insts[ins->a].type != IR_I64)) {
                            ok = false;
                        }
                        break;
                    case IR_FRAME_ADDR:
                        if (ins->type != IR_PTR) {
                            ok = false;
                        }
                        break;
                    case IR_SRET_PTR:
                        if (ins->type != IR_PTR || fn->ret_abi.kind != ABI_STRUCT_INDIRECT) {
                            ok = false;
                        }
                        break;
                    case IR_BLOCK_ADDR:
                        if (ins->type != IR_PTR || ins->arg_start >= fn->block_count) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': block_addr %%%u invalid type or block bb%u",
                                           fn->name.ptr, cur, ins->arg_start);
                            ok = false;
                        }
                        break;
                    case IR_SEXT:
                    case IR_ZEXT:
                        if (!verify_val(fn, ins->a, diags, "sext/zext operand") ||
                            verify_int_bits((ZeusIrType)fn->insts[ins->a].type) == 0u ||
                            verify_int_bits((ZeusIrType)ins->type) == 0u ||
                            verify_int_bits((ZeusIrType)fn->insts[ins->a].type) >=
                                verify_int_bits((ZeusIrType)ins->type)) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': %s %%%u invalid src/dst width",
                                           fn->name.ptr, zeus_ir_op_name((ZeusIrOp)ins->op), cur);
                            ok = false;
                        }
                        break;
                    case IR_TRUNC:
                        if (!verify_val(fn, ins->a, diags, "trunc operand") ||
                            verify_int_bits((ZeusIrType)fn->insts[ins->a].type) == 0u ||
                            verify_int_bits((ZeusIrType)ins->type) == 0u ||
                            verify_int_bits((ZeusIrType)fn->insts[ins->a].type) <=
                                verify_int_bits((ZeusIrType)ins->type)) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': trunc %%%u invalid src/dst width",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_FEXT:
                        if (!verify_val(fn, ins->a, diags, "fext operand") ||
                            fn->insts[ins->a].type != IR_F32 || ins->type != IR_F64) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': fext %%%u requires f32->f64",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_FTRUNC:
                        if (!verify_val(fn, ins->a, diags, "ftrunc operand") ||
                            fn->insts[ins->a].type != IR_F64 || ins->type != IR_F32) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': ftrunc %%%u requires f64->f32",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_SITOFP:
                    case IR_UITOFP:
                        if (!verify_val(fn, ins->a, diags, "itofp operand") ||
                            !zeus_ir_type_is_int((ZeusIrType)fn->insts[ins->a].type) ||
                            !zeus_ir_type_is_float((ZeusIrType)ins->type)) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': %s %%%u requires int->fp",
                                           fn->name.ptr, zeus_ir_op_name((ZeusIrOp)ins->op), cur);
                            ok = false;
                        }
                        break;
                    case IR_FPTOSI:
                    case IR_FPTOUI:
                        if (!verify_val(fn, ins->a, diags, "fptoi operand") ||
                            !zeus_ir_type_is_float((ZeusIrType)fn->insts[ins->a].type) ||
                            !zeus_ir_type_is_int((ZeusIrType)ins->type)) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': %s %%%u requires fp->int",
                                           fn->name.ptr, zeus_ir_op_name((ZeusIrOp)ins->op), cur);
                            ok = false;
                        }
                        break;
                    case IR_PTRTOINT:
                        if (!verify_val(fn, ins->a, diags, "ptrtoint operand") ||
                            fn->insts[ins->a].type != IR_PTR ||
                            !zeus_ir_type_is_int((ZeusIrType)ins->type)) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': ptrtoint %%%u requires ptr->int",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_INTTOPTR:
                        if (!verify_val(fn, ins->a, diags, "inttoptr operand") ||
                            !zeus_ir_type_is_int((ZeusIrType)fn->insts[ins->a].type) ||
                            ins->type != IR_PTR) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': inttoptr %%%u requires int->ptr",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_VA_START:
                    case IR_VA_ARG:
                        if (!verify_val(fn, ins->a, diags, "va_list ptr") ||
                            fn->insts[ins->a].type != IR_PTR) {
                            ok = false;
                        }
                        break;
                    case IR_VSPLAT:
                        if (!verify_val(fn, ins->a, diags, "vsplat scalar") ||
                            !zeus_ir_type_is_vec(ins->type)) {
                            ok = false;
                        }
                        break;
                    case IR_VLOAD:
                        if (!verify_val(fn, ins->a, diags, "vload ptr") ||
                            fn->insts[ins->a].type != IR_PTR ||
                            !zeus_ir_type_is_vec(ins->type)) {
                            ok = false;
                        }
                        break;
                    case IR_VSTORE:
                        if (!verify_val(fn, ins->a, diags, "vstore ptr") ||
                            !verify_val(fn, ins->b, diags, "vstore val") ||
                            fn->insts[ins->a].type != IR_PTR ||
                            !zeus_ir_type_is_vec(fn->insts[ins->b].type) ||
                            ins->type != IR_VOID) {
                            ok = false;
                        }
                        break;
                    case IR_VADD:
                    case IR_VSUB:
                    case IR_VMUL:
                    case IR_VFDIV:
                    case IR_VAND:
                    case IR_VOR:
                    case IR_VXOR:
                    case IR_VSMIN:
                    case IR_VSMAX:
                    case IR_VUMIN:
                    case IR_VUMAX:
                        if (!verify_val(fn, ins->a, diags, "vbinop lhs") ||
                            !verify_val(fn, ins->b, diags, "vbinop rhs") ||
                            !zeus_ir_type_is_vec(ins->type) ||
                            fn->insts[ins->a].type != ins->type ||
                            fn->insts[ins->b].type != ins->type) {
                            ok = false;
                        }
                        break;
                    case IR_VCMP:
                        if (!verify_val(fn, ins->a, diags, "vcmp lhs") ||
                            !verify_val(fn, ins->b, diags, "vcmp rhs") ||
                            fn->insts[ins->a].type != fn->insts[ins->b].type ||
                            !((fn->insts[ins->a].type == IR_V16I8 && ins->type == IR_V16I8) ||
                              (fn->insts[ins->a].type == IR_V8I16 && ins->type == IR_V8I16) ||
                              ((fn->insts[ins->a].type == IR_V4I32 || fn->insts[ins->a].type == IR_V4F32) &&
                               ins->type == IR_V4I32) ||
                              ((fn->insts[ins->a].type == IR_V2I64 || fn->insts[ins->a].type == IR_V2F64) &&
                               ins->type == IR_V2I64) ||
                              (fn->insts[ins->a].type == IR_V32I8 && ins->type == IR_V32I8) ||
                              (fn->insts[ins->a].type == IR_V16I16 && ins->type == IR_V16I16) ||
                              ((fn->insts[ins->a].type == IR_V8I32 || fn->insts[ins->a].type == IR_V8F32) &&
                               ins->type == IR_V8I32) ||
                              ((fn->insts[ins->a].type == IR_V4I64 || fn->insts[ins->a].type == IR_V4F64) &&
                               ins->type == IR_V4I64))) {
                            ok = false;
                        }
                        break;
                    case IR_VSELECT:
                        if (!verify_val(fn, ins->a, diags, "vselect mask") ||
                            !verify_val(fn, ins->b, diags, "vselect true") ||
                            !verify_val(fn, ins->c, diags, "vselect false") ||
                            !zeus_ir_type_is_vec(ins->type) ||
                            !zeus_ir_type_is_vec(fn->insts[ins->a].type) ||
                            zeus_ir_type_is_vec256(ins->type) != zeus_ir_type_is_vec256(fn->insts[ins->a].type) ||
                            fn->insts[ins->b].type != ins->type ||
                            fn->insts[ins->c].type != ins->type) {
                            ok = false;
                        }
                        break;
                    case IR_VMOVMASK:
                        if (!verify_val(fn, ins->a, diags, "vmovmask src") ||
                            !zeus_ir_type_is_vec(fn->insts[ins->a].type) ||
                            ins->type != IR_I32) {
                            ok = false;
                        }
                        break;
                    case IR_VPACK:
                        if (!verify_val(fn, ins->a, diags, "vpack lo") ||
                            !verify_val(fn, ins->b, diags, "vpack hi") ||
                            fn->insts[ins->a].type != IR_F64 ||
                            fn->insts[ins->b].type != IR_F64 ||
                            ins->type != IR_V2F64) {
                            ok = false;
                        }
                        break;
                    case IR_VSADDLP:
                        if (!verify_val(fn, ins->a, diags, "vsaddlp src") ||
                            fn->insts[ins->a].type != IR_V4I32 || ins->type != IR_V2I64) {
                            ok = false;
                        }
                        break;
                    case IR_VSMUL_SUM:
                        if (!verify_val(fn, ins->a, diags, "vsmul_sum lhs") ||
                            !verify_val(fn, ins->b, diags, "vsmul_sum rhs") ||
                            fn->insts[ins->a].type != IR_V4I32 ||
                            fn->insts[ins->b].type != IR_V4I32 ||
                            ins->type != IR_V2I64) {
                            ok = false;
                        }
                        break;
                    case IR_VREDUCE_ADD:
                        if (!verify_val(fn, ins->a, diags, "vreduce src") ||
                            !((fn->insts[ins->a].type == IR_V16I8 && ins->type == IR_I8) ||
                              (fn->insts[ins->a].type == IR_V8I16 && ins->type == IR_I16) ||
                              (fn->insts[ins->a].type == IR_V4I32 && ins->type == IR_I32) ||
                              (fn->insts[ins->a].type == IR_V2I64 && ins->type == IR_I64) ||
                              (fn->insts[ins->a].type == IR_V4F32 && ins->type == IR_F32) ||
                              (fn->insts[ins->a].type == IR_V2F64 && ins->type == IR_F64) ||
                              (fn->insts[ins->a].type == IR_V32I8 && ins->type == IR_I8) ||
                              (fn->insts[ins->a].type == IR_V16I16 && ins->type == IR_I16) ||
                              (fn->insts[ins->a].type == IR_V8I32 && ins->type == IR_I32) ||
                              (fn->insts[ins->a].type == IR_V4I64 && ins->type == IR_I64) ||
                              (fn->insts[ins->a].type == IR_V8F32 && ins->type == IR_F32) ||
                              (fn->insts[ins->a].type == IR_V4F64 && ins->type == IR_F64))) {
                            ok = false;
                        }
                        break;
                    case IR_VREDUCE_AND:
                    case IR_VREDUCE_OR:
                    case IR_VREDUCE_XOR:
                    case IR_VREDUCE_SMIN:
                    case IR_VREDUCE_SMAX:
                    case IR_VREDUCE_UMIN:
                    case IR_VREDUCE_UMAX:
                        if (!verify_val(fn, ins->a, diags, "vreduce src") ||
                            !((fn->insts[ins->a].type == IR_V16I8 && ins->type == IR_I8) ||
                              (fn->insts[ins->a].type == IR_V8I16 && ins->type == IR_I16) ||
                              (fn->insts[ins->a].type == IR_V4I32 && ins->type == IR_I32) ||
                              (fn->insts[ins->a].type == IR_V32I8 && ins->type == IR_I8) ||
                              (fn->insts[ins->a].type == IR_V16I16 && ins->type == IR_I16) ||
                              (fn->insts[ins->a].type == IR_V8I32 && ins->type == IR_I32))) {
                            ok = false;
                        }
                        break;
                    case IR_VBITCAST:
                        if (!verify_val(fn, ins->a, diags, "vbitcast src") ||
                            !zeus_ir_type_is_vec(ins->type) ||
                            !zeus_ir_type_is_vec(fn->insts[ins->a].type) ||
                            zeus_ir_type_is_vec256(ins->type) != zeus_ir_type_is_vec256(fn->insts[ins->a].type)) {
                            ok = false;
                        }
                        break;
                    case IR_VSHUFFLE:
                        if (!verify_val(fn, ins->a, diags, "vshuffle tbl") ||
                            !verify_val(fn, ins->b, diags, "vshuffle idx") ||
                            (ins->type != IR_V16I8 && ins->type != IR_V32I8) ||
                            fn->insts[ins->a].type != ins->type ||
                            fn->insts[ins->b].type != ins->type) {
                            ok = false;
                        }
                        break;
                    case IR_VEXT:
                        if (!verify_val(fn, ins->a, diags, "vext lo") ||
                            !verify_val(fn, ins->b, diags, "vext hi") ||
                            (ins->type != IR_V16I8 && ins->type != IR_V32I8) ||
                            fn->insts[ins->a].type != ins->type ||
                            fn->insts[ins->b].type != ins->type) {
                            ok = false;
                        }
                        break;
                    case IR_VSHIFT:
                        if (!verify_val(fn, ins->a, diags, "vshift src") ||
                            !zeus_ir_type_is_vec(ins->type) ||
                            fn->insts[ins->a].type != ins->type) {
                            ok = false;
                        }
                        break;
                    case IR_CRC32: {
                        ZeusIrType exp_b = ((ins->cmp & 3u) == 3u) ? IR_I64 : IR_I32;
                        if (ins->cmp > 7u || ins->type != IR_I32 ||
                            !verify_val(fn, ins->a, diags, "crc32 acc") ||
                            !verify_val(fn, ins->b, diags, "crc32 data") ||
                            fn->insts[ins->a].type != IR_I32 ||
                            fn->insts[ins->b].type != exp_b) {
                            ok = false;
                        }
                        break;
                    }
                    case IR_VAES:
                        if (ins->cmp > 3u || ins->type != IR_V16I8 ||
                            !verify_val(fn, ins->a, diags, "vaes data") ||
                            fn->insts[ins->a].type != IR_V16I8 ||
                            (ins->cmp < 2u && (!verify_val(fn, ins->b, diags, "vaes key") ||
                                               fn->insts[ins->b].type != IR_V16I8))) {
                            ok = false;
                        }
                        break;
                    case IR_VSHA256:
                        if (ins->cmp > 3u || ins->type != IR_V4I32 ||
                            !verify_val(fn, ins->a, diags, "vsha256 a") ||
                            !verify_val(fn, ins->b, diags, "vsha256 b") ||
                            fn->insts[ins->a].type != IR_V4I32 ||
                            fn->insts[ins->b].type != IR_V4I32 ||
                            (ins->cmp != 2u && (!verify_val(fn, ins->c, diags, "vsha256 c") ||
                                                fn->insts[ins->c].type != IR_V4I32))) {
                            ok = false;
                        }
                        break;
                    case IR_VNEON:
                        if (ins->cmp > (uint8_t)IR_VNEON_GET_LANE ||
                            !verify_val(fn, ins->a, diags, "vneon a")) {
                            ok = false;
                        } else {
                            uint8_t sub = ins->cmp;
                            if (sub == IR_VNEON_COMBINE || sub == IR_VNEON_SMULL ||
                                sub == IR_VNEON_UMULL) {
                                if (!verify_val(fn, ins->b, diags, "vneon b") ||
                                    !zeus_ir_type_is_vec128(ins->type) ||
                                    fn->insts[ins->a].type != IR_F64 ||
                                    fn->insts[ins->b].type != IR_F64) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_SMLAL || sub == IR_VNEON_UMLAL) {
                                if (!verify_val(fn, ins->b, diags, "vneon b") ||
                                    !verify_val(fn, ins->c, diags, "vneon c") ||
                                    !zeus_ir_type_is_vec128(ins->type) ||
                                    fn->insts[ins->a].type != ins->type ||
                                    fn->insts[ins->b].type != IR_F64 ||
                                    fn->insts[ins->c].type != IR_F64) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_SDOT || sub == IR_VNEON_UDOT) {
                                if (!verify_val(fn, ins->b, diags, "vneon b") ||
                                    !verify_val(fn, ins->c, diags, "vneon c") ||
                                    ins->type != IR_V4I32 ||
                                    fn->insts[ins->a].type != IR_V4I32 ||
                                    fn->insts[ins->b].type != IR_V16I8 ||
                                    fn->insts[ins->c].type != IR_V16I8) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_SDOT64 || sub == IR_VNEON_UDOT64) {
                                if (!verify_val(fn, ins->b, diags, "vneon b") ||
                                    !verify_val(fn, ins->c, diags, "vneon c") ||
                                    ins->type != IR_F64 ||
                                    fn->insts[ins->a].type != IR_F64 ||
                                    fn->insts[ins->b].type != IR_F64 ||
                                    fn->insts[ins->c].type != IR_F64) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_SSHLL || sub == IR_VNEON_USHLL) {
                                if (!zeus_ir_type_is_vec128(ins->type) ||
                                    fn->insts[ins->a].type != IR_F64) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_FSQRTQ || sub == IR_VNEON_FRINTPQ) {
                                if ((ins->type != IR_V4F32 && ins->type != IR_V2F64) ||
                                    fn->insts[ins->a].type != ins->type) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_FMAXQ) {
                                if (!verify_val(fn, ins->b, diags, "vneon b") ||
                                    (ins->type != IR_V4F32 && ins->type != IR_V2F64) ||
                                    fn->insts[ins->a].type != ins->type ||
                                    fn->insts[ins->b].type != ins->type) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_FCVTZS) {
                                if (ins->type != IR_V4I32 || fn->insts[ins->a].type != IR_V4F32) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_SQADDQ) {
                                if (!verify_val(fn, ins->b, diags, "vneon b") ||
                                    !zeus_ir_type_is_vec128(ins->type) ||
                                    fn->insts[ins->a].type != ins->type ||
                                    fn->insts[ins->b].type != ins->type) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_FRINTP64) {
                                if (ins->type != IR_F64 || fn->insts[ins->a].type != IR_F64) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_SSHL64) {
                                if (!verify_val(fn, ins->b, diags, "vneon b") ||
                                    ins->type != IR_F64 ||
                                    fn->insts[ins->a].type != IR_F64 ||
                                    fn->insts[ins->b].type != IR_F64) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_FCVTL_F32_F16) {
                                if (ins->type != IR_V4F32 ||
                                    (fn->insts[ins->a].type != IR_F64 &&
                                     !zeus_ir_type_is_vec128(fn->insts[ins->a].type))) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_FCVTL2_F32_F16) {
                                if (ins->type != IR_V4F32 ||
                                    !zeus_ir_type_is_vec128(fn->insts[ins->a].type)) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_FCVTN_F16_F32) {
                                if (ins->type != IR_F64 || fn->insts[ins->a].type != IR_V4F32) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_FCVTN2_F16_F32) {
                                if (!verify_val(fn, ins->b, diags, "vneon b") ||
                                    ins->type != IR_V8I16 ||
                                    fn->insts[ins->a].type != IR_F64 ||
                                    fn->insts[ins->b].type != IR_V4F32) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_F16_BINOP) {
                                if (!verify_val(fn, ins->b, diags, "vneon b") ||
                                    (ins->type != IR_V8I16 && ins->type != IR_F64) ||
                                    fn->insts[ins->a].type != ins->type ||
                                    fn->insts[ins->b].type != ins->type ||
                                    ins->imm_u64 > 5u) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_F16_FMA) {
                                if (!verify_val(fn, ins->b, diags, "vneon b") ||
                                    !verify_val(fn, ins->c, diags, "vneon c") ||
                                    (ins->type != IR_V8I16 && ins->type != IR_F64) ||
                                    fn->insts[ins->a].type != ins->type ||
                                    fn->insts[ins->b].type != ins->type ||
                                    fn->insts[ins->c].type != ins->type ||
                                    ins->imm_u64 > 1u) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_F16_UNOP) {
                                if ((ins->type != IR_V8I16 && ins->type != IR_F64) ||
                                    fn->insts[ins->a].type != ins->type ||
                                    ins->imm_u64 > 2u) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_SCALAR_F16_TO_F32) {
                                if (ins->type != IR_F32 || fn->insts[ins->a].type != IR_I16) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_SCALAR_F32_TO_F16) {
                                if (ins->type != IR_I16 || fn->insts[ins->a].type != IR_F32) {
                                    ok = false;
                                }
                            } else if (sub == IR_VNEON_GET_LANE) {
                                if ((!zeus_ir_type_is_vec128(fn->insts[ins->a].type) &&
                                     fn->insts[ins->a].type != IR_F64) ||
                                    (!zeus_ir_type_is_int(ins->type) &&
                                     !zeus_ir_type_is_float(ins->type))) {
                                    ok = false;
                                }
                            } else {
                                /* DUP64, GET_LOW, GET_HIGH, XTN, SQXTN, UQXTN, SQXTUN, SHRN, SQRSHRUN, RSHRN */
                                if (ins->type != IR_F64) { ok = false; }
                                if (sub != IR_VNEON_DUP64 && !zeus_ir_type_is_vec128(fn->insts[ins->a].type)) {
                                    ok = false;
                                }
                            }
                        }
                        break;
                    case IR_PHI:
                        if ((ins->arg_count & 1u) != 0u ||
                            (uint64_t)ins->arg_start + (uint64_t)ins->arg_count >
                                (uint64_t)fn->arg_pool_count) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': phi %%%u malformed args",
                                           fn->name.ptr, cur);
                            ok = false;
                        } else {
                            for (uint32_t i = 0u; i < ins->arg_count; i += 2u) {
                                uint32_t pbb = fn->arg_pool[ins->arg_start + i];
                                uint32_t pval = fn->arg_pool[ins->arg_start + i + 1u];
                                if (!verify_block_ref(fn, pbb, diags) ||
                                    !verify_val(fn, pval, diags, "phi incoming") ||
                                    fn->insts[pval].type != ins->type) {
                                    ok = false;
                                }
                            }
                        }
                        break;
                    case IR_COPY:
                        if (!verify_val(fn, ins->a, diags, "copy src") ||
                            fn->insts[ins->a].type != ins->type) {
                            ok = false;
                        }
                        break;
                    case IR_SELECT:
                        if (!verify_val(fn, ins->a, diags, "select cond") ||
                            !verify_val(fn, ins->b, diags, "select true") ||
                            !verify_val(fn, ins->c, diags, "select false") ||
                            (!zeus_ir_type_is_int((ZeusIrType)fn->insts[ins->a].type) &&
                             fn->insts[ins->a].type != IR_PTR) ||
                            fn->insts[ins->b].type != ins->type ||
                            fn->insts[ins->c].type != ins->type) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': select %%%u type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_CAS:
                        if (!verify_val(fn, ins->a, diags, "cas ptr") ||
                            !verify_val(fn, ins->b, diags, "cas expected") ||
                            !verify_val(fn, ins->c, diags, "cas desired") ||
                            fn->insts[ins->a].type != IR_PTR ||
                            fn->insts[ins->b].type != ins->type ||
                            fn->insts[ins->c].type != ins->type ||
                            ins->cmp > IR_MO_SEQ_CST ||
                            (!zeus_ir_type_is_int(ins->type) && ins->type != IR_PTR)) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': cas %%%u type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_ATOMIC_LOAD:
                        if (!verify_val(fn, ins->a, diags, "atomic_load ptr") ||
                            fn->insts[ins->a].type != IR_PTR ||
                            ins->cmp > IR_MO_SEQ_CST ||
                            (!zeus_ir_type_is_int(ins->type) && ins->type != IR_PTR)) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': atomic_load %%%u type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_ATOMIC_STORE:
                        if (!verify_val(fn, ins->a, diags, "atomic_store ptr") ||
                            !verify_val(fn, ins->b, diags, "atomic_store val") ||
                            ins->type != IR_VOID ||
                            fn->insts[ins->a].type != IR_PTR ||
                            ins->cmp > IR_MO_SEQ_CST ||
                            (!zeus_ir_type_is_int(fn->insts[ins->b].type) &&
                             fn->insts[ins->b].type != IR_PTR)) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': atomic_store %%%u type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_ATOMIC_RMW:
                        if (!verify_val(fn, ins->a, diags, "atomic_rmw ptr") ||
                            !verify_val(fn, ins->b, diags, "atomic_rmw val") ||
                            fn->insts[ins->a].type != IR_PTR ||
                            fn->insts[ins->b].type != ins->type ||
                            ins->cmp > IR_RMW_XOR ||
                            ins->imm_u64 > (uint64_t)IR_MO_SEQ_CST ||
                            (!zeus_ir_type_is_int(ins->type) &&
                             !(ins->type == IR_PTR && ins->cmp == IR_RMW_XCHG))) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': atomic_rmw %%%u type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_ATOMIC_LOAD16:
                    case IR_ATOMIC_STORE16:
                        if (!verify_val(fn, ins->a, diags, "atomic16 ptr0") ||
                            !verify_val(fn, ins->b, diags, "atomic16 ptr1") ||
                            ins->type != IR_VOID ||
                            fn->insts[ins->a].type != IR_PTR ||
                            fn->insts[ins->b].type != IR_PTR ||
                            ins->cmp > IR_MO_SEQ_CST) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': atomic16 %%%u invalid",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_ATOMIC_CAS16:
                        if (!verify_val(fn, ins->a, diags, "atomic_cas16 ptr") ||
                            !verify_val(fn, ins->b, diags, "atomic_cas16 exp") ||
                            !verify_val(fn, ins->c, diags, "atomic_cas16 des") ||
                            ins->type != IR_I8 ||
                            fn->insts[ins->a].type != IR_PTR ||
                            fn->insts[ins->b].type != IR_PTR ||
                            fn->insts[ins->c].type != IR_PTR ||
                            ins->cmp > IR_MO_SEQ_CST) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': atomic_cas16 %%%u invalid",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_FENCE:
                        if (ins->type != IR_VOID || ins->cmp > IR_MO_SEQ_CST) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': fence %%%u invalid",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_CPUID:
                        if (!verify_val(fn, ins->a, diags, "cpuid out") ||
                            !verify_val(fn, ins->b, diags, "cpuid leaf") ||
                            !verify_val(fn, ins->c, diags, "cpuid subleaf") ||
                            ins->type != IR_VOID ||
                            fn->insts[ins->a].type != IR_PTR ||
                            fn->insts[ins->b].type != IR_I32 ||
                            fn->insts[ins->c].type != IR_I32) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': cpuid %%%u invalid",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_GS_LOAD:
                        if (!verify_val(fn, ins->a, diags, "gs_load off") ||
                            !zeus_ir_type_is_int((ZeusIrType)ins->type) ||
                            !zeus_ir_type_is_int((ZeusIrType)fn->insts[ins->a].type)) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': gs_load %%%u invalid",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_TLS_ADDR:
                        if (ins->type != IR_PTR || ins->sym.ptr == NULL) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': tls_addr %%%u invalid",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_DYN_ALLOCA:
                        if (!verify_val(fn, ins->a, diags, "dyn_alloca size") ||
                            ins->type != IR_PTR ||
                            !zeus_ir_type_is_int(fn->insts[ins->a].type)) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': dyn_alloca %%%u type mismatch",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_CALL:
                        if (ins->call == NULL) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': call %%%u has NULL call metadata",
                                           fn->name.ptr, cur);
                            ok = false;
                        } else if (ins->arg_count > 0u && ins->call->arg_abis == NULL) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': call %%%u has %u args but NULL arg_abis",
                                           fn->name.ptr, cur, ins->arg_count);
                            ok = false;
                        }
                        if (ins->sym.ptr == NULL) {
                            if (!verify_val(fn, ins->a, diags, "call callee") ||
                                fn->insts[ins->a].type != IR_PTR) {
                                zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                               "IR verify error in '%s': indirect call %%%u callee must be ptr",
                                               fn->name.ptr, cur);
                                ok = false;
                            }
                        }
                        if (ins->call_ret_ptr != ZEUS_IR_NONE) {
                            if (!verify_val(fn, ins->call_ret_ptr, diags, "call ret_ptr") ||
                                fn->insts[ins->call_ret_ptr].type != IR_PTR) {
                                zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                               "IR verify error in '%s': call %%%u invalid call_ret_ptr",
                                               fn->name.ptr, cur);
                                ok = false;
                            }
                        }
                        if ((uint64_t)ins->arg_start + (uint64_t)ins->arg_count >
                            (uint64_t)fn->arg_pool_count) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': call %%%u arg slice OOB",
                                           fn->name.ptr, cur);
                            ok = false;
                        } else {
                            for (uint32_t i = 0u; i < ins->arg_count; i++) {
                                if (!verify_val(fn, fn->arg_pool[ins->arg_start + i], diags,
                                                "call arg")) {
                                    ok = false;
                                }
                            }
                        }
                        break;
                    case IR_JMP:
                        if (!verify_block_ref(fn, ins->a, diags)) {
                            ok = false;
                        }
                        break;
                    case IR_BR:
                        if (!verify_val(fn, ins->a, diags, "br cond") ||
                            (!zeus_ir_type_is_int((ZeusIrType)fn->insts[ins->a].type) &&
                             fn->insts[ins->a].type != IR_PTR) ||
                            !verify_block_ref(fn, ins->b, diags) ||
                            !verify_block_ref(fn, ins->c, diags)) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': br %%%u invalid condition or target",
                                           fn->name.ptr, cur);
                            ok = false;
                        }
                        break;
                    case IR_SWITCH:
                        if (!verify_val(fn, ins->a, diags, "switch cond") ||
                            !zeus_ir_type_is_int(fn->insts[ins->a].type) ||
                            !verify_block_ref(fn, ins->b, diags) ||
                            ins->arg_count == 0u ||
                            (uint64_t)ins->arg_start + (uint64_t)ins->arg_count >
                                (uint64_t)fn->arg_pool_count) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': malformed switch %%%u",
                                           fn->name.ptr, cur);
                            ok = false;
                        } else {
                            for (uint32_t i = 0u; i < ins->arg_count; i++) {
                                if (!verify_block_ref(fn, fn->arg_pool[ins->arg_start + i], diags)) {
                                    ok = false;
                                }
                            }
                        }
                        break;
                    case IR_INDIRECT_BR:
                        if (!verify_val(fn, ins->a, diags, "indirectbr target") ||
                            (uint64_t)ins->arg_start + (uint64_t)ins->arg_count >
                                (uint64_t)fn->arg_pool_count) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': malformed indirectbr %%%u",
                                           fn->name.ptr, cur);
                            ok = false;
                        } else {
                            for (uint32_t i = 0u; i < ins->arg_count; i++) {
                                if (!verify_block_ref(fn, fn->arg_pool[ins->arg_start + i], diags)) {
                                    ok = false;
                                }
                            }
                        }
                        break;
                    case IR_RET:
                        if (fn->ret_type == IR_VOID) {
                            if (ins->a != ZEUS_IR_NONE) {
                                zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                               "IR verify error in '%s': void func returns value",
                                               fn->name.ptr);
                                ok = false;
                            }
                        } else {
                            if (!verify_val(fn, ins->a, diags, "ret val") ||
                                fn->insts[ins->a].type != fn->ret_type) {
                                zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                               "IR verify error in '%s': ret type mismatch",
                                               fn->name.ptr);
                                ok = false;
                            }
                        }
                        break;
                    case IR_UNREACHABLE:
                    case IR_TRAP:
                        break;
                    default:
                        break;
                }

                prev = cur;
                cur = ins->next_inst;
            }
        }

    if (!ok) {
        return false;
    }

    /* Pass 2: Dominator-based SSA dominance & PHI-predecessor verification (reachable blocks) */
    uint32_t nb = fn->block_count;
    uint32_t ninst = fn->inst_count;
    ZeusArena ver_ar;
    zeus_arena_init(&ver_ar, 4096u);

    uint8_t *vis = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint8_t, nb);
    uint32_t *stk_bb = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *stk_idx = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *post = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *rpo = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *rpo_pos = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *pred_off = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, nb + 1u);
    uint32_t *pred_cnt = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *seen = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *idom = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *dom_child = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *dom_sibling = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *tin = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *tout = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *inst_ord = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint32_t, ninst > 0u ? ninst : 1u);
    uint32_t *pred_mark = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint32_t, nb);
    uint32_t *phi_seen = ZEUS_ARENA_NEW_ARRAY(&ver_ar, uint32_t, nb);
    if (vis == NULL || stk_bb == NULL || stk_idx == NULL || post == NULL ||
        rpo == NULL || rpo_pos == NULL || pred_off == NULL || pred_cnt == NULL ||
        seen == NULL || idom == NULL || dom_child == NULL || dom_sibling == NULL ||
        tin == NULL || tout == NULL || inst_ord == NULL || pred_mark == NULL ||
        phi_seen == NULL) {
        zeus_arena_free(&ver_ar);
        return false;
    }

    memset(rpo_pos, 0xff, sizeof(uint32_t) * nb);
    memset(idom, 0xff, sizeof(uint32_t) * nb);
    memset(dom_child, 0xff, sizeof(uint32_t) * nb);
    memset(dom_sibling, 0xff, sizeof(uint32_t) * nb);

    /* Iterative DFS postorder from entry block 0 */
    uint32_t post_cnt = 0u;
    uint32_t stk_top = 0u;
    vis[0] = 1u;
    stk_bb[0] = 0u;
    stk_idx[0] = 0u;
    stk_top = 1u;
    while (stk_top > 0u) {
        uint32_t bb = stk_bb[stk_top - 1u];
        uint32_t idx = stk_idx[stk_top - 1u];
        uint32_t last = fn->blocks[bb].last_inst;
        uint32_t scnt = 0u;
        const ZeusIrInst *term = NULL;
        if (last != ZEUS_IR_NONE) {
            term = &fn->insts[last];
            if (term->op == IR_JMP) { scnt = 1u; }
            else if (term->op == IR_BR) { scnt = 2u; }
            else if (term->op == IR_SWITCH) { scnt = 1u + term->arg_count; }
            else if (term->op == IR_INDIRECT_BR) { scnt = term->arg_count; }
        }
        if (idx < scnt) {
            stk_idx[stk_top - 1u] = idx + 1u;
            uint32_t succ = ZEUS_IR_NONE;
            if (term->op == IR_JMP) { succ = term->a; }
            else if (term->op == IR_BR) { succ = (idx == 0u) ? term->b : term->c; }
            else if (term->op == IR_SWITCH) {
                succ = (idx == 0u) ? term->b : fn->arg_pool[term->arg_start + idx - 1u];
            } else {
                succ = fn->arg_pool[term->arg_start + idx];
            }
            if (succ < nb && !vis[succ]) {
                vis[succ] = 1u;
                stk_bb[stk_top] = succ;
                stk_idx[stk_top] = 0u;
                stk_top++;
            }
        } else {
            stk_top--;
            post[post_cnt++] = bb;
        }
    }

    uint32_t rpo_cnt = post_cnt;
    for (uint32_t i = 0u; i < rpo_cnt; i++) {
        uint32_t bb = post[rpo_cnt - 1u - i];
        rpo[i] = bb;
        rpo_pos[bb] = i;
        if (fn->blocks[bb].first_inst == ZEUS_IR_NONE) {
            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                           "IR verify error in '%s': reachable bb%u is empty",
                           fn->name.ptr, bb);
            ok = false;
        }
    }
    if (!ok) {
        zeus_arena_free(&ver_ar);
        return false;
    }

    /* Build deduplicated CSR predecessor lists over reachable blocks */
    for (uint32_t i = 0u; i < rpo_cnt; i++) {
        uint32_t bb = rpo[i];
        uint32_t last = fn->blocks[bb].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *term = &fn->insts[last];
        uint32_t stamp = i + 1u;
        uint32_t scnt = 0u;
        if (term->op == IR_JMP) { scnt = 1u; }
        else if (term->op == IR_BR) { scnt = 2u; }
        else if (term->op == IR_SWITCH) { scnt = 1u + term->arg_count; }
        else if (term->op == IR_INDIRECT_BR) { scnt = term->arg_count; }
        for (uint32_t s = 0u; s < scnt; s++) {
            uint32_t succ = (term->op == IR_JMP) ? term->a
                            : (term->op == IR_BR ? (s == 0u ? term->b : term->c)
                                                 : (term->op == IR_SWITCH
                                                        ? (s == 0u ? term->b : fn->arg_pool[term->arg_start + s - 1u])
                                                        : fn->arg_pool[term->arg_start + s]));
            if (succ < nb && seen[succ] != stamp) {
                seen[succ] = stamp;
                pred_cnt[succ]++;
            }
        }
    }
    uint32_t total_preds = 0u;
    for (uint32_t bb = 0u; bb < nb; bb++) {
        pred_off[bb] = total_preds;
        total_preds += pred_cnt[bb];
        pred_cnt[bb] = pred_off[bb];
    }
    pred_off[nb] = total_preds;
    uint32_t *pred_data = ZEUS_ARENA_ALLOC_ARRAY(&ver_ar, uint32_t, total_preds > 0u ? total_preds : 1u);
    if (pred_data == NULL) {
        zeus_arena_free(&ver_ar);
        return false;
    }
    memset(seen, 0, sizeof(uint32_t) * nb);
    for (uint32_t i = 0u; i < rpo_cnt; i++) {
        uint32_t bb = rpo[i];
        uint32_t last = fn->blocks[bb].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *term = &fn->insts[last];
        uint32_t stamp = i + 1u;
        uint32_t scnt = 0u;
        if (term->op == IR_JMP) { scnt = 1u; }
        else if (term->op == IR_BR) { scnt = 2u; }
        else if (term->op == IR_SWITCH) { scnt = 1u + term->arg_count; }
        else if (term->op == IR_INDIRECT_BR) { scnt = term->arg_count; }
        for (uint32_t s = 0u; s < scnt; s++) {
            uint32_t succ = (term->op == IR_JMP) ? term->a
                            : (term->op == IR_BR ? (s == 0u ? term->b : term->c)
                                                 : (term->op == IR_SWITCH
                                                        ? (s == 0u ? term->b : fn->arg_pool[term->arg_start + s - 1u])
                                                        : fn->arg_pool[term->arg_start + s]));
            if (succ < nb && seen[succ] != stamp) {
                seen[succ] = stamp;
                pred_data[pred_cnt[succ]++] = bb;
            }
        }
    }

    /* Cooper-Harvey-Kennedy iterative immediate dominators */
    idom[0] = 0u;
    bool dom_changed = true;
    while (dom_changed) {
        dom_changed = false;
        for (uint32_t i = 1u; i < rpo_cnt; i++) {
            uint32_t bb = rpo[i];
            uint32_t new_idom = ZEUS_IR_NONE;
            for (uint32_t pi = pred_off[bb]; pi < pred_off[bb + 1u]; pi++) {
                uint32_t p = pred_data[pi];
                if (idom[p] == ZEUS_IR_NONE) { continue; }
                if (new_idom == ZEUS_IR_NONE) {
                    new_idom = p;
                } else {
                    uint32_t b1 = new_idom;
                    uint32_t b2 = p;
                    while (b1 != b2) {
                        while (rpo_pos[b1] > rpo_pos[b2]) { b1 = idom[b1]; }
                        while (rpo_pos[b2] > rpo_pos[b1]) { b2 = idom[b2]; }
                    }
                    new_idom = b1;
                }
            }
            if (new_idom != ZEUS_IR_NONE && idom[bb] != new_idom) {
                idom[bb] = new_idom;
                dom_changed = true;
            }
        }
    }

    /* Build dominator tree & iterative Euler tour for O(1) dominance queries */
    for (uint32_t i = 1u; i < rpo_cnt; i++) {
        uint32_t bb = rpo[i];
        uint32_t parent = idom[bb];
        if (parent != ZEUS_IR_NONE && parent < nb) {
            dom_sibling[bb] = dom_child[parent];
            dom_child[parent] = bb;
        }
    }
    uint32_t timer = 1u;
    stk_bb[0] = 0u;
    stk_idx[0] = dom_child[0];
    tin[0] = timer++;
    stk_top = 1u;
    while (stk_top > 0u) {
        uint32_t ch = stk_idx[stk_top - 1u];
        if (ch != ZEUS_IR_NONE) {
            stk_idx[stk_top - 1u] = dom_sibling[ch];
            tin[ch] = timer++;
            stk_bb[stk_top] = ch;
            stk_idx[stk_top] = dom_child[ch];
            stk_top++;
        } else {
            uint32_t bb = stk_bb[--stk_top];
            tout[bb] = timer++;
        }
    }

    /* Record intra-block instruction order for reachable blocks */
    for (uint32_t i = 0u; i < rpo_cnt; i++) {
        uint32_t bb = rpo[i];
        uint32_t ord = 1u;
        for (uint32_t cur = fn->blocks[bb].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            inst_ord[cur] = ord++;
        }
    }

    /* Verify PHI-predecessor matching & SSA dominance across all reachable blocks */
    uint32_t pred_cur_stamp = 0u;
    uint32_t phi_cur_stamp = 0u;
    for (uint32_t i = 0u; i < rpo_cnt; i++) {
        uint32_t bb = rpo[i];
        uint32_t b_pstart = pred_off[bb];
        uint32_t b_pend = pred_off[bb + 1u];
        uint32_t b_npreds = b_pend - b_pstart;
        pred_cur_stamp++;
        for (uint32_t pi = b_pstart; pi < b_pend; pi++) {
            pred_mark[pred_data[pi]] = pred_cur_stamp;
        }

        for (uint32_t cur = fn->blocks[bb].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            ZeusIrOp op = (ZeusIrOp)ins->op;
            if (op == IR_PHI) {
                phi_cur_stamp++;
                uint32_t matched_reach_preds = 0u;
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t pbb = fn->arg_pool[ins->arg_start + k];
                    uint32_t pval = fn->arg_pool[ins->arg_start + k + 1u];
                    if (rpo_pos[pbb] == ZEUS_IR_NONE) {
                        /* Skip dominance/match check for unreachable predecessor edge */
                        continue;
                    }
                    if (pred_mark[pbb] != pred_cur_stamp) {
                        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                       "IR verify error in '%s': phi %%%u in bb%u references non-predecessor bb%u",
                                       fn->name.ptr, cur, bb, pbb);
                        ok = false;
                        continue;
                    }
                    if (phi_seen[pbb] != phi_cur_stamp) {
                        phi_seen[pbb] = phi_cur_stamp;
                        matched_reach_preds++;
                    } else {
                        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                       "IR verify error in '%s': phi %%%u in bb%u has duplicate predecessor bb%u",
                                       fn->name.ptr, cur, bb, pbb);
                        ok = false;
                    }
                    const ZeusIrInst *def = &fn->insts[pval];
                    uint32_t def_bb = def->block_id;
                    if (!(def->op == IR_ALLOCA && def_bb == 0u)) {
                        if (inst_ord[pval] == 0u || def_bb >= nb || rpo_pos[def_bb] == ZEUS_IR_NONE ||
                            !(tin[def_bb] != 0u && tin[def_bb] <= tin[pbb] && tout[pbb] <= tout[def_bb])) {
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error in '%s': phi %%%u incoming %%%u (bb%u) does not dominate pred bb%u",
                                           fn->name.ptr, cur, pval, def_bb, pbb);
                            ok = false;
                        }
                    }
                }
                if (b_npreds == 0u || matched_reach_preds != b_npreds) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "IR verify error in '%s': phi %%%u in bb%u covers %u of %u reachable predecessors",
                                   fn->name.ptr, cur, bb, matched_reach_preds, b_npreds);
                    ok = false;
                }
                continue;
            }

            /* Collect all SSA value operands of non-PHI instruction */
            uint32_t fix_ops[3];
            uint32_t fix_cnt = 0u;
            if (op == IR_CALL) {
                if (ins->sym.ptr == NULL) { fix_ops[fix_cnt++] = ins->a; }
                if (ins->call_ret_ptr != ZEUS_IR_NONE) { fix_ops[fix_cnt++] = ins->call_ret_ptr; }
            } else if (op == IR_RET) {
                if (ins->a != ZEUS_IR_NONE) { fix_ops[fix_cnt++] = ins->a; }
            } else if (op == IR_BR || op == IR_SWITCH || op == IR_INDIRECT_BR ||
                       op == IR_LOAD || op == IR_NEG || op == IR_NOT ||
                       op == IR_CLZ || op == IR_CTZ || op == IR_BSWAP || op == IR_POPCNT ||
                       op == IR_FNEG || op == IR_SEXT || op == IR_ZEXT || op == IR_TRUNC ||
                       op == IR_FEXT || op == IR_FTRUNC || op == IR_SITOFP || op == IR_UITOFP ||
                       op == IR_FPTOSI || op == IR_FPTOUI || op == IR_PTRTOINT || op == IR_INTTOPTR ||
                       op == IR_COPY || op == IR_ATOMIC_LOAD || op == IR_GS_LOAD || op == IR_DYN_ALLOCA ||
                       op == IR_VA_START || op == IR_VA_ARG || op == IR_VSPLAT || op == IR_VLOAD ||
                       op == IR_VMOVMASK || op == IR_VSADDLP ||
                       op == IR_VBITCAST || op == IR_VSHIFT ||
                       (op == IR_VAES && ins->cmp >= 2u) ||
                       (op == IR_VNEON && (ins->cmp <= 2u || (ins->cmp >= 8u && ins->cmp <= 15u) ||
                                           ins->cmp == IR_VNEON_FSQRTQ || ins->cmp == IR_VNEON_FCVTZS ||
                                           ins->cmp == IR_VNEON_FRINTP64 || ins->cmp == IR_VNEON_FRINTPQ ||
                                           ins->cmp == IR_VNEON_RSHRN ||
                                           ins->cmp == IR_VNEON_FCVTL_F32_F16 ||
                                           ins->cmp == IR_VNEON_FCVTL2_F32_F16 ||
                                           ins->cmp == IR_VNEON_FCVTN_F16_F32 ||
                                           ins->cmp == IR_VNEON_F16_UNOP ||
                                           ins->cmp == IR_VNEON_SCALAR_F16_TO_F32 ||
                                           ins->cmp == IR_VNEON_SCALAR_F32_TO_F16 ||
                                           ins->cmp == IR_VNEON_GET_LANE)) ||
                       (op >= IR_VREDUCE_ADD && op <= IR_VREDUCE_UMAX)) {
                fix_ops[fix_cnt++] = ins->a;
            } else if (op == IR_SELECT || op == IR_VSELECT || op == IR_CAS ||
                       op == IR_ATOMIC_CAS16 || op == IR_CPUID ||
                       (op == IR_VSHA256 && ins->cmp != 2u) ||
                       (op == IR_VNEON && (ins->cmp == IR_VNEON_SMLAL || ins->cmp == IR_VNEON_UMLAL ||
                                           (ins->cmp >= IR_VNEON_SDOT && ins->cmp <= IR_VNEON_UDOT64) ||
                                           ins->cmp == IR_VNEON_F16_FMA))) {
                fix_ops[fix_cnt++] = ins->a;
                fix_ops[fix_cnt++] = ins->b;
                fix_ops[fix_cnt++] = ins->c;
            } else if (op != IR_NOP && op != IR_CONST_I && op != IR_CONST_F &&
                       op != IR_SYM_ADDR && op != IR_GLOBAL_ADDR && op != IR_TLS_ADDR &&
                       op != IR_BLOCK_ADDR && op != IR_ARG && op != IR_ALLOCA &&
                       op != IR_FRAME_ADDR && op != IR_SRET_PTR && op != IR_FENCE && op != IR_JMP &&
                       op != IR_UNREACHABLE && op != IR_TRAP) {
                fix_ops[fix_cnt++] = ins->a;
                fix_ops[fix_cnt++] = ins->b;
            }

            uint32_t total_ops = fix_cnt + (op == IR_CALL ? ins->arg_count : 0u);
            for (uint32_t oi = 0u; oi < total_ops; oi++) {
                uint32_t v = (oi < fix_cnt)
                                 ? fix_ops[oi]
                                 : fn->arg_pool[ins->arg_start + (oi - fix_cnt)];
                const ZeusIrInst *def = &fn->insts[v];
                uint32_t def_bb = def->block_id;
                if (def->op == IR_ALLOCA && def_bb == 0u) {
                    continue;
                }
                if (inst_ord[v] == 0u || def_bb >= nb || rpo_pos[def_bb] == ZEUS_IR_NONE) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "IR verify error in '%s': %%%u in bb%u uses %%%u from unreachable bb%u",
                                   fn->name.ptr, cur, bb, v, def_bb);
                    ok = false;
                } else if (def_bb == bb) {
                    if (inst_ord[v] >= inst_ord[cur]) {
                        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                       "IR verify error in '%s': %%%u in bb%u uses %%%u before definition",
                                       fn->name.ptr, cur, bb, v);
                        ok = false;
                    }
                } else if (!(tin[def_bb] != 0u && tin[def_bb] <= tin[bb] && tout[bb] <= tout[def_bb])) {
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "IR verify error in '%s': %%%u (bb%u) does not dominate use %%%u (bb%u)",
                                   fn->name.ptr, v, def_bb, cur, bb);
                    ok = false;
                }
            }
        }
    }

    zeus_arena_free(&ver_ar);
    return ok;
}

bool zeus_ir_verify(const ZeusIrModule *mod, ZeusDiagList *diags) {
    ZEUS_ASSERT(mod != NULL && diags != NULL);
    bool ok = true;
    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (!zeus_ir_verify_func(fn, diags)) {
            ok = false;
        }
    }
    return ok;
}
