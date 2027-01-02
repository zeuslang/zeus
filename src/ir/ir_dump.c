#include "ir/ir.h"
#include <inttypes.h>
#include "core/zeus_core.h"

const char *zeus_ir_type_name(ZeusIrType ty) {
    switch (ty) {
        case IR_VOID: return "void";
        case IR_I8: return "i8";
        case IR_I16: return "i16";
        case IR_I32: return "i32";
        case IR_I64: return "i64";
        case IR_F32: return "f32";
        case IR_F64: return "f64";
        case IR_PTR: return "ptr";
        case IR_V16I8: return "v16i8";
        case IR_V8I16: return "v8i16";
        case IR_V4I32: return "v4i32";
        case IR_V2I64: return "v2i64";
        case IR_V4F32: return "v4f32";
        case IR_V2F64: return "v2f64";
        case IR_V32I8: return "v32i8";
        case IR_V16I16: return "v16i16";
        case IR_V8I32: return "v8i32";
        case IR_V4I64: return "v4i64";
        case IR_V8F32: return "v8f32";
        case IR_V4F64: return "v4f64";
    }
    return "?";
}

const char *zeus_ir_op_name(ZeusIrOp op) {
    switch (op) {
        case IR_NOP: return "nop";
        case IR_CONST_I: return "const";
        case IR_CONST_F: return "fconst";
        case IR_SYM_ADDR: return "symaddr";
        case IR_GLOBAL_ADDR: return "globaladdr";
        case IR_TLS_ADDR: return "tlsaddr";
        case IR_BLOCK_ADDR: return "blockaddr";
        case IR_ARG: return "arg";
        case IR_ALLOCA: return "alloca";
        case IR_LOAD: return "load";
        case IR_STORE: return "store";
        case IR_ADD: return "add";
        case IR_SUB: return "sub";
        case IR_MUL: return "mul";
        case IR_UMULH: return "umulh";
        case IR_SMULH: return "smulh";
        case IR_SDIV: return "sdiv";
        case IR_UDIV: return "udiv";
        case IR_SREM: return "srem";
        case IR_UREM: return "urem";
        case IR_AND: return "and";
        case IR_OR: return "or";
        case IR_XOR: return "xor";
        case IR_SHL: return "shl";
        case IR_LSHR: return "lshr";
        case IR_ASHR: return "ashr";
        case IR_ROTR: return "rotr";
        case IR_NEG: return "neg";
        case IR_NOT: return "not";
        case IR_CLZ: return "clz";
        case IR_CTZ: return "ctz";
        case IR_BSWAP: return "bswap";
        case IR_POPCNT: return "popcnt";
        case IR_FRAME_ADDR: return "frameaddr";
        case IR_SRET_PTR: return "sretptr";
        case IR_FADD: return "fadd";
        case IR_FSUB: return "fsub";
        case IR_FMUL: return "fmul";
        case IR_FDIV: return "fdiv";
        case IR_FNEG: return "fneg";
        case IR_ICMP: return "icmp";
        case IR_FCMP: return "fcmp";
        case IR_SEXT: return "sext";
        case IR_ZEXT: return "zext";
        case IR_TRUNC: return "trunc";
        case IR_FEXT: return "fext";
        case IR_FTRUNC: return "ftrunc";
        case IR_SITOFP: return "sitofp";
        case IR_UITOFP: return "uitofp";
        case IR_FPTOSI: return "fptosi";
        case IR_FPTOUI: return "fptoui";
        case IR_PTRTOINT: return "ptrtoint";
        case IR_INTTOPTR: return "inttoptr";
        case IR_PHI: return "phi";
        case IR_COPY: return "copy";
        case IR_SELECT: return "select";
        case IR_CALL: return "call";
        case IR_CAS: return "cas";
        case IR_ATOMIC_LOAD: return "atomic_load";
        case IR_ATOMIC_STORE: return "atomic_store";
        case IR_ATOMIC_RMW: return "atomic_rmw";
        case IR_ATOMIC_LOAD16: return "atomic_load16";
        case IR_ATOMIC_STORE16: return "atomic_store16";
        case IR_ATOMIC_CAS16: return "atomic_cas16";
        case IR_FENCE: return "fence";
        case IR_CPUID: return "cpuid";
        case IR_GS_LOAD: return "gs_load";
        case IR_DYN_ALLOCA: return "dyn_alloca";
        case IR_VA_START: return "va_start";
        case IR_VA_ARG: return "va_arg";
        case IR_VSPLAT: return "vsplat";
        case IR_VLOAD: return "vload";
        case IR_VSTORE: return "vstore";
        case IR_VADD: return "vadd";
        case IR_VSUB: return "vsub";
        case IR_VMUL: return "vmul";
        case IR_VFDIV: return "vfdiv";
        case IR_VAND: return "vand";
        case IR_VOR: return "vor";
        case IR_VXOR: return "vxor";
        case IR_VSMIN: return "vsmin";
        case IR_VSMAX: return "vsmax";
        case IR_VUMIN: return "vumin";
        case IR_VUMAX: return "vumax";
        case IR_VCMP: return "vcmp";
        case IR_VSELECT: return "vselect";
        case IR_VMOVMASK: return "vmovmask";
        case IR_VPACK: return "vpack";
        case IR_VSADDLP: return "vsaddlp";
        case IR_VSMUL_SUM: return "vsmul.sum";
        case IR_VREDUCE_ADD: return "vreduce.add";
        case IR_VREDUCE_AND: return "vreduce.and";
        case IR_VREDUCE_OR: return "vreduce.or";
        case IR_VREDUCE_XOR: return "vreduce.xor";
        case IR_VREDUCE_SMIN: return "vreduce.smin";
        case IR_VREDUCE_SMAX: return "vreduce.smax";
        case IR_VREDUCE_UMIN: return "vreduce.umin";
        case IR_VREDUCE_UMAX: return "vreduce.umax";
        case IR_VBITCAST: return "vbitcast";
        case IR_VSHUFFLE: return "vshuffle";
        case IR_VEXT: return "vext";
        case IR_VSHIFT: return "vshift";
        case IR_CRC32: return "crc32";
        case IR_VAES: return "vaes";
        case IR_VSHA256: return "vsha256";
        case IR_VNEON: return "vneon";
        case IR_JMP: return "jmp";
        case IR_BR: return "br";
        case IR_SWITCH: return "switch";
        case IR_INDIRECT_BR: return "indirectbr";
        case IR_RET: return "ret";
        case IR_UNREACHABLE: return "unreachable";
        case IR_TRAP: return "trap";
    }
    return "?";
}

const char *zeus_ir_cmp_name(ZeusIrCmp cmp) {
    switch (cmp) {
        case IR_CMP_EQ: return "eq";
        case IR_CMP_NE: return "ne";
        case IR_CMP_SLT: return "slt";
        case IR_CMP_SLE: return "sle";
        case IR_CMP_SGT: return "sgt";
        case IR_CMP_SGE: return "sge";
        case IR_CMP_ULT: return "ult";
        case IR_CMP_ULE: return "ule";
        case IR_CMP_UGT: return "ugt";
        case IR_CMP_UGE: return "uge";
    }
    return "?";
}

void zeus_ir_dump_func(const ZeusIrFunc *fn, FILE *out) {
    ZEUS_ASSERT(fn != NULL && out != NULL);
    if (!fn->is_defined) {
        fprintf(out, "declare %s @%s(...)\n", zeus_ir_type_name(fn->ret_type), fn->name.ptr);
        return;
    }
    fprintf(out, "define %s @%s(", zeus_ir_type_name(fn->ret_type), fn->name.ptr);
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        if (i > 0u) {
            fputs(", ", out);
        }
        fprintf(out, "%s", zeus_ir_type_name(fn->param_types[i]));
    }
    if (fn->is_variadic) {
        if (fn->param_count > 0u) {
            fputs(", ", out);
        }
        fputs("...", out);
    }
    fputs(") {\n", out);

    for (uint32_t b = 0u; b < fn->block_count; b++) {
        fprintf(out, "bb%u:\n", b);
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            fputs("  ", out);
            if (ins->type != IR_VOID) {
                fprintf(out, "%%%u = ", ins->id);
            }
            fprintf(out, "%s", zeus_ir_op_name(ins->op));
            if (ins->type != IR_VOID) {
                fprintf(out, ".%s", zeus_ir_type_name(ins->type));
            }
            switch (ins->op) {
                case IR_CONST_I:
                    fprintf(out, " %llu", (unsigned long long)ins->imm_u64);
                    break;
                case IR_CONST_F:
                    fprintf(out, " %g", ins->imm_f64);
                    break;
                case IR_SYM_ADDR:
                case IR_GLOBAL_ADDR:
                case IR_TLS_ADDR:
                    fprintf(out, " @%s", ins->sym.ptr);
                    break;
                case IR_BLOCK_ADDR:
                    fprintf(out, " @%s (bb%u)", ins->sym.ptr, ins->arg_start);
                    break;
                case IR_ARG:
                    fprintf(out, " #%llu", (unsigned long long)ins->imm_u64);
                    break;
                case IR_ALLOCA:
                    fprintf(out, " size=%llu align=%u",
                            (unsigned long long)ins->imm_u64, ins->a);
                    break;
                case IR_LOAD:
                case IR_NEG:
                case IR_NOT:
                case IR_CLZ:
                case IR_CTZ:
                case IR_BSWAP:
                case IR_POPCNT:
                case IR_FNEG:
                case IR_SEXT:
                case IR_ZEXT:
                case IR_TRUNC:
                case IR_FEXT:
                case IR_FTRUNC:
                case IR_SITOFP:
                case IR_UITOFP:
                case IR_FPTOSI:
                case IR_FPTOUI:
                case IR_PTRTOINT:
                case IR_INTTOPTR:
                case IR_VA_START:
                case IR_VA_ARG:
                case IR_VSPLAT:
                case IR_VLOAD:
                case IR_VSADDLP:
                case IR_VMOVMASK:
                case IR_VREDUCE_ADD:
                case IR_VREDUCE_AND:
                case IR_VREDUCE_OR:
                case IR_VREDUCE_XOR:
                case IR_VREDUCE_SMIN:
                case IR_VREDUCE_SMAX:
                case IR_VREDUCE_UMIN:
                case IR_VREDUCE_UMAX:
                case IR_VBITCAST:
                    fprintf(out, " %%%u", ins->a);
                    break;
                case IR_VSHUFFLE:
                    fprintf(out, " %%%u, %%%u mode=%u", ins->a, ins->b, (unsigned)ins->cmp);
                    break;
                case IR_VEXT:
                    fprintf(out, " %%%u, %%%u, #%llu", ins->a, ins->b,
                            (unsigned long long)ins->imm_u64);
                    break;
                case IR_VSHIFT:
                    fprintf(out, " %s %%%u, #%llu",
                            ins->cmp == 0u ? "shl" : (ins->cmp == 1u ? "lshr" : "ashr"),
                            ins->a, (unsigned long long)ins->imm_u64);
                    break;
                case IR_CRC32:
                    fprintf(out, " sub=%u %%%u, %%%u", (unsigned)ins->cmp, ins->a, ins->b);
                    break;
                case IR_VAES:
                    if (ins->cmp < 2u) {
                        fprintf(out, " sub=%u %%%u, %%%u", (unsigned)ins->cmp, ins->a, ins->b);
                    } else {
                        fprintf(out, " sub=%u %%%u", (unsigned)ins->cmp, ins->a);
                    }
                    break;
                case IR_VSHA256:
                    if (ins->cmp == 2u) {
                        fprintf(out, " su0 %%%u, %%%u", ins->a, ins->b);
                    } else {
                        fprintf(out, " sub=%u %%%u, %%%u, %%%u",
                                (unsigned)ins->cmp, ins->a, ins->b, ins->c);
                    }
                    break;
                case IR_VNEON:
                    if (ins->c != ZEUS_IR_NONE) {
                        fprintf(out, " sub=%u %%%u, %%%u, %%%u #%llu",
                                (unsigned)ins->cmp, ins->a, ins->b, ins->c,
                                (unsigned long long)ins->imm_u64);
                    } else if (ins->b != ZEUS_IR_NONE) {
                        fprintf(out, " sub=%u %%%u, %%%u #%llu",
                                (unsigned)ins->cmp, ins->a, ins->b,
                                (unsigned long long)ins->imm_u64);
                    } else {
                        fprintf(out, " sub=%u %%%u #%llu",
                                (unsigned)ins->cmp, ins->a,
                                (unsigned long long)ins->imm_u64);
                    }
                    break;
                case IR_STORE:
                case IR_VSTORE:
                    fprintf(out, " [%%%u], %%%u", ins->a, ins->b);
                    break;
                case IR_ICMP:
                case IR_FCMP:
                case IR_VCMP:
                    fprintf(out, " %s %%%u, %%%u", zeus_ir_cmp_name(ins->cmp), ins->a, ins->b);
                    break;
                case IR_COPY:
                    fprintf(out, " %%%u", ins->a);
                    break;
                case IR_SELECT:
                case IR_VSELECT:
                    fprintf(out, " %%%u, %%%u, %%%u", ins->a, ins->b, ins->c);
                    break;
                case IR_CAS:
                    fprintf(out, " [%%%u], %%%u, %%%u ord=%u", ins->a, ins->b, ins->c,
                            (unsigned)ins->cmp);
                    break;
                case IR_ATOMIC_LOAD:
                    fprintf(out, " [%%%u] ord=%u", ins->a, (unsigned)ins->cmp);
                    break;
                case IR_ATOMIC_STORE:
                    fprintf(out, " [%%%u], %%%u ord=%u", ins->a, ins->b, (unsigned)ins->cmp);
                    break;
                case IR_ATOMIC_RMW: {
                    static const char *const k_rmw[] = {
                        "xchg", "add", "sub", "and", "or", "xor"
                    };
                    const char *rn = ins->cmp < 6u ? k_rmw[ins->cmp] : "?";
                    fprintf(out, " %s [%%%u], %%%u ord=%llu", rn, ins->a, ins->b,
                            (unsigned long long)ins->imm_u64);
                    break;
                }
                case IR_ATOMIC_LOAD16:
                    fprintf(out, " dst=[%%%u], src=[%%%u] ord=%u", ins->a, ins->b,
                            (unsigned)ins->cmp);
                    break;
                case IR_ATOMIC_STORE16:
                    fprintf(out, " dst=[%%%u], src=[%%%u] ord=%u", ins->a, ins->b,
                            (unsigned)ins->cmp);
                    break;
                case IR_ATOMIC_CAS16:
                    fprintf(out, " [%%%u], exp=[%%%u], des=[%%%u] ord=%u",
                            ins->a, ins->b, ins->c, (unsigned)ins->cmp);
                    break;
                case IR_FENCE:
                    fprintf(out, " ord=%u%s", (unsigned)ins->cmp,
                            ins->imm_u64 == 2u ? " yield"
                            : (ins->imm_u64 != 0u ? " signal" : ""));
                    break;
                case IR_CPUID:
                    fprintf(out, " out=[%%%u], eax=%%%u, ecx=%%%u", ins->a, ins->b, ins->c);
                    break;
                case IR_GS_LOAD:
                    fprintf(out, " gs:[%%%u]", ins->a);
                    break;
                case IR_DYN_ALLOCA:
                    fprintf(out, " %%%u", ins->a);
                    break;
                case IR_PHI:
                    for (uint32_t i = 0u; i < ins->arg_count; i += 2u) {
                        if (i > 0u) { fputs(",", out); }
                        fprintf(out, " [bb%u: %%%u]",
                                fn->arg_pool[ins->arg_start + i],
                                fn->arg_pool[ins->arg_start + i + 1u]);
                    }
                    break;
                case IR_CALL:
                    if (ins->sym.ptr != NULL) {
                        fprintf(out, " @%s(", ins->sym.ptr);
                    } else {
                        fprintf(out, " %%%u(", ins->a);
                    }
                    for (uint32_t i = 0u; i < ins->arg_count; i++) {
                        if (i > 0u) {
                            fputs(", ", out);
                        }
                        fprintf(out, "%%%u", fn->arg_pool[ins->arg_start + i]);
                    }
                    fputc(')', out);
                    break;
                case IR_JMP:
                    fprintf(out, " bb%u", ins->a);
                    break;
                case IR_BR:
                    fprintf(out, " %%%u, bb%u, bb%u", ins->a, ins->b, ins->c);
                    break;
                case IR_SWITCH:
                    fprintf(out, " %%%u, default bb%u, base=%" PRIu64 ", [",
                            ins->a, ins->b, ins->imm_u64);
                    for (uint32_t i = 0u; i < ins->arg_count; i++) {
                        if (i > 0u) { fputs(", ", out); }
                        fprintf(out, "bb%u", fn->arg_pool[ins->arg_start + i]);
                    }
                    fputc(']', out);
                    break;
                case IR_INDIRECT_BR:
                    fprintf(out, " %%%u, [", ins->a);
                    for (uint32_t i = 0u; i < ins->arg_count; i++) {
                        if (i > 0u) { fputs(", ", out); }
                        fprintf(out, "bb%u", fn->arg_pool[ins->arg_start + i]);
                    }
                    fputc(']', out);
                    break;
                case IR_RET:
                    if (ins->a != ZEUS_IR_NONE) {
                        fprintf(out, " %%%u", ins->a);
                    }
                    break;
                case IR_NOP:
                case IR_UNREACHABLE:
                case IR_TRAP:
                case IR_FRAME_ADDR:
                case IR_SRET_PTR:
                    break;
                default:
                    fprintf(out, " %%%u, %%%u", ins->a, ins->b);
                    break;
            }
            fputc('\n', out);
        }
    }
    fputs("}\n\n", out);
}

void zeus_ir_dump(const ZeusIrModule *mod, FILE *out) {
    ZEUS_ASSERT(mod != NULL && out != NULL);

    for (const ZeusIrData *d = mod->rodata; d != NULL; d = d->next) {
        fprintf(out, "rodata @%s = bytes[%u]\n", d->name.ptr, d->len);
    }

    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        zeus_ir_dump_func(fn, out);
    }
}
