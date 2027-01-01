#include "ir/ir_build_internal.h"

void f64_to_f128(double d, uint64_t *out_lo, uint64_t *out_hi) {
    uint64_t bits = zeus_f64_to_u64(d);
    uint64_t sign = (bits >> 63) & 1u;
    uint64_t exp = (bits >> 52) & 0x7ffu;
    uint64_t frac = bits & ((UINT64_C(1) << 52) - 1u);
    if (exp == 0u) {
        if (frac == 0u) {
            *out_lo = 0u;
            *out_hi = sign << 63;
            return;
        }
        int shift = 0;
        while ((frac & (UINT64_C(1) << 52)) == 0u) {
            frac <<= 1;
            shift++;
        }
        frac &= (UINT64_C(1) << 52) - 1u;
        uint64_t qexp = (uint64_t)(16383 - 1022 - shift);
        *out_hi = (sign << 63) | (qexp << 48) | (frac >> 4);
        *out_lo = frac << 60;
        return;
    }
    if (exp == 0x7ffu) {
        *out_hi = (sign << 63) | (UINT64_C(0x7fff) << 48) | (frac >> 4);
        *out_lo = frac << 60;
        return;
    }
    uint64_t qexp = exp + (16383u - 1023u);
    *out_hi = (sign << 63) | (qexp << 48) | (frac >> 4);
    *out_lo = frac << 60;
}

void f64_to_f80(double d, uint8_t out16[16]) {
    memset(out16, 0, 16u);
    uint64_t bits = zeus_f64_to_u64(d);
    uint16_t sign = (uint16_t)((bits >> 63) & 1u);
    uint64_t exp = (bits >> 52) & 0x7ffu;
    uint64_t frac = bits & ((UINT64_C(1) << 52) - 1u);
    uint64_t mant = 0u;
    uint16_t e80 = 0u;
    if (exp == 0u) {
        if (frac != 0u) {
            int shift = 0;
            while ((frac & (UINT64_C(1) << 52)) == 0u) {
                frac <<= 1;
                shift++;
            }
            mant = frac << 11;
            e80 = (uint16_t)(16383 - 1022 - shift);
        }
    } else if (exp == 0x7ffu) {
        e80 = 0x7fffu;
        mant = (UINT64_C(1) << 63) | (frac << 11);
    } else {
        e80 = (uint16_t)(exp + (16383u - 1023u));
        mant = (UINT64_C(1) << 63) | (frac << 11);
    }
    uint16_t se = (uint16_t)((sign << 15) | e80);
    zeus_write_le64(out16, mant);
    zeus_write_le16(out16 + 8, se);
}

ZeusIrType ast_type_to_ir(const ZeusType *ty) {
    if (ty == NULL) {
        return IR_VOID;
    }
    switch (ty->kind) {
        case TY_VOID: return IR_VOID;
        case TY_BOOL:
        case TY_CHAR:
        case TY_SCHAR:
        case TY_UCHAR: return IR_I8;
        case TY_SHORT:
        case TY_USHORT:
        case TY_F16: return IR_I16;
        case TY_INT:
        case TY_UINT: return IR_I32;
        case TY_ENUM:
            if (ty->size == 1u) { return IR_I8; }
            if (ty->size == 2u) { return IR_I16; }
            if (ty->size == 8u) { return IR_I64; }
            return IR_I32;
        case TY_LONG:
        case TY_ULONG: return ty->size == 8u ? IR_I64 : IR_I32;
        case TY_LLONG:
        case TY_ULLONG: return IR_I64;
        case TY_INT128:
        case TY_UINT128: return IR_PTR;
        case TY_FLOAT: return IR_F32;
        case TY_DOUBLE: return IR_F64;
        case TY_LDOUBLE: return ty->size == 16u ? IR_PTR : IR_F64;
        case TY_PTR:
        case TY_NULLPTR:
        case TY_ARRAY:
        case TY_VECTOR:
        case TY_STRUCT:
        case TY_UNION:
        case TY_FUNC: return IR_PTR;
    }
    return IR_I32;
}

/* Recursively test AAPCS64 HFA: 1..4 floats, 1..4 doubles, or 1..4 128-bit long doubles */
static bool collect_hfa(const ZeusType *ty, ZeusTypeKind *elem_kind, uint32_t *count) {
    if (ty == NULL) {
        return false;
    }
    if (ty->kind == TY_FLOAT || ty->kind == TY_DOUBLE || ty->kind == TY_LDOUBLE) {
        ZeusTypeKind norm = (ty->kind == TY_FLOAT)
                               ? TY_FLOAT
                               : ((ty->kind == TY_LDOUBLE && ty->size == 16u) ? TY_LDOUBLE : TY_DOUBLE);
        if (*elem_kind == TY_VOID) {
            *elem_kind = norm;
        } else if (*elem_kind != norm) {
            return false;
        }
        (*count)++;
        return *count <= 4u;
    }
    if (ty->kind == TY_VECTOR && (ty->size == 8u || ty->size == 16u)) {
        ZeusTypeKind norm = (ty->size == 16u) ? TY_LDOUBLE : TY_DOUBLE;
        if (*elem_kind == TY_VOID) {
            *elem_kind = norm;
        } else if (*elem_kind != norm) {
            return false;
        }
        (*count)++;
        return *count <= 4u;
    }
    if (ty->kind == TY_ARRAY) {
        if (ty->is_incomplete || ty->array_len == 0u || ty->array_len > 4u) {
            return false;
        }
        for (uint64_t i = 0u; i < ty->array_len; i++) {
            if (!collect_hfa(ty->base, elem_kind, count)) {
                return false;
            }
        }
        return true;
    }
    if (ty->kind == TY_STRUCT) {
        if (!ty->is_complete || ty->fields == NULL) {
            return false;
        }
        for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
            if (f->is_bitfield || !collect_hfa(f->type, elem_kind, count)) {
                return false;
            }
        }
        return *count > 0u;
    }
    if (ty->kind == TY_UNION) {
        if (!ty->is_complete || ty->fields == NULL) {
            return false;
        }
        uint32_t max_c = 0u;
        for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
            uint32_t sub_c = 0u;
            if (f->is_bitfield || !collect_hfa(f->type, elem_kind, &sub_c)) {
                return false;
            }
            if (sub_c > max_c) { max_c = sub_c; }
        }
        *count += max_c;
        return *count > 0u && *count <= 4u;
    }
    return false;
}

static bool classify_sysv_eb(const ZeusType *ty, uint64_t base_off, uint8_t eb[2]) {
    if (ty == NULL || ty->size == 0u) { return true; }
    if (ty->kind == TY_FLOAT || ty->kind == TY_DOUBLE) {
        uint64_t idx = base_off / 8u;
        if (idx < 2u && eb[idx] != 1u) { eb[idx] = 2u; }
        return true;
    }
    if (ty->kind == TY_VECTOR) {
        if (ty->size == 16u && base_off == 0u) {
            if (eb[0] != 1u) { eb[0] = 2u; }
            if (eb[1] != 1u) { eb[1] = 3u; }
            return true;
        }
        if (ty->size == 8u) {
            uint64_t idx = base_off / 8u;
            if (idx < 2u && eb[idx] != 1u) { eb[idx] = 2u; }
            return true;
        }
    }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
            if (f->is_bitfield) {
                uint64_t idx = (base_off + f->offset) / 8u;
                if (idx < 2u) { eb[idx] = 1u; }
            } else {
                uint64_t foff = base_off + f->offset;
                /* SysV AMD64 ABI §3.2.3: any aggregate containing an unaligned field has class MEMORY */
                if (f->type != NULL && f->type->align > 1u &&
                    (foff % (uint64_t)f->type->align) != 0u) {
                    return false;
                }
                if (!classify_sysv_eb(f->type, foff, eb)) {
                    return false;
                }
            }
        }
        return true;
    }
    if (ty->kind == TY_ARRAY) {
        for (uint64_t i = 0u; i < ty->array_len; i++) {
            if (!classify_sysv_eb(ty->base, base_off + i * ty->base->size, eb)) {
                return false;
            }
        }
        return true;
    }
    /* Integer / pointer / enum / _Bool -> INTEGER dominates SSE */
    uint64_t idx = base_off / 8u;
    if (idx < 2u) { eb[idx] = 1u; }
    if (ty->size > 0u) {
        uint64_t end_idx = (base_off + ty->size - 1u) / 8u;
        if (end_idx < 2u) { eb[end_idx] = 1u; }
    }
    return true;
}

typedef struct Rv64FlatFields {
    uint8_t nfp;
    uint8_t nint;
    uint8_t fp_sz[2];
    uint32_t fp_off[2];
    uint8_t int_sz;
    bool int_signed;
    uint32_t int_off;
    bool failed;
} Rv64FlatFields;

static void collect_rv64_fields(const ZeusType *ty, uint64_t base_off, Rv64FlatFields *out, int depth) {
    if (ty == NULL || out->failed || depth > 32) { out->failed = true; return; }
    if (ty->kind == TY_STRUCT) {
        for (const ZeusField *f = ty->fields; f != NULL; f = f->next) {
            if (f->is_bitfield) {
                if (f->bit_width == 0u) { continue; }
                /* RISC-V LP64D psABI: a single integer bitfield (<= XLEN bits, non-empty) paired
                 * with one FP real is flattened as an integer field at its storage unit offset. */
                if (f->type == NULL || f->type->size == 0u || f->type->size > 8u ||
                    f->bit_offset != 0u || out->nint >= 1u ||
                    ((uint32_t)out->nfp + (uint32_t)out->nint) >= 2u) {
                    out->failed = true;
                    return;
                }
                out->int_sz = (uint8_t)f->type->size;
                out->int_signed = !f->type->is_unsigned;
                out->int_off = (uint32_t)(base_off + f->offset);
                out->nint++;
                continue;
            }
            collect_rv64_fields(f->type, base_off + f->offset, out, depth + 1);
            if (out->failed) { return; }
        }
        return;
    }
    if (ty->kind == TY_UNION) {
        /* RISC-V LP64D psABI: unions are NEVER flattened for hardware-FP struct passing */
        out->failed = true;
        return;
    }
    if (ty->kind == TY_ARRAY) {
        if (ty->array_len == 0u) { return; }
        if (ty->array_len > 2u || ty->base == NULL) { out->failed = true; return; }
        for (uint64_t i = 0u; i < ty->array_len; i++) {
            collect_rv64_fields(ty->base, base_off + i * ty->base->size, out, depth + 1);
            if (out->failed) { return; }
        }
        return;
    }
    if (ty->kind == TY_FLOAT || ty->kind == TY_DOUBLE ||
        (ty->kind == TY_LDOUBLE && ty->size == 8u)) {
        if (out->nfp >= 2u || ((uint32_t)out->nfp + (uint32_t)out->nint) >= 2u) { out->failed = true; return; }
        out->fp_sz[out->nfp] = (uint8_t)ty->size;
        out->fp_off[out->nfp] = (uint32_t)base_off;
        out->nfp++;
        return;
    }
    if (ty->kind == TY_LDOUBLE || is_int128(ty) || ty->size == 0u || ty->size > 8u) {
        out->failed = true;
        return;
    }
    /* Scalar integer / pointer / enum / bool <= 8 bytes */
    if (out->nint >= 1u || ((uint32_t)out->nfp + (uint32_t)out->nint) >= 2u) { out->failed = true; return; }
    out->int_sz = (uint8_t)ty->size;
    out->int_signed = !ty->is_unsigned;
    out->int_off = (uint32_t)base_off;
    out->nint++;
}

ZeusAbiType zeus_classify_abi_type(const ZeusType *ty, const ZeusTarget *target) {
    ZeusAbiType res;
    memset(&res, 0, sizeof(res));
    if (ty == NULL || ty->kind == TY_VOID) {
        res.kind = ABI_SCALAR;
        res.scalar_ty = IR_VOID;
        return res;
    }
    if (ty->kind == TY_VECTOR) {
        res.scalar_ty = IR_PTR;
        res.size = (uint32_t)ty->size;
        res.align = ty->align > 0u ? ty->align : 1u;
        if (target->arch == ZEUS_ARCH_ARM64) {
            if (ty->size == 16u) {
                res.kind = ABI_STRUCT_HFA;
                res.hfa_count = 1u;
                res.hfa_is_f128 = true;
                return res;
            }
            if (ty->size == 8u) {
                res.kind = ABI_STRUCT_HFA;
                res.hfa_count = 1u;
                res.hfa_is_f64 = true;
                return res;
            }
            if (ty->size > 0u && ty->size < 8u) {
                res.kind = ABI_STRUCT_REGS;
                return res;
            }
        } else if (target->abi == ZEUS_ABI_X86_64_SYSV) {
            if (ty->size == 16u) {
                res.kind = ABI_STRUCT_REGS;
                res.sysv_eb[0] = 2u; /* SSE */
                res.sysv_eb[1] = 3u; /* SSEUP (upper 64 bits of same XMM register) */
                return res;
            }
            if (ty->size == 8u) {
                res.kind = ABI_STRUCT_REGS;
                res.sysv_eb[0] = 2u;
                res.sysv_eb[1] = 0u;
                return res;
            }
            if (ty->size > 0u && ty->size < 8u) {
                res.kind = ABI_STRUCT_REGS;
                res.sysv_eb[0] = 1u;
                res.sysv_eb[1] = 0u;
                return res;
            }
        }
        res.kind = ABI_STRUCT_INDIRECT;
        return res;
    }
    if (ty->kind != TY_STRUCT && ty->kind != TY_UNION) {
        if (is_ldouble16(ty)) {
            res.scalar_ty = IR_PTR;
            res.size = 16u;
            res.align = 16u;
            if (target->arch == ZEUS_ARCH_ARM64) {
                res.kind = ABI_STRUCT_HFA;
                res.hfa_count = 1u;
                res.hfa_is_f128 = true;
            } else if (target->arch == ZEUS_ARCH_RISCV64) {
                res.kind = ABI_STRUCT_REGS;
            } else {
                res.kind = ABI_X87_F80;
            }
            return res;
        }
        if (is_int128(ty)) {
            res.scalar_ty = IR_PTR;
            res.size = 16u;
            res.align = 16u;
            res.is_signed = (ty->kind == TY_INT128);
            if (target->abi == ZEUS_ABI_X86_64_SYSV) {
                res.kind = ABI_STRUCT_REGS;
                res.sysv_eb[0] = 1u;
                res.sysv_eb[1] = 1u;
            } else if (target->abi == ZEUS_ABI_X86_64_WIN64) {
                /* Win64 x86_64 (MinGW/Clang/GCC): __int128 is passed indirectly by pointer
                 * and returned in XMM0 (128-bit SSE register). */
                res.kind = ABI_STRUCT_REGS;
                res.sysv_eb[0] = 2u;
                res.sysv_eb[1] = 3u;
            } else if (target->arch == ZEUS_ARCH_ARM64 || target->arch == ZEUS_ARCH_RISCV64) {
                res.kind = ABI_STRUCT_REGS;
            } else {
                res.kind = ABI_STRUCT_INDIRECT;
            }
            return res;
        }
        res.kind = ABI_SCALAR;
        res.scalar_ty = (uint8_t)ast_type_to_ir(ty);
        res.is_signed = !ty->is_unsigned;
        res.size = (uint32_t)ty->size;
        res.align = ty->align;
        return res;
    }

    res.scalar_ty = IR_PTR;
    res.size = (uint32_t)ty->size;
    res.align = ty->align > 0u ? ty->align : 1u;

    if (target->arch == ZEUS_ARCH_ARM64) {
        ZeusTypeKind elem_k = TY_VOID;
        uint32_t cnt = 0u;
        if (ty->size > 0u && collect_hfa(ty, &elem_k, &cnt) && cnt >= 1u && cnt <= 4u) {
            uint64_t esz = (elem_k == TY_FLOAT) ? 4u : (elem_k == TY_DOUBLE ? 8u : 16u);
            if (ty->size == (uint64_t)cnt * esz) {
                res.kind = ABI_STRUCT_HFA;
                res.hfa_count = (uint8_t)cnt;
                res.hfa_is_f64 = (elem_k == TY_DOUBLE);
                res.hfa_is_f128 = (elem_k == TY_LDOUBLE);
                return res;
            }
        }
        if (ty->size <= 16u) {
            res.kind = ABI_STRUCT_REGS;
            return res;
        }
    } else if (target->abi == ZEUS_ABI_RISCV64_LP64D) {
        if (ty->kind == TY_STRUCT && ty->size > 0u && ty->size <= 16u) {
            Rv64FlatFields ff;
            memset(&ff, 0, sizeof(ff));
            collect_rv64_fields(ty, 0u, &ff, 0);
            if (!ff.failed && ff.nfp >= 1u && ((uint32_t)ff.nfp + (uint32_t)ff.nint) <= 2u) {
                res.kind = ABI_STRUCT_HFA;
                res.rv_fp_cnt = ff.nfp;
                res.rv_int_cnt = ff.nint;
                res.rv_fp_sz[0] = ff.fp_sz[0];
                res.rv_fp_sz[1] = ff.fp_sz[1];
                res.rv_fp_off[0] = ff.fp_off[0];
                res.rv_fp_off[1] = ff.fp_off[1];
                res.rv_int_sz = ff.int_sz;
                res.rv_int_signed = ff.int_signed;
                res.rv_int_off = ff.int_off;
                return res;
            }
        }
        if (ty->size <= 16u) {
            res.kind = ABI_STRUCT_REGS;
            return res;
        }
    } else if (target->abi == ZEUS_ABI_X86_64_SYSV) {
        /* Single-field 16-byte x87 long double struct (SysV X87+X87UP) */
        if (ty->size == 16u && ty->fields != NULL && ty->fields->next == NULL &&
            is_ldouble16(ty->fields->type)) {
            res.kind = ABI_X87_F80;
            return res;
        }
        if (ty->size <= 16u) {
            uint8_t eb[2] = { 0u, 0u };
            if (!classify_sysv_eb(ty, 0u, eb)) {
                res.kind = ABI_STRUCT_INDIRECT;
                return res;
            }
            if (eb[0] == 0u && ty->size > 0u) { eb[0] = 1u; }
            if (ty->size > 8u && eb[1] == 0u) { eb[1] = 1u; }
            res.kind = ABI_STRUCT_REGS;
            res.sysv_eb[0] = eb[0];
            res.sysv_eb[1] = eb[1];
            return res;
        }
    } else if (target->abi == ZEUS_ABI_X86_64_WIN64) {
        if (ty->size == 1u || ty->size == 2u || ty->size == 4u || ty->size == 8u) {
            res.kind = ABI_STRUCT_REGS;
            return res;
        }
    }
    res.kind = ABI_STRUCT_INDIRECT;
    return res;
}


ZeusAbiType make_ld16_abi(const ZeusTarget *t) {
    ZeusAbiType a;
    memset(&a, 0, sizeof(a));
    a.scalar_ty = IR_PTR;
    a.size = 16u;
    a.align = 16u;
    if (t->arch == ZEUS_ARCH_ARM64) {
        a.kind = ABI_STRUCT_HFA;
        a.hfa_count = 1u;
        a.hfa_is_f128 = true;
    } else if (t->arch == ZEUS_ARCH_RISCV64) {
        a.kind = ABI_STRUCT_REGS;
    } else {
        a.kind = ABI_X87_F80;
    }
    return a;
}

ZeusAbiType make_scalar_abi(ZeusIrType ir_ty, bool is_signed, const ZeusTarget *t) {
    ZeusAbiType a;
    memset(&a, 0, sizeof(a));
    a.kind = ABI_SCALAR;
    a.scalar_ty = (uint8_t)ir_ty;
    a.is_signed = is_signed;
    a.size = zeus_ir_type_bits(ir_ty, t) / 8u;
    a.align = a.size > 0u ? a.size : 1u;
    return a;
}

uint32_t emit_const_ld16(IrBuilder *b, double d) {
    uint32_t slot = emit_alloca_entry(b, 16u, 16u);
    uint64_t lo = 0u, hi = 0u;
    if (b->target->arch == ZEUS_ARCH_ARM64 || b->target->arch == ZEUS_ARCH_RISCV64) {
        f64_to_f128(d, &lo, &hi);
    } else {
        uint8_t raw[16];
        f64_to_f80(d, raw);
        lo = zeus_read_le64(raw);
        hi = zeus_read_le64(raw + 8);
    }
    uint32_t c_lo = emit_const_i(b, IR_I64, lo);
    uint32_t c_hi = emit_const_i(b, IR_I64, hi);
    (void)emit_inst(b, IR_STORE, IR_VOID, slot, c_lo, ZEUS_IR_NONE);
    uint32_t p_hi = emit_ptr_offset(b, slot, 8u);
    (void)emit_inst(b, IR_STORE, IR_VOID, p_hi, c_hi, ZEUS_IR_NONE);
    return slot;
}

uint32_t emit_ld16_helper_call(IrBuilder *b, const char *sym_name,
                                      uint32_t argc, const uint32_t *args,
                                      const ZeusAbiType *arg_abis,
                                      ZeusIrType ret_ty, ZeusAbiType ret_abi) {
    uint32_t astart = zeus_ir_alloc_arg_pool(b->fn, argc);
    for (uint32_t i = 0u; i < argc; i++) {
        b->fn->arg_pool[astart + i] = args[i];
    }
    ZeusIrCallInfo *ci = ZEUS_ARENA_NEW(b->arena, ZeusIrCallInfo);
    if (argc > 0u) {
        ci->arg_abis = ZEUS_ARENA_NEW_ARRAY(b->arena, ZeusAbiType, argc);
        memcpy(ci->arg_abis, arg_abis, sizeof(ZeusAbiType) * argc);
    }
    ci->ret_abi = ret_abi;
    ci->fixed_arg_count = argc;
    ci->is_variadic = false;

    uint32_t ret_slot = ZEUS_IR_NONE;
    ZeusIrType call_ty = ret_ty;
    if (ret_abi.kind != ABI_SCALAR) {
        ret_slot = emit_alloca_entry(b, 16u, 16u);
        call_ty = IR_VOID;
    }
    ZeusIrInst *ins = ir_alloc_inst(b->fn, IR_CALL, call_ty);
    ins->sym = zeus_intern(b->interner, sym_name);
    ins->arg_start = astart;
    ins->arg_count = argc;
    ins->call_ret_ptr = ret_slot;
    ins->call = ci;
    uint32_t id = ins->id;
    ir_append_inst_b(b, id);
    return ret_slot != ZEUS_IR_NONE ? ret_slot : id;
}

uint32_t emit_ld16_cmp(IrBuilder *b, ZeusBinOp op, uint32_t lhs, uint32_t rhs) {
    ZeusAbiType ld_abi = make_ld16_abi(b->target);
    ZeusAbiType aabis[2] = { ld_abi, ld_abi };
    uint32_t args[2] = { lhs, rhs };
    ZeusAbiType i32_abi = make_scalar_abi(IR_I32, true, b->target);
    if (b->target->arch == ZEUS_ARCH_ARM64 || b->target->arch == ZEUS_ARCH_RISCV64) {
        const char *fn_name = "__eqtf2";
        ZeusIrCmp cc = IR_CMP_EQ;
        switch (op) {
            case BIN_EQ: fn_name = "__eqtf2"; cc = IR_CMP_EQ; break;
            case BIN_NE: fn_name = "__netf2"; cc = IR_CMP_NE; break;
            case BIN_LT: fn_name = "__lttf2"; cc = IR_CMP_SLT; break;
            case BIN_LE: fn_name = "__letf2"; cc = IR_CMP_SLE; break;
            case BIN_GT: fn_name = "__gttf2"; cc = IR_CMP_SGT; break;
            case BIN_GE: fn_name = "__getf2"; cc = IR_CMP_SGE; break;
            default: break;
        }
        uint32_t r = emit_ld16_helper_call(b, fn_name, 2u, args, aabis, IR_I32, i32_abi);
        uint32_t z = emit_const_i(b, IR_I32, 0u);
        return emit_icmp(b, cc, r, z);
    }
    /* x86_64 SysV: __zeus_f80_cmp returns -1 (lt), 0 (eq), 1 (gt), 2 (unordered) */
    uint32_t r = emit_ld16_helper_call(b, "__zeus_f80_cmp", 2u, args, aabis, IR_I32, i32_abi);
    uint32_t z = emit_const_i(b, IR_I32, 0u);
    if (op == BIN_EQ) { return emit_icmp(b, IR_CMP_EQ, r, z); }
    if (op == BIN_NE) { return emit_icmp(b, IR_CMP_NE, r, z); }
    if (op == BIN_LT) { return emit_icmp(b, IR_CMP_SLT, r, z); }
    if (op == BIN_LE) { return emit_icmp(b, IR_CMP_SLE, r, z); }
    /* GT / GE: must exclude 2 (unordered) */
    uint32_t c1 = emit_const_i(b, IR_I32, 1u);
    if (op == BIN_GT) { return emit_icmp(b, IR_CMP_EQ, r, c1); }
    /* GE: r == 0 || r == 1 -> (uint32_t)r <= 1u */
    return emit_icmp(b, IR_CMP_ULE, r, c1);
}

/* ---------- Native 128-bit Integer (__int128 / unsigned __int128) Helpers ---------- */

void i128_load_pair(IrBuilder *b, uint32_t ptr, uint32_t *out_lo, uint32_t *out_hi) {
    *out_lo = emit_inst(b, IR_LOAD, IR_I64, ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t phi = emit_ptr_offset(b, ptr, 8u);
    *out_hi = emit_inst(b, IR_LOAD, IR_I64, phi, ZEUS_IR_NONE, ZEUS_IR_NONE);
}

uint32_t i128_make_pair(IrBuilder *b, uint32_t lo, uint32_t hi) {
    uint32_t slot = emit_alloca_entry(b, 16u, 16u);
    (void)emit_inst(b, IR_STORE, IR_VOID, slot, lo, ZEUS_IR_NONE);
    uint32_t phi = emit_ptr_offset(b, slot, 8u);
    (void)emit_inst(b, IR_STORE, IR_VOID, phi, hi, ZEUS_IR_NONE);
    return slot;
}

uint32_t i128_make_const(IrBuilder *b, uint64_t lo, uint64_t hi) {
    return i128_make_pair(b, emit_const_i(b, IR_I64, lo), emit_const_i(b, IR_I64, hi));
}

void i128_neg_pair(IrBuilder *b, uint32_t alo, uint32_t ahi,
                          uint32_t *out_lo, uint32_t *out_hi) {
    uint32_t z = emit_const_i(b, IR_I64, 0u);
    uint32_t nlo = emit_inst(b, IR_SUB, IR_I64, z, alo, ZEUS_IR_NONE);
    uint32_t nz = emit_icmp(b, IR_CMP_NE, alo, z);
    uint32_t borrow = emit_inst(b, IR_ZEXT, IR_I64, nz, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t nhi0 = emit_inst(b, IR_SUB, IR_I64, z, ahi, ZEUS_IR_NONE);
    uint32_t nhi = emit_inst(b, IR_SUB, IR_I64, nhi0, borrow, ZEUS_IR_NONE);
    *out_lo = nlo;
    *out_hi = nhi;
}

static void i128_shl_pair(IrBuilder *b, uint32_t alo, uint32_t ahi, uint32_t sh_i64,
                          uint32_t *out_lo, uint32_t *out_hi) {
    uint32_t z = emit_const_i(b, IR_I64, 0u);
    uint32_t c63 = emit_const_i(b, IR_I64, 63u);
    uint32_t c64 = emit_const_i(b, IR_I64, 64u);
    uint32_t s63 = emit_inst(b, IR_AND, IR_I64, sh_i64, c63, ZEUS_IR_NONE);
    uint32_t bit64 = emit_inst(b, IR_AND, IR_I64, sh_i64, c64, ZEUS_IR_NONE);
    uint32_t ge64 = emit_icmp(b, IR_CMP_NE, bit64, z);
    uint32_t is_z = emit_icmp(b, IR_CMP_EQ, s63, z);
    uint32_t inv0 = emit_inst(b, IR_SUB, IR_I64, c64, s63, ZEUS_IR_NONE);
    uint32_t inv = emit_inst(b, IR_AND, IR_I64, inv0, c63, ZEUS_IR_NONE);
    uint32_t lo_lt64 = emit_inst(b, IR_SHL, IR_I64, alo, s63, ZEUS_IR_NONE);
    uint32_t carry_raw = emit_inst(b, IR_LSHR, IR_I64, alo, inv, ZEUS_IR_NONE);
    uint32_t carry = emit_inst(b, IR_SELECT, IR_I64, is_z, z, carry_raw);
    uint32_t hi_sh = emit_inst(b, IR_SHL, IR_I64, ahi, s63, ZEUS_IR_NONE);
    uint32_t hi_lt64 = emit_inst(b, IR_OR, IR_I64, hi_sh, carry, ZEUS_IR_NONE);
    *out_lo = emit_inst(b, IR_SELECT, IR_I64, ge64, z, lo_lt64);
    *out_hi = emit_inst(b, IR_SELECT, IR_I64, ge64, lo_lt64, hi_lt64);
}

static void i128_shr_pair(IrBuilder *b, uint32_t alo, uint32_t ahi, uint32_t sh_i64,
                          bool is_unsigned, uint32_t *out_lo, uint32_t *out_hi) {
    uint32_t z = emit_const_i(b, IR_I64, 0u);
    uint32_t c63 = emit_const_i(b, IR_I64, 63u);
    uint32_t c64 = emit_const_i(b, IR_I64, 64u);
    ZeusIrOp rsh_op = is_unsigned ? IR_LSHR : IR_ASHR;
    uint32_t s63 = emit_inst(b, IR_AND, IR_I64, sh_i64, c63, ZEUS_IR_NONE);
    uint32_t bit64 = emit_inst(b, IR_AND, IR_I64, sh_i64, c64, ZEUS_IR_NONE);
    uint32_t ge64 = emit_icmp(b, IR_CMP_NE, bit64, z);
    uint32_t is_z = emit_icmp(b, IR_CMP_EQ, s63, z);
    uint32_t inv0 = emit_inst(b, IR_SUB, IR_I64, c64, s63, ZEUS_IR_NONE);
    uint32_t inv = emit_inst(b, IR_AND, IR_I64, inv0, c63, ZEUS_IR_NONE);
    uint32_t hi_lt64 = emit_inst(b, rsh_op, IR_I64, ahi, s63, ZEUS_IR_NONE);
    uint32_t carry_raw = emit_inst(b, IR_SHL, IR_I64, ahi, inv, ZEUS_IR_NONE);
    uint32_t carry = emit_inst(b, IR_SELECT, IR_I64, is_z, z, carry_raw);
    uint32_t lo_sh = emit_inst(b, IR_LSHR, IR_I64, alo, s63, ZEUS_IR_NONE);
    uint32_t lo_lt64 = emit_inst(b, IR_OR, IR_I64, lo_sh, carry, ZEUS_IR_NONE);
    uint32_t hi_ge64 = is_unsigned ? z : emit_inst(b, IR_ASHR, IR_I64, ahi, c63, ZEUS_IR_NONE);
    *out_lo = emit_inst(b, IR_SELECT, IR_I64, ge64, hi_lt64, lo_lt64);
    *out_hi = emit_inst(b, IR_SELECT, IR_I64, ge64, hi_ge64, hi_lt64);
}

static void i128_udivmod_pair(IrBuilder *b, uint32_t alo, uint32_t ahi,
                              uint32_t blo, uint32_t bhi,
                              uint32_t *out_qlo, uint32_t *out_qhi,
                              uint32_t *out_rlo, uint32_t *out_rhi) {
    uint32_t z64 = emit_const_i(b, IR_I64, 0u);
    uint32_t qlo_s = emit_alloca_entry(b, 8u, 8u);
    uint32_t qhi_s = emit_alloca_entry(b, 8u, 8u);
    uint32_t rlo_s = emit_alloca_entry(b, 8u, 8u);
    uint32_t rhi_s = emit_alloca_entry(b, 8u, 8u);
    uint32_t nlo_s = emit_alloca_entry(b, 8u, 8u);
    uint32_t nhi_s = emit_alloca_entry(b, 8u, 8u);
    uint32_t cnt_s = emit_alloca_entry(b, 4u, 4u);

    uint32_t fast_bb = ir_new_block(b->fn);
    uint32_t slow_init_bb = ir_new_block(b->fn);
    uint32_t loop_bb = ir_new_block(b->fn);
    uint32_t done_bb = ir_new_block(b->fn);

    uint32_t hi_or = emit_inst(b, IR_OR, IR_I64, ahi, bhi, ZEUS_IR_NONE);
    uint32_t is_fast = emit_icmp(b, IR_CMP_EQ, hi_or, z64);
    (void)emit_inst(b, IR_BR, IR_VOID, is_fast, fast_bb, slow_init_bb);

    /* Fast path: both operands fit in 64 bits */
    b->cur_bb = fast_bb;
    uint32_t fq = emit_inst(b, IR_UDIV, IR_I64, alo, blo, ZEUS_IR_NONE);
    uint32_t fr = emit_inst(b, IR_UREM, IR_I64, alo, blo, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, qlo_s, fq, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, qhi_s, z64, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, rlo_s, fr, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, rhi_s, z64, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_JMP, IR_VOID, done_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

    /* Slow path: exact 128-bit branchless restoring binary long division */
    b->cur_bb = slow_init_bb;
    (void)emit_inst(b, IR_STORE, IR_VOID, qlo_s, z64, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, qhi_s, z64, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, rlo_s, z64, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, rhi_s, z64, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, nlo_s, alo, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, nhi_s, ahi, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, cnt_s, emit_const_i(b, IR_I32, 128u), ZEUS_IR_NONE);
    (void)emit_inst(b, IR_JMP, IR_VOID, loop_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

    b->cur_bb = loop_bb;
    uint32_t c1 = emit_const_i(b, IR_I64, 1u);
    uint32_t c63 = emit_const_i(b, IR_I64, 63u);
    uint32_t qlo = emit_inst(b, IR_LOAD, IR_I64, qlo_s, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t qhi = emit_inst(b, IR_LOAD, IR_I64, qhi_s, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t rlo = emit_inst(b, IR_LOAD, IR_I64, rlo_s, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t rhi = emit_inst(b, IR_LOAD, IR_I64, rhi_s, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t nlo = emit_inst(b, IR_LOAD, IR_I64, nlo_s, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t nhi = emit_inst(b, IR_LOAD, IR_I64, nhi_s, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t cnt = emit_inst(b, IR_LOAD, IR_I32, cnt_s, ZEUS_IR_NONE, ZEUS_IR_NONE);

    uint32_t nbit = emit_inst(b, IR_LSHR, IR_I64, nhi, c63, ZEUS_IR_NONE);
    uint32_t nlo_top = emit_inst(b, IR_LSHR, IR_I64, nlo, c63, ZEUS_IR_NONE);
    uint32_t nhi_sh = emit_inst(b, IR_SHL, IR_I64, nhi, c1, ZEUS_IR_NONE);
    uint32_t nhi_next = emit_inst(b, IR_OR, IR_I64, nhi_sh, nlo_top, ZEUS_IR_NONE);
    uint32_t nlo_next = emit_inst(b, IR_SHL, IR_I64, nlo, c1, ZEUS_IR_NONE);

    uint32_t rcarry = emit_inst(b, IR_LSHR, IR_I64, rhi, c63, ZEUS_IR_NONE);
    uint32_t rlo_top = emit_inst(b, IR_LSHR, IR_I64, rlo, c63, ZEUS_IR_NONE);
    uint32_t rhi_sh = emit_inst(b, IR_SHL, IR_I64, rhi, c1, ZEUS_IR_NONE);
    uint32_t rhi1 = emit_inst(b, IR_OR, IR_I64, rhi_sh, rlo_top, ZEUS_IR_NONE);
    uint32_t rlo_sh = emit_inst(b, IR_SHL, IR_I64, rlo, c1, ZEUS_IR_NONE);
    uint32_t rlo1 = emit_inst(b, IR_OR, IR_I64, rlo_sh, nbit, ZEUS_IR_NONE);

    uint32_t rc_nz = emit_icmp(b, IR_CMP_NE, rcarry, z64);
    uint32_t hi_gt = emit_icmp(b, IR_CMP_UGT, rhi1, bhi);
    uint32_t hi_eq = emit_icmp(b, IR_CMP_EQ, rhi1, bhi);
    uint32_t lo_ge = emit_icmp(b, IR_CMP_UGE, rlo1, blo);
    uint32_t eq_and_ge = emit_inst(b, IR_AND, IR_I32, hi_eq, lo_ge, ZEUS_IR_NONE);
    uint32_t ge0 = emit_inst(b, IR_OR, IR_I32, hi_gt, eq_and_ge, ZEUS_IR_NONE);
    uint32_t ge = emit_inst(b, IR_OR, IR_I32, rc_nz, ge0, ZEUS_IR_NONE);

    uint32_t lt_lo = emit_icmp(b, IR_CMP_ULT, rlo1, blo);
    uint32_t borrow = emit_inst(b, IR_ZEXT, IR_I64, lt_lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t sub_lo = emit_inst(b, IR_SUB, IR_I64, rlo1, blo, ZEUS_IR_NONE);
    uint32_t sub_hi0 = emit_inst(b, IR_SUB, IR_I64, rhi1, bhi, ZEUS_IR_NONE);
    uint32_t sub_hi = emit_inst(b, IR_SUB, IR_I64, sub_hi0, borrow, ZEUS_IR_NONE);

    uint32_t rlo_next = emit_inst(b, IR_SELECT, IR_I64, ge, sub_lo, rlo1);
    uint32_t rhi_next = emit_inst(b, IR_SELECT, IR_I64, ge, sub_hi, rhi1);

    uint32_t qlo_top = emit_inst(b, IR_LSHR, IR_I64, qlo, c63, ZEUS_IR_NONE);
    uint32_t qhi_sh = emit_inst(b, IR_SHL, IR_I64, qhi, c1, ZEUS_IR_NONE);
    uint32_t qhi_next = emit_inst(b, IR_OR, IR_I64, qhi_sh, qlo_top, ZEUS_IR_NONE);
    uint32_t ge64 = emit_inst(b, IR_ZEXT, IR_I64, ge, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t qlo_sh = emit_inst(b, IR_SHL, IR_I64, qlo, c1, ZEUS_IR_NONE);
    uint32_t qlo_next = emit_inst(b, IR_OR, IR_I64, qlo_sh, ge64, ZEUS_IR_NONE);

    (void)emit_inst(b, IR_STORE, IR_VOID, qlo_s, qlo_next, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, qhi_s, qhi_next, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, rlo_s, rlo_next, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, rhi_s, rhi_next, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, nlo_s, nlo_next, ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, nhi_s, nhi_next, ZEUS_IR_NONE);

    uint32_t cnt_next = emit_inst(b, IR_SUB, IR_I32, cnt, emit_const_i(b, IR_I32, 1u), ZEUS_IR_NONE);
    (void)emit_inst(b, IR_STORE, IR_VOID, cnt_s, cnt_next, ZEUS_IR_NONE);
    uint32_t more = emit_icmp(b, IR_CMP_NE, cnt_next, emit_const_i(b, IR_I32, 0u));
    (void)emit_inst(b, IR_BR, IR_VOID, more, loop_bb, done_bb);

    b->cur_bb = done_bb;
    *out_qlo = emit_inst(b, IR_LOAD, IR_I64, qlo_s, ZEUS_IR_NONE, ZEUS_IR_NONE);
    *out_qhi = emit_inst(b, IR_LOAD, IR_I64, qhi_s, ZEUS_IR_NONE, ZEUS_IR_NONE);
    *out_rlo = emit_inst(b, IR_LOAD, IR_I64, rlo_s, ZEUS_IR_NONE, ZEUS_IR_NONE);
    *out_rhi = emit_inst(b, IR_LOAD, IR_I64, rhi_s, ZEUS_IR_NONE, ZEUS_IR_NONE);
}

uint32_t emit_i128_binop(IrBuilder *b, ZeusBinOp op, bool is_u,
                                uint32_t lhs, uint32_t rhs) {
    uint32_t alo = ZEUS_IR_NONE, ahi = ZEUS_IR_NONE;
    i128_load_pair(b, lhs, &alo, &ahi);

    if (op == BIN_SHL || op == BIN_SHR) {
        uint32_t sh = rhs;
        ZeusIrType rty = b->fn->insts[rhs].type;
        if (rty == IR_PTR) {
            sh = emit_inst(b, IR_LOAD, IR_I64, rhs, ZEUS_IR_NONE, ZEUS_IR_NONE);
        } else if (rty != IR_I64) {
            sh = emit_inst(b, IR_ZEXT, IR_I64, rhs, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        uint32_t rlo = ZEUS_IR_NONE, rhi = ZEUS_IR_NONE;
        if (op == BIN_SHL) {
            i128_shl_pair(b, alo, ahi, sh, &rlo, &rhi);
        } else {
            i128_shr_pair(b, alo, ahi, sh, is_u, &rlo, &rhi);
        }
        return i128_make_pair(b, rlo, rhi);
    }

    uint32_t blo = ZEUS_IR_NONE, bhi = ZEUS_IR_NONE;
    i128_load_pair(b, rhs, &blo, &bhi);

    switch (op) {
        case BIN_ADD: {
            uint32_t rlo = emit_inst(b, IR_ADD, IR_I64, alo, blo, ZEUS_IR_NONE);
            uint32_t c = emit_icmp(b, IR_CMP_ULT, rlo, alo);
            uint32_t c64 = emit_inst(b, IR_ZEXT, IR_I64, c, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t h0 = emit_inst(b, IR_ADD, IR_I64, ahi, bhi, ZEUS_IR_NONE);
            uint32_t rhi = emit_inst(b, IR_ADD, IR_I64, h0, c64, ZEUS_IR_NONE);
            return i128_make_pair(b, rlo, rhi);
        }
        case BIN_SUB: {
            uint32_t rlo = emit_inst(b, IR_SUB, IR_I64, alo, blo, ZEUS_IR_NONE);
            uint32_t bw = emit_icmp(b, IR_CMP_ULT, alo, blo);
            uint32_t bw64 = emit_inst(b, IR_ZEXT, IR_I64, bw, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t h0 = emit_inst(b, IR_SUB, IR_I64, ahi, bhi, ZEUS_IR_NONE);
            uint32_t rhi = emit_inst(b, IR_SUB, IR_I64, h0, bw64, ZEUS_IR_NONE);
            return i128_make_pair(b, rlo, rhi);
        }
        case BIN_MUL: {
            uint32_t rlo = emit_inst(b, IR_MUL, IR_I64, alo, blo, ZEUS_IR_NONE);
            uint32_t phi = emit_inst(b, IR_UMULH, IR_I64, alo, blo, ZEUS_IR_NONE);
            uint32_t c1 = emit_inst(b, IR_MUL, IR_I64, alo, bhi, ZEUS_IR_NONE);
            uint32_t c2 = emit_inst(b, IR_MUL, IR_I64, ahi, blo, ZEUS_IR_NONE);
            uint32_t h0 = emit_inst(b, IR_ADD, IR_I64, phi, c1, ZEUS_IR_NONE);
            uint32_t rhi = emit_inst(b, IR_ADD, IR_I64, h0, c2, ZEUS_IR_NONE);
            return i128_make_pair(b, rlo, rhi);
        }
        case BIN_DIV:
        case BIN_MOD: {
            uint32_t ualo = alo, uahi = ahi, ublo = blo, ubhi = bhi;
            uint32_t neg_a = ZEUS_IR_NONE, neg_b = ZEUS_IR_NONE;
            if (!is_u) {
                uint32_t z = emit_const_i(b, IR_I64, 0u);
                neg_a = emit_icmp(b, IR_CMP_SLT, ahi, z);
                neg_b = emit_icmp(b, IR_CMP_SLT, bhi, z);
                uint32_t nalo = ZEUS_IR_NONE, nahi = ZEUS_IR_NONE;
                uint32_t nblo = ZEUS_IR_NONE, nbhi = ZEUS_IR_NONE;
                i128_neg_pair(b, alo, ahi, &nalo, &nahi);
                i128_neg_pair(b, blo, bhi, &nblo, &nbhi);
                ualo = emit_inst(b, IR_SELECT, IR_I64, neg_a, nalo, alo);
                uahi = emit_inst(b, IR_SELECT, IR_I64, neg_a, nahi, ahi);
                ublo = emit_inst(b, IR_SELECT, IR_I64, neg_b, nblo, blo);
                ubhi = emit_inst(b, IR_SELECT, IR_I64, neg_b, nbhi, bhi);
            }
            uint32_t qlo = ZEUS_IR_NONE, qhi = ZEUS_IR_NONE;
            uint32_t rlo = ZEUS_IR_NONE, rhi = ZEUS_IR_NONE;
            i128_udivmod_pair(b, ualo, uahi, ublo, ubhi, &qlo, &qhi, &rlo, &rhi);
            uint32_t res_lo = (op == BIN_DIV) ? qlo : rlo;
            uint32_t res_hi = (op == BIN_DIV) ? qhi : rhi;
            if (!is_u) {
                uint32_t neg_res = (op == BIN_DIV)
                                       ? emit_inst(b, IR_XOR, IR_I32, neg_a, neg_b, ZEUS_IR_NONE)
                                       : neg_a;
                uint32_t nlo = ZEUS_IR_NONE, nhi = ZEUS_IR_NONE;
                i128_neg_pair(b, res_lo, res_hi, &nlo, &nhi);
                res_lo = emit_inst(b, IR_SELECT, IR_I64, neg_res, nlo, res_lo);
                res_hi = emit_inst(b, IR_SELECT, IR_I64, neg_res, nhi, res_hi);
            }
            return i128_make_pair(b, res_lo, res_hi);
        }
        case BIN_BITAND: {
            uint32_t rlo = emit_inst(b, IR_AND, IR_I64, alo, blo, ZEUS_IR_NONE);
            uint32_t rhi = emit_inst(b, IR_AND, IR_I64, ahi, bhi, ZEUS_IR_NONE);
            return i128_make_pair(b, rlo, rhi);
        }
        case BIN_BITOR: {
            uint32_t rlo = emit_inst(b, IR_OR, IR_I64, alo, blo, ZEUS_IR_NONE);
            uint32_t rhi = emit_inst(b, IR_OR, IR_I64, ahi, bhi, ZEUS_IR_NONE);
            return i128_make_pair(b, rlo, rhi);
        }
        case BIN_BITXOR: {
            uint32_t rlo = emit_inst(b, IR_XOR, IR_I64, alo, blo, ZEUS_IR_NONE);
            uint32_t rhi = emit_inst(b, IR_XOR, IR_I64, ahi, bhi, ZEUS_IR_NONE);
            return i128_make_pair(b, rlo, rhi);
        }
        case BIN_EQ:
        case BIN_NE: {
            uint32_t dlo = emit_inst(b, IR_XOR, IR_I64, alo, blo, ZEUS_IR_NONE);
            uint32_t dhi = emit_inst(b, IR_XOR, IR_I64, ahi, bhi, ZEUS_IR_NONE);
            uint32_t diff = emit_inst(b, IR_OR, IR_I64, dlo, dhi, ZEUS_IR_NONE);
            uint32_t z = emit_const_i(b, IR_I64, 0u);
            return emit_icmp(b, op == BIN_EQ ? IR_CMP_EQ : IR_CMP_NE, diff, z);
        }
        case BIN_LT:
        case BIN_LE:
        case BIN_GT:
        case BIN_GE: {
            bool is_lt = (op == BIN_LT || op == BIN_LE);
            ZeusIrCmp hi_cc = is_lt ? (is_u ? IR_CMP_ULT : IR_CMP_SLT)
                                   : (is_u ? IR_CMP_UGT : IR_CMP_SGT);
            ZeusIrCmp lo_cc = IR_CMP_ULT;
            if (op == BIN_LE) { lo_cc = IR_CMP_ULE; }
            else if (op == BIN_GT) { lo_cc = IR_CMP_UGT; }
            else if (op == BIN_GE) { lo_cc = IR_CMP_UGE; }
            uint32_t hi_c = emit_icmp(b, hi_cc, ahi, bhi);
            uint32_t hi_eq = emit_icmp(b, IR_CMP_EQ, ahi, bhi);
            uint32_t lo_c = emit_icmp(b, lo_cc, alo, blo);
            uint32_t tie = emit_inst(b, IR_AND, IR_I32, hi_eq, lo_c, ZEUS_IR_NONE);
            return emit_inst(b, IR_OR, IR_I32, hi_c, tie, ZEUS_IR_NONE);
        }
        default:
            return i128_make_const(b, 0u, 0u);
    }
}

uint32_t emit_bool_cond_typed(IrBuilder *b, uint32_t val, const ZeusType *expr_ty) {
    if (is_int128(expr_ty)) {
        uint32_t lo = ZEUS_IR_NONE, hi = ZEUS_IR_NONE;
        i128_load_pair(b, val, &lo, &hi);
        uint32_t comb = emit_inst(b, IR_OR, IR_I64, lo, hi, ZEUS_IR_NONE);
        return emit_icmp(b, IR_CMP_NE, comb, emit_const_i(b, IR_I64, 0u));
    }
    if (is_ldouble16(expr_ty)) {
        uint32_t z = emit_const_ld16(b, 0.0);
        return emit_ld16_cmp(b, BIN_NE, val, z);
    }
    if (expr_ty != NULL && expr_ty->kind == TY_F16) {
        uint32_t abs_m = emit_const_i(b, IR_I16, 0x7fffu);
        uint32_t mag = emit_inst(b, IR_AND, IR_I16, val, abs_m, ZEUS_IR_NONE);
        return emit_icmp(b, IR_CMP_NE, mag, emit_const_i(b, IR_I16, 0u));
    }
    ZeusIrType ty = b->fn->insts[val].type;
    if (zeus_ir_type_is_float(ty)) {
        uint32_t zero = emit_const_f(b, ty, 0.0);
        return emit_fcmp(b, IR_CMP_NE, val, zero);
    }
    uint32_t zero = emit_const_i(b, ty, 0u);
    return emit_icmp(b, IR_CMP_NE, val, zero);
}

uint32_t emit_bool_cond(IrBuilder *b, uint32_t val) {
    return emit_bool_cond_typed(b, val, NULL);
}

static uint32_t emit_f16_bits_to_f32_ir(IrBuilder *b, uint32_t val_i16) {
    if (val_i16 < b->fn->inst_count && b->fn->insts[val_i16].op == IR_CONST_I) {
        float fv = zeus_f16_bits_to_f32((uint16_t)(b->fn->insts[val_i16].imm_u64 & 0xffffu));
        return emit_const_f(b, IR_F32, (double)fv);
    }
    if (b->target->arch == ZEUS_ARCH_ARM64) {
        uint32_t r = emit_inst(b, IR_VNEON, IR_F32, val_i16, ZEUS_IR_NONE, ZEUS_IR_NONE);
        b->fn->insts[r].cmp = (uint8_t)IR_VNEON_SCALAR_F16_TO_F32;
        return r;
    }
    /* Portable IEEE-754 binary16 -> binary32 fallback (normals/zero/inf/nan) */
    uint32_t u32 = emit_inst(b, IR_ZEXT, IR_I32, val_i16, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t s = emit_inst(b, IR_AND, IR_I32, u32, emit_const_i(b, IR_I32, 0x8000u), ZEUS_IR_NONE);
    uint32_t sign = emit_inst(b, IR_SHL, IR_I32, s, emit_const_i(b, IR_I32, 16u), ZEUS_IR_NONE);
    uint32_t mag = emit_inst(b, IR_AND, IR_I32, u32, emit_const_i(b, IR_I32, 0x7fffu), ZEUS_IR_NONE);
    uint32_t sh = emit_inst(b, IR_SHL, IR_I32, mag, emit_const_i(b, IR_I32, 13u), ZEUS_IR_NONE);
    uint32_t norm = emit_inst(b, IR_ADD, IR_I32, sh, emit_const_i(b, IR_I32, 0x38000000u), ZEUS_IR_NONE);
    uint32_t is_z = emit_icmp(b, IR_CMP_EQ, mag, emit_const_i(b, IR_I32, 0u));
    uint32_t body = emit_inst(b, IR_SELECT, IR_I32, is_z, emit_const_i(b, IR_I32, 0u), norm);
    uint32_t bits = emit_inst(b, IR_OR, IR_I32, sign, body, ZEUS_IR_NONE);
    uint32_t slot = emit_alloca_entry(b, 4u, 4u);
    (void)emit_inst(b, IR_STORE, IR_VOID, slot, bits, ZEUS_IR_NONE);
    return emit_inst(b, IR_LOAD, IR_F32, slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
}

static uint32_t emit_f32_to_f16_bits_ir(IrBuilder *b, uint32_t val_f32) {
    if (val_f32 < b->fn->inst_count && b->fn->insts[val_f32].op == IR_CONST_F) {
        uint16_t h = zeus_f32_to_f16_bits((float)b->fn->insts[val_f32].imm_f64);
        return emit_const_i(b, IR_I16, (uint64_t)h);
    }
    if (b->target->arch == ZEUS_ARCH_ARM64) {
        uint32_t r = emit_inst(b, IR_VNEON, IR_I16, val_f32, ZEUS_IR_NONE, ZEUS_IR_NONE);
        b->fn->insts[r].cmp = (uint8_t)IR_VNEON_SCALAR_F32_TO_F16;
        return r;
    }
    /* Portable IEEE-754 binary32 -> binary16 fallback (normals/zero) */
    uint32_t slot = emit_alloca_entry(b, 4u, 4u);
    (void)emit_inst(b, IR_STORE, IR_VOID, slot, val_f32, ZEUS_IR_NONE);
    uint32_t bits = emit_inst(b, IR_LOAD, IR_I32, slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
    uint32_t s = emit_inst(b, IR_LSHR, IR_I32, bits, emit_const_i(b, IR_I32, 16u), ZEUS_IR_NONE);
    uint32_t sign = emit_inst(b, IR_AND, IR_I32, s, emit_const_i(b, IR_I32, 0x8000u), ZEUS_IR_NONE);
    uint32_t mag = emit_inst(b, IR_AND, IR_I32, bits, emit_const_i(b, IR_I32, 0x7fffffffu), ZEUS_IR_NONE);
    uint32_t sub = emit_inst(b, IR_SUB, IR_I32, mag, emit_const_i(b, IR_I32, 0x38000000u), ZEUS_IR_NONE);
    uint32_t rnd = emit_inst(b, IR_ADD, IR_I32, sub, emit_const_i(b, IR_I32, 0x1000u), ZEUS_IR_NONE);
    uint32_t sh = emit_inst(b, IR_LSHR, IR_I32, rnd, emit_const_i(b, IR_I32, 13u), ZEUS_IR_NONE);
    uint32_t is_small = emit_icmp(b, IR_CMP_ULT, mag, emit_const_i(b, IR_I32, 0x38800000u));
    uint32_t body = emit_inst(b, IR_SELECT, IR_I32, is_small, emit_const_i(b, IR_I32, 0u), sh);
    uint32_t h32 = emit_inst(b, IR_OR, IR_I32, sign, body, ZEUS_IR_NONE);
    return emit_inst(b, IR_TRUNC, IR_I16, h32, ZEUS_IR_NONE, ZEUS_IR_NONE);
}

uint32_t emit_convert(IrBuilder *b, uint32_t val, const ZeusType *from_ty,
                             const ZeusType *to_ty) {
    ZeusIrType src_ir = b->fn->insts[val].type;
    ZeusIrType dst_ir = ast_type_to_ir(to_ty);

    if (to_ty->kind == TY_BOOL) {
        uint32_t cmp = emit_bool_cond_typed(b, val, from_ty);
        return emit_inst(b, IR_TRUNC, IR_I8, cmp, ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    if (from_ty != NULL && from_ty->kind == TY_F16 && to_ty->kind == TY_F16) {
        return val;
    }
    if (from_ty != NULL && from_ty->kind == TY_F16) {
        static const ZeusType k_ty_f32 = {
            .kind = TY_FLOAT, .size = 4u, .align = 4u, .is_complete = true
        };
        uint32_t f32v = emit_f16_bits_to_f32_ir(b, val);
        return emit_convert(b, f32v, &k_ty_f32, to_ty);
    }
    if (to_ty->kind == TY_F16) {
        static const ZeusType k_ty_f32 = {
            .kind = TY_FLOAT, .size = 4u, .align = 4u, .is_complete = true
        };
        uint32_t f32v = emit_convert(b, val, from_ty, &k_ty_f32);
        return emit_f32_to_f16_bits_ir(b, f32v);
    }
    if (is_int128(from_ty) && is_int128(to_ty)) {
        return val;
    }
    if (is_int128(to_ty)) {
        if (is_ldouble16(from_ty)) {
            static const ZeusType k_ty_f64 = {
                .kind = TY_DOUBLE, .size = 8u, .align = 8u, .is_complete = true
            };
            val = emit_convert(b, val, from_ty, &k_ty_f64);
            from_ty = &k_ty_f64;
            src_ir = IR_F64;
        }
        if (zeus_ir_type_is_float(src_ir)) {
            uint32_t fv = val;
            if (src_ir == IR_F32) {
                fv = emit_inst(b, IR_FEXT, IR_F64, fv, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
            uint32_t ftmp = emit_alloca_entry(b, 8u, 8u);
            (void)emit_inst(b, IR_STORE, IR_VOID, ftmp, fv, ZEUS_IR_NONE);
            uint32_t bits = emit_inst(b, IR_LOAD, IR_I64, ftmp, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t z64 = emit_const_i(b, IR_I64, 0u);
            uint32_t sign = emit_inst(b, IR_LSHR, IR_I64, bits, emit_const_i(b, IR_I64, 63u), ZEUS_IR_NONE);
            uint32_t sh52 = emit_inst(b, IR_LSHR, IR_I64, bits, emit_const_i(b, IR_I64, 52u), ZEUS_IR_NONE);
            uint32_t exp_raw = emit_inst(b, IR_AND, IR_I64, sh52, emit_const_i(b, IR_I64, 0x7ffu), ZEUS_IR_NONE);
            uint32_t frac_mask = emit_const_i(b, IR_I64, (UINT64_C(1) << 52) - 1u);
            uint32_t hidden = emit_const_i(b, IR_I64, UINT64_C(1) << 52);
            uint32_t frac = emit_inst(b, IR_AND, IR_I64, bits, frac_mask, ZEUS_IR_NONE);
            uint32_t mant = emit_inst(b, IR_OR, IR_I64, frac, hidden, ZEUS_IR_NONE);

            uint32_t lt0 = emit_icmp(b, IR_CMP_ULT, exp_raw, emit_const_i(b, IR_I64, 1023u));
            uint32_t le52 = emit_icmp(b, IR_CMP_ULE, exp_raw, emit_const_i(b, IR_I64, 1075u));
            uint32_t ge128 = emit_icmp(b, IR_CMP_UGE, exp_raw, emit_const_i(b, IR_I64, 1151u));
            uint32_t oob = emit_inst(b, IR_OR, IR_I32, lt0, ge128, ZEUS_IR_NONE);

            uint32_t c1075 = emit_const_i(b, IR_I64, 1075u);
            uint32_t rsh0 = emit_inst(b, IR_SUB, IR_I64, c1075, exp_raw, ZEUS_IR_NONE);
            uint32_t rsh = emit_inst(b, IR_AND, IR_I64, rsh0, emit_const_i(b, IR_I64, 63u), ZEUS_IR_NONE);
            uint32_t lo_small = emit_inst(b, IR_LSHR, IR_I64, mant, rsh, ZEUS_IR_NONE);

            uint32_t lsh0 = emit_inst(b, IR_SUB, IR_I64, exp_raw, c1075, ZEUS_IR_NONE);
            uint32_t lsh = emit_inst(b, IR_AND, IR_I64, lsh0, emit_const_i(b, IR_I64, 127u), ZEUS_IR_NONE);
            uint32_t lo_big = ZEUS_IR_NONE, hi_big = ZEUS_IR_NONE;
            i128_shl_pair(b, mant, z64, lsh, &lo_big, &hi_big);

            uint32_t ulo0 = emit_inst(b, IR_SELECT, IR_I64, le52, lo_small, lo_big);
            uint32_t ulo = emit_inst(b, IR_SELECT, IR_I64, oob, z64, ulo0);
            uint32_t hi_zero = emit_inst(b, IR_OR, IR_I32, oob, le52, ZEUS_IR_NONE);
            uint32_t uhi = emit_inst(b, IR_SELECT, IR_I64, hi_zero, z64, hi_big);

            if (!to_ty->is_unsigned) {
                uint32_t is_neg = emit_icmp(b, IR_CMP_NE, sign, z64);
                uint32_t nlo = ZEUS_IR_NONE, nhi = ZEUS_IR_NONE;
                i128_neg_pair(b, ulo, uhi, &nlo, &nhi);
                ulo = emit_inst(b, IR_SELECT, IR_I64, is_neg, nlo, ulo);
                uhi = emit_inst(b, IR_SELECT, IR_I64, is_neg, nhi, uhi);
            }
            return i128_make_pair(b, ulo, uhi);
        }
        bool src_u = (from_ty != NULL && (from_ty->is_unsigned || from_ty->kind == TY_PTR ||
                                          from_ty->kind == TY_NULLPTR ||
                                          from_ty->kind == TY_BOOL));
        uint32_t lo = val;
        if (src_ir == IR_PTR) {
            ZeusIrType pi = (b->target->ptr_size == 8u) ? IR_I64 : IR_I32;
            lo = emit_inst(b, IR_PTRTOINT, pi, val, ZEUS_IR_NONE, ZEUS_IR_NONE);
            if (pi != IR_I64) {
                lo = emit_inst(b, IR_ZEXT, IR_I64, lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
        } else if (src_ir != IR_I64) {
            lo = emit_inst(b, src_u ? IR_ZEXT : IR_SEXT, IR_I64, val, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        uint32_t hi = src_u ? emit_const_i(b, IR_I64, 0u)
                            : emit_inst(b, IR_ASHR, IR_I64, lo, emit_const_i(b, IR_I64, 63u), ZEUS_IR_NONE);
        return i128_make_pair(b, lo, hi);
    }
    if (is_int128(from_ty)) {
        uint32_t lo = ZEUS_IR_NONE, hi = ZEUS_IR_NONE;
        i128_load_pair(b, val, &lo, &hi);
        if (zeus_ir_type_is_float(dst_ir) || is_ldouble16(to_ty)) {
            uint32_t ulo = lo, uhi = hi;
            uint32_t is_neg = ZEUS_IR_NONE;
            if (!from_ty->is_unsigned) {
                is_neg = emit_icmp(b, IR_CMP_SLT, hi, emit_const_i(b, IR_I64, 0u));
                uint32_t nlo = ZEUS_IR_NONE, nhi = ZEUS_IR_NONE;
                i128_neg_pair(b, lo, hi, &nlo, &nhi);
                ulo = emit_inst(b, IR_SELECT, IR_I64, is_neg, nlo, lo);
                uhi = emit_inst(b, IR_SELECT, IR_I64, is_neg, nhi, hi);
            }
            uint32_t d_hi = emit_inst(b, IR_UITOFP, IR_F64, uhi, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t scale = emit_const_f(b, IR_F64, 18446744073709551616.0);
            uint32_t d_hi_s = emit_inst(b, IR_FMUL, IR_F64, d_hi, scale, ZEUS_IR_NONE);
            uint32_t d_lo = emit_inst(b, IR_UITOFP, IR_F64, ulo, ZEUS_IR_NONE, ZEUS_IR_NONE);
            uint32_t d = emit_inst(b, IR_FADD, IR_F64, d_hi_s, d_lo, ZEUS_IR_NONE);
            if (!from_ty->is_unsigned) {
                uint32_t nd = emit_inst(b, IR_FNEG, IR_F64, d, ZEUS_IR_NONE, ZEUS_IR_NONE);
                d = emit_inst(b, IR_SELECT, IR_F64, is_neg, nd, d);
            }
            if (is_ldouble16(to_ty)) {
                static const ZeusType k_ty_f64 = {
                    .kind = TY_DOUBLE, .size = 8u, .align = 8u, .is_complete = true
                };
                return emit_convert(b, d, &k_ty_f64, to_ty);
            }
            if (dst_ir == IR_F32) {
                return emit_inst(b, IR_FTRUNC, IR_F32, d, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
            return d;
        }
        if (dst_ir == IR_PTR) {
            uint32_t pv = lo;
            if (b->target->ptr_size == 4u) {
                pv = emit_inst(b, IR_TRUNC, IR_I32, lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
            return emit_inst(b, IR_INTTOPTR, IR_PTR, pv, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        if (dst_ir == IR_I64) {
            return lo;
        }
        if (zeus_ir_type_is_int(dst_ir)) {
            return emit_inst(b, IR_TRUNC, dst_ir, lo, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        return val;
    }
    if (is_ldouble16(from_ty) && is_ldouble16(to_ty)) {
        return val;
    }
    if (is_ldouble16(to_ty)) {
        ZeusAbiType ld_abi = make_ld16_abi(b->target);
        bool is_arm = (b->target->arch == ZEUS_ARCH_ARM64 || b->target->arch == ZEUS_ARCH_RISCV64);
        if (src_ir == IR_F64) {
            ZeusAbiType aa[1] = { make_scalar_abi(IR_F64, true, b->target) };
            uint32_t args[1] = { val };
            return emit_ld16_helper_call(b, is_arm ? "__extenddftf2" : "__zeus_f80_from_f64",
                                         1u, args, aa, IR_PTR, ld_abi);
        }
        if (src_ir == IR_F32) {
            if (is_arm) {
                ZeusAbiType aa[1] = { make_scalar_abi(IR_F32, true, b->target) };
                uint32_t args[1] = { val };
                return emit_ld16_helper_call(b, "__extendsftf2", 1u, args, aa, IR_PTR, ld_abi);
            }
            uint32_t d = emit_inst(b, IR_FEXT, IR_F64, val, ZEUS_IR_NONE, ZEUS_IR_NONE);
            ZeusAbiType aa[1] = { make_scalar_abi(IR_F64, true, b->target) };
            uint32_t args[1] = { d };
            return emit_ld16_helper_call(b, "__zeus_f80_from_f64", 1u, args, aa, IR_PTR, ld_abi);
        }
        if (zeus_ir_type_is_int(src_ir)) {
            uint32_t v = val;
            bool is_u = from_ty != NULL && from_ty->is_unsigned;
            if (src_ir == IR_I8 || src_ir == IR_I16) {
                v = emit_inst(b, is_u ? IR_ZEXT : IR_SEXT, IR_I32, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
                src_ir = IR_I32;
            }
            if (is_arm) {
                const char *fn_name = (src_ir == IR_I64)
                                          ? (is_u ? "__floatunditf" : "__floatditf")
                                          : (is_u ? "__floatunsitf" : "__floatsitf");
                ZeusAbiType aa[1] = { make_scalar_abi(src_ir, !is_u, b->target) };
                uint32_t args[1] = { v };
                return emit_ld16_helper_call(b, fn_name, 1u, args, aa, IR_PTR, ld_abi);
            }
            if (src_ir != IR_I64) {
                v = emit_inst(b, is_u ? IR_ZEXT : IR_SEXT, IR_I64, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
            ZeusAbiType aa[1] = { make_scalar_abi(IR_I64, !is_u, b->target) };
            uint32_t args[1] = { v };
            return emit_ld16_helper_call(b, is_u ? "__zeus_f80_from_u64" : "__zeus_f80_from_i64",
                                         1u, args, aa, IR_PTR, ld_abi);
        }
        return val;
    }
    if (is_ldouble16(from_ty)) {
        ZeusAbiType ld_abi = make_ld16_abi(b->target);
        ZeusAbiType aa[1] = { ld_abi };
        uint32_t args[1] = { val };
        bool is_arm = (b->target->arch == ZEUS_ARCH_ARM64 || b->target->arch == ZEUS_ARCH_RISCV64);
        if (dst_ir == IR_F64) {
            return emit_ld16_helper_call(b, is_arm ? "__trunctfdf2" : "__zeus_f80_to_f64",
                                         1u, args, aa, IR_F64,
                                         make_scalar_abi(IR_F64, true, b->target));
        }
        if (dst_ir == IR_F32) {
            if (is_arm) {
                return emit_ld16_helper_call(b, "__trunctfsf2", 1u, args, aa, IR_F32,
                                             make_scalar_abi(IR_F32, true, b->target));
            }
            uint32_t d = emit_ld16_helper_call(b, "__zeus_f80_to_f64", 1u, args, aa, IR_F64,
                                               make_scalar_abi(IR_F64, true, b->target));
            return emit_inst(b, IR_FTRUNC, IR_F32, d, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        if (zeus_ir_type_is_int(dst_ir)) {
            bool is_u = to_ty->is_unsigned;
            ZeusIrType t_int = (dst_ir == IR_I64) ? IR_I64 : IR_I32;
            uint32_t conv = ZEUS_IR_NONE;
            if (is_arm) {
                const char *fn_name = (t_int == IR_I64)
                                          ? (is_u ? "__fixunstfdi" : "__fixtfdi")
                                          : (is_u ? "__fixunstfsi" : "__fixtfsi");
                conv = emit_ld16_helper_call(b, fn_name, 1u, args, aa, t_int,
                                             make_scalar_abi(t_int, !is_u, b->target));
            } else {
                const char *fn_name = (is_u && t_int == IR_I64)
                                          ? "__zeus_f80_to_u64"
                                          : "__zeus_f80_to_i64";
                bool ret_signed = !(is_u && t_int == IR_I64);
                uint32_t v64 = emit_ld16_helper_call(b, fn_name, 1u, args, aa, IR_I64,
                                                     make_scalar_abi(IR_I64, ret_signed, b->target));
                conv = (t_int == IR_I64) ? v64
                                         : emit_inst(b, IR_TRUNC, IR_I32, v64, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
            if (dst_ir != t_int) {
                return emit_inst(b, IR_TRUNC, dst_ir, conv, ZEUS_IR_NONE, ZEUS_IR_NONE);
            }
            return conv;
        }
        return val;
    }
    if (src_ir == dst_ir) {
        return val;
    }
    /* Float <-> Float */
    if (zeus_ir_type_is_float(src_ir) && zeus_ir_type_is_float(dst_ir)) {
        return emit_inst(b, dst_ir == IR_F64 ? IR_FEXT : IR_FTRUNC, dst_ir, val,
                         ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    /* Int -> Float */
    if (zeus_ir_type_is_int(src_ir) && zeus_ir_type_is_float(dst_ir)) {
        uint32_t v = val;
        if (src_ir == IR_I8 || src_ir == IR_I16) {
            v = emit_inst(b, from_ty->is_unsigned ? IR_ZEXT : IR_SEXT, IR_I32, v,
                          ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        return emit_inst(b, from_ty->is_unsigned ? IR_UITOFP : IR_SITOFP, dst_ir, v,
                         ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    /* Float -> Int */
    if (zeus_ir_type_is_float(src_ir) && zeus_ir_type_is_int(dst_ir)) {
        if (b->safec_mode && !b->safec_no_bounds && !b->safec_in_unsafe_stmt &&
            to_ty->kind != TY_BOOL) {
            uint32_t dbits = zeus_ir_type_bits(dst_ir, b->target);
            double min_f = 0.0;
            double max_f = 0.0;
            if (to_ty->is_unsigned) {
                min_f = 0.0;
                if (dbits == 8u) { max_f = 256.0; }
                else if (dbits == 16u) { max_f = 65536.0; }
                else if (dbits == 32u) { max_f = 4294967296.0; }
                else { max_f = 18446744073709551616.0; }
            } else {
                if (dbits == 8u) { min_f = -128.0; max_f = 128.0; }
                else if (dbits == 16u) { min_f = -32768.0; max_f = 32768.0; }
                else if (dbits == 32u) { min_f = -2147483648.0; max_f = 2147483648.0; }
                else { min_f = -9223372036854775808.0; max_f = 9223372036854775808.0; }
            }
            uint32_t c_min = emit_const_f(b, src_ir, min_f);
            uint32_t c_max = emit_const_f(b, src_ir, max_f);
            uint32_t ge_min = emit_fcmp(b, IR_CMP_SGE, val, c_min);
            uint32_t lt_max = emit_fcmp(b, IR_CMP_SLT, val, c_max);
            uint32_t in_rng = emit_inst(b, IR_AND, IR_I32, ge_min, lt_max, ZEUS_IR_NONE);
            uint32_t bad = emit_icmp(b, IR_CMP_EQ, in_rng, emit_const_i(b, IR_I32, 0u));
            uint32_t trap_bb = ir_new_block(b->fn);
            uint32_t ok_bb = ir_new_block(b->fn);
            uint32_t br_id = emit_inst(b, IR_BR, IR_VOID, bad, trap_bb, ok_bb);
            b->fn->insts[br_id].cmp = 2u;
            b->cur_bb = trap_bb;
            (void)emit_inst(b, IR_TRAP, IR_VOID, ZEUS_IR_NONE, ZEUS_IR_NONE, ZEUS_IR_NONE);
            b->cur_bb = ok_bb;
        }
        ZeusIrType target_int = (dst_ir == IR_I64) ? IR_I64 : IR_I32;
        uint32_t conv = emit_inst(b, to_ty->is_unsigned ? IR_FPTOUI : IR_FPTOSI, target_int, val,
                                  ZEUS_IR_NONE, ZEUS_IR_NONE);
        if (dst_ir != target_int) {
            return emit_inst(b, IR_TRUNC, dst_ir, conv, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        return conv;
    }
    if (src_ir == IR_PTR && zeus_ir_type_is_float(dst_ir)) {
        return emit_const_f(b, dst_ir, 0.0);
    }
    if (zeus_ir_type_is_float(src_ir) && dst_ir == IR_PTR) {
        return emit_const_i(b, IR_PTR, 0u);
    }
    if (src_ir == IR_PTR && zeus_ir_type_is_int(dst_ir)) {
        ZeusIrType ptr_int = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
        uint32_t as_int = emit_inst(b, IR_PTRTOINT, ptr_int, val, ZEUS_IR_NONE, ZEUS_IR_NONE);
        if (dst_ir == ptr_int) {
            return as_int;
        }
        uint32_t pbits = zeus_ir_type_bits(ptr_int, b->target);
        uint32_t dbits = zeus_ir_type_bits(dst_ir, b->target);
        return emit_inst(b, dbits < pbits ? IR_TRUNC : IR_ZEXT, dst_ir, as_int,
                         ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    if (zeus_ir_type_is_int(src_ir) && dst_ir == IR_PTR) {
        ZeusIrType ptr_int = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
        uint32_t v = val;
        if (src_ir != ptr_int) {
            uint32_t sbits = zeus_ir_type_bits(src_ir, b->target);
            uint32_t pbits = zeus_ir_type_bits(ptr_int, b->target);
            ZeusIrOp op = sbits > pbits ? IR_TRUNC : (from_ty->is_unsigned ? IR_ZEXT : IR_SEXT);
            v = emit_inst(b, op, ptr_int, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        return emit_inst(b, IR_INTTOPTR, IR_PTR, v, ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    if (zeus_ir_type_is_int(src_ir) && zeus_ir_type_is_int(dst_ir)) {
        uint32_t sbits = zeus_ir_type_bits(src_ir, b->target);
        uint32_t dbits = zeus_ir_type_bits(dst_ir, b->target);
        if (dbits < sbits) {
            return emit_inst(b, IR_TRUNC, dst_ir, val, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
        if (dbits > sbits) {
            ZeusIrOp op = from_ty->is_unsigned ? IR_ZEXT : IR_SEXT;
            return emit_inst(b, op, dst_ir, val, ZEUS_IR_NONE, ZEUS_IR_NONE);
        }
    }
    return val;
}


void emit_zero_mem(IrBuilder *b, uint32_t dst_ptr, uint64_t size) {
    if (size > 128u) {
        ZeusIrType pint = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
        uint64_t bulk = size & ~UINT64_C(7);
        uint32_t idx_slot = emit_alloca_entry(b, b->target->ptr_size, b->target->ptr_size);
        uint32_t zero_idx = emit_const_i(b, pint, 0u);
        (void)emit_inst(b, IR_STORE, IR_VOID, idx_slot, zero_idx, ZEUS_IR_NONE);

        uint32_t cond_bb = ir_new_block(b->fn);
        uint32_t body_bb = ir_new_block(b->fn);
        uint32_t exit_bb = ir_new_block(b->fn);
        (void)emit_inst(b, IR_JMP, IR_VOID, cond_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

        b->cur_bb = cond_bb;
        uint32_t cur_i = emit_inst(b, IR_LOAD, pint, idx_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t lim = emit_const_i(b, pint, bulk);
        uint32_t cmp = emit_icmp(b, IR_CMP_ULT, cur_i, lim);
        (void)emit_inst(b, IR_BR, IR_VOID, cmp, body_bb, exit_bb);

        b->cur_bb = body_bb;
        uint32_t base_i = emit_inst(b, IR_PTRTOINT, pint, dst_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t addr_i = emit_inst(b, IR_ADD, pint, base_i, cur_i, ZEUS_IR_NONE);
        uint32_t addr_p = emit_inst(b, IR_INTTOPTR, IR_PTR, addr_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t z64 = emit_const_i(b, IR_I64, 0u);
        (void)emit_inst(b, IR_STORE, IR_VOID, addr_p, z64, ZEUS_IR_NONE);
        uint32_t step = emit_const_i(b, pint, 8u);
        uint32_t next_i = emit_inst(b, IR_ADD, pint, cur_i, step, ZEUS_IR_NONE);
        (void)emit_inst(b, IR_STORE, IR_VOID, idx_slot, next_i, ZEUS_IR_NONE);
        (void)emit_inst(b, IR_JMP, IR_VOID, cond_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

        b->cur_bb = exit_bb;
        for (uint64_t off = bulk; off < size; off++) {
            uint32_t p = emit_ptr_offset(b, dst_ptr, off);
            uint32_t z8 = emit_const_i(b, IR_I8, 0u);
            (void)emit_inst(b, IR_STORE, IR_VOID, p, z8, ZEUS_IR_NONE);
        }
        return;
    }
    uint64_t off = 0u;
    while (off + 8u <= size) {
        uint32_t p = emit_ptr_offset(b, dst_ptr, off);
        uint32_t z = emit_const_i(b, IR_I64, 0u);
        (void)emit_inst(b, IR_STORE, IR_VOID, p, z, ZEUS_IR_NONE);
        off += 8u;
    }
    while (off < size) {
        uint32_t p = emit_ptr_offset(b, dst_ptr, off);
        uint32_t z = emit_const_i(b, IR_I8, 0u);
        (void)emit_inst(b, IR_STORE, IR_VOID, p, z, ZEUS_IR_NONE);
        off++;
    }
}

void emit_copy_mem(IrBuilder *b, uint32_t dst_ptr, uint32_t src_ptr, uint64_t size) {
    if (size > 128u) {
        ZeusIrType pint = b->target->ptr_size == 8u ? IR_I64 : IR_I32;
        uint64_t bulk = size & ~UINT64_C(7);
        uint32_t idx_slot = emit_alloca_entry(b, b->target->ptr_size, b->target->ptr_size);
        uint32_t zero_idx = emit_const_i(b, pint, 0u);
        (void)emit_inst(b, IR_STORE, IR_VOID, idx_slot, zero_idx, ZEUS_IR_NONE);

        uint32_t cond_bb = ir_new_block(b->fn);
        uint32_t body_bb = ir_new_block(b->fn);
        uint32_t exit_bb = ir_new_block(b->fn);
        (void)emit_inst(b, IR_JMP, IR_VOID, cond_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

        b->cur_bb = cond_bb;
        uint32_t cur_i = emit_inst(b, IR_LOAD, pint, idx_slot, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t lim = emit_const_i(b, pint, bulk);
        uint32_t cmp = emit_icmp(b, IR_CMP_ULT, cur_i, lim);
        (void)emit_inst(b, IR_BR, IR_VOID, cmp, body_bb, exit_bb);

        b->cur_bb = body_bb;
        uint32_t sb_i = emit_inst(b, IR_PTRTOINT, pint, src_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t sp_i = emit_inst(b, IR_ADD, pint, sb_i, cur_i, ZEUS_IR_NONE);
        uint32_t sp_p = emit_inst(b, IR_INTTOPTR, IR_PTR, sp_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t val = emit_inst(b, IR_LOAD, IR_I64, sp_p, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t db_i = emit_inst(b, IR_PTRTOINT, pint, dst_ptr, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t dp_i = emit_inst(b, IR_ADD, pint, db_i, cur_i, ZEUS_IR_NONE);
        uint32_t dp_p = emit_inst(b, IR_INTTOPTR, IR_PTR, dp_i, ZEUS_IR_NONE, ZEUS_IR_NONE);
        (void)emit_inst(b, IR_STORE, IR_VOID, dp_p, val, ZEUS_IR_NONE);
        uint32_t step = emit_const_i(b, pint, 8u);
        uint32_t next_i = emit_inst(b, IR_ADD, pint, cur_i, step, ZEUS_IR_NONE);
        (void)emit_inst(b, IR_STORE, IR_VOID, idx_slot, next_i, ZEUS_IR_NONE);
        (void)emit_inst(b, IR_JMP, IR_VOID, cond_bb, ZEUS_IR_NONE, ZEUS_IR_NONE);

        b->cur_bb = exit_bb;
        for (uint64_t off = bulk; off < size; off++) {
            uint32_t sp = emit_ptr_offset(b, src_ptr, off);
            uint32_t dp = emit_ptr_offset(b, dst_ptr, off);
            uint32_t v = emit_inst(b, IR_LOAD, IR_I8, sp, ZEUS_IR_NONE, ZEUS_IR_NONE);
            (void)emit_inst(b, IR_STORE, IR_VOID, dp, v, ZEUS_IR_NONE);
        }
        return;
    }
    uint64_t off = 0u;
    while (off + 8u <= size) {
        uint32_t sp = emit_ptr_offset(b, src_ptr, off);
        uint32_t dp = emit_ptr_offset(b, dst_ptr, off);
        uint32_t v = emit_inst(b, IR_LOAD, IR_I64, sp, ZEUS_IR_NONE, ZEUS_IR_NONE);
        (void)emit_inst(b, IR_STORE, IR_VOID, dp, v, ZEUS_IR_NONE);
        off += 8u;
    }
    while (off < size) {
        uint32_t sp = emit_ptr_offset(b, src_ptr, off);
        uint32_t dp = emit_ptr_offset(b, dst_ptr, off);
        uint32_t v = emit_inst(b, IR_LOAD, IR_I8, sp, ZEUS_IR_NONE, ZEUS_IR_NONE);
        (void)emit_inst(b, IR_STORE, IR_VOID, dp, v, ZEUS_IR_NONE);
        off++;
    }
}

void emit_bitfield_store(IrBuilder *b, uint32_t unit_addr, const ZeusField *f,
                                uint32_t val, bool is_volatile) {
    ZeusIrType uty = ast_type_to_ir(f->type);
    uint32_t width = f->bit_width;
    if (f->is_packed_bf) {
        uint32_t v64 = (uty == IR_I64) ? val : emit_inst(b, IR_ZEXT, IR_I64, val, ZEUS_IR_NONE, ZEUS_IR_NONE);
        uint32_t boff = f->bit_offset;
        uint32_t nbytes = (boff + width + 7u) / 8u;
        for (uint32_t k = 0u; k < nbytes; k++) {
            uint32_t lo = (k == 0u) ? boff : 0u;
            uint32_t hi = ((k + 1u) * 8u <= boff + width) ? 8u : (boff + width - k * 8u);
            uint32_t cnt = hi - lo;
            uint32_t bmask = ((1u << cnt) - 1u) << lo;
            uint32_t sshift = (k == 0u) ? 0u : (k * 8u - boff);
            uint32_t bp = (k == 0u) ? unit_addr : emit_ptr_offset(b, unit_addr, k);
            uint32_t part = v64;
            if (sshift > 0u) {
                part = emit_inst(b, IR_LSHR, IR_I64, part, emit_const_i(b, IR_I64, sshift), ZEUS_IR_NONE);
            }
            uint32_t part8 = emit_inst(b, IR_TRUNC, IR_I8, part, ZEUS_IR_NONE, ZEUS_IR_NONE);
            if (lo > 0u) {
                part8 = emit_inst(b, IR_SHL, IR_I8, part8, emit_const_i(b, IR_I8, lo), ZEUS_IR_NONE);
            }
            if (bmask == 0xffu) {
                uint32_t st_id = emit_inst(b, IR_STORE, IR_VOID, bp, part8, ZEUS_IR_NONE);
                if (is_volatile) { b->fn->insts[st_id].is_volatile = true; }
            } else {
                uint32_t cur8 = emit_inst(b, IR_LOAD, IR_I8, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
                if (is_volatile) { b->fn->insts[cur8].is_volatile = true; }
                uint32_t clr8 = emit_inst(b, IR_AND, IR_I8, cur8, emit_const_i(b, IR_I8, (~bmask) & 0xffu), ZEUS_IR_NONE);
                uint32_t ins8 = emit_inst(b, IR_AND, IR_I8, part8, emit_const_i(b, IR_I8, bmask & 0xffu), ZEUS_IR_NONE);
                uint32_t out8 = emit_inst(b, IR_OR, IR_I8, clr8, ins8, ZEUS_IR_NONE);
                uint32_t st_id = emit_inst(b, IR_STORE, IR_VOID, bp, out8, ZEUS_IR_NONE);
                if (is_volatile) { b->fn->insts[st_id].is_volatile = true; }
            }
        }
        return;
    }
    uint64_t mask = (width >= 64u) ? UINT64_MAX : ((UINT64_C(1) << width) - 1u);
    uint32_t cur = emit_inst(b, IR_LOAD, uty, unit_addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    if (is_volatile) { b->fn->insts[cur].is_volatile = true; }
    uint32_t clear_mask = emit_const_i(b, uty, ~(mask << f->bit_offset));
    uint32_t cleared = emit_inst(b, IR_AND, uty, cur, clear_mask, ZEUS_IR_NONE);
    uint32_t val_mask = emit_const_i(b, uty, mask);
    uint32_t v_masked = emit_inst(b, IR_AND, uty, val, val_mask, ZEUS_IR_NONE);
    uint32_t shift_c = emit_const_i(b, uty, f->bit_offset);
    uint32_t shifted = emit_inst(b, IR_SHL, uty, v_masked, shift_c, ZEUS_IR_NONE);
    uint32_t merged = emit_inst(b, IR_OR, uty, cleared, shifted, ZEUS_IR_NONE);
    uint32_t st_id = emit_inst(b, IR_STORE, IR_VOID, unit_addr, merged, ZEUS_IR_NONE);
    if (is_volatile) { b->fn->insts[st_id].is_volatile = true; }
}

uint32_t emit_bitfield_load(IrBuilder *b, uint32_t unit_addr, const ZeusField *f,
                                   bool is_volatile) {
    ZeusIrType uty = ast_type_to_ir(f->type);
    uint32_t ubits = zeus_ir_type_bits(uty, b->target);
    if (f->is_packed_bf) {
        uint32_t boff = f->bit_offset;
        uint32_t width = f->bit_width;
        uint32_t nbytes = (boff + width + 7u) / 8u;
        uint32_t acc = emit_const_i(b, IR_I64, 0u);
        uint32_t nlo = nbytes <= 8u ? nbytes : 8u;
        for (uint32_t k = 0u; k < nlo; k++) {
            uint32_t bp = (k == 0u) ? unit_addr : emit_ptr_offset(b, unit_addr, k);
            uint32_t bv = emit_inst(b, IR_LOAD, IR_I8, bp, ZEUS_IR_NONE, ZEUS_IR_NONE);
            if (is_volatile) { b->fn->insts[bv].is_volatile = true; }
            uint32_t b64 = emit_inst(b, IR_ZEXT, IR_I64, bv, ZEUS_IR_NONE, ZEUS_IR_NONE);
            if (k > 0u) {
                b64 = emit_inst(b, IR_SHL, IR_I64, b64, emit_const_i(b, IR_I64, (uint64_t)k * 8u), ZEUS_IR_NONE);
            }
            acc = (k == 0u) ? b64 : emit_inst(b, IR_OR, IR_I64, acc, b64, ZEUS_IR_NONE);
        }
        if (boff > 0u) {
            acc = emit_inst(b, IR_LSHR, IR_I64, acc, emit_const_i(b, IR_I64, boff), ZEUS_IR_NONE);
        }
        if (nbytes > 8u) {
            uint32_t bp8 = emit_ptr_offset(b, unit_addr, 8u);
            uint32_t bv8 = emit_inst(b, IR_LOAD, IR_I8, bp8, ZEUS_IR_NONE, ZEUS_IR_NONE);
            if (is_volatile) { b->fn->insts[bv8].is_volatile = true; }
            uint32_t b64 = emit_inst(b, IR_ZEXT, IR_I64, bv8, ZEUS_IR_NONE, ZEUS_IR_NONE);
            b64 = emit_inst(b, IR_SHL, IR_I64, b64, emit_const_i(b, IR_I64, 64u - boff), ZEUS_IR_NONE);
            acc = emit_inst(b, IR_OR, IR_I64, acc, b64, ZEUS_IR_NONE);
        }
        if (width < 64u) {
            uint32_t sh = 64u - width;
            acc = emit_inst(b, IR_SHL, IR_I64, acc, emit_const_i(b, IR_I64, sh), ZEUS_IR_NONE);
            acc = emit_inst(b, f->type->is_unsigned ? IR_LSHR : IR_ASHR, IR_I64, acc,
                            emit_const_i(b, IR_I64, sh), ZEUS_IR_NONE);
        }
        return (uty == IR_I64) ? acc : emit_inst(b, IR_TRUNC, uty, acc, ZEUS_IR_NONE, ZEUS_IR_NONE);
    }
    uint32_t raw = emit_inst(b, IR_LOAD, uty, unit_addr, ZEUS_IR_NONE, ZEUS_IR_NONE);
    if (is_volatile) { b->fn->insts[raw].is_volatile = true; }
    uint32_t shl_amt = ubits - (f->bit_offset + f->bit_width);
    uint32_t shr_amt = ubits - f->bit_width;
    uint32_t v = raw;
    if (shl_amt > 0u) {
        uint32_t c = emit_const_i(b, uty, shl_amt);
        v = emit_inst(b, IR_SHL, uty, v, c, ZEUS_IR_NONE);
    }
    if (shr_amt > 0u) {
        uint32_t c = emit_const_i(b, uty, shr_amt);
        v = emit_inst(b, f->type->is_unsigned ? IR_LSHR : IR_ASHR, uty, v, c, ZEUS_IR_NONE);
    }
    return v;
}

