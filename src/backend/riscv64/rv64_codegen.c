#include "backend/riscv64/rv64_codegen.h"
#include "backend/riscv64/rv64_enc.h"
#include "backend/regalloc.h"
#include "core/zeus_core.h"
#include "emit/dwarf.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * RISC-V LP64D Calling Convention & Argument Locator
 * ========================================================================= */

typedef enum Rv64ArgKind {
    RV64_ARG_NONE = 0,    /* 0-sized empty struct: consumes 0 regs and 0 stack */
    RV64_ARG_GP,
    RV64_ARG_FP,
    RV64_ARG_FP_STRUCT,   /* 1-2 FP fields or 1 FP + 1 int field in fa/a regs */
    RV64_ARG_GP_STRUCT,   /* <= 16B struct in 1-2 GP regs */
    RV64_ARG_GP_SPLIT,    /* 16B struct split: low 8B in a7, high 8B on stack */
    RV64_ARG_STACK_SCALAR,
    RV64_ARG_STACK_MEM,   /* <= 16B struct passed directly on stack */
    RV64_ARG_INDIRECT_GP, /* > 16B struct passed via hidden pointer in GP reg */
    RV64_ARG_INDIRECT_STK /* > 16B struct passed via hidden pointer on stack */
} Rv64ArgKind;

typedef struct Rv64ArgLoc {
    Rv64ArgKind kind;
    uint32_t reg[2];      /* GP reg(s) or FP reg(s) */
    uint32_t int_reg;     /* GP reg for mixed {FP, int} struct */
    uint32_t stack_off;   /* byte offset from SP in caller's outgoing arg area */
    uint32_t copy_off;    /* byte offset in caller's indirect-arg copy scratch area */
    uint32_t copy_align;  /* required alignment (>16 needs dynamic align in caller) */
    uint32_t size;
    bool is_f64;
    bool fp_in_gp;        /* float/double scalar passed in GP reg (variadic or FP regs full) */
} Rv64ArgLoc;

static uint32_t rv_align_u32(uint32_t v, uint32_t al) {
    if (al <= 1u) { return v; }
    uint32_t m = al - 1u;
    return (v + m) & ~m;
}

static uint32_t rv_ir_bytes(ZeusIrType ty) {
    switch (ty) {
        case IR_I8:  return 1u;
        case IR_I16: return 2u;
        case IR_I32:
        case IR_F32: return 4u;
        case IR_I64:
        case IR_F64:
        case IR_PTR: return 8u;
        default:     return 0u;
    }
}

static bool rv_ir_is64(ZeusIrType ty) {
    return ty == IR_I64 || ty == IR_PTR || ty == IR_F64;
}

static uint32_t rv64_compute_arg_locs(bool has_sret, const ZeusAbiType *abis, uint32_t arg_count,
                                      bool is_variadic, uint32_t fixed_count,
                                      Rv64ArgLoc *out_locs, uint32_t *out_ngp,
                                      uint32_t *out_nfp, uint32_t *out_copy_size) {
    uint32_t ngp = has_sret ? 1u : 0u;
    uint32_t nfp = 0u;
    uint32_t stk = 0u;
    uint32_t copy_sz = 0u;

    for (uint32_t i = 0u; i < arg_count; i++) {
        const ZeusAbiType *a = &abis[i];
        Rv64ArgLoc loc;
        memset(&loc, 0, sizeof(loc));
        bool is_va = is_variadic && (i >= fixed_count);

        if (a->kind != ABI_SCALAR && a->size == 0u) {
            loc.kind = RV64_ARG_NONE;
        } else if (a->kind == ABI_SCALAR) {
            bool is_fp = zeus_ir_type_is_float((ZeusIrType)a->scalar_ty);
            loc.size = rv_ir_bytes((ZeusIrType)a->scalar_ty);
            loc.is_f64 = (a->scalar_ty == IR_F64);
            if (is_fp && !is_va && nfp < 8u) {
                loc.kind = RV64_ARG_FP;
                loc.reg[0] = RV64_FA0 + nfp++;
            } else if (ngp < 8u) {
                loc.kind = RV64_ARG_GP;
                loc.reg[0] = RV64_A0 + ngp++;
                loc.fp_in_gp = is_fp;
            } else {
                loc.kind = RV64_ARG_STACK_SCALAR;
                loc.stack_off = stk;
                stk += 8u;
            }
        } else if (a->kind == ABI_STRUCT_HFA && !is_va && a->rv_fp_cnt > 0u &&
                   (nfp + a->rv_fp_cnt <= 8u) && (ngp + a->rv_int_cnt <= 8u)) {
            loc.kind = RV64_ARG_FP_STRUCT;
            loc.size = a->size;
            for (uint32_t k = 0u; k < a->rv_fp_cnt; k++) {
                loc.reg[k] = RV64_FA0 + nfp++;
            }
            if (a->rv_int_cnt > 0u) {
                loc.int_reg = RV64_A0 + ngp++;
            }
        } else if (a->kind == ABI_STRUCT_REGS || a->kind == ABI_STRUCT_HFA) {
            uint32_t nwords = (a->size > 8u) ? 2u : 1u;
            loc.size = a->size;
            if (is_va && a->align >= 16u) {
                if (ngp < 8u && (ngp & 1u) != 0u) { ngp++; }
                if (ngp >= 8u) { stk = rv_align_u32(stk, 16u); }
            }
            if (ngp + nwords <= 8u) {
                loc.kind = RV64_ARG_GP_STRUCT;
                loc.reg[0] = RV64_A0 + ngp;
                if (nwords == 2u) { loc.reg[1] = RV64_A0 + ngp + 1u; }
                ngp += nwords;
            } else if (nwords == 2u && ngp == 7u) {
                loc.kind = RV64_ARG_GP_SPLIT;
                loc.reg[0] = RV64_A7;
                loc.stack_off = stk;
                stk += 8u;
                ngp = 8u;
            } else {
                if (a->align >= 16u) { stk = rv_align_u32(stk, 16u); }
                loc.kind = RV64_ARG_STACK_MEM;
                loc.stack_off = stk;
                stk += nwords * 8u;
            }
        } else {
            loc.size = a->size;
            uint32_t cal = a->align > 16u ? a->align : 16u;
            loc.copy_align = cal;
            copy_sz = rv_align_u32(copy_sz, 16u);
            loc.copy_off = copy_sz;
            uint32_t need_c = rv_align_u32(a->size > 0u ? a->size : 8u, 8u);
            if (cal > 16u) {
                need_c += (cal - 1u);
            }
            copy_sz = rv_align_u32(copy_sz + need_c, 16u);
            if (ngp < 8u) {
                loc.kind = RV64_ARG_INDIRECT_GP;
                loc.reg[0] = RV64_A0 + ngp++;
            } else {
                loc.kind = RV64_ARG_INDIRECT_STK;
                loc.stack_off = stk;
                stk += 8u;
            }
        }
        if (out_locs != NULL) { out_locs[i] = loc; }
    }

    if (out_ngp != NULL) { *out_ngp = ngp; }
    if (out_nfp != NULL) { *out_nfp = nfp; }
    if (out_copy_size != NULL) { *out_copy_size = copy_sz; }
    return stk;
}

/* =========================================================================
 * Per-Function Codegen State
 * ========================================================================= */

typedef enum Rv64FixKind {
    RV64_FIX_BRANCH = 0,
    RV64_FIX_JAL = 1,
    RV64_FIX_JTAB32 = 2
} Rv64FixKind;

typedef struct Rv64BranchFix {
    size_t code_off;
    size_t base_off;
    uint32_t target_bb;
    uint8_t kind;
} Rv64BranchFix;

typedef struct Rv64FnGen {
    const ZeusIrFunc *fn;
    const ZeusTarget *target;
    ZeusOptLevel opt_level;
    uint16_t inline_math_mask;
    ZeusDiagList *diags;
    ZeusObjImage *obj;

    int8_t *val_reg;
    int8_t *val_freg;
    uint32_t *use_cnt;
    uint8_t *skip_inst;
    int32_t *val_off;
    int32_t *alloca_off;

    int32_t sret_off;
    int32_t scratch_off;
    int32_t arg_copy_off;

    uint32_t va_area;
    uint32_t va_fixed_ngp;
    uint32_t va_caller_stk;
    uint32_t frame_below_s0;
    uint32_t out_arg_size;
    uint32_t cur_bb;
    bool has_sret;
    bool is_frameless;
    bool use_rvc;
    bool use_long_br;
    bool short_br_overflow;

    uint32_t saved_gp[12];
    uint32_t saved_gp_cnt;
    uint32_t saved_fp[12];
    uint32_t saved_fp_cnt;
    int32_t save_area_top;

    size_t *bb_off;
    Rv64BranchFix *fixes;
    size_t fix_cnt;
    size_t fix_cap;
} Rv64FnGen;

static bool rv_add_fix(Rv64FnGen *g, size_t code_off, size_t base_off,
                       uint32_t target_bb, Rv64FixKind kind) {
    if (g->fix_cnt >= g->fix_cap) {
        size_t nc = g->fix_cap != 0u ? g->fix_cap * 2u : 32u;
        Rv64BranchFix *nf = (Rv64BranchFix *)realloc(g->fixes, nc * sizeof(Rv64BranchFix));
        if (nf == NULL) { return false; }
        g->fixes = nf;
        g->fix_cap = nc;
    }
    g->fixes[g->fix_cnt].code_off = code_off;
    g->fixes[g->fix_cnt].base_off = base_off;
    g->fixes[g->fix_cnt].target_bb = target_bb;
    g->fixes[g->fix_cnt].kind = (uint8_t)kind;
    g->fix_cnt++;
    return true;
}

static inline bool rv_emit(Rv64FnGen *g, uint32_t w) {
    return g->use_rvc ? zeus_rv64_emit_c(&g->obj->text, w)
                      : zeus_rv64_emit(&g->obj->text, w);
}

static inline bool rv_emit_li(Rv64FnGen *g, uint32_t rd, uint64_t imm) {
    return zeus_rv64_emit_li_c(&g->obj->text, rd, imm, g->use_rvc);
}

static inline bool rv_emit_add_imm(Rv64FnGen *g, uint32_t rd, uint32_t rs1,
                                   int64_t imm, uint32_t scratch) {
    return zeus_rv64_emit_add_imm_c(&g->obj->text, rd, rs1, imm, scratch, g->use_rvc);
}

static inline bool rv_emit_load_off(Rv64FnGen *g, uint32_t rd, uint32_t base, int64_t off,
                                    uint32_t bytes, bool is_signed, uint32_t scratch) {
    return zeus_rv64_emit_load_off_c(&g->obj->text, rd, base, off, bytes, is_signed,
                                     scratch, g->use_rvc);
}

static inline bool rv_emit_store_off(Rv64FnGen *g, uint32_t val, uint32_t base, int64_t off,
                                     uint32_t bytes, uint32_t scratch) {
    return zeus_rv64_emit_store_off_c(&g->obj->text, val, base, off, bytes, scratch, g->use_rvc);
}

static inline bool rv_emit_fload_off(Rv64FnGen *g, uint32_t fd, uint32_t base, int64_t off,
                                     bool is_f64, uint32_t scratch) {
    return zeus_rv64_emit_fload_off_c(&g->obj->text, fd, base, off, is_f64, scratch, g->use_rvc);
}

static inline bool rv_emit_fstore_off(Rv64FnGen *g, uint32_t fs, uint32_t base, int64_t off,
                                      bool is_f64, uint32_t scratch) {
    return zeus_rv64_emit_fstore_off_c(&g->obj->text, fs, base, off, is_f64, scratch, g->use_rvc);
}

static bool rv_emit_cond_br(Rv64FnGen *g, Rv64BrCond cond, uint32_t rs1, uint32_t rs2,
                            uint32_t target_bb) {
    ZeusBuf *b = &g->obj->text;
    if (g->use_rvc && target_bb <= g->cur_bb) {
        int64_t delta = (int64_t)g->bb_off[target_bb] - (int64_t)b->len;
        if (delta >= -256 && delta <= 254 && (delta & 1) == 0 &&
            (cond == RV64_BR_EQ || cond == RV64_BR_NE)) {
            uint32_t reg_nz = 0u;
            if (rs2 == RV64_ZERO && rv64_is_creg(rs1)) { reg_nz = rs1; }
            else if (rs1 == RV64_ZERO && rv64_is_creg(rs2)) { reg_nz = rs2; }
            if (reg_nz != 0u) {
                uint16_t w16 = (cond == RV64_BR_EQ) ? rv64_c_beqz(reg_nz, (int32_t)delta)
                                                    : rv64_c_bnez(reg_nz, (int32_t)delta);
                return zeus_rv64_emit16(b, w16);
            }
        }
    }
    if (!g->use_long_br) {
        size_t off = b->len;
        if (!zeus_rv64_emit(b, rv64_branch(cond, rs1, rs2, 0))) { return false; }
        return rv_add_fix(g, off, 0u, target_bb, RV64_FIX_BRANCH);
    }
    Rv64BrCond inv = (Rv64BrCond)((uint32_t)cond ^ 1u);
    if (!zeus_rv64_emit(b, rv64_branch(inv, rs1, rs2, 8))) { return false; }
    size_t joff = b->len;
    if (!zeus_rv64_emit(b, rv64_jal(RV64_ZERO, 0))) { return false; }
    return rv_add_fix(g, joff, 0u, target_bb, RV64_FIX_JAL);
}

static bool rv_emit_jmp(Rv64FnGen *g, uint32_t target_bb) {
    ZeusBuf *b = &g->obj->text;
    if (g->use_rvc && target_bb <= g->cur_bb) {
        int64_t delta = (int64_t)g->bb_off[target_bb] - (int64_t)b->len;
        if (delta >= -2048 && delta <= 2046 && (delta & 1) == 0) {
            return zeus_rv64_emit16(b, rv64_c_j((int32_t)delta));
        }
    }
    size_t joff = b->len;
    if (!zeus_rv64_emit(b, rv64_jal(RV64_ZERO, 0))) { return false; }
    return rv_add_fix(g, joff, 0u, target_bb, RV64_FIX_JAL);
}

static bool rv_emit_sym_addr(Rv64FnGen *g, uint32_t rd, ZeusStr sym_name, bool via_got) {
    ZeusBuf *b = &g->obj->text;
    uint32_t sidx = zeus_obj_intern_sym(g->obj, sym_name);
    if (sidx == UINT32_MAX) { return false; }
    size_t auipc_off = b->len;
    if (!zeus_rv64_emit(b, rv64_auipc(rd, 0u))) { return false; }
    if (!zeus_obj_add_reloc(g->obj, ZEUS_SEC_TEXT, auipc_off, sidx,
                           via_got ? ZEUS_RELOC_RV64_GOT_HI20 : ZEUS_RELOC_RV64_PCREL_HI20, 0)) {
        return false;
    }
    size_t lo_off = b->len;
    uint32_t lo_insn = via_got ? rv64_ld(rd, rd, 0) : rv64_addi(rd, rd, 0);
    if (!zeus_rv64_emit(b, lo_insn)) { return false; }
    return zeus_obj_add_reloc(g->obj, ZEUS_SEC_TEXT, lo_off, sidx,
                             ZEUS_RELOC_RV64_PCREL_LO12_I, (int64_t)auipc_off);
}

static bool rv_emit_call_sym(Rv64FnGen *g, ZeusStr sym_name) {
    ZeusBuf *b = &g->obj->text;
    uint32_t sidx = zeus_obj_intern_sym(g->obj, sym_name);
    if (sidx == UINT32_MAX) { return false; }
    size_t off = b->len;
    if (!zeus_rv64_emit(b, rv64_auipc(RV64_RA, 0u)) ||
        !zeus_rv64_emit(b, rv64_jalr(RV64_RA, RV64_RA, 0))) {
        return false;
    }
    return zeus_obj_add_reloc(g->obj, ZEUS_SEC_TEXT, off, sidx, ZEUS_RELOC_RV64_CALL_PLT, 0);
}

static bool rv_emit_memcpy_fixed(ZeusBuf *b, uint32_t dst_reg, int64_t dst_off,
                                 uint32_t src_reg, int64_t src_off, uint32_t nbytes,
                                 uint32_t tmp_val, uint32_t tmp_addr) {
    if (nbytes == 0u) { return true; }
    if (nbytes <= 64u) {
        uint32_t off = 0u;
        while (off + 8u <= nbytes) {
            if (!zeus_rv64_emit_load_off(b, tmp_val, src_reg, src_off + (int64_t)off, 8u, false, tmp_addr) ||
                !zeus_rv64_emit_store_off(b, tmp_val, dst_reg, dst_off + (int64_t)off, 8u, tmp_addr)) {
                return false;
            }
            off += 8u;
        }
        while (off + 4u <= nbytes) {
            if (!zeus_rv64_emit_load_off(b, tmp_val, src_reg, src_off + (int64_t)off, 4u, false, tmp_addr) ||
                !zeus_rv64_emit_store_off(b, tmp_val, dst_reg, dst_off + (int64_t)off, 4u, tmp_addr)) {
                return false;
            }
            off += 4u;
        }
        while (off < nbytes) {
            if (!zeus_rv64_emit_load_off(b, tmp_val, src_reg, src_off + (int64_t)off, 1u, false, tmp_addr) ||
                !zeus_rv64_emit_store_off(b, tmp_val, dst_reg, dst_off + (int64_t)off, 1u, tmp_addr)) {
                return false;
            }
            off += 1u;
        }
        return true;
    }
    /* > 64 bytes: compact loop saving s1/s2 on stack (16B aligned) */
    uint32_t w_end = nbytes & ~7u;
    int64_t d_off = dst_off + (dst_reg == RV64_SP ? 16 : 0);
    int64_t s_off = src_off + (src_reg == RV64_SP ? 16 : 0);
    if (!zeus_rv64_emit(b, rv64_addi(RV64_SP, RV64_SP, -16)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S1, RV64_SP, 0)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S2, RV64_SP, 8)) ||
        !zeus_rv64_emit_add_imm(b, RV64_T0, dst_reg, d_off, RV64_T2) ||
        !zeus_rv64_emit_add_imm(b, RV64_T1, src_reg, s_off, RV64_T2) ||
        !zeus_rv64_emit(b, rv64_mv(RV64_S1, RV64_T0)) ||
        !zeus_rv64_emit(b, rv64_mv(RV64_S2, RV64_T1)) ||
        !zeus_rv64_emit_li(b, RV64_T1, w_end) ||
        !zeus_rv64_emit(b, rv64_add(RV64_T1, RV64_S1, RV64_T1))) {
        return false;
    }
    size_t loop_pc = b->len;
    if (!zeus_rv64_emit(b, rv64_ld(RV64_T0, RV64_S2, 0)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_T0, RV64_S1, 0)) ||
        !zeus_rv64_emit(b, rv64_addi(RV64_S2, RV64_S2, 8)) ||
        !zeus_rv64_emit(b, rv64_addi(RV64_S1, RV64_S1, 8)) ||
        !zeus_rv64_emit(b, rv64_bltu(RV64_S1, RV64_T1, (int32_t)((int64_t)loop_pc - (int64_t)b->len)))) {
        return false;
    }
    for (uint32_t rem = w_end; rem < nbytes; rem++) {
        int32_t r = (int32_t)(rem - w_end);
        if (!zeus_rv64_emit(b, rv64_lbu(RV64_T0, RV64_S2, r)) ||
            !zeus_rv64_emit(b, rv64_sb(RV64_T0, RV64_S1, r))) {
            return false;
        }
    }
    return zeus_rv64_emit(b, rv64_ld(RV64_S1, RV64_SP, 0)) &&
           zeus_rv64_emit(b, rv64_ld(RV64_S2, RV64_SP, 8)) &&
           zeus_rv64_emit(b, rv64_addi(RV64_SP, RV64_SP, 16));
}

/* =========================================================================
 * SSA Value Load / Store Helpers
 * ========================================================================= */

static uint32_t rv_alias_val(const ZeusIrFunc *fn, uint32_t id) {
    for (uint32_t guard = 0u; guard < 16u && id < fn->inst_count; guard++) {
        const ZeusIrInst *ins = &fn->insts[id];
        if (((ins->op == IR_PTRTOINT && ins->type == IR_I64 &&
              ins->a < fn->inst_count && fn->insts[ins->a].type == IR_PTR) ||
             (ins->op == IR_INTTOPTR && ins->type == IR_PTR &&
              ins->a < fn->inst_count && fn->insts[ins->a].type == IR_I64)) &&
            fn->insts[ins->a].op != IR_ALLOCA) {
            id = ins->a;
            continue;
        }
        break;
    }
    return id;
}

static bool rv_load_gp(Rv64FnGen *g, uint32_t id, uint32_t dst_reg) {
    id = rv_alias_val(g->fn, id);
    const ZeusIrInst *ins = &g->fn->insts[id];
    if (ins->op == IR_ALLOCA) {
        if (!rv_emit_add_imm(g, dst_reg, RV64_S0, -(int64_t)g->alloca_off[id], RV64_T2)) {
            return false;
        }
        if (ins->a > 16u) {
            uint32_t al = ins->a;
            if (al <= 2048u) {
                return rv_emit(g, rv64_andi(dst_reg, dst_reg, -(int32_t)al));
            }
            return rv_emit_li(g, RV64_T2, ~(uint64_t)(al - 1u)) &&
                   rv_emit(g, rv64_and(dst_reg, dst_reg, RV64_T2));
        }
        return true;
    }
    if (ins->op == IR_CONST_I) {
        uint64_t v = ins->imm_u64;
        if (ins->type == IR_I32) { v = (uint64_t)(int64_t)(int32_t)(uint32_t)v; }
        return rv_emit_li(g, dst_reg, v);
    }
    if (g->val_reg[id] >= 0) {
        uint32_t r = (uint32_t)g->val_reg[id];
        return (r == dst_reg) ? true : rv_emit(g, rv64_mv(dst_reg, r));
    }
    ZEUS_ASSERT(g->val_off[id] > 0);
    return rv_emit_load_off(g, dst_reg, RV64_S0, -(int64_t)g->val_off[id], 8u, false, RV64_T2);
}

static uint32_t rv_get_gp(Rv64FnGen *g, uint32_t id, uint32_t scratch_reg, bool *ok) {
    id = rv_alias_val(g->fn, id);
    const ZeusIrInst *ins = &g->fn->insts[id];
    if (ins->op == IR_CONST_I && ins->imm_u64 == 0u) {
        return RV64_ZERO;
    }
    if (ins->op != IR_ALLOCA && ins->op != IR_CONST_I && g->val_reg[id] >= 0) {
        return (uint32_t)g->val_reg[id];
    }
    if (!rv_load_gp(g, id, scratch_reg)) { *ok = false; }
    return scratch_reg;
}

static bool rv_store_gp(Rv64FnGen *g, uint32_t id, uint32_t src_reg) {
    if (g->val_reg[id] >= 0) {
        uint32_t r = (uint32_t)g->val_reg[id];
        return (r == src_reg) ? true : rv_emit(g, rv64_mv(r, src_reg));
    }
    if (g->val_off[id] <= 0) { return true; }
    return rv_emit_store_off(g, src_reg, RV64_S0, -(int64_t)g->val_off[id], 8u, RV64_T2);
}

static bool rv_load_fp(Rv64FnGen *g, uint32_t id, uint32_t dst_freg) {
    const ZeusIrInst *ins = &g->fn->insts[id];
    bool is_f64 = (ins->type == IR_F64);
    if (ins->op == IR_CONST_F) {
        if (is_f64) {
            uint64_t bits = zeus_f64_to_u64(ins->imm_f64);
            if (bits == 0u) { return rv_emit(g, rv64_fmv_d_x(dst_freg, RV64_ZERO)); }
            return rv_emit_li(g, RV64_T2, bits) &&
                   rv_emit(g, rv64_fmv_d_x(dst_freg, RV64_T2));
        }
        uint32_t bits = zeus_f32_to_u32((float)ins->imm_f64);
        if (bits == 0u) { return rv_emit(g, rv64_fmv_w_x(dst_freg, RV64_ZERO)); }
        return rv_emit_li(g, RV64_T2, (uint64_t)(int64_t)(int32_t)bits) &&
               rv_emit(g, rv64_fmv_w_x(dst_freg, RV64_T2));
    }
    if (g->val_freg[id] >= 0) {
        uint32_t r = (uint32_t)g->val_freg[id];
        return (r == dst_freg) ? true : rv_emit(g, rv64_fmv_fp(is_f64, dst_freg, r));
    }
    ZEUS_ASSERT(g->val_off[id] > 0);
    return rv_emit_fload_off(g, dst_freg, RV64_S0, -(int64_t)g->val_off[id], is_f64, RV64_T2);
}

static uint32_t rv_get_fp(Rv64FnGen *g, uint32_t id, uint32_t scratch_freg, bool *ok) {
    const ZeusIrInst *ins = &g->fn->insts[id];
    if (ins->op != IR_CONST_F && g->val_freg[id] >= 0) {
        return (uint32_t)g->val_freg[id];
    }
    if (!rv_load_fp(g, id, scratch_freg)) { *ok = false; }
    return scratch_freg;
}

static bool rv_store_fp(Rv64FnGen *g, uint32_t id, uint32_t src_freg) {
    bool is_f64 = (g->fn->insts[id].type == IR_F64);
    if (g->val_freg[id] >= 0) {
        uint32_t r = (uint32_t)g->val_freg[id];
        return (r == src_freg) ? true : rv_emit(g, rv64_fmv_fp(is_f64, r, src_freg));
    }
    if (g->val_off[id] <= 0) { return true; }
    return rv_emit_fstore_off(g, src_freg, RV64_S0, -(int64_t)g->val_off[id], is_f64, RV64_T2);
}

/* =========================================================================
 * Parallel PHI Copy Resolution (Cycle-Safe via Scratch T0/FT0)
 * ========================================================================= */

typedef struct RvPhiMove {
    uint32_t dst_id;
    uint32_t src_id;
    bool is_fp;
    bool is_f64;
    uint8_t src_scratch; /* 0 = none, 1 = RV64_T0 (GP or 64-bit spill slot), 2 = RV64_FT0 (FP reg) */
    int8_t dst_reg;
    int8_t src_reg;
    int32_t dst_off;
    int32_t src_off;
} RvPhiMove;

static bool rv_emit_phi_moves(Rv64FnGen *g, uint32_t pred_bb, uint32_t succ_bb) {
    RvPhiMove stack_mvs[32];
    RvPhiMove *mvs = stack_mvs;
    uint32_t cnt = 0u;
    uint32_t cap = 32u;

    for (uint32_t cur = g->fn->blocks[succ_bb].first_inst; cur != ZEUS_IR_NONE;
         cur = g->fn->insts[cur].next_inst) {
        const ZeusIrInst *phi = &g->fn->insts[cur];
        if (phi->op != IR_PHI) { break; }
        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
            if (g->fn->arg_pool[phi->arg_start + k] != pred_bb) { continue; }
            uint32_t src = g->fn->arg_pool[phi->arg_start + k + 1u];
            if (src == ZEUS_IR_NONE) { break; }
            src = rv_alias_val(g->fn, src);
            bool is_fp = zeus_ir_type_is_float((ZeusIrType)phi->type);
            int8_t dr = is_fp ? g->val_freg[cur] : g->val_reg[cur];
            int8_t sr = -1;
            const ZeusIrInst *sins = &g->fn->insts[src];
            bool is_mem_or_reg = (sins->op != IR_ALLOCA && sins->op != IR_CONST_I && sins->op != IR_CONST_F);
            if (is_mem_or_reg) {
                sr = is_fp ? g->val_freg[src] : g->val_reg[src];
            }
            if (dr >= 0 && sr == dr) { break; }
            if (dr < 0 && sr < 0 && is_mem_or_reg && g->val_off[cur] == g->val_off[src]) {
                break;
            }
            if (cnt >= cap) {
                uint32_t nc = cap * 2u;
                RvPhiMove *nm = (RvPhiMove *)malloc(nc * sizeof(RvPhiMove));
                if (nm == NULL) {
                    if (mvs != stack_mvs) { free(mvs); }
                    return false;
                }
                memcpy(nm, mvs, cnt * sizeof(RvPhiMove));
                if (mvs != stack_mvs) { free(mvs); }
                mvs = nm;
                cap = nc;
            }
            mvs[cnt].dst_id = cur;
            mvs[cnt].src_id = src;
            mvs[cnt].is_fp = is_fp;
            mvs[cnt].is_f64 = (phi->type == IR_F64);
            mvs[cnt].src_scratch = 0u;
            mvs[cnt].dst_reg = dr;
            mvs[cnt].src_reg = sr;
            mvs[cnt].dst_off = g->val_off[cur];
            mvs[cnt].src_off = is_mem_or_reg ? g->val_off[src] : 0;
            cnt++;
            break;
        }
    }
    if (cnt == 0u) { return true; }

    uint8_t done_stack[64];
    uint8_t *done = (cnt <= 64u) ? done_stack : (uint8_t *)calloc(cnt, 1u);
    if (done == NULL) {
        if (mvs != stack_mvs) { free(mvs); }
        return false;
    }
    if (cnt <= 64u) { memset(done, 0, cnt); }

    bool ok = true;
    ZeusBuf *b = &g->obj->text;
    uint32_t remaining = cnt;
    while (remaining > 0u && ok) {
        bool progressed = false;
        for (uint32_t i = 0u; i < cnt && ok; i++) {
            if (done[i]) { continue; }
            bool blocked = false;
            for (uint32_t j = 0u; j < cnt; j++) {
                if (done[j] || i == j || mvs[j].src_scratch != 0u) {
                    continue;
                }
                if (mvs[i].dst_reg >= 0) {
                    if (mvs[i].is_fp == mvs[j].is_fp && mvs[j].src_reg == mvs[i].dst_reg) {
                        blocked = true;
                        break;
                    }
                } else if (mvs[j].src_reg < 0 && mvs[i].dst_off > 0 &&
                           mvs[j].src_off == mvs[i].dst_off) {
                    blocked = true;
                    break;
                }
            }
            if (blocked) { continue; }
            if (mvs[i].is_fp) {
                if (mvs[i].src_scratch == 2u) {
                    ok = rv_store_fp(g, mvs[i].dst_id, RV64_FT0);
                } else if (mvs[i].src_scratch == 1u) {
                    uint32_t tf = (mvs[i].dst_reg >= 0) ? (uint32_t)mvs[i].dst_reg : RV64_FT1;
                    ok = zeus_rv64_emit(b, mvs[i].is_f64 ? rv64_fmv_d_x(tf, RV64_T0)
                                                         : rv64_fmv_w_x(tf, RV64_T0)) &&
                         rv_store_fp(g, mvs[i].dst_id, tf);
                } else if (mvs[i].dst_reg >= 0) {
                    ok = rv_load_fp(g, mvs[i].src_id, (uint32_t)mvs[i].dst_reg);
                } else {
                    ok = rv_load_fp(g, mvs[i].src_id, RV64_FT1) &&
                         rv_store_fp(g, mvs[i].dst_id, RV64_FT1);
                }
            } else {
                if (mvs[i].src_scratch != 0u) {
                    ok = rv_store_gp(g, mvs[i].dst_id, RV64_T0);
                } else if (mvs[i].dst_reg >= 0) {
                    ok = rv_load_gp(g, mvs[i].src_id, (uint32_t)mvs[i].dst_reg);
                } else {
                    ok = rv_load_gp(g, mvs[i].src_id, RV64_T1) &&
                         rv_store_gp(g, mvs[i].dst_id, RV64_T1);
                }
            }
            done[i] = 1u;
            remaining--;
            progressed = true;
        }
        if (!progressed && remaining > 0u && ok) {
            /* Break cycle: save dst of first pending move into T0 / FT0 and redirect readers.
             * Spill-slot cycles (dst_reg < 0) always save full 64 bits via ld into RV64_T0 so
             * cross-class (GP/FP) and mixed-width (f32/f64) spill-slot cycles never lose bits. */
            uint32_t ci = 0u;
            while (ci < cnt && done[ci]) { ci++; }
            uint8_t saved_kind = 1u;
            if (mvs[ci].dst_reg >= 0) {
                if (mvs[ci].is_fp) {
                    saved_kind = 2u;
                    ok = zeus_rv64_emit(b, rv64_fmv_fp(true, RV64_FT0, (uint32_t)mvs[ci].dst_reg));
                } else {
                    ok = zeus_rv64_emit(b, rv64_mv(RV64_T0, (uint32_t)mvs[ci].dst_reg));
                }
            } else {
                ok = zeus_rv64_emit_load_off(b, RV64_T0, RV64_S0, -(int64_t)mvs[ci].dst_off,
                                            8u, false, RV64_T2);
            }
            for (uint32_t j = 0u; j < cnt; j++) {
                if (done[j] || mvs[j].src_scratch != 0u) { continue; }
                bool same = (mvs[ci].dst_reg >= 0)
                                ? (mvs[j].is_fp == mvs[ci].is_fp && mvs[j].src_reg == mvs[ci].dst_reg)
                                : (mvs[j].src_reg < 0 && mvs[j].src_off == mvs[ci].dst_off);
                if (same) {
                    mvs[j].src_scratch = saved_kind;
                    mvs[j].src_reg = -1;
                    mvs[j].src_off = 0;
                }
            }
        }
    }

    if (done != done_stack) { free(done); }
    if (mvs != stack_mvs) { free(mvs); }
    return ok;
}

/* =========================================================================
 * Helper: Narrow Type Normalization & LP64D ABI Extension
 * ========================================================================= */

static bool rv_emit_extend(ZeusBuf *b, uint32_t rd, uint32_t rs, ZeusIrType src_ty, bool is_signed) {
    if (src_ty == IR_I8) {
        if (is_signed) {
            return zeus_rv64_emit(b, rv64_slli(rd, rs, 56u)) &&
                   zeus_rv64_emit(b, rv64_srai(rd, rd, 56u));
        }
        return zeus_rv64_emit(b, rv64_andi(rd, rs, 0xff));
    }
    if (src_ty == IR_I16) {
        return zeus_rv64_emit(b, rv64_slli(rd, rs, 48u)) &&
               zeus_rv64_emit(b, is_signed ? rv64_srai(rd, rd, 48u) : rv64_srli(rd, rd, 48u));
    }
    if (src_ty == IR_I32) {
        if (is_signed) {
            return zeus_rv64_emit(b, rv64_sextw(rd, rs));
        }
        return zeus_rv64_emit(b, rv64_slli(rd, rs, 32u)) &&
               zeus_rv64_emit(b, rv64_srli(rd, rd, 32u));
    }
    return (rd == rs) ? true : zeus_rv64_emit(b, rv64_mv(rd, rs));
}

/* Normalize scalar argument / return value to exact RV64 LP64D ABI representation:
 * i8/i16 widened by sign; i32 ALWAYS sign-extended (both signed & unsigned!). */
static bool rv_emit_abi_scalar_ext(ZeusBuf *b, uint32_t rd, uint32_t rs, const ZeusAbiType *a) {
    ZeusIrType ty = (ZeusIrType)a->scalar_ty;
    if (ty == IR_I8 || ty == IR_I16) {
        return rv_emit_extend(b, rd, rs, ty, a->is_signed);
    }
    if (ty == IR_I32) {
        return zeus_rv64_emit(b, rv64_sextw(rd, rs));
    }
    return (rd == rs) ? true : zeus_rv64_emit(b, rv64_mv(rd, rs));
}

/* =========================================================================
 * Call Emission (LP64D Scalars, FP Structs, GP Structs, Split, Indirect, Varargs)
 * ========================================================================= */

static bool rv_emit_call(Rv64FnGen *g, const ZeusIrInst *ins) {
    ZeusBuf *b = &g->obj->text;
    const ZeusIrCallInfo *ci = ins->call;
    ZEUS_ASSERT(ci != NULL);

    /* Inline Linux RV64 syscall: a7=num, a0..a5=a0..a5, ecall, result in a0 */
    if (ins->sym.ptr != NULL && ins->arg_count == 7u &&
        strcmp(ins->sym.ptr, "__zeus_inline_syscall") == 0) {
        if (!zeus_rv64_emit(b, rv64_addi(RV64_SP, RV64_SP, -64))) { return false; }
        for (uint32_t si = 0u; si < 7u; si++) {
            uint32_t aid = g->fn->arg_pool[ins->arg_start + si];
            if (!rv_load_gp(g, aid, RV64_T0) ||
                !zeus_rv64_emit(b, rv64_sd(RV64_T0, RV64_SP, (int32_t)(si * 8u)))) {
                return false;
            }
        }
        if (!zeus_rv64_emit(b, rv64_ld(RV64_A7, RV64_SP, 0))) { return false; }
        for (uint32_t si = 0u; si < 6u; si++) {
            if (!zeus_rv64_emit(b, rv64_ld(RV64_A0 + si, RV64_SP, (int32_t)((si + 1u) * 8u)))) {
                return false;
            }
        }
        if (!zeus_rv64_emit(b, rv64_addi(RV64_SP, RV64_SP, 64)) ||
            !zeus_rv64_emit(b, 0x00000073u) || /* ecall */
            !rv_store_gp(g, ins->id, RV64_A0)) {
            return false;
        }
        return true;
    }

    /* Fast path: inline standard math builtins (fabs/fabsf/sqrt/sqrtf/abs/labs/llabs) */
    int im = zeus_match_inline_math_call(g->fn, ins, g->target, g->inline_math_mask);
    if (im != 0) {
        uint32_t a0 = g->fn->arg_pool[ins->arg_start];
        bool ok = true;
        if (im == 1 || im == 2) {
            bool is_f64 = (ins->type == IR_F64);
            uint32_t src = rv_get_fp(g, a0, RV64_FT0, &ok);
            uint32_t dst = (g->val_freg[ins->id] >= 0) ? (uint32_t)g->val_freg[ins->id] : RV64_FT0;
            ok = ok && zeus_rv64_emit(b, (im == 1) ? rv64_fabs(is_f64, dst, src)
                                                  : rv64_fsqrt(is_f64, dst, src)) &&
                 rv_store_fp(g, ins->id, dst);
            return ok;
        }
        /* abs / labs / llabs: mask = x >> (bits-1); res = (x ^ mask) - mask */
        bool is64 = (ins->type == IR_I64);
        uint32_t src = rv_get_gp(g, a0, RV64_T0, &ok);
        uint32_t dst = (g->val_reg[ins->id] >= 0) ? (uint32_t)g->val_reg[ins->id] : RV64_T0;
        ok = ok && zeus_rv64_emit(b, is64 ? rv64_srai(RV64_T1, src, 63u)
                                         : rv64_sraiw(RV64_T1, src, 31u)) &&
             zeus_rv64_emit(b, rv64_xor(RV64_T0, src, RV64_T1)) &&
             zeus_rv64_emit(b, is64 ? rv64_sub(dst, RV64_T0, RV64_T1)
                                   : rv64_subw(dst, RV64_T0, RV64_T1)) &&
             rv_store_gp(g, ins->id, dst);
        return ok;
    }

    bool has_sret = (ci->ret_abi.kind == ABI_STRUCT_INDIRECT);
    uint32_t argc = ins->arg_count;
    Rv64ArgLoc stack_locs[32];
    Rv64ArgLoc *locs = (argc <= 32u) ? stack_locs : (Rv64ArgLoc *)malloc(argc * sizeof(Rv64ArgLoc));
    if (argc > 32u && locs == NULL) { return false; }

    uint32_t ngp = 0u, nfp = 0u, copy_sz = 0u;
    (void)rv64_compute_arg_locs(has_sret, ci->arg_abis, argc, ci->is_variadic,
                                ci->fixed_arg_count, locs, &ngp, &nfp, &copy_sz);

    bool ok = true;

    /* Pass 1: Materialize all stack args & >16B indirect-arg copies FIRST (while all alloc regs live) */
    for (uint32_t i = 0u; i < argc && ok; i++) {
        uint32_t aid = g->fn->arg_pool[ins->arg_start + i];
        const Rv64ArgLoc *L = &locs[i];
        const ZeusAbiType *A = &ci->arg_abis[i];
        if (L->kind == RV64_ARG_STACK_SCALAR) {
            if (zeus_ir_type_is_float((ZeusIrType)A->scalar_ty)) {
                ok = rv_load_fp(g, aid, RV64_FT0) &&
                     zeus_rv64_emit_fstore_off(b, RV64_FT0, RV64_SP, (int64_t)L->stack_off,
                                              L->is_f64, RV64_T2);
            } else {
                ok = rv_load_gp(g, aid, RV64_T0) &&
                     rv_emit_abi_scalar_ext(b, RV64_T0, RV64_T0, A) &&
                     zeus_rv64_emit_store_off(b, RV64_T0, RV64_SP, (int64_t)L->stack_off, 8u, RV64_T2);
            }
        } else if (L->kind == RV64_ARG_STACK_MEM) {
            ok = rv_load_gp(g, aid, RV64_T1) &&
                 rv_emit_memcpy_fixed(b, RV64_SP, (int64_t)L->stack_off, RV64_T1, 0,
                                      L->size, RV64_T0, RV64_T2);
        } else if (L->kind == RV64_ARG_GP_SPLIT) {
            /* High word (bytes 8..size-1) goes onto stack at L->stack_off */
            ok = rv_load_gp(g, aid, RV64_T1) &&
                 rv_emit_memcpy_fixed(b, RV64_SP, (int64_t)L->stack_off, RV64_T1, 8,
                                      L->size > 8u ? (L->size - 8u) : 0u, RV64_T0, RV64_T2);
        } else if (L->kind == RV64_ARG_INDIRECT_GP || L->kind == RV64_ARG_INDIRECT_STK) {
            int64_t dst_off = -(int64_t)g->arg_copy_off + (int64_t)L->copy_off;
            if (L->copy_align > 16u) {
                /* SP/S0 is 16B-aligned: round (s0 + dst_off + (al - 1)) down to copy_align */
                ok = zeus_rv64_emit_add_imm(b, RV64_T3, RV64_S0,
                                           dst_off + (int64_t)(L->copy_align - 1u), RV64_T2) &&
                     zeus_rv64_emit_li(b, RV64_T2, ~(uint64_t)(L->copy_align - 1u)) &&
                     zeus_rv64_emit(b, rv64_and(RV64_T3, RV64_T3, RV64_T2)) &&
                     rv_load_gp(g, aid, RV64_T1) &&
                     rv_emit_memcpy_fixed(b, RV64_T3, 0, RV64_T1, 0, L->size, RV64_T0, RV64_T2);
                if (ok && L->kind == RV64_ARG_INDIRECT_STK) {
                    ok = zeus_rv64_emit_store_off(b, RV64_T3, RV64_SP, (int64_t)L->stack_off, 8u, RV64_T2);
                }
            } else {
                ok = rv_load_gp(g, aid, RV64_T1) &&
                     rv_emit_memcpy_fixed(b, RV64_S0, dst_off, RV64_T1, 0,
                                          L->size, RV64_T0, RV64_T2);
                if (ok && L->kind == RV64_ARG_INDIRECT_STK) {
                    ok = zeus_rv64_emit_add_imm(b, RV64_T0, RV64_S0, dst_off, RV64_T2) &&
                         zeus_rv64_emit_store_off(b, RV64_T0, RV64_SP, (int64_t)L->stack_off, 8u, RV64_T2);
                }
            }
        }
    }

    /* Pass 2: If indirect call (fn ptr in ins->a), load callee ptr into T0 or spill?
     *Wait: T0 may be used while loading register args! Save callee ptr in [s0 - scratch_off]
     * if indirect call, then reload into T0 right before jalr ra, T0, 0! */
    if (ok && ins->sym.ptr == NULL) {
        ok = rv_load_gp(g, ins->a, RV64_T0) &&
             zeus_rv64_emit_store_off(b, RV64_T0, RV64_S0, -(int64_t)g->scratch_off, 8u, RV64_T2);
    }

    /* Pass 3: Load register arguments.
     * IMPORTANT: Allocatable ABI regs (a2..a7 / fa2..fa7) may hold values read by later args!
     * Stage register-arg values safely: any arg residing in a2..a7 / fa2..fa7 that would be
     * clobbered is avoided by copying all incoming reg args that live in ABI regs onto a small
     * temp stack area? Even simpler and O(argc): check if any arg reads a2..a7/fa2..fa7; if so,
     * push a2..a7/fa2..fa7? Actually, in ZEUS's regalloc, any value used as a call argument is
     * marked `no_abi_regs` or dead at call — WAIT: `regalloc.c` DOES allow values dead at a call
     * to live in `a2..a7` / `fa2..fa7`! So loading args into `a0..a7` could clobber a later arg
     * still sitting in `a2..a7`!
     * Solution (zero overhead for <= 8 args): push 128B temp staging ONLY when an arg lives in
     * `a0..a7` or `fa0..fa7` and has index > 0, OR simply load in reverse / stage into temp slots!
     * Even cleaner: we have up to 8 GP arg regs and 8 FP arg regs. Check if any arg's allocated
     * reg is in [10..17] (a0..a7 / fa0..fa7). If yes, push a 128B staging frame on SP, write all
     * GP/FP arg values into it, then load a0..a7 / fa0..fa7 from it and pop SP! Zero risk of
     * clobbering ANY register-allocated argument! */
    bool need_stage = false;
    if (has_sret && ins->call_ret_ptr != ZEUS_IR_NONE) {
        uint32_t rpid = rv_alias_val(g->fn, ins->call_ret_ptr);
        if (g->val_reg[rpid] >= (int8_t)RV64_A0 && g->val_reg[rpid] <= (int8_t)RV64_A7) {
            need_stage = true;
        }
    }
    for (uint32_t i = 0u; i < argc && !need_stage; i++) {
        uint32_t aid = rv_alias_val(g->fn, g->fn->arg_pool[ins->arg_start + i]);
        if (g->val_reg[aid] >= (int8_t)RV64_A0 && g->val_reg[aid] <= (int8_t)RV64_A7) {
            need_stage = true;
            break;
        }
        if (g->val_freg[aid] >= (int8_t)RV64_FA0 && g->val_freg[aid] <= (int8_t)RV64_FA7) {
            need_stage = true;
            break;
        }
    }

    uint32_t gp_stage_mask = 0u;
    uint32_t fp_stage_mask = 0u;
    if (ok && need_stage) {
        ok = zeus_rv64_emit(b, rv64_addi(RV64_SP, RV64_SP, -128));
    }

    for (uint32_t i = 0u; i < argc && ok; i++) {
        uint32_t aid = g->fn->arg_pool[ins->arg_start + i];
        const Rv64ArgLoc *L = &locs[i];
        const ZeusAbiType *A = &ci->arg_abis[i];
        if (L->kind == RV64_ARG_GP) {
            uint32_t r = L->reg[0];
            uint32_t dst = need_stage ? RV64_T0 : r;
            if (L->fp_in_gp) {
                ok = rv_load_fp(g, aid, RV64_FT0) &&
                     zeus_rv64_emit(b, L->is_f64 ? rv64_fmv_x_d(dst, RV64_FT0)
                                                : rv64_fmv_x_w(dst, RV64_FT0));
            } else {
                ok = rv_load_gp(g, aid, dst) && rv_emit_abi_scalar_ext(b, dst, dst, A);
            }
            if (ok && need_stage) {
                uint32_t slot = r - RV64_A0;
                ok = zeus_rv64_emit(b, rv64_sd(RV64_T0, RV64_SP, (int32_t)(slot * 8u)));
                gp_stage_mask |= (1u << slot);
            }
        } else if (L->kind == RV64_ARG_FP) {
            uint32_t fr = L->reg[0];
            uint32_t dst = need_stage ? RV64_FT0 : fr;
            ok = rv_load_fp(g, aid, dst);
            if (ok && need_stage) {
                uint32_t slot = fr - RV64_FA0;
                ok = zeus_rv64_emit(b, rv64_fsd(RV64_FT0, RV64_SP, (int32_t)(64u + slot * 8u)));
                fp_stage_mask |= (1u << slot);
            }
        } else if (L->kind == RV64_ARG_FP_STRUCT) {
            ok = rv_load_gp(g, aid, RV64_T1);
            for (uint32_t k = 0u; k < A->rv_fp_cnt && ok; k++) {
                uint32_t fr = L->reg[k];
                uint32_t dst = need_stage ? RV64_FT0 : fr;
                ok = zeus_rv64_emit_fload_off(b, dst, RV64_T1, (int64_t)A->rv_fp_off[k],
                                             A->rv_fp_sz[k] == 8u, RV64_T2);
                if (ok && need_stage) {
                    uint32_t slot = fr - RV64_FA0;
                    ok = zeus_rv64_emit(b, rv64_fsd(RV64_FT0, RV64_SP, (int32_t)(64u + slot * 8u)));
                    fp_stage_mask |= (1u << slot);
                }
            }
            if (ok && A->rv_int_cnt > 0u) {
                uint32_t r = L->int_reg;
                uint32_t dst = need_stage ? RV64_T0 : r;
                bool sgn = (A->rv_int_sz == 4u) ? true : A->rv_int_signed;
                ok = zeus_rv64_emit_load_off(b, dst, RV64_T1, (int64_t)A->rv_int_off,
                                            A->rv_int_sz, sgn, RV64_T2);
                if (ok && need_stage) {
                    uint32_t slot = r - RV64_A0;
                    ok = zeus_rv64_emit(b, rv64_sd(RV64_T0, RV64_SP, (int32_t)(slot * 8u)));
                    gp_stage_mask |= (1u << slot);
                }
            }
        } else if (L->kind == RV64_ARG_GP_STRUCT || L->kind == RV64_ARG_GP_SPLIT) {
            uint32_t r0 = L->reg[0];
            uint32_t d0 = need_stage ? RV64_T0 : r0;
            ok = rv_load_gp(g, aid, RV64_T1);
            if (ok) {
                if (L->size >= 8u) {
                    ok = zeus_rv64_emit(b, rv64_ld(d0, RV64_T1, 0));
                } else {
                    /* Safe sub-8-byte load (avoid OOB read past end of small struct!) */
                    ok = zeus_rv64_emit(b, rv64_addi(d0, RV64_ZERO, 0));
                    for (uint32_t bi = L->size; bi-- > 0u && ok;) {
                        ok = zeus_rv64_emit(b, rv64_slli(d0, d0, 8u)) &&
                             zeus_rv64_emit(b, rv64_lbu(RV64_T2, RV64_T1, (int32_t)bi)) &&
                             zeus_rv64_emit(b, rv64_or(d0, d0, RV64_T2));
                    }
                }
            }
            if (ok && need_stage) {
                uint32_t slot = r0 - RV64_A0;
                ok = zeus_rv64_emit(b, rv64_sd(RV64_T0, RV64_SP, (int32_t)(slot * 8u)));
                gp_stage_mask |= (1u << slot);
            }
            if (ok && L->kind == RV64_ARG_GP_STRUCT && L->size > 8u) {
                uint32_t r1 = L->reg[1];
                uint32_t d1 = need_stage ? RV64_T0 : r1;
                uint32_t hi_bytes = L->size - 8u;
                if (hi_bytes >= 8u) {
                    ok = zeus_rv64_emit(b, rv64_ld(d1, RV64_T1, 8));
                } else {
                    ok = zeus_rv64_emit(b, rv64_addi(d1, RV64_ZERO, 0));
                    for (uint32_t bi = hi_bytes; bi-- > 0u && ok;) {
                        ok = zeus_rv64_emit(b, rv64_slli(d1, d1, 8u)) &&
                             zeus_rv64_emit(b, rv64_lbu(RV64_T2, RV64_T1, (int32_t)(8u + bi))) &&
                             zeus_rv64_emit(b, rv64_or(d1, d1, RV64_T2));
                    }
                }
                if (ok && need_stage) {
                    uint32_t slot = r1 - RV64_A0;
                    ok = zeus_rv64_emit(b, rv64_sd(RV64_T0, RV64_SP, (int32_t)(slot * 8u)));
                    gp_stage_mask |= (1u << slot);
                }
            }
        } else if (L->kind == RV64_ARG_INDIRECT_GP) {
            uint32_t r = L->reg[0];
            uint32_t dst = need_stage ? RV64_T0 : r;
            int64_t copy_rel = -(int64_t)g->arg_copy_off + (int64_t)L->copy_off;
            if (L->copy_align > 16u) {
                ok = zeus_rv64_emit_add_imm(b, dst, RV64_S0,
                                           copy_rel + (int64_t)(L->copy_align - 1u), RV64_T2) &&
                     zeus_rv64_emit_li(b, RV64_T2, ~(uint64_t)(L->copy_align - 1u)) &&
                     zeus_rv64_emit(b, rv64_and(dst, dst, RV64_T2));
            } else {
                ok = zeus_rv64_emit_add_imm(b, dst, RV64_S0, copy_rel, RV64_T2);
            }
            if (ok && need_stage) {
                uint32_t slot = r - RV64_A0;
                ok = zeus_rv64_emit(b, rv64_sd(RV64_T0, RV64_SP, (int32_t)(slot * 8u)));
                gp_stage_mask |= (1u << slot);
            }
        }
    }

    /* Hidden sret pointer in a0 */
    if (ok && has_sret) {
        if (need_stage) {
            ok = rv_load_gp(g, ins->call_ret_ptr, RV64_T0) &&
                 zeus_rv64_emit(b, rv64_sd(RV64_T0, RV64_SP, 0));
            gp_stage_mask |= 1u;
        } else {
            ok = rv_load_gp(g, ins->call_ret_ptr, RV64_A0);
        }
    }

    if (ok && need_stage) {
        for (uint32_t s = 0u; s < 8u && ok; s++) {
            if ((gp_stage_mask & (1u << s)) != 0u) {
                ok = zeus_rv64_emit(b, rv64_ld(RV64_A0 + s, RV64_SP, (int32_t)(s * 8u)));
            }
            if ((fp_stage_mask & (1u << s)) != 0u) {
                ok = zeus_rv64_emit(b, rv64_fld(RV64_FA0 + s, RV64_SP, (int32_t)(64u + s * 8u)));
            }
        }
        ok = ok && zeus_rv64_emit(b, rv64_addi(RV64_SP, RV64_SP, 128));
    }

    /* Emit direct or indirect call */
    if (ok) {
        if (ins->sym.ptr != NULL) {
            ok = rv_emit_call_sym(g, ins->sym);
        } else {
            ok = zeus_rv64_emit_load_off(b, RV64_T0, RV64_S0, -(int64_t)g->scratch_off,
                                        8u, false, RV64_T2) &&
                 zeus_rv64_emit(b, rv64_jalr(RV64_RA, RV64_T0, 0));
        }
    }

    /* Receive return value */
    if (ok) {
        if (ci->ret_abi.kind == ABI_SCALAR) {
            if (ins->type != IR_VOID) {
                if (zeus_ir_type_is_float((ZeusIrType)ins->type)) {
                    ok = rv_store_fp(g, ins->id, RV64_FA0);
                } else {
                    ok = rv_store_gp(g, ins->id, RV64_A0);
                }
            }
        } else if (ci->ret_abi.kind == ABI_STRUCT_HFA && ins->call_ret_ptr != ZEUS_IR_NONE) {
            ok = rv_load_gp(g, ins->call_ret_ptr, RV64_T1);
            for (uint32_t k = 0u; k < ci->ret_abi.rv_fp_cnt && ok; k++) {
                ok = zeus_rv64_emit_fstore_off(b, RV64_FA0 + k, RV64_T1,
                                              (int64_t)ci->ret_abi.rv_fp_off[k],
                                              ci->ret_abi.rv_fp_sz[k] == 8u, RV64_T2);
            }
            if (ok && ci->ret_abi.rv_int_cnt > 0u) {
                ok = zeus_rv64_emit_store_off(b, RV64_A0, RV64_T1, (int64_t)ci->ret_abi.rv_int_off,
                                             ci->ret_abi.rv_int_sz, RV64_T2);
            }
        } else if (ci->ret_abi.kind == ABI_STRUCT_REGS && ins->call_ret_ptr != ZEUS_IR_NONE) {
            uint32_t rsz = ci->ret_abi.size;
            ok = rv_load_gp(g, ins->call_ret_ptr, RV64_T1);
            if (ok && rsz >= 8u) {
                ok = zeus_rv64_emit(b, rv64_sd(RV64_A0, RV64_T1, 0));
            } else if (ok && rsz > 0u) {
                ok = zeus_rv64_emit(b, rv64_mv(RV64_T0, RV64_A0));
                for (uint32_t bi = 0u; bi < rsz && ok; bi++) {
                    ok = zeus_rv64_emit(b, rv64_sb(RV64_T0, RV64_T1, (int32_t)bi));
                    if (ok && bi + 1u < rsz) {
                        ok = zeus_rv64_emit(b, rv64_srli(RV64_T0, RV64_T0, 8u));
                    }
                }
            }
            if (ok && rsz > 8u) {
                uint32_t hi = rsz - 8u;
                if (hi >= 8u) {
                    ok = zeus_rv64_emit(b, rv64_sd(RV64_A1, RV64_T1, 8));
                } else {
                    ok = zeus_rv64_emit(b, rv64_mv(RV64_T0, RV64_A1));
                    for (uint32_t bi = 0u; bi < hi && ok; bi++) {
                        ok = zeus_rv64_emit(b, rv64_sb(RV64_T0, RV64_T1, (int32_t)(8u + bi)));
                        if (ok && bi + 1u < hi) {
                            ok = zeus_rv64_emit(b, rv64_srli(RV64_T0, RV64_T0, 8u));
                        }
                    }
                }
            }
        }
    }

    if (locs != stack_locs) { free(locs); }
    return ok;
}

/* =========================================================================
 * Atomics (RV64A LR/SC/AMO* + Sub-Word 8/16-bit CAS/RMW Loops)
 * ========================================================================= */

static bool rv_emit_atomic_subword_rmw(ZeusBuf *b, uint32_t dst, uint32_t ptr, uint32_t val,
                                       uint32_t bytes, ZeusIrAtomicRmwOp rmw_op) {
    /* Align ptr to 4 bytes, compute bit shift (0/8/16/24) and mask (0xff / 0xffff).
     * Uses t0, t1, t2 and saves a0, a1, a2 on stack? Wait: let's save s1, s2, s3, s4 (32B) on SP
     * so ptr/val/dst can be ANY register (even a0..a7) with zero collisions! */
    uint32_t mask_imm = (bytes == 1u) ? 0xffu : 0xffffu;
    if (!zeus_rv64_emit(b, rv64_addi(RV64_SP, RV64_SP, -48)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S1, RV64_SP, 0)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S2, RV64_SP, 8)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S3, RV64_SP, 16)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S4, RV64_SP, 24)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S5, RV64_SP, 32)) ||
        !zeus_rv64_emit(b, rv64_mv(RV64_T0, ptr)) ||
        !zeus_rv64_emit(b, rv64_mv(RV64_T1, val)) ||
        !zeus_rv64_emit(b, rv64_andi(RV64_S1, RV64_T0, -4)) ||   /* s1 = aligned word ptr */
        !zeus_rv64_emit(b, rv64_andi(RV64_S2, RV64_T0, 3)) ||    /* s2 = byte lane */
        !zeus_rv64_emit(b, rv64_slli(RV64_S2, RV64_S2, 3u)) ||   /* s2 = bit shift */
        !zeus_rv64_emit_li(b, RV64_S3, mask_imm) ||              /* s3 = lane mask (unshifted) */
        !zeus_rv64_emit(b, rv64_and(RV64_S4, RV64_T1, RV64_S3)) || /* s4 = masked val */
        !zeus_rv64_emit(b, rv64_sllw(RV64_S5, RV64_S3, RV64_S2)) || /* s5 = shifted mask */
        !zeus_rv64_emit(b, rv64_not(RV64_S5, RV64_S5))) {        /* s5 = ~shifted_mask */
        return false;
    }
    size_t loop_pc = b->len;
    if (!zeus_rv64_emit(b, rv64_lr(false, true, true, RV64_T0, RV64_S1)) ||
        !zeus_rv64_emit(b, rv64_srlw(RV64_T1, RV64_T0, RV64_S2)) ||
        !zeus_rv64_emit(b, rv64_and(RV64_T1, RV64_T1, RV64_S3))) { /* t1 = old lane */
        return false;
    }
    bool op_ok = true;
    switch (rmw_op) {
        case IR_RMW_XCHG: op_ok = zeus_rv64_emit(b, rv64_mv(RV64_T2, RV64_S4)); break;
        case IR_RMW_ADD:  op_ok = zeus_rv64_emit(b, rv64_addw(RV64_T2, RV64_T1, RV64_S4)); break;
        case IR_RMW_SUB:  op_ok = zeus_rv64_emit(b, rv64_subw(RV64_T2, RV64_T1, RV64_S4)); break;
        case IR_RMW_AND:  op_ok = zeus_rv64_emit(b, rv64_and(RV64_T2, RV64_T1, RV64_S4)); break;
        case IR_RMW_OR:   op_ok = zeus_rv64_emit(b, rv64_or(RV64_T2, RV64_T1, RV64_S4)); break;
        case IR_RMW_XOR:  op_ok = zeus_rv64_emit(b, rv64_xor(RV64_T2, RV64_T1, RV64_S4)); break;
    }
    if (!op_ok ||
        !zeus_rv64_emit(b, rv64_and(RV64_T2, RV64_T2, RV64_S3)) ||
        !zeus_rv64_emit(b, rv64_sllw(RV64_T2, RV64_T2, RV64_S2)) ||
        !zeus_rv64_emit(b, rv64_and(RV64_T0, RV64_T0, RV64_S5)) ||
        !zeus_rv64_emit(b, rv64_or(RV64_T0, RV64_T0, RV64_T2)) ||
        !zeus_rv64_emit(b, rv64_sc(false, true, true, RV64_T2, RV64_T0, RV64_S1)) ||
        !zeus_rv64_emit(b, rv64_bne(RV64_T2, RV64_ZERO, (int32_t)((int64_t)loop_pc - (int64_t)b->len))) ||
        !zeus_rv64_emit(b, rv64_ld(RV64_S1, RV64_SP, 0)) ||
        !zeus_rv64_emit(b, rv64_ld(RV64_S2, RV64_SP, 8)) ||
        !zeus_rv64_emit(b, rv64_ld(RV64_S3, RV64_SP, 16)) ||
        !zeus_rv64_emit(b, rv64_ld(RV64_S4, RV64_SP, 24)) ||
        !zeus_rv64_emit(b, rv64_ld(RV64_S5, RV64_SP, 32)) ||
        !zeus_rv64_emit(b, rv64_addi(RV64_SP, RV64_SP, 48))) {
        return false;
    }
    return (dst == RV64_T1) ? true : zeus_rv64_emit(b, rv64_mv(dst, RV64_T1));
}

static bool rv_emit_atomic_cas(ZeusBuf *b, uint32_t dst_old, uint32_t ptr, uint32_t exp_val,
                               uint32_t desired, uint32_t bytes) {
    /* IR_CAS: atomically compare *ptr == exp_val; if equal store desired; ALWAYS return old *ptr!
     * Save s1..s5 on stack so ptr/exp_val/desired/dst_old never collide. */
    if (!zeus_rv64_emit(b, rv64_addi(RV64_SP, RV64_SP, -48)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S1, RV64_SP, 0)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S2, RV64_SP, 8)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S3, RV64_SP, 16)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S4, RV64_SP, 24)) ||
        !zeus_rv64_emit(b, rv64_sd(RV64_S5, RV64_SP, 32)) ||
        !zeus_rv64_emit(b, rv64_mv(RV64_T0, ptr)) ||
        !zeus_rv64_emit(b, rv64_mv(RV64_T1, exp_val)) ||
        !zeus_rv64_emit(b, rv64_mv(RV64_T2, desired)) ||
        !zeus_rv64_emit(b, rv64_mv(RV64_S1, RV64_T0)) ||
        !zeus_rv64_emit(b, rv64_mv(RV64_S4, RV64_T1)) ||
        !zeus_rv64_emit(b, rv64_mv(RV64_S3, RV64_T2))) {
        return false;
    }

    if (bytes == 4u || bytes == 8u) {
        bool is64 = (bytes == 8u);
        if (!is64) {
            if (!zeus_rv64_emit(b, rv64_sextw(RV64_S4, RV64_S4)) ||
                !zeus_rv64_emit(b, rv64_sextw(RV64_S3, RV64_S3))) {
                return false;
            }
        }
        size_t loop_pc = b->len;
        if (!zeus_rv64_emit(b, rv64_lr(is64, true, true, RV64_T0, RV64_S1))) { return false; }
        size_t br_done = b->len;
        if (!zeus_rv64_emit(b, rv64_bne(RV64_T0, RV64_S4, 0)) ||
            !zeus_rv64_emit(b, rv64_sc(is64, true, true, RV64_T1, RV64_S3, RV64_S1)) ||
            !zeus_rv64_emit(b, rv64_bne(RV64_T1, RV64_ZERO, (int32_t)((int64_t)loop_pc - (int64_t)b->len)))) {
            return false;
        }
        size_t done_pc = b->len;
        if (!zeus_rv64_patch_branch(b, br_done, (int64_t)done_pc - (int64_t)br_done)) { return false; }
        /* Result old value is in T0; move to T1 for unified epilogue */
        if (!zeus_rv64_emit(b, rv64_mv(RV64_T1, RV64_T0))) { return false; }
    } else {
        /* 1-byte or 2-byte CAS via 32-bit aligned LR.W / SC.W */
        uint32_t mask_imm = (bytes == 1u) ? 0xffu : 0xffffu;
        if (!zeus_rv64_emit_li(b, RV64_S5, mask_imm) ||
            !zeus_rv64_emit(b, rv64_and(RV64_S4, RV64_S4, RV64_S5)) ||
            !zeus_rv64_emit(b, rv64_and(RV64_S3, RV64_S3, RV64_S5))) {
            return false;
        }
        size_t loop_pc = b->len;
        if (!zeus_rv64_emit(b, rv64_andi(RV64_T2, RV64_S1, -4)) ||
            !zeus_rv64_emit(b, rv64_lr(false, true, true, RV64_T0, RV64_T2)) ||
            !zeus_rv64_emit(b, rv64_andi(RV64_T1, RV64_S1, 3)) ||
            !zeus_rv64_emit(b, rv64_slli(RV64_T1, RV64_T1, 3u)) || /* T1 = shift */
            !zeus_rv64_emit(b, rv64_srlw(RV64_S2, RV64_T0, RV64_T1)) ||
            !zeus_rv64_emit(b, rv64_and(RV64_S2, RV64_S2, RV64_S5))) { /* S2 = old lane */
            return false;
        }
        size_t br_done = b->len;
        if (!zeus_rv64_emit(b, rv64_bne(RV64_S2, RV64_S4, 0)) ||
            !zeus_rv64_emit(b, rv64_sllw(RV64_T2, RV64_S5, RV64_T1)) ||
            !zeus_rv64_emit(b, rv64_not(RV64_T2, RV64_T2)) ||
            !zeus_rv64_emit(b, rv64_and(RV64_T0, RV64_T0, RV64_T2)) ||
            !zeus_rv64_emit(b, rv64_sllw(RV64_T2, RV64_S3, RV64_T1)) ||
            !zeus_rv64_emit(b, rv64_or(RV64_T0, RV64_T0, RV64_T2)) ||
            !zeus_rv64_emit(b, rv64_andi(RV64_T2, RV64_S1, -4)) ||
            !zeus_rv64_emit(b, rv64_sc(false, true, true, RV64_T1, RV64_T0, RV64_T2)) ||
            !zeus_rv64_emit(b, rv64_bne(RV64_T1, RV64_ZERO, (int32_t)((int64_t)loop_pc - (int64_t)b->len)))) {
            return false;
        }
        size_t done_pc = b->len;
        if (!zeus_rv64_patch_branch(b, br_done, (int64_t)done_pc - (int64_t)br_done)) { return false; }
        if (!zeus_rv64_emit(b, rv64_mv(RV64_T1, RV64_S2))) { return false; }
    }

    if (!zeus_rv64_emit(b, rv64_ld(RV64_S1, RV64_SP, 0)) ||
        !zeus_rv64_emit(b, rv64_ld(RV64_S2, RV64_SP, 8)) ||
        !zeus_rv64_emit(b, rv64_ld(RV64_S3, RV64_SP, 16)) ||
        !zeus_rv64_emit(b, rv64_ld(RV64_S4, RV64_SP, 24)) ||
        !zeus_rv64_emit(b, rv64_ld(RV64_S5, RV64_SP, 32)) ||
        !zeus_rv64_emit(b, rv64_addi(RV64_SP, RV64_SP, 48))) {
        return false;
    }
    return (dst_old == RV64_T1) ? true : zeus_rv64_emit(b, rv64_mv(dst_old, RV64_T1));
}

/* =========================================================================
 * Switch Emission (Dense PC-Relative Jump Table or PHI-Aware Linear Dispatch)
 * ========================================================================= */

static bool rv_emit_switch(Rv64FnGen *g, uint32_t cur_bb, const ZeusIrInst *ins) {
    ZeusBuf *b = &g->obj->text;
    uint32_t def_bb = ins->b;
    uint32_t span = ins->arg_count;
    uint64_t base = ins->imm_u64;

    if (span == 0u) {
        if (!rv_emit_phi_moves(g, cur_bb, def_bb)) { return false; }
        return rv_emit_jmp(g, def_bb);
    }

    /* Check if any switch successor has PHIs */
    bool any_phi = false;
    for (uint32_t cur = g->fn->blocks[def_bb].first_inst; cur != ZEUS_IR_NONE;
         cur = g->fn->insts[cur].next_inst) {
        if (g->fn->insts[cur].op == IR_PHI) { any_phi = true; break; }
    }
    for (uint32_t k = 0u; k < span && !any_phi; k++) {
        uint32_t tbb = g->fn->arg_pool[ins->arg_start + k];
        for (uint32_t cur = g->fn->blocks[tbb].first_inst; cur != ZEUS_IR_NONE;
             cur = g->fn->insts[cur].next_inst) {
            if (g->fn->insts[cur].op == IR_PHI) { any_phi = true; break; }
        }
    }

    if (!rv_load_gp(g, ins->a, RV64_T0)) { return false; }
    ZeusIrType vty = (ZeusIrType)g->fn->insts[ins->a].type;
    bool is64 = (vty == IR_I64);
    if (!is64) {
        if (vty == IR_I8 || vty == IR_I16) {
            if (!rv_emit_extend(b, RV64_T0, RV64_T0, vty, false)) { return false; }
        }
        /* Compute 32-bit unsigned (val - (uint32_t)base), zero-extended to 64 bits */
        if ((uint32_t)base != 0u) {
            if (!zeus_rv64_emit_li(b, RV64_T1, (uint64_t)(uint32_t)base) ||
                !zeus_rv64_emit(b, rv64_subw(RV64_T0, RV64_T0, RV64_T1))) {
                return false;
            }
        }
        if (!zeus_rv64_emit(b, rv64_slli(RV64_T0, RV64_T0, 32u)) ||
            !zeus_rv64_emit(b, rv64_srli(RV64_T0, RV64_T0, 32u))) {
            return false;
        }
    } else if (base != 0u) {
        if (!zeus_rv64_emit_li(b, RV64_T1, base) ||
            !zeus_rv64_emit(b, rv64_sub(RV64_T0, RV64_T0, RV64_T1))) {
            return false;
        }
    }

    /* Dense O(1) PC-relative jump table when no PHIs */
    if (!any_phi) {
        bool ok = zeus_rv64_emit_li(b, RV64_T1, (uint64_t)span) &&
                  rv_emit_cond_br(g, RV64_BR_GEU, RV64_T0, RV64_T1, def_bb);
        /* auipc t1, 0  (pc = jtab_base - 28)
         * addi  t1, t1, 28
         * slli  t0, t0, 2
         * add   t2, t1, t0
         * lw    t0, 0(t2)
         * add   t0, t1, t0
         * jr    t0
         * <int32_t rel_off[span]>  (relative to jtab_base) */
        /* Ensure 4-byte alignment before auipc+jtab so int32_t entries stay naturally aligned */
        if ((b->len & 2u) != 0u) {
            ok = ok && zeus_rv64_emit16(b, rv64_c_nop());
        }
        size_t auipc_pc = b->len;
        ok = ok && zeus_rv64_emit(b, rv64_auipc(RV64_T1, 0u)) &&
             zeus_rv64_emit(b, rv64_addi(RV64_T1, RV64_T1, 28)) &&
             zeus_rv64_emit(b, rv64_slli(RV64_T0, RV64_T0, 2u)) &&
             zeus_rv64_emit(b, rv64_add(RV64_T2, RV64_T1, RV64_T0)) &&
             zeus_rv64_emit(b, rv64_lw(RV64_T0, RV64_T2, 0)) &&
             zeus_rv64_emit(b, rv64_add(RV64_T0, RV64_T1, RV64_T0)) &&
             zeus_rv64_emit(b, rv64_jr(RV64_T0));
        size_t jtab_base = b->len;
        if (!ok) { return false; }
        ZEUS_ASSERT(jtab_base - auipc_pc == 28u);
        for (uint32_t idx = 0u; idx < span && ok; idx++) {
            uint32_t tbb = g->fn->arg_pool[ins->arg_start + idx];
            size_t eoff = b->len;
            ok = zeus_buf_push_le32(b, 0u) &&
                 rv_add_fix(g, eoff, jtab_base, tbb, RV64_FIX_JTAB32);
        }
        return ok;
    }

    /* PHI-aware linear dispatch */
    bool ok = true;
    for (uint32_t k = 0u; k < span && ok; k++) {
        uint32_t tbb = g->fn->arg_pool[ins->arg_start + k];
        if (tbb == def_bb) { continue; }
        ok = zeus_rv64_emit_li(b, RV64_T1, (uint64_t)k);
        if (g->use_long_br) {
            ok = ok && zeus_rv64_emit(b, rv64_beq(RV64_T0, RV64_T1, 8));
            size_t j_skip = b->len;
            ok = ok && zeus_rv64_emit(b, rv64_jal(RV64_ZERO, 0)) &&
                 rv_emit_phi_moves(g, cur_bb, tbb) &&
                 rv_emit_jmp(g, tbb);
            if (ok) {
                int64_t sd = (int64_t)b->len - (int64_t)j_skip;
                if (!zeus_rv64_patch_jal(b, j_skip, sd)) {
                    if (g->diags != NULL) {
                        ZeusSourceLoc loc = {NULL, g->fn->src_line, 1u, 0u, 0u};
                        zeus_diag_emitf(g->diags, ZEUS_DIAG_ERROR, loc,
                                       "rv64_codegen: switch case PHI dispatch out of +-1MiB range in '%s'",
                                       g->fn->name.ptr);
                    }
                    ok = false;
                }
            }
        } else {
            size_t skip = b->len;
            ok = ok && zeus_rv64_emit(b, rv64_bne(RV64_T0, RV64_T1, 0)) &&
                 rv_emit_phi_moves(g, cur_bb, tbb) &&
                 rv_emit_jmp(g, tbb);
            if (ok) {
                int64_t sd = (int64_t)b->len - (int64_t)skip;
                if (sd > 4094 || !zeus_rv64_patch_branch(b, skip, sd)) {
                    g->short_br_overflow = true;
                    ok = false;
                }
            }
        }
    }
    if (ok) {
        ok = rv_emit_phi_moves(g, cur_bb, def_bb) && rv_emit_jmp(g, def_bb);
    }
    return ok;
}

/* =========================================================================
 * Prologue & Epilogue
 * ========================================================================= */

static bool rv_emit_epilogue(Rv64FnGen *g) {
    if (g->is_frameless) {
        return rv_emit(g, rv64_ret());
    }
    for (uint32_t i = 0u; i < g->saved_gp_cnt; i++) {
        int64_t off = -(int64_t)(g->save_area_top + (int32_t)(i * 8u));
        if (!rv_emit_load_off(g, g->saved_gp[i], RV64_S0, off, 8u, false, RV64_T2)) {
            return false;
        }
    }
    int32_t fp_top = g->save_area_top + (int32_t)(g->saved_gp_cnt * 8u);
    for (uint32_t i = 0u; i < g->saved_fp_cnt; i++) {
        int64_t off = -(int64_t)(fp_top + (int32_t)(i * 8u));
        if (!rv_emit_fload_off(g, g->saved_fp[i], RV64_S0, off, true, RV64_T2)) {
            return false;
        }
    }
    /* Restore ra, s0, and sp = old_s0 + va_area (works even after IR_DYN_ALLOCA!) */
    return rv_emit(g, rv64_mv(RV64_T0, RV64_S0)) &&
           rv_emit(g, rv64_ld(RV64_RA, RV64_T0, -8)) &&
           rv_emit(g, rv64_ld(RV64_S0, RV64_T0, -16)) &&
           rv_emit_add_imm(g, RV64_SP, RV64_T0, (int64_t)g->va_area, RV64_T2) &&
           rv_emit(g, rv64_ret());
}

/* =========================================================================
 * RV64 -O1/-O2 Backend ISel Helpers (Canonical i32, Addr Folding, Fusions)
 * ========================================================================= */

static bool rv_val_is_canon_i32(const ZeusIrFunc *fn, uint32_t id) {
    id = rv_alias_val(fn, id);
    if (id >= fn->inst_count) { return false; }
    const ZeusIrInst *ins = &fn->insts[id];
    if (ins->type != IR_I32) { return false; }
    switch ((ZeusIrOp)ins->op) {
        case IR_LOAD:
        case IR_ADD:
        case IR_SUB:
        case IR_MUL:
        case IR_SDIV:
        case IR_UDIV:
        case IR_SREM:
        case IR_UREM:
        case IR_SHL:
        case IR_LSHR:
        case IR_ASHR:
        case IR_ROTR:
        case IR_NEG:
        case IR_AND:
        case IR_OR:
        case IR_XOR:
        case IR_NOT:
        case IR_CONST_I:
        case IR_ICMP:
        case IR_FCMP:
        case IR_SEXT:
        case IR_ZEXT:
        case IR_TRUNC:
        case IR_FPTOSI:
        case IR_ARG:
        case IR_CALL:
        case IR_BSWAP:
        case IR_CLZ:
        case IR_CTZ:
        case IR_POPCNT:
        case IR_ATOMIC_LOAD:
        case IR_ATOMIC_RMW:
        case IR_CAS:
            return true;
        default:
            return false;
    }
}

/* Match [base + imm12] or [s0 - alloca_off + imm12] for IR_LOAD / IR_STORE */
static bool rv_match_mem_addr(const Rv64FnGen *g, uint32_t mem_id, uint32_t ptr_id,
                              uint32_t *out_base_id, int32_t *out_off,
                              bool *out_is_s0_alloca, uint32_t out_fused[2],
                              uint32_t *out_fcnt) {
    const ZeusIrFunc *fn = g->fn;
    uint32_t n = fn->inst_count;
    *out_base_id = ptr_id;
    *out_off = 0;
    *out_is_s0_alloca = false;
    *out_fcnt = 0u;
    if (g->opt_level == ZEUS_OPT_O0 || ptr_id >= n) { return false; }

    /* Case 1: Direct IR_ALLOCA with natural <=16B alignment fitting signed 12-bit offset below s0 */
    uint32_t ap = rv_alias_val(fn, ptr_id);
    if (!g->is_frameless && ap < n && fn->insts[ap].op == IR_ALLOCA && fn->insts[ap].a <= 16u) {
        int64_t off = -(int64_t)g->alloca_off[ap];
        if (off >= -2048 && off <= 2047) {
            *out_base_id = ap;
            *out_off = (int32_t)off;
            *out_is_s0_alloca = true;
            return true;
        }
        return false;
    }

    /* Case 2: Adjacent single-use INTTOPTR?(ADD(base, const12)) */
    uint32_t fcnt = 0u;
    uint32_t add_id = ptr_id;
    uint32_t outer_id = ptr_id;
    if (fn->insts[add_id].op == IR_INTTOPTR && fn->insts[add_id].type == IR_PTR) {
        if (g->use_cnt[add_id] != 1u || fn->insts[add_id].next_inst != mem_id) {
            return false;
        }
        out_fused[fcnt++] = add_id;
        add_id = fn->insts[add_id].a;
        outer_id = add_id;
    }
    if (add_id >= n || fn->insts[add_id].op != IR_ADD || fn->insts[add_id].type != IR_I64 ||
        g->use_cnt[add_id] != 1u) {
        return false;
    }
    /* Ensure add_id directly precedes its consumer (either INTTOPTR or mem_id) */
    uint32_t expected_next = (fcnt > 0u) ? out_fused[0] : mem_id;
    if (fn->insts[add_id].next_inst != expected_next) {
        return false;
    }
    const ZeusIrInst *ai = &fn->insts[add_id];
    uint32_t base_op = ZEUS_IR_NONE;
    int64_t disp = 0;
    uint32_t b_al = rv_alias_val(fn, ai->b);
    uint32_t a_al = rv_alias_val(fn, ai->a);
    if (b_al < n && fn->insts[b_al].op == IR_CONST_I) {
        base_op = ai->a;
        disp = (int64_t)fn->insts[b_al].imm_u64;
    } else if (a_al < n && fn->insts[a_al].op == IR_CONST_I) {
        base_op = ai->b;
        disp = (int64_t)fn->insts[a_al].imm_u64;
    } else {
        return false;
    }
    (void)outer_id;

    /* Check if base_op is PTRTOINT(IR_ALLOCA) or IR_ALLOCA */
    uint32_t base_inner = base_op;
    if (base_inner < n && fn->insts[base_inner].op == IR_PTRTOINT &&
        fn->insts[base_inner].a < n && fn->insts[fn->insts[base_inner].a].op == IR_ALLOCA) {
        base_inner = fn->insts[base_inner].a;
    }
    if (!g->is_frameless && base_inner < n && fn->insts[base_inner].op == IR_ALLOCA &&
        fn->insts[base_inner].a <= 16u) {
        int64_t total_off = -(int64_t)g->alloca_off[base_inner] + disp;
        if (total_off >= -2048 && total_off <= 2047) {
            out_fused[fcnt++] = add_id;
            *out_base_id = base_inner;
            *out_off = (int32_t)total_off;
            *out_is_s0_alloca = true;
            *out_fcnt = fcnt;
            return true;
        }
        return false;
    }
    if (disp >= -2048 && disp <= 2047 && base_op < n &&
        fn->insts[rv_alias_val(fn, base_op)].op != IR_CONST_I &&
        fn->insts[rv_alias_val(fn, base_op)].op != IR_ALLOCA) {
        out_fused[fcnt++] = add_id;
        *out_base_id = base_op;
        *out_off = (int32_t)disp;
        *out_is_s0_alloca = false;
        *out_fcnt = fcnt;
        return true;
    }
    return false;
}

/* =========================================================================
 * Single Function Codegen
 * ========================================================================= */

typedef struct Rv64FrameSpan {
    uint64_t lo;
    uint64_t hi;
    const char *name;
} Rv64FrameSpan;

static bool rv64_frame_ver_err(ZeusDiagList *diags, const ZeusIrFunc *fn, const char *fmt, ...)
    ZEUS_PRINTF_LIKE(3, 4);

static bool rv64_frame_ver_err(ZeusDiagList *diags, const ZeusIrFunc *fn, const char *fmt, ...) {
    if (diags != NULL) {
        char buf[384];
        va_list ap;
        va_start(ap, fmt);
        (void)vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
        ZeusSourceLoc loc = {fn->name.ptr != NULL ? fn->name.ptr : "<rv64>", fn->src_line, 1u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "rv64 frame verify error in '%s': %s",
                       fn->name.ptr != NULL ? fn->name.ptr : "<anon>", buf);
    }
    return false;
}

static bool rv64_frame_verify(const Rv64FnGen *g, const ZeusIrFunc *fn,
                              uint32_t total_frame, uint32_t max_copy_sz,
                              ZeusDiagList *diags) {
    if ((total_frame & 15u) != 0u || (g->frame_below_s0 & 15u) != 0u ||
        (g->out_arg_size & 15u) != 0u ||
        (uint64_t)total_frame != (uint64_t)g->va_area + (uint64_t)g->frame_below_s0) {
        return rv64_frame_ver_err(diags, fn,
                                  "misaligned frame (total=%u below_s0=%u va=%u out=%u)",
                                  total_frame, g->frame_below_s0, g->va_area, g->out_arg_size);
    }
    uint64_t below = (uint64_t)g->frame_below_s0;
    Rv64FrameSpan fixed[7];
    uint32_t fcnt = 0u;
    fixed[fcnt].lo = 0u; fixed[fcnt].hi = 16u; fixed[fcnt].name = "ra_s0"; fcnt++;
    uint64_t save_bytes = ((uint64_t)g->saved_gp_cnt + (uint64_t)g->saved_fp_cnt) * 8u;
    if (save_bytes > 0u) {
        fixed[fcnt].lo = 16u; fixed[fcnt].hi = 16u + save_bytes; fixed[fcnt].name = "saved"; fcnt++;
    }
    if (g->has_sret) {
        if (g->sret_off < 8) {
            return rv64_frame_ver_err(diags, fn, "invalid sret_off=%d", g->sret_off);
        }
        fixed[fcnt].lo = (uint64_t)g->sret_off - 8u;
        fixed[fcnt].hi = (uint64_t)g->sret_off;
        fixed[fcnt].name = "sret";
        fcnt++;
    }
    if (g->scratch_off < 16) {
        return rv64_frame_ver_err(diags, fn, "invalid scratch_off=%d", g->scratch_off);
    }
    fixed[fcnt].lo = (uint64_t)g->scratch_off - 16u;
    fixed[fcnt].hi = (uint64_t)g->scratch_off;
    fixed[fcnt].name = "scratch";
    fcnt++;
    if (max_copy_sz > 0u) {
        uint64_t csz = ((uint64_t)max_copy_sz + 15u) & ~(uint64_t)15u;
        if ((uint64_t)g->arg_copy_off < csz) {
            return rv64_frame_ver_err(diags, fn, "invalid arg_copy_off=%d (sz=%llu)",
                                      g->arg_copy_off, (unsigned long long)csz);
        }
        fixed[fcnt].lo = (uint64_t)g->arg_copy_off - csz;
        fixed[fcnt].hi = (uint64_t)g->arg_copy_off;
        fixed[fcnt].name = "arg_copy";
        fcnt++;
    }
    if (g->out_arg_size > 0u) {
        if ((uint64_t)g->out_arg_size > below) {
            return rv64_frame_ver_err(diags, fn, "out_arg_size=%u exceeds below_s0=%llu",
                                      g->out_arg_size, (unsigned long long)below);
        }
        fixed[fcnt].lo = below - (uint64_t)g->out_arg_size;
        fixed[fcnt].hi = below;
        fixed[fcnt].name = "out_arg";
        fcnt++;
    }
    for (uint32_t i = 0u; i < fcnt; i++) {
        if (fixed[i].hi > below) {
            return rv64_frame_ver_err(diags, fn, "region '%s' [%llu,%llu) exceeds below_s0=%llu",
                                      fixed[i].name, (unsigned long long)fixed[i].lo,
                                      (unsigned long long)fixed[i].hi, (unsigned long long)below);
        }
        for (uint32_t j = i + 1u; j < fcnt; j++) {
            if (fixed[i].lo < fixed[j].hi && fixed[j].lo < fixed[i].hi) {
                return rv64_frame_ver_err(diags, fn, "regions '%s' [%llu,%llu) and '%s' [%llu,%llu) overlap",
                                          fixed[i].name, (unsigned long long)fixed[i].lo,
                                          (unsigned long long)fixed[i].hi,
                                          fixed[j].name, (unsigned long long)fixed[j].lo,
                                          (unsigned long long)fixed[j].hi);
            }
        }
    }
    uint64_t alloca_min = UINT64_MAX;
    uint64_t alloca_max = 0u;
    uint64_t prev_al_hi = 0u;
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        const ZeusIrInst *ins = &fn->insts[i];
        if (ins->block_id == ZEUS_IR_NONE || ins->op != IR_ALLOCA || g->alloca_off[i] <= 0) {
            continue;
        }
        uint64_t sz = ins->imm_u64 > 0u ? ins->imm_u64 : 8u;
        uint64_t al = ins->a >= 8u ? (uint64_t)ins->a : 8u;
        uint64_t lo = 0u, hi = 0u;
        if (al > 16u) {
            uint64_t base = (uint64_t)g->alloca_off[i];
            if (base < sz) {
                return rv64_frame_ver_err(diags, fn, "over-aligned alloca v%u off=%llu < sz=%llu",
                                          i, (unsigned long long)base, (unsigned long long)sz);
            }
            lo = base - sz;
            hi = base + (al - 1u);
        } else {
            hi = (uint64_t)g->alloca_off[i];
            if (hi < sz) {
                return rv64_frame_ver_err(diags, fn, "alloca v%u off=%llu < sz=%llu",
                                          i, (unsigned long long)hi, (unsigned long long)sz);
            }
            lo = hi - sz;
        }
        if (hi > below) {
            return rv64_frame_ver_err(diags, fn, "alloca v%u [%llu,%llu) exceeds below_s0=%llu",
                                      i, (unsigned long long)lo, (unsigned long long)hi,
                                      (unsigned long long)below);
        }
        if (lo < prev_al_hi) {
            return rv64_frame_ver_err(diags, fn, "alloca v%u [%llu,%llu) overlaps prior alloca (hi=%llu)",
                                      i, (unsigned long long)lo, (unsigned long long)hi,
                                      (unsigned long long)prev_al_hi);
        }
        prev_al_hi = hi;
        for (uint32_t k = 0u; k < fcnt; k++) {
            if (lo < fixed[k].hi && fixed[k].lo < hi) {
                return rv64_frame_ver_err(diags, fn, "alloca v%u [%llu,%llu) overlaps '%s' [%llu,%llu)",
                                          i, (unsigned long long)lo, (unsigned long long)hi,
                                          fixed[k].name, (unsigned long long)fixed[k].lo,
                                          (unsigned long long)fixed[k].hi);
            }
        }
        if (lo < alloca_min) { alloca_min = lo; }
        if (hi > alloca_max) { alloca_max = hi; }
    }
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        if (g->val_off[i] <= 0) { continue; }
        uint64_t hi = (uint64_t)g->val_off[i];
        if (hi < 8u || hi > below) {
            return rv64_frame_ver_err(diags, fn, "spill v%u off=%llu outside below_s0=%llu",
                                      i, (unsigned long long)hi, (unsigned long long)below);
        }
        uint64_t lo = hi - 8u;
        for (uint32_t k = 0u; k < fcnt; k++) {
            if (lo < fixed[k].hi && fixed[k].lo < hi) {
                return rv64_frame_ver_err(diags, fn, "spill v%u [%llu,%llu) overlaps '%s' [%llu,%llu)",
                                          i, (unsigned long long)lo, (unsigned long long)hi,
                                          fixed[k].name, (unsigned long long)fixed[k].lo,
                                          (unsigned long long)fixed[k].hi);
            }
        }
        if (alloca_min < alloca_max && lo < alloca_max && alloca_min < hi) {
            return rv64_frame_ver_err(diags, fn, "spill v%u [%llu,%llu) overlaps alloca band [%llu,%llu)",
                                      i, (unsigned long long)lo, (unsigned long long)hi,
                                      (unsigned long long)alloca_min, (unsigned long long)alloca_max);
        }
    }
    return true;
}

static bool rv64_emit_func(const ZeusTarget *target, const ZeusIrFunc *fn,
                           ZeusOptLevel opt_level, uint16_t inline_math_mask,
                           ZeusDiagList *diags, ZeusObjImage *obj) {
    if (!fn->is_defined || fn->block_count == 0u) {
        return true;
    }

    Rv64FnGen g;
    memset(&g, 0, sizeof(g));
    g.fn = fn;
    g.target = target;
    g.opt_level = opt_level;
    g.inline_math_mask = inline_math_mask;
    g.diags = diags;
    g.obj = obj;
    g.has_sret = (fn->ret_abi.kind == ABI_STRUCT_INDIRECT);
    g.va_area = fn->is_variadic ? 64u : 0u;
    uint64_t est_units = fn->inst_count;
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        const ZeusIrInst *ins = &fn->insts[i];
        if (ins->block_id == ZEUS_IR_NONE) { continue; }
        switch ((ZeusIrOp)ins->op) {
            case IR_SWITCH:
                est_units += (uint64_t)ins->arg_count * 4u;
                break;
            case IR_CALL:
                est_units += 8u + (uint64_t)ins->arg_count * 4u;
                if (ins->call != NULL) {
                    for (uint32_t a = 0u; a < ins->arg_count; a++) {
                        if (ins->call->arg_abis[a].kind != ABI_SCALAR) {
                            est_units += (uint64_t)ins->call->arg_abis[a].size / 4u + 8u;
                        }
                    }
                    if (ins->call->ret_abi.kind != ABI_SCALAR) {
                        est_units += (uint64_t)ins->call->ret_abi.size / 4u + 8u;
                    }
                }
                break;
            case IR_CAS:
            case IR_ATOMIC_CAS16:
            case IR_ATOMIC_RMW:
            case IR_ATOMIC_LOAD16:
            case IR_ATOMIC_STORE16:
                est_units += 32u;
                break;
            case IR_BSWAP:
            case IR_CLZ:
            case IR_CTZ:
            case IR_POPCNT:
                est_units += 24u;
                break;
            case IR_SELECT:
            case IR_VA_ARG:
            case IR_DYN_ALLOCA:
                est_units += 8u;
                break;
            default:
                break;
        }
    }
    g.use_rvc = (opt_level >= ZEUS_OPT_O1);
    g.use_long_br = (opt_level == ZEUS_OPT_O0 || est_units > 64u);

    uint32_t ninst = fn->inst_count;
    uint32_t nb = fn->block_count;

    g.val_reg = (int8_t *)malloc(ninst > 0u ? ninst : 1u);
    g.val_freg = (int8_t *)malloc(ninst > 0u ? ninst : 1u);
    g.use_cnt = (uint32_t *)calloc(ninst > 0u ? ninst : 1u, sizeof(uint32_t));
    g.skip_inst = (uint8_t *)calloc(ninst > 0u ? ninst : 1u, 1u);
    g.val_off = (int32_t *)calloc(ninst > 0u ? ninst : 1u, sizeof(int32_t));
    g.alloca_off = (int32_t *)calloc(ninst > 0u ? ninst : 1u, sizeof(int32_t));
    g.bb_off = (size_t *)calloc(nb, sizeof(size_t));
    if (g.val_reg == NULL || g.val_freg == NULL || g.use_cnt == NULL || g.skip_inst == NULL ||
        g.val_off == NULL || g.alloca_off == NULL || g.bb_off == NULL) {
        free(g.val_reg); free(g.val_freg); free(g.use_cnt); free(g.skip_inst);
        free(g.val_off); free(g.alloca_off); free(g.bb_off);
        return false;
    }
    memset(g.val_reg, 0xff, ninst > 0u ? ninst : 1u);
    memset(g.val_freg, 0xff, ninst > 0u ? ninst : 1u);

    /* Compute exact SSA use counts across all reachable blocks (for -O1/-O2 fusions) */
    for (uint32_t bi = 0u; bi < nb; bi++) {
        for (uint32_t id = fn->blocks[bi].first_inst; id != ZEUS_IR_NONE; id = fn->insts[id].next_inst) {
            const ZeusIrInst *ins = &fn->insts[id];
            uint32_t ops[3] = {
                ins->a, ins->b,
                (ins->op == IR_SELECT || ins->op == IR_CAS || ins->op == IR_ATOMIC_CAS16)
                    ? ins->c : ZEUS_IR_NONE
            };
            if (ins->op == IR_JMP || ins->op == IR_ALLOCA) { ops[0] = ZEUS_IR_NONE; }
            else if (ins->op == IR_BR || ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR) {
                ops[1] = ZEUS_IR_NONE;
            }
            for (int k = 0; k < 3; k++) {
                if (ops[k] < ninst) { g.use_cnt[ops[k]]++; }
            }
            if (ins->op == IR_CALL) {
                if (ins->call_ret_ptr < ninst) { g.use_cnt[ins->call_ret_ptr]++; }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t u = fn->arg_pool[ins->arg_start + k];
                    if (u < ninst) { g.use_cnt[u]++; }
                }
            } else if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t u = fn->arg_pool[ins->arg_start + k + 1u];
                    if (u < ninst) { g.use_cnt[u]++; }
                }
            }
        }
    }

    /* 1. Register allocation (-O1/-O2 via shared linear scan; -O0 or setjmp funcs spill cleanly) */
    bool has_setjmp = false;
    for (uint32_t i = 0u; i < ninst; i++) {
        const ZeusIrInst *ins = &fn->insts[i];
        if (ins->block_id != ZEUS_IR_NONE && ins->op == IR_CALL && ins->sym.ptr != NULL) {
            const char *cn = ins->sym.ptr;
            if (strcmp(cn, "setjmp") == 0 || strcmp(cn, "_setjmp") == 0 ||
                strcmp(cn, "sigsetjmp") == 0 || strcmp(cn, "__sigsetjmp") == 0 ||
                strcmp(cn, "vfork") == 0) {
                has_setjmp = true;
                break;
            }
        }
    }
    ZeusRegAlloc ra;
    memset(&ra, 0, sizeof(ra));
    bool has_ra = false;
    if (opt_level >= ZEUS_OPT_O1 && !has_setjmp) {
        if (!zeus_regalloc_rv64(fn, target, inline_math_mask, NULL, &ra)) {
            free(g.val_reg); free(g.val_freg); free(g.use_cnt); free(g.skip_inst);
            free(g.val_off); free(g.alloca_off); free(g.bb_off);
            return false;
        }
        has_ra = true;
#if defined(ZEUS_DEBUG) || !defined(NDEBUG)
        bool verify_ra = true;
#else
        bool verify_ra = obj->verify_ir;
#endif
        if (verify_ra && !zeus_regalloc_verify(fn, target, inline_math_mask, &ra, diags)) {
            zeus_regalloc_free(&ra);
            free(g.val_reg); free(g.val_freg); free(g.use_cnt); free(g.skip_inst);
            free(g.val_off); free(g.alloca_off); free(g.bb_off);
            return false;
        }
        for (uint32_t i = 0u; i < ninst; i++) {
            if (ra.reg[i] >= 0) {
                if (ra.is_fp[i]) { g.val_freg[i] = ra.reg[i]; }
                else { g.val_reg[i] = ra.reg[i]; }
            }
        }
        static const uint32_t k_gp_cs[11] = {
            RV64_S1, RV64_S2, RV64_S3, RV64_S4, RV64_S5, RV64_S6,
            RV64_S7, RV64_S8, RV64_S9, RV64_S10, RV64_S11
        };
        for (uint32_t k = 0u; k < 11u; k++) {
            if ((ra.callee_gp_mask & (1u << k_gp_cs[k])) != 0u) {
                g.saved_gp[g.saved_gp_cnt++] = k_gp_cs[k];
            }
        }
        static const uint32_t k_fp_cs[12] = {
            RV64_FS0, RV64_FS1, RV64_FS2, RV64_FS3, RV64_FS4, RV64_FS5,
            RV64_FS6, RV64_FS7, RV64_FS8, RV64_FS9, RV64_FS10, RV64_FS11
        };
        for (uint32_t k = 0u; k < 12u; k++) {
            if ((ra.callee_fp_mask & (1u << k_fp_cs[k])) != 0u) {
                g.saved_fp[g.saved_fp_cnt++] = k_fp_cs[k];
            }
        }
    }

    /* 2. Compute frame layout below s0 with checked 64-bit arithmetic (never wrap int32_t / abort!):
     *    [s0 - 8]  = ra
     *    [s0 - 16] = old s0
     *    callee-saved GP & FP regs
     *    sret slot (if has_sret) + 16B scratch slot
     *    outgoing >16B indirect arg copy area
     *    IR_ALLOCA slots
     *    SSA spill slots
     *    outgoing call stack arg area (at bottom of frame: [sp + 0 .. sp + out_arg_size - 1]) */
    const uint64_t max_frame_bytes = (uint64_t)INT32_MAX - 1024u;
    uint64_t cur_off64 = 16u; /* ra at -8, old s0 at -16 */
    bool frame_ovf = false;
    g.save_area_top = (int32_t)(cur_off64 + 8u);
    cur_off64 += (uint64_t)(g.saved_gp_cnt + g.saved_fp_cnt) * 8u;

    if (g.has_sret) {
        cur_off64 += 8u;
        g.sret_off = (int32_t)cur_off64;
    }
    cur_off64 = ((cur_off64 + 15u) & ~(uint64_t)15u) + 16u;
    g.scratch_off = (int32_t)cur_off64;

    /* Scan calls to determine max outgoing stack arg size & indirect-arg copy scratch */
    uint32_t max_out_stk = 0u;
    uint32_t max_copy_sz = 0u;
    for (uint32_t i = 0u; i < ninst; i++) {
        const ZeusIrInst *ins = &fn->insts[i];
        if (ins->block_id == ZEUS_IR_NONE || ins->op != IR_CALL || ins->call == NULL) { continue; }
        uint32_t c_copy = 0u;
        uint32_t c_stk = rv64_compute_arg_locs(ins->call->ret_abi.kind == ABI_STRUCT_INDIRECT,
                                               ins->call->arg_abis, ins->arg_count,
                                               ins->call->is_variadic, ins->call->fixed_arg_count,
                                               NULL, NULL, NULL, &c_copy);
        if (c_stk > max_out_stk) { max_out_stk = c_stk; }
        if (c_copy > max_copy_sz) { max_copy_sz = c_copy; }
    }
    if (max_copy_sz > 0u) {
        uint64_t a0 = 0u, a1 = 0u;
        if (!zeus_align_up_u64(cur_off64, 16u, &a0) ||
            !zeus_align_up_u64((uint64_t)max_copy_sz, 16u, &a1) ||
            !zeus_add_u64(a0, a1, &cur_off64) || cur_off64 > max_frame_bytes) {
            frame_ovf = true;
        } else {
            g.arg_copy_off = (int32_t)cur_off64;
        }
    }

    /* Allocate IR_ALLOCA slots AND 16B local spill slots for register-passed aggregate IR_ARGs */
    for (uint32_t i = 0u; i < ninst && !frame_ovf; i++) {
        const ZeusIrInst *ins = &fn->insts[i];
        if (ins->block_id == ZEUS_IR_NONE) { continue; }
        if (ins->op == IR_ALLOCA) {
            uint64_t sz = ins->imm_u64;
            uint64_t al = ins->a > 0u ? (uint64_t)ins->a : 8u;
            if (al < 8u) { al = 8u; }
            if (sz == 0u) { sz = 8u; }
            if (!zeus_is_pow2_u64(al) || sz > max_frame_bytes || al > max_frame_bytes) {
                frame_ovf = true;
                break;
            }
            if (al > 16u) {
                /* SP/S0 is 16B-aligned: reserve sz + (al-1) and round (s0 - hi_off) down to al! */
                uint64_t hi_off = 0u, padded = 0u, next_c = 0u;
                if (!zeus_add_u64(cur_off64, sz, &hi_off) ||
                    !zeus_add_u64(hi_off, al - 1u, &padded) ||
                    !zeus_align_up_u64(padded, 16u, &next_c) ||
                    next_c > max_frame_bytes) {
                    frame_ovf = true;
                    break;
                }
                g.alloca_off[i] = (int32_t)hi_off;
                cur_off64 = next_c;
            } else {
                uint64_t sum = 0u, next_c = 0u;
                if (!zeus_add_u64(cur_off64, sz, &sum) ||
                    !zeus_align_up_u64(sum, al, &next_c) ||
                    next_c > max_frame_bytes) {
                    frame_ovf = true;
                    break;
                }
                cur_off64 = next_c;
                g.alloca_off[i] = (int32_t)cur_off64;
            }
        }
    }

    /* Allocate SSA spill slots */
    if (!frame_ovf && has_ra && ra.spill_slot_count > 0u) {
        uint64_t spill_base = 0u, spill_bytes = 0u;
        if (!zeus_align_up_u64(cur_off64, 8u, &spill_base) ||
            !zeus_mul_u64((uint64_t)ra.spill_slot_count, 8u, &spill_bytes) ||
            !zeus_add_u64(spill_base, spill_bytes, &cur_off64) ||
            cur_off64 > max_frame_bytes) {
            frame_ovf = true;
        } else {
            for (uint32_t i = 0u; i < ninst; i++) {
                if (g.val_reg[i] < 0 && g.val_freg[i] < 0 && ra.spill_slot[i] != UINT32_MAX) {
                    g.val_off[i] = (int32_t)(spill_base + ((uint64_t)ra.spill_slot[i] + 1u) * 8u);
                }
            }
        }
    } else if (!frame_ovf && !has_ra) {
        for (uint32_t i = 0u; i < ninst && !frame_ovf; i++) {
            const ZeusIrInst *ins = &fn->insts[i];
            if (ins->block_id == ZEUS_IR_NONE || ins->type == IR_VOID ||
                ins->op == IR_ALLOCA || ins->op == IR_CONST_I || ins->op == IR_CONST_F) {
                continue;
            }
            if (rv_alias_val(fn, i) != i) { continue; }
            if (!zeus_add_u64(cur_off64, 8u, &cur_off64) || cur_off64 > max_frame_bytes) {
                frame_ovf = true;
                break;
            }
            g.val_off[i] = (int32_t)cur_off64;
        }
    }

    /* Ensure any unallocated IR_ARG / non-const value that needs a slot has one */
    for (uint32_t i = 0u; i < ninst && !frame_ovf; i++) {
        const ZeusIrInst *ins = &fn->insts[i];
        if (ins->block_id == ZEUS_IR_NONE || ins->type == IR_VOID ||
            ins->op == IR_ALLOCA || ins->op == IR_CONST_I || ins->op == IR_CONST_F) {
            continue;
        }
        uint32_t ai = rv_alias_val(fn, i);
        if (ai != i) { continue; }
        if (g.val_reg[i] < 0 && g.val_freg[i] < 0 && g.val_off[i] == 0) {
            if (!zeus_add_u64(cur_off64, 8u, &cur_off64) || cur_off64 > max_frame_bytes) {
                frame_ovf = true;
                break;
            }
            g.val_off[i] = (int32_t)cur_off64;
        }
    }

    uint64_t out_arg64 = 0u, below64 = 0u, total64 = 0u;
    if (frame_ovf ||
        !zeus_align_up_u64((uint64_t)max_out_stk, 16u, &out_arg64) ||
        !zeus_add_u64(cur_off64, out_arg64, &below64) ||
        !zeus_align_up_u64(below64, 16u, &below64) ||
        !zeus_add_u64((uint64_t)g.va_area, below64, &total64) ||
        total64 > max_frame_bytes) {
        ZeusSourceLoc loc = {NULL, fn->src_line, 1u, 0u, 0u};
        zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "rv64: function stack frame size exceeds maximum limit");
        if (has_ra) { zeus_regalloc_free(&ra); }
        free(g.val_reg); free(g.val_freg); free(g.use_cnt); free(g.skip_inst);
        free(g.val_off); free(g.alloca_off); free(g.bb_off);
        return false;
    }

    g.out_arg_size = (uint32_t)out_arg64;
    g.frame_below_s0 = (uint32_t)below64;
    uint32_t total_frame = (uint32_t)total64;
#if defined(ZEUS_DEBUG) || !defined(NDEBUG)
    bool verify_frame = true;
#else
    bool verify_frame = obj->verify_ir;
#endif
    if (verify_frame && !rv64_frame_verify(&g, fn, total_frame, max_copy_sz, diags)) {
        if (has_ra) { zeus_regalloc_free(&ra); }
        free(g.val_reg); free(g.val_freg); free(g.use_cnt); free(g.skip_inst);
        free(g.val_off); free(g.alloca_off); free(g.bb_off);
        return false;
    }

    /* Incoming parameter locations */
    Rv64ArgLoc param_stack[32];
    Rv64ArgLoc *param_locs = (fn->param_count <= 32u)
                                 ? param_stack
                                 : (Rv64ArgLoc *)malloc(fn->param_count * sizeof(Rv64ArgLoc));
    if (fn->param_count > 32u && param_locs == NULL) {
        if (has_ra) { zeus_regalloc_free(&ra); }
        free(g.val_reg); free(g.val_freg); free(g.use_cnt); free(g.skip_inst);
        free(g.val_off); free(g.alloca_off); free(g.bb_off);
        return false;
    }
    uint32_t in_ngp = 0u, in_nfp = 0u;
    g.va_caller_stk = rv64_compute_arg_locs(g.has_sret, fn->param_abis, fn->param_count,
                                            false, fn->param_count,
                                            param_locs, &in_ngp, &in_nfp, NULL);
    g.va_fixed_ngp = in_ngp;

    /* Pre-scan -O1/-O2 backend instruction fusions:
     *   skip_inst[id] = 1: folded into consumer (skip emitting id)
     *   skip_inst[br] = 2: IR_BR fused with preceding single-use IR_ICMP / IR_FCMP(NE)
     *   skip_inst[op] = 3: IR_FADD/IR_FSUB fused with preceding single-use IR_FMUL -> FMA
     *   skip_inst[ex] = 4: IR_SEXT(i8/i16) or IR_ZEXT(i32->i64) fused with adjacent IR_LOAD */
    if (opt_level >= ZEUS_OPT_O1) {
        for (uint32_t bi = 0u; bi < nb; bi++) {
            for (uint32_t cur = fn->blocks[bi].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (g.skip_inst[cur] != 0u) { continue; }
                const ZeusIrInst *ins = &fn->insts[cur];
                ZeusIrOp op = (ZeusIrOp)ins->op;
                if (op == IR_BR && ins->a < ninst && g.use_cnt[ins->a] == 1u &&
                    g.skip_inst[ins->a] == 0u) {
                    const ZeusIrInst *ci = &fn->insts[ins->a];
                    if (ci->next_inst == cur &&
                        (ci->op == IR_ICMP ||
                         (ci->op == IR_FCMP && ci->cmp == IR_CMP_NE))) {
                        g.skip_inst[ins->a] = 1u;
                        g.skip_inst[cur] = 2u;
                    }
                } else if ((op == IR_SEXT || op == IR_ZEXT) && ins->a < ninst &&
                           g.use_cnt[ins->a] == 1u && g.skip_inst[ins->a] == 0u) {
                    const ZeusIrInst *li = &fn->insts[ins->a];
                    if (li->op == IR_LOAD && li->next_inst == cur) {
                        ZeusIrType sty = (ZeusIrType)li->type;
                        if ((op == IR_SEXT && (sty == IR_I8 || sty == IR_I16)) ||
                            (op == IR_ZEXT && sty == IR_I32 && ins->type == IR_I64)) {
                            g.skip_inst[ins->a] = 1u;
                            g.skip_inst[cur] = 4u;
                        }
                    }
                } else if (opt_level >= ZEUS_OPT_O2 &&
                           (obj->target_features & ZEUS_FEAT_NO_FP_CONTRACT) == 0u &&
                           (op == IR_FADD || op == IR_FSUB)) {
                    uint32_t prev = ins->prev_inst;
                    if (prev != ZEUS_IR_NONE && g.use_cnt[prev] == 1u &&
                        g.skip_inst[prev] == 0u && fn->insts[prev].op == IR_FMUL &&
                        fn->insts[prev].type == ins->type &&
                        ((ins->a == prev && ins->b != prev) ||
                         (ins->b == prev && ins->a != prev))) {
                        g.skip_inst[prev] = 1u;
                        g.skip_inst[cur] = 3u;
                    }
                } else if (op == IR_LOAD || op == IR_STORE) {
                    uint32_t base_id = ZEUS_IR_NONE, fused[2] = {0u, 0u}, fcnt = 0u;
                    int32_t off = 0;
                    bool is_s0 = false;
                    if (rv_match_mem_addr(&g, cur, ins->a, &base_id, &off, &is_s0, fused, &fcnt)) {
                        for (uint32_t fk = 0u; fk < fcnt; fk++) {
                            g.skip_inst[fused[fk]] = 1u;
                        }
                    }
                }
            }
        }
    }

    /* Detect frameless leaf functions (zero prologue, 2-byte c.jr ra epilogue!) */
    if (opt_level >= ZEUS_OPT_O1 && has_ra && !fn->is_variadic && !g.has_sret &&
        !fn->has_dyn_alloca && g.saved_gp_cnt == 0u && g.saved_fp_cnt == 0u &&
        fn->ret_abi.kind == ABI_SCALAR) {
        bool can_frameless = true;
        for (uint32_t pi = 0u; pi < fn->param_count && can_frameless; pi++) {
            if (fn->param_abis[pi].kind != ABI_SCALAR ||
                (param_locs[pi].kind != RV64_ARG_GP && param_locs[pi].kind != RV64_ARG_FP)) {
                can_frameless = false;
            }
        }
        for (uint32_t i = 0u; i < ninst && can_frameless; i++) {
            const ZeusIrInst *ins = &fn->insts[i];
            if (ins->block_id == ZEUS_IR_NONE || g.skip_inst[i] == 1u) { continue; }
            ZeusIrOp iop = (ZeusIrOp)ins->op;
            if (iop == IR_ALLOCA || iop == IR_DYN_ALLOCA || iop == IR_FRAME_ADDR || iop == IR_SRET_PTR ||
                iop == IR_TLS_ADDR || iop == IR_VA_START || iop == IR_VA_ARG ||
                iop == IR_CAS || iop == IR_ATOMIC_CAS16 || iop == IR_ATOMIC_LOAD16 ||
                iop == IR_ATOMIC_STORE16) {
                can_frameless = false;
                break;
            }
            if (iop == IR_CALL &&
                zeus_match_inline_math_call(fn, ins, target, inline_math_mask) == 0) {
                can_frameless = false;
                break;
            }
            if (g.val_off[i] > 0 && g.val_reg[i] < 0 && g.val_freg[i] < 0) {
                can_frameless = false;
                break;
            }
        }
        if (can_frameless) {
            g.is_frameless = true;
            total_frame = 0u;
            g.frame_below_s0 = 0u;
        }
    }

    /* 3. Define function symbol & emit prologue */
    ZeusBuf *b = &obj->text;
    if ((b->len & 2u) != 0u) { (void)zeus_rv64_emit16(b, rv64_c_nop()); }
    while ((b->len & 3u) != 0u) { (void)zeus_buf_push_u8(b, 0u); }
    size_t fn_start = b->len;
    uint32_t fn_sym = zeus_obj_define_sym(obj, fn->name, ZEUS_SEC_TEXT, fn_start, !fn->is_static);
    if (fn_sym == UINT32_MAX) {
        if (param_locs != param_stack) { free(param_locs); }
        if (has_ra) { zeus_regalloc_free(&ra); }
        free(g.val_reg); free(g.val_freg); free(g.use_cnt); free(g.skip_inst);
        free(g.val_off); free(g.alloca_off); free(g.bb_off);
        return false;
    }
    if (fn->is_weak) { obj->syms[fn_sym].is_weak = true; }
    if (fn->visibility == 2u) { obj->syms[fn_sym].is_hidden = true; obj->syms[fn_sym].vis_explicit = true; }
    else if (fn->visibility == 3u) { obj->syms[fn_sym].is_protected = true; obj->syms[fn_sym].vis_explicit = true; }
    else if (fn->visibility == 1u) { obj->syms[fn_sym].vis_explicit = true; }
    if (fn->is_constructor) { (void)zeus_obj_add_init(obj, fn_sym, fn->ctor_priority, false); }
    if (fn->is_destructor)  { (void)zeus_obj_add_init(obj, fn_sym, fn->dtor_priority, true); }

    uint32_t saved_reloc_cnt = obj->reloc_count;
    uint32_t saved_line_cnt = obj->line_count;
    size_t prolog_end = fn_start;
    bool ok = true;

retry_emit:
    b->len = fn_start;
    obj->reloc_count = saved_reloc_cnt;
    obj->line_count = saved_line_cnt;
    g.fix_cnt = 0u;
    g.short_br_overflow = false;
    ok = true;
    if (!g.is_frameless) {
        /* sp -= total_frame (with inline 4 KiB page-touch loop for >= 4 KiB frames);
         * save ra at [sp + frame_below_s0 - 8], s0 at [sp + frame_below_s0 - 16];
         * s0 = sp + frame_below_s0 (so s0 == caller_sp - va_area) */
        if (total_frame >= 4096u) {
            uint32_t pages_bytes = total_frame & ~4095u;
            uint32_t rem_bytes = total_frame & 4095u;
            ok = ok && rv_emit_li(&g, RV64_T0, (uint64_t)pages_bytes) &&
                 rv_emit_li(&g, RV64_T1, 4096u) &&
                 zeus_rv64_emit(b, rv64_sub(RV64_SP, RV64_SP, RV64_T1)) &&
                 zeus_rv64_emit(b, rv64_sd(RV64_ZERO, RV64_SP, 0)) &&
                 zeus_rv64_emit(b, rv64_sub(RV64_T0, RV64_T0, RV64_T1)) &&
                 zeus_rv64_emit(b, rv64_bne(RV64_T0, RV64_ZERO, -12));
            if (rem_bytes > 0u) {
                ok = ok && rv_emit_add_imm(&g, RV64_SP, RV64_SP, -(int64_t)rem_bytes, RV64_T0) &&
                     zeus_rv64_emit(b, rv64_sd(RV64_ZERO, RV64_SP, 0));
            }
        } else {
            ok = ok && rv_emit_add_imm(&g, RV64_SP, RV64_SP, -(int64_t)total_frame, RV64_T0);
        }
        ok = ok &&
             rv_emit_store_off(&g, RV64_RA, RV64_SP, (int64_t)g.frame_below_s0 - 8, 8u, RV64_T0) &&
             rv_emit_store_off(&g, RV64_S0, RV64_SP, (int64_t)g.frame_below_s0 - 16, 8u, RV64_T0) &&
             rv_emit_add_imm(&g, RV64_S0, RV64_SP, (int64_t)g.frame_below_s0, RV64_T0);
    }

    prolog_end = b->len;

    /* Save callee-saved GP and FP registers */
    for (uint32_t i = 0u; i < g.saved_gp_cnt && ok; i++) {
        int64_t off = -(int64_t)(g.save_area_top + (int32_t)(i * 8u));
        ok = rv_emit_store_off(&g, g.saved_gp[i], RV64_S0, off, 8u, RV64_T2);
    }
    int32_t fp_save_top = g.save_area_top + (int32_t)(g.saved_gp_cnt * 8u);
    for (uint32_t i = 0u; i < g.saved_fp_cnt && ok; i++) {
        int64_t off = -(int64_t)(fp_save_top + (int32_t)(i * 8u));
        ok = rv_emit_fstore_off(&g, g.saved_fp[i], RV64_S0, off, true, RV64_T2);
    }

    /* Variadic functions: save a[in_ngp..7] directly below caller_sp = [s0 + va_area] */
    if (ok && fn->is_variadic) {
        for (uint32_t r = in_ngp; r < 8u && ok; r++) {
            int64_t off = (int64_t)g.va_area - (int64_t)((8u - r) * 8u);
            ok = zeus_rv64_emit_store_off(b, RV64_A0 + r, RV64_S0, off, 8u, RV64_T2);
        }
    }

    /* Save hidden sret pointer (incoming a0) */
    if (ok && g.has_sret) {
        ok = zeus_rv64_emit_store_off(b, RV64_A0, RV64_S0, -(int64_t)g.sret_off, 8u, RV64_T2);
    }

    /* Materialize incoming IR_ARG instructions right after prologue (while a0..a7/fa0..fa7 intact!)
     * NOTE: If any IR_ARG is allocated to an ABI reg a2..a7/fa2..fa7, save a0..a7/fa0..fa7 first
     * or process non-clobbering order? Even simpler: any IR_ARG has start=0 so regalloc marks
     * `no_abi_regs = true`, guaranteeing NO IR_ARG is ever allocated to a0..a7 or fa0..fa7! */
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE && ok;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op != IR_ARG) { continue; }
        uint32_t pidx = (uint32_t)ins->imm_u64;
        if (pidx >= fn->param_count) { continue; }
        const Rv64ArgLoc *L = &param_locs[pidx];
        const ZeusAbiType *A = &fn->param_abis[pidx];

        if (A->kind == ABI_SCALAR) {
            if (L->kind == RV64_ARG_FP) {
                ok = rv_store_fp(&g, ins->id, L->reg[0]);
            } else if (L->kind == RV64_ARG_GP) {
                if (L->fp_in_gp) {
                    ok = zeus_rv64_emit(b, L->is_f64 ? rv64_fmv_d_x(RV64_FT0, L->reg[0])
                                                    : rv64_fmv_w_x(RV64_FT0, L->reg[0])) &&
                         rv_store_fp(&g, ins->id, RV64_FT0);
                } else {
                    ok = rv_store_gp(&g, ins->id, L->reg[0]);
                }
            } else {
                int64_t soff = (int64_t)g.va_area + (int64_t)L->stack_off;
                if (zeus_ir_type_is_float((ZeusIrType)ins->type)) {
                    ok = zeus_rv64_emit_fload_off(b, RV64_FT0, RV64_S0, soff, L->is_f64, RV64_T2) &&
                         rv_store_fp(&g, ins->id, RV64_FT0);
                } else {
                    bool is_i32_arg = ((ZeusIrType)ins->type == IR_I32);
                    ok = rv_emit_load_off(&g, RV64_T0, RV64_S0, soff,
                                          is_i32_arg ? 4u : 8u, is_i32_arg, RV64_T2) &&
                         rv_store_gp(&g, ins->id, RV64_T0);
                }
            }
        } else {
            /* Aggregate parameter: ins->a is the callee's IR_ALLOCA destination slot.
             * For over-aligned structs (>16B), materialize the dynamically aligned alloca address
             * into RV64_T3 so the copy lands at the exact aligned address the body reads from! */
            if (L->kind == RV64_ARG_NONE) { continue; }
            uint32_t dst_alloca = ins->a;
            if (dst_alloca == ZEUS_IR_NONE || g.alloca_off[dst_alloca] <= 0) {
                continue;
            }
            uint32_t dst_base = RV64_S0;
            int64_t p_off = -(int64_t)g.alloca_off[dst_alloca];
            if (fn->insts[dst_alloca].a > 16u) {
                ok = rv_load_gp(&g, dst_alloca, RV64_T3);
                if (!ok) { break; }
                dst_base = RV64_T3;
                p_off = 0;
            }
            if (L->kind == RV64_ARG_INDIRECT_GP) {
                ok = rv_emit_memcpy_fixed(b, dst_base, p_off, L->reg[0], 0,
                                          A->size, RV64_T0, RV64_T2);
            } else if (L->kind == RV64_ARG_INDIRECT_STK) {
                int64_t soff = (int64_t)g.va_area + (int64_t)L->stack_off;
                ok = zeus_rv64_emit_load_off(b, RV64_T1, RV64_S0, soff, 8u, false, RV64_T2) &&
                     rv_emit_memcpy_fixed(b, dst_base, p_off, RV64_T1, 0,
                                          A->size, RV64_T0, RV64_T2);
            } else if (L->kind == RV64_ARG_STACK_MEM) {
                int64_t soff = (int64_t)g.va_area + (int64_t)L->stack_off;
                ok = rv_emit_memcpy_fixed(b, dst_base, p_off, RV64_S0, soff,
                                          A->size, RV64_T0, RV64_T2);
            } else if (L->kind == RV64_ARG_FP_STRUCT) {
                for (uint32_t k = 0u; k < A->rv_fp_cnt && ok; k++) {
                    ok = zeus_rv64_emit_fstore_off(b, L->reg[k], dst_base,
                                                  p_off + (int64_t)A->rv_fp_off[k],
                                                  A->rv_fp_sz[k] == 8u, RV64_T2);
                }
                if (ok && A->rv_int_cnt > 0u) {
                    ok = zeus_rv64_emit_store_off(b, L->int_reg, dst_base,
                                                 p_off + (int64_t)A->rv_int_off,
                                                 A->rv_int_sz, RV64_T2);
                }
            } else if (L->kind == RV64_ARG_GP_STRUCT || L->kind == RV64_ARG_GP_SPLIT) {
                uint32_t lo_bytes = (L->size >= 8u) ? 8u : L->size;
                if (lo_bytes == 8u) {
                    ok = zeus_rv64_emit_store_off(b, L->reg[0], dst_base, p_off, 8u, RV64_T2);
                } else {
                    ok = zeus_rv64_emit(b, rv64_mv(RV64_T0, L->reg[0]));
                    for (uint32_t bi = 0u; bi < lo_bytes && ok; bi++) {
                        ok = zeus_rv64_emit_store_off(b, RV64_T0, dst_base,
                                                     p_off + (int64_t)bi, 1u, RV64_T2);
                        if (ok && bi + 1u < lo_bytes) {
                            ok = zeus_rv64_emit(b, rv64_srli(RV64_T0, RV64_T0, 8u));
                        }
                    }
                }
                if (ok && L->size > 8u) {
                    uint32_t hi_bytes = L->size - 8u;
                    if (L->kind == RV64_ARG_GP_SPLIT) {
                        int64_t hi_stk = (int64_t)g.va_area + (int64_t)L->stack_off;
                        ok = rv_emit_memcpy_fixed(b, dst_base, p_off + 8, RV64_S0, hi_stk,
                                                  hi_bytes, RV64_T0, RV64_T2);
                    } else if (hi_bytes >= 8u) {
                        ok = zeus_rv64_emit_store_off(b, L->reg[1], dst_base, p_off + 8, 8u, RV64_T2);
                    } else {
                        ok = zeus_rv64_emit(b, rv64_mv(RV64_T0, L->reg[1]));
                        for (uint32_t bi = 0u; bi < hi_bytes && ok; bi++) {
                            ok = zeus_rv64_emit_store_off(b, RV64_T0, dst_base,
                                                         p_off + 8 + (int64_t)bi, 1u, RV64_T2);
                            if (ok && bi + 1u < hi_bytes) {
                                ok = zeus_rv64_emit(b, rv64_srli(RV64_T0, RV64_T0, 8u));
                            }
                        }
                    }
                }
            }
        }
    }

    /* 4. Emit every basic block */
    uint32_t last_dbg_line = 0u;
    for (uint32_t bb = 0u; bb < nb && ok; bb++) {
        g.cur_bb = bb;
        g.bb_off[bb] = b->len;
        if (fn->blocks[bb].addr_sym.ptr != NULL) {
            (void)zeus_obj_define_sym(obj, fn->blocks[bb].addr_sym, ZEUS_SEC_TEXT, b->len, false);
        }

        for (uint32_t cur = fn->blocks[bb].first_inst; cur != ZEUS_IR_NONE && ok;
             cur = fn->insts[cur].next_inst) {
            if (g.skip_inst[cur] == 1u) { continue; }
            const ZeusIrInst *ins = &fn->insts[cur];
            if (obj->emit_debug_info && fn->inst_lines != NULL && cur < fn->inst_lines_cap) {
                uint32_t ln = fn->inst_lines[cur];
                if (ln != 0u && ln != last_dbg_line) {
                    (void)zeus_obj_add_line(obj, (uint32_t)b->len, ln);
                    last_dbg_line = ln;
                }
            }

            ZeusIrOp op = (ZeusIrOp)ins->op;
            ZeusIrType ty = (ZeusIrType)ins->type;
            bool is64 = rv_ir_is64(ty);
            bool is_f64 = (ty == IR_F64);

            switch (op) {
                case IR_NOP:
                case IR_ALLOCA:
                case IR_ARG:
                case IR_PHI:
                    break;

                case IR_CONST_I:
                    if (g.val_reg[cur] >= 0) {
                        uint64_t v = ins->imm_u64;
                        if (ty == IR_I32) { v = (uint64_t)(int64_t)(int32_t)(uint32_t)v; }
                        ok = rv_emit_li(&g, (uint32_t)g.val_reg[cur], v);
                    }
                    break;

                case IR_CONST_F:
                    if (g.val_freg[cur] >= 0) {
                        ok = rv_load_fp(&g, cur, (uint32_t)g.val_freg[cur]);
                    }
                    break;

                case IR_SYM_ADDR:
                case IR_GLOBAL_ADDR: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    bool via_got = (op == IR_GLOBAL_ADDR);
                    ok = rv_emit_sym_addr(&g, dst, ins->sym, via_got) &&
                         rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_BLOCK_ADDR: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    ok = rv_emit_sym_addr(&g, dst, ins->sym, false) &&
                         rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_TLS_ADDR: {
                    uint32_t sidx = zeus_obj_intern_sym(obj, ins->sym);
                    if (sidx == UINT32_MAX) { ok = false; break; }
                    if ((obj->target_features & ZEUS_FEAT_PIC) != 0u) {
                        /* General-Dynamic TLS: auipc a0, %tls_gd_pcrel_hi(sym); addi a0, a0, %pcrel_lo;
                         * call __tls_get_addr */
                        size_t au_off = b->len;
                        ok = zeus_rv64_emit(b, rv64_auipc(RV64_A0, 0u)) &&
                             zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, au_off, sidx, ZEUS_RELOC_RV64_TLS_GD_HI20, 0);
                        size_t lo_off = b->len;
                        ok = ok && zeus_rv64_emit(b, rv64_addi(RV64_A0, RV64_A0, 0)) &&
                             zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, lo_off, sidx,
                                               ZEUS_RELOC_RV64_PCREL_LO12_I, (int64_t)au_off);
                        uint32_t tga_idx = zeus_obj_get_tls_get_addr_sym(obj);
                        size_t call_off = b->len;
                        ok = ok && (tga_idx != UINT32_MAX) &&
                             zeus_rv64_emit(b, rv64_auipc(RV64_RA, 0u)) &&
                             zeus_rv64_emit(b, rv64_jalr(RV64_RA, RV64_RA, 0)) &&
                             zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, call_off, tga_idx,
                                               ZEUS_RELOC_RV64_CALL_PLT, 0) &&
                             rv_store_gp(&g, cur, RV64_A0);
                    } else {
                        /* Local-Exec TLS: lui dst, %tprel_hi(sym); add dst, dst, tp; addi dst, dst, %tprel_lo */
                        uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                        size_t hi_off = b->len;
                        ok = zeus_rv64_emit(b, rv64_lui(dst, 0u)) &&
                             zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, hi_off, sidx, ZEUS_RELOC_RV64_TPREL_HI20, 0);
                        size_t add_off = b->len;
                        ok = ok && zeus_rv64_emit(b, rv64_add(dst, dst, RV64_TP)) &&
                             zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, add_off, sidx, ZEUS_RELOC_RV64_TPREL_ADD, 0);
                        size_t lo_off = b->len;
                        ok = ok && zeus_rv64_emit(b, rv64_addi(dst, dst, 0)) &&
                             zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, lo_off, sidx, ZEUS_RELOC_RV64_TPREL_LO12_I, 0) &&
                             rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_FRAME_ADDR: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    ok = zeus_rv64_emit(b, rv64_mv(dst, RV64_S0)) && rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_SRET_PTR: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    if (g.has_sret) {
                        ok = zeus_rv64_emit_load_off(b, dst, RV64_S0, -(int64_t)g.sret_off,
                                                     8u, false, RV64_T2) &&
                             rv_store_gp(&g, cur, dst);
                    } else {
                        ok = zeus_rv64_emit(b, rv64_mv(dst, RV64_ZERO)) && rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_COPY:
                case IR_PTRTOINT:
                case IR_INTTOPTR: {
                    if (rv_alias_val(fn, cur) != cur) { break; }
                    if (zeus_ir_type_is_float(ty)) {
                        uint32_t dst = (g.val_freg[cur] >= 0) ? (uint32_t)g.val_freg[cur] : RV64_FT0;
                        ok = rv_load_fp(&g, ins->a, dst) && rv_store_fp(&g, cur, dst);
                    } else {
                        uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                        ok = rv_load_gp(&g, ins->a, dst) && rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_LOAD: {
                    uint32_t base_id = ins->a, fused[2] = {0u, 0u}, fcnt = 0u;
                    int32_t off = 0;
                    bool is_s0 = false;
                    (void)rv_match_mem_addr(&g, cur, ins->a, &base_id, &off, &is_s0, fused, &fcnt);
                    uint32_t base = is_s0 ? RV64_S0 : rv_get_gp(&g, base_id, RV64_T1, &ok);
                    if (!ok) { break; }
                    if (zeus_ir_type_is_float(ty)) {
                        uint32_t fd = (g.val_freg[cur] >= 0) ? (uint32_t)g.val_freg[cur] : RV64_FT0;
                        ok = rv_emit(&g, is_f64 ? rv64_fld(fd, base, off) : rv64_flw(fd, base, off)) &&
                             rv_store_fp(&g, cur, fd);
                    } else {
                        uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                        uint32_t nb_ld = rv_ir_bytes(ty);
                        /* Load i32 signed (`lw`) so 32-bit values stay canonically sign-extended;
                         * i8/i16 zero-extended (`lbu`/`lhu`). */
                        bool sgn = (ty == IR_I32);
                        ok = rv_emit_load_off(&g, dst, base, (int64_t)off, nb_ld, sgn, RV64_T2) &&
                             rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_STORE: {
                    ZeusIrType vty = (ZeusIrType)fn->insts[ins->b].type;
                    uint32_t base_id = ins->a, fused[2] = {0u, 0u}, fcnt = 0u;
                    int32_t off = 0;
                    bool is_s0 = false;
                    (void)rv_match_mem_addr(&g, cur, ins->a, &base_id, &off, &is_s0, fused, &fcnt);
                    uint32_t base = is_s0 ? RV64_S0 : rv_get_gp(&g, base_id, RV64_T1, &ok);
                    if (!ok) { break; }
                    if (zeus_ir_type_is_float(vty)) {
                        uint32_t fs = rv_get_fp(&g, ins->b, RV64_FT0, &ok);
                        ok = ok && rv_emit(&g, vty == IR_F64 ? rv64_fsd(fs, base, off)
                                                             : rv64_fsw(fs, base, off));
                    } else {
                        uint32_t val = rv_get_gp(&g, ins->b, RV64_T0, &ok);
                        ok = ok && rv_emit_store_off(&g, val, base, (int64_t)off, rv_ir_bytes(vty), RV64_T2);
                    }
                    break;
                }

                case IR_ADD:
                case IR_SUB:
                case IR_AND:
                case IR_OR:
                case IR_XOR: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t a_id = ins->a, b_id = ins->b;
                    const ZeusIrInst *rhs_ins = &fn->insts[rv_alias_val(fn, b_id)];
                    if (rhs_ins->op != IR_CONST_I && op != IR_SUB) {
                        const ZeusIrInst *lhs_ins = &fn->insts[rv_alias_val(fn, a_id)];
                        if (lhs_ins->op == IR_CONST_I) {
                            uint32_t tmp = a_id; a_id = b_id; b_id = tmp;
                            rhs_ins = lhs_ins;
                        }
                    }
                    if (rhs_ins->op == IR_CONST_I) {
                        uint64_t uimm = (ty == IR_I32)
                                            ? (uint64_t)(int64_t)(int32_t)(uint32_t)rhs_ins->imm_u64
                                            : rhs_ins->imm_u64;
                        if (op == IR_SUB) { uimm = 0u - uimm; }
                        int64_t imm = (int64_t)uimm;
                        if (imm >= -2048 && imm <= 2047) {
                            uint32_t lhs = rv_get_gp(&g, a_id, RV64_T0, &ok);
                            if (ok) {
                                uint32_t w = 0u;
                                if (op == IR_ADD || op == IR_SUB) {
                                    w = is64 ? rv64_addi(dst, lhs, (int32_t)imm)
                                             : rv64_addiw(dst, lhs, (int32_t)imm);
                                } else if (op == IR_AND) {
                                    w = rv64_andi(dst, lhs, (int32_t)imm);
                                } else if (op == IR_OR) {
                                    w = rv64_ori(dst, lhs, (int32_t)imm);
                                } else {
                                    w = rv64_xori(dst, lhs, (int32_t)imm);
                                }
                                ok = rv_emit(&g, w);
                                if (ok && ty == IR_I32 && (op == IR_AND || op == IR_OR || op == IR_XOR) &&
                                    !rv_val_is_canon_i32(fn, a_id)) {
                                    ok = rv_emit(&g, rv64_sextw(dst, dst));
                                }
                                ok = ok && rv_store_gp(&g, cur, dst);
                            }
                            break;
                        }
                    }
                    uint32_t lhs = rv_get_gp(&g, a_id, RV64_T0, &ok);
                    uint32_t rhs = rv_get_gp(&g, b_id, RV64_T1, &ok);
                    if (ok) {
                        uint32_t w = 0u;
                        if (op == IR_ADD)      { w = is64 ? rv64_add(dst, lhs, rhs) : rv64_addw(dst, lhs, rhs); }
                        else if (op == IR_SUB) { w = is64 ? rv64_sub(dst, lhs, rhs) : rv64_subw(dst, lhs, rhs); }
                        else if (op == IR_AND) { w = rv64_and(dst, lhs, rhs); }
                        else if (op == IR_OR)  { w = rv64_or(dst, lhs, rhs); }
                        else                   { w = rv64_xor(dst, lhs, rhs); }
                        ok = rv_emit(&g, w);
                        if (ok && ty == IR_I32 && (op == IR_AND || op == IR_OR || op == IR_XOR) &&
                            (!rv_val_is_canon_i32(fn, a_id) || !rv_val_is_canon_i32(fn, b_id))) {
                            ok = rv_emit(&g, rv64_sextw(dst, dst));
                        }
                        ok = ok && rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_MUL: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t lhs = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    uint32_t rhs = rv_get_gp(&g, ins->b, RV64_T1, &ok);
                    ok = ok && rv_emit(&g, is64 ? rv64_mul(dst, lhs, rhs) : rv64_mulw(dst, lhs, rhs)) &&
                         rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_UMULH:
                case IR_SMULH: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t lhs = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    uint32_t rhs = rv_get_gp(&g, ins->b, RV64_T1, &ok);
                    ok = ok && rv_emit(&g, (op == IR_UMULH) ? rv64_mulhu(dst, lhs, rhs)
                                                            : rv64_mulh(dst, lhs, rhs)) &&
                         rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_SDIV:
                case IR_UDIV:
                case IR_SREM:
                case IR_UREM: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t lhs = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    uint32_t rhs = rv_get_gp(&g, ins->b, RV64_T1, &ok);
                    if (ok && (ty == IR_I8 || ty == IR_I16)) {
                        bool sgn = (op == IR_SDIV || op == IR_SREM);
                        ok = rv_emit_extend(b, RV64_T0, lhs, ty, sgn) &&
                             rv_emit_extend(b, RV64_T1, rhs, ty, sgn);
                        lhs = RV64_T0;
                        rhs = RV64_T1;
                    }
                    if (ok) {
                        uint32_t w = 0u;
                        if (op == IR_SDIV)      { w = is64 ? rv64_div(dst, lhs, rhs)  : rv64_divw(dst, lhs, rhs); }
                        else if (op == IR_UDIV) { w = is64 ? rv64_divu(dst, lhs, rhs) : rv64_divuw(dst, lhs, rhs); }
                        else if (op == IR_SREM) { w = is64 ? rv64_rem(dst, lhs, rhs)  : rv64_remw(dst, lhs, rhs); }
                        else                    { w = is64 ? rv64_remu(dst, lhs, rhs) : rv64_remuw(dst, lhs, rhs); }
                        ok = rv_emit(&g, w) && rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_SHL:
                case IR_LSHR:
                case IR_ASHR: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t lhs = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    if (ok && (ty == IR_I8 || ty == IR_I16) && op != IR_SHL) {
                        ok = rv_emit_extend(b, RV64_T0, lhs, ty, op == IR_ASHR);
                        lhs = RV64_T0;
                    }
                    const ZeusIrInst *rhs_ins = &fn->insts[rv_alias_val(fn, ins->b)];
                    if (ok && rhs_ins->op == IR_CONST_I) {
                        uint32_t sh = (uint32_t)rhs_ins->imm_u64 & (is64 ? 63u : 31u);
                        uint32_t w = 0u;
                        if (op == IR_SHL)       { w = is64 ? rv64_slli(dst, lhs, sh) : rv64_slliw(dst, lhs, sh); }
                        else if (op == IR_LSHR) { w = is64 ? rv64_srli(dst, lhs, sh) : rv64_srliw(dst, lhs, sh); }
                        else                    { w = is64 ? rv64_srai(dst, lhs, sh) : rv64_sraiw(dst, lhs, sh); }
                        ok = rv_emit(&g, w) && rv_store_gp(&g, cur, dst);
                        break;
                    }
                    uint32_t rhs = rv_get_gp(&g, ins->b, RV64_T1, &ok);
                    if (ok) {
                        uint32_t w = 0u;
                        if (op == IR_SHL)       { w = is64 ? rv64_sll(dst, lhs, rhs) : rv64_sllw(dst, lhs, rhs); }
                        else if (op == IR_LSHR) { w = is64 ? rv64_srl(dst, lhs, rhs) : rv64_srlw(dst, lhs, rhs); }
                        else                    { w = is64 ? rv64_sra(dst, lhs, rhs) : rv64_sraw(dst, lhs, rhs); }
                        ok = rv_emit(&g, w) && rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_ROTR: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t lhs = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    const ZeusIrInst *rhs_ins = &fn->insts[rv_alias_val(fn, ins->b)];
                    if (ok && rhs_ins->op == IR_CONST_I) {
                        uint32_t bits = is64 ? 64u : 32u;
                        uint32_t sh = (uint32_t)rhs_ins->imm_u64 & (bits - 1u);
                        if (sh == 0u) {
                            ok = (is64 ? (dst == lhs || rv_emit(&g, rv64_mv(dst, lhs)))
                                       : rv_emit(&g, rv64_sextw(dst, lhs))) &&
                                 rv_store_gp(&g, cur, dst);
                        } else {
                            ok = rv_emit(&g, is64 ? rv64_srli(RV64_T2, lhs, sh)
                                                  : rv64_srliw(RV64_T2, lhs, sh)) &&
                                 rv_emit(&g, is64 ? rv64_slli(RV64_T0, lhs, bits - sh)
                                                  : rv64_slliw(RV64_T0, lhs, bits - sh)) &&
                                 rv_emit(&g, rv64_or(dst, RV64_T2, RV64_T0)) &&
                                 rv_store_gp(&g, cur, dst);
                        }
                        break;
                    }
                    uint32_t rhs = rv_get_gp(&g, ins->b, RV64_T1, &ok);
                    if (ok) {
                        ok = rv_emit(&g, is64 ? rv64_srl(RV64_T2, lhs, rhs) : rv64_srlw(RV64_T2, lhs, rhs)) &&
                             rv_emit(&g, rv64_neg(RV64_T1, rhs)) &&
                             rv_emit(&g, is64 ? rv64_sll(RV64_T0, lhs, RV64_T1) : rv64_sllw(RV64_T0, lhs, RV64_T1)) &&
                             rv_emit(&g, rv64_or(dst, RV64_T2, RV64_T0)) &&
                             (is64 || rv_emit(&g, rv64_sextw(dst, dst))) &&
                             rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_NEG: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t src = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    ok = ok && rv_emit(&g, is64 ? rv64_neg(dst, src) : rv64_negw(dst, src)) &&
                         rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_NOT: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t src = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    ok = ok && rv_emit(&g, rv64_not(dst, src)) &&
                         (is64 || rv_val_is_canon_i32(fn, ins->a) || rv_emit(&g, rv64_sextw(dst, dst))) &&
                         rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_CLZ: {
                    bool in64 = rv_ir_is64((ZeusIrType)fn->insts[ins->a].type);
                    ok = rv_load_gp(&g, ins->a, RV64_T0);
                    if (ok && !in64) { ok = zeus_rv64_emit(b, rv64_slli(RV64_T0, RV64_T0, 32u)); }
                    if (ok) {
                        uint32_t max_c = in64 ? 64u : 32u;
                        ok = zeus_rv64_emit(b, rv64_addi(RV64_T1, RV64_ZERO, 0)) &&
                             zeus_rv64_emit(b, rv64_beq(RV64_T0, RV64_ZERO, 20)) &&
                             zeus_rv64_emit(b, rv64_blt(RV64_T0, RV64_ZERO, 20)) &&
                             zeus_rv64_emit(b, rv64_slli(RV64_T0, RV64_T0, 1u)) &&
                             zeus_rv64_emit(b, rv64_addi(RV64_T1, RV64_T1, 1)) &&
                             zeus_rv64_emit(b, rv64_j(-12)) &&
                             zeus_rv64_emit(b, rv64_addi(RV64_T1, RV64_ZERO, (int32_t)max_c)) &&
                             rv_store_gp(&g, cur, RV64_T1);
                    }
                    break;
                }

                case IR_CTZ: {
                    bool in64 = rv_ir_is64((ZeusIrType)fn->insts[ins->a].type);
                    ok = rv_load_gp(&g, ins->a, RV64_T0);
                    if (ok && !in64) { ok = rv_emit_extend(b, RV64_T0, RV64_T0, IR_I32, false); }
                    if (ok) {
                        uint32_t max_c = in64 ? 64u : 32u;
                        ok = zeus_rv64_emit(b, rv64_addi(RV64_T1, RV64_ZERO, 0)) &&
                             zeus_rv64_emit(b, rv64_beq(RV64_T0, RV64_ZERO, 24)) &&
                             /* loop: andi t2,t0,1; bne t2,zero,done(+16); srli t0,t0,1; addi t1,t1,1; j -16 */
                             zeus_rv64_emit(b, rv64_andi(RV64_T2, RV64_T0, 1)) &&
                             zeus_rv64_emit(b, rv64_bne(RV64_T2, RV64_ZERO, 20)) &&
                             zeus_rv64_emit(b, rv64_srli(RV64_T0, RV64_T0, 1u)) &&
                             zeus_rv64_emit(b, rv64_addi(RV64_T1, RV64_T1, 1)) &&
                             zeus_rv64_emit(b, rv64_j(-16)) &&
                             zeus_rv64_emit(b, rv64_addi(RV64_T1, RV64_ZERO, (int32_t)max_c)) &&
                             rv_store_gp(&g, cur, RV64_T1);
                    }
                    break;
                }

                case IR_POPCNT: {
                    bool in64 = rv_ir_is64((ZeusIrType)fn->insts[ins->a].type);
                    ok = rv_load_gp(&g, ins->a, RV64_T0);
                    if (ok && !in64) { ok = rv_emit_extend(b, RV64_T0, RV64_T0, IR_I32, false); }
                    if (ok) {
                        /* Kernighan loop: while (t0 != 0) { t0 &= t0 - 1; t1++; } */
                        ok = zeus_rv64_emit(b, rv64_addi(RV64_T1, RV64_ZERO, 0)) &&
                             zeus_rv64_emit(b, rv64_beq(RV64_T0, RV64_ZERO, 20)) &&
                             zeus_rv64_emit(b, rv64_addi(RV64_T2, RV64_T0, -1)) &&
                             zeus_rv64_emit(b, rv64_and(RV64_T0, RV64_T0, RV64_T2)) &&
                             zeus_rv64_emit(b, rv64_addi(RV64_T1, RV64_T1, 1)) &&
                             zeus_rv64_emit(b, rv64_bne(RV64_T0, RV64_ZERO, -12)) &&
                             rv_store_gp(&g, cur, RV64_T1);
                    }
                    break;
                }

                case IR_BSWAP: {
                    uint32_t nb_sw = rv_ir_bytes(ty);
                    ok = rv_load_gp(&g, ins->a, RV64_T0);
                    if (ok && nb_sw == 2u) {
                        ok = zeus_rv64_emit(b, rv64_andi(RV64_T1, RV64_T0, 0xff)) &&
                             zeus_rv64_emit(b, rv64_slli(RV64_T1, RV64_T1, 8u)) &&
                             zeus_rv64_emit(b, rv64_srli(RV64_T0, RV64_T0, 8u)) &&
                             zeus_rv64_emit(b, rv64_andi(RV64_T0, RV64_T0, 0xff)) &&
                             zeus_rv64_emit(b, rv64_or(RV64_T0, RV64_T0, RV64_T1)) &&
                             rv_store_gp(&g, cur, RV64_T0);
                    } else if (ok) {
                        /* Byte-by-byte loop for 4 or 8 bytes */
                        ok = zeus_rv64_emit(b, rv64_addi(RV64_T1, RV64_ZERO, 0));
                        for (uint32_t bi = 0u; bi < nb_sw && ok; bi++) {
                            if (bi > 0u) {
                                ok = zeus_rv64_emit(b, rv64_slli(RV64_T1, RV64_T1, 8u));
                            }
                            ok = ok && zeus_rv64_emit(b, rv64_andi(RV64_T2, RV64_T0, 0xff)) &&
                                 zeus_rv64_emit(b, rv64_or(RV64_T1, RV64_T1, RV64_T2));
                            if (ok && bi + 1u < nb_sw) {
                                ok = zeus_rv64_emit(b, rv64_srli(RV64_T0, RV64_T0, 8u));
                            }
                        }
                        if (ok && nb_sw == 4u) {
                            ok = zeus_rv64_emit(b, rv64_sextw(RV64_T1, RV64_T1));
                        }
                        ok = ok && rv_store_gp(&g, cur, RV64_T1);
                    }
                    break;
                }

                case IR_FADD:
                case IR_FSUB:
                case IR_FMUL:
                case IR_FDIV: {
                    uint32_t fd = (g.val_freg[cur] >= 0) ? (uint32_t)g.val_freg[cur] : RV64_FT0;
                    if (g.skip_inst[cur] == 3u && (op == IR_FADD || op == IR_FSUB)) {
                        uint32_t prev = ins->prev_inst;
                        const ZeusIrInst *mi = &fn->insts[prev];
                        uint32_t acc_id = (ins->a == prev) ? ins->b : ins->a;
                        uint32_t fa = rv_get_fp(&g, mi->a, RV64_FT0, &ok);
                        uint32_t fb = rv_get_fp(&g, mi->b, RV64_FT1, &ok);
                        uint32_t fc = rv_get_fp(&g, acc_id, RV64_FT2, &ok);
                        if (ok) {
                            uint32_t w;
                            if (op == IR_FADD) {
                                w = rv64_fmadd(is_f64, fd, fa, fb, fc);
                            } else if (ins->a == prev) {
                                /* (fa * fb) - fc */
                                w = rv64_fmsub(is_f64, fd, fa, fb, fc);
                            } else {
                                /* fc - (fa * fb) = -(fa * fb) + fc -> RISC-V fnmsub */
                                w = rv64_fnmsub(is_f64, fd, fa, fb, fc);
                            }
                            ok = rv_emit(&g, w) && rv_store_fp(&g, cur, fd);
                        }
                        break;
                    }
                    uint32_t fa = rv_get_fp(&g, ins->a, RV64_FT0, &ok);
                    uint32_t fb = rv_get_fp(&g, ins->b, RV64_FT1, &ok);
                    if (ok) {
                        uint32_t w = 0u;
                        if (op == IR_FADD)      { w = rv64_fadd(is_f64, fd, fa, fb); }
                        else if (op == IR_FSUB) { w = rv64_fsub(is_f64, fd, fa, fb); }
                        else if (op == IR_FMUL) { w = rv64_fmul(is_f64, fd, fa, fb); }
                        else                    { w = rv64_fdiv(is_f64, fd, fa, fb); }
                        ok = rv_emit(&g, w) && rv_store_fp(&g, cur, fd);
                    }
                    break;
                }

                case IR_FNEG: {
                    uint32_t fd = (g.val_freg[cur] >= 0) ? (uint32_t)g.val_freg[cur] : RV64_FT0;
                    uint32_t fa = rv_get_fp(&g, ins->a, RV64_FT0, &ok);
                    ok = ok && rv_emit(&g, rv64_fneg(is_f64, fd, fa)) && rv_store_fp(&g, cur, fd);
                    break;
                }

                case IR_ICMP: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    ZeusIrType cty = (ZeusIrType)fn->insts[ins->a].type;
                    ZeusIrCmp cc = (ZeusIrCmp)ins->cmp;
                    /* Immediate folding for SLT/SGE/ULT/UGE with signed 12-bit RHS const */
                    const ZeusIrInst *rhs_ci = &fn->insts[rv_alias_val(fn, ins->b)];
                    if ((cty == IR_I32 || cty == IR_I64 || cty == IR_PTR) &&
                        rhs_ci->op == IR_CONST_I &&
                        (cc == IR_CMP_SLT || cc == IR_CMP_SGE ||
                         cc == IR_CMP_ULT || cc == IR_CMP_UGE)) {
                        int64_t imm = (cty == IR_I32)
                                          ? (int64_t)(int32_t)(uint32_t)rhs_ci->imm_u64
                                          : (int64_t)rhs_ci->imm_u64;
                        if (imm >= -2048 && imm <= 2047) {
                            uint32_t lhs = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                            if (ok && cty == IR_I32 && !rv_val_is_canon_i32(fn, ins->a)) {
                                ok = rv_emit(&g, rv64_sextw(RV64_T0, lhs));
                                lhs = RV64_T0;
                            }
                            if (ok) {
                                bool is_u = (cc == IR_CMP_ULT || cc == IR_CMP_UGE);
                                ok = rv_emit(&g, is_u ? rv64_sltiu(dst, lhs, (int32_t)imm)
                                                      : rv64_slti(dst, lhs, (int32_t)imm));
                                if (ok && (cc == IR_CMP_SGE || cc == IR_CMP_UGE)) {
                                    ok = rv_emit(&g, rv64_xori(dst, dst, 1));
                                }
                                ok = ok && rv_store_gp(&g, cur, dst);
                            }
                            break;
                        }
                    }
                    uint32_t lhs = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    uint32_t rhs = rv_get_gp(&g, ins->b, RV64_T1, &ok);
                    if (ok && (cty == IR_I8 || cty == IR_I16)) {
                        bool sgn = (cc == IR_CMP_SLT || cc == IR_CMP_SLE ||
                                    cc == IR_CMP_SGT || cc == IR_CMP_SGE);
                        ok = rv_emit_extend(b, RV64_T0, lhs, cty, sgn) &&
                             rv_emit_extend(b, RV64_T1, rhs, cty, sgn);
                        lhs = RV64_T0;
                        rhs = RV64_T1;
                    } else if (ok && cty == IR_I32) {
                        /* Only sign-extend operands not already canonically sign-extended! */
                        if (!rv_val_is_canon_i32(fn, ins->a)) {
                            ok = rv_emit(&g, rv64_sextw(RV64_T0, lhs));
                            lhs = RV64_T0;
                        }
                        if (ok && !rv_val_is_canon_i32(fn, ins->b)) {
                            ok = rv_emit(&g, rv64_sextw(RV64_T1, rhs));
                            rhs = RV64_T1;
                        }
                    }
                    if (ok) {
                        switch (cc) {
                            case IR_CMP_EQ:
                                if (rhs == RV64_ZERO) {
                                    ok = rv_emit(&g, rv64_seqz(dst, lhs));
                                } else if (lhs == RV64_ZERO) {
                                    ok = rv_emit(&g, rv64_seqz(dst, rhs));
                                } else {
                                    ok = rv_emit(&g, rv64_xor(dst, lhs, rhs)) &&
                                         rv_emit(&g, rv64_seqz(dst, dst));
                                }
                                break;
                            case IR_CMP_NE:
                                if (rhs == RV64_ZERO) {
                                    ok = rv_emit(&g, rv64_snez(dst, lhs));
                                } else if (lhs == RV64_ZERO) {
                                    ok = rv_emit(&g, rv64_snez(dst, rhs));
                                } else {
                                    ok = rv_emit(&g, rv64_xor(dst, lhs, rhs)) &&
                                         rv_emit(&g, rv64_snez(dst, dst));
                                }
                                break;
                            case IR_CMP_SLT:
                                ok = rv_emit(&g, rv64_slt(dst, lhs, rhs));
                                break;
                            case IR_CMP_SLE:
                                ok = rv_emit(&g, rv64_slt(dst, rhs, lhs)) &&
                                     rv_emit(&g, rv64_xori(dst, dst, 1));
                                break;
                            case IR_CMP_SGT:
                                ok = rv_emit(&g, rv64_slt(dst, rhs, lhs));
                                break;
                            case IR_CMP_SGE:
                                ok = rv_emit(&g, rv64_slt(dst, lhs, rhs)) &&
                                     rv_emit(&g, rv64_xori(dst, dst, 1));
                                break;
                            case IR_CMP_ULT:
                                ok = rv_emit(&g, rv64_sltu(dst, lhs, rhs));
                                break;
                            case IR_CMP_ULE:
                                ok = rv_emit(&g, rv64_sltu(dst, rhs, lhs)) &&
                                     rv_emit(&g, rv64_xori(dst, dst, 1));
                                break;
                            case IR_CMP_UGT:
                                ok = rv_emit(&g, rv64_sltu(dst, rhs, lhs));
                                break;
                            case IR_CMP_UGE:
                                ok = rv_emit(&g, rv64_sltu(dst, lhs, rhs)) &&
                                     rv_emit(&g, rv64_xori(dst, dst, 1));
                                break;
                        }
                        ok = ok && rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_FCMP: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    bool cf64 = (fn->insts[ins->a].type == IR_F64);
                    uint32_t fa = rv_get_fp(&g, ins->a, RV64_FT0, &ok);
                    uint32_t fb = rv_get_fp(&g, ins->b, RV64_FT1, &ok);
                    if (ok) {
                        switch ((ZeusIrCmp)ins->cmp) {
                            case IR_CMP_EQ:  ok = rv_emit(&g, rv64_feq(cf64, dst, fa, fb)); break;
                            case IR_CMP_NE:
                                ok = rv_emit(&g, rv64_feq(cf64, dst, fa, fb)) &&
                                     rv_emit(&g, rv64_xori(dst, dst, 1));
                                break;
                            case IR_CMP_SLT:
                            case IR_CMP_ULT: ok = rv_emit(&g, rv64_flt(cf64, dst, fa, fb)); break;
                            case IR_CMP_SLE:
                            case IR_CMP_ULE: ok = rv_emit(&g, rv64_fle(cf64, dst, fa, fb)); break;
                            case IR_CMP_SGT:
                            case IR_CMP_UGT: ok = rv_emit(&g, rv64_flt(cf64, dst, fb, fa)); break;
                            case IR_CMP_SGE:
                            case IR_CMP_UGE: ok = rv_emit(&g, rv64_fle(cf64, dst, fb, fa)); break;
                        }
                        ok = ok && rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_SEXT:
                case IR_ZEXT: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    if (g.skip_inst[cur] == 4u) {
                        /* Fused IR_LOAD(i8/i16)+IR_SEXT -> lb/lh, or IR_LOAD(i32)+IR_ZEXT -> lwu! */
                        uint32_t ld_id = ins->a;
                        const ZeusIrInst *li = &fn->insts[ld_id];
                        uint32_t base_id = li->a, fused[2] = {0u, 0u}, fcnt = 0u;
                        int32_t off = 0;
                        bool is_s0 = false;
                        (void)rv_match_mem_addr(&g, ld_id, li->a, &base_id, &off, &is_s0, fused, &fcnt);
                        uint32_t base = is_s0 ? RV64_S0 : rv_get_gp(&g, base_id, RV64_T1, &ok);
                        if (ok) {
                            uint32_t nb_ld = rv_ir_bytes((ZeusIrType)li->type);
                            ok = rv_emit_load_off(&g, dst, base, (int64_t)off, nb_ld,
                                                  op == IR_SEXT, RV64_T2) &&
                                 rv_store_gp(&g, cur, dst);
                        }
                        break;
                    }
                    ZeusIrType sty = (ZeusIrType)fn->insts[ins->a].type;
                    uint32_t src = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    if (ok && op == IR_SEXT && sty == IR_I32 && rv_val_is_canon_i32(fn, ins->a)) {
                        ok = (dst == src || rv_emit(&g, rv64_mv(dst, src))) &&
                             rv_store_gp(&g, cur, dst);
                        break;
                    }
                    ok = ok && rv_emit_extend(b, dst, src, sty, op == IR_SEXT) &&
                         rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_TRUNC: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t src = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    if (ok) {
                        if (ty == IR_I32) {
                            ok = rv_emit(&g, rv64_sextw(dst, src));
                        } else if (ty == IR_I8) {
                            ok = rv_emit(&g, rv64_andi(dst, src, 0xff));
                        } else if (ty == IR_I16) {
                            ok = rv_emit_extend(b, dst, src, IR_I16, false);
                        } else if (dst != src) {
                            ok = rv_emit(&g, rv64_mv(dst, src));
                        }
                        ok = ok && rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_FEXT: {
                    uint32_t fd = (g.val_freg[cur] >= 0) ? (uint32_t)g.val_freg[cur] : RV64_FT0;
                    uint32_t fa = rv_get_fp(&g, ins->a, RV64_FT0, &ok);
                    ok = ok && zeus_rv64_emit(b, rv64_fcvt_d_s(fd, fa)) && rv_store_fp(&g, cur, fd);
                    break;
                }

                case IR_FTRUNC: {
                    uint32_t fd = (g.val_freg[cur] >= 0) ? (uint32_t)g.val_freg[cur] : RV64_FT0;
                    uint32_t fa = rv_get_fp(&g, ins->a, RV64_FT0, &ok);
                    ok = ok && zeus_rv64_emit(b, rv64_fcvt_s_d(fd, fa)) && rv_store_fp(&g, cur, fd);
                    break;
                }

                case IR_SITOFP:
                case IR_UITOFP: {
                    uint32_t fd = (g.val_freg[cur] >= 0) ? (uint32_t)g.val_freg[cur] : RV64_FT0;
                    ZeusIrType sty = (ZeusIrType)fn->insts[ins->a].type;
                    bool is_u = (op == IR_UITOFP);
                    uint32_t src = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    if (ok && (sty == IR_I8 || sty == IR_I16)) {
                        ok = rv_emit_extend(b, RV64_T0, src, sty, !is_u);
                        src = RV64_T0;
                    }
                    if (ok) {
                        uint32_t w = (sty == IR_I64)
                                         ? rv64_fcvt_f_l(is_f64, is_u, fd, src)
                                         : rv64_fcvt_f_w(is_f64, is_u, fd, src);
                        ok = zeus_rv64_emit(b, w) && rv_store_fp(&g, cur, fd);
                    }
                    break;
                }

                case IR_FPTOSI:
                case IR_FPTOUI: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    bool sf64 = (fn->insts[ins->a].type == IR_F64);
                    bool is_u = (op == IR_FPTOUI);
                    uint32_t fa = rv_get_fp(&g, ins->a, RV64_FT0, &ok);
                    if (ok) {
                        uint32_t w = (ty == IR_I64)
                                         ? rv64_fcvt_l_f(sf64, is_u, dst, fa)
                                         : rv64_fcvt_w_f(sf64, is_u, dst, fa);
                        ok = zeus_rv64_emit(b, w);
                        if (ok && (ty == IR_I8 || ty == IR_I16)) {
                            ok = rv_emit_extend(b, dst, dst, ty, !is_u);
                        }
                        ok = ok && rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_SELECT: {
                    uint32_t cond = rv_get_gp(&g, ins->a, RV64_T2, &ok);
                    if (!ok) { break; }
                    if (zeus_ir_type_is_float(ty)) {
                        uint32_t fd = (g.val_freg[cur] >= 0) ? (uint32_t)g.val_freg[cur] : RV64_FT0;
                        /* Branch on cond BEFORE rv_load_fp (rv_load_fp clobbers RV64_T2 for constants/large offsets!) */
                        if (cond != RV64_T2) {
                            ok = zeus_rv64_emit(b, rv64_mv(RV64_T2, cond));
                        }
                        if (ok) {
                            size_t br_f = b->len;
                            ok = zeus_rv64_emit(b, rv64_beq(RV64_T2, RV64_ZERO, 0)) &&
                                 rv_load_fp(&g, ins->b, fd);
                            size_t j_end = b->len;
                            ok = ok && zeus_rv64_emit(b, rv64_j(0));
                            size_t f_pc = b->len;
                            ok = ok && zeus_rv64_patch_branch(b, br_f, (int64_t)f_pc - (int64_t)br_f) &&
                                 rv_load_fp(&g, ins->c, fd);
                            size_t e_pc = b->len;
                            ok = ok && zeus_rv64_patch_jal(b, j_end, (int64_t)e_pc - (int64_t)j_end) &&
                                 rv_store_fp(&g, cur, fd);
                        }
                    } else {
                        uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                        /* Load b into T0, c into T1; keep cond in T2 (must not collide!) */
                        if (cond != RV64_T2) {
                            ok = zeus_rv64_emit(b, rv64_mv(RV64_T2, cond));
                        }
                        /* Note: rv_load_gp uses RV64_T2 as offset scratch only if offset > 2047.
                         * To be 100% safe even on giant frames, branch BEFORE loading! */
                        if (ok) {
                            size_t br_f = b->len;
                            ok = zeus_rv64_emit(b, rv64_beq(RV64_T2, RV64_ZERO, 0)) &&
                                 rv_load_gp(&g, ins->b, dst);
                            size_t j_end = b->len;
                            ok = ok && zeus_rv64_emit(b, rv64_j(0));
                            size_t f_pc = b->len;
                            ok = ok && zeus_rv64_patch_branch(b, br_f, (int64_t)f_pc - (int64_t)br_f) &&
                                 rv_load_gp(&g, ins->c, dst);
                            size_t e_pc = b->len;
                            ok = ok && zeus_rv64_patch_jal(b, j_end, (int64_t)e_pc - (int64_t)j_end) &&
                                 rv_store_gp(&g, cur, dst);
                        }
                    }
                    break;
                }

                case IR_CALL:
                    ok = rv_emit_call(&g, ins);
                    break;

                case IR_DYN_ALLOCA: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    ok = rv_load_gp(&g, ins->a, RV64_T0) &&
                         zeus_rv64_emit(b, rv64_addi(RV64_T0, RV64_T0, 15)) &&
                         zeus_rv64_emit(b, rv64_andi(RV64_T0, RV64_T0, -16)) &&
                         zeus_rv64_emit(b, rv64_sub(RV64_SP, RV64_SP, RV64_T0)) &&
                         zeus_rv64_emit_add_imm(b, dst, RV64_SP, (int64_t)g.out_arg_size, RV64_T2) &&
                         rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_VA_START: {
                    /* va_list *ap_ptr = ins->a; store initial va_list pointer into *ap_ptr! */
                    int64_t va_start_off = (g.va_fixed_ngp < 8u)
                                               ? ((int64_t)g.va_area - (int64_t)((8u - g.va_fixed_ngp) * 8u))
                                               : ((int64_t)g.va_area + (int64_t)g.va_caller_stk);
                    uint32_t ap_ptr = rv_get_gp(&g, ins->a, RV64_T1, &ok);
                    ok = ok && zeus_rv64_emit_add_imm(b, RV64_T0, RV64_S0, va_start_off, RV64_T2) &&
                         zeus_rv64_emit(b, rv64_sd(RV64_T0, ap_ptr, 0));
                    break;
                }

                case IR_VA_ARG: {
                    /* ins->a = va_list *ap_ptr; bit 63 of imm_u64 = byval inline ptr return;
                     * bit 57 = 16-byte aligned; low 24 bits = byte size */
                    bool is_byval = (ins->imm_u64 & (UINT64_C(1) << 63)) != 0u;
                    bool align16 = (ins->imm_u64 & (UINT64_C(1) << 57)) != 0u;
                    uint32_t sz = (uint32_t)(ins->imm_u64 & UINT64_C(0x00ffffff));
                    uint32_t ap_ptr = rv_get_gp(&g, ins->a, RV64_T1, &ok);
                    if (!ok) { break; }
                    /* Load current cursor `p = *ap_ptr` into T0 */
                    ok = zeus_rv64_emit(b, rv64_ld(RV64_T0, ap_ptr, 0));
                    if (ok && align16 && sz <= 16u) {
                        ok = zeus_rv64_emit(b, rv64_addi(RV64_T0, RV64_T0, 15)) &&
                             zeus_rv64_emit(b, rv64_andi(RV64_T0, RV64_T0, -16));
                    }
                    uint32_t advance = rv_align_u32(sz > 0u ? sz : 8u, 8u);
                    ok = ok && zeus_rv64_emit(b, rv64_addi(RV64_T2, RV64_T0, (int32_t)advance)) &&
                         zeus_rv64_emit(b, rv64_sd(RV64_T2, ap_ptr, 0));
                    if (!ok) { break; }
                    if (is_byval) {
                        /* Aggregate <=16B / __int128 / f128 lives inline at cursor T0 */
                        ok = rv_store_gp(&g, cur, RV64_T0);
                    } else if (zeus_ir_type_is_float(ty)) {
                        uint32_t fd = (g.val_freg[cur] >= 0) ? (uint32_t)g.val_freg[cur] : RV64_FT0;
                        ok = zeus_rv64_emit(b, is_f64 ? rv64_fld(fd, RV64_T0, 0)
                                                     : rv64_flw(fd, RV64_T0, 0)) &&
                             rv_store_fp(&g, cur, fd);
                    } else {
                        uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                        uint32_t nb_va = rv_ir_bytes(ty);
                        ok = zeus_rv64_emit_load_off(b, dst, RV64_T0, 0, nb_va, ty == IR_I32, RV64_T2) &&
                             rv_store_gp(&g, cur, dst);
                    }
                    break;
                }

                case IR_FENCE:
                    ok = zeus_rv64_emit(b, rv64_fence(3u, 3u));
                    break;

                case IR_CPUID: {
                    uint32_t ptr = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    ok = ok && zeus_rv64_emit_store_off(b, RV64_ZERO, ptr, 0, 8u, RV64_T2) &&
                         zeus_rv64_emit_store_off(b, RV64_ZERO, ptr, 8, 8u, RV64_T2);
                    break;
                }

                case IR_GS_LOAD: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    ok = zeus_rv64_emit_li(b, dst, 0u) && rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_ATOMIC_LOAD: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t ptr = rv_get_gp(&g, ins->a, RV64_T1, &ok);
                    uint32_t nb_al = rv_ir_bytes(ty);
                    ok = ok && zeus_rv64_emit(b, rv64_fence(3u, 3u)) &&
                         zeus_rv64_emit_load_off(b, dst, ptr, 0, nb_al, ty == IR_I32, RV64_T2) &&
                         zeus_rv64_emit(b, rv64_fence(2u, 3u)) &&
                         rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_ATOMIC_STORE: {
                    ZeusIrType vty = (ZeusIrType)fn->insts[ins->b].type;
                    uint32_t ptr = rv_get_gp(&g, ins->a, RV64_T1, &ok);
                    uint32_t val = rv_get_gp(&g, ins->b, RV64_T0, &ok);
                    ok = ok && zeus_rv64_emit(b, rv64_fence(3u, 1u)) &&
                         zeus_rv64_emit_store_off(b, val, ptr, 0, rv_ir_bytes(vty), RV64_T2) &&
                         zeus_rv64_emit(b, rv64_fence(3u, 3u));
                    break;
                }

                case IR_ATOMIC_RMW: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t ptr = rv_get_gp(&g, ins->a, RV64_T1, &ok);
                    uint32_t val = rv_get_gp(&g, ins->b, RV64_T2, &ok);
                    uint32_t nb_rmw = rv_ir_bytes(ty);
                    ZeusIrAtomicRmwOp rop = (ZeusIrAtomicRmwOp)ins->cmp;
                    if (!ok) { break; }
                    if (nb_rmw < 4u) {
                        ok = rv_emit_atomic_subword_rmw(b, dst, ptr, val, nb_rmw, rop) &&
                             rv_store_gp(&g, cur, dst);
                    } else {
                        bool a64 = (nb_rmw == 8u);
                        if (rop == IR_RMW_SUB) {
                            ok = zeus_rv64_emit(b, a64 ? rv64_neg(RV64_T2, val) : rv64_negw(RV64_T2, val));
                            val = RV64_T2;
                        }
                        if (ok) {
                            uint32_t w = 0u;
                            switch (rop) {
                                case IR_RMW_XCHG: w = rv64_amoswap(a64, true, true, dst, val, ptr); break;
                                case IR_RMW_ADD:
                                case IR_RMW_SUB:  w = rv64_amoadd(a64, true, true, dst, val, ptr); break;
                                case IR_RMW_AND:  w = rv64_amoand(a64, true, true, dst, val, ptr); break;
                                case IR_RMW_OR:   w = rv64_amoor(a64, true, true, dst, val, ptr); break;
                                case IR_RMW_XOR:  w = rv64_amoxor(a64, true, true, dst, val, ptr); break;
                            }
                            ok = zeus_rv64_emit(b, w) && rv_store_gp(&g, cur, dst);
                        }
                    }
                    break;
                }

                case IR_CAS: {
                    uint32_t dst = (g.val_reg[cur] >= 0) ? (uint32_t)g.val_reg[cur] : RV64_T0;
                    uint32_t nb_cas = rv_ir_bytes((ZeusIrType)fn->insts[ins->c].type);
                    ok = rv_load_gp(&g, ins->a, RV64_T0) &&
                         zeus_rv64_emit_store_off(b, RV64_T0, RV64_S0, -(int64_t)g.scratch_off, 8u, RV64_T2) &&
                         rv_load_gp(&g, ins->b, RV64_T1) &&
                         zeus_rv64_emit_store_off(b, RV64_T1, RV64_S0, -(int64_t)g.scratch_off + 8, 8u, RV64_T2) &&
                         rv_load_gp(&g, ins->c, RV64_T2) &&
                         zeus_rv64_emit_load_off(b, RV64_T1, RV64_S0, -(int64_t)g.scratch_off + 8, 8u, false, RV64_T0) &&
                         zeus_rv64_emit_load_off(b, RV64_T0, RV64_S0, -(int64_t)g.scratch_off, 8u, false, RV64_T0) &&
                         rv_emit_atomic_cas(b, dst, RV64_T0, RV64_T1, RV64_T2, nb_cas) &&
                         rv_store_gp(&g, cur, dst);
                    break;
                }

                case IR_ATOMIC_LOAD16:
                case IR_ATOMIC_STORE16:
                case IR_ATOMIC_CAS16: {
                    /* RV64G lacks 128-bit atomic instructions (Zacas). C11 16-byte atomics are
                     * lowered in ir_build.c via __zeus_atomic_locks striped spinlocks; never
                     * silently emit non-atomic split 64-bit ld/sd pairs. */
                    ZeusSourceLoc loc = {NULL, fn->src_line, 1u, 0u, 0u};
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "rv64_codegen: 16-byte lock-free atomic opcode %u is unsupported on RV64G (requires Zacas)",
                                   (unsigned)op);
                    ok = false;
                    break;
                }

                case IR_JMP: {
                    uint32_t tbb = ins->a;
                    ok = rv_emit_phi_moves(&g, bb, tbb);
                    if (ok && tbb != bb + 1u) {
                        ok = rv_emit_jmp(&g, tbb);
                    }
                    break;
                }

                case IR_BR: {
                    uint32_t tbb = ins->b;
                    uint32_t fbb = ins->c;
                    bool t_phi = false, f_phi = false;
                    for (uint32_t p = fn->blocks[tbb].first_inst; p != ZEUS_IR_NONE;
                         p = fn->insts[p].next_inst) {
                        if (fn->insts[p].op == IR_PHI) { t_phi = true; break; }
                    }
                    for (uint32_t p = fn->blocks[fbb].first_inst; p != ZEUS_IR_NONE;
                         p = fn->insts[p].next_inst) {
                        if (fn->insts[p].op == IR_PHI) { f_phi = true; break; }
                    }
                    Rv64BrCond b_true = RV64_BR_NE;
                    uint32_t br_r1 = RV64_ZERO, br_r2 = RV64_ZERO;
                    if (g.skip_inst[cur] == 2u) {
                        const ZeusIrInst *ci = &fn->insts[ins->a];
                        if (ci->op == IR_ICMP) {
                            ZeusIrType cty = (ZeusIrType)fn->insts[ci->a].type;
                            ZeusIrCmp cc = (ZeusIrCmp)ci->cmp;
                            uint32_t lhs = rv_get_gp(&g, ci->a, RV64_T0, &ok);
                            uint32_t rhs = rv_get_gp(&g, ci->b, RV64_T1, &ok);
                            if (ok && (cty == IR_I8 || cty == IR_I16)) {
                                bool sgn = (cc == IR_CMP_SLT || cc == IR_CMP_SLE ||
                                            cc == IR_CMP_SGT || cc == IR_CMP_SGE);
                                ok = rv_emit_extend(b, RV64_T0, lhs, cty, sgn) &&
                                     rv_emit_extend(b, RV64_T1, rhs, cty, sgn);
                                lhs = RV64_T0;
                                rhs = RV64_T1;
                            } else if (ok && cty == IR_I32) {
                                if (!rv_val_is_canon_i32(fn, ci->a)) {
                                    ok = rv_emit(&g, rv64_sextw(RV64_T0, lhs));
                                    lhs = RV64_T0;
                                }
                                if (ok && !rv_val_is_canon_i32(fn, ci->b)) {
                                    ok = rv_emit(&g, rv64_sextw(RV64_T1, rhs));
                                    rhs = RV64_T1;
                                }
                            }
                            if (!ok) { break; }
                            switch (cc) {
                                case IR_CMP_EQ:  b_true = RV64_BR_EQ;  br_r1 = lhs; br_r2 = rhs; break;
                                case IR_CMP_NE:  b_true = RV64_BR_NE;  br_r1 = lhs; br_r2 = rhs; break;
                                case IR_CMP_SLT: b_true = RV64_BR_LT;  br_r1 = lhs; br_r2 = rhs; break;
                                case IR_CMP_SGE: b_true = RV64_BR_GE;  br_r1 = lhs; br_r2 = rhs; break;
                                case IR_CMP_SGT: b_true = RV64_BR_LT;  br_r1 = rhs; br_r2 = lhs; break;
                                case IR_CMP_SLE: b_true = RV64_BR_GE;  br_r1 = rhs; br_r2 = lhs; break;
                                case IR_CMP_ULT: b_true = RV64_BR_LTU; br_r1 = lhs; br_r2 = rhs; break;
                                case IR_CMP_UGE: b_true = RV64_BR_GEU; br_r1 = lhs; br_r2 = rhs; break;
                                case IR_CMP_UGT: b_true = RV64_BR_LTU; br_r1 = rhs; br_r2 = lhs; break;
                                case IR_CMP_ULE: b_true = RV64_BR_GEU; br_r1 = rhs; br_r2 = lhs; break;
                            }
                        } else {
                            /* Fused IR_FCMP(NE): feq t0, fa, fb; branch BEQ t0, zero */
                            bool cf64 = (fn->insts[ci->a].type == IR_F64);
                            uint32_t fa = rv_get_fp(&g, ci->a, RV64_FT0, &ok);
                            uint32_t fb = rv_get_fp(&g, ci->b, RV64_FT1, &ok);
                            ok = ok && rv_emit(&g, rv64_feq(cf64, RV64_T0, fa, fb));
                            if (!ok) { break; }
                            b_true = RV64_BR_EQ;
                            br_r1 = RV64_T0;
                            br_r2 = RV64_ZERO;
                        }
                    } else {
                        br_r1 = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                        if (!ok) { break; }
                        b_true = RV64_BR_NE;
                        br_r2 = RV64_ZERO;
                    }
                    Rv64BrCond b_false = (Rv64BrCond)((uint32_t)b_true ^ 1u);
                    if (!t_phi && !f_phi) {
                        if (fbb == bb + 1u) {
                            ok = rv_emit_cond_br(&g, b_true, br_r1, br_r2, tbb);
                        } else if (tbb == bb + 1u) {
                            ok = rv_emit_cond_br(&g, b_false, br_r1, br_r2, fbb);
                        } else {
                            ok = rv_emit_cond_br(&g, b_true, br_r1, br_r2, tbb) &&
                                 rv_emit_jmp(&g, fbb);
                        }
                    } else if (!t_phi) {
                        ok = rv_emit_cond_br(&g, b_true, br_r1, br_r2, tbb) &&
                             rv_emit_phi_moves(&g, bb, fbb) &&
                             (fbb == bb + 1u ? true : rv_emit_jmp(&g, fbb));
                    } else if (!f_phi) {
                        ok = rv_emit_cond_br(&g, b_false, br_r1, br_r2, fbb) &&
                             rv_emit_phi_moves(&g, bb, tbb) &&
                             (tbb == bb + 1u ? true : rv_emit_jmp(&g, tbb));
                    } else {
                        /* Both edges have PHIs: branch on false around true-edge PHI moves */
                        if (g.use_long_br) {
                            ok = zeus_rv64_emit(b, rv64_branch(b_true, br_r1, br_r2, 8));
                            size_t j_f = b->len;
                            ok = ok && zeus_rv64_emit(b, rv64_j(0)) &&
                                 rv_emit_phi_moves(&g, bb, tbb) &&
                                 rv_emit_jmp(&g, tbb);
                            size_t f_pc = b->len;
                            if (ok && !zeus_rv64_patch_jal(b, j_f, (int64_t)f_pc - (int64_t)j_f)) {
                                ZeusSourceLoc loc = {NULL, fn->src_line, 1u, 0u, 0u};
                                zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "rv64: PHI branch target out of range");
                                ok = false;
                            }
                        } else {
                            size_t br_f = b->len;
                            ok = zeus_rv64_emit(b, rv64_branch(b_false, br_r1, br_r2, 0)) &&
                                 rv_emit_phi_moves(&g, bb, tbb) &&
                                 rv_emit_jmp(&g, tbb);
                            size_t f_pc = b->len;
                            if (ok && !zeus_rv64_patch_branch(b, br_f, (int64_t)f_pc - (int64_t)br_f)) {
                                ZeusSourceLoc loc = {NULL, fn->src_line, 1u, 0u, 0u};
                                zeus_diag_emit(diags, ZEUS_DIAG_ERROR, loc, "rv64: PHI branch target out of range");
                                ok = false;
                            }
                        }
                        ok = ok && rv_emit_phi_moves(&g, bb, fbb) &&
                             (fbb == bb + 1u ? true : rv_emit_jmp(&g, fbb));
                    }
                    break;
                }

                case IR_SWITCH:
                    ok = rv_emit_switch(&g, bb, ins);
                    break;

                case IR_INDIRECT_BR: {
                    uint32_t addr = rv_get_gp(&g, ins->a, RV64_T0, &ok);
                    ok = ok && zeus_rv64_emit(b, rv64_jr(addr));
                    break;
                }

                case IR_RET: {
                    if (fn->ret_abi.kind == ABI_SCALAR) {
                        if (ins->a != ZEUS_IR_NONE && fn->ret_type != IR_VOID) {
                            if (zeus_ir_type_is_float(fn->ret_type)) {
                                ok = rv_load_fp(&g, ins->a, RV64_FA0);
                            } else {
                                ok = rv_load_gp(&g, ins->a, RV64_A0) &&
                                     rv_emit_abi_scalar_ext(b, RV64_A0, RV64_A0, &fn->ret_abi);
                            }
                        }
                    } else if (fn->ret_abi.kind == ABI_STRUCT_HFA && ins->a != ZEUS_IR_NONE) {
                        ok = rv_load_gp(&g, ins->a, RV64_T1);
                        for (uint32_t k = 0u; k < fn->ret_abi.rv_fp_cnt && ok; k++) {
                            ok = zeus_rv64_emit_fload_off(b, RV64_FA0 + k, RV64_T1,
                                                         (int64_t)fn->ret_abi.rv_fp_off[k],
                                                         fn->ret_abi.rv_fp_sz[k] == 8u, RV64_T2);
                        }
                        if (ok && fn->ret_abi.rv_int_cnt > 0u) {
                            bool sgn = (fn->ret_abi.rv_int_sz == 4u) ? true : fn->ret_abi.rv_int_signed;
                            ok = zeus_rv64_emit_load_off(b, RV64_A0, RV64_T1,
                                                        (int64_t)fn->ret_abi.rv_int_off,
                                                        fn->ret_abi.rv_int_sz, sgn, RV64_T2);
                        }
                    } else if (fn->ret_abi.kind == ABI_STRUCT_REGS && ins->a != ZEUS_IR_NONE) {
                        uint32_t rsz = fn->ret_abi.size;
                        ok = rv_load_gp(&g, ins->a, RV64_T1);
                        if (ok && rsz >= 8u) {
                            ok = zeus_rv64_emit(b, rv64_ld(RV64_A0, RV64_T1, 0));
                        } else if (ok && rsz > 0u) {
                            ok = zeus_rv64_emit(b, rv64_addi(RV64_A0, RV64_ZERO, 0));
                            for (uint32_t bi = rsz; bi-- > 0u && ok;) {
                                ok = zeus_rv64_emit(b, rv64_slli(RV64_A0, RV64_A0, 8u)) &&
                                     zeus_rv64_emit(b, rv64_lbu(RV64_T2, RV64_T1, (int32_t)bi)) &&
                                     zeus_rv64_emit(b, rv64_or(RV64_A0, RV64_A0, RV64_T2));
                            }
                        }
                        if (ok && rsz > 8u) {
                            uint32_t hi = rsz - 8u;
                            if (hi >= 8u) {
                                ok = zeus_rv64_emit(b, rv64_ld(RV64_A1, RV64_T1, 8));
                            } else {
                                ok = zeus_rv64_emit(b, rv64_addi(RV64_A1, RV64_ZERO, 0));
                                for (uint32_t bi = hi; bi-- > 0u && ok;) {
                                    ok = zeus_rv64_emit(b, rv64_slli(RV64_A1, RV64_A1, 8u)) &&
                                         zeus_rv64_emit(b, rv64_lbu(RV64_T2, RV64_T1, (int32_t)(8u + bi))) &&
                                         zeus_rv64_emit(b, rv64_or(RV64_A1, RV64_A1, RV64_T2));
                                }
                            }
                        }
                    } else if (fn->ret_abi.kind == ABI_STRUCT_INDIRECT && ins->a != ZEUS_IR_NONE) {
                        ok = rv_load_gp(&g, ins->a, RV64_T1) &&
                             zeus_rv64_emit_load_off(b, RV64_A0, RV64_S0, -(int64_t)g.sret_off,
                                                    8u, false, RV64_T2) &&
                             rv_emit_memcpy_fixed(b, RV64_A0, 0, RV64_T1, 0,
                                                  fn->ret_abi.size, RV64_T0, RV64_T2);
                    }
                    ok = ok && rv_emit_epilogue(&g);
                    break;
                }

                case IR_TRAP:
                case IR_UNREACHABLE:
                    ok = rv_emit(&g, rv64_ebreak());
                    break;

                default: {
                    ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                    zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                   "rv64_codegen: unsupported IR opcode %u in '%s'",
                                   (unsigned)op, fn->name.ptr);
                    ok = false;
                    break;
                }
            }
        }
    }

    if (!ok && g.short_br_overflow && !g.use_long_br) {
        g.use_long_br = true;
        goto retry_emit;
    }

    /* 5. Patch all intra-function branch / JAL / jump-table fixups */
    for (size_t i = 0u; i < g.fix_cnt && ok; i++) {
        const Rv64BranchFix *fx = &g.fixes[i];
        size_t tgt = g.bb_off[fx->target_bb];
        if (fx->kind == RV64_FIX_BRANCH) {
            int64_t delta = (int64_t)tgt - (int64_t)fx->code_off;
            if (!zeus_rv64_patch_branch(b, fx->code_off, delta)) {
                if (!g.use_long_br) {
                    g.use_long_br = true;
                    goto retry_emit;
                }
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                               "rv64_codegen: conditional branch out of +-4KiB range in '%s'",
                               fn->name.ptr);
                ok = false;
            }
        } else if (fx->kind == RV64_FIX_JAL) {
            int64_t delta = (int64_t)tgt - (int64_t)fx->code_off;
            if (!zeus_rv64_patch_jal(b, fx->code_off, delta)) {
                ZeusSourceLoc loc = {NULL, 0u, 0u, 0u, 0u};
                zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                               "rv64_codegen: JAL jump out of +-1MiB range in '%s'",
                               fn->name.ptr);
                ok = false;
            }
        } else if (fx->kind == RV64_FIX_JTAB32) {
            int64_t delta = (int64_t)tgt - (int64_t)fx->base_off;
            ok = zeus_buf_patch_le32(b, fx->code_off, (uint32_t)(int32_t)delta);
        }
    }

    /* 6. Record unwind & DWARF debug info */
    if (ok) {
        ZeusObjFuncInfo fi;
        memset(&fi, 0, sizeof(fi));
        fi.sym_idx = fn_sym;
        fi.code_off = (uint32_t)fn_start;
        fi.code_size = (uint32_t)(b->len - fn_start);
        fi.frame_size = total_frame;
        fi.cfa_off = g.va_area;
        fi.prolog_size = (uint32_t)(prolog_end - fn_start);
        fi.src_line = fn->src_line;
        fi.has_fp = !g.is_frameless;
        fi.fb_dwarf_reg = g.is_frameless ? RV64_SP : RV64_S0;
        fi.fb_is_breg = false;
        fi.fb_offset = 0;
        fi.ret_type_idx = obj->emit_debug_info ? zeus_dwarf_intern_type(obj, fn->c_ret_type) : UINT32_MAX;
        if (obj->emit_debug_info && fn->dbg_var_count > 0u) {
            fi.var_start = obj->dbg_var_count;
            uint32_t added = 0u;
            for (uint32_t vi = 0u; vi < fn->dbg_var_count; vi++) {
                const ZeusIrDbgVar *iv = &fn->dbg_vars[vi];
                uint32_t tidx = zeus_dwarf_intern_type(obj, iv->c_type);
                if (tidx == UINT32_MAX) { continue; }
                ZeusObjDbgVar dv;
                memset(&dv, 0, sizeof(dv));
                dv.name = iv->name.ptr;
                dv.type_idx = tidx;
                dv.decl_line = iv->decl_line;
                dv.is_param = iv->is_param;
                if (iv->alloca_id != ZEUS_IR_NONE && iv->alloca_id < ninst &&
                    g.alloca_off[iv->alloca_id] > 0) {
                    dv.loc_kind = ZEUS_DBG_LOC_FBREG;
                    dv.loc_offset = -g.alloca_off[iv->alloca_id];
                } else if (iv->ssa_val != ZEUS_IR_NONE && iv->ssa_val < ninst) {
                    uint32_t sv = rv_alias_val(fn, iv->ssa_val);
                    if (g.val_reg[sv] >= 0) {
                        dv.loc_kind = ZEUS_DBG_LOC_REG;
                        dv.dwarf_reg = (uint32_t)g.val_reg[sv];
                    } else if (g.val_freg[sv] >= 0) {
                        dv.loc_kind = ZEUS_DBG_LOC_REG;
                        dv.dwarf_reg = 32u + (uint32_t)g.val_freg[sv];
                    } else if (g.val_off[sv] > 0) {
                        dv.loc_kind = ZEUS_DBG_LOC_FBREG;
                        dv.loc_offset = -g.val_off[sv];
                    }
                }
                if (dv.loc_kind != ZEUS_DBG_LOC_NONE && zeus_obj_add_dbg_var(obj, &dv)) {
                    added++;
                }
            }
            fi.var_count = added;
        }
        (void)zeus_obj_add_func_info(obj, &fi);
    }

    free(g.fixes);
    if (param_locs != param_stack) { free(param_locs); }
    if (has_ra) { zeus_regalloc_free(&ra); }
    free(g.val_reg);
    free(g.val_freg);
    free(g.use_cnt);
    free(g.skip_inst);
    free(g.val_off);
    free(g.alloca_off);
    free(g.bb_off);
    return ok;
}

/* =========================================================================
 * Module-Level Entry Point
 * ========================================================================= */

static bool rv64_emit_data_list(const ZeusIrData *head, ZeusObjImage *obj) {
    for (const ZeusIrData *d = head; d != NULL; d = d->next) {
        if (!d->is_defined) {
            uint32_t sidx = zeus_obj_intern_sym(obj, d->name);
            if (sidx == UINT32_MAX) { return false; }
            if (d->is_tls) { obj->syms[sidx].is_tls = true; }
            continue;
        }
        uint32_t al = d->align > 0u ? d->align : 1u;
        ZeusSectionKind sec = ZEUS_SEC_DATA;
        uint64_t off = 0u;
        if (d->is_tls) {
            if (al > obj->tls_align) { obj->tls_align = al; }
            if (d->bytes != NULL) {
                sec = ZEUS_SEC_TDATA;
                if (!zeus_buf_align_zero(&obj->tdata, al)) { return false; }
                off = obj->tdata.len;
                if (d->len > 0u && !zeus_buf_push_bytes(&obj->tdata, d->bytes, d->len)) {
                    return false;
                }
            } else {
                sec = ZEUS_SEC_TBSS;
                uint64_t aligned = 0u;
                if (!zeus_align_up_u64(obj->tbss_size, al, &aligned)) { return false; }
                off = aligned;
                obj->tbss_size = aligned + (uint64_t)d->len;
            }
        } else if (d->is_rodata && d->relocs == NULL) {
            sec = ZEUS_SEC_RODATA;
            if (al > obj->rodata_align) { obj->rodata_align = al; }
            if (!zeus_buf_align_zero(&obj->rodata, al)) { return false; }
            off = obj->rodata.len;
            if (d->len > 0u && d->bytes != NULL &&
                !zeus_buf_push_bytes(&obj->rodata, d->bytes, d->len)) {
                return false;
            }
        } else if (d->bytes == NULL && d->relocs == NULL) {
            sec = ZEUS_SEC_BSS;
            if (al > obj->bss_align) { obj->bss_align = al; }
            uint64_t aligned = 0u;
            if (!zeus_align_up_u64(obj->bss_size, al, &aligned)) { return false; }
            off = aligned;
            obj->bss_size = aligned + (uint64_t)d->len;
        } else {
            sec = ZEUS_SEC_DATA;
            if (al > obj->data_align) { obj->data_align = al; }
            if (!zeus_buf_align_zero(&obj->data, al)) { return false; }
            off = obj->data.len;
            if (d->bytes != NULL && d->len > 0u) {
                if (!zeus_buf_push_bytes(&obj->data, d->bytes, d->len)) { return false; }
            } else if (d->len > 0u) {
                if (!zeus_buf_push_zero(&obj->data, d->len)) { return false; }
            }
        }
        uint32_t sidx = zeus_obj_define_sym(obj, d->name, sec, off, !d->is_static);
        if (sidx == UINT32_MAX) { return false; }
        if (d->is_weak) { obj->syms[sidx].is_weak = true; }
        if (d->is_tls)  { obj->syms[sidx].is_tls = true; }
        if (d->visibility == 2u) { obj->syms[sidx].is_hidden = true; obj->syms[sidx].vis_explicit = true; }
        else if (d->visibility == 3u) { obj->syms[sidx].is_protected = true; obj->syms[sidx].vis_explicit = true; }
        else if (d->visibility == 1u) { obj->syms[sidx].vis_explicit = true; }

        for (const ZeusIrDataReloc *r = d->relocs; r != NULL; r = r->next) {
            uint32_t rsym = zeus_obj_intern_sym(obj, r->sym);
            if (rsym == UINT32_MAX) { return false; }
            if (!zeus_obj_add_reloc(obj, sec, off + r->offset, rsym, ZEUS_RELOC_ABS64, r->addend)) {
                return false;
            }
        }
    }
    return true;
}

bool zeus_rv64_stream_emit_data(const ZeusIrData *rodata, const ZeusIrData *globals,
                               ZeusObjImage *out_obj) {
    return rv64_emit_data_list(rodata, out_obj) && rv64_emit_data_list(globals, out_obj);
}

bool zeus_rv64_stream_emit_func(const ZeusIrFunc *fn, const ZeusTarget *target,
                               ZeusOptLevel opt_level, ZeusDiagList *diags,
                               ZeusObjImage *out_obj) {
    ZEUS_ASSERT(fn != NULL && target != NULL && diags != NULL && out_obj != NULL);
    if (!fn->is_defined) { return true; }
    return rv64_emit_func(target, fn, opt_level, 0u, diags, out_obj);
}

bool zeus_rv64_codegen(const ZeusIrModule *mod, ZeusOptLevel opt_level,
                      ZeusDiagList *diags, ZeusObjImage *out_obj) {
    ZEUS_ASSERT(mod != NULL && diags != NULL && out_obj != NULL);
    zeus_obj_reserve_syms(out_obj, mod->func_count + mod->global_count + mod->rodata_count + 16u);
    if (!rv64_emit_data_list(mod->rodata, out_obj) ||
        !rv64_emit_data_list(mod->globals, out_obj)) {
        return false;
    }
    uint16_t inline_math_mask = zeus_compute_inline_math_mask(mod, opt_level);
    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (!fn->is_defined) {
            continue;
        }
        if (!rv64_emit_func(mod->target, fn, opt_level, inline_math_mask, diags, out_obj)) {
            return false;
        }
    }
    return true;
}
