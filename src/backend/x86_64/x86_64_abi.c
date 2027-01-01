#include "backend/x86_64/x86_64_internal.h"

const uint32_t zeus_x64_sysv_gp_args[6] = {
    X64_RDI, X64_RSI, X64_RDX, X64_RCX, X64_R8, X64_R9
};
const uint32_t zeus_x64_win64_gp_args[4] = {
    X64_RCX, X64_RDX, X64_R8, X64_R9
};

uint32_t zeus_x64_compute_arg_locs(const ZeusTarget *target, bool has_sret,
                                     const ZeusAbiType *abis, uint32_t arg_count,
                                     bool is_variadic, uint32_t fixed_count,
                                     X64ArgLoc *out_locs, uint32_t *out_ngp, uint32_t *out_nfp) {
    bool is_win = (target->abi == ZEUS_ABI_X86_64_WIN64);
    uint32_t ngp = has_sret ? 1u : 0u;
    uint32_t nfp = 0u;
    uint32_t stk = is_win ? 32u : 0u; /* Win64 mandatory 32-byte home/shadow space */

    for (uint32_t i = 0u; i < arg_count; i++) {
        const ZeusAbiType *a = &abis[i];
        X64ArgLoc loc;
        memset(&loc, 0, sizeof(loc));
        bool is_va = is_variadic && (i >= fixed_count);

        if (is_win) {
            uint32_t slot = ngp; /* Win64 shares 4 slots across GP & XMM */
            if (a->kind == ABI_SCALAR) {
                bool fp = zeus_ir_type_is_float((ZeusIrType)a->scalar_ty);
                loc.size = ir_type_bytes((ZeusIrType)a->scalar_ty);
                loc.is_f64 = (a->scalar_ty == IR_F64);
                if (slot < 4u) {
                    ngp++;
                    if (fp) {
                        loc.kind = X64_ARG_FP;
                        loc.reg[0] = slot;
                        if (is_va) {
                            loc.win_dup_gp = true;
                            loc.win_gp_reg = zeus_x64_win64_gp_args[slot];
                        }
                    } else {
                        loc.kind = X64_ARG_GP;
                        loc.reg[0] = zeus_x64_win64_gp_args[slot];
                    }
                } else {
                    loc.kind = X64_ARG_STACK_SCALAR;
                    loc.stack_off = stk;
                    stk += 8u;
                }
            } else if (a->kind == ABI_STRUCT_REGS &&
                       !(a->sysv_eb[0] == 2u && a->sysv_eb[1] == 3u)) {
                loc.size = a->size;
                if (slot < 4u) {
                    ngp++;
                    loc.kind = X64_ARG_GP;
                    loc.reg[0] = zeus_x64_win64_gp_args[slot];
                } else {
                    loc.kind = X64_ARG_STACK_MEM;
                    loc.stack_off = stk;
                    stk += 8u;
                }
            } else {
                loc.size = a->size;
                if (slot < 4u) {
                    ngp++;
                    loc.kind = X64_ARG_WIN_PTR;
                    loc.reg[0] = zeus_x64_win64_gp_args[slot];
                } else {
                    loc.kind = X64_ARG_STACK_SCALAR;
                    loc.stack_off = stk;
                    stk += 8u;
                }
            }
        } else {
            /* SysV AMD64 ABI */
            if (a->kind == ABI_SCALAR) {
                bool fp = zeus_ir_type_is_float((ZeusIrType)a->scalar_ty);
                loc.size = ir_type_bytes((ZeusIrType)a->scalar_ty);
                loc.is_f64 = (a->scalar_ty == IR_F64);
                if (fp && nfp < 8u) {
                    loc.kind = X64_ARG_FP;
                    loc.reg[0] = nfp++;
                } else if (!fp && ngp < 6u) {
                    loc.kind = X64_ARG_GP;
                    loc.reg[0] = zeus_x64_sysv_gp_args[ngp++];
                } else {
                    loc.kind = X64_ARG_STACK_SCALAR;
                    loc.stack_off = stk;
                    stk += 8u;
                }
            } else if (a->kind == ABI_STRUCT_REGS) {
                bool is_xmm128 = (a->sysv_eb[0] == 2u && a->sysv_eb[1] == 3u);
                uint32_t need_gp = (a->sysv_eb[0] == 1u ? 1u : 0u) + (a->sysv_eb[1] == 1u ? 1u : 0u);
                uint32_t need_fp = is_xmm128
                                       ? 1u
                                       : ((a->sysv_eb[0] == 2u ? 1u : 0u) + (a->sysv_eb[1] == 2u ? 1u : 0u));
                loc.size = a->size;
                if (ngp + need_gp <= 6u && nfp + need_fp <= 8u) {
                    loc.kind = X64_ARG_SYSV_STRUCT;
                    if (is_xmm128) {
                        loc.eb_cnt = 1u;
                        loc.eb_cls[0] = 3u; /* Full 128-bit XMM (SSE+SSEUP) */
                        loc.reg[0] = nfp++;
                    } else {
                        loc.eb_cnt = (a->size > 8u) ? 2u : (a->size > 0u ? 1u : 0u);
                        for (uint32_t e = 0u; e < loc.eb_cnt; e++) {
                            loc.eb_cls[e] = a->sysv_eb[e];
                            if (a->sysv_eb[e] == 2u) {
                                loc.reg[e] = nfp++;
                            } else {
                                loc.reg[e] = zeus_x64_sysv_gp_args[ngp++];
                            }
                        }
                    }
                } else {
                    uint32_t al = a->align > 8u ? a->align : 8u;
                    stk = align_u32(stk, al);
                    loc.kind = X64_ARG_STACK_MEM;
                    loc.stack_off = stk;
                    stk += align_u32(a->size > 0u ? a->size : 8u, 8u);
                }
            } else {
                /* SysV > 16B struct, packed/unaligned struct, or x87 long double: MEMORY class */
                uint32_t al = a->align > 8u ? a->align : 8u;
                stk = align_u32(stk, al);
                loc.kind = X64_ARG_STACK_MEM;
                loc.size = a->size;
                loc.stack_off = stk;
                stk += align_u32(a->size > 0u ? a->size : 8u, 8u);
            }
        }
        if (out_locs != NULL) { out_locs[i] = loc; }
    }

    if (out_ngp != NULL) { *out_ngp = ngp; }
    if (out_nfp != NULL) { *out_nfp = nfp; }
    return stk;
}


bool zeus_x64_load_val_gp(const X64FnGen *g, uint32_t id, uint32_t reg) {
    const ZeusIrInst *ins = &g->fn->insts[id];
    ZeusBuf *b = &g->obj->text;
    int8_t vr = eff_val_reg(g, id);
    if (vr >= 0) {
        if ((uint32_t)vr != reg) {
            return x64_mov_rr(b, true, reg, (uint32_t)vr);
        }
        return true;
    }
    if (ins->op == IR_CONST_I) {
        uint64_t v = ir_type_is_64((ZeusIrType)ins->type) ? ins->imm_u64 : (uint32_t)ins->imm_u64;
        return x64_mov_ri64(b, reg, v);
    }
    uint64_t pv = 0u;
    if (zeus_x64_is_remat_inttoptr_const(g->fn, id, &pv)) {
        return x64_mov_ri64(b, reg, pv);
    }
    if (ins->op == IR_CONST_F) {
        if (ins->type == IR_F32) {
            float fv = (float)ins->imm_f64;
            uint32_t bits = 0u;
            memcpy(&bits, &fv, 4u);
            return x64_mov_ri32(b, reg, bits);
        }
        uint64_t bits = 0u;
        memcpy(&bits, &ins->imm_f64, 8u);
        return x64_mov_ri64(b, reg, bits);
    }
    if (ins->op == IR_PTRTOINT && ins->a < g->fn->inst_count &&
        g->fn->insts[ins->a].op == IR_ALLOCA) {
        const ZeusIrInst *al = &g->fn->insts[ins->a];
        if (al->a > 16u && (al->a & (al->a - 1u)) == 0u) {
            return x64_lea_mem(b, reg, X64_RBP, -g->alloca_off[ins->a] + (int32_t)(al->a - 16u)) &&
                   x64_and_ri32(b, true, reg, -(int32_t)al->a);
        }
        return x64_lea_mem(b, reg, X64_RBP, -g->alloca_off[ins->a]);
    }
    if (ins->op == IR_ALLOCA) {
        if (ins->a > 16u && (ins->a & (ins->a - 1u)) == 0u) {
            return x64_lea_mem(b, reg, X64_RBP, -g->alloca_off[id] + (int32_t)(ins->a - 16u)) &&
                   x64_and_ri32(b, true, reg, -(int32_t)ins->a);
        }
        return x64_lea_mem(b, reg, X64_RBP, -g->alloca_off[id]);
    }
    int8_t vx = eff_val_xmm(g, id);
    if (vx >= 0) {
        return x64_mov_xmm_to_gp(b, true, reg, (uint32_t)vx);
    }
    return x64_load_mem(b, 8u, false, reg, X64_RBP, -g->val_off[id]);
}

bool zeus_x64_store_val_gp(const X64FnGen *g, uint32_t id, uint32_t reg) {
    ZeusBuf *b = &g->obj->text;
    if (g->val_reg[id] >= 0) {
        if ((uint32_t)g->val_reg[id] != reg) {
            return x64_mov_rr(b, true, (uint32_t)g->val_reg[id], reg);
        }
        return true;
    }
    if (g->val_xmm[id] >= 0) {
        return x64_mov_gp_to_xmm(b, true, (uint32_t)g->val_xmm[id], reg);
    }
    return x64_store_mem(b, 8u, reg, X64_RBP, -g->val_off[id]);
}

bool zeus_x64_load_val_fp(const X64FnGen *g, uint32_t id, bool is_f64, uint32_t xmm) {
    const ZeusIrInst *ins = &g->fn->insts[id];
    ZeusBuf *b = &g->obj->text;
    int8_t vx = eff_val_xmm(g, id);
    if (vx >= 0) {
        if ((uint32_t)vx != xmm) {
            return x64_movfp_rr(b, is_f64, xmm, (uint32_t)vx);
        }
        return true;
    }
    if (ins->op == IR_CONST_F) {
        if (!zeus_x64_load_val_gp(g, id, X64_RAX)) { return false; }
        return x64_mov_gp_to_xmm(b, is_f64, xmm, X64_RAX);
    }
    return x64_load_fp(b, is_f64, xmm, X64_RBP, -g->val_off[id]);
}

bool zeus_x64_store_val_fp(const X64FnGen *g, uint32_t id, bool is_f64, uint32_t xmm) {
    ZeusBuf *b = &g->obj->text;
    if (g->val_xmm[id] >= 0) {
        if ((uint32_t)g->val_xmm[id] != xmm) {
            return x64_movfp_rr(b, is_f64, (uint32_t)g->val_xmm[id], xmm);
        }
        return true;
    }
    return x64_store_fp(b, is_f64, xmm, X64_RBP, -g->val_off[id]);
}

bool zeus_x64_load_val_vec(const X64FnGen *g, uint32_t id, uint32_t xmm) {
    ZeusBuf *b = &g->obj->text;
    bool is256 = zeus_ir_type_is_vec256((ZeusIrType)g->fn->insts[id].type);
    if (g->val_xmm[id] >= 0) {
        if ((uint32_t)g->val_xmm[id] != xmm) {
            return is256 ? x64_vmovdqa_rr(b, true, xmm, (uint32_t)g->val_xmm[id])
                         : x64_movfp_rr(b, true, xmm, (uint32_t)g->val_xmm[id]);
        }
        return true;
    }
    return is256 ? x64_vmovdqu_load(b, true, xmm, X64_RBP, -g->val_off[id])
                 : x64_movdqu_load(b, xmm, X64_RBP, -g->val_off[id]);
}

bool zeus_x64_store_val_vec(const X64FnGen *g, uint32_t id, uint32_t xmm) {
    ZeusBuf *b = &g->obj->text;
    bool is256 = zeus_ir_type_is_vec256((ZeusIrType)g->fn->insts[id].type);
    if (g->val_xmm[id] >= 0) {
        if ((uint32_t)g->val_xmm[id] != xmm) {
            return is256 ? x64_vmovdqa_rr(b, true, (uint32_t)g->val_xmm[id], xmm)
                         : x64_movfp_rr(b, true, (uint32_t)g->val_xmm[id], xmm);
        }
        return true;
    }
    return is256 ? x64_vmovdqu_store(b, true, xmm, X64_RBP, -g->val_off[id])
                 : x64_movdqu_store(b, xmm, X64_RBP, -g->val_off[id]);
}

bool zeus_x64_vec_src(const X64FnGen *g, uint32_t id, uint32_t scratch, uint32_t *out_xmm) {
    if (g->val_xmm[id] >= 0) {
        *out_xmm = (uint32_t)g->val_xmm[id];
        return true;
    }
    *out_xmm = scratch;
    return zeus_x64_load_val_vec(g, id, scratch);
}

bool zeus_x64_gp_src(const X64FnGen *g, uint32_t id, uint32_t scratch, uint32_t *out_reg) {
    int8_t vr = eff_val_reg(g, id);
    if (vr >= 0) {
        *out_reg = (uint32_t)vr;
        return true;
    }
    *out_reg = scratch;
    return zeus_x64_load_val_gp(g, id, scratch);
}

bool zeus_x64_fp_src(const X64FnGen *g, uint32_t id, bool is_f64, uint32_t scratch, uint32_t *out_xmm) {
    int8_t vx = eff_val_xmm(g, id);
    if (vx >= 0) {
        *out_xmm = (uint32_t)vx;
        return true;
    }
    *out_xmm = scratch;
    return zeus_x64_load_val_fp(g, id, is_f64, scratch);
}


bool zeus_x64_has_phi_moves(const X64FnGen *g, uint32_t pred_bb, uint32_t succ_bb) {
    for (uint32_t cur = g->fn->blocks[succ_bb].first_inst; cur != ZEUS_IR_NONE;
         cur = g->fn->insts[cur].next_inst) {
        const ZeusIrInst *phi = &g->fn->insts[cur];
        if (phi->op != IR_PHI) { break; }
        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
            if (g->fn->arg_pool[phi->arg_start + k] == pred_bb) {
                uint32_t src = g->fn->arg_pool[phi->arg_start + k + 1u];
                if (src != ZEUS_IR_NONE && src != cur) {
                    if (g->val_reg[cur] < 0 && g->val_xmm[cur] < 0 && g->val_off[cur] == 0) {
                        break;
                    }
                    int8_t sr = eff_val_reg(g, src);
                    if (g->val_reg[cur] >= 0 && sr == g->val_reg[cur]) { break; }
                    int8_t sx = eff_val_xmm(g, src);
                    if (g->val_xmm[cur] >= 0 && sx == g->val_xmm[cur]) { break; }
                    if (g->val_reg[cur] < 0 && g->val_xmm[cur] < 0 &&
                        sr < 0 && sx < 0 &&
                        g->val_off[cur] > 0 && g->val_off[cur] == g->val_off[src]) {
                        break;
                    }
                    return true;
                }
                break;
            }
        }
    }
    return false;
}


bool zeus_x64_emit_memcpy_inline(ZeusBuf *b, uint32_t dst_reg, uint32_t src_reg, uint32_t nbytes) {
    /* Uses R11 as temp; preserves dst_reg and src_reg (must not be R11 or RSP) */
    if (nbytes > 64u) {
        if (!x64_push(b, X64_RCX) ||
            !x64_push(b, X64_RSI) ||
            !x64_push(b, X64_RDI) ||
            !x64_mov_rr(b, true, X64_R11, src_reg) ||
            !x64_mov_rr(b, true, X64_RDI, dst_reg) ||
            !x64_mov_rr(b, true, X64_RSI, X64_R11) ||
            !x64_mov_ri32(b, X64_RCX, nbytes) ||
            !zeus_buf_push_u8(b, 0xf3u) || /* rep movsb */
            !zeus_buf_push_u8(b, 0xa4u) ||
            !x64_pop(b, X64_RDI) ||
            !x64_pop(b, X64_RSI) ||
            !x64_pop(b, X64_RCX)) {
            return false;
        }
        return true;
    }
    uint32_t off = 0u;
    while (off + 8u <= nbytes) {
        if (!x64_load_mem(b, 8u, false, X64_R11, src_reg, (int32_t)off) ||
            !x64_store_mem(b, 8u, X64_R11, dst_reg, (int32_t)off)) {
            return false;
        }
        off += 8u;
    }
    while (off + 4u <= nbytes) {
        if (!x64_load_mem(b, 4u, false, X64_R11, src_reg, (int32_t)off) ||
            !x64_store_mem(b, 4u, X64_R11, dst_reg, (int32_t)off)) {
            return false;
        }
        off += 4u;
    }
    while (off < nbytes) {
        if (!x64_load_mem(b, 1u, false, X64_R11, src_reg, (int32_t)off) ||
            !x64_store_mem(b, 1u, X64_R11, dst_reg, (int32_t)off)) {
            return false;
        }
        off += 1u;
    }
    return true;
}

bool zeus_x64_emit_extend_narrow(ZeusBuf *b, ZeusIrType ty, bool is_signed, uint32_t reg) {
    if (ty == IR_I8) {
        return is_signed ? x64_movsx_rr(b, false, 1u, reg, reg)
                         : x64_movzx_rr(b, 1u, reg, reg);
    }
    if (ty == IR_I16) {
        return is_signed ? x64_movsx_rr(b, false, 2u, reg, reg)
                         : x64_movzx_rr(b, 2u, reg, reg);
    }
    return true;
}


/* Parallel-copy PHI resolution for edge pred_bb -> succ_bb:
 * resolves GP and FP/128-bit vector PHIs per register class with full 128-bit
 * preservation for vector PHIs, using X64_R11 / X64_XMM1 scratch to break cycles
 * of any length (register-only, spilled-memory, or mixed) with zero stack traffic! */
typedef struct X64PhiMove {
    uint32_t dst_id;
    uint32_t src_id;
    int8_t dst_reg;
    int8_t src_reg;
    bool is_fp;
    bool is_vec;
    bool is_vec256;
    bool is_f64;
    bool done;
} X64PhiMove;

static bool x64_phi_move_reads_dst(const X64FnGen *g, const X64PhiMove *reader,
                                   const X64PhiMove *writer) {
    if (writer->dst_reg >= 0) {
        return reader->src_reg == writer->dst_reg;
    }
    if (reader->src_reg >= 0) { return false; }
    int32_t doff = g->val_off[writer->dst_id];
    int32_t soff = g->val_off[reader->src_id];
    return doff > 0 && doff == soff;
}

static bool emit_x64_phi_single_move(const X64FnGen *g, const X64PhiMove *mv, bool is_fp) {
    ZeusBuf *b = &g->obj->text;
    if (mv->dst_reg >= 0) {
        uint32_t dr = (uint32_t)mv->dst_reg;
        if (is_fp) {
            if (mv->is_vec) {
                if (mv->src_reg >= 0) {
                    return mv->is_vec256
                               ? x64_vmovdqa_rr(b, true, dr, (uint32_t)mv->src_reg)
                               : x64_movdqa_rr(b, dr, (uint32_t)mv->src_reg);
                }
                return zeus_x64_load_val_vec(g, mv->src_id, dr);
            }
            if (mv->src_reg >= 0) {
                return x64_movfp_rr(b, mv->is_f64, dr, (uint32_t)mv->src_reg);
            }
            return zeus_x64_load_val_fp(g, mv->src_id, mv->is_f64, dr);
        }
        if (mv->src_reg >= 0) {
            return x64_mov_rr(b, true, dr, (uint32_t)mv->src_reg);
        }
        return zeus_x64_load_val_gp(g, mv->src_id, dr);
    }
    /* Spilled destination */
    if (is_fp) {
        if (mv->is_vec) {
            uint32_t sr = X64_XMM0;
            if (mv->src_reg >= 0) {
                sr = (uint32_t)mv->src_reg;
            } else if (!zeus_x64_load_val_vec(g, mv->src_id, X64_XMM0)) {
                return false;
            }
            return zeus_x64_store_val_vec(g, mv->dst_id, sr);
        }
        uint32_t sr = X64_XMM0;
        if (mv->src_reg >= 0) {
            sr = (uint32_t)mv->src_reg;
        } else if (!zeus_x64_load_val_fp(g, mv->src_id, mv->is_f64, X64_XMM0)) {
            return false;
        }
        return zeus_x64_store_val_fp(g, mv->dst_id, mv->is_f64, sr);
    }
    uint32_t sr = X64_RAX;
    if (mv->src_reg >= 0) {
        sr = (uint32_t)mv->src_reg;
    } else if (!zeus_x64_load_val_gp(g, mv->src_id, X64_RAX)) {
        return false;
    }
    return zeus_x64_store_val_gp(g, mv->dst_id, sr);
}

static bool emit_x64_phi_class_moves(const X64FnGen *g, X64PhiMove *mvs, uint32_t cnt, bool is_fp) {
    ZeusBuf *b = &g->obj->text;
    for (;;) {
        uint32_t pending = 0u;
        bool progress = false;

        for (uint32_t i = 0u; i < cnt; i++) {
            if (mvs[i].done || mvs[i].is_fp != is_fp) { continue; }
            if ((mvs[i].dst_reg >= 0 && mvs[i].src_reg == mvs[i].dst_reg) ||
                (mvs[i].dst_reg < 0 && mvs[i].src_reg < 0 &&
                 g->val_off[mvs[i].dst_id] > 0 &&
                 g->val_off[mvs[i].dst_id] == g->val_off[mvs[i].src_id])) {
                mvs[i].done = true;
                progress = true;
                continue;
            }
            pending++;

            bool blocked = false;
            for (uint32_t j = 0u; j < cnt; j++) {
                if (i == j || mvs[j].done || mvs[j].is_fp != is_fp) { continue; }
                if (x64_phi_move_reads_dst(g, &mvs[j], &mvs[i])) {
                    blocked = true;
                    break;
                }
            }
            if (!blocked) {
                if (!emit_x64_phi_single_move(g, &mvs[i], is_fp)) { return false; }
                mvs[i].done = true;
                progress = true;
            }
        }

        if (pending == 0u) {
            break;
        }
        if (!progress) {
            /* Pure cycle (register-only, spilled-memory, or mixed): save one source into
             * dedicated scratch (X64_R11 for GP, X64_XMM1 for FP/128-bit vector — neither
             * is ever clobbered by emit_x64_phi_single_move). */
            int8_t scratch = is_fp ? (int8_t)X64_XMM1 : (int8_t)X64_R11;
            for (uint32_t i = 0u; i < cnt; i++) {
                if (mvs[i].done || mvs[i].is_fp != is_fp) { continue; }
                int8_t saved_r = mvs[i].src_reg;
                uint32_t saved_id = mvs[i].src_id;
                if (is_fp) {
                    if (mvs[i].is_vec) {
                        if (saved_r >= 0) {
                            bool cok = mvs[i].is_vec256
                                           ? x64_vmovdqa_rr(b, true, (uint32_t)scratch, (uint32_t)saved_r)
                                           : x64_movdqa_rr(b, (uint32_t)scratch, (uint32_t)saved_r);
                            if (!cok) {
                                return false;
                            }
                        } else if (!zeus_x64_load_val_vec(g, saved_id, (uint32_t)scratch)) {
                            return false;
                        }
                    } else if (saved_r >= 0) {
                        if (!x64_movfp_rr(b, mvs[i].is_f64, (uint32_t)scratch, (uint32_t)saved_r)) {
                            return false;
                        }
                    } else if (!zeus_x64_load_val_fp(g, saved_id, mvs[i].is_f64, (uint32_t)scratch)) {
                        return false;
                    }
                } else {
                    if (saved_r >= 0) {
                        if (!x64_mov_rr(b, true, (uint32_t)scratch, (uint32_t)saved_r)) {
                            return false;
                        }
                    } else if (!zeus_x64_load_val_gp(g, saved_id, (uint32_t)scratch)) {
                        return false;
                    }
                }
                for (uint32_t j = 0u; j < cnt; j++) {
                    if (mvs[j].done || mvs[j].is_fp != is_fp) { continue; }
                    if (saved_r >= 0) {
                        if (mvs[j].src_reg == saved_r) {
                            mvs[j].src_reg = scratch;
                        }
                    } else if (mvs[j].src_reg < 0 && g->val_off[saved_id] > 0 &&
                               g->val_off[mvs[j].src_id] == g->val_off[saved_id]) {
                        mvs[j].src_reg = scratch;
                    }
                }
                break;
            }
        }
    }
    return true;
}

bool zeus_x64_emit_phi_moves(const X64FnGen *g, uint32_t pred_bb, uint32_t succ_bb) {
    X64PhiMove buf[32];
    X64PhiMove *mvs = buf;
    uint32_t cap = 32u, cnt = 0u;

    for (uint32_t cur = g->fn->blocks[succ_bb].first_inst; cur != ZEUS_IR_NONE;
         cur = g->fn->insts[cur].next_inst) {
        const ZeusIrInst *phi = &g->fn->insts[cur];
        if (phi->op != IR_PHI) { break; }
        uint32_t src = ZEUS_IR_NONE;
        for (uint32_t k = 0u; k < phi->arg_count; k += 2u) {
            if (g->fn->arg_pool[phi->arg_start + k] == pred_bb) {
                src = g->fn->arg_pool[phi->arg_start + k + 1u];
                break;
            }
        }
        if (src == ZEUS_IR_NONE || src == cur) { continue; }
        if (g->val_reg[cur] < 0 && g->val_xmm[cur] < 0 && g->val_off[cur] == 0) { continue; }
        ZeusIrType dty = (ZeusIrType)phi->type;
        bool is_vec = zeus_ir_type_is_vec(dty);
        bool is_fp = zeus_ir_type_is_float(dty) || is_vec;
        int8_t dreg = is_fp ? g->val_xmm[cur] : g->val_reg[cur];
        int8_t sreg = is_fp ? eff_val_xmm(g, src) : eff_val_reg(g, src);
        if (dreg >= 0 && sreg == dreg) { continue; }
        if (dreg < 0 && sreg < 0 && g->val_off[cur] > 0 && g->val_off[cur] == g->val_off[src]) {
            continue;
        }
        if (cnt >= cap) {
            uint32_t nc = cap * 2u;
            X64PhiMove *nm = (mvs == buf) ? (X64PhiMove *)malloc(nc * sizeof(X64PhiMove))
                                          : (X64PhiMove *)realloc(mvs, nc * sizeof(X64PhiMove));
            if (nm == NULL) {
                if (mvs != buf) { free(mvs); }
                return false;
            }
            if (mvs == buf) { memcpy(nm, buf, cnt * sizeof(X64PhiMove)); }
            mvs = nm;
            cap = nc;
        }
        mvs[cnt].dst_id = cur;
        mvs[cnt].src_id = src;
        mvs[cnt].dst_reg = dreg;
        mvs[cnt].src_reg = sreg;
        mvs[cnt].is_fp = is_fp;
        mvs[cnt].is_vec = is_vec;
        mvs[cnt].is_vec256 = zeus_ir_type_is_vec256(dty);
        mvs[cnt].is_f64 = (dty == IR_F64);
        mvs[cnt].done = false;
        cnt++;
    }
    if (cnt == 0u) { return true; }

    bool ok = emit_x64_phi_class_moves(g, mvs, cnt, false) &&
              emit_x64_phi_class_moves(g, mvs, cnt, true);
    if (mvs != buf) { free(mvs); }
    return ok;
}

bool zeus_x64_emit_prologue_body(const X64FnGen *g) {
    ZeusBuf *b = &g->obj->text;
    if (!x64_push(b, X64_RBP) || !x64_mov_rr(b, true, X64_RBP, X64_RSP)) { return false; }
    for (uint32_t i = 0u; i < g->saved_cnt; i++) {
        if (!x64_push(b, g->saved_regs[i])) { return false; }
    }
    if (g->frame_size > 0u) {
        if (g->frame_size >= 4096u && g->target->os == ZEUS_OS_DARWIN) {
            /* Darwin x86_64 stack probe: rax = byte size, callq ____chkstk_darwin; subq %rax, %rsp
             * (preserves rsp, rax, and all incoming ABI arg registers). */
            static const char k_chk_darwin[] = "___chkstk_darwin";
            ZeusStr chk_sym = { k_chk_darwin, 16u, zeus_hash_bytes_inline(k_chk_darwin, 16u) };
            uint32_t sidx = zeus_obj_intern_sym(g->obj, chk_sym);
            size_t rel_off = 0u;
            if (!x64_mov_ri64(b, X64_RAX, g->frame_size) ||
                !x64_call_rel32(b, 0, &rel_off) ||
                !zeus_obj_add_reloc(g->obj, ZEUS_SEC_TEXT, rel_off, sidx,
                                    ZEUS_RELOC_X86_64_BRANCH32, 0) ||
                !x64_sub_rr(b, true, X64_RSP, X64_RAX)) {
                return false;
            }
        } else if (g->frame_size >= 4096u &&
                   (g->target->needs_chkstk || g->target->os == ZEUS_OS_LINUX)) {
            /* Inline 4 KiB stack-probe loop for Windows & Linux x86_64 (preserves all arg regs!) */
            if (!x64_mov_ri64(b, X64_RAX, g->frame_size) ||
                !x64_mov_rr(b, true, X64_R10, X64_RSP) ||
                !x64_sub_rr(b, true, X64_R10, X64_RAX) ||
                !x64_mov_ri32(b, X64_RAX, 0u)) {
                return false;
            }
            size_t loop_pos = b->len;
            size_t j_done = 0u;
            if (!x64_sub_ri32(b, true, X64_RSP, 4096) ||
                !x64_cmp_rr(b, true, X64_RSP, X64_R10) ||
                !x64_jcc_rel32(b, X64_CC_BE, 0, &j_done) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0)) {
                return false;
            }
            size_t j_back = 0u;
            if (!x64_jmp_rel32(b, 0, &j_back)) { return false; }
            int32_t back_rel = (int32_t)((int64_t)loop_pos - (int64_t)(j_back + 4u));
            zeus_write_le32(b->data + j_back, (uint32_t)back_rel);
            size_t done_pos = b->len;
            zeus_write_le32(b->data + j_done, (uint32_t)(int32_t)(done_pos - (j_done + 4u)));
            if (!x64_mov_rr(b, true, X64_RSP, X64_R10) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_RSP, 0)) {
                return false;
            }
        } else {
            if (!x64_sub_ri32(b, true, X64_RSP, (int32_t)g->frame_size)) { return false; }
        }
    }
    return true;
}

bool zeus_x64_emit_epilogue_no_ret(const X64FnGen *g) {
    ZeusBuf *b = &g->obj->text;
    if (g->uses_ymm256 && !x64_vzeroupper(b)) { return false; }
    if (g->is_frameless || g->in_shrink_pre) { return true; }
    if (g->fn->has_dyn_alloca) {
        if (!x64_lea_mem(b, X64_RSP, X64_RBP, -(int32_t)(g->saved_cnt * 8u))) { return false; }
    } else if (g->frame_size > 0u) {
        if (!x64_add_ri32(b, true, X64_RSP, (int32_t)g->frame_size)) { return false; }
    }
    for (uint32_t i = g->saved_cnt; i > 0u; i--) {
        if (!x64_pop(b, g->saved_regs[i - 1u])) { return false; }
    }
    return x64_pop(b, X64_RBP);
}

bool zeus_x64_emit_epilogue(const X64FnGen *g) {
    return zeus_x64_emit_epilogue_no_ret(g) && x64_ret(&g->obj->text);
}


bool zeus_x64_emit_inst_va_call(X64FnGen *g, uint32_t cur) {
    const ZeusIrFunc *fn = g->fn;
    const ZeusTarget *target = g->target;
    ZeusObjImage *obj = g->obj;
    ZeusBuf *b = &obj->text;
    const ZeusIrInst *ins = &fn->insts[cur];
    ZeusIrType ty = (ZeusIrType)ins->type;
    ZeusOptLevel opt_level = g->opt_level;
    bool is_win = g->is_win;
    bool has_sret = g->has_sret;
    bool has_setjmp = g->has_setjmp;
    bool has_allocas = g->has_allocas;
    uint16_t inline_math_mask = g->inline_math_mask;
    switch ((ZeusIrOp)ins->op) {
        case IR_VA_START: {
            if (!zeus_x64_load_val_gp(g, ins->a, X64_R10)) { return false; }
            if (is_win) {
                uint32_t off = (g->va_fixed_ngp < 4u)
                                   ? (16u + g->va_fixed_ngp * 8u)
                                   : (16u + g->va_win_fixed_stk);
                if (!x64_lea_mem(b, X64_RAX, X64_RBP, (int32_t)off) ||
                    !x64_store_mem(b, 8u, X64_RAX, X64_R10, 0)) {
                    return false;
                }
            } else {
                /* SysV struct __va_list_tag: gp_offset, fp_offset, overflow_arg_area, reg_save_area */
                if (!x64_mov_ri32(b, X64_RAX, g->va_fixed_ngp * 8u) ||
                    !x64_store_mem(b, 4u, X64_RAX, X64_R10, 0) ||
                    !x64_mov_ri32(b, X64_RAX, 48u + g->va_fixed_nfp * 16u) ||
                    !x64_store_mem(b, 4u, X64_RAX, X64_R10, 4) ||
                    !x64_lea_mem(b, X64_RAX, X64_RBP, (int32_t)g->va_caller_stk) ||
                    !x64_store_mem(b, 8u, X64_RAX, X64_R10, 8) ||
                    !x64_lea_mem(b, X64_RAX, X64_RBP, -g->va_save_off) ||
                    !x64_store_mem(b, 8u, X64_RAX, X64_R10, 16)) {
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
            uint32_t load_sz = ir_type_bytes(ty);
            if (!zeus_x64_load_val_gp(g, ins->a, X64_R10)) { return false; }
            if (is_win) {
                if (!x64_load_mem(b, 8u, false, X64_RAX, X64_R10, 0) ||
                    !x64_lea_mem(b, X64_R11, X64_RAX, (int32_t)step) ||
                    !x64_store_mem(b, 8u, X64_R11, X64_R10, 0)) {
                    return false;
                }
                if (!is_byval) {
                    if (!x64_load_mem(b, load_sz, false, X64_RAX, X64_RAX, 0)) { return false; }
                }
                if (!zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
            } else {
                /* SysV AMD64 va_arg */
                bool is_fp = (hfa_ek == 2u) || (!is_byval && zeus_ir_type_is_float(ty));
                if (is_byval && (raw_sz > 16u || hfa_ek == 3u)) {
                    /* > 16B struct or 16B-aligned x87 long double lives in overflow_arg_area */
                    if (!x64_load_mem(b, 8u, false, X64_RAX, X64_R10, 8)) { return false; }
                    if (hfa_ek == 3u) {
                        if (!x64_add_ri32(b, true, X64_RAX, 15) ||
                            !x64_and_ri32(b, true, X64_RAX, -16)) {
                            return false;
                        }
                    }
                    if (!x64_lea_mem(b, X64_R11, X64_RAX, (int32_t)step) ||
                        !x64_store_mem(b, 8u, X64_R11, X64_R10, 8) ||
                        !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                        return false;
                    }
                    break;
                }
                int32_t off_fld = is_fp ? 4 : 0;
                int32_t reg_step = is_fp ? (int32_t)((hfa_cnt > 0u ? hfa_cnt : 1u) * 16u) : (int32_t)step;
                int32_t max_off = is_fp ? (176 - reg_step) : (48 - reg_step);
                size_t j_ovf = 0u, j_done = 0u;

                if (!x64_load_mem(b, 4u, false, X64_RCX, X64_R10, off_fld) ||
                    !x64_cmp_ri32(b, false, X64_RCX, max_off) ||
                    !x64_jcc_rel32(b, X64_CC_A, 0, &j_ovf) ||
                    !x64_load_mem(b, 8u, false, X64_RAX, X64_R10, 16) ||
                    !x64_add_rr(b, true, X64_RAX, X64_RCX) ||
                    !x64_add_ri32(b, false, X64_RCX, reg_step) ||
                    !x64_store_mem(b, 4u, X64_RCX, X64_R10, off_fld)) {
                    return false;
                }
                if (hfa_ek == 2u && hfa_cnt == 2u && ins->b != ZEUS_IR_NONE) {
                    /* Pack 2 SSE eightbytes from 16B-strided reg_save_area into contiguous 16B slot */
                    if (!zeus_x64_load_val_gp(g, ins->b, X64_R11) ||
                        !x64_load_mem(b, 8u, false, X64_RCX, X64_RAX, 0) ||
                        !x64_store_mem(b, 8u, X64_RCX, X64_R11, 0) ||
                        !x64_load_mem(b, 8u, false, X64_RCX, X64_RAX, 16) ||
                        !x64_store_mem(b, 8u, X64_RCX, X64_R11, 8) ||
                        !x64_mov_rr(b, true, X64_RAX, X64_R11)) {
                        return false;
                    }
                }
                if (!x64_jmp_rel32(b, 0, &j_done)) { return false; }
                size_t ovf_lbl = b->len;
                zeus_write_le32(b->data + j_ovf, (uint32_t)(int32_t)(ovf_lbl - (j_ovf + 4u)));
                if (!x64_load_mem(b, 8u, false, X64_RAX, X64_R10, 8) ||
                    !x64_lea_mem(b, X64_R11, X64_RAX, (int32_t)step) ||
                    !x64_store_mem(b, 8u, X64_R11, X64_R10, 8)) {
                    return false;
                }
                size_t done_lbl = b->len;
                zeus_write_le32(b->data + j_done, (uint32_t)(int32_t)(done_lbl - (j_done + 4u)));
                if (!is_byval) {
                    if (!x64_load_mem(b, load_sz, false, X64_RAX, X64_RAX, 0)) { return false; }
                }
                if (!zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
            }
            break;
        }

        case IR_CALL: {
            /* Inline Linux x86_64 syscall: rax=num, rdi/rsi/rdx/r10/r8/r9=a0..a5, syscall, result in rax */
            if (ins->sym.ptr != NULL && ins->arg_count == 7u &&
                strcmp(ins->sym.ptr, "__zeus_inline_syscall") == 0) {
                static const uint32_t k_sys_regs[7] = {
                    X64_RAX, X64_RDI, X64_RSI, X64_RDX, X64_R10, X64_R8, X64_R9
                };
                for (uint32_t si = 7u; si > 0u; si--) {
                    uint32_t aid = fn->arg_pool[ins->arg_start + (si - 1u)];
                    if (!zeus_x64_load_val_gp(g, aid, X64_R11) || !x64_push(b, X64_R11)) {
                        return false;
                    }
                }
                for (uint32_t si = 0u; si < 7u; si++) {
                    if (!x64_pop(b, k_sys_regs[si])) { return false; }
                }
                if (!zeus_buf_push_u8(b, 0x0fu) || !zeus_buf_push_u8(b, 0x05u) || /* syscall */
                    !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                    return false;
                }
                break;
            }
            /* Inline IEEE-754 hardware FP math (fabs/fabsf, Darwin sqrt/sqrtf) & int abs/labs/llabs */
            int mkind = zeus_match_inline_math_call(fn, ins, target, inline_math_mask);
            if (mkind == 1 || mkind == 2) {
                bool f64 = (ty == IR_F64);
                uint32_t a0 = fn->arg_pool[ins->arg_start];
                uint32_t dx = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
                uint32_t sx = X64_XMM0;
                if (!zeus_x64_fp_src(g, a0, f64, X64_XMM0, &sx)) { return false; }
                if (mkind == 1) {
                    if (dx != sx && !x64_movfp_rr(b, f64, dx, sx)) { return false; }
                    uint32_t scr = (dx == X64_XMM1) ? X64_XMM0 : X64_XMM1;
                    if (!x64_pcmpeqd(b, scr, scr) ||
                        !x64_psrl_imm(b, f64, scr, 1u) ||
                        !x64_pand(b, dx, scr)) {
                        return false;
                    }
                } else {
                    if (!x64_fsqrt(b, f64, dx, sx)) { return false; }
                }
                if (!zeus_x64_store_val_fp(g, cur, f64, dx)) { return false; }
                break;
            }
            if (mkind == 3) {
                bool abs64 = (ty == IR_I64);
                uint32_t a0 = fn->arg_pool[ins->arg_start];
                uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
                uint32_t sr = X64_RAX;
                if (!zeus_x64_gp_src(g, a0, X64_RAX, &sr)) { return false; }
                uint32_t orig = sr;
                if (dr == sr) {
                    orig = X64_R10;
                    if (!x64_mov_rr(b, abs64, orig, sr)) { return false; }
                } else {
                    if (!x64_mov_rr(b, abs64, dr, sr)) { return false; }
                }
                if (!x64_neg(b, abs64, dr) ||
                    !x64_cmovcc(b, abs64, X64_CC_S, dr, orig) ||
                    !zeus_x64_store_val_gp(g, cur, dr)) {
                    return false;
                }
                break;
            }
            /* Inline x87 80-bit long double intrinsics (zero external runtime dependency!) */
            if (ins->sym.ptr != NULL && strncmp(ins->sym.ptr, "__zeus_f80_", 11u) == 0) {
                const char *fn80 = ins->sym.ptr + 11;
                if ((strcmp(fn80, "add") == 0 || strcmp(fn80, "sub") == 0 ||
                     strcmp(fn80, "mul") == 0 || strcmp(fn80, "div") == 0) &&
                    ins->arg_count == 2u && ins->call_ret_ptr != ZEUS_IR_NONE) {
                    uint8_t op2 = (fn80[0] == 'a') ? 0xc1u
                                  : (fn80[0] == 's' ? 0xe9u
                                                    : (fn80[0] == 'm' ? 0xc9u : 0xf9u));
                    if (!zeus_x64_load_val_gp(g, fn->arg_pool[ins->arg_start], X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x28u) || /* fldt (%rax) */
                        !zeus_x64_load_val_gp(g, fn->arg_pool[ins->arg_start + 1u], X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x28u) || /* fldt (%rax) */
                        !zeus_buf_push_u8(b, 0xdeu) || !zeus_buf_push_u8(b, op2) ||
                        !zeus_x64_load_val_gp(g, ins->call_ret_ptr, X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x38u)) { /* fstpt (%rax) */
                        return false;
                    }
                    break;
                }
                if (strcmp(fn80, "neg") == 0 && ins->arg_count == 1u &&
                    ins->call_ret_ptr != ZEUS_IR_NONE) {
                    if (!zeus_x64_load_val_gp(g, fn->arg_pool[ins->arg_start], X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x28u) ||
                        !zeus_buf_push_u8(b, 0xd9u) || !zeus_buf_push_u8(b, 0xe0u) || /* fchs */
                        !zeus_x64_load_val_gp(g, ins->call_ret_ptr, X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x38u)) {
                        return false;
                    }
                    break;
                }
                if (strcmp(fn80, "from_f64") == 0 && ins->arg_count == 1u &&
                    ins->call_ret_ptr != ZEUS_IR_NONE) {
                    if (!zeus_x64_load_val_fp(g, fn->arg_pool[ins->arg_start], true, X64_XMM0) ||
                        !x64_store_fp(b, true, X64_XMM0, X64_RBP, -g->scratch16_off) ||
                        !x64_lea_mem(b, X64_RAX, X64_RBP, -g->scratch16_off) ||
                        !zeus_buf_push_u8(b, 0xddu) || !zeus_buf_push_u8(b, 0x00u) || /* fldl (%rax) */
                        !zeus_x64_load_val_gp(g, ins->call_ret_ptr, X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x38u)) {
                        return false;
                    }
                    break;
                }
                if (strcmp(fn80, "to_f64") == 0 && ins->arg_count == 1u) {
                    if (!zeus_x64_load_val_gp(g, fn->arg_pool[ins->arg_start], X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x28u) ||
                        !x64_lea_mem(b, X64_RAX, X64_RBP, -g->scratch16_off) ||
                        !zeus_buf_push_u8(b, 0xddu) || !zeus_buf_push_u8(b, 0x18u) || /* fstpl (%rax) */
                        !x64_load_fp(b, true, X64_XMM0, X64_RBP, -g->scratch16_off) ||
                        !zeus_x64_store_val_fp(g, cur, true, X64_XMM0)) {
                        return false;
                    }
                    break;
                }
                if ((strcmp(fn80, "from_i64") == 0 || strcmp(fn80, "from_u64") == 0) &&
                    ins->arg_count == 1u && ins->call_ret_ptr != ZEUS_IR_NONE) {
                    bool is_u64 = (fn80[5] == 'u');
                    if (!zeus_x64_load_val_gp(g, fn->arg_pool[ins->arg_start], X64_RAX) ||
                        !x64_store_mem(b, 8u, X64_RAX, X64_RBP, -g->scratch16_off) ||
                        (is_u64 && !x64_mov_rr(b, true, X64_R10, X64_RAX)) ||
                        !x64_lea_mem(b, X64_RAX, X64_RBP, -g->scratch16_off) ||
                        !zeus_buf_push_u8(b, 0xdfu) || !zeus_buf_push_u8(b, 0x28u)) { /* fildll (%rax) */
                        return false;
                    }
                    if (is_u64) {
                        /* If bit 63 is set, signed fildll produced (u - 2^64); add 2^64 (0x5f800000f). */
                        size_t j_nonneg = 0u;
                        if (!x64_test_rr(b, true, X64_R10, X64_R10) ||
                            !x64_jcc_rel32(b, X64_CC_NS, 0, &j_nonneg) ||
                            !x64_mov_ri32(b, X64_R10, 0x5f800000u) ||
                            !x64_store_mem(b, 4u, X64_R10, X64_RBP, -g->scratch16_off) ||
                            !zeus_buf_push_u8(b, 0xd8u) || !zeus_buf_push_u8(b, 0x00u)) { /* fadds (%rax) */
                            return false;
                        }
                        size_t nonneg_lbl = b->len;
                        zeus_write_le32(b->data + j_nonneg,
                                       (uint32_t)(int32_t)(nonneg_lbl - (j_nonneg + 4u)));
                    }
                    if (!zeus_x64_load_val_gp(g, ins->call_ret_ptr, X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x38u)) {
                        return false;
                    }
                    break;
                }
                if (strcmp(fn80, "to_i64") == 0 && ins->arg_count == 1u) {
                    if (!zeus_x64_load_val_gp(g, fn->arg_pool[ins->arg_start], X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x28u) ||
                        !x64_lea_mem(b, X64_RAX, X64_RBP, -g->scratch16_off) ||
                        !zeus_buf_push_u8(b, 0xddu) || !zeus_buf_push_u8(b, 0x08u) || /* fisttpll (%rax) */
                        !x64_load_mem(b, 8u, false, X64_RAX, X64_RBP, -g->scratch16_off) ||
                        !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                        return false;
                    }
                    break;
                }
                if (strcmp(fn80, "to_u64") == 0 && ins->arg_count == 1u) {
                    /* Convert 80-bit x87 long double in [0, 2^64) to uint64_t:
                     * compare 2^63 (0x5f000000f) vs x; if 2^63 > x use fisttpll directly,
                     * else subtract 2^63, fisttpll, and flip bit 63. */
                    size_t j_lt = 0u, j_done = 0u;
                    if (!zeus_x64_load_val_gp(g, fn->arg_pool[ins->arg_start], X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x28u) || /* fldt (%rax) -> st0=x */
                        !x64_mov_ri32(b, X64_R10, 0x5f000000u) ||
                        !x64_store_mem(b, 4u, X64_R10, X64_RBP, -g->scratch16_off) ||
                        !x64_lea_mem(b, X64_RAX, X64_RBP, -g->scratch16_off) ||
                        !zeus_buf_push_u8(b, 0xd9u) || !zeus_buf_push_u8(b, 0x00u) || /* flds (%rax) -> st0=2^63, st1=x */
                        !zeus_buf_push_u8(b, 0xdfu) || !zeus_buf_push_u8(b, 0xe9u) || /* fucomip st0,st1 (pops 2^63) */
                        !x64_jcc_rel32(b, X64_CC_A, 0, &j_lt) ||                      /* if 2^63 > x -> lt path */
                        !zeus_buf_push_u8(b, 0xd8u) || !zeus_buf_push_u8(b, 0x20u) || /* fsubs (%rax) -> x - 2^63 */
                        !zeus_buf_push_u8(b, 0xddu) || !zeus_buf_push_u8(b, 0x08u) || /* fisttpll (%rax) */
                        !x64_load_mem(b, 8u, false, X64_RAX, X64_RBP, -g->scratch16_off) ||
                        !x64_mov_ri64(b, X64_R10, UINT64_C(0x8000000000000000)) ||
                        !x64_xor_rr(b, true, X64_RAX, X64_R10) ||
                        !x64_jmp_rel32(b, 0, &j_done)) {
                        return false;
                    }
                    size_t l_lt = b->len;
                    zeus_write_le32(b->data + j_lt,
                                   (uint32_t)(int32_t)(l_lt - (j_lt + 4u)));
                    if (!zeus_buf_push_u8(b, 0xddu) || !zeus_buf_push_u8(b, 0x08u) || /* fisttpll (%rax) */
                        !x64_load_mem(b, 8u, false, X64_RAX, X64_RBP, -g->scratch16_off)) {
                        return false;
                    }
                    size_t l_done = b->len;
                    zeus_write_le32(b->data + j_done,
                                   (uint32_t)(int32_t)(l_done - (j_done + 4u)));
                    if (!zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                        return false;
                    }
                    break;
                }
                if (strcmp(fn80, "cmp") == 0 && ins->arg_count == 2u) {
                    /* Returns -1 (lt), 0 (eq), 1 (gt), 2 (unordered) */
                    size_t j_un = 0u, j_lt = 0u, j_eq = 0u, j_d1 = 0u, j_d2 = 0u, j_d3 = 0u;
                    if (!zeus_x64_load_val_gp(g, fn->arg_pool[ins->arg_start + 1u], X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x28u) || /* push b */
                        !zeus_x64_load_val_gp(g, fn->arg_pool[ins->arg_start], X64_RAX) ||
                        !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x28u) || /* push a */
                        !zeus_buf_push_u8(b, 0xdfu) || !zeus_buf_push_u8(b, 0xe9u) || /* fucomip st0,st1 */
                        !zeus_buf_push_u8(b, 0xddu) || !zeus_buf_push_u8(b, 0xd8u) || /* fstp st0 */
                        !x64_jcc_rel32(b, X64_CC_P, 0, &j_un) ||
                        !x64_jcc_rel32(b, X64_CC_B, 0, &j_lt) ||
                        !x64_jcc_rel32(b, X64_CC_E, 0, &j_eq) ||
                        !x64_mov_ri32(b, X64_RAX, 1u) ||
                        !x64_jmp_rel32(b, 0, &j_d1)) {
                        return false;
                    }
                    size_t l_un = b->len;
                    zeus_write_le32(b->data + j_un, (uint32_t)(int32_t)(l_un - (j_un + 4u)));
                    if (!x64_mov_ri32(b, X64_RAX, 2u) || !x64_jmp_rel32(b, 0, &j_d2)) { return false; }
                    size_t l_lt = b->len;
                    zeus_write_le32(b->data + j_lt, (uint32_t)(int32_t)(l_lt - (j_lt + 4u)));
                    if (!x64_mov_ri32(b, X64_RAX, 0xffffffffu) || !x64_jmp_rel32(b, 0, &j_d3)) { return false; }
                    size_t l_eq = b->len;
                    zeus_write_le32(b->data + j_eq, (uint32_t)(int32_t)(l_eq - (j_eq + 4u)));
                    if (!x64_mov_ri32(b, X64_RAX, 0u)) { return false; }
                    size_t l_done = b->len;
                    zeus_write_le32(b->data + j_d1, (uint32_t)(int32_t)(l_done - (j_d1 + 4u)));
                    zeus_write_le32(b->data + j_d2, (uint32_t)(int32_t)(l_done - (j_d2 + 4u)));
                    zeus_write_le32(b->data + j_d3, (uint32_t)(int32_t)(l_done - (j_d3 + 4u)));
                    if (!zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
                    break;
                }
            }

            uint32_t n = ins->arg_count;
            bool csret = (ins->call->ret_abi.kind == ABI_STRUCT_INDIRECT);
            X64ArgLoc clocs_buf[16];
            X64ArgLoc *clocs = (n == 0u) ? NULL
                             : (n <= 16u ? clocs_buf : (X64ArgLoc *)calloc(n, sizeof(X64ArgLoc)));
            if (n > 16u && clocs == NULL) { return false; }
            uint32_t call_ngp = 0u, call_nfp = 0u;
            uint32_t call_stk = 0u;
            if (n > 0u) {
                call_stk = zeus_x64_compute_arg_locs(target, csret, ins->call->arg_abis, n,
                                                ins->call->is_variadic,
                                                ins->call->fixed_arg_count,
                                                clocs, &call_ngp, &call_nfp);
            }
            bool do_tail = (opt_level >= ZEUS_OPT_O1 && !is_win && !fn->is_variadic &&
                            !has_setjmp && !has_sret && !csret && !has_allocas && call_stk == 0u &&
                            ins->call->ret_abi.kind == ABI_SCALAR &&
                            fn->ret_abi.kind == ABI_SCALAR &&
                            ins->next_inst != ZEUS_IR_NONE &&
                            fn->insts[ins->next_inst].op == IR_RET &&
                            ((fn->ret_type == IR_VOID && ins->type == IR_VOID) ||
                             (fn->insts[ins->next_inst].a == cur &&
                              fn->ret_type == ins->type &&
                              (fn->ret_type == IR_I32 || fn->ret_type == IR_I64 ||
                               fn->ret_type == IR_PTR || zeus_ir_type_is_float(fn->ret_type)))));

            /* Pass 1: stack args */
            for (uint32_t k = 0u; k < n; k++) {
                uint32_t aid = fn->arg_pool[ins->arg_start + k];
                const X64ArgLoc *al = &clocs[k];
                if (al->kind == X64_ARG_STACK_SCALAR) {
                    const ZeusAbiType *aabi = &ins->call->arg_abis[k];
                    if (!zeus_x64_load_val_gp(g, aid, X64_RAX) ||
                        (aabi->kind == ABI_SCALAR &&
                         !zeus_x64_emit_extend_narrow(b, (ZeusIrType)aabi->scalar_ty,
                                             aabi->is_signed, X64_RAX)) ||
                        !x64_store_mem(b, 8u, X64_RAX, X64_RSP, (int32_t)al->stack_off)) {
                        if (clocs != clocs_buf) { free(clocs); }
                        return false;
                    }
                } else if (al->kind == X64_ARG_STACK_MEM) {
                    if (!zeus_x64_load_val_gp(g, aid, X64_RAX) ||
                        !x64_lea_mem(b, X64_R10, X64_RSP, (int32_t)al->stack_off) ||
                        !zeus_x64_emit_memcpy_inline(b, X64_R10, X64_RAX, al->size)) {
                        if (clocs != clocs_buf) { free(clocs); }
                        return false;
                    }
                }
            }

            /* Pass 2: FP register args (parallel-move safe for XMM2..XMM7!) */
            {
                typedef struct FpArgMv {
                    uint32_t dst_xmm;
                    uint32_t aid;
                    bool is_f64;
                    bool win_dup_gp;
                    uint32_t win_gp_reg;
                } FpArgMv;
                FpArgMv fmvs[8];
                uint32_t fmv_cnt = 0u;
                for (uint32_t k = 0u; k < n; k++) {
                    uint32_t aid = fn->arg_pool[ins->arg_start + k];
                    const X64ArgLoc *al = &clocs[k];
                    if (al->kind == X64_ARG_FP && fmv_cnt < 8u) {
                        fmvs[fmv_cnt].dst_xmm = al->reg[0];
                        fmvs[fmv_cnt].aid = aid;
                        fmvs[fmv_cnt].is_f64 = al->is_f64;
                        fmvs[fmv_cnt].win_dup_gp = al->win_dup_gp;
                        fmvs[fmv_cnt].win_gp_reg = al->win_gp_reg;
                        fmv_cnt++;
                    } else if (al->kind == X64_ARG_SYSV_STRUCT) {
                        for (uint32_t e = 0u; e < al->eb_cnt; e++) {
                            if (al->eb_cls[e] != 2u && al->eb_cls[e] != 3u) { continue; }
                            if (!zeus_x64_load_val_gp(g, aid, X64_R10)) {
                                if (clocs != clocs_buf) { free(clocs); }
                                return false;
                            }
                            if (al->eb_cls[e] == 3u) {
                                if (!x64_movdqu_load(b, al->reg[e], X64_R10, 0)) {
                                    if (clocs != clocs_buf) { free(clocs); }
                                    return false;
                                }
                            } else {
                                uint32_t rem = al->size - e * 8u;
                                if (!x64_load_fp(b, rem >= 8u, al->reg[e], X64_R10, (int32_t)(e * 8u))) {
                                    if (clocs != clocs_buf) { free(clocs); }
                                    return false;
                                }
                            }
                        }
                    }
                }
                while (fmv_cnt > 0u) {
                    uint32_t ready = UINT32_MAX;
                    for (uint32_t i = 0u; i < fmv_cnt; i++) {
                        bool blocked = false;
                        for (uint32_t j = 0u; j < fmv_cnt; j++) {
                            if (i != j && g->val_xmm[fmvs[j].aid] == (int8_t)fmvs[i].dst_xmm) {
                                blocked = true;
                                break;
                            }
                        }
                        if (!blocked) { ready = i; break; }
                    }
                    if (ready != UINT32_MAX) {
                        if (!zeus_x64_load_val_fp(g, fmvs[ready].aid, fmvs[ready].is_f64, fmvs[ready].dst_xmm)) {
                            if (clocs != clocs_buf) { free(clocs); }
                            return false;
                        }
                        if (fmvs[ready].win_dup_gp &&
                            !x64_mov_xmm_to_gp(b, true, fmvs[ready].win_gp_reg, fmvs[ready].dst_xmm)) {
                            if (clocs != clocs_buf) { free(clocs); }
                            return false;
                        }
                        fmvs[ready] = fmvs[--fmv_cnt];
                    } else {
                        /* Break XMM cycle via stack push/pop */
                        for (uint32_t i = 0u; i < fmv_cnt; i++) {
                            if (!zeus_x64_load_val_gp(g, fmvs[i].aid, X64_RAX) || !x64_push(b, X64_RAX)) {
                                if (clocs != clocs_buf) { free(clocs); }
                                return false;
                            }
                        }
                        for (uint32_t i = fmv_cnt; i > 0u; i--) {
                            if (!x64_pop(b, X64_RAX) ||
                                !x64_mov_gp_to_xmm(b, fmvs[i - 1u].is_f64, fmvs[i - 1u].dst_xmm, X64_RAX)) {
                                if (clocs != clocs_buf) { free(clocs); }
                                return false;
                            }
                            if (fmvs[i - 1u].win_dup_gp &&
                                !x64_mov_rr(b, true, fmvs[i - 1u].win_gp_reg, X64_RAX)) {
                                if (clocs != clocs_buf) { free(clocs); }
                                return false;
                            }
                        }
                        fmv_cnt = 0u;
                    }
                }
            }

            /* Pass 3: GP register args (parallel-move safe for RDI/RSI/RDX/RCX/R8/R9!) */
            if (ins->a != ZEUS_IR_NONE) {
                if (!zeus_x64_load_val_gp(g, ins->a, X64_R11)) {
                    if (clocs != clocs_buf) { free(clocs); }
                    return false;
                }
            }
            {
                typedef struct GpArgMv {
                    uint32_t dst_reg;
                    uint32_t aid;
                    bool need_ext;
                    ZeusIrType ext_ty;
                    bool ext_signed;
                } GpArgMv;
                GpArgMv gmvs[8];
                uint32_t gmv_cnt = 0u;
                if (csret) {
                    gmvs[gmv_cnt].dst_reg = is_win ? X64_RCX : X64_RDI;
                    gmvs[gmv_cnt].aid = ins->call_ret_ptr;
                    gmvs[gmv_cnt].need_ext = false;
                    gmvs[gmv_cnt].ext_ty = IR_PTR;
                    gmvs[gmv_cnt].ext_signed = false;
                    gmv_cnt++;
                }
                for (uint32_t k = 0u; k < n; k++) {
                    uint32_t aid = fn->arg_pool[ins->arg_start + k];
                    const X64ArgLoc *al = &clocs[k];
                    if (al->kind == X64_ARG_GP && ins->call->arg_abis[k].kind == ABI_SCALAR && gmv_cnt < 8u) {
                        const ZeusAbiType *aabi = &ins->call->arg_abis[k];
                        gmvs[gmv_cnt].dst_reg = al->reg[0];
                        gmvs[gmv_cnt].aid = aid;
                        gmvs[gmv_cnt].need_ext = true;
                        gmvs[gmv_cnt].ext_ty = (ZeusIrType)aabi->scalar_ty;
                        gmvs[gmv_cnt].ext_signed = aabi->is_signed;
                        gmv_cnt++;
                    } else if (al->kind == X64_ARG_WIN_PTR && gmv_cnt < 8u) {
                        gmvs[gmv_cnt].dst_reg = al->reg[0];
                        gmvs[gmv_cnt].aid = aid;
                        gmvs[gmv_cnt].need_ext = false;
                        gmvs[gmv_cnt].ext_ty = IR_PTR;
                        gmvs[gmv_cnt].ext_signed = false;
                        gmv_cnt++;
                    }
                }
                /* Emit non-scalar struct GP args first while caller regs are still intact */
                for (uint32_t k = 0u; k < n; k++) {
                    uint32_t aid = fn->arg_pool[ins->arg_start + k];
                    const X64ArgLoc *al = &clocs[k];
                    if (al->kind == X64_ARG_GP && ins->call->arg_abis[k].kind != ABI_SCALAR) {
                        if (!zeus_x64_load_val_gp(g, aid, X64_R10) ||
                            !x64_load_mem(b, al->size, false, al->reg[0], X64_R10, 0)) {
                            if (clocs != clocs_buf) { free(clocs); }
                            return false;
                        }
                    } else if (al->kind == X64_ARG_SYSV_STRUCT) {
                        for (uint32_t e = 0u; e < al->eb_cnt; e++) {
                            if (al->eb_cls[e] != 1u) { continue; }
                            uint32_t rem = al->size - e * 8u;
                            if (!zeus_x64_load_val_gp(g, aid, X64_R10)) {
                                if (clocs != clocs_buf) { free(clocs); }
                                return false;
                            }
                            if (rem >= 8u) {
                                if (!x64_load_mem(b, 8u, false, al->reg[e], X64_R10, (int32_t)(e * 8u))) {
                                    if (clocs != clocs_buf) { free(clocs); }
                                    return false;
                                }
                            } else {
                                if (!x64_mov_ri32(b, X64_RAX, 0u) ||
                                    !x64_store_mem(b, 8u, X64_RAX, X64_RBP, -g->scratch16_off) ||
                                    !x64_lea_mem(b, X64_RAX, X64_RBP, -g->scratch16_off) ||
                                    !x64_lea_mem(b, X64_R10, X64_R10, (int32_t)(e * 8u))) {
                                    if (clocs != clocs_buf) { free(clocs); }
                                    return false;
                                }
                                for (uint32_t bi2 = 0u; bi2 < rem; bi2++) {
                                    if (!x64_load_mem(b, 1u, false, al->reg[e], X64_R10, (int32_t)bi2) ||
                                        !x64_store_mem(b, 1u, al->reg[e], X64_RAX, (int32_t)bi2)) {
                                        if (clocs != clocs_buf) { free(clocs); }
                                        return false;
                                    }
                                }
                                if (!x64_load_mem(b, 8u, false, al->reg[e], X64_RBP, -g->scratch16_off)) {
                                    if (clocs != clocs_buf) { free(clocs); }
                                    return false;
                                }
                            }
                        }
                    }
                }
                while (gmv_cnt > 0u) {
                    uint32_t ready = UINT32_MAX;
                    for (uint32_t i = 0u; i < gmv_cnt; i++) {
                        bool blocked = false;
                        for (uint32_t j = 0u; j < gmv_cnt; j++) {
                            if (i != j && g->val_reg[gmvs[j].aid] == (int8_t)gmvs[i].dst_reg) {
                                blocked = true;
                                break;
                            }
                        }
                        if (!blocked) { ready = i; break; }
                    }
                    if (ready != UINT32_MAX) {
                        if (!zeus_x64_load_val_gp(g, gmvs[ready].aid, gmvs[ready].dst_reg) ||
                            (gmvs[ready].need_ext &&
                             !zeus_x64_emit_extend_narrow(b, gmvs[ready].ext_ty,
                                                 gmvs[ready].ext_signed, gmvs[ready].dst_reg))) {
                            if (clocs != clocs_buf) { free(clocs); }
                            return false;
                        }
                        gmvs[ready] = gmvs[--gmv_cnt];
                    } else {
                        for (uint32_t i = 0u; i < gmv_cnt; i++) {
                            if (!zeus_x64_load_val_gp(g, gmvs[i].aid, X64_RAX) || !x64_push(b, X64_RAX)) {
                                if (clocs != clocs_buf) { free(clocs); }
                                return false;
                            }
                        }
                        for (uint32_t i = gmv_cnt; i > 0u; i--) {
                            if (!x64_pop(b, gmvs[i - 1u].dst_reg) ||
                                (gmvs[i - 1u].need_ext &&
                                 !zeus_x64_emit_extend_narrow(b, gmvs[i - 1u].ext_ty,
                                                     gmvs[i - 1u].ext_signed, gmvs[i - 1u].dst_reg))) {
                                if (clocs != clocs_buf) { free(clocs); }
                                return false;
                            }
                        }
                        gmv_cnt = 0u;
                    }
                }
            }

            /* SysV variadic calls MUST pass XMM count in AL! */
            if (!is_win && ins->call->is_variadic) {
                if (!x64_mov_ri32(b, X64_RAX, call_nfp)) {
                    if (clocs != clocs_buf) { free(clocs); }
                    return false;
                }
            }

            /* Sibling tail-call optimization: tear down frame and JMP directly! */
            if (do_tail) {
                if (clocs != clocs_buf) { free(clocs); }
                if (!zeus_x64_emit_epilogue_no_ret(g)) { return false; }
                if (ins->a == ZEUS_IR_NONE) {
                    uint32_t sidx = zeus_obj_intern_sym(obj, ins->sym);
                    size_t doff = 0u;
                    if (!x64_jmp_rel32(b, 0, &doff) ||
                        !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, doff, sidx,
                                           ZEUS_RELOC_X86_64_BRANCH32, 0)) {
                        return false;
                    }
                } else {
                    if (!x64_jmp_reg(b, X64_R11)) { return false; }
                }
                g->skip_inst[ins->next_inst] = 1u; /* Skip fused IR_RET */
                break;
            }

            /* Emit CALL (clear upper YMM state before external calls when AVX2 256-bit was used) */
            if (g->uses_ymm256 && !x64_vzeroupper(b)) {
                if (clocs != clocs_buf) { free(clocs); }
                return false;
            }
            if (ins->a == ZEUS_IR_NONE) {
                uint32_t sidx = zeus_obj_intern_sym(obj, ins->sym);
                size_t doff = 0u;
                if (!x64_call_rel32(b, 0, &doff) ||
                    !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, doff, sidx,
                                       ZEUS_RELOC_X86_64_BRANCH32, 0)) {
                    if (clocs != clocs_buf) { free(clocs); }
                    return false;
                }
            } else {
                if (!x64_call_reg(b, X64_R11)) {
                    if (clocs != clocs_buf) { free(clocs); }
                    return false;
                }
            }

            /* Capture return value */
            if (ins->call->ret_abi.kind == ABI_SCALAR && ty != IR_VOID) {
                if (zeus_ir_type_is_float(ty)) {
                    if (!zeus_x64_store_val_fp(g, cur, ty == IR_F64, X64_XMM0)) {
                        if (clocs != clocs_buf) { free(clocs); }
                        return false;
                    }
                } else {
                    if (!zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                        if (clocs != clocs_buf) { free(clocs); }
                        return false;
                    }
                }
            } else if (ins->call->ret_abi.kind == ABI_X87_F80 &&
                       ins->call_ret_ptr != ZEUS_IR_NONE) {
                if (!zeus_x64_load_val_gp(g, ins->call_ret_ptr, X64_RAX) ||
                    !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x38u)) { /* fstpt (%rax) */
                    if (clocs != clocs_buf) { free(clocs); }
                    return false;
                }
            } else if (ins->call->ret_abi.kind == ABI_STRUCT_REGS &&
                       ins->call_ret_ptr != ZEUS_IR_NONE) {
                const ZeusAbiType *ra = &ins->call->ret_abi;
                if (!is_win) {
                    if (ra->sysv_eb[0] == 2u && ra->sysv_eb[1] == 3u) {
                        if (!x64_movdqu_store(b, X64_XMM0, X64_RBP, -g->scratch16_off)) {
                            if (clocs != clocs_buf) { free(clocs); }
                            return false;
                        }
                    } else {
                        uint32_t gpr_i = 0u, fpr_i = 0u;
                        uint32_t ec = (ra->size > 8u) ? 2u : (ra->size > 0u ? 1u : 0u);
                        for (uint32_t e = 0u; e < ec; e++) {
                            if (ra->sysv_eb[e] == 2u) {
                                if (!x64_store_fp(b, true, fpr_i++, X64_RBP,
                                                  -g->scratch16_off + (int32_t)(e * 8u))) {
                                    if (clocs != clocs_buf) { free(clocs); }
                                    return false;
                                }
                            } else {
                                uint32_t rr = (gpr_i++ == 0u) ? X64_RAX : X64_RDX;
                                if (!x64_store_mem(b, 8u, rr, X64_RBP,
                                                   -g->scratch16_off + (int32_t)(e * 8u))) {
                                    if (clocs != clocs_buf) { free(clocs); }
                                    return false;
                                }
                            }
                        }
                    }
                } else if (ra->sysv_eb[0] == 2u && ra->sysv_eb[1] == 3u) {
                    if (!x64_movdqu_store(b, X64_XMM0, X64_RBP, -g->scratch16_off)) {
                        if (clocs != clocs_buf) { free(clocs); }
                        return false;
                    }
                } else {
                    if (!x64_store_mem(b, 8u, X64_RAX, X64_RBP, -g->scratch16_off)) {
                        if (clocs != clocs_buf) { free(clocs); }
                        return false;
                    }
                }
                if (!zeus_x64_load_val_gp(g, ins->call_ret_ptr, X64_R10) ||
                    !x64_lea_mem(b, X64_RAX, X64_RBP, -g->scratch16_off) ||
                    !zeus_x64_emit_memcpy_inline(b, X64_R10, X64_RAX, ra->size)) {
                    if (clocs != clocs_buf) { free(clocs); }
                    return false;
                }
            }

            if (clocs != clocs_buf) { free(clocs); }
            break;
        }

        default: break;
    }
    return true;
}
