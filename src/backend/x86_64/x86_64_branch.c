#include "backend/x86_64/x86_64_internal.h"

bool zeus_x64_add_bfix_ex(X64FnGen *g, size_t disp_off, size_t base_off,
                        uint32_t target_bb, X64BfixKind kind) {
    if (g->fix_cnt >= g->fix_cap) {
        size_t nc = g->fix_cap != 0u ? g->fix_cap * 2u : 32u;
        X64BranchFix *nf = (X64BranchFix *)realloc(g->fixes, nc * sizeof(X64BranchFix));
        if (nf == NULL) { return false; }
        g->fixes = nf;
        g->fix_cap = nc;
    }
    g->fixes[g->fix_cnt].disp_off = disp_off;
    g->fixes[g->fix_cnt].base_off = base_off;
    g->fixes[g->fix_cnt].target_bb = target_bb;
    g->fixes[g->fix_cnt].kind = (uint8_t)kind;
    g->fix_cnt++;
    return true;
}

bool zeus_x64_add_bfix(X64FnGen *g, size_t disp_off, uint32_t target_bb) {
    return zeus_x64_add_bfix_ex(g, disp_off, 0u, target_bb, X64_BFIX_REL32);
}


uint32_t zeus_x64_thread_jmp_target(const X64FnGen *g, uint32_t pred_bb, uint32_t tgt, bool has_phi) {
    (void)pred_bb;
    if (has_phi || g->in_sw_dup) { return tgt; }
    for (int hop = 0; hop < 4; hop++) {
        if (tgt >= g->fn->block_count) { break; }
        if (tgt == g->shrink_prolog_bb || tgt == g->shrink_fast_stub_bb ||
            tgt == g->sw_dup_hdr || tgt == g->sw_dup_mid || tgt == g->sw_dup_bb) {
            break;
        }
        uint32_t fi = g->fn->blocks[tgt].first_inst;
        if (fi == ZEUS_IR_NONE || fi != g->fn->blocks[tgt].last_inst) { break; }
        const ZeusIrInst *ji = &g->fn->insts[fi];
        if (ji->op != IR_JMP) { break; }
        uint32_t next = ji->a;
        if (next == tgt || next >= g->fn->block_count) { break; }
        if (zeus_x64_has_phi_moves(g, tgt, next)) { break; }
        tgt = next;
    }
    return tgt;
}


bool zeus_x64_emit_inst_term(X64FnGen *g, uint32_t cur, uint32_t bi,
                             uint32_t emit_b[3], uint32_t *emit_n, uint32_t ei,
                             uint32_t outer_next) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    ZeusBuf *b = &obj->text;
    const ZeusIrInst *ins = &fn->insts[cur];
    bool is_win = g->is_win;
    bool has_sret = g->has_sret;
    switch ((ZeusIrOp)ins->op) {
        case IR_JMP: {
            if (!zeus_x64_emit_phi_moves(g, bi, ins->a)) { return false; }
            if (!g->in_sw_dup && g->sw_dup_hdr != ZEUS_IR_NONE &&
                ins->a == g->sw_dup_hdr && bi > g->sw_dup_hdr &&
                (b->len - g->fn_start_off) < (512u * 1024u)) {
                if (g->sw_dup_hdr != g->sw_dup_bb) {
                    emit_b[(*emit_n)++] = g->sw_dup_hdr;
                }
                emit_b[(*emit_n)++] = g->sw_dup_bb;
                break;
            }
            uint32_t jmp_next = (ei + 1u < (*emit_n)) ? emit_b[ei + 1u] : outer_next;
            if (ins->a != jmp_next) {
                size_t doff = 0u;
                if (!x64_jmp_rel32(b, 0, &doff) || !zeus_x64_add_bfix(g, doff, ins->a)) { return false; }
            }
            break;
        }

        case IR_BR: {
            X64Cond true_cc = X64_CC_NE;
            if (g->skip_inst[cur] == 11u) {
                /* Fused signed overflow check: OF already set by preceding ADD/SUB */
                true_cc = X64_CC_O;
            } else if (zeus_x64_is_fused_cmp(g, ins->a, cur)) {
                const ZeusIrInst *ci = &fn->insts[ins->a];
                if (ci->op == IR_ICMP) {
                    ZeusIrType oty = (ZeusIrType)fn->insts[ci->a].type;
                    bool o64 = ir_type_is_64(oty);
                    bool is_s = (ci->cmp == IR_CMP_SLT || ci->cmp == IR_CMP_SLE ||
                                 ci->cmp == IR_CMP_SGT || ci->cmp == IR_CMP_SGE);
                    true_cc = map_icmp_cc((ZeusIrCmp)ci->cmp);
                    int32_t imm = 0;
                    uint32_t zvis[6];
                    bool narrow_z = (oty == IR_I8 || oty == IR_I16) && !is_s &&
                                    zeus_x64_val_already_zext64(fn, ci->a, oty, zvis, 0u);
                    if ((oty != IR_I8 && oty != IR_I16) && zeus_x64_is_imm32_val(fn, ci->b, o64, &imm)) {
                        uint32_t ar = X64_RAX;
                        if (!zeus_x64_gp_src(g, ci->a, X64_RAX, &ar)) { return false; }
                        if (imm == 0) {
                            if (!x64_test_rr(b, o64, ar, ar)) { return false; }
                        } else {
                            if (!x64_cmp_ri32(b, o64, ar, imm)) { return false; }
                        }
                    } else if (narrow_z && zeus_x64_is_imm32_val(fn, ci->b, false, &imm)) {
                        uint32_t mask = (oty == IR_I8) ? 0xffu : 0xffffu;
                        int32_t uimm = (int32_t)((uint32_t)imm & mask);
                        uint32_t ar = X64_RAX;
                        if (!zeus_x64_gp_src(g, ci->a, X64_RAX, &ar)) { return false; }
                        if (uimm == 0) {
                            if (!x64_test_rr(b, false, ar, ar)) { return false; }
                        } else {
                            if (!x64_cmp_ri32(b, false, ar, uimm)) { return false; }
                        }
                    } else if (o64 && zeus_x64_is_spilled_gp(g, ci->b)) {
                        uint32_t ar = X64_RAX;
                        if (!zeus_x64_gp_src(g, ci->a, X64_RAX, &ar) ||
                            !x64_cmp_rm(b, o64, ar, X64_RBP, -g->val_off[ci->b])) {
                            return false;
                        }
                    } else if (o64 && zeus_x64_is_spilled_gp(g, ci->a) &&
                               eff_val_reg(g, ci->b) >= 0) {
                        uint32_t br = (uint32_t)eff_val_reg(g, ci->b);
                        true_cc = map_icmp_cc(swap_icmp_op((ZeusIrCmp)ci->cmp));
                        if (!x64_cmp_rm(b, o64, br, X64_RBP, -g->val_off[ci->a])) {
                            return false;
                        }
                    } else if (oty != IR_I8 && oty != IR_I16) {
                        uint32_t ar = X64_RAX, br = X64_R10;
                        if (!zeus_x64_gp_src(g, ci->a, X64_RAX, &ar) ||
                            !zeus_x64_gp_src(g, ci->b, X64_R10, &br) ||
                            !x64_cmp_rr(b, o64, ar, br)) {
                            return false;
                        }
                    } else if (narrow_z && zeus_x64_val_already_zext64(fn, ci->b, oty, zvis, 0u)) {
                        uint32_t ar = X64_RAX, br = X64_R10;
                        if (!zeus_x64_gp_src(g, ci->a, X64_RAX, &ar) ||
                            !zeus_x64_gp_src(g, ci->b, X64_R10, &br) ||
                            !x64_cmp_rr(b, false, ar, br)) {
                            return false;
                        }
                    } else {
                        if (!zeus_x64_load_val_gp(g, ci->a, X64_RAX) ||
                            !zeus_x64_load_val_gp(g, ci->b, X64_R10) ||
                            !zeus_x64_emit_extend_narrow(b, oty, is_s, X64_RAX) ||
                            !zeus_x64_emit_extend_narrow(b, oty, is_s, X64_R10) ||
                            !x64_cmp_rr(b, o64, X64_RAX, X64_R10)) {
                            return false;
                        }
                    }
                } else {
                    /* Fused ordered IR_FCMP (<, <=, >, >=) */
                    bool f64 = (fn->insts[ci->a].type == IR_F64);
                    uint32_t xa = X64_XMM0, xb = X64_XMM1;
                    if (!zeus_x64_fp_src(g, ci->a, f64, X64_XMM0, &xa) ||
                        !zeus_x64_fp_src(g, ci->b, f64, X64_XMM1, &xb)) {
                        return false;
                    }
                    ZeusIrCmp cc = (ZeusIrCmp)ci->cmp;
                    if (cc == IR_CMP_SLT || cc == IR_CMP_ULT) {
                        if (!x64_ucomi(b, f64, xb, xa)) { return false; }
                        true_cc = X64_CC_A;
                    } else if (cc == IR_CMP_SLE || cc == IR_CMP_ULE) {
                        if (!x64_ucomi(b, f64, xb, xa)) { return false; }
                        true_cc = X64_CC_AE;
                    } else if (cc == IR_CMP_SGT || cc == IR_CMP_UGT) {
                        if (!x64_ucomi(b, f64, xa, xb)) { return false; }
                        true_cc = X64_CC_A;
                    } else {
                        if (!x64_ucomi(b, f64, xa, xb)) { return false; }
                        true_cc = X64_CC_AE;
                    }
                }
            } else {
                bool c64 = ir_type_is_64((ZeusIrType)fn->insts[ins->a].type);
                uint32_t cr = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &cr) ||
                    !x64_test_rr(b, c64, cr, cr)) {
                    return false;
                }
                true_cc = X64_CC_NE;
            }

            uint32_t next_bb = (ei + 1u < (*emit_n)) ? emit_b[ei + 1u] : outer_next;
            uint32_t t_tgt = ins->b;
            uint32_t f_tgt = ins->c;
            bool t_phi = zeus_x64_has_phi_moves(g, bi, t_tgt);
            bool f_phi = zeus_x64_has_phi_moves(g, bi, f_tgt);
            if (bi == 0u && g->shrink_prolog_bb != ZEUS_IR_NONE) {
                next_bb = g->shrink_prolog_bb;
                if (t_tgt == g->shrink_slow_bb) { t_tgt = g->shrink_prolog_bb; t_phi = false; }
                else if (t_tgt == g->shrink_fast_bb && g->shrink_fast_stub_bb != ZEUS_IR_NONE) {
                    t_tgt = g->shrink_fast_stub_bb; t_phi = false;
                }
                if (f_tgt == g->shrink_slow_bb) { f_tgt = g->shrink_prolog_bb; f_phi = false; }
                else if (f_tgt == g->shrink_fast_bb && g->shrink_fast_stub_bb != ZEUS_IR_NONE) {
                    f_tgt = g->shrink_fast_stub_bb; f_phi = false;
                }
            } else if (g->in_sw_dup && bi == g->sw_dup_hdr && g->sw_dup_mid != ZEUS_IR_NONE) {
                if (t_tgt == g->sw_dup_mid) { t_tgt = g->sw_dup_bb; t_phi = false; }
                if (f_tgt == g->sw_dup_mid) { f_tgt = g->sw_dup_bb; f_phi = false; }
            }

            if (bi != 0u || g->shrink_prolog_bb == ZEUS_IR_NONE) {
                t_tgt = zeus_x64_thread_jmp_target(g, bi, t_tgt, t_phi);
                f_tgt = zeus_x64_thread_jmp_target(g, bi, f_tgt, f_phi);
            }
            if (!t_phi && f_tgt == next_bb && !f_phi) {
                /* Fast path 1: single Jcc to true target, fall through to false! */
                size_t doff = 0u;
                if (!x64_jcc_rel32(b, true_cc, 0, &doff) || !zeus_x64_add_bfix(g, doff, t_tgt)) {
                    return false;
                }
            } else if (!f_phi && t_tgt == next_bb && !t_phi) {
                /* Fast path 2: single Jcc(inv) to false target, fall through to true! */
                size_t doff = 0u;
                if (!x64_jcc_rel32(b, invert_cc(true_cc), 0, &doff) ||
                    !zeus_x64_add_bfix(g, doff, f_tgt)) {
                    return false;
                }
            } else if (!f_phi && !t_phi && !g->in_sw_dup && f_tgt <= bi && t_tgt > bi &&
                       bi != 0u) {
                /* Loop backedge on false arm: single Jcc(inv) backedge, cold jmp exit */
                size_t doff = 0u, toff = 0u;
                if (!x64_jcc_rel32(b, invert_cc(true_cc), 0, &doff) ||
                    !zeus_x64_add_bfix(g, doff, f_tgt) ||
                    !x64_jmp_rel32(b, 0, &toff) || !zeus_x64_add_bfix(g, toff, t_tgt)) {
                    return false;
                }
            } else if (!t_phi) {
                /* Fast path 3: Jcc directly to true target, inline false PHIs + jmp */
                size_t doff = 0u;
                if (!x64_jcc_rel32(b, true_cc, 0, &doff) || !zeus_x64_add_bfix(g, doff, t_tgt)) {
                    return false;
                }
                if (f_phi && !zeus_x64_emit_phi_moves(g, bi, f_tgt)) { return false; }
                if (f_tgt != next_bb) {
                    size_t foff = 0u;
                    if (!x64_jmp_rel32(b, 0, &foff) || !zeus_x64_add_bfix(g, foff, f_tgt)) {
                        return false;
                    }
                }
            } else if (!f_phi) {
                /* Fast path 4: Jcc(inv) directly to false target, inline true PHIs + jmp */
                size_t doff = 0u;
                if (!x64_jcc_rel32(b, invert_cc(true_cc), 0, &doff) ||
                    !zeus_x64_add_bfix(g, doff, f_tgt)) {
                    return false;
                }
                if (!zeus_x64_emit_phi_moves(g, bi, t_tgt)) { return false; }
                if (t_tgt != next_bb) {
                    size_t toff = 0u;
                    if (!x64_jmp_rel32(b, 0, &toff) || !zeus_x64_add_bfix(g, toff, t_tgt)) {
                        return false;
                    }
                }
            } else {
                /* General path: both edges have PHI moves */
                size_t j_false = 0u;
                if (!x64_jcc_rel32(b, invert_cc(true_cc), 0, &j_false)) { return false; }
                if (!zeus_x64_emit_phi_moves(g, bi, t_tgt)) { return false; }
                {
                    size_t doff = 0u;
                    if (!x64_jmp_rel32(b, 0, &doff) || !zeus_x64_add_bfix(g, doff, t_tgt)) {
                        return false;
                    }
                }
                size_t f_lbl = b->len;
                zeus_write_le32(b->data + j_false, (uint32_t)(int32_t)(f_lbl - (j_false + 4u)));
                if (!zeus_x64_emit_phi_moves(g, bi, f_tgt)) { return false; }
                if (f_tgt != next_bb) {
                    size_t doff = 0u;
                    if (!x64_jmp_rel32(b, 0, &doff) || !zeus_x64_add_bfix(g, doff, f_tgt)) {
                        return false;
                    }
                }
            }
            break;
        }

        case IR_SWITCH: {
            ZeusIrType sty = (ZeusIrType)fn->insts[ins->a].type;
            bool s64 = ir_type_is_64(sty);
            uint64_t base = ins->imm_u64;
            uint32_t span = ins->arg_count;
            bool use_jtab = (span >= 4u);
            if (use_jtab) {
                for (uint32_t k = 0u; k < span; k++) {
                    if (zeus_x64_has_phi_moves(g, bi, fn->arg_pool[ins->arg_start + k])) {
                        use_jtab = false;
                        break;
                    }
                }
            }
            if (use_jtab) {
                /* PC-relative 32-bit signed offset jump table (RIP-relative, PIE/JIT safe!) */
                if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX) ||
                    !zeus_x64_emit_extend_narrow(b, sty, false, X64_RAX)) {
                    return false;
                }
                if (base != 0u) {
                    if (!s64) {
                        if (!x64_sub_ri32(b, false, X64_RAX, (int32_t)(uint32_t)base)) { return false; }
                    } else if ((int64_t)base >= INT32_MIN && (int64_t)base <= INT32_MAX) {
                        if (!x64_sub_ri32(b, true, X64_RAX, (int32_t)base)) { return false; }
                    } else {
                        if (!x64_mov_ri64(b, X64_R10, base) ||
                            !x64_sub_rr(b, true, X64_RAX, X64_R10)) {
                            return false;
                        }
                    }
                } else if (!s64) {
                    /* Zero-extend EAX -> RAX for 64-bit scaled SIB index */
                    if (!x64_mov_rr(b, false, X64_RAX, X64_RAX)) { return false; }
                }
                if (!x64_cmp_ri32(b, s64, X64_RAX, (int32_t)span)) { return false; }
                if (!zeus_x64_has_phi_moves(g, bi, ins->b)) {
                    size_t j_def = 0u;
                    if (!x64_jcc_rel32(b, X64_CC_AE, 0, &j_def) ||
                        !zeus_x64_add_bfix(g, j_def, ins->b)) {
                        return false;
                    }
                } else {
                    size_t j_in = 0u, j_def = 0u;
                    if (!x64_jcc_rel32(b, X64_CC_B, 0, &j_in) ||
                        !zeus_x64_emit_phi_moves(g, bi, ins->b) ||
                        !x64_jmp_rel32(b, 0, &j_def) ||
                        !zeus_x64_add_bfix(g, j_def, ins->b)) {
                        return false;
                    }
                    size_t in_lbl = b->len;
                    zeus_write_le32(b->data + j_in, (uint32_t)(int32_t)(in_lbl - (j_in + 4u)));
                }
                size_t lea_disp = 0u;
                if (!x64_lea_rip(b, X64_R10, 0, &lea_disp) ||
                    !x64_load_mem_sib(b, 4u, true, X64_R11, X64_R10, X64_RAX, 2u, 0) ||
                    !x64_add_rr(b, true, X64_R10, X64_R11) ||
                    !x64_jmp_reg(b, X64_R10)) {
                    return false;
                }
                if (g->in_sw_dup && bi == g->sw_dup_bb) {
                    if (!zeus_x64_add_bfix_ex(g, lea_disp, 0u, g->sw_dup_bb, X64_BFIX_LEA_JTAB)) {
                        return false;
                    }
                } else {
                    if (!zeus_buf_align_zero(b, 4u)) { return false; }
                    size_t table_base = b->len;
                    zeus_write_le32(b->data + lea_disp,
                                   (uint32_t)(int32_t)(table_base - (lea_disp + 4u)));
                    if (bi == g->sw_dup_bb) { g->sw_dup_jtab_off = table_base; }
                    for (uint32_t k = 0u; k < span; k++) {
                        size_t ent_off = b->len;
                        uint32_t tgt = fn->arg_pool[ins->arg_start + k];
                        if (!zeus_buf_push_le32(b, 0u) ||
                            !zeus_x64_add_bfix_ex(g, ent_off, table_base, tgt, X64_BFIX_JTABLE32)) {
                            return false;
                        }
                    }
                }
                break;
            }
            /* Small switch (<4 cases or case PHIs): compact compare chain */
            for (uint32_t k = 0u; k < span; k++) {
                uint32_t tgt = fn->arg_pool[ins->arg_start + k];
                uint64_t val = base + (uint64_t)k;
                size_t j_next = 0u;
                if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX) ||
                    !zeus_x64_emit_extend_narrow(b, sty, false, X64_RAX) ||
                    !x64_mov_ri64(b, X64_R10, s64 ? val : (uint32_t)val) ||
                    !x64_cmp_rr(b, s64, X64_RAX, X64_R10) ||
                    !x64_jcc_rel32(b, X64_CC_NE, 0, &j_next) ||
                    !zeus_x64_emit_phi_moves(g, bi, tgt)) {
                    return false;
                }
                size_t doff = 0u;
                if (!x64_jmp_rel32(b, 0, &doff) || !zeus_x64_add_bfix(g, doff, tgt)) { return false; }
                size_t next_lbl = b->len;
                zeus_write_le32(b->data + j_next, (uint32_t)(int32_t)(next_lbl - (j_next + 4u)));
            }
            if (!zeus_x64_emit_phi_moves(g, bi, ins->b)) { return false; }
            if (ins->b != outer_next) {
                size_t doff = 0u;
                if (!x64_jmp_rel32(b, 0, &doff) || !zeus_x64_add_bfix(g, doff, ins->b)) { return false; }
            }
            break;
        }

        case IR_INDIRECT_BR: {
            if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX) ||
                !x64_jmp_reg(b, X64_RAX)) {
                return false;
            }
            break;
        }

        case IR_RET: {
            if (fn->ret_abi.kind == ABI_SCALAR && fn->ret_type != IR_VOID &&
                ins->a != ZEUS_IR_NONE) {
                if (zeus_ir_type_is_float(fn->ret_type)) {
                    if (!zeus_x64_load_val_fp(g, ins->a, fn->ret_type == IR_F64, X64_XMM0)) { return false; }
                } else {
                    if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX) ||
                        !zeus_x64_emit_extend_narrow(b, fn->ret_type, fn->ret_abi.is_signed, X64_RAX)) {
                        return false;
                    }
                }
            } else if (fn->ret_abi.kind == ABI_X87_F80 && ins->a != ZEUS_IR_NONE) {
                if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX) ||
                    !zeus_buf_push_u8(b, 0xdbu) || !zeus_buf_push_u8(b, 0x28u)) { /* fldt (%rax) */
                    return false;
                }
            } else if (fn->ret_abi.kind == ABI_STRUCT_REGS && ins->a != ZEUS_IR_NONE) {
                const ZeusAbiType *ra = &fn->ret_abi;
                if (!zeus_x64_load_val_gp(g, ins->a, X64_R10) ||
                    !x64_mov_ri32(b, X64_RAX, 0u) ||
                    !x64_store_mem(b, 8u, X64_RAX, X64_RBP, -g->scratch16_off) ||
                    !x64_store_mem(b, 8u, X64_RAX, X64_RBP, -g->scratch16_off + 8) ||
                    !x64_lea_mem(b, X64_RAX, X64_RBP, -g->scratch16_off) ||
                    !zeus_x64_emit_memcpy_inline(b, X64_RAX, X64_R10, ra->size)) {
                    return false;
                }
                if (!is_win) {
                    if (ra->sysv_eb[0] == 2u && ra->sysv_eb[1] == 3u) {
                        if (!x64_movdqu_load(b, X64_XMM0, X64_RBP, -g->scratch16_off)) {
                            return false;
                        }
                    } else {
                        uint32_t gpr_i = 0u, fpr_i = 0u;
                        uint32_t ec = (ra->size > 8u) ? 2u : (ra->size > 0u ? 1u : 0u);
                        for (uint32_t e = 0u; e < ec; e++) {
                            if (ra->sysv_eb[e] == 2u) {
                                if (!x64_load_fp(b, true, fpr_i++, X64_RBP,
                                                 -g->scratch16_off + (int32_t)(e * 8u))) {
                                    return false;
                                }
                            } else {
                                uint32_t rr = (gpr_i++ == 0u) ? X64_RAX : X64_RDX;
                                if (!x64_load_mem(b, 8u, false, rr, X64_RBP,
                                                  -g->scratch16_off + (int32_t)(e * 8u))) {
                                    return false;
                                }
                            }
                        }
                    }
                } else if (ra->sysv_eb[0] == 2u && ra->sysv_eb[1] == 3u) {
                    if (!x64_movdqu_load(b, X64_XMM0, X64_RBP, -g->scratch16_off)) {
                        return false;
                    }
                } else {
                    if (!x64_load_mem(b, 8u, false, X64_RAX, X64_RBP, -g->scratch16_off)) {
                        return false;
                    }
                }
            } else if (has_sret && ins->a != ZEUS_IR_NONE) {
                if (!x64_load_mem(b, 8u, false, X64_RAX, X64_RBP, -g->sret_off) ||
                    !zeus_x64_load_val_gp(g, ins->a, X64_R10) ||
                    !zeus_x64_emit_memcpy_inline(b, X64_RAX, X64_R10, fn->ret_abi.size)) {
                    return false;
                }
            }
            if (!zeus_x64_emit_epilogue(g)) { return false; }
            break;
        }

        case IR_UNREACHABLE:
        case IR_TRAP:
            if (!x64_ud2(b)) { return false; }
            break;
        default: break;
    }
    return true;
}

bool zeus_x64_emit_inst_full(X64FnGen *g, uint32_t cur, uint32_t bi,
                             uint32_t emit_b[3], uint32_t *emit_n, uint32_t ei,
                             uint32_t outer_next) {
    const ZeusIrInst *ins = &g->fn->insts[cur];
    switch ((ZeusIrOp)ins->op) {
        case IR_NOP:
        case IR_PHI:
        case IR_ARG:
        case IR_ALLOCA:
            return true;

        case IR_CONST_I:
        case IR_CONST_F:
        case IR_FRAME_ADDR:
        case IR_SRET_PTR:
        case IR_SYM_ADDR:
        case IR_BLOCK_ADDR:
        case IR_GLOBAL_ADDR:
        case IR_TLS_ADDR:
        case IR_COPY:
        case IR_PTRTOINT:
        case IR_INTTOPTR:
        case IR_LOAD:
        case IR_STORE:
            return zeus_x64_emit_inst_const_mem(g, cur);

        case IR_ADD:
        case IR_SUB:
        case IR_MUL:
        case IR_AND:
        case IR_OR:
        case IR_XOR:
        case IR_UMULH:
        case IR_SMULH:
        case IR_SDIV:
        case IR_UDIV:
        case IR_SREM:
        case IR_UREM:
        case IR_SHL:
        case IR_LSHR:
        case IR_ASHR:
        case IR_ROTR:
        case IR_NEG:
        case IR_NOT:
        case IR_CLZ:
        case IR_CTZ:
        case IR_POPCNT:
        case IR_BSWAP:
            return zeus_x64_emit_inst_int_alu(g, cur);

        case IR_VSPLAT:
        case IR_VLOAD:
        case IR_VSTORE:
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
        case IR_VCMP:
        case IR_VSELECT:
        case IR_VMOVMASK:
        case IR_VPACK:
        case IR_VSADDLP:
        case IR_VSMUL_SUM:
        case IR_VREDUCE_ADD:
        case IR_VREDUCE_AND:
        case IR_VREDUCE_OR:
        case IR_VREDUCE_XOR:
        case IR_VREDUCE_SMIN:
        case IR_VREDUCE_SMAX:
        case IR_VREDUCE_UMIN:
        case IR_VREDUCE_UMAX:
        case IR_VBITCAST:
        case IR_VSHUFFLE:
        case IR_VEXT:
        case IR_VSHIFT:
            return zeus_x64_emit_inst_simd(g, cur);

        case IR_CRC32:
        case IR_VAES:
        case IR_VSHA256:
        case IR_VNEON:
            return false;

        case IR_FADD:
        case IR_FSUB:
        case IR_FMUL:
        case IR_FDIV:
        case IR_FNEG:
        case IR_FCMP:
        case IR_FEXT:
        case IR_FTRUNC:
        case IR_SITOFP:
        case IR_UITOFP:
        case IR_FPTOSI:
        case IR_FPTOUI:
            return zeus_x64_emit_inst_fp(g, cur);

        case IR_ICMP:
        case IR_SEXT:
        case IR_ZEXT:
        case IR_TRUNC:
            return zeus_x64_emit_inst_cmp_conv(g, cur);

        case IR_CAS:
        case IR_ATOMIC_LOAD16:
        case IR_ATOMIC_STORE16:
        case IR_ATOMIC_CAS16:
        case IR_ATOMIC_LOAD:
        case IR_ATOMIC_STORE:
        case IR_ATOMIC_RMW:
        case IR_FENCE:
        case IR_CPUID:
        case IR_GS_LOAD:
        case IR_DYN_ALLOCA:
        case IR_SELECT:
            return zeus_x64_emit_inst_atomic_sel(g, cur);

        case IR_VA_START:
        case IR_VA_ARG:
        case IR_CALL:
            return zeus_x64_emit_inst_va_call(g, cur);

        case IR_JMP:
        case IR_BR:
        case IR_SWITCH:
        case IR_INDIRECT_BR:
        case IR_RET:
        case IR_UNREACHABLE:
        case IR_TRAP:
            return zeus_x64_emit_inst_term(g, cur, bi, emit_b, emit_n, ei, outer_next);
    }
    return true;
}
