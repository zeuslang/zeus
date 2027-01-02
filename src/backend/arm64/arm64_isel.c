#include "backend/arm64/arm64_internal.h"

bool zeus_a64_emit_inst_copy_select(Arm64FnGen *g, uint32_t b, uint32_t cur) {
    (void)b;
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    const ZeusIrInst *ins = &fn->insts[cur];
    bool sf64 = ir_type_is_64(ins->type);
    switch (ins->op) {
                case IR_COPY: {
                    if (val_reg(g, cur) < 0 && val_reg(g, ins->a) < 0 &&
                        spilled_same_slot(g, cur, ins->a)) {
                        break;
                    }
                    if (zeus_ir_type_is_vec(ins->type)) {
                        uint32_t vd = get_fp_dst(g, cur, 0u);
                        if (!zeus_a64_emit_load_val_vec(g, ins->a, vd) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (zeus_ir_type_is_float(ins->type)) {
                        bool is_f64 = (ins->type == IR_F64);
                        uint32_t vd = get_fp_dst(g, cur, 0u);
                        if (!zeus_a64_emit_load_val_fp(g, ins->a, is_f64, vd) ||
                            !zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) {
                            return false;
                        }
                    } else {
                        uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                        if (!zeus_a64_emit_load_val(g, ins->a, rd) || !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                    }
                    break;
                }

                case IR_CAS: {
                    uint32_t bytes = ir_type_bytes((ZeusIrType)ins->type);
                    bool c64 = (bytes == 8u);
                    ZeusIrMemOrder mo = (ZeusIrMemOrder)ins->cmp;
                    bool need_acq = (mo == IR_MO_CONSUME || mo == IR_MO_ACQUIRE ||
                                     mo == IR_MO_ACQ_REL || mo == IR_MO_SEQ_CST);
                    bool need_rel = (mo == IR_MO_RELEASE || mo == IR_MO_ACQ_REL ||
                                     mo == IR_MO_SEQ_CST);
                    if (g->target->os == ZEUS_OS_DARWIN) {
                        /* ARMv8.1 LSE single-instruction CAS{,A,L,AL}{B,H,,} (all Apple Silicon) */
                        uint32_t r_ptr = ARM64_X9, r_des = ARM64_X11;
                        if (!get_gp_operand(g, ins->a, ARM64_X9, &r_ptr) ||
                            !get_gp_operand(g, ins->c, ARM64_X11, &r_des) ||
                            !zeus_a64_emit_load_val(g, ins->b, ARM64_X10) ||
                            !emit32(obj, arm64_cas(bytes, need_acq, need_rel,
                                                   ARM64_X10, r_des, r_ptr)) ||
                            !emit_store_val(g, cur, ARM64_X10)) {
                            return false;
                        }
                        break;
                    }
                    if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X9) ||
                        !zeus_a64_emit_load_val(g, ins->b, ARM64_X10) ||
                        !zeus_a64_emit_load_val(g, ins->c, ARM64_X11)) {
                        return false;
                    }
                    if (bytes == 1u) {
                        if (!emit32(obj, arm64_ubfx(false, ARM64_X10, ARM64_X10, 0u, 8u))) { return false; }
                    } else if (bytes == 2u) {
                        if (!emit32(obj, arm64_ubfx(false, ARM64_X10, ARM64_X10, 0u, 16u))) { return false; }
                    }
                    /* ARMv8.0 LL/SC atomic CAS loop */
                    uint32_t ldx_w = need_acq ? arm64_ldaxr(bytes, ARM64_X16, ARM64_X9)
                                              : arm64_ldxr(bytes, ARM64_X16, ARM64_X9);
                    uint32_t stx_w = need_rel ? arm64_stlxr(bytes, ARM64_X17, ARM64_X11, ARM64_X9)
                                              : arm64_stxr(bytes, ARM64_X17, ARM64_X11, ARM64_X9);
                    if (!emit32(obj, ldx_w) ||
                        !emit32(obj, arm64_cmp_reg(c64, ARM64_X16, ARM64_X10)) ||
                        !emit32(obj, arm64_b_cond(ARM64_COND_NE, 4)) ||
                        !emit32(obj, stx_w) ||
                        !emit32(obj, arm64_cbnz(false, ARM64_X17, -4)) ||
                        !emit32(obj, arm64_b(2)) ||
                        !emit32(obj, arm64_clrex())) {
                        return false;
                    }
                    if (mo >= IR_MO_SEQ_CST) {
                        if (!emit32(obj, arm64_dmb_ish())) { return false; }
                    }
                    if (!emit_store_val(g, cur, ARM64_X16)) {
                        return false;
                    }
                    break;
                }

                case IR_ATOMIC_LOAD: {
                    uint32_t bytes = ir_type_bytes((ZeusIrType)ins->type);
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X16)) { return false; }
                    uint32_t load_w = (ins->cmp == IR_MO_RELAXED)
                                          ? arm64_ldr_uoff(bytes, rd, ARM64_X16, 0u)
                                          : arm64_ldar(bytes, rd, ARM64_X16);
                    if (!emit32(obj, load_w) || !emit_store_val(g, cur, rd)) { return false; }
                    break;
                }

                case IR_ATOMIC_STORE: {
                    uint32_t bytes = ir_type_bytes((ZeusIrType)fn->insts[ins->b].type);
                    if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X16) ||
                        !zeus_a64_emit_load_val(g, ins->b, ARM64_X17)) {
                        return false;
                    }
                    uint32_t store_w = (ins->cmp == IR_MO_RELAXED)
                                           ? arm64_str_uoff(bytes, ARM64_X17, ARM64_X16, 0u)
                                           : arm64_stlr(bytes, ARM64_X17, ARM64_X16);
                    if (!emit32(obj, store_w)) { return false; }
                    break;
                }

                case IR_ATOMIC_RMW: {
                    uint32_t bytes = ir_type_bytes((ZeusIrType)ins->type);
                    bool r64 = (bytes == 8u);
                    ZeusIrMemOrder mo = (ZeusIrMemOrder)ins->imm_u64;
                    bool need_acq = (mo == IR_MO_CONSUME || mo == IR_MO_ACQUIRE ||
                                     mo == IR_MO_ACQ_REL || mo == IR_MO_SEQ_CST);
                    bool need_rel = (mo == IR_MO_RELEASE || mo == IR_MO_ACQ_REL ||
                                     mo == IR_MO_SEQ_CST);
                    if (g->target->os == ZEUS_OS_DARWIN) {
                        /* ARMv8.1 LSE single-instruction LDADD/LDCLR/LDEOR/LDSET/SWP */
                        uint32_t r_ptr = ARM64_X9, r_val = ARM64_X10;
                        if (!get_gp_operand(g, ins->a, ARM64_X9, &r_ptr) ||
                            !get_gp_operand(g, ins->b, ARM64_X10, &r_val)) {
                            return false;
                        }
                        uint32_t opc = 0u;
                        uint32_t rs = r_val;
                        switch (ins->cmp) {
                            case IR_RMW_ADD:  opc = 0u; break;
                            case IR_RMW_SUB:
                                opc = 0u;
                                if (!emit32(obj, arm64_neg_reg(r64, ARM64_X10, r_val))) { return false; }
                                rs = ARM64_X10;
                                break;
                            case IR_RMW_AND:
                                opc = 1u;
                                if (!emit32(obj, arm64_mvn_reg(r64, ARM64_X10, r_val))) { return false; }
                                rs = ARM64_X10;
                                break;
                            case IR_RMW_XOR:  opc = 2u; break;
                            case IR_RMW_OR:   opc = 3u; break;
                            case IR_RMW_XCHG: opc = 8u; break;
                            default:          opc = 0u; break;
                        }
                        /* Rt=XZR drops Acquire on LSE (STADD/STADDL), so only elide Rt when !need_acq */
                        bool drop_ret = (g->use_count[cur] == 0u && !need_acq);
                        uint32_t rt = drop_ret ? ARM64_XZR : get_gp_dst(g, cur, ARM64_X16);
                        if (!emit32(obj, arm64_lse_rmw(bytes, opc, need_acq, need_rel,
                                                       rs, rt, r_ptr))) {
                            return false;
                        }
                        if (!drop_ret && !emit_store_val(g, cur, rt)) { return false; }
                        break;
                    }
                    if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X9) ||
                        !zeus_a64_emit_load_val(g, ins->b, ARM64_X10)) {
                        return false;
                    }
                    /* ARMv8.0 LL/SC atomic RMW loop */
                    uint32_t ldx_w = need_acq ? arm64_ldaxr(bytes, ARM64_X16, ARM64_X9)
                                              : arm64_ldxr(bytes, ARM64_X16, ARM64_X9);
                    if (!emit32(obj, ldx_w)) { return false; }
                    uint32_t store_reg = ARM64_X11;
                    int32_t back_off = -3;
                    if (ins->cmp == IR_RMW_XCHG) {
                        store_reg = ARM64_X10;
                        back_off = -2;
                    } else {
                        uint32_t alu_w = 0u;
                        switch (ins->cmp) {
                            case IR_RMW_ADD: alu_w = arm64_add_reg(r64, ARM64_X11, ARM64_X16, ARM64_X10); break;
                            case IR_RMW_SUB: alu_w = arm64_sub_reg(r64, ARM64_X11, ARM64_X16, ARM64_X10); break;
                            case IR_RMW_AND: alu_w = arm64_and_reg(r64, ARM64_X11, ARM64_X16, ARM64_X10); break;
                            case IR_RMW_OR:  alu_w = arm64_orr_reg(r64, ARM64_X11, ARM64_X16, ARM64_X10); break;
                            case IR_RMW_XOR: alu_w = arm64_eor_reg(r64, ARM64_X11, ARM64_X16, ARM64_X10); break;
                            default: alu_w = arm64_add_reg(r64, ARM64_X11, ARM64_X16, ARM64_X10); break;
                        }
                        if (!emit32(obj, alu_w)) { return false; }
                    }
                    uint32_t stx_w = need_rel ? arm64_stlxr(bytes, ARM64_X17, store_reg, ARM64_X9)
                                              : arm64_stxr(bytes, ARM64_X17, store_reg, ARM64_X9);
                    if (!emit32(obj, stx_w) ||
                        !emit32(obj, arm64_cbnz(false, ARM64_X17, back_off))) {
                        return false;
                    }
                    if (mo >= IR_MO_SEQ_CST) {
                        if (!emit32(obj, arm64_dmb_ish())) { return false; }
                    }
                    if (!emit_store_val(g, cur, ARM64_X16)) { return false; }
                    break;
                }

                case IR_ATOMIC_LOAD16: {
                    /* Atomic 16-byte load via LDAXP/STLXP loop (single-copy atomic on ARMv8.0):
                     * x9 = src_atomic_ptr; x10,x11 = loaded pair; w16 = status; x17 = dst_ptr */
                    if (!zeus_a64_emit_load_val(g, ins->b, ARM64_X9) ||
                        !emit32(obj, arm64_ldaxp(ARM64_X10, ARM64_X11, ARM64_X9)) ||
                        !emit32(obj, arm64_stlxp(ARM64_X16, ARM64_X10, ARM64_X11, ARM64_X9)) ||
                        !emit32(obj, arm64_cbnz(false, ARM64_X16, -2))) {
                        return false;
                    }
                    if (ins->cmp >= IR_MO_SEQ_CST && !emit32(obj, arm64_dmb_ish())) {
                        return false;
                    }
                    if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X17) ||
                        !emit32(obj, arm64_stp_off(ARM64_X10, ARM64_X11, ARM64_X17, 0))) {
                        return false;
                    }
                    break;
                }

                case IR_ATOMIC_STORE16: {
                    /* Atomic 16-byte store via LDAXP/STLXP loop */
                    if (!zeus_a64_emit_load_val(g, ins->b, ARM64_X17) ||
                        !emit32(obj, arm64_ldp_off(ARM64_X10, ARM64_X11, ARM64_X17, 0)) ||
                        !zeus_a64_emit_load_val(g, ins->a, ARM64_X9) ||
                        !emit32(obj, arm64_ldaxp(ARM64_X16, ARM64_X17, ARM64_X9)) ||
                        !emit32(obj, arm64_stlxp(ARM64_X16, ARM64_X10, ARM64_X11, ARM64_X9)) ||
                        !emit32(obj, arm64_cbnz(false, ARM64_X16, -2))) {
                        return false;
                    }
                    if (ins->cmp >= IR_MO_SEQ_CST && !emit32(obj, arm64_dmb_ish())) {
                        return false;
                    }
                    break;
                }

                case IR_ATOMIC_CAS16: {
                    /* Atomic 16-byte CAS via LDAXP/STLXP (preserve allocatable x12..x15 on SP) */
                    if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X9) ||
                        !zeus_a64_emit_load_val(g, ins->b, ARM64_X10) ||
                        !zeus_a64_emit_load_val(g, ins->c, ARM64_X11) ||
                        !emit32(obj, arm64_stp_pre(ARM64_X12, ARM64_X13, ARM64_SP, -32)) ||
                        !emit32(obj, arm64_stp_off(ARM64_X14, ARM64_X15, ARM64_SP, 16)) ||
                        !emit32(obj, arm64_ldp_off(ARM64_X12, ARM64_X13, ARM64_X10, 0)) ||
                        !emit32(obj, arm64_ldp_off(ARM64_X14, ARM64_X15, ARM64_X11, 0)) ||
                        !emit32(obj, arm64_ldaxp(ARM64_X16, ARM64_X17, ARM64_X9)) ||
                        !emit32(obj, arm64_cmp_reg(true, ARM64_X16, ARM64_X12)) ||
                        !emit32(obj, arm64_b_cond(ARM64_COND_NE, 7)) ||
                        !emit32(obj, arm64_cmp_reg(true, ARM64_X17, ARM64_X13)) ||
                        !emit32(obj, arm64_b_cond(ARM64_COND_NE, 5)) ||
                        !emit32(obj, arm64_stlxp(ARM64_X16, ARM64_X14, ARM64_X15, ARM64_X9)) ||
                        !emit32(obj, arm64_cbnz(false, ARM64_X16, -6)) ||
                        !emit32(obj, arm64_movz(false, ARM64_X9, 1u, 0u)) ||
                        !emit32(obj, arm64_b(4)) ||
                        !emit32(obj, arm64_clrex()) ||
                        !emit32(obj, arm64_stp_off(ARM64_X16, ARM64_X17, ARM64_X10, 0)) ||
                        !emit32(obj, arm64_movz(false, ARM64_X9, 0u, 0u)) ||
                        !emit32(obj, arm64_dmb_ish()) ||
                        !emit32(obj, arm64_ldp_off(ARM64_X14, ARM64_X15, ARM64_SP, 16)) ||
                        !emit32(obj, arm64_ldp_post(ARM64_X12, ARM64_X13, ARM64_SP, 32)) ||
                        !emit_store_val(g, cur, ARM64_X9)) {
                        return false;
                    }
                    break;
                }

                case IR_FENCE: {
                    if (ins->imm_u64 == 2u) {
                        if (!emit32(obj, arm64_yield())) { return false; }
                    } else if (ins->imm_u64 == 0u && ins->cmp != IR_MO_RELAXED) {
                        uint32_t fw = (ins->cmp == IR_MO_ACQUIRE || ins->cmp == IR_MO_CONSUME)
                                          ? arm64_dmb_ishld()
                                          : arm64_dmb_ish();
                        if (!emit32(obj, fw)) { return false; }
                    }
                    break;
                }

                case IR_CPUID: {
                    if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X9) ||
                        !emit32(obj, arm64_stp_off(ARM64_XZR, ARM64_XZR, ARM64_X9, 0))) {
                        return false;
                    }
                    break;
                }

                case IR_GS_LOAD: {
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!emit32(obj, arm64_movz(true, rd, 0u, 0u)) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_DYN_ALLOCA: {
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X16) ||
                        !emit32(obj, arm64_add_imm(true, ARM64_X16, ARM64_X16, 15u, false)) ||
                        !emit32(obj, arm64_lsr_imm(true, ARM64_X16, ARM64_X16, 4u)) ||
                        !emit32(obj, arm64_lsl_imm(true, ARM64_X16, ARM64_X16, 4u))) {
                        return false;
                    }
                    if (g->target->needs_chkstk) {
                        /* Probe Windows 4 KiB stack guard pages sequentially without reading below SP */
                        if (!emit32(obj, arm64_cmp_imm_sh(true, ARM64_X16, 1u, true)) ||
                            !emit32(obj, arm64_b_cond(ARM64_COND_CC, 5)) ||
                            !emit32(obj, arm64_sub_imm(true, ARM64_SP, ARM64_SP, 1u, true)) ||
                            !emit32(obj, arm64_ldr_uoff(8u, ARM64_X17, ARM64_SP, 0u)) ||
                            !emit32(obj, arm64_sub_imm(true, ARM64_X16, ARM64_X16, 1u, true)) ||
                            !emit32(obj, arm64_b(-5))) {
                            return false;
                        }
                    }
                    if (!emit32(obj, 0xcb3063ffu)) { /* sub sp, sp, x16, uxtx */
                        return false;
                    }
                    if (g->target->needs_chkstk) {
                        if (!emit32(obj, arm64_ldr_uoff(8u, ARM64_X17, ARM64_SP, 0u))) {
                            return false;
                        }
                    }
                    if (!zeus_a64_emit_reg_add_imm(obj, rd, ARM64_SP, g->out_arg_size, false) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_SELECT: {
                    Arm64Cond cc = ARM64_COND_NE;
                    bool fused_flags = (g->skip_inst[cur] == 3u || g->skip_inst[cur] == 25u);
                    if (fused_flags) {
                        /* Flags already set by fused IR_ICMP or IR_FCMP ins->a (no CMP #0 needed!) */
                        const ZeusIrInst *cins = &fn->insts[ins->a];
                        if (cins->op == IR_FCMP) {
                            cc = zeus_a64_map_fcmp_cond(cins->cmp);
                        } else {
                            ZeusIrCmp scmp = cins->cmp;
                            uint32_t sh_id = ZEUS_IR_NONE, rn_id = 0u, rm_id = 0u, stype = 0u, sh = 0u;
                            bool swp = false;
                            if (zeus_a64_match_shifted_cmp(fn, g->use_count, g->skip_inst, ins->a, 1u,
                                                  &sh_id, &rn_id, &rm_id, &stype, &sh, &swp) && swp) {
                                scmp = zeus_a64_swap_ir_cmp(scmp);
                            }
                            cc = zeus_a64_map_icmp_cond(scmp);
                        }
                    } else {
                        uint32_t r_cond = ARM64_X9;
                        bool c64 = ir_type_is_64(fn->insts[ins->a].type);
                        if (!get_gp_operand(g, ins->a, ARM64_X9, &r_cond) ||
                            !emit32(obj, arm64_cmp_imm(c64, r_cond, 0u))) {
                            return false;
                        }
                    }
                    if (zeus_ir_type_is_float(ins->type)) {
                        bool is_f64 = (ins->type == IR_F64);
                        uint32_t tb = resolve_alias(g, ins->b);
                        uint32_t fc = resolve_alias(g, ins->c);
                        uint32_t vd = get_fp_dst(g, cur, 0u);
                        uint32_t vt = 0u, vf = 1u;
                        if (!get_fp_operand(g, tb, is_f64, 0u, &vt) ||
                            !get_fp_operand(g, fc, is_f64, 1u, &vf) ||
                            !emit32(obj, arm64_fcsel(is_f64, vd, vt, vf, cc)) ||
                            !zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) {
                            return false;
                        }
                        break;
                    }
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    Arm64Cond inv_cc = (Arm64Cond)((uint32_t)cc ^ 1u);
                    if (g->skip_inst[cur] == 25u || g->skip_inst[cur] == 26u) {
                        /* CRC-step peephole: SELECT(cond, XOR(LSHR(v, s), k), LSHR(v, s))
                         * Emit LSR (1c, parallel with TST) + EOR (1c) + CSEL (1c) = 3c critical path
                         * instead of TST + CSEL + shifted-EOR (4c on Apple Silicon)! */
                        bool xor_is_true = (fn->insts[ins->b].op == IR_XOR);
                        uint32_t xid = xor_is_true ? ins->b : ins->c;
                        uint32_t lid = xor_is_true ? ins->c : ins->b;
                        const ZeusIrInst *xi = &fn->insts[xid];
                        const ZeusIrInst *li = &fn->insts[lid];
                        uint32_t k_id = (xi->a == lid) ? xi->b : xi->a;
                        uint32_t v_id = li->a;
                        uint32_t sh = (uint32_t)fn->insts[li->b].imm_u64;
                        uint32_t rk = ARM64_X10, rv = ARM64_X11;
                        if (!get_gp_operand(g, k_id, ARM64_X10, &rk) ||
                            !get_gp_operand(g, v_id, ARM64_X11, &rv)) {
                            return false;
                        }
                        if (rv == ARM64_X10) {
                            if (!emit32(obj, arm64_mov_reg(sf64, ARM64_X11, rv))) { return false; }
                            rv = ARM64_X11;
                        }
                        Arm64Cond cc_xor = xor_is_true ? cc : inv_cc;
                        if (!emit32(obj, arm64_lsr_imm(sf64, ARM64_X11, rv, sh)) ||
                            !emit32(obj, arm64_eor_reg(sf64, ARM64_X10, ARM64_X11, rk)) ||
                            !emit32(obj, arm64_csel(sf64, rd, ARM64_X10, ARM64_X11, cc_xor)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                        break;
                    }
                    uint32_t tb = resolve_alias(g, ins->b);
                    uint32_t fc = resolve_alias(g, ins->c);
                    bool b_is_c = (fn->insts[tb].op == IR_CONST_I);
                    bool c_is_c = (fn->insts[fc].op == IR_CONST_I);
                    uint64_t bv = b_is_c ? fn->insts[tb].imm_u64 : 0u;
                    uint64_t cv = c_is_c ? fn->insts[fc].imm_u64 : 0u;
                    if (b_is_c && c_is_c && bv == 1u && cv == 0u) {
                        if (!emit32(obj, arm64_cset(sf64, rd, cc))) { return false; }
                    } else if (b_is_c && c_is_c && bv == 0u && cv == 1u) {
                        if (!emit32(obj, arm64_cset(sf64, rd, inv_cc))) { return false; }
                    } else if (b_is_c && bv == 1u) {
                        uint32_t r_false = ARM64_X11;
                        if (!get_gp_operand(g, fc, ARM64_X11, &r_false) ||
                            !emit32(obj, arm64_csinc(sf64, rd, r_false, ARM64_XZR, inv_cc))) {
                            return false;
                        }
                    } else if (c_is_c && cv == 1u) {
                        uint32_t r_true = ARM64_X10;
                        if (!get_gp_operand(g, tb, ARM64_X10, &r_true) ||
                            !emit32(obj, arm64_csinc(sf64, rd, r_true, ARM64_XZR, cc))) {
                            return false;
                        }
                    } else if (b_is_c && bv == UINT64_MAX) {
                        uint32_t r_false = ARM64_X11;
                        if (!get_gp_operand(g, fc, ARM64_X11, &r_false) ||
                            !emit32(obj, arm64_csinv(sf64, rd, r_false, ARM64_XZR, inv_cc))) {
                            return false;
                        }
                    } else if (c_is_c && cv == UINT64_MAX) {
                        uint32_t r_true = ARM64_X10;
                        if (!get_gp_operand(g, tb, ARM64_X10, &r_true) ||
                            !emit32(obj, arm64_csinv(sf64, rd, r_true, ARM64_XZR, cc))) {
                            return false;
                        }
                    } else {
                        uint32_t r_true = ARM64_XZR;
                        uint32_t r_false = ARM64_XZR;
                        if (!(b_is_c && bv == 0u)) {
                            r_true = ARM64_X10;
                            if (!get_gp_operand(g, tb, ARM64_X10, &r_true)) { return false; }
                        }
                        if (!(c_is_c && cv == 0u)) {
                            r_false = ARM64_X11;
                            if (!get_gp_operand(g, fc, ARM64_X11, &r_false)) { return false; }
                        }
                        if (!emit32(obj, arm64_csel(sf64, rd, r_true, r_false, cc))) {
                            return false;
                        }
                    }
                    if (!emit_store_val(g, cur, rd)) { return false; }
                    break;
                }

        default: break;
    }
    return true;
}

bool zeus_a64_emit_inst_const_addr(Arm64FnGen *g, uint32_t cur) {
    ZeusObjImage *obj = g->obj;
    const ZeusIrInst *ins = &g->fn->insts[cur];
    switch (ins->op) {
                case IR_CONST_I: {
                    if (is_remat_const(g, cur)) {
                        break;
                    }
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!arm64_emit_mov_imm64(&obj->text, rd, ins->imm_u64) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_CONST_F: {
                    if (is_remat_const(g, cur)) {
                        break;
                    }
                    if (ins->imm_u64 == 0u && val_reg(g, cur) >= 0) {
                        if (!emit32(obj, arm64_fmov_gp_to_fp(ins->type == IR_F64,
                                                             (uint32_t)val_reg(g, cur),
                                                             ARM64_XZR))) {
                            return false;
                        }
                        break;
                    }
                    if (!arm64_emit_mov_imm64(&obj->text, ARM64_X9, ins->imm_u64) ||
                        !emit_store_val(g, cur, ARM64_X9)) {
                        return false;
                    }
                    break;
                }

                case IR_SYM_ADDR: {
                    if (is_remat_const(g, cur)) {
                        break;
                    }
                    uint32_t sym_idx = zeus_obj_intern_sym(obj, ins->sym);
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    size_t adrp_off = obj->text.len;
                    if (!emit32(obj, arm64_adrp(rd, 0)) ||
                        !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, adrp_off, sym_idx,
                                           ZEUS_RELOC_ARM64_ADRP21, 0)) {
                        return false;
                    }
                    size_t add_off = obj->text.len;
                    if (!emit32(obj, arm64_add_imm(true, rd, rd, 0u, false)) ||
                        !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, add_off, sym_idx,
                                           ZEUS_RELOC_ARM64_ADD_LO12, 0) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_BLOCK_ADDR: {
                    uint32_t sym_idx = zeus_obj_intern_sym(obj, ins->sym);
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    size_t adrp_off = obj->text.len;
                    if (!emit32(obj, arm64_adrp(rd, 0)) ||
                        !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, adrp_off, sym_idx,
                                           ZEUS_RELOC_ARM64_ADRP21, 0)) {
                        return false;
                    }
                    size_t add_off = obj->text.len;
                    if (!emit32(obj, arm64_add_imm(true, rd, rd, 0u, false)) ||
                        !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, add_off, sym_idx,
                                           ZEUS_RELOC_ARM64_ADD_LO12, 0) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_GLOBAL_ADDR: {
                    if (is_remat_const(g, cur)) {
                        break;
                    }
                    uint32_t sym_idx = zeus_obj_intern_sym(obj, ins->sym);
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    size_t adrp_off = obj->text.len;
                    if (!emit32(obj, arm64_adrp(rd, 0)) ||
                        !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, adrp_off, sym_idx,
                                           ZEUS_RELOC_ARM64_GOT_ADRP, 0)) {
                        return false;
                    }
                    size_t ldr_off = obj->text.len;
                    if (!emit32(obj, arm64_ldr_uoff(8u, rd, rd, 0u)) ||
                        !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, ldr_off, sym_idx,
                                           ZEUS_RELOC_ARM64_GOT_LD64, 0) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_TLS_ADDR: {
                    uint32_t sym_idx = zeus_obj_intern_sym(obj, ins->sym);
                    obj->syms[sym_idx].is_tls = true;
                    if (g->target->os == ZEUS_OS_DARWIN) {
                        /* Darwin TLV: adrp x0, sym@TLVPPAGE; ldr x0, [x0, sym@TLVPPAGEOFF];
                         *             ldr x16, [x0]; blr x16 -> addr in x0 */
                        size_t adrp_off = obj->text.len;
                        if (!emit32(obj, arm64_adrp(ARM64_X0, 0)) ||
                            !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, adrp_off, sym_idx,
                                               ZEUS_RELOC_ARM64_TLVP_PAGE21, 0)) {
                            return false;
                        }
                        size_t ldr_off = obj->text.len;
                        if (!emit32(obj, arm64_ldr_uoff(8u, ARM64_X0, ARM64_X0, 0u)) ||
                            !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, ldr_off, sym_idx,
                                               ZEUS_RELOC_ARM64_TLVP_PAGEOFF12, 0) ||
                            !emit32(obj, arm64_ldr_uoff(8u, ARM64_X16, ARM64_X0, 0u)) ||
                            !emit32(obj, arm64_blr(ARM64_X16)) ||
                            !emit_store_val(g, cur, ARM64_X0)) {
                            return false;
                        }
                    } else if (g->target->os == ZEUS_OS_LINUX) {
                        if ((obj->target_features & ZEUS_FEAT_PIC) != 0u) {
                            /* ELF General-Dynamic TLSDESC (safe for -shared / dlopen):
                             *   adrp x0, :tlsdesc:sym            (R_AARCH64_TLSDESC_ADR_PAGE21)
                             *   ldr  x1, [x0, :tlsdesc_lo12:sym] (R_AARCH64_TLSDESC_LD64_LO12)
                             *   add  x0, x0, :tlsdesc_lo12:sym   (R_AARCH64_TLSDESC_ADD_LO12)
                             *   .tlsdesccall sym                 (R_AARCH64_TLSDESC_CALL)
                             *   blr  x1
                             *   mrs  x9, tpidr_el0
                             *   add  x0, x9, x0 */
                            size_t adrp_off = obj->text.len;
                            if (!emit32(obj, arm64_adrp(ARM64_X0, 0)) ||
                                !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, adrp_off, sym_idx,
                                                   ZEUS_RELOC_ARM64_TLSDESC_ADR_PAGE21, 0)) {
                                return false;
                            }
                            size_t ldr_off = obj->text.len;
                            if (!emit32(obj, arm64_ldr_uoff(8u, ARM64_X1, ARM64_X0, 0u)) ||
                                !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, ldr_off, sym_idx,
                                                   ZEUS_RELOC_ARM64_TLSDESC_LD64_LO12, 0)) {
                                return false;
                            }
                            size_t add_off = obj->text.len;
                            if (!emit32(obj, arm64_add_imm(true, ARM64_X0, ARM64_X0, 0u, false)) ||
                                !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, add_off, sym_idx,
                                                   ZEUS_RELOC_ARM64_TLSDESC_ADD_LO12, 0)) {
                                return false;
                            }
                            size_t call_off = obj->text.len;
                            if (!emit32(obj, arm64_blr(ARM64_X1)) ||
                                !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, call_off, sym_idx,
                                                   ZEUS_RELOC_ARM64_TLSDESC_CALL, 0) ||
                                !emit32(obj, arm64_mrs_tpidr_el0(ARM64_X9)) ||
                                !emit32(obj, arm64_add_reg(true, ARM64_X0, ARM64_X9, ARM64_X0)) ||
                                !emit_store_val(g, cur, ARM64_X0)) {
                                return false;
                            }
                        } else {
                            /* ELF Local-Exec: mrs x9, tpidr_el0; add x9, x9, #:tprel_hi12:sym, lsl #12;
                             *                 add x9, x9, #:tprel_lo12_nc:sym */
                            if (!emit32(obj, arm64_mrs_tpidr_el0(ARM64_X9))) { return false; }
                            size_t hi_off = obj->text.len;
                            if (!emit32(obj, arm64_add_imm(true, ARM64_X9, ARM64_X9, 0u, true)) ||
                                !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, hi_off, sym_idx,
                                                   ZEUS_RELOC_ARM64_TLSLE_HI12, 0)) {
                                return false;
                            }
                            size_t lo_off = obj->text.len;
                            if (!emit32(obj, arm64_add_imm(true, ARM64_X9, ARM64_X9, 0u, false)) ||
                                !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, lo_off, sym_idx,
                                                   ZEUS_RELOC_ARM64_TLSLE_LO12, 0) ||
                                !emit_store_val(g, cur, ARM64_X9)) {
                                return false;
                            }
                        }
                    } else {
                        /* Windows ARM64 TEB TLS:
                         *   adrp x9, _tls_index
                         *   ldr  w9, [x9, :lo12:_tls_index]
                         *   ldr  x10, [x18, #0x58]
                         *   ldr  x10, [x10, x9, lsl #3]
                         *   add  x9, x10, :secrel_hi12:sym, lsl #12
                         *   add  x9, x9,  :secrel_lo12:sym */
                        uint32_t tidx = zeus_obj_get_tls_index_sym(obj);
                        size_t adrp_off = obj->text.len;
                        if (!emit32(obj, arm64_adrp(ARM64_X9, 0)) ||
                            !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, adrp_off, tidx,
                                               ZEUS_RELOC_ARM64_ADRP21, 0)) {
                            return false;
                        }
                        size_t ld_off = obj->text.len;
                        if (!emit32(obj, arm64_ldr_uoff(4u, ARM64_X9, ARM64_X9, 0u)) ||
                            !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, ld_off, tidx,
                                               ZEUS_RELOC_ARM64_WIN_LD32_LO12, 0) ||
                            !emit32(obj, arm64_ldr_uoff(8u, ARM64_X10, 18u, 0x58u)) ||
                            !emit32(obj, arm64_ldr_reg(8u, ARM64_X10, ARM64_X10, ARM64_X9, 3u, true))) {
                            return false;
                        }
                        size_t hi_off = obj->text.len;
                        if (!emit32(obj, arm64_add_imm(true, ARM64_X9, ARM64_X10, 0u, true)) ||
                            !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, hi_off, sym_idx,
                                               ZEUS_RELOC_ARM64_SECREL_HI12, 0)) {
                            return false;
                        }
                        size_t lo_off = obj->text.len;
                        if (!emit32(obj, arm64_add_imm(true, ARM64_X9, ARM64_X9, 0u, false)) ||
                            !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, lo_off, sym_idx,
                                               ZEUS_RELOC_ARM64_SECREL_LO12, 0) ||
                            !emit_store_val(g, cur, ARM64_X9)) {
                            return false;
                        }
                    }
                    break;
                }

        default: break;
    }
    return true;
}

bool zeus_a64_emit_inst_load(Arm64FnGen *g, uint32_t b, uint32_t cur) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    const ZeusIrInst *ins = &fn->insts[cur];
    switch (ins->op) {
                case IR_LOAD: {
                    /* Campaign 22: zero-stall GP<->FP bitcast forwarding (`memcpy(&f, &u, 4/8)`) */
                    if (g->opt_level >= ZEUS_OPT_O1 && !ins->is_volatile &&
                        ins->prev_inst != ZEUS_IR_NONE && ins->a < fn->inst_count &&
                        fn->insts[ins->a].op == IR_ALLOCA && !fn->insts[ins->a].is_volatile) {
                        const ZeusIrInst *pst = &fn->insts[ins->prev_inst];
                        if (pst->op == IR_STORE && !pst->is_volatile && pst->a == ins->a &&
                            pst->b < fn->inst_count &&
                            g->skip_inst[pst->b] != 1u && g->skip_inst[pst->b] != 2u) {
                            ZeusIrType sty = fn->insts[pst->b].type;
                            ZeusIrType lty = ins->type;
                            if ((lty == IR_F32 && sty == IR_I32) || (lty == IR_F64 && sty == IR_I64)) {
                                bool is_f64 = (lty == IR_F64);
                                uint32_t rs = ARM64_X9;
                                uint32_t vd = get_fp_dst(g, cur, 0u);
                                if (!get_gp_operand(g, pst->b, ARM64_X9, &rs) ||
                                    !emit32(obj, arm64_fmov_gp_to_fp(is_f64, vd, rs)) ||
                                    !zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) {
                                    return false;
                                }
                                break;
                            }
                            if ((lty == IR_I32 && sty == IR_F32) || (lty == IR_I64 && sty == IR_F64)) {
                                bool is_f64 = (sty == IR_F64);
                                uint32_t vs = 0u;
                                uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                                if (!get_fp_operand(g, pst->b, is_f64, 0u, &vs) ||
                                    !emit32(obj, arm64_fmov_fp_to_gp(is_f64, rd, vs)) ||
                                    !emit_store_val(g, cur, rd)) {
                                    return false;
                                }
                                break;
                            }
                        }
                    }
                    if (g->alloca_reg != NULL && ins->a < g->alloca_reg_limit &&
                        g->alloca_reg[ins->a] >= 0) {
                        uint32_t ar = (uint32_t)g->alloca_reg[ins->a];
                        if (zeus_ir_type_is_float(ins->type)) {
                            bool is_f64 = (ins->type == IR_F64);
                            uint32_t vd = get_fp_dst(g, cur, ar);
                            if (vd != ar && !emit32(obj, arm64_fmov_reg(is_f64, vd, ar))) {
                                return false;
                            }
                            if (!zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) { return false; }
                        } else {
                            uint32_t rd = get_gp_dst(g, cur, ar);
                            if (rd != ar && !emit32(obj, arm64_mov_reg(true, rd, ar))) {
                                return false;
                            }
                            if (!emit_store_val(g, cur, rd)) { return false; }
                        }
                        break;
                    }
                    uint32_t bytes = ir_type_bytes(ins->type);
                    BaseImmAddrMatch bm;
                    bool has_bm = (g->opt_level >= ZEUS_OPT_O1 &&
                                   zeus_a64_match_base_imm_addr(g, b, cur, ins->a, bytes, &bm));
                    if (!has_bm && ins->a < fn->inst_count && fn->insts[ins->a].op == IR_ALLOCA &&
                        fn->insts[ins->a].a <= 16u &&
                        (g->alloca_off[ins->a] & (bytes - 1u)) == 0u &&
                        g->alloca_off[ins->a] <= 0xfffu * bytes) {
                        bm.is_sp = true;
                        bm.is_unscaled = false;
                        bm.base_id = ZEUS_IR_NONE;
                        bm.imm = g->alloca_off[ins->a];
                        bm.simm9 = 0;
                        bm.fused_cnt = 0u;
                        has_bm = true;
                    }
                    if (zeus_ir_type_is_float(ins->type)) {
                        bool is_f64 = (ins->type == IR_F64);
                        /* Adjacent FP LDP S/D pair fusion ([base, #off] + [base, #off+bytes]) */
                        if (g->opt_level >= ZEUS_OPT_O1 && g->use_regalloc &&
                            !g->in_sw_dup && b != g->sw_dup_bb && b != g->sw_dup_hdr &&
                            !ins->is_volatile && g->ra.reg[cur] >= 0) {
                            bool sp1 = false, sp2 = false;
                            uint32_t b1 = ZEUS_IR_NONE, b2 = ZEUS_IR_NONE, o1 = 0u, o2 = 0u;
                            uint32_t nxt = zeus_a64_next_emitted_inst(g, cur);
                            if (nxt != ZEUS_IR_NONE && g->skip_inst[nxt] == 0u &&
                                fn->insts[nxt].op == IR_LOAD && !fn->insts[nxt].is_volatile &&
                                fn->insts[nxt].type == ins->type &&
                                g->ra.reg[nxt] >= 0 && g->ra.reg[nxt] != g->ra.reg[cur] &&
                                zeus_a64_extract_mem64_base_off(g, b, cur, ins->a, bytes, &sp1, &b1, &o1) &&
                                zeus_a64_extract_mem64_base_off(g, b, nxt, fn->insts[nxt].a, bytes, &sp2, &b2, &o2) &&
                                sp1 == sp2 && (sp1 || zeus_a64_mem_bases_equal(fn, b1, b2)) &&
                                (o1 & (bytes - 1u)) == 0u && (o2 & (bytes - 1u)) == 0u &&
                                (o2 == o1 + bytes || o1 == o2 + bytes)) {
                                uint32_t off_lo = o1 < o2 ? o1 : o2;
                                uint32_t max_off = is_f64 ? 504u : 252u;
                                if (off_lo <= max_off) {
                                    uint32_t r_base = g->fp_base;
                                    if (!sp1) {
                                        r_base = ARM64_X9;
                                        if (!get_gp_operand(g, b1, ARM64_X9, &r_base)) { return false; }
                                    }
                                    uint32_t v_lo = (o1 < o2) ? (uint32_t)g->ra.reg[cur]
                                                              : (uint32_t)g->ra.reg[nxt];
                                    uint32_t v_hi = (o1 < o2) ? (uint32_t)g->ra.reg[nxt]
                                                              : (uint32_t)g->ra.reg[cur];
                                    if (!emit32(obj, arm64_ldp_fp_off(is_f64, v_lo, v_hi, r_base,
                                                                      (int32_t)off_lo))) {
                                        return false;
                                    }
                                    g->skip_inst[nxt] = 1u;
                                    break;
                                }
                            }
                        }
                        uint32_t vd = get_fp_dst(g, cur, 0u);
                        IndexedAddrMatch im;
                        if (has_bm) {
                            uint32_t r_base = g->fp_base;
                            if (!bm.is_sp) {
                                r_base = ARM64_X9;
                                if (!get_gp_operand(g, bm.base_id, ARM64_X9, &r_base)) { return false; }
                            }
                            uint32_t w = bm.is_unscaled
                                             ? arm64_ldur_fp(is_f64, vd, r_base, bm.simm9)
                                             : arm64_ldr_fp_uoff(is_f64, vd, r_base, bm.imm);
                            if (!emit32(obj, w) ||
                                !zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) {
                                return false;
                            }
                        } else if (g->opt_level >= ZEUS_OPT_O1 &&
                                   zeus_a64_match_indexed_addr(fn, g->use_count, b, cur, ins->a, bytes, &im)) {
                            uint32_t r_base = ARM64_X10, r_idx = ARM64_X11;
                            if (!get_gp_operand(g, im.base_id, ARM64_X10, &r_base) ||
                                !get_gp_operand(g, im.idx_id, ARM64_X11, &r_idx) ||
                                !emit32(obj, arm64_ldr_fp_reg(is_f64, vd, r_base, r_idx,
                                                              im.option, im.scale)) ||
                                !zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) {
                                return false;
                            }
                        } else {
                            uint32_t r_ptr = ARM64_X9;
                            if (!get_gp_operand(g, ins->a, ARM64_X9, &r_ptr) ||
                                !emit32(obj, arm64_ldr_fp_uoff(is_f64, vd, r_ptr, 0u)) ||
                                !zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) {
                                return false;
                            }
                        }
                    } else {
                        /* Adjacent 32-bit/64-bit LDP pair fusion ([base, #off] + [base, #off+bytes]) */
                        if (g->opt_level >= ZEUS_OPT_O1 && g->use_regalloc &&
                            !g->in_sw_dup && b != g->sw_dup_bb && b != g->sw_dup_hdr &&
                            (bytes == 8u || bytes == 4u) &&
                            !ins->is_volatile && g->ra.reg[cur] >= 0) {
                            bool sp1 = false, sp2 = false;
                            uint32_t b1 = ZEUS_IR_NONE, b2 = ZEUS_IR_NONE, o1 = 0u, o2 = 0u;
                            uint32_t nxt = zeus_a64_next_emitted_inst(g, cur);
                            if (nxt != ZEUS_IR_NONE && g->skip_inst[nxt] == 0u &&
                                fn->insts[nxt].op == IR_LOAD && !fn->insts[nxt].is_volatile &&
                                !zeus_ir_type_is_float(fn->insts[nxt].type) &&
                                ir_type_bytes(fn->insts[nxt].type) == bytes &&
                                g->ra.reg[nxt] >= 0 && g->ra.reg[nxt] != g->ra.reg[cur] &&
                                zeus_a64_extract_mem64_base_off(g, b, cur, ins->a, bytes, &sp1, &b1, &o1) &&
                                zeus_a64_extract_mem64_base_off(g, b, nxt, fn->insts[nxt].a, bytes, &sp2, &b2, &o2) &&
                                sp1 == sp2 && (sp1 || (zeus_a64_mem_bases_equal(fn, b1, b2) && b1 != cur && b2 != cur)) &&
                                (o1 & (bytes - 1u)) == 0u && (o2 & (bytes - 1u)) == 0u &&
                                (o2 == o1 + bytes || o1 == o2 + bytes)) {
                                uint32_t off_lo = o1 < o2 ? o1 : o2;
                                uint32_t max_off = (bytes == 8u) ? 504u : 252u;
                                if (off_lo <= max_off) {
                                    uint32_t r_base = g->fp_base;
                                    if (!sp1) {
                                        r_base = ARM64_X9;
                                        if (!get_gp_operand(g, b1, ARM64_X9, &r_base)) { return false; }
                                    }
                                    uint32_t r_lo = (o1 < o2) ? (uint32_t)g->ra.reg[cur]
                                                              : (uint32_t)g->ra.reg[nxt];
                                    uint32_t r_hi = (o1 < o2) ? (uint32_t)g->ra.reg[nxt]
                                                              : (uint32_t)g->ra.reg[cur];
                                    uint32_t pw = (bytes == 8u)
                                                      ? arm64_ldp_off(r_lo, r_hi, r_base, (int32_t)off_lo)
                                                      : arm64_ldp_w_off(r_lo, r_hi, r_base, (int32_t)off_lo);
                                    if (!emit32(obj, pw)) {
                                        return false;
                                    }
                                    g->skip_inst[nxt] = 1u;
                                    break;
                                }
                            }
                        }
                        uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                        IndexedAddrMatch im;
                        if (has_bm) {
                            uint32_t r_base = g->fp_base;
                            if (!bm.is_sp) {
                                r_base = ARM64_X9;
                                if (!get_gp_operand(g, bm.base_id, ARM64_X9, &r_base)) { return false; }
                            }
                            uint32_t w = bm.is_unscaled
                                             ? arm64_ldur(bytes, rd, r_base, bm.simm9)
                                             : arm64_ldr_uoff(bytes, rd, r_base, bm.imm);
                            if (!emit32(obj, w) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                        } else if (g->opt_level >= ZEUS_OPT_O1 &&
                            zeus_a64_match_indexed_addr(fn, g->use_count, b, cur, ins->a, bytes, &im)) {
                            uint32_t r_base = ARM64_X10, r_idx = ARM64_X11;
                            if (!get_gp_operand(g, im.base_id, ARM64_X10, &r_base) ||
                                !get_gp_operand(g, im.idx_id, ARM64_X11, &r_idx) ||
                                !emit32(obj, arm64_ldr_reg(bytes, rd, r_base, r_idx,
                                                           im.option, im.scale)) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                        } else {
                            uint32_t r_ptr = ARM64_X9;
                            if (!get_gp_operand(g, ins->a, ARM64_X9, &r_ptr) ||
                                !emit32(obj, arm64_ldr_uoff(bytes, rd, r_ptr, 0u)) ||
                                !emit_store_val(g, cur, rd)) {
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

bool zeus_a64_emit_inst_store(Arm64FnGen *g, uint32_t b, uint32_t cur) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    const ZeusIrInst *ins = &fn->insts[cur];
    switch (ins->op) {
                case IR_STORE: {
                    ZeusIrType vty = fn->insts[ins->b].type;
                    if (g->alloca_reg != NULL && ins->a < g->alloca_reg_limit &&
                        g->alloca_reg[ins->a] >= 0) {
                        uint32_t ar = (uint32_t)g->alloca_reg[ins->a];
                        if (zeus_ir_type_is_float(vty)) {
                            if (!zeus_a64_emit_load_val_fp(g, ins->b, vty == IR_F64, ar)) { return false; }
                        } else {
                            uint32_t src = ARM64_X9;
                            if (!get_gp_operand(g, ins->b, ar, &src)) { return false; }
                            if (vty == IR_I32) {
                                /* Keep upper 32 bits clear for zero-cost IR_ZEXT(IR_LOAD) aliasing */
                                if (!emit32(obj, arm64_mov_reg(false, ar, src))) { return false; }
                            } else if (src != ar) {
                                if (!emit32(obj, arm64_mov_reg(true, ar, src))) { return false; }
                            }
                        }
                        break;
                    }
                    uint32_t bytes = ir_type_bytes(vty);
                    BaseImmAddrMatch bm;
                    bool has_bm = (g->opt_level >= ZEUS_OPT_O1 &&
                                   zeus_a64_match_base_imm_addr(g, b, cur, ins->a, bytes, &bm));
                    if (!has_bm && ins->a < fn->inst_count && fn->insts[ins->a].op == IR_ALLOCA &&
                        fn->insts[ins->a].a <= 16u &&
                        (g->alloca_off[ins->a] & (bytes - 1u)) == 0u &&
                        g->alloca_off[ins->a] <= 0xfffu * bytes) {
                        bm.is_sp = true;
                        bm.is_unscaled = false;
                        bm.base_id = ZEUS_IR_NONE;
                        bm.imm = g->alloca_off[ins->a];
                        bm.simm9 = 0;
                        bm.fused_cnt = 0u;
                        has_bm = true;
                    }
                    if (zeus_ir_type_is_float(vty)) {
                        bool is_f64 = (vty == IR_F64);
                        /* Adjacent FP STP S/D pair fusion ([base, #off] + [base, #off+bytes]) */
                        if (g->opt_level >= ZEUS_OPT_O1 && !ins->is_volatile) {
                            bool sp1 = false, sp2 = false;
                            uint32_t b1 = ZEUS_IR_NONE, b2 = ZEUS_IR_NONE, o1 = 0u, o2 = 0u;
                            uint32_t nxt = zeus_a64_next_emitted_inst(g, cur);
                            if (nxt != ZEUS_IR_NONE && g->skip_inst[nxt] == 0u &&
                                fn->insts[nxt].op == IR_STORE && !fn->insts[nxt].is_volatile &&
                                fn->insts[fn->insts[nxt].b].type == vty &&
                                g->skip_inst[fn->insts[nxt].b] == 0u &&
                                zeus_a64_extract_mem64_base_off(g, b, cur, ins->a, bytes, &sp1, &b1, &o1) &&
                                zeus_a64_extract_mem64_base_off(g, b, nxt, fn->insts[nxt].a, bytes, &sp2, &b2, &o2) &&
                                sp1 == sp2 && (sp1 || zeus_a64_mem_bases_equal(fn, b1, b2)) &&
                                (o1 & (bytes - 1u)) == 0u && (o2 & (bytes - 1u)) == 0u &&
                                (o2 == o1 + bytes || o1 == o2 + bytes)) {
                                uint32_t off_lo = o1 < o2 ? o1 : o2;
                                uint32_t max_off = is_f64 ? 504u : 252u;
                                if (off_lo <= max_off) {
                                    uint32_t v1 = 0u, v2 = 1u;
                                    if (!get_fp_operand(g, ins->b, is_f64, 0u, &v1) ||
                                        !get_fp_operand(g, fn->insts[nxt].b, is_f64, 1u, &v2)) {
                                        return false;
                                    }
                                    uint32_t r_base = g->fp_base;
                                    if (!sp1) {
                                        r_base = ARM64_X10;
                                        if (!get_gp_operand(g, b1, ARM64_X10, &r_base)) { return false; }
                                    }
                                    uint32_t v_lo = (o1 < o2) ? v1 : v2;
                                    uint32_t v_hi = (o1 < o2) ? v2 : v1;
                                    if (!emit32(obj, arm64_stp_fp_off(is_f64, v_lo, v_hi, r_base,
                                                                      (int32_t)off_lo))) {
                                        return false;
                                    }
                                    g->skip_inst[nxt] = 1u;
                                    break;
                                }
                            }
                        }
                        uint32_t vv = 0u;
                        if (!get_fp_operand(g, ins->b, is_f64, 0u, &vv)) { return false; }
                        IndexedAddrMatch im;
                        if (has_bm) {
                            uint32_t r_base = g->fp_base;
                            if (!bm.is_sp) {
                                r_base = ARM64_X10;
                                if (!get_gp_operand(g, bm.base_id, ARM64_X10, &r_base)) { return false; }
                            }
                            uint32_t w = bm.is_unscaled
                                             ? arm64_stur_fp(is_f64, vv, r_base, bm.simm9)
                                             : arm64_str_fp_uoff(is_f64, vv, r_base, bm.imm);
                            if (!emit32(obj, w)) {
                                return false;
                            }
                        } else if (g->opt_level >= ZEUS_OPT_O1 &&
                                   zeus_a64_match_indexed_addr(fn, g->use_count, b, cur, ins->a, bytes, &im)) {
                            uint32_t r_base = ARM64_X10, r_idx = ARM64_X11;
                            if (!get_gp_operand(g, im.base_id, ARM64_X10, &r_base) ||
                                !get_gp_operand(g, im.idx_id, ARM64_X11, &r_idx) ||
                                !emit32(obj, arm64_str_fp_reg(is_f64, vv, r_base, r_idx,
                                                              im.option, im.scale))) {
                                return false;
                            }
                        } else {
                            uint32_t r_ptr = ARM64_X10;
                            if (!get_gp_operand(g, ins->a, ARM64_X10, &r_ptr) ||
                                !emit32(obj, arm64_str_fp_uoff(is_f64, vv, r_ptr, 0u))) {
                                return false;
                            }
                        }
                    } else {
                        /* Adjacent 32-bit/64-bit STP pair fusion ([base, #off] + [base, #off+bytes]) */
                        if (g->opt_level >= ZEUS_OPT_O1 && (bytes == 8u || bytes == 4u) &&
                            !ins->is_volatile) {
                            bool sp1 = false, sp2 = false;
                            uint32_t b1 = ZEUS_IR_NONE, b2 = ZEUS_IR_NONE, o1 = 0u, o2 = 0u;
                            uint32_t nxt = zeus_a64_next_emitted_inst(g, cur);
                            if (nxt != ZEUS_IR_NONE && g->skip_inst[nxt] == 0u &&
                                fn->insts[nxt].op == IR_STORE && !fn->insts[nxt].is_volatile &&
                                !zeus_ir_type_is_float(fn->insts[fn->insts[nxt].b].type) &&
                                ir_type_bytes(fn->insts[fn->insts[nxt].b].type) == bytes &&
                                (g->skip_inst[fn->insts[nxt].b] == 0u ||
                                 (g->skip_inst[fn->insts[nxt].b] == 1u &&
                                  fn->insts[fn->insts[nxt].b].op == IR_TRUNC)) &&
                                zeus_a64_extract_mem64_base_off(g, b, cur, ins->a, bytes, &sp1, &b1, &o1) &&
                                zeus_a64_extract_mem64_base_off(g, b, nxt, fn->insts[nxt].a, bytes, &sp2, &b2, &o2) &&
                                sp1 == sp2 && (sp1 || zeus_a64_mem_bases_equal(fn, b1, b2)) &&
                                (o1 & (bytes - 1u)) == 0u && (o2 & (bytes - 1u)) == 0u &&
                                (o2 == o1 + bytes || o1 == o2 + bytes)) {
                                uint32_t off_lo = o1 < o2 ? o1 : o2;
                                uint32_t max_off = (bytes == 8u) ? 504u : 252u;
                                if (off_lo <= max_off) {
                                    uint32_t raw1 = ins->b;
                                    if (raw1 < fn->inst_count && fn->insts[raw1].op == IR_TRUNC &&
                                        g->skip_inst[raw1] == 1u) {
                                        raw1 = fn->insts[raw1].a;
                                    }
                                    uint32_t raw2 = fn->insts[nxt].b;
                                    if (raw2 < fn->inst_count && fn->insts[raw2].op == IR_TRUNC &&
                                        g->skip_inst[raw2] == 1u) {
                                        raw2 = fn->insts[raw2].a;
                                    }
                                    uint32_t v1_id = resolve_alias(g, raw1);
                                    uint32_t v2_id = resolve_alias(g, raw2);
                                    bool z1 = (fn->insts[v1_id].op == IR_CONST_I &&
                                               fn->insts[v1_id].imm_u64 == 0u);
                                    bool z2 = (fn->insts[v2_id].op == IR_CONST_I &&
                                               fn->insts[v2_id].imm_u64 == 0u);
                                    uint32_t r_v1 = ARM64_XZR, r_v2 = ARM64_XZR;
                                    if (!z1) {
                                        r_v1 = ARM64_X9;
                                        if (!get_gp_operand(g, v1_id, ARM64_X9, &r_v1)) { return false; }
                                    }
                                    if (!z2) {
                                        r_v2 = ARM64_X10;
                                        if (!get_gp_operand(g, v2_id, ARM64_X10, &r_v2)) { return false; }
                                    }
                                    uint32_t r_base = g->fp_base;
                                    if (!sp1) {
                                        r_base = ARM64_X11;
                                        if (!get_gp_operand(g, b1, ARM64_X11, &r_base)) { return false; }
                                    }
                                    uint32_t r_lo = (o1 < o2) ? r_v1 : r_v2;
                                    uint32_t r_hi = (o1 < o2) ? r_v2 : r_v1;
                                    uint32_t pw = (bytes == 8u)
                                                      ? arm64_stp_off(r_lo, r_hi, r_base, (int32_t)off_lo)
                                                      : arm64_stp_w_off(r_lo, r_hi, r_base, (int32_t)off_lo);
                                    if (!emit32(obj, pw)) {
                                        return false;
                                    }
                                    g->skip_inst[nxt] = 1u;
                                    break;
                                }
                            }
                        }
                        uint32_t raw_val_id = ins->b;
                        if (g->opt_level >= ZEUS_OPT_O1 && raw_val_id < fn->inst_count &&
                            fn->insts[raw_val_id].op == IR_TRUNC && g->skip_inst[raw_val_id] == 1u) {
                            raw_val_id = fn->insts[raw_val_id].a;
                        }
                        uint32_t st_val_id = resolve_alias(g, raw_val_id);
                        bool is_zero_val = (g->opt_level >= ZEUS_OPT_O1 &&
                                            fn->insts[st_val_id].op == IR_CONST_I &&
                                            fn->insts[st_val_id].imm_u64 == 0u);
                        uint32_t r_val = ARM64_XZR;
                        if (!is_zero_val) {
                            r_val = ARM64_X9;
                            if (!get_gp_operand(g, raw_val_id, ARM64_X9, &r_val)) { return false; }
                        }
                        IndexedAddrMatch im;
                        if (has_bm) {
                            uint32_t r_base = g->fp_base;
                            if (!bm.is_sp) {
                                r_base = ARM64_X10;
                                if (!get_gp_operand(g, bm.base_id, ARM64_X10, &r_base)) { return false; }
                            }
                            uint32_t w = bm.is_unscaled
                                             ? arm64_stur(bytes, r_val, r_base, bm.simm9)
                                             : arm64_str_uoff(bytes, r_val, r_base, bm.imm);
                            if (!emit32(obj, w)) {
                                return false;
                            }
                        } else if (g->opt_level >= ZEUS_OPT_O1 &&
                            zeus_a64_match_indexed_addr(fn, g->use_count, b, cur, ins->a, bytes, &im)) {
                            uint32_t r_base = ARM64_X10, r_idx = ARM64_X11;
                            if (!get_gp_operand(g, im.base_id, ARM64_X10, &r_base) ||
                                !get_gp_operand(g, im.idx_id, ARM64_X11, &r_idx) ||
                                !emit32(obj, arm64_str_reg(bytes, r_val, r_base, r_idx,
                                                           im.option, im.scale))) {
                                return false;
                            }
                        } else {
                            uint32_t r_ptr = ARM64_X10;
                            if (!get_gp_operand(g, ins->a, ARM64_X10, &r_ptr) ||
                                !emit32(obj, arm64_str_uoff(bytes, r_val, r_ptr, 0u))) {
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

bool zeus_a64_emit_inst_int_alu(Arm64FnGen *g, uint32_t b, uint32_t cur) {
    (void)b;
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    const ZeusIrInst *ins = &fn->insts[cur];
    bool sf64 = ir_type_is_64(ins->type);
    switch (ins->op) {
                case IR_ADD:
                case IR_SUB: {
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (g->skip_inst[cur] == 29u) {
                        uint32_t r_a = ARM64_X9, r_b = ARM64_X10;
                        if (!get_gp_operand(g, ins->a, ARM64_X9, &r_a) ||
                            !get_gp_operand(g, ins->b, ARM64_X10, &r_b) ||
                            !emit32(obj, (ins->op == IR_ADD)
                                             ? arm64_adds_reg(sf64, rd, r_a, r_b)
                                             : arm64_subs_reg(sf64, rd, r_a, r_b)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                        break;
                    }
                    if (ins->op == IR_SUB && g->skip_inst[cur] == 28u) {
                        const ZeusIrInst *ai = &fn->insts[ins->b];
                        uint32_t src_id = (fn->insts[ai->b].op == IR_CONST_I &&
                                           fn->insts[ai->b].imm_u64 == 1u)
                                              ? ai->a : ai->b;
                        uint32_t lsb = 0u;
                        if (src_id < fn->inst_count && fn->insts[src_id].op == IR_LSHR &&
                            g->skip_inst[src_id] == 1u) {
                            lsb = (uint32_t)fn->insts[fn->insts[src_id].b].imm_u64;
                            src_id = fn->insts[src_id].a;
                        }
                        uint32_t r_src = ARM64_X9;
                        if (!get_gp_operand(g, src_id, ARM64_X9, &r_src) ||
                            !emit32(obj, arm64_sbfx(sf64, rd, r_src, lsb, 1u)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                        break;
                    }
                    if (g->skip_inst[cur] == 9u) {
                        uint32_t mul_id = ZEUS_IR_NONE, ma = 0u, mb = 0u, acc = 0u;
                        bool w_signed = false;
                        uint32_t wa = 0u, wb = 0u, sa = 0u, sb = 0u;
                        if (zeus_a64_match_madd_sub(fn, g->use_count, g->skip_inst, cur, 1u,
                                           &mul_id, &ma, &mb, &acc) &&
                            zeus_a64_match_widening_mul(fn, g->use_count, g->skip_inst, mul_id, 1u,
                                               &w_signed, &wa, &wb, &sa, &sb)) {
                            uint32_t r_ma = ARM64_X9, r_mb = ARM64_X10, r_acc = ARM64_X11;
                            if (!get_gp_operand(g, wa, ARM64_X9, &r_ma) ||
                                !get_gp_operand(g, wb, ARM64_X10, &r_mb) ||
                                !get_gp_operand(g, acc, ARM64_X11, &r_acc)) {
                                return false;
                            }
                            uint32_t w = (ins->op == IR_ADD)
                                             ? (w_signed ? arm64_smaddl(rd, r_ma, r_mb, r_acc)
                                                         : arm64_umaddl(rd, r_ma, r_mb, r_acc))
                                             : (w_signed ? arm64_smsubl(rd, r_ma, r_mb, r_acc)
                                                         : arm64_umsubl(rd, r_ma, r_mb, r_acc));
                            if (!emit32(obj, w) || !emit_store_val(g, cur, rd)) { return false; }
                            break;
                        }
                    }
                    if (g->skip_inst[cur] == 4u) {
                        uint32_t mul_id = ZEUS_IR_NONE, ma = 0u, mb = 0u, acc = 0u;
                        if (zeus_a64_match_madd_sub(fn, g->use_count, g->skip_inst, cur, 1u,
                                           &mul_id, &ma, &mb, &acc)) {
                            /* Strength-reduce `base + idx * (((1<<k)+1) << s)` (e.g. 24 = 3<<3,
                             * 144 = 9<<4, 12 = 3<<2, 40 = 5<<3, 48 = 3<<4) into 2 single-cycle
                             * shifted ADDs, avoiding `mov + 3-cycle madd`! */
                            if (ins->op == IR_ADD && g->opt_level >= ZEUS_OPT_O1 &&
                                (ins->type == IR_I32 || ins->type == IR_I64)) {
                                uint32_t m_idx = ZEUS_IR_NONE;
                                uint64_t mc = 0u;
                                if (fn->insts[mb].op == IR_CONST_I) {
                                    m_idx = ma;
                                    mc = sf64 ? fn->insts[mb].imm_u64 : (uint32_t)fn->insts[mb].imm_u64;
                                } else if (fn->insts[ma].op == IR_CONST_I) {
                                    m_idx = mb;
                                    mc = sf64 ? fn->insts[ma].imm_u64 : (uint32_t)fn->insts[ma].imm_u64;
                                }
                                if (m_idx != ZEUS_IR_NONE && mc >= 3u && mc <= 144u) {
                                    uint32_t s = 0u;
                                    uint64_t odd = mc;
                                    while ((odd & 1u) == 0u && s < 4u) { odd >>= 1; s++; }
                                    if (odd == 3u || odd == 5u || odd == 9u) {
                                        uint32_t k = (odd == 3u) ? 1u : ((odd == 5u) ? 2u : 3u);
                                        uint32_t r_idx = ARM64_X9, r_acc = ARM64_X11;
                                        if (!get_gp_operand(g, m_idx, ARM64_X9, &r_idx) ||
                                            !get_gp_operand(g, acc, ARM64_X11, &r_acc) ||
                                            !emit32(obj, arm64_add_lsl(sf64, ARM64_X10, r_idx, r_idx, k)) ||
                                            !emit32(obj, arm64_add_lsl(sf64, rd, r_acc, ARM64_X10, s)) ||
                                            !emit_store_val(g, cur, rd)) {
                                            return false;
                                        }
                                        break;
                                    }
                                }
                            }
                            uint32_t r_ma = ARM64_X9, r_mb = ARM64_X10, r_acc = ARM64_X11;
                            if (!get_gp_operand(g, ma, ARM64_X9, &r_ma) ||
                                !get_gp_operand(g, mb, ARM64_X10, &r_mb) ||
                                !get_gp_operand(g, acc, ARM64_X11, &r_acc)) {
                                return false;
                            }
                            uint32_t w = (ins->op == IR_ADD)
                                             ? arm64_madd(sf64, rd, r_ma, r_mb, r_acc)
                                             : arm64_msub(sf64, rd, r_ma, r_mb, r_acc);
                            if (!emit32(obj, w) || !emit_store_val(g, cur, rd)) { return false; }
                            break;
                        }
                    }
                    if (g->skip_inst[cur] == 11u) {
                        uint32_t sh_id = ZEUS_IR_NONE, ext_id = ZEUS_IR_NONE;
                        uint32_t rn_id = 0u, rm_id = 0u, sh = 0u;
                        bool ext_signed = false;
                        if (zeus_a64_match_ext_add_sub(fn, g->use_count, g->skip_inst, cur, 1u,
                                              &sh_id, &ext_id, &rn_id, &rm_id, &ext_signed, &sh)) {
                            uint32_t r_rn = ARM64_X9, r_rm = ARM64_X10;
                            if (!get_gp_operand(g, rn_id, ARM64_X9, &r_rn) ||
                                !get_gp_operand(g, rm_id, ARM64_X10, &r_rm)) {
                                return false;
                            }
                            uint32_t w = (ins->op == IR_ADD)
                                             ? arm64_add_ext(rd, r_rn, r_rm, ext_signed, sh)
                                             : arm64_sub_ext(rd, r_rn, r_rm, ext_signed, sh);
                            if (!emit32(obj, w) || !emit_store_val(g, cur, rd)) { return false; }
                            break;
                        }
                    }
                    if (g->skip_inst[cur] == 5u) {
                        uint32_t sh_id = ZEUS_IR_NONE, rn_id = 0u, rm_id = 0u, stype = 0u, sh = 0u;
                        if (zeus_a64_match_shifted_alu(fn, g->use_count, g->skip_inst, cur, 1u,
                                              &sh_id, &rn_id, &rm_id, &stype, &sh)) {
                            uint32_t r_rn = ARM64_X9, r_rm = ARM64_X10;
                            if (!get_gp_operand(g, rn_id, ARM64_X9, &r_rn) ||
                                !get_gp_operand(g, rm_id, ARM64_X10, &r_rm)) {
                                return false;
                            }
                            uint32_t w = (ins->op == IR_ADD)
                                             ? arm64_add_shifted(sf64, rd, r_rn, r_rm, stype, sh)
                                             : arm64_sub_shifted(sf64, rd, r_rn, r_rm, stype, sh);
                            if (!emit32(obj, w) || !emit_store_val(g, cur, rd)) { return false; }
                            break;
                        }
                    }
                    if (ins->op == IR_SUB && fn->insts[ins->a].op == IR_CONST_I &&
                        fn->insts[ins->a].imm_u64 == 0u) {
                        uint32_t r_rhs = ARM64_X9;
                        if (!get_gp_operand(g, ins->b, ARM64_X9, &r_rhs) ||
                            !emit32(obj, arm64_neg_reg(sf64, rd, r_rhs)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                        break;
                    }
                    uint32_t r_lhs = ARM64_X9;
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_lhs)) { return false; }
                    uint32_t imm12 = 0u;
                    if (zeus_a64_can_fold_imm12(fn, ins->b, &imm12)) {
                        uint32_t w = (ins->op == IR_ADD)
                                         ? arm64_add_imm(sf64, rd, r_lhs, imm12, false)
                                         : arm64_sub_imm(sf64, rd, r_lhs, imm12, false);
                        if (!emit32(obj, w) || !emit_store_val(g, cur, rd)) { return false; }
                        break;
                    }
                    if (zeus_a64_can_fold_neg_imm12(fn, ins->b, sf64, &imm12)) {
                        uint32_t w = (ins->op == IR_ADD)
                                         ? arm64_sub_imm(sf64, rd, r_lhs, imm12, false)
                                         : arm64_add_imm(sf64, rd, r_lhs, imm12, false);
                        if (!emit32(obj, w) || !emit_store_val(g, cur, rd)) { return false; }
                        break;
                    }
                    uint32_t r_rhs = ARM64_X10;
                    if (!get_gp_operand(g, ins->b, ARM64_X10, &r_rhs)) { return false; }
                    uint32_t w = (ins->op == IR_ADD)
                                     ? arm64_add_reg(sf64, rd, r_lhs, r_rhs)
                                     : arm64_sub_reg(sf64, rd, r_lhs, r_rhs);
                    if (!emit32(obj, w) || !emit_store_val(g, cur, rd)) { return false; }
                    break;
                }

                case IR_SHL:
                case IR_LSHR:
                case IR_ASHR:
                case IR_ROTR: {
                    uint32_t r_lhs = ARM64_X9;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_lhs)) { return false; }
                    if ((ins->op == IR_LSHR || ins->op == IR_ASHR) &&
                        (ins->type == IR_I8 || ins->type == IR_I16)) {
                        uint32_t ext_w = (ins->type == IR_I8)
                                             ? (ins->op == IR_LSHR ? arm64_uxtb(ARM64_X9, r_lhs)
                                                                   : arm64_sxtb(false, ARM64_X9, r_lhs))
                                             : (ins->op == IR_LSHR ? arm64_uxth(ARM64_X9, r_lhs)
                                                                   : arm64_sxth(false, ARM64_X9, r_lhs));
                        if (!emit32(obj, ext_w)) { return false; }
                        r_lhs = ARM64_X9;
                    }
                    if (fn->insts[ins->b].op == IR_CONST_I) {
                        uint32_t sh = (uint32_t)fn->insts[ins->b].imm_u64;
                        uint32_t word = 0u;
                        if (ins->op == IR_SHL) { word = arm64_lsl_imm(sf64, rd, r_lhs, sh); }
                        else if (ins->op == IR_LSHR) { word = arm64_lsr_imm(sf64, rd, r_lhs, sh); }
                        else if (ins->op == IR_ASHR) { word = arm64_asr_imm(sf64, rd, r_lhs, sh); }
                        else { word = arm64_ror_imm(sf64, rd, r_lhs, sh); }
                        if (!emit32(obj, word) || !emit_store_val(g, cur, rd)) { return false; }
                        break;
                    }
                    uint32_t r_rhs = ARM64_X10;
                    if (!get_gp_operand(g, ins->b, ARM64_X10, &r_rhs)) { return false; }
                    uint32_t word = 0u;
                    if (ins->op == IR_SHL) { word = arm64_lslv(sf64, rd, r_lhs, r_rhs); }
                    else if (ins->op == IR_LSHR) { word = arm64_lsrv(sf64, rd, r_lhs, r_rhs); }
                    else if (ins->op == IR_ASHR) { word = arm64_asrv(sf64, rd, r_lhs, r_rhs); }
                    else { word = arm64_rorv(sf64, rd, r_lhs, r_rhs); }
                    if (!emit32(obj, word) || !emit_store_val(g, cur, rd)) { return false; }
                    break;
                }

                case IR_MUL:
                case IR_UMULH:
                case IR_SMULH:
                case IR_SDIV:
                case IR_UDIV:
                case IR_AND:
                case IR_OR:
                case IR_XOR: {
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (g->skip_inst[cur] == 8u) {
                        bool w_signed = false;
                        uint32_t wa = 0u, wb = 0u, sa = 0u, sb = 0u;
                        if (zeus_a64_match_widening_mul(fn, g->use_count, g->skip_inst, cur, 1u,
                                               &w_signed, &wa, &wb, &sa, &sb)) {
                            uint32_t r_ma = ARM64_X9, r_mb = ARM64_X10;
                            if (!get_gp_operand(g, wa, ARM64_X9, &r_ma) ||
                                !get_gp_operand(g, wb, ARM64_X10, &r_mb)) {
                                return false;
                            }
                            uint32_t w = w_signed ? arm64_smaddl(rd, r_ma, r_mb, ARM64_XZR)
                                                  : arm64_umaddl(rd, r_ma, r_mb, ARM64_XZR);
                            if (!emit32(obj, w) || !emit_store_val(g, cur, rd)) { return false; }
                            break;
                        }
                    }
                    if (g->skip_inst[cur] == 7u) {
                        uint32_t lshr_id = 0u, u_src = 0u, u_lsb = 0u, u_w = 0u;
                        if (zeus_a64_match_ubfx(fn, g->use_count, g->skip_inst, cur, 1u,
                                       &lshr_id, &u_src, &u_lsb, &u_w)) {
                            uint32_t r_src = ARM64_X9;
                            if (!get_gp_operand(g, u_src, ARM64_X9, &r_src) ||
                                !emit32(obj, arm64_ubfx(sf64, rd, r_src, u_lsb, u_w)) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                            break;
                        }
                    }
                    if (g->skip_inst[cur] == 29u && ins->op == IR_OR) {
                        uint32_t lshr_id = (fn->insts[ins->a].op == IR_LSHR) ? ins->a : ins->b;
                        uint32_t shl_id = (lshr_id == ins->a) ? ins->b : ins->a;
                        uint32_t lsb = (uint32_t)fn->insts[fn->insts[lshr_id].b].imm_u64;
                        uint32_t r_hi = ARM64_X9, r_lo = ARM64_X10;
                        if (!get_gp_operand(g, fn->insts[shl_id].a, ARM64_X9, &r_hi) ||
                            !get_gp_operand(g, fn->insts[lshr_id].a, ARM64_X10, &r_lo) ||
                            !emit32(obj, arm64_extr(sf64, rd, r_hi, r_lo, lsb)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                        break;
                    }
                    if (g->skip_inst[cur] == 16u &&
                        (ins->op == IR_AND || ins->op == IR_OR || ins->op == IR_XOR)) {
                        uint32_t prev = ins->prev_inst;
                        if (prev != ZEUS_IR_NONE && fn->insts[prev].op == IR_NOT &&
                            (ins->a == prev || ins->b == prev)) {
                            uint32_t rn_id = (ins->a == prev) ? ins->b : ins->a;
                            uint32_t rm_id = fn->insts[prev].a;
                            uint32_t r_rn = ARM64_X9, r_rm = ARM64_X10;
                            uint32_t w = (ins->op == IR_AND)
                                             ? arm64_bic_reg(sf64, rd, 0u, 0u)
                                         : (ins->op == IR_OR)
                                             ? arm64_orn_reg(sf64, rd, 0u, 0u)
                                             : arm64_eon_reg(sf64, rd, 0u, 0u);
                            if (!get_gp_operand(g, rn_id, ARM64_X9, &r_rn) ||
                                !get_gp_operand(g, rm_id, ARM64_X10, &r_rm) ||
                                !emit32(obj, w | ((r_rm & 31u) << 16) | ((r_rn & 31u) << 5)) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                            break;
                        }
                    }
                    if (g->skip_inst[cur] == 5u) {
                        uint32_t sh_id = ZEUS_IR_NONE, rn_id = 0u, rm_id = 0u, stype = 0u, sh = 0u;
                        if (zeus_a64_match_shifted_alu(fn, g->use_count, g->skip_inst, cur, 1u,
                                              &sh_id, &rn_id, &rm_id, &stype, &sh)) {
                            uint32_t r_rn = ARM64_X9, r_rm = ARM64_X10;
                            if (!get_gp_operand(g, rn_id, ARM64_X9, &r_rn) ||
                                !get_gp_operand(g, rm_id, ARM64_X10, &r_rm)) {
                                return false;
                            }
                            uint32_t w = (ins->op == IR_AND)
                                             ? arm64_and_shifted(sf64, rd, r_rn, r_rm, stype, sh)
                                         : (ins->op == IR_OR)
                                             ? arm64_orr_shifted(sf64, rd, r_rn, r_rm, stype, sh)
                                             : arm64_eor_shifted(sf64, rd, r_rn, r_rm, stype, sh);
                            if (!emit32(obj, w) || !emit_store_val(g, cur, rd)) { return false; }
                            break;
                        }
                    }
                    if ((ins->op == IR_AND || ins->op == IR_OR || ins->op == IR_XOR) &&
                        g->opt_level >= ZEUS_OPT_O1 &&
                        fn->insts[ins->b].op == IR_CONST_I) {
                        uint32_t n = 0u, immr = 0u, imms = 0u;
                        if (arm64_encode_bitmask_run(sf64, fn->insts[ins->b].imm_u64,
                                                     &n, &immr, &imms)) {
                            uint32_t r_lhs = ARM64_X9;
                            uint32_t bw = (ins->op == IR_AND)
                                              ? arm64_and_imm_raw(sf64, rd, 0u, n, immr, imms)
                                          : (ins->op == IR_OR)
                                              ? arm64_orr_imm_raw(sf64, rd, 0u, n, immr, imms)
                                              : arm64_eor_imm_raw(sf64, rd, 0u, n, immr, imms);
                            if (!get_gp_operand(g, ins->a, ARM64_X9, &r_lhs) ||
                                !emit32(obj, bw | ((r_lhs & 31u) << 5)) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                            break;
                        }
                    }
                    if (ins->op == IR_SDIV && g->opt_level >= ZEUS_OPT_O1 &&
                        (ins->type == IR_I32 || ins->type == IR_I64) &&
                        fn->insts[ins->b].op == IR_CONST_I) {
                        uint32_t bits = sf64 ? 64u : 32u;
                        uint64_t dv = sf64 ? fn->insts[ins->b].imm_u64
                                           : (uint32_t)fn->insts[ins->b].imm_u64;
                        if (dv > 1u && (dv & (dv - 1u)) == 0u) {
                            uint32_t k = 0u;
                            while ((dv >> k) > 1u) { k++; }
                            if (k >= 1u && k <= bits - 2u) {
                                uint32_t r_lhs = ARM64_X9;
                                if (!get_gp_operand(g, ins->a, ARM64_X9, &r_lhs)) { return false; }
                                if (k == 1u) {
                                    if (!emit32(obj, arm64_add_shifted(sf64, ARM64_X10, r_lhs, r_lhs,
                                                                       1u, bits - 1u)) ||
                                        !emit32(obj, arm64_asr_imm(sf64, rd, ARM64_X10, 1u)) ||
                                        !emit_store_val(g, cur, rd)) {
                                        return false;
                                    }
                                } else {
                                    if (!emit32(obj, arm64_asr_imm(sf64, ARM64_X10, r_lhs, bits - 1u)) ||
                                        !emit32(obj, arm64_add_shifted(sf64, ARM64_X10, r_lhs, ARM64_X10,
                                                                       1u, bits - k)) ||
                                        !emit32(obj, arm64_asr_imm(sf64, rd, ARM64_X10, k)) ||
                                        !emit_store_val(g, cur, rd)) {
                                        return false;
                                    }
                                }
                                break;
                            }
                        }
                    }
                    if (ins->op == IR_UDIV && g->opt_level >= ZEUS_OPT_O2 &&
                        (ins->type == IR_I32 || ins->type == IR_I64) &&
                        fn->insts[ins->b].op == IR_CONST_I) {
                        uint64_t dv = sf64 ? fn->insts[ins->b].imm_u64
                                           : (uint32_t)fn->insts[ins->b].imm_u64;
                        if (dv >= 3u && (dv & (dv - 1u)) != 0u) {
                            uint32_t r_lhs = ARM64_X9;
                            if (!get_gp_operand(g, ins->a, ARM64_X9, &r_lhs) ||
                                !zeus_a64_emit_udiv_const(g, sf64, rd, r_lhs, dv) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                            break;
                        }
                    }
                    if (ins->op == IR_MUL && g->opt_level >= ZEUS_OPT_O1 &&
                        (ins->type == IR_I32 || ins->type == IR_I64)) {
                        uint32_t msrc = ZEUS_IR_NONE;
                        uint64_t mc = 0u;
                        if (fn->insts[ins->b].op == IR_CONST_I) {
                            msrc = ins->a;
                            mc = sf64 ? fn->insts[ins->b].imm_u64 : (uint32_t)fn->insts[ins->b].imm_u64;
                        } else if (fn->insts[ins->a].op == IR_CONST_I) {
                            msrc = ins->b;
                            mc = sf64 ? fn->insts[ins->a].imm_u64 : (uint32_t)fn->insts[ins->a].imm_u64;
                        }
                        if (msrc != ZEUS_IR_NONE && mc >= 3u && mc <= 144u) {
                            uint32_t s = 0u;
                            uint64_t odd = mc;
                            while ((odd & 1u) == 0u && s < 4u) { odd >>= 1; s++; }
                            if (odd == 3u || odd == 5u || odd == 9u) {
                                uint32_t sh = (odd == 3u) ? 1u : ((odd == 5u) ? 2u : 3u);
                                uint32_t r_ms = ARM64_X9;
                                if (!get_gp_operand(g, msrc, ARM64_X9, &r_ms) ||
                                    !emit32(obj, arm64_add_lsl(sf64, rd, r_ms, r_ms, sh))) {
                                    return false;
                                }
                                if (s > 0u && !emit32(obj, arm64_lsl_imm(sf64, rd, rd, s))) {
                                    return false;
                                }
                                if (!emit_store_val(g, cur, rd)) { return false; }
                                break;
                            }
                        }
                    }
                    uint32_t r_lhs = ARM64_X9, r_rhs = ARM64_X10;
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_lhs) ||
                        !get_gp_operand(g, ins->b, ARM64_X10, &r_rhs)) {
                        return false;
                    }
                    if ((ins->op == IR_SDIV || ins->op == IR_UDIV) &&
                        (ins->type == IR_I8 || ins->type == IR_I16)) {
                        bool is_s = (ins->op == IR_SDIV);
                        uint32_t el = (ins->type == IR_I8)
                                          ? (is_s ? arm64_sxtb(false, ARM64_X9, r_lhs) : arm64_uxtb(ARM64_X9, r_lhs))
                                          : (is_s ? arm64_sxth(false, ARM64_X9, r_lhs) : arm64_uxth(ARM64_X9, r_lhs));
                        uint32_t er = (ins->type == IR_I8)
                                          ? (is_s ? arm64_sxtb(false, ARM64_X10, r_rhs) : arm64_uxtb(ARM64_X10, r_rhs))
                                          : (is_s ? arm64_sxth(false, ARM64_X10, r_rhs) : arm64_uxth(ARM64_X10, r_rhs));
                        if (!emit32(obj, el) || !emit32(obj, er)) { return false; }
                        r_lhs = ARM64_X9;
                        r_rhs = ARM64_X10;
                    }
                    uint32_t word = 0u;
                    switch (ins->op) {
                        case IR_MUL: word = arm64_mul(sf64, rd, r_lhs, r_rhs); break;
                        case IR_UMULH: word = arm64_umulh(rd, r_lhs, r_rhs); break;
                        case IR_SMULH: word = arm64_smulh(rd, r_lhs, r_rhs); break;
                        case IR_SDIV: word = arm64_sdiv(sf64, rd, r_lhs, r_rhs); break;
                        case IR_UDIV: word = arm64_udiv(sf64, rd, r_lhs, r_rhs); break;
                        case IR_AND: word = arm64_and_reg(sf64, rd, r_lhs, r_rhs); break;
                        case IR_OR: word = arm64_orr_reg(sf64, rd, r_lhs, r_rhs); break;
                        case IR_XOR: word = arm64_eor_reg(sf64, rd, r_lhs, r_rhs); break;
                        default: ZEUS_UNREACHABLE();
                    }
                    if (!emit32(obj, word) || !emit_store_val(g, cur, rd)) { return false; }
                    break;
                }

                case IR_CRC32: {
                    uint32_t r_acc = ARM64_X9, r_dat = ARM64_X10;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_acc)) { return false; }
                    if (fn->insts[ins->b].op == IR_CONST_I && fn->insts[ins->b].imm_u64 == 0u) {
                        r_dat = ARM64_XZR;
                    } else if (!get_gp_operand(g, ins->b, ARM64_X10, &r_dat)) {
                        return false;
                    }
                    if (!emit32(obj, arm64_crc32(ins->cmp, rd, r_acc, r_dat)) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_SREM:
                case IR_UREM: {
                    uint32_t r_lhs = ARM64_X9, r_rhs = ARM64_X10;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (ins->op == IR_SREM && g->opt_level >= ZEUS_OPT_O1 &&
                        (ins->type == IR_I32 || ins->type == IR_I64) &&
                        fn->insts[ins->b].op == IR_CONST_I) {
                        uint32_t bits = sf64 ? 64u : 32u;
                        uint64_t dv = sf64 ? fn->insts[ins->b].imm_u64
                                           : (uint32_t)fn->insts[ins->b].imm_u64;
                        if (dv > 1u && (dv & (dv - 1u)) == 0u) {
                            uint32_t k = 0u;
                            while ((dv >> k) > 1u) { k++; }
                            if (k >= 1u && k <= bits - 2u) {
                                if (!get_gp_operand(g, ins->a, ARM64_X9, &r_lhs)) { return false; }
                                if (k == 1u) {
                                    if (!emit32(obj, arm64_add_shifted(sf64, ARM64_X10, r_lhs, r_lhs,
                                                                       1u, bits - 1u)) ||
                                        !emit32(obj, arm64_asr_imm(sf64, ARM64_X10, ARM64_X10, 1u)) ||
                                        !emit32(obj, arm64_sub_shifted(sf64, rd, r_lhs, ARM64_X10,
                                                                       0u, 1u)) ||
                                        !emit_store_val(g, cur, rd)) {
                                        return false;
                                    }
                                } else {
                                    if (!emit32(obj, arm64_asr_imm(sf64, ARM64_X10, r_lhs, bits - 1u)) ||
                                        !emit32(obj, arm64_add_shifted(sf64, ARM64_X10, r_lhs, ARM64_X10,
                                                                       1u, bits - k)) ||
                                        !emit32(obj, arm64_asr_imm(sf64, ARM64_X10, ARM64_X10, k)) ||
                                        !emit32(obj, arm64_sub_shifted(sf64, rd, r_lhs, ARM64_X10,
                                                                       0u, k)) ||
                                        !emit_store_val(g, cur, rd)) {
                                        return false;
                                    }
                                }
                                break;
                            }
                        }
                    }
                    if (ins->op == IR_UREM && g->opt_level >= ZEUS_OPT_O2 &&
                        (ins->type == IR_I32 || ins->type == IR_I64) &&
                        fn->insts[ins->b].op == IR_CONST_I) {
                        uint64_t dv = sf64 ? fn->insts[ins->b].imm_u64
                                           : (uint32_t)fn->insts[ins->b].imm_u64;
                        if (dv >= 3u && (dv & (dv - 1u)) != 0u) {
                            if (!get_gp_operand(g, ins->a, ARM64_X9, &r_lhs) ||
                                !zeus_a64_emit_udiv_const(g, sf64, ARM64_X11, r_lhs, dv) ||
                                !arm64_emit_mov_imm64(&obj->text, ARM64_X10, dv) ||
                                !emit32(obj, arm64_msub(sf64, rd, ARM64_X11, ARM64_X10, r_lhs)) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                            break;
                        }
                    }
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_lhs) ||
                        !get_gp_operand(g, ins->b, ARM64_X10, &r_rhs)) {
                        return false;
                    }
                    if (ins->type == IR_I8 || ins->type == IR_I16) {
                        bool is_s = (ins->op == IR_SREM);
                        uint32_t el = (ins->type == IR_I8)
                                          ? (is_s ? arm64_sxtb(false, ARM64_X9, r_lhs) : arm64_uxtb(ARM64_X9, r_lhs))
                                          : (is_s ? arm64_sxth(false, ARM64_X9, r_lhs) : arm64_uxth(ARM64_X9, r_lhs));
                        uint32_t er = (ins->type == IR_I8)
                                          ? (is_s ? arm64_sxtb(false, ARM64_X10, r_rhs) : arm64_uxtb(ARM64_X10, r_rhs))
                                          : (is_s ? arm64_sxth(false, ARM64_X10, r_rhs) : arm64_uxth(ARM64_X10, r_rhs));
                        if (!emit32(obj, el) || !emit32(obj, er)) { return false; }
                        r_lhs = ARM64_X9;
                        r_rhs = ARM64_X10;
                    }
                    uint32_t div_w = ins->op == IR_SREM
                                         ? arm64_sdiv(sf64, ARM64_X11, r_lhs, r_rhs)
                                         : arm64_udiv(sf64, ARM64_X11, r_lhs, r_rhs);
                    if (!emit32(obj, div_w) ||
                        !emit32(obj, arm64_msub(sf64, rd, ARM64_X11, r_rhs, r_lhs)) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_NEG: {
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (g->skip_inst[cur] == 28u) {
                        const ZeusIrInst *ai = &fn->insts[ins->a];
                        uint32_t src_id = (fn->insts[ai->b].op == IR_CONST_I &&
                                           fn->insts[ai->b].imm_u64 == 1u)
                                              ? ai->a : ai->b;
                        uint32_t lsb = 0u;
                        if (src_id < fn->inst_count && fn->insts[src_id].op == IR_LSHR &&
                            g->skip_inst[src_id] == 1u) {
                            lsb = (uint32_t)fn->insts[fn->insts[src_id].b].imm_u64;
                            src_id = fn->insts[src_id].a;
                        }
                        uint32_t r_src = ARM64_X9;
                        if (!get_gp_operand(g, src_id, ARM64_X9, &r_src) ||
                            !emit32(obj, arm64_sbfx(sf64, rd, r_src, lsb, 1u)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                        break;
                    }
                    uint32_t r_src = ARM64_X9;
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_src) ||
                        !emit32(obj, arm64_neg_reg(sf64, rd, r_src)) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_NOT: {
                    uint32_t r_src = ARM64_X9;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_src) ||
                        !emit32(obj, arm64_mvn_reg(sf64, rd, r_src)) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_CLZ: {
                    bool is64 = (fn->insts[ins->a].type == IR_I64);
                    uint32_t r_src = ARM64_X9;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_src) ||
                        !emit32(obj, arm64_clz(is64, rd, r_src)) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_CTZ: {
                    bool is64 = (fn->insts[ins->a].type == IR_I64);
                    uint32_t r_src = ARM64_X9;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_src) ||
                        !emit32(obj, arm64_rbit(is64, rd, r_src)) ||
                        !emit32(obj, arm64_clz(is64, rd, rd)) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_BSWAP: {
                    uint32_t r_src = ARM64_X9;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_src)) { return false; }
                    if (ins->type == IR_I16) {
                        if (!emit32(obj, arm64_rev16(rd, r_src))) { return false; }
                        if (!zeus_a64_ir_val_is_narrow_uext(fn, ins->a, IR_I16)) {
                            if (!emit32(obj, arm64_uxth(rd, rd))) { return false; }
                        }
                    } else {
                        if (!emit32(obj, arm64_rev(ins->type == IR_I64, rd, r_src))) {
                            return false;
                        }
                    }
                    if (!emit_store_val(g, cur, rd)) { return false; }
                    break;
                }

                case IR_POPCNT: {
                    bool is64 = (fn->insts[ins->a].type == IR_I64);
                    uint32_t r_src = ARM64_X9;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_src) ||
                        !emit32(obj, arm64_fmov_gp_to_fp(is64, 0u, r_src)) ||
                        !emit32(obj, arm64_cnt_8b(0u, 0u)) ||
                        !emit32(obj, arm64_addv_8b(0u, 0u)) ||
                        !emit32(obj, arm64_umov_b0(rd, 0u)) ||
                        !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_FRAME_ADDR: {
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (ins->imm_u64 == 1u) {
                        uint32_t cfa = g->fast_frame ? (16u + g->frame_size)
                                                     : (16u + (g->win_va_home ? 64u : 0u));
                        if (!zeus_a64_emit_reg_add_imm(obj, rd, ARM64_FP, cfa, false) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                    } else {
                        if (!emit32(obj, arm64_mov_reg(true, rd, ARM64_FP)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                    }
                    break;
                }

        default: break;
    }
    return true;
}

bool zeus_a64_emit_inst_fp_simd(Arm64FnGen *g, uint32_t b, uint32_t cur) {
    (void)b;
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    const ZeusIrInst *ins = &fn->insts[cur];
    switch (ins->op) {
                case IR_FADD:
                case IR_FSUB:
                case IR_FMUL:
                case IR_FDIV: {
                    bool is_f64 = (ins->type == IR_F64);
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (g->skip_inst[cur] == 14u) {
                        uint32_t mul_id = ZEUS_IR_NONE, ma = 0u, mb = 0u, acc = 0u;
                        if (zeus_a64_match_fmadd_fmsub(fn, g->use_count, g->skip_inst, cur, 1u,
                                              &mul_id, &ma, &mb, &acc)) {
                            uint32_t va = 0u, vb = 1u, vc = 2u;
                            if (!get_fp_operand(g, ma, is_f64, 0u, &va) ||
                                !get_fp_operand(g, mb, is_f64, 1u, &vb) ||
                                !get_fp_operand(g, acc, is_f64, 2u, &vc)) {
                                return false;
                            }
                            uint32_t fw = (ins->op == IR_FADD)
                                              ? arm64_fmadd(is_f64, vd, va, vb, vc)
                                              : arm64_fmsub(is_f64, vd, va, vb, vc);
                            if (!emit32(obj, fw) || !zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) {
                                return false;
                            }
                            break;
                        }
                    }
                    uint32_t vl = 0u, vr = 1u;
                    if (!get_fp_operand(g, ins->a, is_f64, 0u, &vl) ||
                        !get_fp_operand(g, ins->b, is_f64, 1u, &vr)) {
                        return false;
                    }
                    uint32_t fw = 0u;
                    if (ins->op == IR_FADD) { fw = arm64_fadd(is_f64, vd, vl, vr); }
                    else if (ins->op == IR_FSUB) { fw = arm64_fsub(is_f64, vd, vl, vr); }
                    else if (ins->op == IR_FMUL) { fw = arm64_fmul(is_f64, vd, vl, vr); }
                    else { fw = arm64_fdiv(is_f64, vd, vl, vr); }
                    if (!emit32(obj, fw) || !zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) { return false; }
                    break;
                }

                case IR_FNEG: {
                    bool is_f64 = (ins->type == IR_F64);
                    uint32_t vs = 0u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_fp_operand(g, ins->a, is_f64, 0u, &vs) ||
                        !emit32(obj, arm64_fneg(is_f64, vd, vs)) ||
                        !zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) {
                        return false;
                    }
                    break;
                }

                case IR_VSPLAT: {
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (ins->type == IR_V4F32 || ins->type == IR_V2F64) {
                        bool f64 = (ins->type == IR_V2F64);
                        uint32_t vs = 0u;
                        if (!get_fp_operand(g, ins->a, f64, 0u, &vs) ||
                            !emit32(obj, arm64_vec_dup_elem(vd, vs, f64 ? 8u : 4u)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (ins->a < fn->inst_count && fn->insts[ins->a].op == IR_CONST_I &&
                               fn->insts[ins->a].imm_u64 == 0u) {
                        /* Single-instruction NEON zero vector: movi vD.2d, #0 */
                        if (!emit32(obj, 0x6f00e400u | (vd & 31u)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else {
                        uint32_t rs = ARM64_X9;
                        uint32_t eb = (ins->type == IR_V16I8) ? 1u
                                    : (ins->type == IR_V8I16) ? 2u
                                    : ((ins->type == IR_V2I64) ? 8u : 4u);
                        if (!get_gp_operand(g, ins->a, ARM64_X9, &rs) ||
                            !emit32(obj, arm64_vec_dup_gp(vd, rs, eb)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    }
                    break;
                }

                case IR_VLOAD: {
                    uint32_t rp = ARM64_X9;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &rp)) { return false; }
                    int64_t voff = (int64_t)ins->imm_u64;
                    /* Pair adjacent VLOADs from the same base pointer into 256-bit LDP Q,Q
                     * (or post-index LDP Q,Q [rp], #32 when skip_inst[cur] == 23u!) */
                    if (g->opt_level >= ZEUS_OPT_O1 && ins->next_inst != ZEUS_IR_NONE &&
                        voff >= -1024 && voff <= 1008 && (voff & 15) == 0) {
                        uint32_t nxt = ins->next_inst;
                        const ZeusIrInst *ni = &fn->insts[nxt];
                        if (ni->op == IR_VLOAD && g->skip_inst[nxt] == 0u &&
                            ni->a == ins->a && (int64_t)ni->imm_u64 == voff + 16) {
                            int8_t r1 = val_reg(g, cur);
                            int8_t r2 = val_reg(g, nxt);
                            if (r1 >= 0 && r2 >= 0 && r1 != r2) {
                                uint32_t pw = (g->skip_inst[cur] == 23u)
                                                  ? arm64_ldp_q_post((uint32_t)r1, (uint32_t)r2, rp, 32)
                                                  : arm64_ldp_q_off((uint32_t)r1, (uint32_t)r2, rp,
                                                                    (int32_t)((g->skip_inst[cur] == 24u)
                                                                                  ? (voff - 32)
                                                                                  : voff));
                                if (!emit32(obj, pw)) {
                                    return false;
                                }
                                g->skip_inst[nxt] = 1u;
                                break;
                            }
                        }
                    }
                    uint32_t w = 0u;
                    if (voff >= 0 && (voff & 15) == 0 && voff <= 65520) {
                        w = arm64_ldr_q_uoff(vd, rp, (uint32_t)voff);
                    } else if (voff >= -256 && voff <= 255) {
                        w = arm64_ldur_q(vd, rp, (int32_t)voff);
                    } else {
                        if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X9, rp,
                                                      (uint32_t)(voff < 0 ? -voff : voff),
                                                      voff < 0)) {
                            return false;
                        }
                        w = arm64_ldr_q_uoff(vd, ARM64_X9, 0u);
                    }
                    if (!emit32(obj, w) || !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                        return false;
                    }
                    break;
                }

                case IR_VSTORE: {
                    uint32_t rp = ARM64_X9;
                    uint32_t vs = 0u;
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &rp) ||
                        !get_vec_operand(g, ins->b, 0u, &vs)) {
                        return false;
                    }
                    int64_t voff = (int64_t)ins->imm_u64;
                    /* Pair adjacent VSTOREs to the same base pointer into 256-bit STP Q,Q
                     * (or post-index STP Q,Q [rp], #32 when skip_inst[cur] == 23u!) */
                    if (g->opt_level >= ZEUS_OPT_O1 && ins->next_inst != ZEUS_IR_NONE &&
                        voff >= -1024 && voff <= 1008 && (voff & 15) == 0) {
                        uint32_t nxt = ins->next_inst;
                        const ZeusIrInst *ni = &fn->insts[nxt];
                        if (ni->op == IR_VSTORE && g->skip_inst[nxt] == 0u &&
                            ni->a == ins->a && (int64_t)ni->imm_u64 == voff + 16) {
                            uint32_t vs2 = 1u;
                            if (get_vec_operand(g, ni->b, 1u, &vs2)) {
                                uint32_t pw = (g->skip_inst[cur] == 23u)
                                                  ? arm64_stp_q_post(vs, vs2, rp, 32)
                                                  : arm64_stp_q_off(vs, vs2, rp, (int32_t)voff);
                                if (!emit32(obj, pw)) {
                                    return false;
                                }
                                g->skip_inst[nxt] = 1u;
                                break;
                            }
                        }
                    }
                    uint32_t w = 0u;
                    if (voff >= 0 && (voff & 15) == 0 && voff <= 65520) {
                        w = arm64_str_q_uoff(vs, rp, (uint32_t)voff);
                    } else if (voff >= -256 && voff <= 255) {
                        w = arm64_stur_q(vs, rp, (int32_t)voff);
                    } else {
                        if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X9, rp,
                                                      (uint32_t)(voff < 0 ? -voff : voff),
                                                      voff < 0)) {
                            return false;
                        }
                        w = arm64_str_q_uoff(vs, ARM64_X9, 0u);
                    }
                    if (!emit32(obj, w)) { return false; }
                    break;
                }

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
                case IR_VUMAX: {
                    if (ins->op == IR_VADD && g->skip_inst[cur] == 15u) {
                        uint32_t mul_id = ZEUS_IR_NONE, ma = 0u, mb = 0u, acc = 0u;
                        if (zeus_a64_match_vmla(fn, g->use_count, g->skip_inst, cur, 1u,
                                               &mul_id, &ma, &mb, &acc)) {
                            uint32_t va = 0u, vb = 1u, vc = 2u;
                            uint32_t vd = get_fp_dst(g, cur, 2u);
                            if (!get_vec_operand(g, ma, 0u, &va) ||
                                !get_vec_operand(g, mb, 1u, &vb) ||
                                !get_vec_operand(g, acc, 2u, &vc)) {
                                return false;
                            }
                            if (vd != vc) {
                                if (vd == va) {
                                    if (!emit32(obj, arm64_vec_mov(0u, va))) { return false; }
                                    va = 0u;
                                }
                                if (vd == vb) {
                                    if (!emit32(obj, arm64_vec_mov(1u, vb))) { return false; }
                                    vb = 1u;
                                }
                                if (!emit32(obj, arm64_vec_mov(vd, vc))) { return false; }
                            }
                            uint32_t mw = (ins->type == IR_V4I32)
                                              ? arm64_vec_mla_4s(vd, va, vb)
                                              : arm64_vec_fmla(vd, va, vb, ins->type == IR_V2F64);
                            if (!emit32(obj, mw) || !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                                return false;
                            }
                            break;
                        }
                    }
                    if (ins->op == IR_VADD && g->skip_inst[cur] == 21u) {
                        uint32_t mul_id = ZEUS_IR_NONE, ma = 0u, mb = 0u, acc = 0u;
                        if (zeus_a64_match_vsmlal(fn, g->use_count, g->skip_inst, cur, 1u,
                                                 &mul_id, &ma, &mb, &acc)) {
                            uint32_t va = 0u, vb = 1u, vc = 2u;
                            uint32_t vd = get_fp_dst(g, cur, 2u);
                            if (!get_vec_operand(g, ma, 0u, &va) ||
                                !get_vec_operand(g, mb, 1u, &vb) ||
                                !get_vec_operand(g, acc, 2u, &vc)) {
                                return false;
                            }
                            if (vd == va) {
                                if (!emit32(obj, arm64_vec_mov(0u, va))) { return false; }
                                va = 0u;
                            }
                            if (vd == vb) {
                                if (!emit32(obj, arm64_vec_mov(1u, vb))) { return false; }
                                vb = 1u;
                            }
                            if (vd != vc) {
                                if (!emit32(obj, arm64_vec_mov(vd, vc))) { return false; }
                            }
                            if (!emit32(obj, arm64_vec_smlal_2d(vd, va, vb)) ||
                                !emit32(obj, arm64_vec_smlal2_2d(vd, va, vb)) ||
                                !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                                return false;
                            }
                            break;
                        }
                    }
                    if (ins->op == IR_VADD && g->skip_inst[cur] == 22u) {
                        uint32_t lp_id = ZEUS_IR_NONE, src_id = 0u, acc = 0u;
                        if (zeus_a64_match_vsadalp(fn, g->use_count, g->skip_inst, cur, 1u,
                                                  &lp_id, &src_id, &acc)) {
                            uint32_t vs = 0u, vc = 1u;
                            uint32_t vd = get_fp_dst(g, cur, 1u);
                            if (!get_vec_operand(g, src_id, 0u, &vs) ||
                                !get_vec_operand(g, acc, 1u, &vc)) {
                                return false;
                            }
                            if (vd == vs) {
                                if (!emit32(obj, arm64_vec_mov(0u, vs))) { return false; }
                                vs = 0u;
                            }
                            if (vd != vc) {
                                if (!emit32(obj, arm64_vec_mov(vd, vc))) { return false; }
                            }
                            if (!emit32(obj, arm64_vec_sadalp_2d(vd, vs)) ||
                                !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                                return false;
                            }
                            break;
                        }
                    }
                    uint32_t vl = 0u, vr = 1u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_vec_operand(g, ins->a, 0u, &vl) ||
                        !get_vec_operand(g, ins->b, 1u, &vr)) {
                        return false;
                    }
                    uint32_t eb = (ins->type == IR_V16I8) ? 1u
                                : (ins->type == IR_V8I16) ? 2u
                                : ((ins->type == IR_V2I64) ? 8u : 4u);
                    uint32_t w = 0u;
                    if (ins->op == IR_VAND) { w = arm64_vec_and_16b(vd, vl, vr); }
                    else if (ins->op == IR_VOR) { w = arm64_vec_orr_16b(vd, vl, vr); }
                    else if (ins->op == IR_VXOR) { w = arm64_vec_eor_16b(vd, vl, vr); }
                    else if (ins->op == IR_VSMIN) { w = arm64_vec_smin_i(vd, vl, vr, eb); }
                    else if (ins->op == IR_VSMAX) { w = arm64_vec_smax_i(vd, vl, vr, eb); }
                    else if (ins->op == IR_VUMIN) { w = arm64_vec_umin_i(vd, vl, vr, eb); }
                    else if (ins->op == IR_VUMAX) { w = arm64_vec_umax_i(vd, vl, vr, eb); }
                    else if (ins->type == IR_V4F32 || ins->type == IR_V2F64) {
                        bool f64 = (ins->type == IR_V2F64);
                        if (ins->op == IR_VADD) { w = arm64_vec_fadd(vd, vl, vr, f64); }
                        else if (ins->op == IR_VSUB) { w = arm64_vec_fsub(vd, vl, vr, f64); }
                        else if (ins->op == IR_VMUL) { w = arm64_vec_fmul(vd, vl, vr, f64); }
                        else { w = arm64_vec_fdiv(vd, vl, vr, f64); }
                    } else {
                        if (ins->op == IR_VADD) { w = arm64_vec_add_i(vd, vl, vr, eb); }
                        else if (ins->op == IR_VSUB) { w = arm64_vec_sub_i(vd, vl, vr, eb); }
                        else if (eb == 1u) { w = arm64_vec_mul_16b(vd, vl, vr); }
                        else if (eb == 2u) { w = arm64_vec_mul_8h(vd, vl, vr); }
                        else { w = arm64_vec_mul_4s(vd, vl, vr); }
                    }
                    if (!emit32(obj, w) || !zeus_a64_emit_store_val_vec(g, cur, vd)) { return false; }
                    break;
                }

                case IR_VCMP: {
                    uint32_t vl = 0u, vr = 1u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_vec_operand(g, ins->a, 0u, &vl) ||
                        !get_vec_operand(g, ins->b, 1u, &vr)) {
                        return false;
                    }
                    ZeusIrType op_ty = (ZeusIrType)fn->insts[ins->a].type;
                    ZeusIrCmp cmp = (ZeusIrCmp)ins->cmp;
                    uint32_t w = 0u;
                    bool invert = false;
                    if (op_ty == IR_V16I8 || op_ty == IR_V8I16 ||
                        op_ty == IR_V4I32 || op_ty == IR_V2I64) {
                        uint32_t eb = (op_ty == IR_V16I8) ? 1u
                                    : (op_ty == IR_V8I16) ? 2u
                                    : ((op_ty == IR_V2I64) ? 8u : 4u);
                        switch (cmp) {
                            case IR_CMP_EQ:  w = arm64_vec_cmeq_i(vd, vl, vr, eb); break;
                            case IR_CMP_NE:  w = arm64_vec_cmeq_i(vd, vl, vr, eb); invert = true; break;
                            case IR_CMP_SGT: w = arm64_vec_cmgt_i(vd, vl, vr, eb); break;
                            case IR_CMP_SGE: w = arm64_vec_cmge_i(vd, vl, vr, eb); break;
                            case IR_CMP_SLT: w = arm64_vec_cmgt_i(vd, vr, vl, eb); break;
                            case IR_CMP_SLE: w = arm64_vec_cmge_i(vd, vr, vl, eb); break;
                            case IR_CMP_UGT: w = arm64_vec_cmhi_i(vd, vl, vr, eb); break;
                            case IR_CMP_UGE: w = arm64_vec_cmhs_i(vd, vl, vr, eb); break;
                            case IR_CMP_ULT: w = arm64_vec_cmhi_i(vd, vr, vl, eb); break;
                            case IR_CMP_ULE: w = arm64_vec_cmhs_i(vd, vr, vl, eb); break;
                        }
                    } else {
                        bool f64 = (op_ty == IR_V2F64);
                        switch (cmp) {
                            case IR_CMP_EQ:  w = arm64_vec_fcmeq(vd, vl, vr, f64); break;
                            case IR_CMP_NE:  w = arm64_vec_fcmeq(vd, vl, vr, f64); invert = true; break;
                            case IR_CMP_SGT:
                            case IR_CMP_UGT: w = arm64_vec_fcmgt(vd, vl, vr, f64); break;
                            case IR_CMP_SGE:
                            case IR_CMP_UGE: w = arm64_vec_fcmge(vd, vl, vr, f64); break;
                            case IR_CMP_SLT:
                            case IR_CMP_ULT: w = arm64_vec_fcmgt(vd, vr, vl, f64); break;
                            case IR_CMP_SLE:
                            case IR_CMP_ULE: w = arm64_vec_fcmge(vd, vr, vl, f64); break;
                        }
                    }
                    if (!emit32(obj, w)) { return false; }
                    if (invert && !emit32(obj, arm64_vec_not_16b(vd, vd))) { return false; }
                    if (!zeus_a64_emit_store_val_vec(g, cur, vd)) { return false; }
                    break;
                }

                case IR_VSELECT: {
                    uint32_t vm = 0u, vt = 1u, vf = 2u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_vec_operand(g, ins->a, 0u, &vm) ||
                        !get_vec_operand(g, ins->b, 1u, &vt) ||
                        !get_vec_operand(g, ins->c, 2u, &vf)) {
                        return false;
                    }
                    /* Choose BIT/BIF/BSL to match vd with zero extra register moves! */
                    if (vd == vf && vd != vm && vd != vt) {
                        if (!emit32(obj, arm64_vec_bit_16b(vd, vt, vm)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                        break;
                    }
                    if (vd == vt && vd != vm && vd != vf) {
                        if (!emit32(obj, arm64_vec_bif_16b(vd, vf, vm)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                        break;
                    }
                    if (vd == vt) {
                        if (!emit32(obj, arm64_vec_mov(1u, vt))) { return false; }
                        vt = 1u;
                    }
                    if (vd == vf) {
                        if (!emit32(obj, arm64_vec_mov(2u, vf))) { return false; }
                        vf = 2u;
                    }
                    if (vd != vm && !emit32(obj, arm64_vec_mov(vd, vm))) { return false; }
                    if (!emit32(obj, arm64_vec_bsl_16b(vd, vt, vf)) ||
                        !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                        return false;
                    }
                    break;
                }

                case IR_VMOVMASK: {
                    uint32_t vs = 0u;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_vec_operand(g, ins->a, 0u, &vs)) { return false; }
                    ZeusIrType op_ty = (ZeusIrType)fn->insts[ins->a].type;
                    if (op_ty == IR_V16I8) {
                        if (!emit32(obj, arm64_vec_ushr_imm(0u, vs, 1u, 7u)) ||
                            !emit32(obj, arm64_movz(false, ARM64_X9, 0u, 0u))) {
                            return false;
                        }
                        for (uint32_t lane = 0u; lane < 16u; lane++) {
                            if (!emit32(obj, arm64_vec_umov_b(ARM64_X10, 0u, lane)) ||
                                !emit32(obj, arm64_orr_shifted(false, ARM64_X9, ARM64_X9, ARM64_X10, 0u, lane))) {
                                return false;
                            }
                        }
                        if (rd != ARM64_X9 && !emit32(obj, arm64_mov_reg(false, rd, ARM64_X9))) {
                            return false;
                        }
                        if (!emit_store_val(g, cur, rd)) { return false; }
                    } else if (op_ty == IR_V2I64 || op_ty == IR_V2F64) {
                        if (!emit32(obj, arm64_vec_ushr_d63(0u, vs)) ||
                            !emit32(obj, arm64_vec_umov_d0(ARM64_X9, 0u)) ||
                            !emit32(obj, arm64_vec_umov_d1(ARM64_X10, 0u)) ||
                            !emit32(obj, arm64_add_shifted(false, rd, ARM64_X9, ARM64_X10, 0u, 1u)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                    } else { /* IR_V4I32 */
                        if (!emit32(obj, arm64_vec_ushr_s31(0u, vs)) ||
                            !emit32(obj, arm64_vec_umov_s(ARM64_X9, 0u, 0u)) ||
                            !emit32(obj, arm64_vec_umov_s(ARM64_X10, 0u, 1u)) ||
                            !emit32(obj, arm64_add_shifted(false, ARM64_X9, ARM64_X9, ARM64_X10, 0u, 1u)) ||
                            !emit32(obj, arm64_vec_umov_s(ARM64_X10, 0u, 2u)) ||
                            !emit32(obj, arm64_add_shifted(false, ARM64_X9, ARM64_X9, ARM64_X10, 0u, 2u)) ||
                            !emit32(obj, arm64_vec_umov_s(ARM64_X10, 0u, 3u)) ||
                            !emit32(obj, arm64_add_shifted(false, rd, ARM64_X9, ARM64_X10, 0u, 3u)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                    }
                    break;
                }

                case IR_VPACK: {
                    uint32_t va = 0u, vb = 1u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_fp_operand(g, ins->a, true, 0u, &va) ||
                        !get_fp_operand(g, ins->b, true, 1u, &vb)) {
                        return false;
                    }
                    if (vd == vb && vd != va) {
                        if (!emit32(obj, arm64_fmov_reg(true, 1u, vb))) { return false; }
                        vb = 1u;
                    }
                    if (vd != va && !emit32(obj, arm64_fmov_reg(true, vd, va))) { return false; }
                    if (!emit32(obj, arm64_vec_ins_d1(vd, vb)) ||
                        !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                        return false;
                    }
                    break;
                }

                case IR_VSADDLP: {
                    uint32_t vs = 0u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_vec_operand(g, ins->a, 0u, &vs) ||
                        !emit32(obj, arm64_vec_saddlp_2d(vd, vs)) ||
                        !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                        return false;
                    }
                    break;
                }

                case IR_VSMUL_SUM: {
                    uint32_t va = 0u, vb = 1u;
                    uint32_t vd = get_fp_dst(g, cur, 2u);
                    if (!get_vec_operand(g, ins->a, 0u, &va) ||
                        !get_vec_operand(g, ins->b, 1u, &vb)) {
                        return false;
                    }
                    uint32_t dst_tmp = (vd == va || vd == vb) ? 2u : vd;
                    if (!emit32(obj, arm64_vec_smull_2d(dst_tmp, va, vb)) ||
                        !emit32(obj, arm64_vec_smlal2_2d(dst_tmp, va, vb))) {
                        return false;
                    }
                    if (dst_tmp != vd) {
                        if (!emit32(obj, arm64_vec_mov(vd, dst_tmp))) { return false; }
                    }
                    if (!zeus_a64_emit_store_val_vec(g, cur, vd)) { return false; }
                    break;
                }

                case IR_VREDUCE_ADD:
                case IR_VREDUCE_AND:
                case IR_VREDUCE_OR:
                case IR_VREDUCE_XOR:
                case IR_VREDUCE_SMIN:
                case IR_VREDUCE_SMAX:
                case IR_VREDUCE_UMIN:
                case IR_VREDUCE_UMAX: {
                    uint32_t vs = 0u;
                    if (!get_vec_operand(g, ins->a, 0u, &vs)) { return false; }
                    if (ins->op == IR_VREDUCE_AND || ins->op == IR_VREDUCE_OR ||
                        ins->op == IR_VREDUCE_XOR) {
                        uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                        uint32_t tmp = (vs == 1u) ? 0u : 1u;
                        uint32_t w1 = (ins->op == IR_VREDUCE_AND) ? arm64_vec_and_16b(0u, vs, tmp)
                                    : (ins->op == IR_VREDUCE_OR)  ? arm64_vec_orr_16b(0u, vs, tmp)
                                                                  : arm64_vec_eor_16b(0u, vs, tmp);
                        uint32_t w2 = (ins->op == IR_VREDUCE_AND) ? arm64_vec_and_16b(0u, 0u, 1u)
                                    : (ins->op == IR_VREDUCE_OR)  ? arm64_vec_orr_16b(0u, 0u, 1u)
                                                                  : arm64_vec_eor_16b(0u, 0u, 1u);
                        if (!emit32(obj, arm64_vec_ext_16b(tmp, vs, vs, 8u)) ||
                            !emit32(obj, w1) ||
                            !emit32(obj, arm64_vec_ext_16b(1u, 0u, 0u, 4u)) ||
                            !emit32(obj, w2) ||
                            !emit32(obj, arm64_vec_umov_s0(rd, 0u)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                    } else if (ins->op != IR_VREDUCE_ADD) {
                        uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                        uint32_t eb = (ins->type == IR_I8) ? 1u : (ins->type == IR_I16 ? 2u : 4u);
                        uint32_t wv = (ins->op == IR_VREDUCE_SMIN) ? arm64_vec_sminv_i(0u, vs, eb)
                                    : (ins->op == IR_VREDUCE_SMAX) ? arm64_vec_smaxv_i(0u, vs, eb)
                                    : (ins->op == IR_VREDUCE_UMIN) ? arm64_vec_uminv_i(0u, vs, eb)
                                                                   : arm64_vec_umaxv_i(0u, vs, eb);
                        uint32_t um = (eb == 1u) ? arm64_vec_umov_b0(rd, 0u)
                                    : (eb == 2u) ? arm64_vec_umov_h0(rd, 0u)
                                                 : arm64_vec_umov_s0(rd, 0u);
                        if (!emit32(obj, wv) || !emit32(obj, um) || !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                    } else if (ins->type == IR_I8 || ins->type == IR_I16 || ins->type == IR_I32) {
                        uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                        uint32_t eb = (ins->type == IR_I8) ? 1u : (ins->type == IR_I16 ? 2u : 4u);
                        uint32_t um = (eb == 1u) ? arm64_vec_umov_b0(rd, 0u)
                                    : (eb == 2u) ? arm64_vec_umov_h0(rd, 0u)
                                                 : arm64_vec_umov_s0(rd, 0u);
                        if (!emit32(obj, arm64_vec_addv_i(0u, vs, eb)) ||
                            !emit32(obj, um) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                    } else if (ins->type == IR_I64) {
                        uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                        if (!emit32(obj, arm64_vec_addp_2d(0u, vs)) ||
                            !emit32(obj, arm64_vec_umov_d0(rd, 0u)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                    } else if (ins->type == IR_F32) {
                        uint32_t vd = get_fp_dst(g, cur, 0u);
                        if (!emit32(obj, arm64_vec_faddp_4s(0u, vs, vs)) ||
                            !emit32(obj, arm64_vec_faddp_2s(vd, 0u)) ||
                            !zeus_a64_emit_store_val_fp(g, cur, false, vd)) {
                            return false;
                        }
                    } else { /* IR_F64 */
                        uint32_t vd = get_fp_dst(g, cur, 0u);
                        if (!emit32(obj, arm64_vec_faddp_2d(vd, vs)) ||
                            !zeus_a64_emit_store_val_fp(g, cur, true, vd)) {
                            return false;
                        }
                    }
                    break;
                }

                case IR_VBITCAST: {
                    uint32_t vs = 0u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_vec_operand(g, ins->a, 0u, &vs)) { return false; }
                    if (vd != vs && !emit32(obj, arm64_vec_mov(vd, vs))) { return false; }
                    if (!zeus_a64_emit_store_val_vec(g, cur, vd)) { return false; }
                    break;
                }

                case IR_VSHUFFLE: {
                    uint32_t vt = 0u, vi = 1u;
                    uint32_t vd = get_fp_dst(g, cur, 2u);
                    if (!get_vec_operand(g, ins->a, 0u, &vt) ||
                        !get_vec_operand(g, ins->b, 1u, &vi)) {
                        return false;
                    }
                    uint32_t use_idx = vi;
                    if (ins->cmp == 1u) {
                        /* PSHUFB mode: indices with bit7=0 wrap mod 16; bit7=1 zero */
                        if (!emit32(obj, arm64_movz(false, ARM64_X9, 0x8fu, 0u)) ||
                            !emit32(obj, arm64_vec_dup_gp(2u, ARM64_X9, 1u)) ||
                            !emit32(obj, arm64_vec_and_16b(2u, vi, 2u))) {
                            return false;
                        }
                        use_idx = 2u;
                    }
                    if (!emit32(obj, arm64_vec_tbl1_16b(vd, vt, use_idx)) ||
                        !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                        return false;
                    }
                    break;
                }

                case IR_VEXT: {
                    uint32_t vl = 0u, vr = 1u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_vec_operand(g, ins->a, 0u, &vl) ||
                        !get_vec_operand(g, ins->b, 1u, &vr)) {
                        return false;
                    }
                    uint32_t sh = (uint32_t)(ins->imm_u64 & 15u);
                    if (!emit32(obj, arm64_vec_ext_16b(vd, vl, vr, sh)) ||
                        !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                        return false;
                    }
                    break;
                }

                case IR_VSHIFT: {
                    uint32_t vs = 0u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_vec_operand(g, ins->a, 0u, &vs)) { return false; }
                    uint32_t eb = (ins->type == IR_V16I8) ? 1u
                                : (ins->type == IR_V8I16) ? 2u
                                : ((ins->type == IR_V2I64) ? 8u : 4u);
                    uint32_t ebits = eb * 8u;
                    uint32_t sh = (uint32_t)ins->imm_u64;
                    if (sh == 0u) {
                        if (vd != vs && !emit32(obj, arm64_vec_mov(vd, vs))) { return false; }
                    } else if (sh >= ebits) {
                        if (ins->cmp == 2u) {
                            if (!emit32(obj, arm64_vec_sshr_imm(vd, vs, eb, ebits - 1u))) { return false; }
                        } else {
                            if (!emit32(obj, arm64_vec_eor_16b(vd, vs, vs))) { return false; }
                        }
                    } else {
                        uint32_t sw = (ins->cmp == 0u) ? arm64_vec_shl_imm(vd, vs, eb, sh)
                                    : (ins->cmp == 1u) ? arm64_vec_ushr_imm(vd, vs, eb, sh)
                                                       : arm64_vec_sshr_imm(vd, vs, eb, sh);
                        if (!emit32(obj, sw)) { return false; }
                    }
                    if (!zeus_a64_emit_store_val_vec(g, cur, vd)) { return false; }
                    break;
                }

                case IR_VAES: {
                    uint32_t va = 0u, vb = 1u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_vec_operand(g, ins->a, 0u, &va)) { return false; }
                    if (ins->cmp >= 2u) {
                        uint32_t w = (ins->cmp == 2u) ? arm64_aesmc(vd, va) : arm64_aesimc(vd, va);
                        if (!emit32(obj, w)) { return false; }
                    } else {
                        if (!get_vec_operand(g, ins->b, 1u, &vb)) { return false; }
                        /* AESE/AESD reads and overwrites vd: avoid clobbering vb if vd == vb != va */
                        if (vd == vb && vd != va) {
                            if (!emit32(obj, arm64_vec_mov(2u, vb))) { return false; }
                            vb = 2u;
                        }
                        if (vd != va && !emit32(obj, arm64_vec_mov(vd, va))) { return false; }
                        uint32_t w = (ins->cmp == 0u) ? arm64_aese(vd, vb) : arm64_aesd(vd, vb);
                        if (!emit32(obj, w)) { return false; }
                    }
                    if (!zeus_a64_emit_store_val_vec(g, cur, vd)) { return false; }
                    break;
                }

                case IR_VSHA256: {
                    uint32_t va = 0u, vb = 1u, vc = 2u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_vec_operand(g, ins->a, 0u, &va) ||
                        !get_vec_operand(g, ins->b, 1u, &vb)) {
                        return false;
                    }
                    if (ins->cmp == 2u) {
                        if (vd == vb && vd != va) {
                            if (!emit32(obj, arm64_vec_mov(2u, vb))) { return false; }
                            vb = 2u;
                        }
                        if (vd != va && !emit32(obj, arm64_vec_mov(vd, va))) { return false; }
                        if (!emit32(obj, arm64_sha256su0(vd, vb))) { return false; }
                    } else {
                        if (!get_vec_operand(g, ins->c, 2u, &vc)) { return false; }
                        /* SHA256H/H2/SU1 read & overwrite vd: protect vb/vc if aliased with vd */
                        if (vd == vb && vd != va) {
                            uint32_t tmp = (vc != 1u && va != 1u) ? 1u : ((vc != 2u && va != 2u) ? 2u : 0u);
                            if (tmp == vd) { tmp = 1u; }
                            if (!emit32(obj, arm64_vec_mov(tmp, vb))) { return false; }
                            if (vc == vb) { vc = tmp; }
                            vb = tmp;
                        }
                        if (vd == vc && vd != va) {
                            uint32_t tmp = (vb != 2u && va != 2u) ? 2u : 1u;
                            if (!emit32(obj, arm64_vec_mov(tmp, vc))) { return false; }
                            vc = tmp;
                        }
                        if (vd != va && !emit32(obj, arm64_vec_mov(vd, va))) { return false; }
                        uint32_t w = (ins->cmp == 0u) ? arm64_sha256h(vd, vb, vc)
                                   : (ins->cmp == 1u) ? arm64_sha256h2(vd, vb, vc)
                                                      : arm64_sha256su1(vd, vb, vc);
                        if (!emit32(obj, w)) { return false; }
                    }
                    if (!zeus_a64_emit_store_val_vec(g, cur, vd)) { return false; }
                    break;
                }

                case IR_VNEON: {
                    uint8_t sub = ins->cmp;
                    uint32_t vd = (zeus_ir_type_is_float((ZeusIrType)ins->type) ||
                                   zeus_ir_type_is_vec((ZeusIrType)ins->type))
                                      ? get_fp_dst(g, cur, 0u)
                                      : 0u;
                    if (sub == IR_VNEON_DUP64) {
                        uint32_t eb = (uint32_t)ins->imm_u64;
                        ZeusIrType aty = fn->insts[ins->a].type;
                        if (aty == IR_F64) {
                            uint32_t vs = 0u;
                            if (!get_fp_operand(g, ins->a, true, 0u, &vs)) { return false; }
                            if (vd != vs && !emit32(obj, arm64_fmov_reg(true, vd, vs))) { return false; }
                        } else if (aty == IR_F32) {
                            uint32_t vs = 0u;
                            if (!get_fp_operand(g, ins->a, false, 0u, &vs) ||
                                !emit32(obj, arm64_vec_dup64_s0(vd, vs))) {
                                return false;
                            }
                        } else {
                            uint32_t rs = ARM64_X9;
                            if (!get_gp_operand(g, ins->a, ARM64_X9, &rs)) { return false; }
                            uint32_t w = (eb == 8u) ? arm64_fmov_gp_to_fp(true, vd, rs)
                                                    : arm64_vec_dup64_gp(vd, rs, eb);
                            if (!emit32(obj, w)) { return false; }
                        }
                        if (!zeus_a64_emit_store_val_fp(g, cur, true, vd)) { return false; }
                    } else if (sub == IR_VNEON_GET_LOW || sub == IR_VNEON_GET_HIGH) {
                        uint32_t va = 0u;
                        if (!get_vec_operand(g, ins->a, 0u, &va)) { return false; }
                        if (sub == IR_VNEON_GET_LOW) {
                            if (vd != va && !emit32(obj, arm64_fmov_reg(true, vd, va))) { return false; }
                        } else {
                            if (!emit32(obj, arm64_vec_dup_d1(vd, va))) { return false; }
                        }
                        if (!zeus_a64_emit_store_val_fp(g, cur, true, vd)) { return false; }
                    } else if (sub == IR_VNEON_COMBINE) {
                        uint32_t va = 0u, vb = 1u;
                        if (!get_fp_operand(g, ins->a, true, 0u, &va) ||
                            !get_fp_operand(g, ins->b, true, 1u, &vb)) {
                            return false;
                        }
                        if (vd == vb && vd != va) {
                            if (!emit32(obj, arm64_fmov_reg(true, 2u, vb))) { return false; }
                            vb = 2u;
                        }
                        if (vd != va && !emit32(obj, arm64_fmov_reg(true, vd, va))) { return false; }
                        if (!emit32(obj, arm64_vec_ins_d1(vd, vb)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_SMLAL || sub == IR_VNEON_UMLAL) {
                        uint32_t va = 0u, vb = 1u, vc = 2u;
                        if (!get_vec_operand(g, ins->a, 0u, &va) ||
                            !get_fp_operand(g, ins->b, true, 1u, &vb) ||
                            !get_fp_operand(g, ins->c, true, 2u, &vc)) {
                            return false;
                        }
                        if (vd != va) {
                            if (vd == vb) {
                                if (!emit32(obj, arm64_fmov_reg(true, 1u, vb))) { return false; }
                                if (vc == vb) { vc = 1u; }
                                vb = 1u;
                            }
                            if (vd == vc) {
                                if (!emit32(obj, arm64_fmov_reg(true, 2u, vc))) { return false; }
                                vc = 2u;
                            }
                            if (!emit32(obj, arm64_vec_mov(vd, va))) { return false; }
                        }
                        uint32_t eb = (uint32_t)ins->imm_u64;
                        if (!emit32(obj, arm64_vec_mlal(vd, vb, vc, eb, sub == IR_VNEON_UMLAL)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_SMULL || sub == IR_VNEON_UMULL) {
                        uint32_t va = 0u, vb = 1u;
                        if (!get_fp_operand(g, ins->a, true, 0u, &va) ||
                            !get_fp_operand(g, ins->b, true, 1u, &vb)) {
                            return false;
                        }
                        uint32_t eb = (uint32_t)ins->imm_u64;
                        if (!emit32(obj, arm64_vec_mull(vd, va, vb, eb, sub == IR_VNEON_UMULL)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_SSHLL || sub == IR_VNEON_USHLL) {
                        uint32_t va = 0u;
                        if (!get_fp_operand(g, ins->a, true, 0u, &va)) { return false; }
                        uint32_t eb = (uint32_t)(ins->imm_u64 >> 8);
                        uint32_t sh = (uint32_t)(ins->imm_u64 & 0xffu);
                        if (!emit32(obj, arm64_vec_shll(vd, va, eb, sh, sub == IR_VNEON_USHLL)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_SDOT || sub == IR_VNEON_UDOT) {
                        uint32_t va = 0u, vb = 1u, vc = 2u;
                        if (!get_vec_operand(g, ins->a, 0u, &va) ||
                            !get_vec_operand(g, ins->b, 1u, &vb) ||
                            !get_vec_operand(g, ins->c, 2u, &vc)) {
                            return false;
                        }
                        if (vd != va) {
                            if (vd == vb) {
                                if (!emit32(obj, arm64_vec_mov(1u, vb))) { return false; }
                                if (vc == vb) { vc = 1u; }
                                vb = 1u;
                            }
                            if (vd == vc) {
                                if (!emit32(obj, arm64_vec_mov(2u, vc))) { return false; }
                                vc = 2u;
                            }
                            if (!emit32(obj, arm64_vec_mov(vd, va))) { return false; }
                        }
                        if (!emit32(obj, arm64_vec_dot(vd, vb, vc, true, sub == IR_VNEON_UDOT)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_SDOT64 || sub == IR_VNEON_UDOT64) {
                        uint32_t va = 0u, vb = 1u, vc = 2u;
                        if (!get_fp_operand(g, ins->a, true, 0u, &va) ||
                            !get_fp_operand(g, ins->b, true, 1u, &vb) ||
                            !get_fp_operand(g, ins->c, true, 2u, &vc)) {
                            return false;
                        }
                        if (vd != va) {
                            if (vd == vb) {
                                if (!emit32(obj, arm64_fmov_reg(true, 1u, vb))) { return false; }
                                if (vc == vb) { vc = 1u; }
                                vb = 1u;
                            }
                            if (vd == vc) {
                                if (!emit32(obj, arm64_fmov_reg(true, 2u, vc))) { return false; }
                                vc = 2u;
                            }
                            if (!emit32(obj, arm64_fmov_reg(true, vd, va))) { return false; }
                        }
                        if (!emit32(obj, arm64_vec_dot(vd, vb, vc, false, sub == IR_VNEON_UDOT64)) ||
                            !zeus_a64_emit_store_val_fp(g, cur, true, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_FSQRTQ || sub == IR_VNEON_FRINTPQ) {
                        uint32_t va = 0u;
                        if (!get_vec_operand(g, ins->a, 0u, &va)) { return false; }
                        bool is_f64 = (ins->type == IR_V2F64);
                        uint32_t w = (sub == IR_VNEON_FSQRTQ)
                                         ? arm64_vec_fsqrt(vd, va, true, is_f64)
                                         : arm64_vec_frintp(vd, va, true, is_f64);
                        if (!emit32(obj, w) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_FMAXQ) {
                        uint32_t va = 0u, vb = 1u;
                        if (!get_vec_operand(g, ins->a, 0u, &va) ||
                            !get_vec_operand(g, ins->b, 1u, &vb)) {
                            return false;
                        }
                        bool is_f64 = (ins->type == IR_V2F64);
                        if (!emit32(obj, arm64_vec_fmax(vd, va, vb, true, is_f64)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_FCVTZS) {
                        uint32_t va = 0u;
                        if (!get_vec_operand(g, ins->a, 0u, &va)) { return false; }
                        if (!emit32(obj, arm64_vec_fcvtzs(vd, va, true, ins->imm_u64 != 0u)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_SQADDQ) {
                        uint32_t va = 0u, vb = 1u;
                        if (!get_vec_operand(g, ins->a, 0u, &va) ||
                            !get_vec_operand(g, ins->b, 1u, &vb)) {
                            return false;
                        }
                        uint32_t eb = (uint32_t)(ins->imm_u64 & 0xffu);
                        bool is_u = ((ins->imm_u64 >> 8) != 0u);
                        if (!emit32(obj, arm64_vec_sqadd(vd, va, vb, eb, true, is_u)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_FRINTP64) {
                        uint32_t va = 0u;
                        if (!get_fp_operand(g, ins->a, true, 0u, &va)) { return false; }
                        if (!emit32(obj, arm64_vec_frintp(vd, va, false, false)) ||
                            !zeus_a64_emit_store_val_fp(g, cur, true, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_SSHL64) {
                        uint32_t va = 0u, vb = 1u;
                        if (!get_fp_operand(g, ins->a, true, 0u, &va) ||
                            !get_fp_operand(g, ins->b, true, 1u, &vb)) {
                            return false;
                        }
                        if (!emit32(obj, arm64_vec_shl_d64(vd, va, vb, ins->imm_u64 != 0u)) ||
                            !zeus_a64_emit_store_val_fp(g, cur, true, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_FCVTL_F32_F16) {
                        uint32_t va = 0u;
                        bool src_q = zeus_ir_type_is_vec128((ZeusIrType)fn->insts[ins->a].type);
                        bool ok_op = src_q ? get_vec_operand(g, ins->a, 0u, &va)
                                           : get_fp_operand(g, ins->a, true, 0u, &va);
                        if (!ok_op ||
                            !emit32(obj, arm64_vec_fcvtl_4s_4h(vd, va)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_FCVTL2_F32_F16) {
                        uint32_t va = 0u;
                        if (!get_vec_operand(g, ins->a, 0u, &va) ||
                            !emit32(obj, arm64_vec_fcvtl2_4s_8h(vd, va)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_FCVTN_F16_F32) {
                        uint32_t va = 0u;
                        if (!get_vec_operand(g, ins->a, 0u, &va) ||
                            !emit32(obj, arm64_vec_fcvtn_4h_4s(vd, va)) ||
                            !zeus_a64_emit_store_val_fp(g, cur, true, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_FCVTN2_F16_F32) {
                        uint32_t va = 0u, vb = 1u;
                        if (!get_fp_operand(g, ins->a, true, 0u, &va) ||
                            !get_vec_operand(g, ins->b, 1u, &vb)) {
                            return false;
                        }
                        if (vd == vb && vd != va) {
                            if (!emit32(obj, arm64_vec_mov(2u, vb))) { return false; }
                            vb = 2u;
                        }
                        if (vd != va && !emit32(obj, arm64_fmov_reg(true, vd, va))) { return false; }
                        if (!emit32(obj, arm64_vec_fcvtn2_8h_4s(vd, vb)) ||
                            !zeus_a64_emit_store_val_vec(g, cur, vd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_F16_BINOP) {
                        bool is_q = zeus_ir_type_is_vec128((ZeusIrType)ins->type);
                        uint32_t va = 0u, vb = 1u;
                        bool ok_a = is_q ? get_vec_operand(g, ins->a, 0u, &va)
                                         : get_fp_operand(g, ins->a, true, 0u, &va);
                        bool ok_b = is_q ? get_vec_operand(g, ins->b, 1u, &vb)
                                         : get_fp_operand(g, ins->b, true, 1u, &vb);
                        if (!ok_a || !ok_b ||
                            !emit32(obj, arm64_vec_f16_binop(vd, va, vb, is_q, (uint32_t)ins->imm_u64)) ||
                            !(is_q ? zeus_a64_emit_store_val_vec(g, cur, vd)
                                   : zeus_a64_emit_store_val_fp(g, cur, true, vd))) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_F16_FMA) {
                        bool is_q = zeus_ir_type_is_vec128((ZeusIrType)ins->type);
                        uint32_t va = 0u, vb = 1u, vc = 2u;
                        bool ok_a = is_q ? get_vec_operand(g, ins->a, 0u, &va)
                                         : get_fp_operand(g, ins->a, true, 0u, &va);
                        bool ok_b = is_q ? get_vec_operand(g, ins->b, 1u, &vb)
                                         : get_fp_operand(g, ins->b, true, 1u, &vb);
                        bool ok_c = is_q ? get_vec_operand(g, ins->c, 2u, &vc)
                                         : get_fp_operand(g, ins->c, true, 2u, &vc);
                        if (!ok_a || !ok_b || !ok_c) { return false; }
                        if (vd != va) {
                            if (vd == vb) {
                                uint32_t mw = is_q ? arm64_vec_mov(1u, vb) : arm64_fmov_reg(true, 1u, vb);
                                if (!emit32(obj, mw)) { return false; }
                                if (vc == vb) { vc = 1u; }
                                vb = 1u;
                            }
                            if (vd == vc) {
                                uint32_t mw = is_q ? arm64_vec_mov(2u, vc) : arm64_fmov_reg(true, 2u, vc);
                                if (!emit32(obj, mw)) { return false; }
                                vc = 2u;
                            }
                            uint32_t mw = is_q ? arm64_vec_mov(vd, va) : arm64_fmov_reg(true, vd, va);
                            if (!emit32(obj, mw)) { return false; }
                        }
                        if (!emit32(obj, arm64_vec_f16_fma(vd, vb, vc, is_q, ins->imm_u64 != 0u)) ||
                            !(is_q ? zeus_a64_emit_store_val_vec(g, cur, vd)
                                   : zeus_a64_emit_store_val_fp(g, cur, true, vd))) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_F16_UNOP) {
                        bool is_q = zeus_ir_type_is_vec128((ZeusIrType)ins->type);
                        uint32_t va = 0u;
                        bool ok_a = is_q ? get_vec_operand(g, ins->a, 0u, &va)
                                         : get_fp_operand(g, ins->a, true, 0u, &va);
                        if (!ok_a ||
                            !emit32(obj, arm64_vec_f16_unop(vd, va, is_q, (uint32_t)ins->imm_u64)) ||
                            !(is_q ? zeus_a64_emit_store_val_vec(g, cur, vd)
                                   : zeus_a64_emit_store_val_fp(g, cur, true, vd))) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_SCALAR_F16_TO_F32) {
                        if (g->skip_inst[cur] == 30u && ins->a < fn->inst_count &&
                            fn->insts[ins->a].op == IR_LOAD) {
                            const ZeusIrInst *ld = &fn->insts[ins->a];
                            BaseImmAddrMatch bm;
                            bool has_bm = (g->opt_level >= ZEUS_OPT_O1 &&
                                           zeus_a64_match_base_imm_addr(g, b, ins->a, ld->a, 2u, &bm));
                            if (!has_bm && ld->a < fn->inst_count && fn->insts[ld->a].op == IR_ALLOCA &&
                                fn->insts[ld->a].a <= 16u && (g->alloca_off[ld->a] & 1u) == 0u &&
                                g->alloca_off[ld->a] <= 0xfffu * 2u) {
                                bm.is_sp = true;
                                bm.is_unscaled = false;
                                bm.base_id = ZEUS_IR_NONE;
                                bm.imm = g->alloca_off[ld->a];
                                bm.simm9 = 0;
                                bm.fused_cnt = 0u;
                                has_bm = true;
                            }
                            if (has_bm) {
                                uint32_t r_base = g->fp_base;
                                if (!bm.is_sp) {
                                    r_base = ARM64_X9;
                                    if (!get_gp_operand(g, bm.base_id, ARM64_X9, &r_base)) { return false; }
                                }
                                uint32_t lw = bm.is_unscaled
                                                  ? arm64_ldur_h(vd, r_base, bm.simm9)
                                                  : arm64_ldr_h_uoff(vd, r_base, bm.imm);
                                if (!emit32(obj, lw) ||
                                    !emit32(obj, arm64_fcvt_h_to_s(vd, vd)) ||
                                    !zeus_a64_emit_store_val_fp(g, cur, false, vd)) {
                                    return false;
                                }
                            } else {
                                uint32_t r_ptr = ARM64_X9;
                                if (!get_gp_operand(g, ld->a, ARM64_X9, &r_ptr) ||
                                    !emit32(obj, arm64_ldr_h_uoff(vd, r_ptr, 0u)) ||
                                    !emit32(obj, arm64_fcvt_h_to_s(vd, vd)) ||
                                    !zeus_a64_emit_store_val_fp(g, cur, false, vd)) {
                                    return false;
                                }
                            }
                        } else {
                            uint32_t ra = ARM64_X9;
                            if (!get_gp_operand(g, ins->a, ARM64_X9, &ra) ||
                                !emit32(obj, arm64_fmov_gp_to_fp(false, vd, ra)) ||
                                !emit32(obj, arm64_fcvt_h_to_s(vd, vd)) ||
                                !zeus_a64_emit_store_val_fp(g, cur, false, vd)) {
                                return false;
                            }
                        }
                    } else if (sub == IR_VNEON_SCALAR_F32_TO_F16) {
                        uint32_t va = 0u;
                        uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                        if (!get_fp_operand(g, ins->a, false, 0u, &va) ||
                            !emit32(obj, arm64_fcvt_s_to_h(0u, va)) ||
                            !emit32(obj, arm64_fmov_fp_to_gp(false, rd, 0u)) ||
                            !emit_store_val(g, cur, rd)) {
                            return false;
                        }
                    } else if (sub == IR_VNEON_GET_LANE) {
                        uint32_t va = 0u;
                        bool src_q = zeus_ir_type_is_vec128((ZeusIrType)fn->insts[ins->a].type);
                        bool ok_a = src_q ? get_vec_operand(g, ins->a, 0u, &va)
                                          : get_fp_operand(g, ins->a, true, 0u, &va);
                        if (!ok_a) { return false; }
                        uint32_t lane = (uint32_t)ins->imm_u64;
                        if (ins->type == IR_F32) {
                            if (lane == 0u) {
                                if (vd != va && !emit32(obj, arm64_fmov_reg(false, vd, va))) { return false; }
                            } else {
                                if (!emit32(obj, arm64_vec_dup_s_lane(vd, va, lane))) { return false; }
                            }
                            if (!zeus_a64_emit_store_val_fp(g, cur, false, vd)) { return false; }
                        } else if (ins->type == IR_F64) {
                            if (lane == 0u) {
                                if (vd != va && !emit32(obj, arm64_fmov_reg(true, vd, va))) { return false; }
                            } else {
                                if (!emit32(obj, arm64_vec_dup_d1(vd, va))) { return false; }
                            }
                            if (!zeus_a64_emit_store_val_fp(g, cur, true, vd)) { return false; }
                        } else {
                            uint32_t eb = (ins->type == IR_I8) ? 1u
                                        : (ins->type == IR_I16) ? 2u
                                        : ((ins->type == IR_I32) ? 4u : 8u);
                            uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                            if (!emit32(obj, arm64_vec_umov_lane(rd, va, eb, lane)) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                        }
                    } else {
                        /* Narrowing: XTN / SQXTN / UQXTN / SQXTUN / SHRN / RSHRN / SQRSHRUN */
                        uint32_t va = 0u;
                        if (!get_vec_operand(g, ins->a, 0u, &va)) { return false; }
                        uint32_t w = 0u;
                        if (sub == IR_VNEON_XTN) {
                            w = arm64_vec_xtn(vd, va, (uint32_t)ins->imm_u64);
                        } else if (sub == IR_VNEON_SQXTN) {
                            w = arm64_vec_qxtn(vd, va, (uint32_t)ins->imm_u64, false);
                        } else if (sub == IR_VNEON_UQXTN) {
                            w = arm64_vec_qxtn(vd, va, (uint32_t)ins->imm_u64, true);
                        } else if (sub == IR_VNEON_SQXTUN) {
                            w = arm64_vec_sqxtun(vd, va, (uint32_t)ins->imm_u64);
                        } else if (sub == IR_VNEON_SHRN) {
                            w = arm64_vec_shrn(vd, va, (uint32_t)(ins->imm_u64 >> 8),
                                               (uint32_t)(ins->imm_u64 & 0xffu));
                        } else if (sub == IR_VNEON_RSHRN) {
                            w = arm64_vec_rshrn(vd, va, (uint32_t)(ins->imm_u64 >> 8),
                                                (uint32_t)(ins->imm_u64 & 0xffu));
                        } else {
                            w = arm64_vec_sqrshrun(vd, va, (uint32_t)(ins->imm_u64 >> 8),
                                                   (uint32_t)(ins->imm_u64 & 0xffu));
                        }
                        if (!emit32(obj, w) ||
                            !zeus_a64_emit_store_val_fp(g, cur, true, vd)) {
                            return false;
                        }
                    }
                    break;
                }

        default: break;
    }
    return true;
}

bool zeus_a64_emit_inst_cmp_conv(Arm64FnGen *g, uint32_t b, uint32_t cur, bool *out_ret_in_x0) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    const ZeusIrInst *ins = &fn->insts[cur];
    bool sf64 = ir_type_is_64(ins->type);
    switch (ins->op) {
                case IR_ICMP: {
                    if (g->skip_inst[cur] == 2u) {
                        /* Fused into downstream IR_SELECT: emit TST or CMP flags only (no CSET!) */
                        uint32_t val_id = ZEUS_IR_NONE;
                        uint32_t n = 0u, immr = 0u, imms = 0u;
                        bool tst_sf64 = false;
                        if (zeus_a64_match_tst_icmp(fn, g->use_count, cur, NULL, &val_id,
                                           &n, &immr, &imms, &tst_sf64)) {
                            uint32_t r_val = ARM64_X9;
                            if (!get_gp_operand(g, val_id, ARM64_X9, &r_val) ||
                                !emit32(obj, arm64_tst_imm_raw(tst_sf64, r_val, n, immr, imms))) {
                                return false;
                            }
                        } else if (!zeus_a64_emit_icmp_flags(g, ins, NULL)) {
                            return false;
                        }
                        break;
                    }
                    if (g->skip_inst[cur] == 27u) {
                        /* Campaign 16 P6: `(x & (1 << k)) != 0` -> single `UBFX rd, rn, #k, #1`! */
                        uint32_t and_id = (fn->insts[ins->b].op == IR_CONST_I && fn->insts[ins->b].imm_u64 == 0u)
                                              ? ins->a : ins->b;
                        const ZeusIrInst *ai = &fn->insts[and_id];
                        bool and_sf64 = (ai->type == IR_I64);
                        uint32_t src_id = (ai->b < fn->inst_count && fn->insts[ai->b].op == IR_CONST_I)
                                              ? ai->a : ai->b;
                        uint64_t mask = (ai->b < fn->inst_count && fn->insts[ai->b].op == IR_CONST_I)
                                            ? fn->insts[ai->b].imm_u64
                                            : fn->insts[ai->a].imm_u64;
                        if (!and_sf64) { mask &= 0xffffffffu; }
                        uint32_t lsb = 0u;
                        while (lsb < 63u && ((mask >> lsb) & 1u) == 0u) { lsb++; }
                        bool direct_x0 = (g->opt_level >= ZEUS_OPT_O1 &&
                                          fn->ret_abi.kind == ABI_SCALAR &&
                                          !zeus_ir_type_is_float(fn->ret_type) &&
                                          ins->next_inst != ZEUS_IR_NONE &&
                                          fn->insts[ins->next_inst].op == IR_RET &&
                                          fn->insts[ins->next_inst].a == cur &&
                                          g->use_count[cur] == 1u);
                        uint32_t rd = direct_x0 ? ARM64_X0 : get_gp_dst(g, cur, ARM64_X9);
                        uint32_t r_src = ARM64_X9;
                        if (!get_gp_operand(g, src_id, ARM64_X9, &r_src) ||
                            !emit32(obj, arm64_ubfx(and_sf64, rd, r_src, lsb, 1u))) {
                            return false;
                        }
                        if (direct_x0) {
                            (*out_ret_in_x0) = true;
                        } else if (!emit_store_val(g, cur, rd)) {
                            return false;
                        }
                        break;
                    }
                    bool direct_x0 = (g->opt_level >= ZEUS_OPT_O1 &&
                                      fn->ret_abi.kind == ABI_SCALAR &&
                                      !zeus_ir_type_is_float(fn->ret_type) &&
                                      ins->next_inst != ZEUS_IR_NONE &&
                                      fn->insts[ins->next_inst].op == IR_RET &&
                                      fn->insts[ins->next_inst].a == cur &&
                                      g->use_count[cur] == 1u);
                    uint32_t rd = direct_x0 ? ARM64_X0 : get_gp_dst(g, cur, ARM64_X9);
                    Arm64Cond cmp_cc = ARM64_COND_EQ;
                    if (!zeus_a64_emit_icmp_flags(g, ins, &cmp_cc) ||
                        !emit32(obj, arm64_cset(false, rd, cmp_cc))) {
                        return false;
                    }
                    if (direct_x0) {
                        (*out_ret_in_x0) = true;
                    } else if (!emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_FCMP: {
                    bool is_f64 = (fn->insts[ins->a].type == IR_F64);
                    uint32_t vl = 0u, vr = 1u;
                    if (g->skip_inst[cur] == 2u) {
                        /* Fused into downstream IR_SELECT: emit FCMP flags only (no CSET!) */
                        if (!get_fp_operand(g, ins->a, is_f64, 0u, &vl) ||
                            !get_fp_operand(g, ins->b, is_f64, 1u, &vr) ||
                            !emit32(obj, arm64_fcmp(is_f64, vl, vr))) {
                            return false;
                        }
                        break;
                    }
                    bool direct_x0 = (g->opt_level >= ZEUS_OPT_O1 &&
                                      fn->ret_abi.kind == ABI_SCALAR &&
                                      !zeus_ir_type_is_float(fn->ret_type) &&
                                      ins->next_inst != ZEUS_IR_NONE &&
                                      fn->insts[ins->next_inst].op == IR_RET &&
                                      fn->insts[ins->next_inst].a == cur &&
                                      g->use_count[cur] == 1u);
                    uint32_t rd = direct_x0 ? ARM64_X0 : get_gp_dst(g, cur, ARM64_X9);
                    if (!get_fp_operand(g, ins->a, is_f64, 0u, &vl) ||
                        !get_fp_operand(g, ins->b, is_f64, 1u, &vr) ||
                        !emit32(obj, arm64_fcmp(is_f64, vl, vr)) ||
                        !emit32(obj, arm64_cset(false, rd, zeus_a64_map_fcmp_cond(ins->cmp)))) {
                        return false;
                    }
                    if (direct_x0) {
                        (*out_ret_in_x0) = true;
                    } else if (!emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }

                case IR_SEXT: {
                    if (g->skip_inst[cur] == 6u) {
                        uint32_t ld_id = ins->a;
                        const ZeusIrInst *ld = &fn->insts[ld_id];
                        uint32_t bytes = ir_type_bytes(ld->type);
                        uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                        BaseImmAddrMatch bm;
                        IndexedAddrMatch im;
                        if (zeus_a64_match_base_imm_addr(g, b, ld_id, ld->a, bytes, &bm)) {
                            uint32_t r_base = g->fp_base;
                            if (!bm.is_sp) {
                                r_base = ARM64_X9;
                                if (!get_gp_operand(g, bm.base_id, ARM64_X9, &r_base)) { return false; }
                            }
                            uint32_t w = bm.is_unscaled
                                             ? arm64_ldurs(bytes, sf64, rd, r_base, bm.simm9)
                                             : arm64_ldrs_uoff(bytes, sf64, rd, r_base, bm.imm);
                            if (!emit32(obj, w) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                        } else if (zeus_a64_match_indexed_addr(fn, g->use_count, b, ld_id, ld->a, bytes, &im)) {
                            uint32_t r_base = ARM64_X10, r_idx = ARM64_X11;
                            if (!get_gp_operand(g, im.base_id, ARM64_X10, &r_base) ||
                                !get_gp_operand(g, im.idx_id, ARM64_X11, &r_idx) ||
                                !emit32(obj, arm64_ldrs_reg(bytes, sf64, rd, r_base, r_idx,
                                                            im.option, im.scale)) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                        } else {
                            uint32_t r_ptr = ARM64_X9;
                            if (!get_gp_operand(g, ld->a, ARM64_X9, &r_ptr) ||
                                !emit32(obj, arm64_ldrs_uoff(bytes, sf64, rd, r_ptr, 0u)) ||
                                !emit_store_val(g, cur, rd)) {
                                return false;
                            }
                        }
                        break;
                    }
                    ZeusIrType src_ty = fn->insts[ins->a].type;
                    uint32_t rs = ARM64_X9;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &rs)) { return false; }
                    uint32_t ext = 0u;
                    if (src_ty == IR_I8) { ext = arm64_sxtb(sf64, rd, rs); }
                    else if (src_ty == IR_I16) { ext = arm64_sxth(sf64, rd, rs); }
                    else if (src_ty == IR_I32 && sf64) { ext = arm64_sxtw(rd, rs); }
                    else if (rd != rs) { ext = arm64_mov_reg(true, rd, rs); }
                    if (ext != 0u && !emit32(obj, ext)) { return false; }
                    if (!emit_store_val(g, cur, rd)) { return false; }
                    break;
                }

                case IR_ZEXT: {
                    if (resolve_alias(g, cur) != cur) {
                        break;
                    }
                    ZeusIrType src_ty = fn->insts[ins->a].type;
                    uint32_t rs = ARM64_X9;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &rs)) { return false; }
                    uint32_t ext = 0u;
                    if (g->opt_level >= ZEUS_OPT_O1 && zeus_a64_arm64_val_is_zext(fn, ins->a)) {
                        if (rd != rs) { ext = arm64_mov_reg(true, rd, rs); }
                    } else if (src_ty == IR_I8) {
                        ext = arm64_uxtb(rd, rs);
                    } else if (src_ty == IR_I16) {
                        ext = arm64_uxth(rd, rs);
                    } else if (src_ty == IR_I32 && sf64) {
                        ext = arm64_mov_reg(false, rd, rs);
                    } else if (rd != rs) {
                        ext = arm64_mov_reg(true, rd, rs);
                    }
                    if (ext != 0u && !emit32(obj, ext)) { return false; }
                    if (!emit_store_val(g, cur, rd)) { return false; }
                    break;
                }

                case IR_TRUNC: {
                    uint32_t rs = ARM64_X9;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &rs)) { return false; }
                    uint32_t tr = 0u;
                    if (ins->type == IR_I8) { tr = arm64_uxtb(rd, rs); }
                    else if (ins->type == IR_I16) { tr = arm64_uxth(rd, rs); }
                    else if (ins->type == IR_I32) { tr = arm64_mov_reg(false, rd, rs); }
                    else if (rd != rs) { tr = arm64_mov_reg(true, rd, rs); }
                    if (tr != 0u && !emit32(obj, tr)) { return false; }
                    if (!emit_store_val(g, cur, rd)) { return false; }
                    break;
                }

                case IR_FEXT: {
                    uint32_t vs = 0u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_fp_operand(g, ins->a, false, 0u, &vs) ||
                        !emit32(obj, arm64_fcvt_s_to_d(vd, vs)) ||
                        !zeus_a64_emit_store_val_fp(g, cur, true, vd)) {
                        return false;
                    }
                    break;
                }

                case IR_FTRUNC: {
                    uint32_t vs = 0u;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_fp_operand(g, ins->a, true, 0u, &vs) ||
                        !emit32(obj, arm64_fcvt_d_to_s(vd, vs)) ||
                        !zeus_a64_emit_store_val_fp(g, cur, false, vd)) {
                        return false;
                    }
                    break;
                }

                case IR_SITOFP:
                case IR_UITOFP: {
                    if (ins->op == IR_SITOFP && g->skip_inst[cur] == 29u &&
                        ins->a < fn->inst_count && fn->insts[ins->a].op == IR_VREDUCE_ADD) {
                        uint32_t vs = 0u;
                        uint32_t vd = get_fp_dst(g, cur, 0u);
                        if (!get_vec_operand(g, fn->insts[ins->a].a, 0u, &vs) ||
                            !emit32(obj, arm64_vec_addv_i(vd, vs, 4u)) ||
                            !emit32(obj, arm64_scvtf_fp(false, vd, vd)) ||
                            !zeus_a64_emit_store_val_fp(g, cur, false, vd)) {
                            return false;
                        }
                        break;
                    }
                    bool int64 = (fn->insts[ins->a].type == IR_I64);
                    bool is_f64 = (ins->type == IR_F64);
                    uint32_t rs = ARM64_X9;
                    uint32_t vd = get_fp_dst(g, cur, 0u);
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &rs)) { return false; }
                    uint32_t cv = (ins->op == IR_SITOFP)
                                      ? arm64_scvtf(int64, is_f64, vd, rs)
                                      : arm64_ucvtf(int64, is_f64, vd, rs);
                    if (!emit32(obj, cv) || !zeus_a64_emit_store_val_fp(g, cur, is_f64, vd)) { return false; }
                    break;
                }

                case IR_FPTOSI:
                case IR_FPTOUI: {
                    bool is_f64 = (fn->insts[ins->a].type == IR_F64);
                    bool int64 = (ins->type == IR_I64);
                    uint32_t vs = 0u;
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!get_fp_operand(g, ins->a, is_f64, 0u, &vs)) { return false; }
                    uint32_t cv = (ins->op == IR_FPTOSI)
                                      ? arm64_fcvtzs(int64, is_f64, rd, vs)
                                      : arm64_fcvtzu(int64, is_f64, rd, vs);
                    if (!emit32(obj, cv) || !emit_store_val(g, cur, rd)) { return false; }
                    break;
                }

                case IR_PTRTOINT:
                case IR_INTTOPTR: {
                    if (resolve_alias(g, cur) != cur) {
                        break;
                    }
                    int8_t sr = val_reg(g, ins->a);
                    if (val_reg(g, cur) < 0 && sr < 0 && spilled_same_slot(g, cur, ins->a)) {
                        break;
                    }
                    if (val_reg(g, cur) < 0 && sr >= 0 && !zeus_ir_type_is_float(fn->insts[ins->a].type)) {
                        if (!emit_store_val(g, cur, (uint32_t)sr)) { return false; }
                        break;
                    }
                    uint32_t rd = get_gp_dst(g, cur, ARM64_X9);
                    if (!zeus_a64_emit_load_val(g, ins->a, rd) || !emit_store_val(g, cur, rd)) {
                        return false;
                    }
                    break;
                }
        default: break;
    }
    return true;
}
