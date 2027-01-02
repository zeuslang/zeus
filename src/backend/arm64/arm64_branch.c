#include "backend/arm64/arm64_internal.h"

static bool emit_inst_jmp_br(Arm64FnGen *g, uint32_t b, uint32_t cur, uint32_t next_non_empty, uint8_t *ccmp_skip_bb, const uint32_t *bb_preds) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    const ZeusIrInst *ins = &fn->insts[cur];
    switch (ins->op) {
                case IR_JMP: {
                    if (!zeus_a64_emit_phi_moves(g, b, ins->a)) { return false; }
                    if (g->sw_dup_hdr != ZEUS_IR_NONE && !g->in_sw_dup &&
                        ins->a == g->sw_dup_hdr && b > g->sw_dup_hdr &&
                        (obj->text.len - g->fn_start_off) < (512u * 1024u)) {
                        g->in_sw_dup = true;
                        g->ft_cmp_valid = false;
                        bool dummy_ret = false;
                        if (g->sw_dup_hdr != g->sw_dup_bb) {
                            uint32_t fast_raw = (g->sw_dup_mid != ZEUS_IR_NONE) ? g->sw_dup_mid : g->sw_dup_bb;
                            uint32_t fast_tgt = resolve_bb_target(g, fast_raw);
                            for (uint32_t c = fn->blocks[g->sw_dup_hdr].first_inst; c != ZEUS_IR_NONE;
                                 c = fn->insts[c].next_inst) {
                                if (fn->insts[c].op == IR_PHI || g->skip_inst[c] == 1u) { continue; }
                                if ((fn->insts[c].op == IR_ICMP || fn->insts[c].op == IR_FCMP) &&
                                    g->use_count[c] == 1u &&
                                    fn->insts[c].next_inst != ZEUS_IR_NONE &&
                                    fn->insts[fn->insts[c].next_inst].op == IR_BR &&
                                    fn->insts[fn->insts[c].next_inst].a == c) {
                                    continue;
                                }
                                if (!zeus_a64_emit_inst_full(g, g->sw_dup_hdr, c, fast_tgt,
                                                            ZEUS_IR_NONE, NULL, NULL, &dummy_ret)) {
                                    g->in_sw_dup = false;
                                    return false;
                                }
                            }
                            uint32_t from_bb = (g->sw_dup_mid != ZEUS_IR_NONE) ? g->sw_dup_mid : g->sw_dup_hdr;
                            if (!zeus_a64_emit_phi_moves(g, from_bb, g->sw_dup_bb)) {
                                g->in_sw_dup = false;
                                return false;
                            }
                        }
                        for (uint32_t c = fn->blocks[g->sw_dup_bb].first_inst; c != ZEUS_IR_NONE;
                             c = fn->insts[c].next_inst) {
                            if (fn->insts[c].op == IR_PHI || g->skip_inst[c] == 1u) { continue; }
                            if (!zeus_a64_emit_inst_full(g, g->sw_dup_bb, c, UINT32_MAX,
                                                        ZEUS_IR_NONE, NULL, NULL, &dummy_ret)) {
                                g->in_sw_dup = false;
                                return false;
                            }
                        }
                        g->in_sw_dup = false;
                        break;
                    }
                    uint32_t jmp_tgt = resolve_bb_target(g, ins->a);
                    if (jmp_tgt != next_non_empty) {
                        size_t br_off = obj->text.len;
                        if (!emit32(obj, arm64_b(0)) ||
                            !zeus_a64_add_branch_fix(g, br_off, jmp_tgt, BFIX_B, 0u, ARM64_COND_AL)) {
                            return false;
                        }
                    }
                    break;
                }

                case IR_BR: {
                    uint32_t br_t = resolve_bb_target(g, ins->b);
                    uint32_t br_f = resolve_bb_target(g, ins->c);
                    if (b == g->shrink_last_pre_bb && g->shrink_prolog_bb != ZEUS_IR_NONE) {
                        if (ins->b == g->shrink_slow_bb) { br_t = g->shrink_prolog_bb; }
                        else if (ins->b == g->shrink_fast_bb &&
                                 g->shrink_fast_stub_bb != ZEUS_IR_NONE) {
                            br_t = g->shrink_fast_stub_bb;
                        }
                        if (ins->c == g->shrink_slow_bb) { br_f = g->shrink_prolog_bb; }
                        else if (ins->c == g->shrink_fast_bb &&
                                 g->shrink_fast_stub_bb != ZEUS_IR_NONE) {
                            br_f = g->shrink_fast_stub_bb;
                        }
                    }
                    /* Check for fused preceding ADDS/SUBS overflow check -> B.VS/B.VC! */
                    if (g->skip_inst[cur] == 30u) {
                        if (br_f == next_non_empty) {
                            size_t br_off = obj->text.len;
                            if (!emit32(obj, arm64_b_cond(ARM64_COND_VS, 0)) ||
                                !zeus_a64_add_branch_fix(g, br_off, br_t, BFIX_BCOND, 0u, ARM64_COND_VS)) {
                                return false;
                            }
                        } else if (br_t == next_non_empty) {
                            size_t br_off = obj->text.len;
                            if (!emit32(obj, arm64_b_cond(ARM64_COND_VC, 0)) ||
                                !zeus_a64_add_branch_fix(g, br_off, br_f, BFIX_BCOND, 0u, ARM64_COND_VC)) {
                                return false;
                            }
                        } else {
                            size_t br1 = obj->text.len;
                            if (!emit32(obj, arm64_b_cond(ARM64_COND_VS, 0)) ||
                                !zeus_a64_add_branch_fix(g, br1, br_t, BFIX_BCOND, 0u, ARM64_COND_VS)) {
                                return false;
                            }
                            size_t br2 = obj->text.len;
                            if (!emit32(obj, arm64_b(0)) ||
                                !zeus_a64_add_branch_fix(g, br2, br_f, BFIX_B, 0u, ARM64_COND_AL)) {
                                return false;
                            }
                        }
                        break;
                    }
                    /* Check for fused preceding single-use ICMP or FCMP */
                    /* Fused IR_VMOVMASK + IR_BR -> UMAXV.4S + FMOV + CBZ/CBNZ (3 insns!) */
                    if (g->skip_inst[cur] == 16u && ins->a < fn->inst_count &&
                        fn->insts[ins->a].op == IR_VMOVMASK) {
                        uint32_t v_id = fn->insts[ins->a].a;
                        uint32_t vs = 0u;
                        if (!get_vec_operand(g, v_id, 0u, &vs)) { return false; }
                        ZeusIrOp vop = (ZeusIrOp)fn->insts[v_id].op;
                        bool is_full_mask = (vop == IR_VCMP || vop == IR_VOR || vop == IR_VAND ||
                                             vop == IR_VSELECT);
                        uint32_t src_v = vs;
                        if (!is_full_mask) {
                            uint32_t shw = (fn->insts[v_id].type == IR_V2I64)
                                               ? arm64_vec_ushr_d63(0u, vs)
                                               : arm64_vec_ushr_s31(0u, vs);
                            if (!emit32(obj, shw)) { return false; }
                            src_v = 0u;
                        }
                        if (!emit32(obj, arm64_vec_umaxv_4s(0u, src_v)) ||
                            !emit32(obj, arm64_fmov_fp_to_gp(false, ARM64_X9, 0u))) {
                            return false;
                        }
                        if (br_f == next_non_empty) {
                            size_t br_off = obj->text.len;
                            if (!emit32(obj, arm64_cbnz(false, ARM64_X9, 0)) ||
                                !zeus_a64_add_branch_fix(g, br_off, br_t, BFIX_CBNZ32, ARM64_X9, ARM64_COND_AL)) {
                                return false;
                            }
                        } else if (br_t == next_non_empty) {
                            size_t br_off = obj->text.len;
                            if (!emit32(obj, arm64_cbz(false, ARM64_X9, 0)) ||
                                !zeus_a64_add_branch_fix(g, br_off, br_f, BFIX_CBZ32, ARM64_X9, ARM64_COND_AL)) {
                                return false;
                            }
                        } else {
                            size_t br1 = obj->text.len;
                            if (!emit32(obj, arm64_cbnz(false, ARM64_X9, 0)) ||
                                !zeus_a64_add_branch_fix(g, br1, br_t, BFIX_CBNZ32, ARM64_X9, ARM64_COND_AL)) {
                                return false;
                            }
                            size_t br2 = obj->text.len;
                            if (!emit32(obj, arm64_b(0)) ||
                                !zeus_a64_add_branch_fix(g, br2, br_f, BFIX_B, 0u, ARM64_COND_AL)) {
                                return false;
                            }
                        }
                        break;
                    }
                    /* Fused single-instruction TBZ/TBNZ for (x & (1 << bit)) != 0 */
                    {
                        uint32_t tbz_val = ZEUS_IR_NONE;
                        uint32_t tbz_bit = 0u;
                        bool tbz_nz = false;
                        if (g->opt_level >= ZEUS_OPT_O1 &&
                            zeus_a64_match_tbz_branch(fn, g->use_count, g->skip_inst, cur,
                                             &tbz_val, &tbz_bit, &tbz_nz, NULL)) {
                            uint32_t r_val = ARM64_X9;
                            if (!get_gp_operand(g, tbz_val, ARM64_X9, &r_val)) { return false; }
                            if (br_f == next_non_empty) {
                                size_t br_off = obj->text.len;
                                BranchFixKind fk = tbz_nz ? BFIX_TBNZ : BFIX_TBZ;
                                uint32_t w = tbz_nz ? arm64_tbnz(r_val, tbz_bit, 0)
                                                    : arm64_tbz(r_val, tbz_bit, 0);
                                if (!emit32(obj, w) ||
                                    !zeus_a64_add_branch_fix_bit(g, br_off, br_t, fk, r_val, tbz_bit,
                                                        ARM64_COND_AL)) {
                                    return false;
                                }
                            } else if (br_t == next_non_empty) {
                                size_t br_off = obj->text.len;
                                BranchFixKind fk = tbz_nz ? BFIX_TBZ : BFIX_TBNZ;
                                uint32_t w = tbz_nz ? arm64_tbz(r_val, tbz_bit, 0)
                                                    : arm64_tbnz(r_val, tbz_bit, 0);
                                if (!emit32(obj, w) ||
                                    !zeus_a64_add_branch_fix_bit(g, br_off, br_f, fk, r_val, tbz_bit,
                                                        ARM64_COND_AL)) {
                                    return false;
                                }
                            } else {
                                size_t br1 = obj->text.len;
                                BranchFixKind fk = tbz_nz ? BFIX_TBNZ : BFIX_TBZ;
                                uint32_t w = tbz_nz ? arm64_tbnz(r_val, tbz_bit, 0)
                                                    : arm64_tbz(r_val, tbz_bit, 0);
                                if (!emit32(obj, w) ||
                                    !zeus_a64_add_branch_fix_bit(g, br1, br_t, fk, r_val, tbz_bit,
                                                        ARM64_COND_AL)) {
                                    return false;
                                }
                                size_t br2 = obj->text.len;
                                if (!emit32(obj, arm64_b(0)) ||
                                    !zeus_a64_add_branch_fix(g, br2, br_f, BFIX_B, 0u, ARM64_COND_AL)) {
                                    return false;
                                }
                            }
                            break;
                        }
                        if (g->skip_inst[cur] == 15u) {
                            uint32_t t_val = ZEUS_IR_NONE, tn = 0u, timmr = 0u, timms = 0u;
                            bool tsf64 = false, tinv = false;
                            if (zeus_a64_match_tst_branch(fn, g->use_count, g->skip_inst, cur, 1u,
                                                 NULL, &t_val, &tn, &timmr, &timms, &tsf64, &tinv)) {
                                uint32_t r_val = ARM64_X9;
                                if (!get_gp_operand(g, t_val, ARM64_X9, &r_val) ||
                                    !emit32(obj, arm64_tst_imm_raw(tsf64, r_val, tn, timmr, timms))) {
                                    return false;
                                }
                                Arm64Cond cond = tinv ? ARM64_COND_EQ : ARM64_COND_NE;
                                if (br_f == next_non_empty) {
                                    size_t br_off = obj->text.len;
                                    if (!emit32(obj, arm64_b_cond(cond, 0)) ||
                                        !zeus_a64_add_branch_fix(g, br_off, br_t, BFIX_BCOND, 0u, cond)) {
                                        return false;
                                    }
                                } else if (br_t == next_non_empty) {
                                    Arm64Cond inv = (Arm64Cond)((uint32_t)cond ^ 1u);
                                    size_t br_off = obj->text.len;
                                    if (!emit32(obj, arm64_b_cond(inv, 0)) ||
                                        !zeus_a64_add_branch_fix(g, br_off, br_f, BFIX_BCOND, 0u, inv)) {
                                        return false;
                                    }
                                } else {
                                    size_t br1 = obj->text.len;
                                    if (!emit32(obj, arm64_b_cond(cond, 0)) ||
                                        !zeus_a64_add_branch_fix(g, br1, br_t, BFIX_BCOND, 0u, cond)) {
                                        return false;
                                    }
                                    size_t br2 = obj->text.len;
                                    if (!emit32(obj, arm64_b(0)) ||
                                        !zeus_a64_add_branch_fix(g, br2, br_f, BFIX_B, 0u, ARM64_COND_AL)) {
                                        return false;
                                    }
                                }
                                break;
                            }
                        }
                    }

                    const ZeusIrInst *prev_ins = (ins->prev_inst != ZEUS_IR_NONE)
                                                    ? &fn->insts[ins->prev_inst]
                                                    : NULL;
                    if (g->skip_inst[cur] == 10u && prev_ins != NULL) {
                        /* Fused -O0 double-compare: (cmp1 != 0) or (cmp1 == 0) -> direct branch */
                        const ZeusIrInst *c_ins = &fn->insts[prev_ins->a];
                        if (prev_ins->cmp == IR_CMP_EQ) {
                            uint32_t tmp_bb = br_t;
                            br_t = br_f;
                            br_f = tmp_bb;
                        }
                        prev_ins = c_ins;
                    }
                    if (prev_ins != NULL &&
                        (g->skip_inst[cur] == 10u || (prev_ins->id == ins->a && g->use_count[ins->a] == 1u)) &&
                        prev_ins->op == IR_ICMP &&
                        (prev_ins->cmp == IR_CMP_EQ || prev_ins->cmp == IR_CMP_NE) &&
                        fn->insts[resolve_alias(g, prev_ins->b)].op == IR_CONST_I &&
                        fn->insts[resolve_alias(g, prev_ins->b)].imm_u64 == 0u) {
                        ZeusIrType cty = fn->insts[prev_ins->a].type;
                        bool can_cbz = (cty == IR_I32 || cty == IR_I64 || cty == IR_PTR) ||
                                       ((cty == IR_I8 || cty == IR_I16) &&
                                        fn->insts[prev_ins->a].op == IR_LOAD);
                        if (can_cbz) {
                            bool c64 = ir_type_is_64(cty);
                            bool is_ne = (prev_ins->cmp == IR_CMP_NE);
                            uint32_t r_v = ARM64_X9;
                            if (!get_gp_operand(g, prev_ins->a, ARM64_X9, &r_v)) { return false; }
                            BranchFixKind fk_z = c64 ? BFIX_CBZ64 : BFIX_CBZ32;
                            BranchFixKind fk_nz = c64 ? BFIX_CBNZ64 : BFIX_CBNZ32;
                            if (br_f == next_non_empty) {
                                size_t br_off = obj->text.len;
                                if (!emit32(obj, is_ne ? arm64_cbnz(c64, r_v, 0) : arm64_cbz(c64, r_v, 0)) ||
                                    !zeus_a64_add_branch_fix(g, br_off, br_t, is_ne ? fk_nz : fk_z, r_v, ARM64_COND_AL)) {
                                    return false;
                                }
                            } else if (br_t == next_non_empty) {
                                size_t br_off = obj->text.len;
                                if (!emit32(obj, is_ne ? arm64_cbz(c64, r_v, 0) : arm64_cbnz(c64, r_v, 0)) ||
                                    !zeus_a64_add_branch_fix(g, br_off, br_f, is_ne ? fk_z : fk_nz, r_v, ARM64_COND_AL)) {
                                    return false;
                                }
                            } else {
                                size_t br1 = obj->text.len;
                                if (!emit32(obj, is_ne ? arm64_cbnz(c64, r_v, 0) : arm64_cbz(c64, r_v, 0)) ||
                                    !zeus_a64_add_branch_fix(g, br1, br_t, is_ne ? fk_nz : fk_z, r_v, ARM64_COND_AL)) {
                                    return false;
                                }
                                size_t br2 = obj->text.len;
                                if (!emit32(obj, arm64_b(0)) ||
                                    !zeus_a64_add_branch_fix(g, br2, br_f, BFIX_B, 0u, ARM64_COND_AL)) {
                                    return false;
                                }
                            }
                            break;
                        }
                    }

                    if (prev_ins != NULL &&
                        (g->skip_inst[cur] == 10u || (prev_ins->id == ins->a && g->use_count[ins->a] == 1u)) &&
                        (prev_ins->op == IR_ICMP || prev_ins->op == IR_FCMP)) {
                        /* Try ARM64 CCMP short-circuit fusion: `cmp1; br(M, other)` where M is
                         * a single-pred forward `cmp2; br(T2, F2)` sharing `other` -> `cmp1; ccmp2; b.cc`! */
                        if (ccmp_skip_bb != NULL && prev_ins->op == IR_ICMP && br_t != br_f) {
                            uint32_t cand_m[2] = {ins->b, ins->c};
                            uint32_t cand_other_raw[2] = {ins->c, ins->b};
                            uint32_t cand_other[2] = {br_f, br_t};
                            bool emitted_ccmp = false;
                            for (int ci = 0; ci < 2 && !emitted_ccmp; ci++) {
                                uint32_t m = cand_m[ci];
                                uint32_t other_bb = cand_other[ci];
                                uint32_t pos_b = (g->bb_pos != NULL) ? g->bb_pos[b] : b;
                                uint32_t pos_m = (m < fn->block_count)
                                                     ? ((g->bb_pos != NULL) ? g->bb_pos[m] : m)
                                                     : 0u;
                                if (m >= fn->block_count || pos_m <= pos_b || bb_preds[m] != 1u ||
                                    ccmp_skip_bb[m] != 0u || resolve_bb_target(g, m) != m ||
                                    m == g->shrink_slow_bb || m == g->shrink_fast_bb) {
                                    continue;
                                }
                                const ZeusIrInst *mbr = NULL;
                                const ZeusIrInst *cmp2 = zeus_a64_match_ccmp_mid_block(g, m, &mbr);
                                if (cmp2 == NULL) { continue; }
                                if (zeus_a64_bb_starts_with_phi(fn, cand_other_raw[ci]) ||
                                    zeus_a64_bb_starts_with_phi(fn, mbr->b) ||
                                    zeus_a64_bb_starts_with_phi(fn, mbr->c)) {
                                    continue;
                                }
                                uint32_t t2 = resolve_bb_target(g, mbr->b);
                                uint32_t f2 = resolve_bb_target(g, mbr->c);
                                if (t2 == m || f2 == m || t2 == f2) { continue; }
                                if (t2 != other_bb && f2 != other_bb) { continue; }
                                uint32_t fall_bb = (f2 == other_bb) ? t2 : f2;

                                Arm64Cond cond1 = ARM64_COND_EQ;
                                if (!zeus_a64_emit_icmp_flags(g, prev_ins, &cond1)) { return false; }
                                Arm64Cond cond1_eval = (ci == 0)
                                                           ? cond1
                                                           : (Arm64Cond)((uint32_t)cond1 ^ 1u);
                                Arm64Cond cond2_raw = zeus_a64_map_icmp_cond(cmp2->cmp);
                                Arm64Cond cond2_fall = (fall_bb == t2)
                                                           ? cond2_raw
                                                           : (Arm64Cond)((uint32_t)cond2_raw ^ 1u);
                                uint32_t nzcv = zeus_a64_arm64_cond_false_nzcv(cond2_fall);

                                bool sf64_2 = ir_type_is_64(fn->insts[cmp2->a].type);
                                uint32_t a2_id = resolve_alias(g, cmp2->a);
                                uint32_t r_a2 = ARM64_X9;
                                if (fn->insts[a2_id].op == IR_CONST_I) {
                                    uint64_t a_imm = sf64_2 ? fn->insts[a2_id].imm_u64
                                                            : (uint32_t)fn->insts[a2_id].imm_u64;
                                    if (!arm64_emit_mov_imm64(&obj->text, ARM64_X9, a_imm)) {
                                        return false;
                                    }
                                    r_a2 = ARM64_X9;
                                } else {
                                    if (!get_gp_operand(g, cmp2->a, ARM64_X9, &r_a2)) { return false; }
                                }
                                uint32_t b2_id = resolve_alias(g, cmp2->b);
                                if (fn->insts[b2_id].op == IR_CONST_I) {
                                    uint64_t imm = sf64_2 ? fn->insts[b2_id].imm_u64
                                                          : (uint32_t)fn->insts[b2_id].imm_u64;
                                    if (imm <= 31u) {
                                        if (!emit32(obj, arm64_ccmp_imm(sf64_2, r_a2, (uint32_t)imm,
                                                                        nzcv, cond1_eval))) {
                                            return false;
                                        }
                                    } else {
                                        if (!arm64_emit_mov_imm64(&obj->text, ARM64_X10, imm) ||
                                            !emit32(obj, arm64_ccmp_reg(sf64_2, r_a2, ARM64_X10,
                                                                        nzcv, cond1_eval))) {
                                            return false;
                                        }
                                    }
                                } else {
                                    uint32_t r_b2 = ARM64_X10;
                                    if (!get_gp_operand(g, cmp2->b, ARM64_X10, &r_b2) ||
                                        !emit32(obj, arm64_ccmp_reg(sf64_2, r_a2, r_b2,
                                                                    nzcv, cond1_eval))) {
                                        return false;
                                    }
                                }

                                ccmp_skip_bb[m] = 1u;
                                uint32_t nne_pos = pos_b + 1u;
                                uint32_t nne = fn->block_count;
                                while (nne_pos < fn->block_count) {
                                    uint32_t cand = (g->emit_order != NULL)
                                                        ? g->emit_order[nne_pos]
                                                        : nne_pos;
                                    if (fn->blocks[cand].first_inst != ZEUS_IR_NONE &&
                                        ccmp_skip_bb[cand] == 0u &&
                                        !is_noop_trampoline(g, cand, NULL)) {
                                        nne = cand;
                                        break;
                                    }
                                    nne_pos++;
                                }
                                if (other_bb == nne) {
                                    size_t br_off = obj->text.len;
                                    if (!emit32(obj, arm64_b_cond(cond2_fall, 0)) ||
                                        !zeus_a64_add_branch_fix(g, br_off, fall_bb, BFIX_BCOND, 0u,
                                                        cond2_fall)) {
                                        return false;
                                    }
                                } else if (fall_bb == nne) {
                                    Arm64Cond inv2 = (Arm64Cond)((uint32_t)cond2_fall ^ 1u);
                                    size_t br_off = obj->text.len;
                                    if (!emit32(obj, arm64_b_cond(inv2, 0)) ||
                                        !zeus_a64_add_branch_fix(g, br_off, other_bb, BFIX_BCOND, 0u,
                                                        inv2)) {
                                        return false;
                                    }
                                } else {
                                    size_t br1 = obj->text.len;
                                    if (!emit32(obj, arm64_b_cond(cond2_fall, 0)) ||
                                        !zeus_a64_add_branch_fix(g, br1, fall_bb, BFIX_BCOND, 0u,
                                                        cond2_fall)) {
                                        return false;
                                    }
                                    size_t br2 = obj->text.len;
                                    if (!emit32(obj, arm64_b(0)) ||
                                        !zeus_a64_add_branch_fix(g, br2, other_bb, BFIX_B, 0u,
                                                        ARM64_COND_AL)) {
                                        return false;
                                    }
                                }
                                emitted_ccmp = true;
                            }
                            if (emitted_ccmp) { break; }
                        }

                        Arm64Cond cond = ARM64_COND_EQ;
                        if (prev_ins->op == IR_ICMP) {
                            if (!zeus_a64_emit_icmp_flags(g, prev_ins, &cond)) { return false; }
                        } else {
                            bool is_f64 = (fn->insts[prev_ins->a].type == IR_F64);
                            uint32_t vl = 0u, vr = 1u;
                            if (!get_fp_operand(g, prev_ins->a, is_f64, 0u, &vl) ||
                                !get_fp_operand(g, prev_ins->b, is_f64, 1u, &vr) ||
                                !emit32(obj, arm64_fcmp(is_f64, vl, vr))) {
                                return false;
                            }
                            cond = zeus_a64_map_fcmp_cond(prev_ins->cmp);
                        }

                        if (br_f == next_non_empty) {
                            size_t br_off = obj->text.len;
                            if (!emit32(obj, arm64_b_cond(cond, 0)) ||
                                !zeus_a64_add_branch_fix(g, br_off, br_t, BFIX_BCOND, 0u, cond)) {
                                return false;
                            }
                            if (prev_ins->op == IR_ICMP && g->last_emitted_cmp_word != 0u &&
                                br_t != br_f && next_non_empty < fn->block_count) {
                                g->ft_cmp_next_bb = next_non_empty;
                                g->ft_cmp_word = g->last_emitted_cmp_word;
                                g->ft_cmp_end_off = obj->text.len;
                            }
                        } else if (br_t == next_non_empty) {
                            Arm64Cond inv = (Arm64Cond)((uint32_t)cond ^ 1u);
                            size_t br_off = obj->text.len;
                            if (!emit32(obj, arm64_b_cond(inv, 0)) ||
                                !zeus_a64_add_branch_fix(g, br_off, br_f, BFIX_BCOND, 0u, inv)) {
                                return false;
                            }
                            if (prev_ins->op == IR_ICMP && g->last_emitted_cmp_word != 0u &&
                                br_t != br_f && next_non_empty < fn->block_count) {
                                g->ft_cmp_next_bb = next_non_empty;
                                g->ft_cmp_word = g->last_emitted_cmp_word;
                                g->ft_cmp_end_off = obj->text.len;
                            }
                        } else {
                            size_t br1 = obj->text.len;
                            if (!emit32(obj, arm64_b_cond(cond, 0)) ||
                                !zeus_a64_add_branch_fix(g, br1, br_t, BFIX_BCOND, 0u, cond)) {
                                return false;
                            }
                            size_t br2 = obj->text.len;
                            if (!emit32(obj, arm64_b(0)) ||
                                !zeus_a64_add_branch_fix(g, br2, br_f, BFIX_B, 0u, ARM64_COND_AL)) {
                                return false;
                            }
                        }
                        break;
                    }

                    bool c64 = ir_type_is_64(fn->insts[ins->a].type);
                    BranchFixKind fk_z = c64 ? BFIX_CBZ64 : BFIX_CBZ32;
                    BranchFixKind fk_nz = c64 ? BFIX_CBNZ64 : BFIX_CBNZ32;
                    uint32_t r_cond = ARM64_X9;
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_cond)) { return false; }
                    if (br_f == next_non_empty) {
                        size_t br_off = obj->text.len;
                        if (!emit32(obj, arm64_cbnz(c64, r_cond, 0)) ||
                            !zeus_a64_add_branch_fix(g, br_off, br_t, fk_nz, r_cond, ARM64_COND_AL)) {
                            return false;
                        }
                    } else if (br_t == next_non_empty) {
                        size_t br_off = obj->text.len;
                        if (!emit32(obj, arm64_cbz(c64, r_cond, 0)) ||
                            !zeus_a64_add_branch_fix(g, br_off, br_f, fk_z, r_cond, ARM64_COND_AL)) {
                            return false;
                        }
                    } else {
                        size_t br1 = obj->text.len;
                        if (!emit32(obj, arm64_cbnz(c64, r_cond, 0)) ||
                            !zeus_a64_add_branch_fix(g, br1, br_t, fk_nz, r_cond, ARM64_COND_AL)) {
                            return false;
                        }
                        size_t br2 = obj->text.len;
                        if (!emit32(obj, arm64_b(0)) ||
                            !zeus_a64_add_branch_fix(g, br2, br_f, BFIX_B, 0u, ARM64_COND_AL)) {
                            return false;
                        }
                    }
                    break;
                }
        default: break;
    }
    return true;
}

static bool emit_inst_switch_ret(Arm64FnGen *g, uint32_t b, uint32_t cur, uint32_t next_non_empty, uint32_t shared_epilogue_bb, bool *out_ret_in_x0) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    const ZeusIrInst *ins = &fn->insts[cur];
    switch (ins->op) {
                case IR_SWITCH: {
                    bool sw64 = ir_type_is_64(fn->insts[ins->a].type);
                    uint32_t r_val = ARM64_X9;
                    if (!get_gp_operand(g, ins->a, ARM64_X9, &r_val)) { return false; }
                    uint64_t min_v = ins->imm_u64;
                    uint32_t idx_reg = ARM64_X9;
                    if (min_v == 0u) {
                        if (sw64) {
                            if (r_val != ARM64_X10 && r_val != ARM64_X11) {
                                idx_reg = r_val;
                            } else if (!emit32(obj, arm64_mov_reg(true, ARM64_X9, r_val))) {
                                return false;
                            }
                        } else if (r_val != ARM64_X10 && r_val != ARM64_X11 &&
                                   zeus_a64_arm64_val_is_zext(fn, resolve_alias(g, ins->a))) {
                            /* Already zero-extended in upper 32 bits: index LDRSW directly! */
                            idx_reg = r_val;
                        } else {
                            /* 32-bit MOV clears upper 32 bits of X9 for 64-bit indexed LDRSW */
                            if (!emit32(obj, arm64_mov_reg(false, ARM64_X9, r_val))) {
                                return false;
                            }
                        }
                    } else if (min_v <= 0xfffu) {
                        if (!emit32(obj, arm64_sub_imm(sw64, ARM64_X9, r_val, (uint32_t)min_v, false))) {
                            return false;
                        }
                    } else {
                        int64_t neg = sw64 ? -(int64_t)min_v : -(int64_t)(int32_t)min_v;
                        if (neg > 0 && neg <= 0xfff) {
                            if (!emit32(obj, arm64_add_imm(sw64, ARM64_X9, r_val, (uint32_t)neg, false))) {
                                return false;
                            }
                        } else {
                            if (!arm64_emit_mov_imm64(&obj->text, ARM64_X10, min_v) ||
                                !emit32(obj, arm64_sub_reg(sw64, ARM64_X9, r_val, ARM64_X10))) {
                                return false;
                            }
                        }
                    }
                    uint32_t span = ins->arg_count;
                    if (span <= 0xfffu) {
                        if (!emit32(obj, arm64_cmp_imm(sw64, idx_reg, span))) { return false; }
                    } else {
                        if (!arm64_emit_mov_imm64(&obj->text, ARM64_X10, span) ||
                            !emit32(obj, arm64_cmp_reg(sw64, idx_reg, ARM64_X10))) {
                            return false;
                        }
                    }
                    size_t def_br = obj->text.len;
                    if (!emit32(obj, arm64_b_cond(ARM64_COND_CS, 0)) ||
                        !zeus_a64_add_branch_fix(g, def_br, resolve_bb_target(g, ins->b),
                                        BFIX_BCOND, 0u, ARM64_COND_CS)) {
                        return false;
                    }
                    if (g->in_sw_dup && b == g->sw_dup_bb) {
                        /* Reference the single shared jump table via PC-relative ADR */
                        size_t adr_off = obj->text.len;
                        if (!emit32(obj, arm64_adr(ARM64_X10, 0)) ||
                            !zeus_a64_add_branch_fix(g, adr_off, g->sw_dup_bb, BFIX_ADR_JTAB,
                                                    ARM64_X10, ARM64_COND_AL) ||
                            !emit32(obj, arm64_ldrsw_reg_lsl2(ARM64_X11, ARM64_X10, idx_reg)) ||
                            !emit32(obj, arm64_add_reg(true, ARM64_X11, ARM64_X10, ARM64_X11)) ||
                            !emit32(obj, arm64_br(ARM64_X11))) {
                            return false;
                        }
                        break;
                    }
                    /* PC-relative inline 32-bit signed offset jump table right after BR X11 */
                    if (!emit32(obj, arm64_adr(ARM64_X10, 16)) ||
                        !emit32(obj, arm64_ldrsw_reg_lsl2(ARM64_X11, ARM64_X10, idx_reg)) ||
                        !emit32(obj, arm64_add_reg(true, ARM64_X11, ARM64_X10, ARM64_X11)) ||
                        !emit32(obj, arm64_br(ARM64_X11))) {
                        return false;
                    }
                    size_t table_base = obj->text.len;
                    if (b == g->sw_dup_bb) {
                        g->sw_dup_jtab_off = table_base;
                    }
                    for (uint32_t k = 0u; k < span; k++) {
                        size_t ent_off = obj->text.len;
                        uint32_t tbb = resolve_bb_target(g, fn->arg_pool[ins->arg_start + k]);
                        if (!emit32(obj, 0u) || !zeus_a64_add_jtable_fix(g, ent_off, table_base, tbb)) {
                            return false;
                        }
                    }
                    break;
                }

                case IR_INDIRECT_BR: {
                    if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X11) ||
                        !emit32(obj, arm64_br(ARM64_X11))) {
                        return false;
                    }
                    break;
                }

                case IR_RET:
                    if (ins->a != ZEUS_IR_NONE && !(*out_ret_in_x0)) {
                        if (fn->ret_abi.kind == ABI_SCALAR) {
                            if (zeus_ir_type_is_float(fn->ret_type)) {
                                if (!zeus_a64_emit_load_val_fp(g, ins->a, fn->ret_type == IR_F64, 0u)) {
                                    return false;
                                }
                            } else {
                                bool skip_rext = (g->opt_level >= ZEUS_OPT_O1 && !fn->ret_abi.is_signed &&
                                                  (fn->ret_type == IR_I8 || fn->ret_type == IR_I16) &&
                                                  zeus_a64_ir_val_is_narrow_uext(fn, ins->a, fn->ret_type));
                                if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X0) ||
                                    (!skip_rext &&
                                     !zeus_a64_emit_abi_extend_narrow(obj, fn->ret_type,
                                        fn->ret_abi.is_signed, ARM64_X0))) {
                                    return false;
                                }
                            }
                        } else if (fn->ret_abi.kind == ABI_STRUCT_REGS) {
                            uint32_t rsz = fn->ret_abi.size;
                            if (g->ret_const_valid != NULL && g->ret_const_valid[cur] != 0u) {
                                if (!arm64_emit_mov_imm64(&obj->text, ARM64_X0, g->ret_const_lo[cur])) {
                                    return false;
                                }
                                if (rsz > 8u &&
                                    !arm64_emit_mov_imm64(&obj->text, ARM64_X1, g->ret_const_hi[cur])) {
                                    return false;
                                }
                            } else if (g->opt_level >= ZEUS_OPT_O1 &&
                                       (rsz == 1u || rsz == 2u || rsz == 4u ||
                                        rsz == 8u || rsz == 12u || rsz == 16u)) {
                                if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X9)) { return false; }
                                if (rsz == 16u) {
                                    if (!emit32(obj, arm64_ldp_off(ARM64_X0, ARM64_X1, ARM64_X9, 0))) {
                                        return false;
                                    }
                                } else if (rsz == 12u) {
                                    if (!emit32(obj, arm64_ldr_uoff(8u, ARM64_X0, ARM64_X9, 0u)) ||
                                        !emit32(obj, arm64_ldr_uoff(4u, ARM64_X1, ARM64_X9, 8u))) {
                                        return false;
                                    }
                                } else if (rsz == 8u || rsz == 4u || rsz == 2u || rsz == 1u) {
                                    if (!emit32(obj, arm64_ldr_uoff(rsz, ARM64_X0, ARM64_X9, 0u))) {
                                        return false;
                                    }
                                }
                            } else {
                                if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X9) ||
                                    !zeus_a64_emit_reg_add_imm(obj, ARM64_X10, g->fp_base, g->scratch16_off, false) ||
                                    !zeus_a64_emit_memcpy_regs(obj, ARM64_X10, ARM64_X9, rsz) ||
                                    !zeus_a64_emit_load_base(obj, 8u, ARM64_X0, g->fp_base, g->scratch16_off)) {
                                    return false;
                                }
                                if (rsz > 8u &&
                                    !zeus_a64_emit_load_base(obj, 8u, ARM64_X1, g->fp_base, g->scratch16_off + 8u)) {
                                    return false;
                                }
                            }
                        } else if (fn->ret_abi.kind == ABI_STRUCT_HFA) {
                            if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X9)) { return false; }
                            bool is_q = fn->ret_abi.hfa_is_f128;
                            uint32_t esz = is_q ? 16u : (fn->ret_abi.hfa_is_f64 ? 8u : 4u);
                            for (uint32_t k = 0u; k < fn->ret_abi.hfa_count; k++) {
                                uint32_t w = is_q ? arm64_ldr_q_uoff(k, ARM64_X9, k * esz)
                                                  : arm64_ldr_fp_uoff(fn->ret_abi.hfa_is_f64, k,
                                                                      ARM64_X9, k * esz);
                                if (!emit32(obj, w)) {
                                    return false;
                                }
                            }
                        } else if (fn->ret_abi.kind == ABI_STRUCT_INDIRECT) {
                            if (g->sret_inst_id != ZEUS_IR_NONE &&
                                resolve_alias(g, ins->a) == g->sret_inst_id) {
                                /* sret NRVO: return aggregate already written directly to caller x8 */
                            } else if (!zeus_a64_emit_load_val(g, ins->a, ARM64_X9) ||
                                       !zeus_a64_emit_load_base(obj, 8u, ARM64_X10, g->fp_base, g->sret_off) ||
                                       !zeus_a64_emit_memcpy_regs(obj, ARM64_X10, ARM64_X9, fn->ret_abi.size)) {
                                return false;
                            }
                        }
                    }

                    if (g->is_frameless ||
                        (b == g->shrink_fast_bb && g->shrink_fast_stub_bb == ZEUS_IR_NONE)) {
                        if (!emit32(obj, arm64_ret())) { return false; }
                    } else if (shared_epilogue_bb != ZEUS_IR_NONE) {
                        if (next_non_empty < fn->block_count) {
                            size_t br_off = obj->text.len;
                            if (!emit32(obj, arm64_b(0)) ||
                                !zeus_a64_add_branch_fix(g, br_off, shared_epilogue_bb, BFIX_B, 0u,
                                                ARM64_COND_AL)) {
                                return false;
                            }
                        }
                    } else {
                        if (!zeus_a64_emit_epilogue_only(g) || !emit32(obj, arm64_ret())) {
                            return false;
                        }
                    }
                    break;

                case IR_UNREACHABLE:
                    break;
                case IR_TRAP:
                    if (!emit32(obj, arm64_brk(1u))) { return false; }
                    break;
        default: break;
    }
    return true;
}

bool zeus_a64_emit_inst_full(Arm64FnGen *g, uint32_t b, uint32_t cur,
                            uint32_t next_non_empty, uint32_t shared_epilogue_bb,
                            uint8_t *ccmp_skip_bb, const uint32_t *bb_preds,
                            bool *out_ret_in_x0) {
    const ZeusIrInst *ins = &g->fn->insts[cur];
    switch (ins->op) {
        case IR_NOP:
        case IR_ALLOCA:
        case IR_ARG:
        case IR_SRET_PTR:
        case IR_PHI:
        case IR_UNREACHABLE:
            return true;
        case IR_TRAP:
            return emit32(g->obj, arm64_brk(1u));
        case IR_COPY:
        case IR_SELECT:
        case IR_CAS:
        case IR_ATOMIC_LOAD:
        case IR_ATOMIC_STORE:
        case IR_ATOMIC_RMW:
        case IR_ATOMIC_LOAD16:
        case IR_ATOMIC_STORE16:
        case IR_ATOMIC_CAS16:
        case IR_FENCE:
        case IR_CPUID:
        case IR_GS_LOAD:
        case IR_DYN_ALLOCA:
            return zeus_a64_emit_inst_copy_select(g, b, cur);
        case IR_CONST_I:
        case IR_CONST_F:
        case IR_SYM_ADDR:
        case IR_BLOCK_ADDR:
        case IR_GLOBAL_ADDR:
        case IR_TLS_ADDR:
            return zeus_a64_emit_inst_const_addr(g, cur);
        case IR_LOAD:
            return zeus_a64_emit_inst_load(g, b, cur);
        case IR_STORE:
            return zeus_a64_emit_inst_store(g, b, cur);
        case IR_ADD: case IR_SUB: case IR_SHL: case IR_LSHR: case IR_ASHR: case IR_ROTR:
        case IR_MUL: case IR_UMULH: case IR_SMULH: case IR_SDIV: case IR_UDIV: case IR_AND: case IR_OR: case IR_XOR:
        case IR_SREM: case IR_UREM: case IR_NEG: case IR_NOT: case IR_CLZ: case IR_CTZ:
        case IR_BSWAP: case IR_POPCNT: case IR_CRC32: case IR_FRAME_ADDR:
            return zeus_a64_emit_inst_int_alu(g, b, cur);
        case IR_FADD: case IR_FSUB: case IR_FMUL: case IR_FDIV: case IR_FNEG:
        case IR_VSPLAT: case IR_VLOAD: case IR_VSTORE: case IR_VADD: case IR_VSUB:
        case IR_VMUL: case IR_VFDIV: case IR_VAND: case IR_VOR: case IR_VXOR:
        case IR_VSMIN: case IR_VSMAX: case IR_VUMIN: case IR_VUMAX:
        case IR_VCMP: case IR_VSELECT: case IR_VMOVMASK: case IR_VPACK:
        case IR_VSADDLP: case IR_VSMUL_SUM:
        case IR_VREDUCE_ADD: case IR_VREDUCE_AND: case IR_VREDUCE_OR: case IR_VREDUCE_XOR:
        case IR_VREDUCE_SMIN: case IR_VREDUCE_SMAX: case IR_VREDUCE_UMIN: case IR_VREDUCE_UMAX:
        case IR_VBITCAST: case IR_VSHUFFLE: case IR_VEXT: case IR_VSHIFT:
        case IR_VAES: case IR_VSHA256: case IR_VNEON:
            return zeus_a64_emit_inst_fp_simd(g, b, cur);
        case IR_ICMP: case IR_FCMP: case IR_SEXT: case IR_ZEXT: case IR_TRUNC:
        case IR_FEXT: case IR_FTRUNC: case IR_SITOFP: case IR_UITOFP:
        case IR_FPTOSI: case IR_FPTOUI: case IR_PTRTOINT: case IR_INTTOPTR:
            return zeus_a64_emit_inst_cmp_conv(g, b, cur, out_ret_in_x0);
        case IR_VA_START:
        case IR_VA_ARG:
        case IR_CALL:
            return zeus_a64_emit_inst_va_call(g, b, cur);
        case IR_JMP:
        case IR_BR:
            return emit_inst_jmp_br(g, b, cur, next_non_empty, ccmp_skip_bb, bb_preds);
        case IR_SWITCH:
        case IR_INDIRECT_BR:
        case IR_RET:
            return emit_inst_switch_ret(g, b, cur, next_non_empty, shared_epilogue_bb, out_ret_in_x0);
    }
    return true;
}
