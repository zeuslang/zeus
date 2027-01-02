#include "backend/x86_64/x86_64_internal.h"

bool zeus_x64_emit_inst_const_mem(X64FnGen *g, uint32_t cur) {
    const ZeusIrFunc *fn = g->fn;
    const ZeusTarget *target = g->target;
    ZeusObjImage *obj = g->obj;
    ZeusBuf *b = &obj->text;
    const ZeusIrInst *ins = &fn->insts[cur];
    ZeusIrType ty = (ZeusIrType)ins->type;
    bool is64 = ir_type_is_64(ty);
    switch ((ZeusIrOp)ins->op) {
        case IR_CONST_I:
            if (g->val_reg[cur] >= 0) {
                uint64_t cv = is64 ? ins->imm_u64 : (uint32_t)ins->imm_u64;
                if (!x64_mov_ri64(b, (uint32_t)g->val_reg[cur], cv)) { return false; }
            }
            break;

        case IR_CONST_F:
            if (g->val_xmm[cur] >= 0) {
                bool f64 = (ty == IR_F64);
                if (!zeus_x64_load_val_gp(g, cur, X64_RAX) ||
                    !x64_mov_gp_to_xmm(b, f64, (uint32_t)g->val_xmm[cur], X64_RAX)) {
                    return false;
                }
            }
            break;

        case IR_FRAME_ADDR:
        case IR_SRET_PTR:
            if (!zeus_x64_store_val_gp(g, cur, X64_RBP)) { return false; }
            break;

        case IR_SYM_ADDR:
        case IR_BLOCK_ADDR: {
            uint32_t sidx = zeus_obj_intern_sym(obj, ins->sym);
            size_t doff = 0u;
            if (!x64_lea_rip(b, X64_RAX, 0, &doff) ||
                !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, doff, sidx, ZEUS_RELOC_X86_64_RIP32, 0) ||
                !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                return false;
            }
            break;
        }

        case IR_GLOBAL_ADDR: {
            uint32_t sidx = zeus_obj_intern_sym(obj, ins->sym);
            size_t doff = 0u;
            if (!x64_mov_rip_load(b, X64_RAX, 0, &doff) ||
                !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, doff, sidx, ZEUS_RELOC_X86_64_GOTPCREL, 0) ||
                !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                return false;
            }
            break;
        }

        case IR_TLS_ADDR: {
            uint32_t sidx = zeus_obj_intern_sym(obj, ins->sym);
            obj->syms[sidx].is_tls = true;
            if (target->os == ZEUS_OS_DARWIN) {
                size_t doff = 0u;
                if (!x64_mov_rip_load(b, X64_RDI, 0, &doff) ||
                    !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, doff, sidx, ZEUS_RELOC_X86_64_TLVP, 0) ||
                    !x64_call_mem_indirect(b, X64_RDI) ||
                    !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                    return false;
                }
            } else if (target->os == ZEUS_OS_LINUX) {
                if ((obj->target_features & ZEUS_FEAT_PIC) != 0u) {
                    /* ELF General-Dynamic TLSGD (canonical 16-byte ABI sequence):
                     *   .byte 0x66
                     *   leaq  sym@TLSGD(%rip), %rdi   (R_X86_64_TLSGD, -4)
                     *   .word 0x6666; rex64
                     *   call  __tls_get_addr@PLT      (R_X86_64_PLT32, -4) */
                    uint32_t tga_idx = zeus_obj_get_tls_get_addr_sym(obj);
                    size_t gd_disp_off = 0u;
                    size_t call_disp_off = 0u;
                    static const uint8_t k_gd_pfx[3] = { 0x66u, 0x66u, 0x48u };
                    if (!zeus_buf_push_u8(b, 0x66u) ||
                        !x64_lea_rip(b, X64_RDI, 0, &gd_disp_off) ||
                        !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, gd_disp_off, sidx,
                                           ZEUS_RELOC_X86_64_TLSGD, 0) ||
                        !zeus_buf_push_bytes(b, k_gd_pfx, 3u) ||
                        !x64_call_rel32(b, 0, &call_disp_off) ||
                        !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, call_disp_off, tga_idx,
                                           ZEUS_RELOC_X86_64_BRANCH32, 0) ||
                        !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                        return false;
                    }
                } else {
                    size_t doff = 0u;
                    if (!x64_mov_fs_zero(b, X64_RAX) ||
                        !x64_lea_disp32(b, X64_RAX, X64_RAX, 0, &doff) ||
                        !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, doff, sidx, ZEUS_RELOC_X86_64_TPOFF32, 0) ||
                        !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                        return false;
                    }
                }
            } else {
                uint32_t tidx = zeus_obj_get_tls_index_sym(obj);
                size_t d1 = 0u, d2 = 0u;
                if (!x64_mov_rip_load32(b, X64_RAX, 0, &d1) ||
                    !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, d1, tidx, ZEUS_RELOC_X86_64_RIP32_LOAD32, 0) ||
                    !x64_mov_gs_off32(b, X64_R10, 0x58u) ||
                    !x64_load_mem_sib(b, 8u, false, X64_RAX, X64_R10, X64_RAX, 3u, 0) ||
                    !x64_lea_disp32(b, X64_RAX, X64_RAX, 0, &d2) ||
                    !zeus_obj_add_reloc(obj, ZEUS_SEC_TEXT, d2, sidx, ZEUS_RELOC_X86_64_SECREL, 0) ||
                    !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                    return false;
                }
            }
            break;
        }

        case IR_COPY:
        case IR_PTRTOINT:
        case IR_INTTOPTR: {
            if (g->val_reg[cur] < 0 && g->val_xmm[cur] < 0 &&
                ins->op == IR_PTRTOINT && ins->a < fn->inst_count &&
                fn->insts[ins->a].op == IR_ALLOCA) {
                /* Rematerialized via leaq -alloca_off(%rbp) in zeus_x64_load_val_gp */
                break;
            }
            if (g->val_reg[cur] < 0 && g->val_xmm[cur] < 0 && g->val_off[cur] == 0 &&
                zeus_x64_is_remat_inttoptr_const(fn, cur, NULL)) {
                break;
            }
            int8_t eff_r = eff_val_reg(g, ins->a);
            int8_t eff_x = eff_val_xmm(g, ins->a);
            if (g->val_reg[cur] >= 0 && g->val_reg[cur] == eff_r) {
                break;
            }
            if (g->val_xmm[cur] >= 0 && g->val_xmm[cur] == eff_x) {
                break;
            }
            if (g->val_reg[cur] < 0 && g->val_xmm[cur] < 0 &&
                eff_r < 0 && eff_x < 0 &&
                g->val_off[cur] > 0 && g->val_off[cur] == g->val_off[ins->a] &&
                fn->insts[ins->a].op != IR_ALLOCA &&
                fn->insts[ins->a].op != IR_CONST_I &&
                fn->insts[ins->a].op != IR_CONST_F) {
                break;
            }
            if (g->val_reg[cur] >= 0) {
                if (!zeus_x64_load_val_gp(g, ins->a, (uint32_t)g->val_reg[cur])) { return false; }
            } else if (g->val_xmm[cur] >= 0) {
                if (zeus_ir_type_is_vec(ty)) {
                    if (!zeus_x64_load_val_vec(g, ins->a, (uint32_t)g->val_xmm[cur])) { return false; }
                } else {
                    if (!zeus_x64_load_val_fp(g, ins->a, ty == IR_F64, (uint32_t)g->val_xmm[cur])) { return false; }
                }
            } else if (zeus_ir_type_is_vec(ty)) {
                uint32_t sx = X64_XMM0;
                if (!zeus_x64_vec_src(g, ins->a, X64_XMM0, &sx) || !zeus_x64_store_val_vec(g, cur, sx)) {
                    return false;
                }
            } else if (zeus_ir_type_is_float(ty)) {
                uint32_t sx = X64_XMM0;
                if (!zeus_x64_fp_src(g, ins->a, ty == IR_F64, X64_XMM0, &sx) ||
                    !zeus_x64_store_val_fp(g, cur, ty == IR_F64, sx)) {
                    return false;
                }
            } else {
                uint32_t sr = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &sr) || !zeus_x64_store_val_gp(g, cur, sr)) {
                    return false;
                }
            }
            break;
        }

        case IR_LOAD: {
            uint32_t bytes = ir_type_bytes(ty);
            X64SibMatch sm;
            bool has_sib = false;
            if (g->skip_inst[cur] == 8u && g->sib_slots != NULL) {
                sm.base_id = g->sib_slots[cur].base_id;
                sm.idx_id = g->sib_slots[cur].idx_id;
                sm.scale_shift = g->sib_slots[cur].scale_shift;
                sm.disp = g->sib_slots[cur].disp;
                sm.is_rbp_alloca = (g->sib_slots[cur].is_rbp_alloca != 0u);
                has_sib = true;
            } else if (g->skip_inst[cur] == 4u && zeus_x64_match_sib_addr(g, cur, ins->a, &sm)) {
                has_sib = true;
            }
            if (has_sib) {
                uint32_t br = sm.is_rbp_alloca ? X64_RBP : X64_R10;
                uint32_t ir = X64_R11;
                if ((!sm.is_rbp_alloca && !zeus_x64_gp_src(g, sm.base_id, X64_R10, &br)) ||
                    !zeus_x64_gp_src(g, sm.idx_id, X64_R11, &ir)) { return false; }
                if (ir == X64_RSP) {
                    if (!x64_mov_rr(b, true, X64_R11, ir)) { return false; }
                    ir = X64_R11;
                }
                if (zeus_ir_type_is_float(ty)) {
                    uint32_t dx = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
                    if (!x64_load_fp_sib(b, ty == IR_F64, dx, br, ir, sm.scale_shift, sm.disp)) { return false; }
                    if (g->val_xmm[cur] < 0 && !zeus_x64_store_val_fp(g, cur, ty == IR_F64, dx)) { return false; }
                } else {
                    uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
                    if (!x64_load_mem_sib(b, bytes, false, dr, br, ir, sm.scale_shift, sm.disp)) { return false; }
                    if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
                }
                break;
            }
            uint32_t base_id = ins->a;
            int32_t disp = 0;
            bool is_rbp = false;
            (void)zeus_x64_match_mem_addr(g, cur, ins->a, &base_id, &disp, &is_rbp);
            uint32_t addr_r = is_rbp ? X64_RBP : X64_R10;
            if (!is_rbp && !zeus_x64_gp_src(g, base_id, X64_R10, &addr_r)) { return false; }
            if (zeus_ir_type_is_float(ty)) {
                uint32_t dx = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
                if (!x64_load_fp(b, ty == IR_F64, dx, addr_r, disp)) { return false; }
                if (g->val_xmm[cur] < 0 && !zeus_x64_store_val_fp(g, cur, ty == IR_F64, dx)) { return false; }
            } else {
                uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
                if (!x64_load_mem(b, bytes, false, dr, addr_r, disp)) { return false; }
                if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            }
            break;
        }

        case IR_STORE: {
            ZeusIrType vty = (ZeusIrType)fn->insts[ins->b].type;
            uint32_t bytes = ir_type_bytes(vty);
            X64SibMatch sm;
            bool has_sib = false;
            if (g->skip_inst[cur] == 8u && g->sib_slots != NULL) {
                sm.base_id = g->sib_slots[cur].base_id;
                sm.idx_id = g->sib_slots[cur].idx_id;
                sm.scale_shift = g->sib_slots[cur].scale_shift;
                sm.disp = g->sib_slots[cur].disp;
                sm.is_rbp_alloca = (g->sib_slots[cur].is_rbp_alloca != 0u);
                has_sib = true;
            } else if (g->skip_inst[cur] == 4u && zeus_x64_match_sib_addr(g, cur, ins->a, &sm)) {
                has_sib = true;
            }
            int32_t simm = 0;
            bool has_simm = (!zeus_ir_type_is_float(vty) &&
                             zeus_x64_const_fits_store_imm(fn, ins->b, bytes, &simm));
            if (has_sib) {
                uint32_t br = sm.is_rbp_alloca ? X64_RBP : X64_R10;
                uint32_t ir = X64_R11;
                if ((!sm.is_rbp_alloca && !zeus_x64_gp_src(g, sm.base_id, X64_R10, &br)) ||
                    !zeus_x64_gp_src(g, sm.idx_id, X64_R11, &ir)) { return false; }
                if (ir == X64_RSP) {
                    if (!x64_mov_rr(b, true, X64_R11, ir)) { return false; }
                    ir = X64_R11;
                }
                if (zeus_ir_type_is_float(vty)) {
                    uint32_t vx = X64_XMM0;
                    if (!zeus_x64_fp_src(g, ins->b, vty == IR_F64, X64_XMM0, &vx) ||
                        !x64_store_fp_sib(b, vty == IR_F64, vx, br, ir, sm.scale_shift, sm.disp)) {
                        return false;
                    }
                } else if (has_simm) {
                    if (!x64_store_imm_sib(b, bytes, br, ir, sm.scale_shift, sm.disp, simm)) {
                        return false;
                    }
                } else {
                    uint32_t vr = X64_RAX;
                    if (!zeus_x64_gp_src(g, ins->b, X64_RAX, &vr) ||
                        !x64_store_mem_sib(b, bytes, vr, br, ir, sm.scale_shift, sm.disp)) {
                        return false;
                    }
                }
                break;
            }
            uint32_t base_id = ins->a;
            int32_t disp = 0;
            bool is_rbp = false;
            (void)zeus_x64_match_mem_addr(g, cur, ins->a, &base_id, &disp, &is_rbp);
            uint32_t addr_r = is_rbp ? X64_RBP : X64_R10;
            if (!is_rbp && !zeus_x64_gp_src(g, base_id, X64_R10, &addr_r)) { return false; }
            if (zeus_ir_type_is_float(vty)) {
                uint32_t vx = X64_XMM0;
                if (!zeus_x64_fp_src(g, ins->b, vty == IR_F64, X64_XMM0, &vx) ||
                    !x64_store_fp(b, vty == IR_F64, vx, addr_r, disp)) {
                    return false;
                }
            } else if (has_simm) {
                if (!x64_store_imm_mem(b, bytes, addr_r, disp, simm)) { return false; }
            } else {
                uint32_t vr = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->b, X64_RAX, &vr) ||
                    !x64_store_mem(b, bytes, vr, addr_r, disp)) {
                    return false;
                }
            }
            break;
        }

        default: break;
    }
    return true;
}

bool zeus_x64_emit_inst_int_alu(X64FnGen *g, uint32_t cur) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    ZeusBuf *b = &obj->text;
    const ZeusIrInst *ins = &fn->insts[cur];
    ZeusOptLevel opt_level = g->opt_level;
    ZeusIrType ty = (ZeusIrType)ins->type;
    bool is64 = ir_type_is_64(ty);
    switch ((ZeusIrOp)ins->op) {
        case IR_ADD:
        case IR_SUB:
        case IR_MUL:
        case IR_AND:
        case IR_OR:
        case IR_XOR: {
            if (g->skip_inst[cur] == 10u && (ins->op == IR_ADD || ins->op == IR_SUB)) {
                /* Fused signed overflow check: emit real ADD/SUB setting OF for following JO/JNO */
                uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
                uint32_t br = X64_R10;
                if (!zeus_x64_gp_src(g, ins->b, X64_R10, &br)) { return false; }
                uint32_t work = (br == dr) ? X64_RAX : dr;
                if (!zeus_x64_load_val_gp(g, ins->a, work)) { return false; }
                bool aok = (ins->op == IR_ADD)
                               ? x64_add_rr(b, is64, work, br)
                               : x64_sub_rr(b, is64, work, br);
                if (!aok) { return false; }
                if (work != dr && !x64_mov_rr(b, is64, dr, work)) { return false; }
                if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
                break;
            }
            if (g->skip_inst[cur] == 5u && (ins->op == IR_ADD || ins->op == IR_SUB)) {
                /* Fused scaled-index LEA dst, [base + idx*scale + disp] */
                uint32_t lb = 0u, li = 0u, lfused[2] = {0u, 0u}, lfcnt = 0u;
                uint8_t lsc = 0u;
                int32_t ldisp = 0;
                /* Temporarily allow re-matching fused operands for emission */
                const ZeusIrInst *ai_cur = ins;
                uint32_t core_id = cur;
                int32_t imm0 = 0;
                if (zeus_x64_is_imm32_val(fn, ai_cur->b, is64, &imm0) && ai_cur->a < fn->inst_count &&
                    g->skip_inst[ai_cur->a] == 1u && fn->insts[ai_cur->a].op == IR_ADD) {
                    ldisp = (ai_cur->op == IR_SUB) ? -imm0 : imm0;
                    core_id = ai_cur->a;
                    ai_cur = &fn->insts[core_id];
                }
                bool matched = false;
                for (int side = 0; side < 2; side++) {
                    uint32_t sid = (side == 0) ? ai_cur->b : ai_cur->a;
                    uint32_t bid = (side == 0) ? ai_cur->a : ai_cur->b;
                    if (sid < fn->inst_count && g->skip_inst[sid] == 1u &&
                        fn->insts[sid].op == IR_SHL && fn->insts[sid].b < fn->inst_count &&
                        fn->insts[fn->insts[sid].b].op == IR_CONST_I &&
                        fn->insts[fn->insts[sid].b].imm_u64 >= 1u &&
                        fn->insts[fn->insts[sid].b].imm_u64 <= 3u) {
                        lb = bid;
                        li = fn->insts[sid].a;
                        lsc = (uint8_t)fn->insts[fn->insts[sid].b].imm_u64;
                        matched = true;
                        break;
                    }
                }
                (void)lfused; (void)lfcnt;
                if (matched) {
                    uint32_t br = X64_R10, ir = X64_R11;
                    uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
                    if (!zeus_x64_gp_src(g, lb, X64_R10, &br) || !zeus_x64_gp_src(g, li, X64_R11, &ir)) { return false; }
                    if (ir == X64_RSP) {
                        if (!x64_mov_rr(b, true, X64_R11, ir)) { return false; }
                        ir = X64_R11;
                    }
                    if (!x64_lea_sib(b, is64, dr, br, ir, lsc, ldisp)) { return false; }
                    if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
                    break;
                }
            }
            uint32_t a_id = ins->a;
            uint32_t b_id = ins->b;
            bool is_comm = (ins->op != IR_SUB);
            int32_t imm = 0;
            if (is_comm && zeus_x64_is_imm32_val(fn, a_id, is64, &imm) && !zeus_x64_is_imm32_val(fn, b_id, is64, &imm)) {
                uint32_t tmp = a_id; a_id = b_id; b_id = tmp;
            }
            uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;

            if (ins->op == IR_MUL && zeus_x64_is_imm32_val(fn, b_id, is64, &imm)) {
                uint32_t ar = X64_RAX;
                if (!zeus_x64_gp_src(g, a_id, X64_RAX, &ar)) { return false; }
                if (imm == 3 || imm == 5 || imm == 9) {
                    uint8_t sc = (imm == 3) ? 1u : (imm == 5 ? 2u : 3u);
                    if (!x64_lea_sib(b, is64, dr, ar, ar, sc, 0)) { return false; }
                } else {
                    if (!x64_imul_rri(b, is64, dr, ar, imm)) { return false; }
                }
                if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
                break;
            }

            if (ins->op != IR_MUL && zeus_x64_is_imm32_val(fn, b_id, is64, &imm)) {
                uint32_t ar = X64_RAX;
                int8_t eff_a = eff_val_reg(g, a_id);
                if (ins->op == IR_ADD && eff_a >= 0 && (uint32_t)eff_a != dr) {
                    /* 1-instruction 3-address LEA dst, [ra + imm32] */
                    if (!x64_lea_mem_sz(b, is64, dr, (uint32_t)eff_a, imm)) { return false; }
                } else if (ins->op == IR_SUB && eff_a >= 0 &&
                           (uint32_t)eff_a != dr && imm != INT32_MIN) {
                    /* 1-instruction 3-address LEA dst, [ra - imm32] */
                    if (!x64_lea_mem_sz(b, is64, dr, (uint32_t)eff_a, -imm)) { return false; }
                } else {
                    if (!zeus_x64_gp_src(g, a_id, dr, &ar)) { return false; }
                    if (ar != dr && !x64_mov_rr(b, is64, dr, ar)) { return false; }
                    bool aok = false;
                    switch ((ZeusIrOp)ins->op) {
                        case IR_ADD: aok = x64_add_ri32(b, is64, dr, imm); break;
                        case IR_SUB: aok = x64_sub_ri32(b, is64, dr, imm); break;
                        case IR_AND: aok = x64_and_ri32(b, is64, dr, imm); break;
                        case IR_OR:  aok = x64_or_ri32(b, is64, dr, imm); break;
                        case IR_XOR: aok = x64_xor_ri32(b, is64, dr, imm); break;
                        default: break;
                    }
                    if (!aok) { return false; }
                }
                if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
                break;
            }

            if (ins->op == IR_ADD && is64) {
                /* 1-instruction LEA dst, [-alloca_off(%rbp, %idx, 1)] */
                uint32_t alloc_id = ZEUS_IR_NONE, idx_id = ZEUS_IR_NONE;
                for (int side = 0; side < 2; side++) {
                    uint32_t cand = (side == 0) ? a_id : b_id;
                    uint32_t other = (side == 0) ? b_id : a_id;
                    uint32_t ac = cand;
                    if (ac < fn->inst_count && fn->insts[ac].op == IR_PTRTOINT &&
                        g->val_reg[ac] < 0) {
                        ac = fn->insts[ac].a;
                    }
                    if (ac < fn->inst_count && fn->insts[ac].op == IR_ALLOCA &&
                        fn->insts[ac].a <= 16u &&
                        g->alloca_off[ac] > 0 && eff_val_reg(g, other) >= 0 &&
                        (uint32_t)eff_val_reg(g, other) != X64_RSP) {
                        alloc_id = ac;
                        idx_id = other;
                        break;
                    }
                }
                if (alloc_id != ZEUS_IR_NONE) {
                    if (!x64_lea_sib(b, true, dr, X64_RBP, (uint32_t)eff_val_reg(g, idx_id),
                                     0u, -g->alloca_off[alloc_id])) {
                        return false;
                    }
                    if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
                    break;
                }
            }

            if (ins->op != IR_MUL && is64) {
                bool a_sp = zeus_x64_is_spilled_gp(g, a_id);
                bool b_sp = zeus_x64_is_spilled_gp(g, b_id);
                if (is_comm && a_sp && !b_sp) {
                    uint32_t tmp = a_id; a_id = b_id; b_id = tmp;
                    b_sp = true;
                }
                if (b_sp) {
                    uint32_t ar = X64_RAX;
                    if (!zeus_x64_gp_src(g, a_id, dr, &ar)) { return false; }
                    if (ar != dr && !x64_mov_rr(b, is64, dr, ar)) { return false; }
                    int32_t sdisp = -g->val_off[b_id];
                    bool aok = false;
                    switch ((ZeusIrOp)ins->op) {
                        case IR_ADD: aok = x64_add_rm(b, is64, dr, X64_RBP, sdisp); break;
                        case IR_SUB: aok = x64_sub_rm(b, is64, dr, X64_RBP, sdisp); break;
                        case IR_AND: aok = x64_and_rm(b, is64, dr, X64_RBP, sdisp); break;
                        case IR_OR:  aok = x64_or_rm(b, is64, dr, X64_RBP, sdisp); break;
                        case IR_XOR: aok = x64_xor_rm(b, is64, dr, X64_RBP, sdisp); break;
                        default: break;
                    }
                    if (!aok) { return false; }
                    if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
                    break;
                }
            }

            uint32_t ar = X64_RAX;
            uint32_t br = X64_R10;
            if (!zeus_x64_gp_src(g, a_id, X64_RAX, &ar) || !zeus_x64_gp_src(g, b_id, X64_R10, &br)) {
                return false;
            }
            if (ins->op == IR_ADD && dr != ar && dr != br) {
                /* 1-instruction 3-address LEA dst, [ar + br] */
                if (!x64_lea_sib(b, is64, dr, ar, br, 0u, 0)) { return false; }
                if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
                break;
            }
            uint32_t work = dr;
            if (is_comm && work == br && work != ar) {
                uint32_t tmp = ar; ar = br; br = tmp;
            } else if (!is_comm && work == br && work != ar) {
                work = X64_RAX;
            }
            if (work != ar && !x64_mov_rr(b, is64, work, ar)) { return false; }
            bool aok = false;
            switch ((ZeusIrOp)ins->op) {
                case IR_ADD: aok = x64_add_rr(b, is64, work, br); break;
                case IR_SUB: aok = x64_sub_rr(b, is64, work, br); break;
                case IR_MUL: aok = x64_imul_rr(b, is64, work, br); break;
                case IR_AND: aok = x64_and_rr(b, is64, work, br); break;
                case IR_OR:  aok = x64_or_rr(b, is64, work, br); break;
                case IR_XOR: aok = x64_xor_rr(b, is64, work, br); break;
                default: break;
            }
            if (!aok || !zeus_x64_store_val_gp(g, cur, work)) { return false; }
            break;
        }

        case IR_UMULH:
        case IR_SMULH: {
            if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX) || !zeus_x64_load_val_gp(g, ins->b, X64_R10)) {
                return false;
            }
            bool mok = (ins->op == IR_UMULH) ? x64_mul_r(b, true, X64_R10)
                                             : x64_imul_r(b, true, X64_R10);
            if (!mok || !zeus_x64_store_val_gp(g, cur, X64_RDX)) { return false; }
            break;
        }

        case IR_SDIV:
        case IR_SREM:
        case IR_UDIV:
        case IR_UREM: {
            bool is_s = (ins->op == IR_SDIV || ins->op == IR_SREM);
            bool is_rem = (ins->op == IR_SREM || ins->op == IR_UREM);
            /* Power-of-2 strength reduction for signed sdiv/srem */
            if (is_s && opt_level >= ZEUS_OPT_O1 && (ty == IR_I32 || ty == IR_I64) &&
                ins->b < fn->inst_count && fn->insts[ins->b].op == IR_CONST_I) {
                uint32_t bits = is64 ? 64u : 32u;
                uint64_t dv = is64 ? fn->insts[ins->b].imm_u64 : (uint32_t)fn->insts[ins->b].imm_u64;
                if (dv > 1u && (dv & (dv - 1u)) == 0u) {
                    uint32_t k = 0u;
                    while ((dv >> k) > 1u) { k++; }
                    if (k >= 1u && k <= bits - 2u) {
                        if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX)) { return false; }
                        if (is_rem && !x64_mov_rr(b, is64, X64_R11, X64_RAX)) { return false; }
                        if (!x64_mov_rr(b, is64, X64_R10, X64_RAX)) { return false; }
                        if (k == 1u) {
                            if (!x64_shift_imm(b, is64, 5u, X64_R10, (uint8_t)(bits - 1u)) ||
                                !x64_add_rr(b, is64, X64_RAX, X64_R10) ||
                                !x64_shift_imm(b, is64, 7u, X64_RAX, 1u)) {
                                return false;
                            }
                        } else {
                            if (!x64_shift_imm(b, is64, 7u, X64_R10, (uint8_t)(bits - 1u)) ||
                                !x64_shift_imm(b, is64, 5u, X64_R10, (uint8_t)(bits - k)) ||
                                !x64_add_rr(b, is64, X64_RAX, X64_R10) ||
                                !x64_shift_imm(b, is64, 7u, X64_RAX, (uint8_t)k)) {
                                return false;
                            }
                        }
                        if (is_rem) {
                            if (!x64_shift_imm(b, is64, 4u, X64_RAX, (uint8_t)k) ||
                                !x64_sub_rr(b, is64, X64_R11, X64_RAX) ||
                                !zeus_x64_store_val_gp(g, cur, X64_R11)) {
                                return false;
                            }
                        } else {
                            if (!zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
                        }
                        break;
                    }
                }
            }
            /* Hacker's Delight magic-multiplier strength reduction for udiv/urem by constant >= 3 */
            if (!is_s && opt_level >= ZEUS_OPT_O1 && (ty == IR_I32 || ty == IR_I64) &&
                ins->b < fn->inst_count && fn->insts[ins->b].op == IR_CONST_I) {
                uint32_t bits = is64 ? 64u : 32u;
                uint64_t d = is64 ? fn->insts[ins->b].imm_u64 : (uint32_t)fn->insts[ins->b].imm_u64;
                if (d >= 3u && (d & (d - 1u)) != 0u) {
                    uint64_t mask = is64 ? UINT64_MAX : (uint64_t)UINT32_MAX;
                    uint64_t two_w_1 = UINT64_C(1) << (bits - 1u);
                    uint64_t rem_2w = ((mask - d) + 1u) % d;
                    uint64_t nc = mask - rem_2w;
                    uint32_t p = bits - 1u;
                    uint64_t q1 = two_w_1 / nc;
                    uint64_t r1 = two_w_1 - q1 * nc;
                    uint64_t q2 = (two_w_1 - 1u) / d;
                    uint64_t r2 = (two_w_1 - 1u) - q2 * d;
                    bool add = false;
                    uint64_t delta = 0u;
                    do {
                        p++;
                        if (r1 >= nc - r1) {
                            q1 = ((q1 << 1) + 1u) & mask;
                            r1 = ((r1 << 1) - nc) & mask;
                        } else {
                            q1 = (q1 << 1) & mask;
                            r1 = (r1 << 1) & mask;
                        }
                        if (r2 + 1u >= d - r2) {
                            if (q2 >= two_w_1 - 1u) { add = true; }
                            q2 = ((q2 << 1) + 1u) & mask;
                            r2 = ((r2 << 1) + 1u - d) & mask;
                        } else {
                            if (q2 >= two_w_1) { add = true; }
                            q2 = (q2 << 1) & mask;
                            r2 = ((r2 << 1) + 1u) & mask;
                        }
                        delta = d - 1u - r2;
                    } while (p < 2u * bits && (q1 < delta || (q1 == delta && r1 == 0u)));
                    uint64_t magic = (q2 + 1u) & mask;
                    uint32_t sh = p - bits;

                    if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX)) { return false; }
                    bool need_lhs_copy = (add || is_rem);
                    if (need_lhs_copy && !x64_mov_rr(b, is64, X64_R11, X64_RAX)) { return false; }
                    if (!(is64 ? x64_mov_ri64(b, X64_R10, magic)
                               : x64_mov_ri32(b, X64_R10, (uint32_t)magic)) ||
                        !x64_mul_r(b, is64, X64_R10)) {
                        return false;
                    }
                    /* RDX = high half of (lhs * magic) */
                    if (add) {
                        if (!x64_mov_rr(b, is64, X64_R10, X64_R11) ||
                            !x64_sub_rr(b, is64, X64_R10, X64_RDX) ||
                            !x64_shift_imm(b, is64, 5u, X64_R10, 1u) ||
                            !x64_add_rr(b, is64, X64_RDX, X64_R10)) {
                            return false;
                        }
                        if (sh > 1u && !x64_shift_imm(b, is64, 5u, X64_RDX, (uint8_t)(sh - 1u))) {
                            return false;
                        }
                    } else if (sh > 0u) {
                        if (!x64_shift_imm(b, is64, 5u, X64_RDX, (uint8_t)sh)) { return false; }
                    }
                    if (is_rem) {
                        if (!(is64 ? x64_mov_ri64(b, X64_R10, d)
                                   : x64_mov_ri32(b, X64_R10, (uint32_t)d)) ||
                            !x64_imul_rr(b, is64, X64_RDX, X64_R10) ||
                            !x64_sub_rr(b, is64, X64_R11, X64_RDX) ||
                            !zeus_x64_store_val_gp(g, cur, X64_R11)) {
                            return false;
                        }
                    } else {
                        if (!zeus_x64_store_val_gp(g, cur, X64_RDX)) { return false; }
                    }
                    break;
                }
            }
            if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX) || !zeus_x64_load_val_gp(g, ins->b, X64_R10) ||
                !zeus_x64_emit_extend_narrow(b, ty, is_s, X64_RAX) ||
                !zeus_x64_emit_extend_narrow(b, ty, is_s, X64_R10)) {
                return false;
            }
            if (is_s) {
                if (!x64_cdq_cqo(b, is64) || !x64_idiv(b, is64, X64_R10)) { return false; }
            } else {
                if (!x64_mov_ri32(b, X64_RDX, 0u) || !x64_div(b, is64, X64_R10)) { return false; }
            }
            if (!zeus_x64_store_val_gp(g, cur, is_rem ? X64_RDX : X64_RAX)) { return false; }
            break;
        }

        case IR_SHL:
        case IR_LSHR:
        case IR_ASHR:
        case IR_ROTR: {
            uint32_t subop = (ins->op == IR_SHL) ? 4u
                           : (ins->op == IR_LSHR) ? 5u
                           : (ins->op == IR_ASHR) ? 7u : 1u;
            uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
            if (fn->insts[ins->b].op == IR_CONST_I) {
                uint8_t sh = (uint8_t)(fn->insts[ins->b].imm_u64 & (is64 ? 63u : 31u));
                if (!zeus_x64_load_val_gp(g, ins->a, dr)) { return false; }
                if (ins->op == IR_ASHR) {
                    if (!zeus_x64_emit_extend_narrow(b, ty, true, dr)) { return false; }
                } else if (ins->op == IR_LSHR) {
                    if (!zeus_x64_emit_extend_narrow(b, ty, false, dr)) { return false; }
                }
                if (!x64_shift_imm(b, is64, subop, dr, sh)) { return false; }
            } else {
                /* Load shift count into RCX BEFORE writing dr (in case ins->b died in dr!) */
                if (!zeus_x64_load_val_gp(g, ins->b, X64_RCX) ||
                    !zeus_x64_load_val_gp(g, ins->a, dr)) {
                    return false;
                }
                if (ins->op == IR_ASHR) {
                    if (!zeus_x64_emit_extend_narrow(b, ty, true, dr)) { return false; }
                } else if (ins->op == IR_LSHR) {
                    if (!zeus_x64_emit_extend_narrow(b, ty, false, dr)) { return false; }
                }
                if (!x64_shift_cl(b, is64, subop, dr)) { return false; }
            }
            if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            break;
        }

        case IR_NEG: {
            uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
            if (!zeus_x64_load_val_gp(g, ins->a, dr) || !x64_neg(b, is64, dr)) { return false; }
            if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            break;
        }

        case IR_NOT: {
            uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
            if (!zeus_x64_load_val_gp(g, ins->a, dr) || !x64_not(b, is64, dr)) { return false; }
            if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            break;
        }

        case IR_CLZ: {
            bool a64 = ir_type_is_64((ZeusIrType)fn->insts[ins->a].type);
            if ((obj->target_features & ZEUS_FEAT_LZCNT) != 0u) {
                uint32_t sr = X64_R10;
                uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_R10, &sr) ||
                    !x64_lzcnt(b, a64, dr, sr)) {
                    return false;
                }
                if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
                break;
            }
            if (!zeus_x64_load_val_gp(g, ins->a, X64_R10) ||
                !x64_bsr(b, a64, X64_RAX, X64_R10) ||
                !x64_mov_ri32(b, X64_R10, a64 ? 63u : 31u) ||
                !x64_xor_rr(b, false, X64_RAX, X64_R10) ||
                !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                return false;
            }
            break;
        }

        case IR_CTZ: {
            bool a64 = ir_type_is_64((ZeusIrType)fn->insts[ins->a].type);
            uint32_t sr = X64_R10;
            uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
            if (!zeus_x64_gp_src(g, ins->a, X64_R10, &sr) ||
                !x64_tzcnt(b, a64, dr, sr)) {
                return false;
            }
            if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            break;
        }

        case IR_POPCNT: {
            bool a64 = ir_type_is_64((ZeusIrType)fn->insts[ins->a].type);
            uint32_t sr = X64_R10;
            uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
            if (!zeus_x64_gp_src(g, ins->a, X64_R10, &sr) ||
                !x64_popcnt(b, a64, dr, sr)) {
                return false;
            }
            if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            break;
        }

        case IR_BSWAP: {
            if (ty == IR_I16) {
                if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX) ||
                    !x64_mov_rr(b, false, X64_R10, X64_RAX) ||
                    !x64_shift_imm(b, false, 4u, X64_RAX, 8u) ||
                    !x64_shift_imm(b, false, 5u, X64_R10, 8u) ||
                    !x64_and_ri32(b, false, X64_R10, 0xff) ||
                    !x64_or_rr(b, false, X64_RAX, X64_R10) ||
                    !x64_movzx_rr(b, 2u, X64_RAX, X64_RAX) ||
                    !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                    return false;
                }
            } else {
                uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
                if (!zeus_x64_load_val_gp(g, ins->a, dr) || !x64_bswap(b, ty == IR_I64, dr)) {
                    return false;
                }
                if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            }
            break;
        }

        default: break;
    }
    return true;
}

bool zeus_x64_emit_inst_cmp_conv(X64FnGen *g, uint32_t cur) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    ZeusBuf *b = &obj->text;
    const ZeusIrInst *ins = &fn->insts[cur];
    ZeusIrType ty = (ZeusIrType)ins->type;
    bool is64 = ir_type_is_64(ty);
    switch ((ZeusIrOp)ins->op) {
        case IR_ICMP: {
            if (ins->next_inst != ZEUS_IR_NONE &&
                fn->insts[ins->next_inst].op == IR_BR &&
                fn->insts[ins->next_inst].a == cur &&
                zeus_x64_is_fused_cmp(g, cur, ins->next_inst)) {
                break;
            }
            ZeusIrType oty = (ZeusIrType)fn->insts[ins->a].type;
            bool o64 = ir_type_is_64(oty);
            bool is_s = (ins->cmp == IR_CMP_SLT || ins->cmp == IR_CMP_SLE ||
                         ins->cmp == IR_CMP_SGT || ins->cmp == IR_CMP_SGE);
            uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
            int32_t imm = 0;
            uint32_t zvis[6];
            bool narrow_z = (oty == IR_I8 || oty == IR_I16) && !is_s &&
                            zeus_x64_val_already_zext64(fn, ins->a, oty, zvis, 0u);
            if (oty != IR_I8 && oty != IR_I16 && zeus_x64_is_imm32_val(fn, ins->b, o64, &imm)) {
                uint32_t ar = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &ar) ||
                    !((imm == 0) ? x64_test_rr(b, o64, ar, ar)
                                 : x64_cmp_ri32(b, o64, ar, imm)) ||
                    !x64_setcc(b, map_icmp_cc((ZeusIrCmp)ins->cmp), dr) ||
                    !x64_movzx_rr(b, 1u, dr, dr)) {
                    return false;
                }
            } else if (narrow_z && zeus_x64_is_imm32_val(fn, ins->b, false, &imm)) {
                uint32_t mask = (oty == IR_I8) ? 0xffu : 0xffffu;
                int32_t uimm = (int32_t)((uint32_t)imm & mask);
                uint32_t ar = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &ar) ||
                    !((uimm == 0) ? x64_test_rr(b, false, ar, ar)
                                  : x64_cmp_ri32(b, false, ar, uimm)) ||
                    !x64_setcc(b, map_icmp_cc((ZeusIrCmp)ins->cmp), dr) ||
                    !x64_movzx_rr(b, 1u, dr, dr)) {
                    return false;
                }
            } else if (o64 && zeus_x64_is_spilled_gp(g, ins->b)) {
                uint32_t ar = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &ar) ||
                    !x64_cmp_rm(b, o64, ar, X64_RBP, -g->val_off[ins->b]) ||
                    !x64_setcc(b, map_icmp_cc((ZeusIrCmp)ins->cmp), dr) ||
                    !x64_movzx_rr(b, 1u, dr, dr)) {
                    return false;
                }
            } else if (o64 && zeus_x64_is_spilled_gp(g, ins->a) &&
                       eff_val_reg(g, ins->b) >= 0) {
                uint32_t br = (uint32_t)eff_val_reg(g, ins->b);
                if (!x64_cmp_rm(b, o64, br, X64_RBP, -g->val_off[ins->a]) ||
                    !x64_setcc(b, map_icmp_cc(swap_icmp_op((ZeusIrCmp)ins->cmp)), dr) ||
                    !x64_movzx_rr(b, 1u, dr, dr)) {
                    return false;
                }
            } else if (oty != IR_I8 && oty != IR_I16) {
                uint32_t ar = X64_RAX, br = X64_R10;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &ar) ||
                    !zeus_x64_gp_src(g, ins->b, X64_R10, &br) ||
                    !x64_cmp_rr(b, o64, ar, br) ||
                    !x64_setcc(b, map_icmp_cc((ZeusIrCmp)ins->cmp), dr) ||
                    !x64_movzx_rr(b, 1u, dr, dr)) {
                    return false;
                }
            } else if (narrow_z && zeus_x64_val_already_zext64(fn, ins->b, oty, zvis, 0u)) {
                uint32_t ar = X64_RAX, br = X64_R10;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &ar) ||
                    !zeus_x64_gp_src(g, ins->b, X64_R10, &br) ||
                    !x64_cmp_rr(b, false, ar, br) ||
                    !x64_setcc(b, map_icmp_cc((ZeusIrCmp)ins->cmp), dr) ||
                    !x64_movzx_rr(b, 1u, dr, dr)) {
                    return false;
                }
            } else {
                if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX) || !zeus_x64_load_val_gp(g, ins->b, X64_R10) ||
                    !zeus_x64_emit_extend_narrow(b, oty, is_s, X64_RAX) ||
                    !zeus_x64_emit_extend_narrow(b, oty, is_s, X64_R10) ||
                    !x64_cmp_rr(b, o64, X64_RAX, X64_R10) ||
                    !x64_setcc(b, map_icmp_cc((ZeusIrCmp)ins->cmp), dr) ||
                    !x64_movzx_rr(b, 1u, dr, dr)) {
                    return false;
                }
            }
            if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            break;
        }

        case IR_SEXT: {
            uint32_t sb = ir_type_bytes((ZeusIrType)fn->insts[ins->a].type);
            uint32_t sr = X64_RAX;
            uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
            if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &sr) ||
                !x64_movsx_rr(b, is64, sb, dr, sr)) {
                return false;
            }
            if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            break;
        }

        case IR_ZEXT: {
            ZeusIrType sty = (ZeusIrType)fn->insts[ins->a].type;
            uint32_t vis[6];
            bool already_z = (sty == IR_I8 || sty == IR_I16 || sty == IR_I32) &&
                             zeus_x64_val_already_zext64(fn, ins->a, sty, vis, 0u);
            int8_t eff_a = eff_val_reg(g, ins->a);
            if (already_z &&
                ((g->val_reg[cur] >= 0 && g->val_reg[cur] == eff_a) ||
                 (g->val_reg[cur] < 0 && eff_a < 0 &&
                  g->val_off[cur] > 0 && g->val_off[cur] == g->val_off[ins->a]))) {
                break;
            }
            uint32_t sb = ir_type_bytes(sty);
            uint32_t sr = X64_RAX;
            uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
            if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &sr)) { return false; }
            if (already_z) {
                if (dr != sr && !x64_mov_rr(b, true, dr, sr)) { return false; }
            } else if (!x64_movzx_rr(b, sb, dr, sr)) {
                return false;
            }
            if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            break;
        }

        case IR_TRUNC: {
            uint32_t db = ir_type_bytes(ty);
            uint32_t sr = X64_RAX;
            uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
            if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &sr) ||
                !x64_movzx_rr(b, db, dr, sr)) {
                return false;
            }
            if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            break;
        }

        default: break;
    }
    return true;
}

bool zeus_x64_emit_inst_atomic_sel(X64FnGen *g, uint32_t cur) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    ZeusBuf *b = &obj->text;
    const ZeusIrInst *ins = &fn->insts[cur];
    switch ((ZeusIrOp)ins->op) {
        case IR_CAS: {
            uint32_t bytes = ir_type_bytes((ZeusIrType)ins->type);
            if (!zeus_x64_load_val_gp(g, ins->a, X64_R10) ||
                !zeus_x64_load_val_gp(g, ins->c, X64_R11) ||
                !zeus_x64_load_val_gp(g, ins->b, X64_RAX) ||
                !x64_lock_cmpxchg(b, bytes, X64_R10, X64_R11)) {
                return false;
            }
            if (bytes == 1u || bytes == 2u) {
                if (!x64_movzx_rr(b, bytes, X64_RAX, X64_RAX)) { return false; }
            }
            if (!zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
            break;
        }

        case IR_ATOMIC_LOAD: {
            uint32_t bytes = ir_type_bytes((ZeusIrType)ins->type);
            if (!zeus_x64_load_val_gp(g, ins->a, X64_R10) ||
                !x64_load_mem(b, bytes, false, X64_RAX, X64_R10, 0) ||
                !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                return false;
            }
            break;
        }

        case IR_ATOMIC_STORE: {
            uint32_t bytes = ir_type_bytes((ZeusIrType)fn->insts[ins->b].type);
            if (!zeus_x64_load_val_gp(g, ins->a, X64_R10) ||
                !zeus_x64_load_val_gp(g, ins->b, X64_RAX)) {
                return false;
            }
            if (ins->cmp >= IR_MO_SEQ_CST) {
                if (!x64_xchg_mem(b, bytes, X64_R10, X64_RAX)) { return false; }
            } else {
                if (!x64_store_mem(b, bytes, X64_RAX, X64_R10, 0)) { return false; }
            }
            break;
        }

        case IR_ATOMIC_RMW: {
            uint32_t bytes = ir_type_bytes((ZeusIrType)ins->type);
            bool r64 = (bytes == 8u);
            if (!zeus_x64_load_val_gp(g, ins->a, X64_R10)) { return false; }
            if (ins->cmp == IR_RMW_XCHG) {
                if (!zeus_x64_load_val_gp(g, ins->b, X64_RAX) ||
                    !x64_xchg_mem(b, bytes, X64_R10, X64_RAX)) {
                    return false;
                }
            } else if (ins->cmp == IR_RMW_ADD || ins->cmp == IR_RMW_SUB) {
                if (!zeus_x64_load_val_gp(g, ins->b, X64_RAX)) { return false; }
                if (ins->cmp == IR_RMW_SUB && !x64_neg(b, r64, X64_RAX)) { return false; }
                if (!x64_lock_xadd(b, bytes, X64_R10, X64_RAX)) { return false; }
            } else {
                /* Commutative AND / OR / XOR via LOCK CMPXCHG retry loop */
                if (!x64_load_mem(b, bytes, false, X64_RAX, X64_R10, 0)) { return false; }
                size_t loop_pos = b->len;
                if (!zeus_x64_load_val_gp(g, ins->b, X64_R11)) { return false; }
                bool alu_ok = false;
                if (ins->cmp == IR_RMW_AND) { alu_ok = x64_and_rr(b, r64, X64_R11, X64_RAX); }
                else if (ins->cmp == IR_RMW_OR) { alu_ok = x64_or_rr(b, r64, X64_R11, X64_RAX); }
                else { alu_ok = x64_xor_rr(b, r64, X64_R11, X64_RAX); }
                if (!alu_ok || !x64_lock_cmpxchg(b, bytes, X64_R10, X64_R11)) { return false; }
                size_t j_off = 0u;
                if (!x64_jcc_rel32(b, X64_CC_NE, 0, &j_off)) { return false; }
                int32_t rel = (int32_t)((int64_t)loop_pos - (int64_t)(j_off + 4u));
                zeus_write_le32(b->data + j_off, (uint32_t)rel);
            }
            if (bytes == 1u || bytes == 2u) {
                if (!x64_movzx_rr(b, bytes, X64_RAX, X64_RAX)) { return false; }
            }
            if (!zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
            break;
        }

        case IR_ATOMIC_LOAD16: {
            /* Atomic 16-byte load via LOCK CMPXCHG16B [r10] with RDX:RAX == RCX:RBX == 0 */
            if (!zeus_x64_load_val_gp(g, ins->b, X64_R10) ||
                !zeus_x64_load_val_gp(g, ins->a, X64_R11) ||
                !x64_push(b, X64_RBX) || !x64_push(b, X64_RCX) || !x64_push(b, X64_RDX) ||
                !x64_xor_rr(b, false, X64_RAX, X64_RAX) ||
                !x64_xor_rr(b, false, X64_RDX, X64_RDX) ||
                !x64_xor_rr(b, false, X64_RBX, X64_RBX) ||
                !x64_xor_rr(b, false, X64_RCX, X64_RCX) ||
                !x64_lock_cmpxchg16b(b, X64_R10) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_R11, 0) ||
                !x64_store_mem(b, 8u, X64_RDX, X64_R11, 8) ||
                !x64_pop(b, X64_RDX) || !x64_pop(b, X64_RCX) || !x64_pop(b, X64_RBX)) {
                return false;
            }
            break;
        }

        case IR_ATOMIC_STORE16: {
            /* Atomic 16-byte store via LOCK CMPXCHG16B retry loop */
            if (!zeus_x64_load_val_gp(g, ins->a, X64_R10) ||
                !zeus_x64_load_val_gp(g, ins->b, X64_R11) ||
                !x64_push(b, X64_RBX) || !x64_push(b, X64_RCX) || !x64_push(b, X64_RDX) ||
                !x64_load_mem(b, 8u, false, X64_RBX, X64_R11, 0) ||
                !x64_load_mem(b, 8u, false, X64_RCX, X64_R11, 8) ||
                !x64_load_mem(b, 8u, false, X64_RAX, X64_R10, 0) ||
                !x64_load_mem(b, 8u, false, X64_RDX, X64_R10, 8)) {
                return false;
            }
            size_t loop_pos = b->len;
            size_t j_off = 0u;
            if (!x64_lock_cmpxchg16b(b, X64_R10) ||
                !x64_jcc_rel32(b, X64_CC_NE, 0, &j_off)) {
                return false;
            }
            zeus_write_le32(b->data + j_off,
                           (uint32_t)(int32_t)((int64_t)loop_pos - (int64_t)(j_off + 4u)));
            if (!x64_pop(b, X64_RDX) || !x64_pop(b, X64_RCX) || !x64_pop(b, X64_RBX)) {
                return false;
            }
            break;
        }

        case IR_ATOMIC_CAS16: {
            /* Atomic 16-byte CAS via LOCK CMPXCHG16B [r10] */
            if (!zeus_x64_load_val_gp(g, ins->a, X64_R10) ||
                !zeus_x64_load_val_gp(g, ins->b, X64_R11) ||
                !zeus_x64_load_val_gp(g, ins->c, X64_RAX) ||
                !x64_push(b, X64_RBX) || !x64_push(b, X64_RCX) || !x64_push(b, X64_RDX) ||
                !x64_load_mem(b, 8u, false, X64_RBX, X64_RAX, 0) ||
                !x64_load_mem(b, 8u, false, X64_RCX, X64_RAX, 8) ||
                !x64_load_mem(b, 8u, false, X64_RAX, X64_R11, 0) ||
                !x64_load_mem(b, 8u, false, X64_RDX, X64_R11, 8) ||
                !x64_lock_cmpxchg16b(b, X64_R10)) {
                return false;
            }
            size_t j_ok = 0u, j_done = 0u;
            if (!x64_jcc_rel32(b, X64_CC_E, 0, &j_ok) ||
                !x64_store_mem(b, 8u, X64_RAX, X64_R11, 0) ||
                !x64_store_mem(b, 8u, X64_RDX, X64_R11, 8) ||
                !x64_xor_rr(b, false, X64_RAX, X64_RAX) ||
                !x64_jmp_rel32(b, 0, &j_done)) {
                return false;
            }
            size_t ok_lbl = b->len;
            zeus_write_le32(b->data + j_ok, (uint32_t)(int32_t)(ok_lbl - (j_ok + 4u)));
            if (!x64_mov_ri32(b, X64_RAX, 1)) { return false; }
            size_t done_lbl = b->len;
            zeus_write_le32(b->data + j_done, (uint32_t)(int32_t)(done_lbl - (j_done + 4u)));
            if (!x64_pop(b, X64_RDX) || !x64_pop(b, X64_RCX) || !x64_pop(b, X64_RBX) ||
                !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                return false;
            }
            break;
        }

        case IR_FENCE: {
            if (ins->imm_u64 == 2u) {
                if (!x64_pause(b)) { return false; }
            } else if (ins->imm_u64 == 0u && ins->cmp >= IR_MO_SEQ_CST) {
                if (!x64_mfence(b)) { return false; }
            }
            break;
        }

        case IR_CPUID: {
            if (!x64_push(b, X64_RBX) || !x64_push(b, X64_RCX) || !x64_push(b, X64_RDX) ||
                !zeus_x64_load_val_gp(g, ins->a, X64_R11) ||
                !zeus_x64_load_val_gp(g, ins->c, X64_R10) ||
                !zeus_x64_load_val_gp(g, ins->b, X64_RAX) ||
                !x64_mov_rr(b, false, X64_RCX, X64_R10) ||
                !x64_cpuid(b) ||
                !x64_store_mem(b, 4u, X64_RAX, X64_R11, 0) ||
                !x64_store_mem(b, 4u, X64_RBX, X64_R11, 4) ||
                !x64_store_mem(b, 4u, X64_RCX, X64_R11, 8) ||
                !x64_store_mem(b, 4u, X64_RDX, X64_R11, 12) ||
                !x64_pop(b, X64_RDX) || !x64_pop(b, X64_RCX) || !x64_pop(b, X64_RBX)) {
                return false;
            }
            break;
        }

        case IR_GS_LOAD: {
            uint32_t nb = zeus_ir_type_bits((ZeusIrType)ins->type, g->target) / 8u;
            if (nb == 0u) { nb = 1u; }
            if (!zeus_x64_load_val_gp(g, ins->a, X64_R10)) { return false; }
            if (fn->insts[ins->a].type != IR_I64) {
                /* Zero-extend 32-bit offset in R10D -> R10 before addressing gs:[r10] */
                if (!x64_mov_rr(b, false, X64_R10, X64_R10)) { return false; }
            }
            if (!x64_load_gs_mem(b, nb, X64_RAX, X64_R10) ||
                !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                return false;
            }
            break;
        }

        case IR_DYN_ALLOCA: {
            if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX) ||
                !x64_add_ri32(b, true, X64_RAX, 15) ||
                !x64_and_ri32(b, true, X64_RAX, -16)) {
                return false;
            }
            if (g->target->needs_chkstk) {
                /* Win64: probe every 4 KiB page down to new RSP so guard page is never skipped */
                size_t loop_pos = b->len;
                size_t j_done = 0u;
                size_t j_back = 0u;
                if (!x64_cmp_ri32(b, true, X64_RAX, 4096) ||
                    !x64_jcc_rel32(b, X64_CC_B, 0, &j_done) ||
                    !x64_sub_ri32(b, true, X64_RSP, 4096) ||
                    !x64_load_mem(b, 8u, false, X64_R10, X64_RSP, 0) ||
                    !x64_sub_ri32(b, true, X64_RAX, 4096) ||
                    !x64_jmp_rel32(b, 0, &j_back)) {
                    return false;
                }
                int32_t back_rel = (int32_t)((int64_t)loop_pos - (int64_t)(j_back + 4u));
                zeus_write_le32(b->data + j_back, (uint32_t)back_rel);
                size_t done_pos = b->len;
                zeus_write_le32(b->data + j_done, (uint32_t)(int32_t)(done_pos - (j_done + 4u)));
                if (!x64_sub_rr(b, true, X64_RSP, X64_RAX) ||
                    !x64_load_mem(b, 8u, false, X64_R10, X64_RSP, 0)) {
                    return false;
                }
            } else {
                if (!x64_sub_rr(b, true, X64_RSP, X64_RAX)) { return false; }
            }
            if (!x64_mov_rr(b, true, X64_RAX, X64_RSP)) { return false; }
            if (g->out_arg_size > 0u &&
                !x64_add_ri32(b, true, X64_RAX, (int32_t)g->out_arg_size)) {
                return false;
            }
            if (!zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
            break;
        }

        case IR_SELECT: {
            if (g->skip_inst[cur] == 7u) {
                /* Fused IR_AND(x, mask32) + IR_SELECT -> TEST imm32 + [MOV] + CMOVcc! */
                const ZeusIrInst *ai = &fn->insts[ins->a];
                uint32_t v_id = (ai->b < fn->inst_count && fn->insts[ai->b].op == IR_CONST_I)
                                    ? ai->a : ai->b;
                uint32_t c_id = (v_id == ai->a) ? ai->b : ai->a;
                uint32_t mask32 = (uint32_t)fn->insts[c_id].imm_u64;
                uint32_t tr_test = X64_R11;
                if (!zeus_x64_gp_src(g, v_id, X64_R11, &tr_test)) { return false; }
                int8_t eff_sb = eff_val_reg(g, ins->b);
                int8_t eff_sc = eff_val_reg(g, ins->c);
                if (g->val_reg[cur] >= 0 && eff_sc == g->val_reg[cur]) {
                    uint32_t dr = (uint32_t)g->val_reg[cur];
                    uint32_t tr_b = X64_RAX;
                    if (!zeus_x64_gp_src(g, ins->b, X64_RAX, &tr_b) ||
                        !x64_test_ri32(b, false, tr_test, mask32) ||
                        !x64_cmovcc(b, true, X64_CC_NE, dr, tr_b)) {
                        return false;
                    }
                    break;
                }
                uint32_t fr = X64_R10;
                if (!zeus_x64_gp_src(g, ins->c, X64_R10, &fr)) { return false; }
                if (g->val_reg[cur] >= 0 && (uint32_t)g->val_reg[cur] != fr && eff_sb >= 0) {
                    /* Emit TEST before MOV (MOV preserves EFLAGS) so dr == tr_test works directly! */
                    uint32_t dr = (uint32_t)g->val_reg[cur];
                    if (!x64_test_ri32(b, false, tr_test, mask32) ||
                        (dr != (uint32_t)eff_sb && !x64_mov_rr(b, true, dr, (uint32_t)eff_sb)) ||
                        !x64_cmovcc(b, true, X64_CC_E, dr, fr)) {
                        return false;
                    }
                    break;
                }
                uint32_t dr = (g->val_reg[cur] >= 0 && (uint32_t)g->val_reg[cur] != fr &&
                               (uint32_t)g->val_reg[cur] != tr_test)
                                  ? (uint32_t)g->val_reg[cur]
                                  : X64_RAX;
                if (!zeus_x64_load_val_gp(g, ins->b, dr) ||
                    !x64_test_ri32(b, false, tr_test, mask32) ||
                    !x64_cmovcc(b, true, X64_CC_E, dr, fr)) {
                    return false;
                }
                if (g->val_reg[cur] < 0 || (uint32_t)g->val_reg[cur] != dr) {
                    if (!zeus_x64_store_val_gp(g, cur, dr)) { return false; }
                }
                break;
            }
            if (g->skip_inst[cur] == 6u) {
                /* Adjacent IR_SELECT reusing EFLAGS from fused ICMP + CMOVcc! */
                const ZeusIrInst *ci = &fn->insts[ins->a];
                uint32_t dr = (uint32_t)g->val_reg[cur];
                uint32_t tr = (uint32_t)eff_val_reg(g, ins->b);
                uint32_t fr = (uint32_t)eff_val_reg(g, ins->c);
                X64Cond cc = map_icmp_cc((ZeusIrCmp)ci->cmp);
                if (dr == fr) {
                    if (!x64_cmovcc(b, true, cc, dr, tr)) { return false; }
                } else if (dr == tr) {
                    if (!x64_cmovcc(b, true, invert_cc(cc), dr, fr)) { return false; }
                } else {
                    if (!x64_mov_rr(b, true, dr, tr) ||
                        !x64_cmovcc(b, true, invert_cc(cc), dr, fr)) {
                        return false;
                    }
                }
                break;
            }
            if (g->skip_inst[cur] == 2u) {
                /* Fused IR_ICMP + IR_SELECT -> CMP/TEST, [MOV], CMOVcc into dr! */
                const ZeusIrInst *ci = &fn->insts[ins->a];
                bool o64 = ir_type_is_64((ZeusIrType)fn->insts[ci->a].type);
                X64Cond cc = map_icmp_cc((ZeusIrCmp)ci->cmp);
                bool fused_and = (ci->a < fn->inst_count && g->skip_inst[ci->a] == 1u &&
                                  fn->insts[ci->a].op == IR_AND);
                int8_t eff_b = eff_val_reg(g, ins->b);
                int8_t eff_c = eff_val_reg(g, ins->c);
                int8_t eff_ca = eff_val_reg(g, ci->a);
                int8_t eff_cb = eff_val_reg(g, ci->b);
                /* Fast path A: dst already holds false-value `c` -> CMP/TEST + single CMOVcc! */
                bool inplace_false = (g->val_reg[cur] >= 0 && eff_c == g->val_reg[cur]);
                /* Fast path B: dst in reg != fr, tr in reg -> emit CMP/TEST BEFORE MOV (MOV preserves EFLAGS!) */
                bool cmp_before_mov = (!inplace_false && g->val_reg[cur] >= 0 && eff_b >= 0 &&
                                       (eff_c < 0 || g->val_reg[cur] != eff_c));
                uint32_t tr_in = X64_RAX;
                uint32_t fr = X64_R10;
                uint32_t dr = X64_RAX;
                if (inplace_false) {
                    dr = (uint32_t)g->val_reg[cur];
                    if (!zeus_x64_gp_src(g, ins->b, X64_RAX, &tr_in)) { return false; }
                } else if (cmp_before_mov) {
                    dr = (uint32_t)g->val_reg[cur];
                    if (!zeus_x64_gp_src(g, ins->c, X64_R10, &fr)) { return false; }
                    if (fr == dr) {
                        cmp_before_mov = false;
                        dr = X64_RAX;
                        if (!zeus_x64_load_val_gp(g, ins->b, dr)) { return false; }
                    }
                } else {
                    if (!zeus_x64_gp_src(g, ins->c, X64_R10, &fr)) { return false; }
                    if (g->val_reg[cur] >= 0) {
                        uint32_t cand = (uint32_t)g->val_reg[cur];
                        if (cand != fr &&
                            (eff_ca < 0 || cand != (uint32_t)eff_ca) &&
                            (eff_cb < 0 || cand != (uint32_t)eff_cb)) {
                            dr = cand;
                        }
                    }
                    if (!zeus_x64_load_val_gp(g, ins->b, dr)) { return false; }
                }
                int32_t imm = 0;
                if (fused_and) {
                    const ZeusIrInst *ai = &fn->insts[ci->a];
                    uint32_t v_id = (ai->b < fn->inst_count && fn->insts[ai->b].op == IR_CONST_I)
                                        ? ai->a : ai->b;
                    uint32_t c_id = (v_id == ai->a) ? ai->b : ai->a;
                    uint32_t mask32 = (uint32_t)fn->insts[c_id].imm_u64;
                    uint32_t vr = X64_R11;
                    if (!zeus_x64_gp_src(g, v_id, X64_R11, &vr) ||
                        !x64_test_ri32(b, false, vr, mask32)) {
                        return false;
                    }
                } else if (zeus_x64_is_imm32_val(fn, ci->b, o64, &imm)) {
                    uint32_t ar = X64_R11;
                    if (!zeus_x64_gp_src(g, ci->a, X64_R11, &ar)) { return false; }
                    if (imm == 0) {
                        if (!x64_test_rr(b, o64, ar, ar)) { return false; }
                    } else {
                        if (!x64_cmp_ri32(b, o64, ar, imm)) { return false; }
                    }
                } else {
                    uint32_t ar = X64_R11, br = X64_R11;
                    if (eff_ca >= 0) {
                        ar = (uint32_t)eff_ca;
                        if (!zeus_x64_gp_src(g, ci->b, X64_R11, &br)) { return false; }
                    } else {
                        br = (uint32_t)eff_cb;
                        if (!zeus_x64_gp_src(g, ci->a, X64_R11, &ar)) { return false; }
                    }
                    if (!x64_cmp_rr(b, o64, ar, br)) { return false; }
                }
                if (inplace_false) {
                    if (!x64_cmovcc(b, true, cc, dr, tr_in)) { return false; }
                } else if (cmp_before_mov) {
                    if ((uint32_t)eff_b != dr && !x64_mov_rr(b, true, dr, (uint32_t)eff_b)) {
                        return false;
                    }
                    if (!x64_cmovcc(b, true, invert_cc(cc), dr, fr)) { return false; }
                } else {
                    if (!x64_cmovcc(b, true, invert_cc(cc), dr, fr)) { return false; }
                    if (g->val_reg[cur] < 0 || (uint32_t)g->val_reg[cur] != dr) {
                        if (!zeus_x64_store_val_gp(g, cur, dr)) { return false; }
                    }
                }
                break;
            }
            bool c64 = ir_type_is_64((ZeusIrType)fn->insts[ins->a].type);
            uint32_t cr = X64_R11;
            uint32_t fr = X64_R10;
            if (!zeus_x64_gp_src(g, ins->a, X64_R11, &cr)) { return false; }
            int8_t eff_sc = eff_val_reg(g, ins->c);
            bool reuse_flags = (ins->prev_inst != ZEUS_IR_NONE &&
                                fn->insts[ins->prev_inst].op == IR_SELECT &&
                                g->skip_inst[ins->prev_inst] == 0u &&
                                fn->insts[ins->prev_inst].a == ins->a &&
                                eff_val_reg(g, ins->a) >= 0 &&
                                eff_val_reg(g, ins->b) >= 0 &&
                                eff_sc >= 0);
            /* Fast in-place path: dst already holds false-value `c` -> single cmovne! */
            if (g->val_reg[cur] >= 0 && eff_sc == g->val_reg[cur] &&
                (uint32_t)g->val_reg[cur] != cr) {
                uint32_t dr = (uint32_t)g->val_reg[cur];
                uint32_t tr = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->b, X64_RAX, &tr)) { return false; }
                if (!reuse_flags && !x64_test_rr(b, c64, cr, cr)) { return false; }
                if (!x64_cmovcc(b, true, X64_CC_NE, dr, tr)) { return false; }
                break;
            }
            if (!zeus_x64_gp_src(g, ins->c, X64_R10, &fr)) { return false; }
            int8_t eff_sb = eff_val_reg(g, ins->b);
            if (!reuse_flags && g->val_reg[cur] >= 0 &&
                (uint32_t)g->val_reg[cur] != fr && eff_sb >= 0) {
                /* Emit TEST before MOV (MOV preserves EFLAGS) so dr == cr directly! */
                uint32_t dr = (uint32_t)g->val_reg[cur];
                if (!x64_test_rr(b, c64, cr, cr) ||
                    (dr != (uint32_t)eff_sb && !x64_mov_rr(b, true, dr, (uint32_t)eff_sb)) ||
                    !x64_cmovcc(b, true, X64_CC_E, dr, fr)) {
                    return false;
                }
                break;
            }
            uint32_t dr = (g->val_reg[cur] >= 0 && (uint32_t)g->val_reg[cur] != fr &&
                           (uint32_t)g->val_reg[cur] != cr)
                              ? (uint32_t)g->val_reg[cur]
                              : X64_RAX;
            if (!zeus_x64_load_val_gp(g, ins->b, dr) ||
                (!reuse_flags && !x64_test_rr(b, c64, cr, cr)) ||
                !x64_cmovcc(b, true, X64_CC_E, dr, fr)) {
                return false;
            }
            if (g->val_reg[cur] < 0 || (uint32_t)g->val_reg[cur] != dr) {
                if (!zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            }
            break;
        }

        default: break;
    }
    return true;
}
