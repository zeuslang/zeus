#include "backend/x86_64/x86_64_internal.h"

bool zeus_x64_emit_inst_simd(X64FnGen *g, uint32_t cur) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    ZeusBuf *b = &obj->text;
    const ZeusIrInst *ins = &fn->insts[cur];
    ZeusIrType ty = (ZeusIrType)ins->type;
    switch ((ZeusIrOp)ins->op) {
        case IR_VSPLAT: {
            uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            if (zeus_ir_type_is_vec256(ty)) {
                if (ty == IR_V8F32) {
                    if (!zeus_x64_load_val_fp(g, ins->a, false, xd) ||
                        !x64_vbroadcastss(b, true, xd, xd) ||
                        !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
                } else if (ty == IR_V4F64) {
                    if (!zeus_x64_load_val_fp(g, ins->a, true, xd) ||
                        !x64_vbroadcastsd(b, xd, xd) ||
                        !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
                } else {
                    uint32_t sr = X64_RAX;
                    bool is64 = (ty == IR_V4I64);
                    if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &sr) ||
                        !x64_vmov_gp_to_xmm(b, is64, xd, sr)) { return false; }
                    bool bok = (ty == IR_V8I32)  ? x64_vpbroadcastd(b, true, xd, xd)
                             : (ty == IR_V4I64)  ? x64_vpbroadcastq(b, true, xd, xd)
                             : (ty == IR_V16I16) ? x64_vpbroadcastw(b, true, xd, xd)
                                                 : x64_vpbroadcastb(b, true, xd, xd);
                    if (!bok || !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
                }
                break;
            }
            if (ty == IR_V4F32) {
                if (!zeus_x64_load_val_fp(g, ins->a, false, xd) ||
                    !x64_pshufd(b, xd, xd, 0x00u) ||
                    !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            } else if (ty == IR_V2F64) {
                if (!zeus_x64_load_val_fp(g, ins->a, true, xd) ||
                    !x64_punpcklqdq(b, xd, xd) ||
                    !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            } else if (ty == IR_V4I32) {
                uint32_t sr = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &sr) ||
                    !x64_mov_gp_to_xmm(b, false, xd, sr) ||
                    !x64_pshufd(b, xd, xd, 0x00u) ||
                    !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            } else if (ty == IR_V2I64) {
                uint32_t sr = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &sr) ||
                    !x64_mov_gp_to_xmm(b, true, xd, sr) ||
                    !x64_punpcklqdq(b, xd, xd) ||
                    !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            } else if (ty == IR_V8I16) {
                uint32_t sr = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &sr) ||
                    !x64_mov_gp_to_xmm(b, false, xd, sr) ||
                    !x64_punpcklwd(b, xd, xd) ||
                    !x64_pshufd(b, xd, xd, 0x00u) ||
                    !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            } else { /* IR_V16I8 */
                uint32_t sr = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &sr) ||
                    !x64_mov_gp_to_xmm(b, false, xd, sr) ||
                    !x64_punpcklbw(b, xd, xd) ||
                    !x64_punpcklwd(b, xd, xd) ||
                    !x64_pshufd(b, xd, xd, 0x00u) ||
                    !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            }
            break;
        }

        case IR_VLOAD: {
            uint32_t rp = X64_RAX;
            uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &rp)) { return false; }
            bool lok;
            if (zeus_ir_type_is_vec256(ty)) {
                lok = (ty == IR_V8F32) ? x64_vmovups_load(b, true, xd, rp, (int32_t)ins->imm_u64)
                    : (ty == IR_V4F64) ? x64_vmovupd_load(b, true, xd, rp, (int32_t)ins->imm_u64)
                                       : x64_vmovdqu_load(b, true, xd, rp, (int32_t)ins->imm_u64);
            } else {
                lok = (ty == IR_V4F32) ? x64_movups_load(b, xd, rp, (int32_t)ins->imm_u64)
                    : (ty == IR_V2F64) ? x64_movupd_load(b, xd, rp, (int32_t)ins->imm_u64)
                                       : x64_movdqu_load(b, xd, rp, (int32_t)ins->imm_u64);
            }
            if (!lok || !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            break;
        }

        case IR_VSTORE: {
            uint32_t rp = X64_RAX;
            uint32_t xs = X64_XMM0;
            ZeusIrType vty = (ins->b < fn->inst_count) ? (ZeusIrType)fn->insts[ins->b].type : IR_V4I32;
            if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &rp) ||
                !zeus_x64_vec_src(g, ins->b, X64_XMM0, &xs)) { return false; }
            bool sok;
            if (zeus_ir_type_is_vec256(vty)) {
                sok = (vty == IR_V8F32) ? x64_vmovups_store(b, true, xs, rp, (int32_t)ins->imm_u64)
                    : (vty == IR_V4F64) ? x64_vmovupd_store(b, true, xs, rp, (int32_t)ins->imm_u64)
                                        : x64_vmovdqu_store(b, true, xs, rp, (int32_t)ins->imm_u64);
            } else {
                sok = (vty == IR_V4F32) ? x64_movups_store(b, xs, rp, (int32_t)ins->imm_u64)
                    : (vty == IR_V2F64) ? x64_movupd_store(b, xs, rp, (int32_t)ins->imm_u64)
                                        : x64_movdqu_store(b, xs, rp, (int32_t)ins->imm_u64);
            }
            if (!sok) { return false; }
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
            if (ins->op == IR_VADD && g->skip_inst[cur] == 3u &&
                (ty == IR_V4F32 || ty == IR_V2F64 || ty == IR_V8F32 || ty == IR_V4F64)) {
                bool is256 = zeus_ir_type_is_vec256(ty);
                bool is_f64 = (ty == IR_V2F64 || ty == IR_V4F64);
                uint32_t prev = ins->prev_inst;
                const ZeusIrInst *mi = &fn->insts[prev];
                uint32_t acc_id = (ins->a == prev) ? ins->b : ins->a;
                uint32_t xa = X64_XMM0, xb = X64_XMM1;
                uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
                if (!zeus_x64_vec_src(g, mi->a, X64_XMM0, &xa) ||
                    !zeus_x64_vec_src(g, mi->b, X64_XMM1, &xb)) { return false; }
                if (xd == xa || xd == xb) {
                    /* Avoid clobbering xa/xb when loading acc into xd: use scratch or swap */
                    uint32_t xc = X64_XMM0;
                    if (g->val_xmm[acc_id] >= 0 && (uint32_t)g->val_xmm[acc_id] == xd) {
                        xc = xd;
                    } else {
                        if (xd == xa) {
                            bool mok = is256 ? x64_vmovdqa_rr(b, true, X64_XMM0, xa)
                                             : x64_movfp_rr(b, true, X64_XMM0, xa);
                            if (!mok) { return false; }
                            xa = X64_XMM0;
                        }
                        if (xd == xb) {
                            bool mok = is256 ? x64_vmovdqa_rr(b, true, X64_XMM1, xb)
                                             : x64_movfp_rr(b, true, X64_XMM1, xb);
                            if (!mok) { return false; }
                            xb = X64_XMM1;
                        }
                        if (!zeus_x64_load_val_vec(g, acc_id, xd)) { return false; }
                        xc = xd;
                    }
                    bool fok = is_f64 ? x64_vfmadd231pd(b, is256, xc, xa, xb)
                                      : x64_vfmadd231ps(b, is256, xc, xa, xb);
                    if (!fok || !zeus_x64_store_val_vec(g, cur, xc)) { return false; }
                } else {
                    if (!zeus_x64_load_val_vec(g, acc_id, xd)) { return false; }
                    bool fok = is_f64 ? x64_vfmadd231pd(b, is256, xd, xa, xb)
                                      : x64_vfmadd231ps(b, is256, xd, xa, xb);
                    if (!fok || !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
                }
                break;
            }
            if (zeus_ir_type_is_vec256(ty)) {
                /* 3-address non-destructive 256-bit AVX2 ALU: dst = op(src1, src2) */
                uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
                uint32_t xa = X64_XMM0, xb = X64_XMM1;
                if (!zeus_x64_vec_src(g, ins->a, X64_XMM0, &xa) ||
                    !zeus_x64_vec_src(g, ins->b, X64_XMM1, &xb)) { return false; }
                bool vok = false;
                if (ins->op == IR_VAND)       { vok = x64_vpand(b, true, xd, xa, xb); }
                else if (ins->op == IR_VOR)   { vok = x64_vpor(b, true, xd, xa, xb); }
                else if (ins->op == IR_VXOR)  { vok = x64_vpxor(b, true, xd, xa, xb); }
                else if (ins->op == IR_VSMIN) {
                    vok = (ty == IR_V32I8)  ? x64_vpminsb(b, true, xd, xa, xb)
                        : (ty == IR_V16I16) ? x64_vpminsw(b, true, xd, xa, xb)
                                            : x64_vpminsd(b, true, xd, xa, xb);
                } else if (ins->op == IR_VSMAX) {
                    vok = (ty == IR_V32I8)  ? x64_vpmaxsb(b, true, xd, xa, xb)
                        : (ty == IR_V16I16) ? x64_vpmaxsw(b, true, xd, xa, xb)
                                            : x64_vpmaxsd(b, true, xd, xa, xb);
                } else if (ins->op == IR_VUMIN) {
                    vok = (ty == IR_V32I8)  ? x64_vpminub(b, true, xd, xa, xb)
                        : (ty == IR_V16I16) ? x64_vpminuw(b, true, xd, xa, xb)
                                            : x64_vpminud(b, true, xd, xa, xb);
                } else if (ins->op == IR_VUMAX) {
                    vok = (ty == IR_V32I8)  ? x64_vpmaxub(b, true, xd, xa, xb)
                        : (ty == IR_V16I16) ? x64_vpmaxuw(b, true, xd, xa, xb)
                                            : x64_vpmaxud(b, true, xd, xa, xb);
                }
                else if (ty == IR_V8F32) {
                    vok = (ins->op == IR_VADD) ? x64_vaddps(b, true, xd, xa, xb)
                        : (ins->op == IR_VSUB) ? x64_vsubps(b, true, xd, xa, xb)
                        : (ins->op == IR_VMUL) ? x64_vmulps(b, true, xd, xa, xb)
                                               : x64_vdivps(b, true, xd, xa, xb);
                } else if (ty == IR_V4F64) {
                    vok = (ins->op == IR_VADD) ? x64_vaddpd(b, true, xd, xa, xb)
                        : (ins->op == IR_VSUB) ? x64_vsubpd(b, true, xd, xa, xb)
                        : (ins->op == IR_VMUL) ? x64_vmulpd(b, true, xd, xa, xb)
                                               : x64_vdivpd(b, true, xd, xa, xb);
                } else if (ty == IR_V32I8) {
                    vok = (ins->op == IR_VADD) ? x64_vpaddb(b, true, xd, xa, xb)
                                               : x64_vpsubb(b, true, xd, xa, xb);
                } else if (ty == IR_V16I16) {
                    vok = (ins->op == IR_VADD) ? x64_vpaddw(b, true, xd, xa, xb)
                        : (ins->op == IR_VSUB) ? x64_vpsubw(b, true, xd, xa, xb)
                                               : x64_vpmullw(b, true, xd, xa, xb);
                } else if (ty == IR_V4I64) {
                    vok = (ins->op == IR_VADD) ? x64_vpaddq(b, true, xd, xa, xb)
                                               : x64_vpsubq(b, true, xd, xa, xb);
                } else { /* IR_V8I32 */
                    vok = (ins->op == IR_VADD) ? x64_vpaddd(b, true, xd, xa, xb)
                        : (ins->op == IR_VSUB) ? x64_vpsubd(b, true, xd, xa, xb)
                                               : x64_vpmulld(b, true, xd, xa, xb);
                }
                if (!vok || !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
                break;
            }
            if (ins->op == IR_VMUL && ty == IR_V4I32) {
                uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
                uint32_t xa = X64_XMM0, xb = X64_XMM1;
                if (!zeus_x64_vec_src(g, ins->a, X64_XMM0, &xa) ||
                    !zeus_x64_vec_src(g, ins->b, X64_XMM1, &xb)) { return false; }
                if ((obj->target_features & ZEUS_FEAT_AVX2) != 0u) {
                    if (!x64_vpmulld(b, false, xd, xa, xb) ||
                        !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
                    break;
                }
                if ((obj->target_features & ZEUS_FEAT_NO_SSE41) == 0u) {
                    /* 1-instruction SSE4.1 pmulld (native on Rosetta 2, Prism x64, and all modern x86_64) */
                    uint32_t va = ins->a, vb = ins->b;
                    if (g->val_xmm[vb] == (int8_t)xd && g->val_xmm[va] != (int8_t)xd) {
                        uint32_t tmp = va; va = vb; vb = tmp;
                    }
                    uint32_t x2 = X64_XMM1;
                    if (!zeus_x64_vec_src(g, vb, X64_XMM1, &x2)) { return false; }
                    if (x2 == xd) {
                        if (!x64_movfp_rr(b, true, X64_XMM1, x2)) { return false; }
                        x2 = X64_XMM1;
                    }
                    if (!zeus_x64_load_val_vec(g, va, xd) ||
                        !x64_pmulld(b, xd, x2) ||
                        !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
                    break;
                }
                /* Baseline SSE2 4x32-bit multiply via pmuludq (works on every x86_64 CPU!) */
                if (xa == X64_XMM0 || xb == X64_XMM0 || xa == X64_XMM1 || xb == X64_XMM1) {
                    if (!zeus_x64_load_val_vec(g, ins->a, X64_XMM0) ||
                        !zeus_x64_load_val_vec(g, ins->b, X64_XMM1) ||
                        !x64_pmuludq(b, X64_XMM0, X64_XMM1) ||
                        !x64_pshufd(b, X64_XMM0, X64_XMM0, 0x08u)) { return false; }
                    if (!x64_mov_xmm_to_gp(b, true, X64_RAX, X64_XMM0) ||
                        !zeus_x64_load_val_vec(g, ins->a, X64_XMM0) ||
                        !zeus_x64_load_val_vec(g, ins->b, X64_XMM1) ||
                        !x64_pshufd(b, X64_XMM0, X64_XMM0, 0xf5u) ||
                        !x64_pshufd(b, X64_XMM1, X64_XMM1, 0xf5u) ||
                        !x64_pmuludq(b, X64_XMM0, X64_XMM1) ||
                        !x64_pshufd(b, X64_XMM0, X64_XMM0, 0x08u) ||
                        !x64_mov_gp_to_xmm(b, true, X64_XMM1, X64_RAX) ||
                        !x64_punpckldq(b, X64_XMM1, X64_XMM0) ||
                        !zeus_x64_store_val_vec(g, cur, X64_XMM1)) { return false; }
                } else {
                    /* Both operands in allocated XMM2..XMM15: pure register SSE2! */
                    if (!x64_pshufd(b, X64_XMM0, xa, 0xf5u) ||
                        !x64_pshufd(b, X64_XMM1, xb, 0xf5u) ||
                        !x64_pmuludq(b, X64_XMM0, X64_XMM1) ||
                        !x64_pshufd(b, X64_XMM1, X64_XMM0, 0x08u) ||
                        !x64_movfp_rr(b, true, X64_XMM0, xa) ||
                        !x64_pmuludq(b, X64_XMM0, xb) ||
                        !x64_pshufd(b, X64_XMM0, X64_XMM0, 0x08u) ||
                        !x64_punpckldq(b, X64_XMM0, X64_XMM1) ||
                        !zeus_x64_store_val_vec(g, cur, X64_XMM0)) { return false; }
                }
                break;
            }
            uint32_t xb = X64_XMM1;
            uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            uint32_t va = ins->a, vb = ins->b;
            bool is_vcomm = (ins->op != IR_VSUB && ins->op != IR_VFDIV);
            if (is_vcomm && g->val_xmm[vb] == (int8_t)xd && g->val_xmm[va] != (int8_t)xd) {
                uint32_t tmp = va; va = vb; vb = tmp;
            }
            if (!zeus_x64_vec_src(g, vb, X64_XMM1, &xb)) { return false; }
            if (xb == xd) {
                if (!x64_movfp_rr(b, true, X64_XMM1, xb)) { return false; }
                xb = X64_XMM1;
            }
            if (!zeus_x64_load_val_vec(g, va, xd)) { return false; }
            bool vok = false;
            if (ins->op == IR_VAND) { vok = x64_pand(b, xd, xb); }
            else if (ins->op == IR_VOR) { vok = x64_por(b, xd, xb); }
            else if (ins->op == IR_VXOR) { vok = x64_pxor(b, xd, xb); }
            else if (ins->op == IR_VSMIN) {
                vok = (ty == IR_V16I8) ? x64_pminsb(b, xd, xb)
                    : (ty == IR_V8I16) ? x64_pminsw(b, xd, xb)
                                       : x64_pminsd(b, xd, xb);
            } else if (ins->op == IR_VSMAX) {
                vok = (ty == IR_V16I8) ? x64_pmaxsb(b, xd, xb)
                    : (ty == IR_V8I16) ? x64_pmaxsw(b, xd, xb)
                                       : x64_pmaxsd(b, xd, xb);
            } else if (ins->op == IR_VUMIN) {
                vok = (ty == IR_V16I8) ? x64_pminub(b, xd, xb)
                    : (ty == IR_V8I16) ? x64_pminuw(b, xd, xb)
                                       : x64_pminud(b, xd, xb);
            } else if (ins->op == IR_VUMAX) {
                vok = (ty == IR_V16I8) ? x64_pmaxub(b, xd, xb)
                    : (ty == IR_V8I16) ? x64_pmaxuw(b, xd, xb)
                                       : x64_pmaxud(b, xd, xb);
            }
            else if (ty == IR_V4F32) {
                vok = (ins->op == IR_VADD) ? x64_addps(b, xd, xb)
                    : (ins->op == IR_VSUB) ? x64_subps(b, xd, xb)
                    : (ins->op == IR_VMUL) ? x64_mulps(b, xd, xb)
                                           : x64_divps(b, xd, xb);
            } else if (ty == IR_V2F64) {
                vok = (ins->op == IR_VADD) ? x64_addpd(b, xd, xb)
                    : (ins->op == IR_VSUB) ? x64_subpd(b, xd, xb)
                    : (ins->op == IR_VMUL) ? x64_mulpd(b, xd, xb)
                                           : x64_divpd(b, xd, xb);
            } else if (ty == IR_V16I8) {
                vok = (ins->op == IR_VADD) ? x64_paddb(b, xd, xb) : x64_psubb(b, xd, xb);
            } else if (ty == IR_V8I16) {
                vok = (ins->op == IR_VADD) ? x64_paddw(b, xd, xb)
                    : (ins->op == IR_VSUB) ? x64_psubw(b, xd, xb)
                                           : x64_pmullw(b, xd, xb);
            } else if (ty == IR_V2I64) {
                vok = (ins->op == IR_VADD) ? x64_paddq(b, xd, xb) : x64_psubq(b, xd, xb);
            } else { /* IR_V4I32 */
                vok = (ins->op == IR_VADD) ? x64_paddd(b, xd, xb) : x64_psubd(b, xd, xb);
            }
            if (!vok || !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            break;
        }

        case IR_VCMP: {
            ZeusIrType op_ty = (ZeusIrType)fn->insts[ins->a].type;
            ZeusIrCmp cmp = (ZeusIrCmp)ins->cmp;
            uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            uint32_t lhs_id = ins->a, rhs_id = ins->b;
            bool swap = false, invert = false;
            if (zeus_ir_type_is_vec256(op_ty)) {
                if (op_ty == IR_V32I8 || op_ty == IR_V16I16 || op_ty == IR_V8I32 || op_ty == IR_V4I64) {
                    bool is_uns = (cmp == IR_CMP_ULT || cmp == IR_CMP_ULE ||
                                   cmp == IR_CMP_UGT || cmp == IR_CMP_UGE);
                    if (cmp == IR_CMP_SLT || cmp == IR_CMP_SGE ||
                        cmp == IR_CMP_ULT || cmp == IR_CMP_UGE) { swap = true; }
                    if (cmp == IR_CMP_NE || cmp == IR_CMP_SLE || cmp == IR_CMP_SGE ||
                        cmp == IR_CMP_ULE || cmp == IR_CMP_UGE) { invert = true; }
                    if (swap) { lhs_id = ins->b; rhs_id = ins->a; }
                    uint32_t xa = X64_XMM0, xb = X64_XMM1;
                    if (!zeus_x64_vec_src(g, lhs_id, X64_XMM0, &xa) ||
                        !zeus_x64_vec_src(g, rhs_id, X64_XMM1, &xb)) { return false; }
                    if (is_uns && op_ty != IR_V4I64) {
                        bool mok = (op_ty == IR_V32I8)  ? (x64_vpmaxub(b, true, X64_XMM0, xa, xb) &&
                                                           x64_vpcmpeqb(b, true, X64_XMM0, X64_XMM0, xb))
                                 : (op_ty == IR_V16I16) ? (x64_vpmaxuw(b, true, X64_XMM0, xa, xb) &&
                                                           x64_vpcmpeqw(b, true, X64_XMM0, X64_XMM0, xb))
                                                        : (x64_vpmaxud(b, true, X64_XMM0, xa, xb) &&
                                                           x64_vpcmpeqd(b, true, X64_XMM0, X64_XMM0, xb));
                        if (!mok) { return false; }
                        invert = !invert;
                    } else {
                        bool is_eq = (cmp == IR_CMP_EQ || cmp == IR_CMP_NE);
                        bool vok = (op_ty == IR_V32I8)  ? (is_eq ? x64_vpcmpeqb(b, true, X64_XMM0, xa, xb)
                                                                 : x64_vpcmpgtb(b, true, X64_XMM0, xa, xb))
                                 : (op_ty == IR_V16I16) ? (is_eq ? x64_vpcmpeqw(b, true, X64_XMM0, xa, xb)
                                                                 : x64_vpcmpgtw(b, true, X64_XMM0, xa, xb))
                                 : (op_ty == IR_V4I64)  ? (is_eq ? x64_vpcmpeqq(b, true, X64_XMM0, xa, xb)
                                                                 : x64_vpcmpgtq(b, true, X64_XMM0, xa, xb))
                                                        : (is_eq ? x64_vpcmpeqd(b, true, X64_XMM0, xa, xb)
                                                                 : x64_vpcmpgtd(b, true, X64_XMM0, xa, xb));
                        if (!vok) { return false; }
                    }
                    if (invert) {
                        if (!x64_vpcmpeqd(b, true, X64_XMM1, X64_XMM1, X64_XMM1) ||
                            !x64_vpxor(b, true, X64_XMM0, X64_XMM0, X64_XMM1)) { return false; }
                    }
                    if (xd != X64_XMM0 && !x64_vmovdqa_rr(b, true, xd, X64_XMM0)) { return false; }
                    if (!zeus_x64_store_val_vec(g, cur, xd)) { return false; }
                } else {
                    uint8_t pred = 0u;
                    switch (cmp) {
                        case IR_CMP_EQ:  pred = 0u; break;
                        case IR_CMP_NE:  pred = 4u; break;
                        case IR_CMP_SLT:
                        case IR_CMP_ULT: pred = 1u; break;
                        case IR_CMP_SLE:
                        case IR_CMP_ULE: pred = 2u; break;
                        case IR_CMP_SGT:
                        case IR_CMP_UGT: pred = 1u; swap = true; break;
                        case IR_CMP_SGE:
                        case IR_CMP_UGE: pred = 2u; swap = true; break;
                    }
                    if (swap) { lhs_id = ins->b; rhs_id = ins->a; }
                    uint32_t xa = X64_XMM0, xb = X64_XMM1;
                    if (!zeus_x64_vec_src(g, lhs_id, X64_XMM0, &xa) ||
                        !zeus_x64_vec_src(g, rhs_id, X64_XMM1, &xb)) { return false; }
                    bool vok = (op_ty == IR_V4F64)
                                   ? x64_vcmppd(b, true, xd, xa, xb, pred)
                                   : x64_vcmpps(b, true, xd, xa, xb, pred);
                    if (!vok || !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
                }
                break;
            }
            if (op_ty == IR_V16I8 || op_ty == IR_V8I16 || op_ty == IR_V4I32 || op_ty == IR_V2I64) {
                bool is_uns = (cmp == IR_CMP_ULT || cmp == IR_CMP_ULE ||
                               cmp == IR_CMP_UGT || cmp == IR_CMP_UGE);
                if (cmp == IR_CMP_SLT || cmp == IR_CMP_SGE ||
                    cmp == IR_CMP_ULT || cmp == IR_CMP_UGE) {
                    swap = true;
                }
                if (cmp == IR_CMP_NE || cmp == IR_CMP_SLE || cmp == IR_CMP_SGE ||
                    cmp == IR_CMP_ULE || cmp == IR_CMP_UGE) {
                    invert = true;
                }
                if (swap) { lhs_id = ins->b; rhs_id = ins->a; }
                if (is_uns && op_ty == IR_V16I8) {
                    if (!zeus_x64_load_val_vec(g, lhs_id, X64_XMM0) ||
                        !zeus_x64_load_val_vec(g, rhs_id, X64_XMM1) ||
                        !x64_pmaxub(b, X64_XMM0, X64_XMM1) ||
                        !x64_pcmpeqb(b, X64_XMM0, X64_XMM1)) { return false; }
                    invert = !invert;
                } else if (is_uns && op_ty == IR_V8I16) {
                    if (!zeus_x64_load_val_vec(g, lhs_id, X64_XMM0) ||
                        !zeus_x64_load_val_vec(g, rhs_id, X64_XMM1) ||
                        !x64_pmaxuw(b, X64_XMM0, X64_XMM1) ||
                        !x64_pcmpeqw(b, X64_XMM0, X64_XMM1)) { return false; }
                    invert = !invert;
                } else if (is_uns && op_ty == IR_V4I32) {
                    /* Flip MSB of both lanes using ONLY XMM0 & XMM1 (never clobber XMM2!) */
                    if (g->val_xmm[lhs_id] >= 0 && g->val_xmm[rhs_id] >= 0) {
                        if (!x64_pcmpeqd(b, X64_XMM0, X64_XMM0) ||
                            !x64_psll_imm(b, false, X64_XMM0, 31u) ||
                            !x64_movdqa_rr(b, X64_XMM1, X64_XMM0) ||
                            !x64_pxor(b, X64_XMM0, (uint32_t)g->val_xmm[lhs_id]) ||
                            !x64_pxor(b, X64_XMM1, (uint32_t)g->val_xmm[rhs_id]) ||
                            !x64_pcmpgtd(b, X64_XMM0, X64_XMM1)) { return false; }
                    } else {
                        if (!zeus_x64_load_val_vec(g, lhs_id, X64_XMM0) ||
                            !zeus_x64_load_val_vec(g, rhs_id, X64_XMM1) ||
                            !x64_pmaxud(b, X64_XMM0, X64_XMM1) ||
                            !x64_pcmpeqd(b, X64_XMM0, X64_XMM1)) { return false; }
                        invert = !invert;
                    }
                } else {
                    if (!zeus_x64_load_val_vec(g, lhs_id, X64_XMM0) ||
                        !zeus_x64_load_val_vec(g, rhs_id, X64_XMM1)) { return false; }
                    bool is_eq = (cmp == IR_CMP_EQ || cmp == IR_CMP_NE);
                    bool vok = (op_ty == IR_V16I8) ? (is_eq ? x64_pcmpeqb(b, X64_XMM0, X64_XMM1)
                                                            : x64_pcmpgtb(b, X64_XMM0, X64_XMM1))
                             : (op_ty == IR_V8I16) ? (is_eq ? x64_pcmpeqw(b, X64_XMM0, X64_XMM1)
                                                            : x64_pcmpgtw(b, X64_XMM0, X64_XMM1))
                             : (op_ty == IR_V2I64) ? (is_eq ? x64_pcmpeqq(b, X64_XMM0, X64_XMM1)
                                                            : x64_pcmpgtq(b, X64_XMM0, X64_XMM1))
                                                   : (is_eq ? x64_pcmpeqd(b, X64_XMM0, X64_XMM1)
                                                            : x64_pcmpgtd(b, X64_XMM0, X64_XMM1));
                    if (!vok) { return false; }
                }
                if (invert) {
                    if (!x64_pcmpeqd(b, X64_XMM1, X64_XMM1) ||
                        !x64_pxor(b, X64_XMM0, X64_XMM1)) { return false; }
                }
                if (xd != X64_XMM0 && !x64_movdqa_rr(b, xd, X64_XMM0)) { return false; }
                if (!zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            } else {
                uint8_t pred = 0u;
                switch (cmp) {
                    case IR_CMP_EQ:  pred = 0u; break;
                    case IR_CMP_NE:  pred = 4u; break;
                    case IR_CMP_SLT:
                    case IR_CMP_ULT: pred = 1u; break;
                    case IR_CMP_SLE:
                    case IR_CMP_ULE: pred = 2u; break;
                    case IR_CMP_SGT:
                    case IR_CMP_UGT: pred = 1u; swap = true; break;
                    case IR_CMP_SGE:
                    case IR_CMP_UGE: pred = 2u; swap = true; break;
                }
                if (swap) { lhs_id = ins->b; rhs_id = ins->a; }
                uint32_t xb = X64_XMM1;
                if (!zeus_x64_vec_src(g, rhs_id, X64_XMM1, &xb)) { return false; }
                if (xb == xd) {
                    if (!x64_movdqa_rr(b, X64_XMM1, xb)) { return false; }
                    xb = X64_XMM1;
                }
                if (!zeus_x64_load_val_vec(g, lhs_id, xd)) { return false; }
                bool vok = (op_ty == IR_V2F64)
                               ? x64_cmppd(b, xd, xb, pred)
                               : x64_cmpps(b, xd, xb, pred);
                if (!vok || !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            }
            break;
        }

        case IR_VSELECT: {
            /* Compute ((tval ^ fval) & mask) ^ fval using ONLY XMM0 & XMM1 scratch! */
            uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            if (zeus_ir_type_is_vec256(ty)) {
                uint32_t xt = X64_XMM0, xf = X64_XMM1, xm = X64_XMM1;
                if (!zeus_x64_vec_src(g, ins->b, X64_XMM0, &xt) ||
                    !zeus_x64_vec_src(g, ins->c, X64_XMM1, &xf) ||
                    !x64_vpxor(b, true, X64_XMM0, xt, xf)) { return false; }
                if (g->val_xmm[ins->a] >= 0) {
                    xm = (uint32_t)g->val_xmm[ins->a];
                    if (!x64_vpand(b, true, X64_XMM0, X64_XMM0, xm) ||
                        !x64_vpxor(b, true, xd, X64_XMM0, xf)) { return false; }
                } else {
                    if (!zeus_x64_load_val_vec(g, ins->a, X64_XMM1) ||
                        !x64_vpand(b, true, X64_XMM0, X64_XMM0, X64_XMM1) ||
                        !zeus_x64_vec_src(g, ins->c, X64_XMM1, &xf) ||
                        !x64_vpxor(b, true, xd, X64_XMM0, xf)) { return false; }
                }
                if (!zeus_x64_store_val_vec(g, cur, xd)) { return false; }
                break;
            }
            uint32_t xf = X64_XMM1;
            uint32_t xm = X64_XMM1;
            if (!zeus_x64_load_val_vec(g, ins->b, X64_XMM0) ||
                !zeus_x64_vec_src(g, ins->c, X64_XMM1, &xf) ||
                !x64_pxor(b, X64_XMM0, xf)) { return false; }
            if (g->val_xmm[ins->a] >= 0) {
                xm = (uint32_t)g->val_xmm[ins->a];
                if (!x64_pand(b, X64_XMM0, xm) ||
                    !x64_pxor(b, X64_XMM0, xf)) { return false; }
            } else {
                if (!zeus_x64_load_val_vec(g, ins->a, X64_XMM1) ||
                    !x64_pand(b, X64_XMM0, X64_XMM1) ||
                    !zeus_x64_vec_src(g, ins->c, X64_XMM1, &xf) ||
                    !x64_pxor(b, X64_XMM0, xf)) { return false; }
            }
            if (xd != X64_XMM0 && !x64_movdqa_rr(b, xd, X64_XMM0)) { return false; }
            if (!zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            break;
        }

        case IR_VMOVMASK: {
            ZeusIrType op_ty = (ZeusIrType)fn->insts[ins->a].type;
            uint32_t xs = X64_XMM0;
            uint32_t rd = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
            if (!zeus_x64_vec_src(g, ins->a, X64_XMM0, &xs)) { return false; }
            bool vok;
            if (zeus_ir_type_is_vec256(op_ty)) {
                vok = (op_ty == IR_V32I8) ? x64_vpmovmskb(b, true, rd, xs)
                    : (op_ty == IR_V4I64 || op_ty == IR_V4F64)
                          ? x64_vmovmskpd(b, true, rd, xs)
                          : x64_vmovmskps(b, true, rd, xs);
            } else {
                vok = (op_ty == IR_V16I8) ? x64_pmovmskb(b, rd, xs)
                    : (op_ty == IR_V2I64 || op_ty == IR_V2F64)
                          ? x64_movmskpd(b, rd, xs)
                          : x64_movmskps(b, rd, xs);
            }
            if (!vok || !zeus_x64_store_val_gp(g, cur, rd)) { return false; }
            break;
        }

        case IR_VPACK: {
            uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            uint32_t xb = X64_XMM1;
            if (!zeus_x64_fp_src(g, ins->b, true, X64_XMM1, &xb)) { return false; }
            if (xb == xd) {
                if (!x64_movfp_rr(b, true, X64_XMM1, xb)) { return false; }
                xb = X64_XMM1;
            }
            if (!zeus_x64_load_val_fp(g, ins->a, true, xd) ||
                !x64_punpcklqdq(b, xd, xb) ||
                !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            break;
        }

        case IR_VSADDLP: {
            uint32_t xs = X64_XMM0;
            uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            if (!zeus_x64_vec_src(g, ins->a, X64_XMM0, &xs)) { return false; }
            if (!x64_pshufd(b, X64_XMM1, xs, 0xeeu) ||
                !x64_pmovsxdq(b, X64_XMM1, X64_XMM1) ||
                !x64_pmovsxdq(b, xd, xs) ||
                !x64_paddq(b, xd, X64_XMM1) ||
                !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            break;
        }

        case IR_VSMUL_SUM: {
            /* Compute even lanes (0,2) and odd lanes (1,3) using ONLY XMM0/XMM1
             * (plus xd or scratch16_off) — NEVER clobber allocatable XMM2! */
            int8_t ra = g->val_xmm[ins->a];
            int8_t rb = g->val_xmm[ins->b];
            int8_t rd = g->val_xmm[cur];
            if (rd >= 0 && rd != ra && rd != rb) {
                uint32_t xd = (uint32_t)rd;
                uint32_t xa = X64_XMM0, xb = X64_XMM1;
                if (!zeus_x64_vec_src(g, ins->a, X64_XMM0, &xa) ||
                    !zeus_x64_vec_src(g, ins->b, X64_XMM1, &xb) ||
                    !x64_movdqa_rr(b, xd, xa) ||
                    !x64_pmuldq(b, xd, xb) ||
                    !x64_pshufd(b, X64_XMM0, xa, 0xf5u) ||
                    !x64_pshufd(b, X64_XMM1, xb, 0xf5u) ||
                    !x64_pmuldq(b, X64_XMM0, X64_XMM1) ||
                    !x64_paddq(b, xd, X64_XMM0)) {
                    return false;
                }
            } else if (ra >= 0 || rb >= 0) {
                uint32_t reg_id = (ra >= 0) ? ins->a : ins->b;
                uint32_t oth_id = (ra >= 0) ? ins->b : ins->a;
                uint32_t xr = (uint32_t)g->val_xmm[reg_id];
                uint32_t xo = X64_XMM1;
                if (!zeus_x64_vec_src(g, oth_id, X64_XMM1, &xo) ||
                    !x64_pshufd(b, X64_XMM0, xr, 0xf5u) ||
                    !x64_pshufd(b, X64_XMM1, xo, 0xf5u) ||
                    !x64_pmuldq(b, X64_XMM0, X64_XMM1) ||
                    !zeus_x64_load_val_vec(g, oth_id, X64_XMM1) ||
                    !x64_pmuldq(b, X64_XMM1, xr) ||
                    !x64_paddq(b, X64_XMM0, X64_XMM1) ||
                    !zeus_x64_store_val_vec(g, cur, X64_XMM0)) {
                    return false;
                }
            } else {
                if (!zeus_x64_load_val_vec(g, ins->a, X64_XMM0) ||
                    !zeus_x64_load_val_vec(g, ins->b, X64_XMM1) ||
                    !x64_pshufd(b, X64_XMM0, X64_XMM0, 0xf5u) ||
                    !x64_pshufd(b, X64_XMM1, X64_XMM1, 0xf5u) ||
                    !x64_pmuldq(b, X64_XMM0, X64_XMM1) ||
                    !x64_movdqu_store(b, X64_XMM0, X64_RBP, -g->scratch16_off) ||
                    !zeus_x64_load_val_vec(g, ins->a, X64_XMM0) ||
                    !zeus_x64_load_val_vec(g, ins->b, X64_XMM1) ||
                    !x64_pmuldq(b, X64_XMM0, X64_XMM1) ||
                    !x64_movdqu_load(b, X64_XMM1, X64_RBP, -g->scratch16_off) ||
                    !x64_paddq(b, X64_XMM0, X64_XMM1) ||
                    !zeus_x64_store_val_vec(g, cur, X64_XMM0)) {
                    return false;
                }
            }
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
            ZeusIrType src_vty = (ZeusIrType)fn->insts[ins->a].type;
            if (zeus_ir_type_is_vec256(src_vty)) {
                uint32_t xs = X64_XMM0;
                if (!zeus_x64_vec_src(g, ins->a, X64_XMM0, &xs)) { return false; }
                if (ty == IR_I32) {
                    bool (*vrop)(ZeusBuf *, bool, uint32_t, uint32_t, uint32_t) =
                        (ins->op == IR_VREDUCE_ADD)  ? x64_vpaddd
                      : (ins->op == IR_VREDUCE_AND)  ? x64_vpand
                      : (ins->op == IR_VREDUCE_OR)   ? x64_vpor
                      : (ins->op == IR_VREDUCE_XOR)  ? x64_vpxor
                      : (ins->op == IR_VREDUCE_SMIN) ? x64_vpminsd
                      : (ins->op == IR_VREDUCE_SMAX) ? x64_vpmaxsd
                      : (ins->op == IR_VREDUCE_UMIN) ? x64_vpminud
                                                     : x64_vpmaxud;
                    if (!x64_vextracti128(b, X64_XMM1, xs, 1u) ||
                        !vrop(b, false, X64_XMM0, xs, X64_XMM1) ||
                        !x64_vpshufd(b, false, X64_XMM1, X64_XMM0, 0x4eu) ||
                        !vrop(b, false, X64_XMM0, X64_XMM0, X64_XMM1) ||
                        !x64_vpshufd(b, false, X64_XMM1, X64_XMM0, 0xb1u) ||
                        !vrop(b, false, X64_XMM0, X64_XMM0, X64_XMM1) ||
                        !x64_vmov_xmm_to_gp(b, false, X64_RAX, X64_XMM0) ||
                        !zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
                } else if (ty == IR_I64) {
                    if (!x64_vextracti128(b, X64_XMM1, xs, 1u) ||
                        !x64_vpaddq(b, false, X64_XMM0, xs, X64_XMM1) ||
                        !x64_vpshufd(b, false, X64_XMM1, X64_XMM0, 0x4eu) ||
                        !x64_vpaddq(b, false, X64_XMM0, X64_XMM0, X64_XMM1) ||
                        !x64_vmov_xmm_to_gp(b, true, X64_RAX, X64_XMM0) ||
                        !zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
                } else if (ty == IR_F32) {
                    if (!x64_vextractf128(b, X64_XMM1, xs, 1u) ||
                        !x64_vaddps(b, false, X64_XMM0, xs, X64_XMM1) ||
                        !x64_vpshufd(b, false, X64_XMM1, X64_XMM0, 0x4eu) ||
                        !x64_vaddps(b, false, X64_XMM0, X64_XMM0, X64_XMM1) ||
                        !x64_vpshufd(b, false, X64_XMM1, X64_XMM0, 0xb1u) ||
                        !x64_vaddss(b, X64_XMM0, X64_XMM0, X64_XMM1) ||
                        !zeus_x64_store_val_fp(g, cur, false, X64_XMM0)) { return false; }
                } else { /* IR_F64 */
                    if (!x64_vextractf128(b, X64_XMM1, xs, 1u) ||
                        !x64_vaddpd(b, false, X64_XMM0, xs, X64_XMM1) ||
                        !x64_vpshufd(b, false, X64_XMM1, X64_XMM0, 0x4eu) ||
                        !x64_vaddsd(b, X64_XMM0, X64_XMM0, X64_XMM1) ||
                        !zeus_x64_store_val_fp(g, cur, true, X64_XMM0)) { return false; }
                }
                break;
            }
            if (ty == IR_I32) {
                bool (*rop)(ZeusBuf *, uint32_t, uint32_t) =
                    (ins->op == IR_VREDUCE_ADD)  ? x64_paddd
                  : (ins->op == IR_VREDUCE_AND)  ? x64_pand
                  : (ins->op == IR_VREDUCE_OR)   ? x64_por
                  : (ins->op == IR_VREDUCE_XOR)  ? x64_pxor
                  : (ins->op == IR_VREDUCE_SMIN) ? x64_pminsd
                  : (ins->op == IR_VREDUCE_SMAX) ? x64_pmaxsd
                  : (ins->op == IR_VREDUCE_UMIN) ? x64_pminud
                                                 : x64_pmaxud;
                if (!zeus_x64_load_val_vec(g, ins->a, X64_XMM0) ||
                    !x64_pshufd(b, X64_XMM1, X64_XMM0, 0x4eu) ||
                    !rop(b, X64_XMM0, X64_XMM1) ||
                    !x64_pshufd(b, X64_XMM1, X64_XMM0, 0xb1u) ||
                    !rop(b, X64_XMM0, X64_XMM1) ||
                    !x64_mov_xmm_to_gp(b, false, X64_RAX, X64_XMM0) ||
                    !zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
            } else if (ty == IR_I64) {
                if (!zeus_x64_load_val_vec(g, ins->a, X64_XMM0) ||
                    !x64_pshufd(b, X64_XMM1, X64_XMM0, 0x4eu) ||
                    !x64_paddq(b, X64_XMM0, X64_XMM1) ||
                    !x64_mov_xmm_to_gp(b, true, X64_RAX, X64_XMM0) ||
                    !zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
            } else if (ty == IR_F32) {
                if (!zeus_x64_load_val_vec(g, ins->a, X64_XMM0) ||
                    !x64_pshufd(b, X64_XMM1, X64_XMM0, 0x4eu) ||
                    !x64_addps(b, X64_XMM0, X64_XMM1) ||
                    !x64_pshufd(b, X64_XMM1, X64_XMM0, 0xb1u) ||
                    !x64_fadd(b, false, X64_XMM0, X64_XMM1) ||
                    !zeus_x64_store_val_fp(g, cur, false, X64_XMM0)) { return false; }
            } else { /* IR_F64 */
                if (!zeus_x64_load_val_vec(g, ins->a, X64_XMM0) ||
                    !x64_pshufd(b, X64_XMM1, X64_XMM0, 0x4eu) ||
                    !x64_fadd(b, true, X64_XMM0, X64_XMM1) ||
                    !zeus_x64_store_val_fp(g, cur, true, X64_XMM0)) { return false; }
            }
            break;
        }

        case IR_VBITCAST: {
            uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            uint32_t xs = X64_XMM0;
            if (!zeus_x64_vec_src(g, ins->a, X64_XMM0, &xs)) { return false; }
            if (xd != xs) {
                bool mok = zeus_ir_type_is_vec256(ty)
                               ? x64_vmovdqa_rr(b, true, xd, xs)
                               : x64_movdqa_rr(b, xd, xs);
                if (!mok) { return false; }
            }
            if (!zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            break;
        }

        case IR_VSHUFFLE: {
            uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            if (zeus_ir_type_is_vec256(ty)) {
                uint32_t xa = X64_XMM0, xb = X64_XMM1;
                if (!zeus_x64_vec_src(g, ins->a, X64_XMM0, &xa) ||
                    !zeus_x64_vec_src(g, ins->b, X64_XMM1, &xb) ||
                    !x64_vpshufb(b, true, xd, xa, xb) ||
                    !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            } else {
                uint32_t xb = X64_XMM1;
                if (!zeus_x64_vec_src(g, ins->b, X64_XMM1, &xb)) { return false; }
                if (xb == xd) {
                    if (!x64_movdqa_rr(b, X64_XMM1, xb)) { return false; }
                    xb = X64_XMM1;
                }
                if (!zeus_x64_load_val_vec(g, ins->a, xd) ||
                    !x64_pshufb(b, xd, xb) ||
                    !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            }
            break;
        }

        case IR_VEXT: {
            uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            uint8_t sh = (uint8_t)(ins->imm_u64 & 15u);
            if (zeus_ir_type_is_vec256(ty)) {
                uint32_t xlo = X64_XMM0, xhi = X64_XMM1;
                if (!zeus_x64_vec_src(g, ins->a, X64_XMM0, &xlo) ||
                    !zeus_x64_vec_src(g, ins->b, X64_XMM1, &xhi) ||
                    !x64_vpalignr(b, true, xd, xhi, xlo, sh) ||
                    !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            } else {
                uint32_t xlo = X64_XMM1;
                if (!zeus_x64_vec_src(g, ins->a, X64_XMM1, &xlo)) { return false; }
                if (xlo == xd) {
                    if (!x64_movdqa_rr(b, X64_XMM1, xlo)) { return false; }
                    xlo = X64_XMM1;
                }
                if (!zeus_x64_load_val_vec(g, ins->b, xd) ||
                    !x64_palignr(b, xd, xlo, sh) ||
                    !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            }
            break;
        }

        case IR_VSHIFT: {
            uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            uint8_t sh = (uint8_t)(ins->imm_u64 > 255u ? 255u : ins->imm_u64);
            if (zeus_ir_type_is_vec256(ty)) {
                uint32_t xs = X64_XMM0;
                if (!zeus_x64_vec_src(g, ins->a, X64_XMM0, &xs)) { return false; }
                bool sok = false;
                if (ty == IR_V16I16) {
                    sok = (ins->cmp == 0u) ? x64_vpsllw_imm(b, true, xd, xs, sh)
                        : (ins->cmp == 1u) ? x64_vpsrlw_imm(b, true, xd, xs, sh)
                                           : x64_vpsraw_imm(b, true, xd, xs, sh);
                } else if (ty == IR_V8I32) {
                    sok = (ins->cmp == 0u) ? x64_vpslld_imm(b, true, xd, xs, sh)
                        : (ins->cmp == 1u) ? x64_vpsrld_imm(b, true, xd, xs, sh)
                                           : x64_vpsrad_imm(b, true, xd, xs, sh);
                } else { /* IR_V4I64 */
                    sok = (ins->cmp == 0u) ? x64_vpsllq_imm(b, true, xd, xs, sh)
                                           : x64_vpsrlq_imm(b, true, xd, xs, sh);
                }
                if (!sok || !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            } else {
                if (!zeus_x64_load_val_vec(g, ins->a, xd)) { return false; }
                bool sok = false;
                if (ty == IR_V8I16) {
                    sok = (ins->cmp == 0u) ? x64_psllw_imm(b, xd, sh)
                        : (ins->cmp == 1u) ? x64_psrlw_imm(b, xd, sh)
                                           : x64_psraw_imm(b, xd, sh);
                } else if (ty == IR_V4I32) {
                    sok = (ins->cmp == 0u) ? x64_psll_imm(b, false, xd, sh)
                        : (ins->cmp == 1u) ? x64_psrl_imm(b, false, xd, sh)
                                           : x64_psrad_imm(b, xd, sh);
                } else { /* IR_V2I64 */
                    sok = (ins->cmp == 0u) ? x64_psll_imm(b, true, xd, sh)
                                           : x64_psrl_imm(b, true, xd, sh);
                }
                if (!sok || !zeus_x64_store_val_vec(g, cur, xd)) { return false; }
            }
            break;
        }

        default: break;
    }
    return true;
}

bool zeus_x64_emit_inst_fp(X64FnGen *g, uint32_t cur) {
    const ZeusIrFunc *fn = g->fn;
    ZeusObjImage *obj = g->obj;
    ZeusBuf *b = &obj->text;
    const ZeusIrInst *ins = &fn->insts[cur];
    ZeusIrType ty = (ZeusIrType)ins->type;
    bool is64 = ir_type_is_64(ty);
    switch ((ZeusIrOp)ins->op) {
        case IR_FADD:
        case IR_FSUB:
        case IR_FMUL:
        case IR_FDIV: {
            bool f64 = (ty == IR_F64);
            if (ins->op == IR_FADD && g->skip_inst[cur] == 3u) {
                uint32_t prev = ins->prev_inst;
                const ZeusIrInst *mi = &fn->insts[prev];
                uint32_t acc_id = (ins->a == prev) ? ins->b : ins->a;
                uint32_t xa = X64_XMM0, xb = X64_XMM1;
                uint32_t xd = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
                if (!zeus_x64_fp_src(g, mi->a, f64, X64_XMM0, &xa) ||
                    !zeus_x64_fp_src(g, mi->b, f64, X64_XMM1, &xb)) { return false; }
                int8_t eff_acc = eff_val_xmm(g, acc_id);
                if (xd == xa && !(eff_acc >= 0 && (uint32_t)eff_acc == xd)) {
                    if (!x64_movfp_rr(b, f64, X64_XMM0, xa)) { return false; }
                    xa = X64_XMM0;
                }
                if (xd == xb && !(eff_acc >= 0 && (uint32_t)eff_acc == xd)) {
                    if (!x64_movfp_rr(b, f64, X64_XMM1, xb)) { return false; }
                    xb = X64_XMM1;
                }
                if (!zeus_x64_load_val_fp(g, acc_id, f64, xd)) { return false; }
                bool fok = f64 ? x64_vfmadd231sd(b, xd, xa, xb)
                               : x64_vfmadd231ss(b, xd, xa, xb);
                if (!fok || !zeus_x64_store_val_fp(g, cur, f64, xd)) { return false; }
                break;
            }
            bool is_comm = (ins->op == IR_FADD || ins->op == IR_FMUL);
            uint32_t fa = ins->a, fb = ins->b;
            bool b_spilled = (eff_val_xmm(g, fb) < 0 && fn->insts[fb].op != IR_CONST_F &&
                              g->val_off[fb] > 0);
            bool a_spilled = (eff_val_xmm(g, fa) < 0 && fn->insts[fa].op != IR_CONST_F &&
                              g->val_off[fa] > 0);
            if (is_comm && a_spilled && !b_spilled) {
                uint32_t tmp = fa; fa = fb; fb = tmp;
                b_spilled = true;
            }
            uint32_t dx = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            if (b_spilled) {
                uint32_t xa = X64_XMM0;
                if (!zeus_x64_fp_src(g, fa, f64, X64_XMM0, &xa)) { return false; }
                uint32_t work = dx;
                if (work != xa && !x64_movfp_rr(b, f64, work, xa)) { return false; }
                int32_t disp = -g->val_off[fb];
                bool fok = (ins->op == IR_FADD) ? x64_fadd_mem(b, f64, work, X64_RBP, disp)
                         : (ins->op == IR_FSUB) ? x64_fsub_mem(b, f64, work, X64_RBP, disp)
                         : (ins->op == IR_FMUL) ? x64_fmul_mem(b, f64, work, X64_RBP, disp)
                                                : x64_fdiv_mem(b, f64, work, X64_RBP, disp);
                if (!fok || !zeus_x64_store_val_fp(g, cur, f64, work)) { return false; }
                break;
            }
            uint32_t xa = X64_XMM0, xb = X64_XMM1;
            if (!zeus_x64_fp_src(g, fa, f64, X64_XMM0, &xa) ||
                !zeus_x64_fp_src(g, fb, f64, X64_XMM1, &xb)) {
                return false;
            }
            uint32_t work = dx;
            if (is_comm && work == xb && work != xa) {
                uint32_t tmp = xa; xa = xb; xb = tmp;
            } else if (!is_comm && work == xb && work != xa) {
                work = X64_XMM0;
            }
            if (work != xa && !x64_movfp_rr(b, f64, work, xa)) { return false; }
            bool fok = (ins->op == IR_FADD) ? x64_fadd(b, f64, work, xb)
                     : (ins->op == IR_FSUB) ? x64_fsub(b, f64, work, xb)
                     : (ins->op == IR_FMUL) ? x64_fmul(b, f64, work, xb)
                                            : x64_fdiv(b, f64, work, xb);
            if (!fok || !zeus_x64_store_val_fp(g, cur, f64, work)) { return false; }
            break;
        }

        case IR_FNEG: {
            bool f64 = (ty == IR_F64);
            uint32_t dx = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            uint32_t sx = X64_XMM0;
            if (!zeus_x64_fp_src(g, ins->a, f64, X64_XMM0, &sx)) { return false; }
            if (dx != sx && !x64_movfp_rr(b, f64, dx, sx)) { return false; }
            uint32_t scr = (dx == X64_XMM1) ? X64_XMM0 : X64_XMM1;
            if (!x64_pcmpeqd(b, scr, scr) ||
                !x64_psll_imm(b, f64, scr, f64 ? 63u : 31u) ||
                !x64_pxor(b, dx, scr) ||
                !zeus_x64_store_val_fp(g, cur, f64, dx)) {
                return false;
            }
            break;
        }

        case IR_FCMP: {
            if (ins->next_inst != ZEUS_IR_NONE &&
                fn->insts[ins->next_inst].op == IR_BR &&
                fn->insts[ins->next_inst].a == cur &&
                zeus_x64_is_fused_cmp(g, cur, ins->next_inst)) {
                break;
            }
            /* Exact IEEE-754 NaN-aware SSE2 UCOMIS{S,D} comparison! */
            bool f64 = (fn->insts[ins->a].type == IR_F64);
            uint32_t xa = X64_XMM0, xb = X64_XMM1;
            if (!zeus_x64_fp_src(g, ins->a, f64, X64_XMM0, &xa) ||
                !zeus_x64_fp_src(g, ins->b, f64, X64_XMM1, &xb)) {
                return false;
            }
            ZeusIrCmp cc = (ZeusIrCmp)ins->cmp;
            if (cc == IR_CMP_EQ) {
                /* ZF=1 && PF=0 */
                if (!x64_ucomi(b, f64, xa, xb) ||
                    !x64_setcc(b, X64_CC_E, X64_RAX) ||
                    !x64_setcc(b, X64_CC_NP, X64_R10) ||
                    !x64_and_rr(b, false, X64_RAX, X64_R10) ||
                    !x64_movzx_rr(b, 1u, X64_RAX, X64_RAX)) {
                    return false;
                }
            } else if (cc == IR_CMP_NE) {
                /* ZF=0 || PF=1 */
                if (!x64_ucomi(b, f64, xa, xb) ||
                    !x64_setcc(b, X64_CC_NE, X64_RAX) ||
                    !x64_setcc(b, X64_CC_P, X64_R10) ||
                    !x64_or_rr(b, false, X64_RAX, X64_R10) ||
                    !x64_movzx_rr(b, 1u, X64_RAX, X64_RAX)) {
                    return false;
                }
            } else if (cc == IR_CMP_SLT || cc == IR_CMP_ULT) {
                if (!x64_ucomi(b, f64, xb, xa) ||
                    !x64_setcc(b, X64_CC_A, X64_RAX) ||
                    !x64_movzx_rr(b, 1u, X64_RAX, X64_RAX)) {
                    return false;
                }
            } else if (cc == IR_CMP_SLE || cc == IR_CMP_ULE) {
                if (!x64_ucomi(b, f64, xb, xa) ||
                    !x64_setcc(b, X64_CC_AE, X64_RAX) ||
                    !x64_movzx_rr(b, 1u, X64_RAX, X64_RAX)) {
                    return false;
                }
            } else if (cc == IR_CMP_SGT || cc == IR_CMP_UGT) {
                if (!x64_ucomi(b, f64, xa, xb) ||
                    !x64_setcc(b, X64_CC_A, X64_RAX) ||
                    !x64_movzx_rr(b, 1u, X64_RAX, X64_RAX)) {
                    return false;
                }
            } else {
                if (!x64_ucomi(b, f64, xa, xb) ||
                    !x64_setcc(b, X64_CC_AE, X64_RAX) ||
                    !x64_movzx_rr(b, 1u, X64_RAX, X64_RAX)) {
                    return false;
                }
            }
            if (!zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
            break;
        }

        case IR_FEXT: {
            uint32_t sx = X64_XMM0;
            uint32_t dx = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            if (!zeus_x64_fp_src(g, ins->a, false, X64_XMM0, &sx) ||
                !x64_cvtss2sd(b, dx, sx)) {
                return false;
            }
            if (g->val_xmm[cur] < 0 && !zeus_x64_store_val_fp(g, cur, true, dx)) { return false; }
            break;
        }

        case IR_FTRUNC: {
            uint32_t sx = X64_XMM0;
            uint32_t dx = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            if (!zeus_x64_fp_src(g, ins->a, true, X64_XMM0, &sx) ||
                !x64_cvtsd2ss(b, dx, sx)) {
                return false;
            }
            if (g->val_xmm[cur] < 0 && !zeus_x64_store_val_fp(g, cur, false, dx)) { return false; }
            break;
        }

        case IR_SITOFP: {
            ZeusIrType sty = (ZeusIrType)fn->insts[ins->a].type;
            bool f64 = (ty == IR_F64);
            bool s64 = (sty == IR_I64);
            uint32_t dx = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            if (sty == IR_I32 || sty == IR_I64) {
                uint32_t sr = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &sr) ||
                    !x64_cvtsi2fp(b, f64, s64, dx, sr)) {
                    return false;
                }
            } else {
                if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX) ||
                    !zeus_x64_emit_extend_narrow(b, sty, true, X64_RAX) ||
                    !x64_cvtsi2fp(b, f64, s64, dx, X64_RAX)) {
                    return false;
                }
            }
            if (g->val_xmm[cur] < 0 && !zeus_x64_store_val_fp(g, cur, f64, dx)) { return false; }
            break;
        }

        case IR_UITOFP: {
            ZeusIrType sty = (ZeusIrType)fn->insts[ins->a].type;
            bool f64 = (ty == IR_F64);
            uint32_t dx = (g->val_xmm[cur] >= 0) ? (uint32_t)g->val_xmm[cur] : X64_XMM0;
            if (sty != IR_I64) {
                /* Zero-extend 8/16/32-bit unsigned into 64-bit signed, then cvtsi2sd/ss! */
                uint32_t sr = X64_RAX;
                if (!zeus_x64_gp_src(g, ins->a, X64_RAX, &sr) ||
                    !x64_movzx_rr(b, ir_type_bytes(sty), X64_RAX, sr) ||
                    !x64_cvtsi2fp(b, f64, true, dx, X64_RAX)) {
                    return false;
                }
                if (g->val_xmm[cur] < 0 && !zeus_x64_store_val_fp(g, cur, f64, dx)) { return false; }
            } else {
                /* Unsigned 64-bit -> float/double with exact round-to-nearest for high bit */
                if (!zeus_x64_load_val_gp(g, ins->a, X64_RAX)) { return false; }
                size_t j_neg = 0u, j_done = 0u;
                if (!x64_test_rr(b, true, X64_RAX, X64_RAX) ||
                    !x64_jcc_rel32(b, X64_CC_S, 0, &j_neg) ||
                    !x64_cvtsi2fp(b, f64, true, X64_XMM0, X64_RAX) ||
                    !x64_jmp_rel32(b, 0, &j_done)) {
                    return false;
                }
                size_t neg_lbl = b->len;
                zeus_write_le32(b->data + j_neg, (uint32_t)(int32_t)(neg_lbl - (j_neg + 4u)));
                /* r10 = (rax >> 1) | (rax & 1); xmm0 = (double)r10; xmm0 += xmm0 */
                if (!x64_mov_rr(b, true, X64_R10, X64_RAX) ||
                    !x64_shift_imm(b, true, 5u, X64_R10, 1u) ||
                    !x64_and_ri32(b, false, X64_RAX, 1) ||
                    !x64_or_rr(b, true, X64_R10, X64_RAX) ||
                    !x64_cvtsi2fp(b, f64, true, X64_XMM0, X64_R10) ||
                    !x64_fadd(b, f64, X64_XMM0, X64_XMM0)) {
                    return false;
                }
                size_t done_lbl = b->len;
                zeus_write_le32(b->data + j_done, (uint32_t)(int32_t)(done_lbl - (j_done + 4u)));
                if (!zeus_x64_store_val_fp(g, cur, f64, X64_XMM0)) { return false; }
            }
            break;
        }

        case IR_FPTOSI: {
            bool sf64 = (fn->insts[ins->a].type == IR_F64);
            uint32_t sx = X64_XMM0;
            uint32_t dr = (g->val_reg[cur] >= 0) ? (uint32_t)g->val_reg[cur] : X64_RAX;
            if (!zeus_x64_fp_src(g, ins->a, sf64, X64_XMM0, &sx) ||
                !x64_cvttfp2si(b, is64, sf64, dr, sx)) {
                return false;
            }
            if (g->val_reg[cur] < 0 && !zeus_x64_store_val_gp(g, cur, dr)) { return false; }
            break;
        }

        case IR_FPTOUI: {
            bool sf64 = (fn->insts[ins->a].type == IR_F64);
            if (!zeus_x64_load_val_fp(g, ins->a, sf64, X64_XMM0)) { return false; }
            if (ty != IR_I64) {
                /* Convert to signed 64-bit, then truncate to 32/16/8 */
                if (!x64_cvttfp2si(b, true, sf64, X64_RAX, X64_XMM0) ||
                    !zeus_x64_store_val_gp(g, cur, X64_RAX)) {
                    return false;
                }
            } else {
                /* Compare against 2^63 (0x43e0000000000000 / 0x5f000000) */
                uint64_t lim = sf64 ? UINT64_C(0x43e0000000000000) : UINT64_C(0x5f000000);
                size_t j_big = 0u, j_done = 0u;
                if (!x64_mov_ri64(b, X64_R10, lim) ||
                    !x64_mov_gp_to_xmm(b, sf64, X64_XMM1, X64_R10) ||
                    !x64_ucomi(b, sf64, X64_XMM0, X64_XMM1) ||
                    !x64_jcc_rel32(b, X64_CC_AE, 0, &j_big) ||
                    !x64_cvttfp2si(b, true, sf64, X64_RAX, X64_XMM0) ||
                    !x64_jmp_rel32(b, 0, &j_done)) {
                    return false;
                }
                size_t big_lbl = b->len;
                zeus_write_le32(b->data + j_big, (uint32_t)(int32_t)(big_lbl - (j_big + 4u)));
                if (!x64_fsub(b, sf64, X64_XMM0, X64_XMM1) ||
                    !x64_cvttfp2si(b, true, sf64, X64_RAX, X64_XMM0) ||
                    !x64_mov_ri64(b, X64_R10, UINT64_C(1) << 63) ||
                    !x64_xor_rr(b, true, X64_RAX, X64_R10)) {
                    return false;
                }
                size_t done_lbl = b->len;
                zeus_write_le32(b->data + j_done, (uint32_t)(int32_t)(done_lbl - (j_done + 4u)));
                if (!zeus_x64_store_val_gp(g, cur, X64_RAX)) { return false; }
            }
            break;
        }

        default: break;
    }
    return true;
}
