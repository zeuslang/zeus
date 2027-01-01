#include "backend/x86_64/x86_64_internal.h"
#include <stdarg.h>
#include <stdio.h>

typedef struct X64FrameSpan {
    uint64_t lo;
    uint64_t hi;
    const char *name;
} X64FrameSpan;

static bool x64_frame_ver_err(ZeusDiagList *diags, const ZeusIrFunc *fn, const char *fmt, ...)
    ZEUS_PRINTF_LIKE(3, 4);

static bool x64_frame_ver_err(ZeusDiagList *diags, const ZeusIrFunc *fn, const char *fmt, ...) {
    if (diags != NULL) {
        char buf[384];
        va_list ap;
        va_start(ap, fmt);
        (void)vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
        ZeusSourceLoc loc = {fn->name.ptr != NULL ? fn->name.ptr : "<x86_64>", fn->src_line, 1u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "x86_64 frame verify error in '%s': %s",
                       fn->name.ptr != NULL ? fn->name.ptr : "<anon>", buf);
    }
    return false;
}

static bool x64_frame_verify(const X64FnGen *g, const ZeusIrFunc *fn, bool is_win,
                             bool has_calls, bool has_sret, bool needs_scratch16,
                             uint32_t max_out_stk, ZeusDiagList *diags) {
    if (g->is_frameless) {
        if (g->frame_size != 0u || g->saved_cnt != 0u || max_out_stk != 0u) {
            return x64_frame_ver_err(diags, fn, "frameless function has frame=%u saved=%u out_stk=%u",
                                     g->frame_size, g->saved_cnt, max_out_stk);
        }
        return true;
    }
    uint64_t saved_bytes = (uint64_t)g->saved_cnt * 8u;
    uint64_t total_below = saved_bytes + (uint64_t)g->frame_size;
    if ((total_below & 15u) != 0u) {
        return x64_frame_ver_err(diags, fn, "total_below=%llu not 16-byte aligned (saved=%llu frame=%u)",
                                 (unsigned long long)total_below, (unsigned long long)saved_bytes,
                                 g->frame_size);
    }
    if (is_win && has_calls && max_out_stk < 32u) {
        return x64_frame_ver_err(diags, fn, "Win64 caller missing 32B home space (max_out_stk=%u)",
                                 max_out_stk);
    }
    X64FrameSpan fixed[6];
    uint32_t fcnt = 0u;
    if (saved_bytes > 0u) {
        fixed[fcnt].lo = 0u; fixed[fcnt].hi = saved_bytes; fixed[fcnt].name = "saved_regs"; fcnt++;
    }
    if (has_sret) {
        if (g->sret_off < 8) {
            return x64_frame_ver_err(diags, fn, "invalid sret_off=%d", g->sret_off);
        }
        fixed[fcnt].lo = (uint64_t)g->sret_off - 8u;
        fixed[fcnt].hi = (uint64_t)g->sret_off;
        fixed[fcnt].name = "sret";
        fcnt++;
    }
    if (needs_scratch16) {
        if (g->scratch16_off < 16) {
            return x64_frame_ver_err(diags, fn, "invalid scratch16_off=%d", g->scratch16_off);
        }
        fixed[fcnt].lo = (uint64_t)g->scratch16_off - 16u;
        fixed[fcnt].hi = (uint64_t)g->scratch16_off;
        fixed[fcnt].name = "scratch16";
        fcnt++;
    }
    if (fn->is_variadic && !is_win) {
        if (g->va_save_off < 176) {
            return x64_frame_ver_err(diags, fn, "invalid va_save_off=%d", g->va_save_off);
        }
        fixed[fcnt].lo = (uint64_t)g->va_save_off - 176u;
        fixed[fcnt].hi = (uint64_t)g->va_save_off;
        fixed[fcnt].name = "va_save";
        fcnt++;
    }
    if (max_out_stk > 0u) {
        if ((uint64_t)max_out_stk > total_below) {
            return x64_frame_ver_err(diags, fn, "max_out_stk=%u exceeds total_below=%llu",
                                     max_out_stk, (unsigned long long)total_below);
        }
        fixed[fcnt].lo = total_below - (uint64_t)max_out_stk;
        fixed[fcnt].hi = total_below;
        fixed[fcnt].name = "out_arg";
        fcnt++;
    }
    for (uint32_t i = 0u; i < fcnt; i++) {
        if (fixed[i].hi > total_below) {
            return x64_frame_ver_err(diags, fn, "region '%s' [%llu,%llu) exceeds total_below=%llu",
                                     fixed[i].name, (unsigned long long)fixed[i].lo,
                                     (unsigned long long)fixed[i].hi, (unsigned long long)total_below);
        }
        for (uint32_t j = i + 1u; j < fcnt; j++) {
            if (fixed[i].lo < fixed[j].hi && fixed[j].lo < fixed[i].hi) {
                return x64_frame_ver_err(diags, fn, "regions '%s' [%llu,%llu) and '%s' [%llu,%llu) overlap",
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
    for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
        for (uint32_t cur = fn->blocks[bi].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_ALLOCA || g->alloca_off[cur] <= 0) { continue; }
            uint64_t al = ins->a > 8u ? (uint64_t)ins->a : 8u;
            uint64_t sz = ins->imm_u64 > 0u ? ins->imm_u64 : 1u;
            uint64_t eff = (al > 16u && (al & (al - 1u)) == 0u) ? (sz + (al - 16u)) : sz;
            uint64_t hi = (uint64_t)g->alloca_off[cur];
            if (hi < eff || hi > total_below) {
                return x64_frame_ver_err(diags, fn, "alloca v%u hi=%llu eff=%llu outside total_below=%llu",
                                         cur, (unsigned long long)hi, (unsigned long long)eff,
                                         (unsigned long long)total_below);
            }
            uint64_t lo = hi - eff;
            if (lo < prev_al_hi) {
                return x64_frame_ver_err(diags, fn, "alloca v%u [%llu,%llu) overlaps prior alloca (hi=%llu)",
                                         cur, (unsigned long long)lo, (unsigned long long)hi,
                                         (unsigned long long)prev_al_hi);
            }
            prev_al_hi = hi;
            for (uint32_t k = 0u; k < fcnt; k++) {
                if (lo < fixed[k].hi && fixed[k].lo < hi) {
                    return x64_frame_ver_err(diags, fn, "alloca v%u [%llu,%llu) overlaps '%s' [%llu,%llu)",
                                             cur, (unsigned long long)lo, (unsigned long long)hi,
                                             fixed[k].name, (unsigned long long)fixed[k].lo,
                                             (unsigned long long)fixed[k].hi);
                }
            }
            if (lo < alloca_min) { alloca_min = lo; }
            if (hi > alloca_max) { alloca_max = hi; }
        }
    }
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        if (g->val_off[i] <= 0) { continue; }
        ZeusIrType ity = (ZeusIrType)fn->insts[i].type;
        uint64_t vsz = zeus_ir_type_is_vec256(ity) ? 32u : (zeus_ir_type_is_vec(ity) ? 16u : 8u);
        uint64_t hi = (uint64_t)g->val_off[i];
        if (hi < vsz || hi > total_below) {
            return x64_frame_ver_err(diags, fn, "spill v%u hi=%llu sz=%llu outside total_below=%llu",
                                     i, (unsigned long long)hi, (unsigned long long)vsz,
                                     (unsigned long long)total_below);
        }
        uint64_t lo = hi - vsz;
        for (uint32_t k = 0u; k < fcnt; k++) {
            if (lo < fixed[k].hi && fixed[k].lo < hi) {
                return x64_frame_ver_err(diags, fn, "spill v%u [%llu,%llu) overlaps '%s' [%llu,%llu)",
                                         i, (unsigned long long)lo, (unsigned long long)hi,
                                         fixed[k].name, (unsigned long long)fixed[k].lo,
                                         (unsigned long long)fixed[k].hi);
            }
        }
        if (alloca_min < alloca_max && lo < alloca_max && alloca_min < hi) {
            return x64_frame_ver_err(diags, fn, "spill v%u [%llu,%llu) overlaps alloca band [%llu,%llu)",
                                     i, (unsigned long long)lo, (unsigned long long)hi,
                                     (unsigned long long)alloca_min, (unsigned long long)alloca_max);
        }
    }
    return true;
}

static bool x64_frame_err(const ZeusIrFunc *fn, ZeusDiagList *diags) {
    if (diags != NULL) {
        ZeusSourceLoc loc = {fn->name.ptr != NULL ? fn->name.ptr : "<x86_64>", 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "x86_64 stack frame exceeds 2 GiB limit in '%s'",
                       fn->name.ptr != NULL ? fn->name.ptr : "<anon>");
    }
    return false;
}

static bool x64_frame_alloc(uint64_t *below_rbp, uint64_t size, uint64_t align,
                            const ZeusIrFunc *fn, ZeusDiagList *diags, int32_t *out_off) {
    uint64_t next = 0u;
    if (!zeus_align_up_u64(*below_rbp, align, &next) ||
        !zeus_add_u64(next, size, &next) ||
        next > (uint64_t)INT32_MAX) {
        return x64_frame_err(fn, diags);
    }
    *below_rbp = next;
    *out_off = (int32_t)next;
    return true;
}

static bool emit_x64_function(const ZeusIrFunc *fn, const ZeusTarget *target,
                              ZeusOptLevel opt_level, uint16_t inline_math_mask,
                              ZeusDiagList *diags, ZeusObjImage *obj) {
    if (!zeus_buf_align_zero(&obj->text, 16u)) { return false; }
    uint32_t fn_code_off = (uint32_t)obj->text.len;
    uint32_t fn_prolog_end = fn_code_off;
    uint32_t f_sidx = zeus_obj_define_sym(obj, fn->name, ZEUS_SEC_TEXT, obj->text.len, !fn->is_static);
    if (fn->is_weak) { obj->syms[f_sidx].is_weak = true; }
    if (fn->visibility == 2u) { obj->syms[f_sidx].is_hidden = true; obj->syms[f_sidx].vis_explicit = true; }
    else if (fn->visibility == 3u) { obj->syms[f_sidx].is_protected = true; obj->syms[f_sidx].vis_explicit = true; }
    else if (fn->visibility == 1u) { obj->syms[f_sidx].vis_explicit = true; }
    if (obj->emit_debug_info && fn->src_line > 0u) {
        (void)zeus_obj_add_line(obj, fn_code_off, fn->src_line);
    }

    X64FnGen g;
    memset(&g, 0, sizeof(g));
    g.fn = fn;
    g.target = target;
    g.opt_level = opt_level;
    g.inline_math_mask = inline_math_mask;
    g.obj = obj;

    uint32_t ninst = fn->inst_count > 0u ? fn->inst_count : 1u;
    uint32_t nbb = fn->block_count > 0u ? fn->block_count : 1u;
    g.val_reg = (int8_t *)malloc(ninst * sizeof(int8_t));
    g.val_xmm = (int8_t *)malloc(ninst * sizeof(int8_t));
    g.use_cnt = (uint32_t *)calloc(ninst, sizeof(uint32_t));
    g.skip_inst = (uint8_t *)calloc(ninst, sizeof(uint8_t));
    g.val_off = (int32_t *)calloc(ninst, sizeof(int32_t));
    g.alloca_off = (int32_t *)calloc(ninst, sizeof(int32_t));
    g.bb_off = (size_t *)calloc(nbb + 3u, sizeof(size_t));
    g.shrink_fast_bb = ZEUS_IR_NONE;
    g.shrink_slow_bb = ZEUS_IR_NONE;
    g.shrink_prolog_bb = ZEUS_IR_NONE;
    g.shrink_fast_stub_bb = ZEUS_IR_NONE;
    g.sw_dup_hdr = ZEUS_IR_NONE;
    g.sw_dup_mid = ZEUS_IR_NONE;
    g.sw_dup_slow = ZEUS_IR_NONE;
    g.sw_dup_bb = ZEUS_IR_NONE;
    g.sw_dup_jtab_off = SIZE_MAX;
    g.fn_start_off = obj->text.len;
    X64ArgLoc *param_locs = fn->param_count > 0u
                                ? (X64ArgLoc *)calloc(fn->param_count, sizeof(X64ArgLoc))
                                : NULL;
    if (g.val_reg == NULL || g.val_xmm == NULL || g.use_cnt == NULL || g.skip_inst == NULL ||
        g.val_off == NULL || g.alloca_off == NULL || g.bb_off == NULL ||
        (fn->param_count > 0u && param_locs == NULL)) {
        free(g.val_reg); free(g.val_xmm); free(g.use_cnt); free(g.skip_inst);
        free(g.val_off); free(g.alloca_off); free(g.bb_off); free(param_locs);
        return false;
    }
    g.shrink_param_locs = param_locs;

    bool ok = false;
    bool is_win = (target->abi == ZEUS_ABI_X86_64_WIN64);
    bool has_sret = (fn->ret_abi.kind == ABI_STRUCT_INDIRECT);
    g.is_win = is_win;
    g.has_sret = has_sret;

    /* Compute exact use counts (for cmp+br and [base+disp] folding even at -O0) */
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        g.val_reg[i] = -1;
        g.val_xmm[i] = -1;
    }
    for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
        for (uint32_t id = fn->blocks[bi].first_inst; id != ZEUS_IR_NONE; id = fn->insts[id].next_inst) {
            const ZeusIrInst *ins = &fn->insts[id];
            uint32_t ops[3] = {
                ins->a, ins->b,
                (ins->op == IR_SELECT || ins->op == IR_VSELECT || ins->op == IR_CAS ||
                 ins->op == IR_ATOMIC_CAS16 || ins->op == IR_CPUID) ? ins->c : ZEUS_IR_NONE
            };
            if (ins->op == IR_JMP) { ops[0] = ZEUS_IR_NONE; }
            else if (ins->op == IR_BR) { ops[1] = ZEUS_IR_NONE; }
            else if (ins->op == IR_SWITCH || ins->op == IR_INDIRECT_BR) { ops[1] = ZEUS_IR_NONE; }
            else if (ins->op == IR_ALLOCA) { ops[0] = ZEUS_IR_NONE; }
            for (int k = 0; k < 3; k++) {
                if (ops[k] < fn->inst_count) { g.use_cnt[ops[k]]++; }
            }
            if (ins->op == IR_CALL) {
                if (ins->call_ret_ptr < fn->inst_count) { g.use_cnt[ins->call_ret_ptr]++; }
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    uint32_t u = fn->arg_pool[ins->arg_start + k];
                    if (u < fn->inst_count) { g.use_cnt[u]++; }
                }
            } else if (ins->op == IR_PHI) {
                for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                    uint32_t u = fn->arg_pool[ins->arg_start + k + 1u];
                    if (u < fn->inst_count) { g.use_cnt[u]++; }
                }
            }
        }
    }

    ZeusRegAlloc xra;
    memset(&xra, 0, sizeof(xra));
    bool has_ra = false;
    if (opt_level >= ZEUS_OPT_O1 && fn->inst_count > 0u) {
        if (!zeus_regalloc_x86_64(fn, target, inline_math_mask, NULL, &xra)) { goto fail; }
        has_ra = true;
#if defined(ZEUS_DEBUG) || !defined(NDEBUG)
        bool verify_ra = true;
#else
        bool verify_ra = obj->verify_ir;
#endif
        if (verify_ra && !zeus_regalloc_verify(fn, target, inline_math_mask, &xra, diags)) {
            goto fail;
        }
        for (uint32_t i = 0u; i < fn->inst_count; i++) {
            if (xra.reg[i] >= 0) {
                if (xra.is_fp[i]) { g.val_xmm[i] = xra.reg[i]; }
                else { g.val_reg[i] = xra.reg[i]; }
            }
        }
        static const uint32_t k_all_callee[7] = {
            X64_RBX, X64_R12, X64_R13, X64_R14, X64_R15, X64_RSI, X64_RDI
        };
        uint32_t n_cg = is_win ? 7u : 5u;
        for (uint32_t r = 0u; r < n_cg; r++) {
            if ((xra.callee_gp_mask & (1u << k_all_callee[r])) != 0u) {
                g.saved_regs[g.saved_cnt++] = k_all_callee[r];
            }
        }
    }

    uint32_t fixed_in_stk = zeus_x64_compute_arg_locs(target, has_sret, fn->param_abis, fn->param_count,
                                                 false, fn->param_count, param_locs,
                                                 &g.va_fixed_ngp, &g.va_fixed_nfp);
    g.va_caller_stk = 16u + (is_win ? 0u : fixed_in_stk);
    g.va_win_fixed_stk = fixed_in_stk;

    /* Compute max outgoing call stack bytes & whether scratch16 / calls exist */
    bool has_calls = false;
    bool needs_scratch16 = (fn->ret_abi.kind == ABI_STRUCT_REGS);
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        if (fn->param_abis[i].kind != ABI_SCALAR) { needs_scratch16 = true; }
    }
    uint32_t max_out_stk = 0u;
    for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
        for (uint32_t cur = fn->blocks[bi].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_VSMUL_SUM) {
                needs_scratch16 = true;
                continue;
            }
            if (ins->op == IR_TLS_ADDR) {
                has_calls = true;
                if (is_win && max_out_stk < 32u) { max_out_stk = 32u; }
                continue;
            }
            if (ins->op != IR_CALL) { continue; }
            if (zeus_match_inline_math_call(fn, ins, target, inline_math_mask) != 0) {
                continue;
            }
            if (ins->sym.ptr != NULL && strncmp(ins->sym.ptr, "__zeus_f80_", 11u) == 0) {
                needs_scratch16 = true;
                continue;
            }
            has_calls = true;
            if (is_win && max_out_stk < 32u) { max_out_stk = 32u; }
            if (ins->call->ret_abi.kind == ABI_STRUCT_REGS) { needs_scratch16 = true; }
            for (uint32_t k = 0u; k < ins->arg_count; k++) {
                if (ins->call->arg_abis[k].kind == ABI_STRUCT_REGS) { needs_scratch16 = true; }
            }
            bool csret = (ins->call->ret_abi.kind == ABI_STRUCT_INDIRECT);
            uint32_t cb = zeus_x64_compute_arg_locs(target, csret, ins->call->arg_abis, ins->arg_count,
                                               ins->call->is_variadic, ins->call->fixed_arg_count,
                                               NULL, NULL, NULL);
            if (cb > max_out_stk) { max_out_stk = cb; }
        }
    }

    /* Frame layout below RBP */
    uint64_t below_rbp = (uint64_t)g.saved_cnt * 8u;
    if (has_sret) {
        if (!x64_frame_alloc(&below_rbp, 8u, 8u, fn, diags, &g.sret_off)) { goto fail; }
    }
    if (needs_scratch16) {
        if (!x64_frame_alloc(&below_rbp, 16u, 16u, fn, diags, &g.scratch16_off)) { goto fail; }
    }

    if (fn->is_variadic && !is_win) {
        if (!x64_frame_alloc(&below_rbp, 176u, 16u, fn, diags, &g.va_save_off)) { goto fail; }
    }

    /* Allocas */
    bool has_allocas = false;
    for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
        for (uint32_t cur = fn->blocks[bi].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_ALLOCA) {
                has_allocas = true;
                uint64_t al = ins->a > 8u ? (uint64_t)ins->a : 8u;
                uint64_t sz = ins->imm_u64 > 0u ? ins->imm_u64 : 1u;
                uint64_t sum = 0u;
                uint64_t next_rbp = 0u;
                bool frame_ok = false;
                if (al > 16u && (al & (al - 1u)) == 0u) {
                    frame_ok = zeus_add_u64(below_rbp, sz, &sum) &&
                               zeus_add_u64(sum, al - 16u, &sum) &&
                               zeus_align_up_u64(sum, 16u, &next_rbp);
                } else {
                    frame_ok = zeus_add_u64(below_rbp, sz, &sum) &&
                               zeus_align_up_u64(sum, al, &next_rbp);
                }
                if (!frame_ok || next_rbp > (uint64_t)INT32_MAX) {
                    (void)x64_frame_err(fn, diags);
                    goto fail;
                }
                below_rbp = next_rbp;
                g.alloca_off[cur] = (int32_t)below_rbp;
            }
        }
    }

    if (!zeus_x64_premark_fusions(&g, has_ra)) { goto fail; }

    /* Recompute actually-used callee-saved GP regs AFTER fusion pre-marking so regs
     * originally assigned only to folded SIB/address ops don't emit dead push/pop! */
    if (has_ra && g.saved_cnt > 0u) {
        uint32_t used_callee_mask = 0u;
        for (uint32_t i = 0u; i < fn->inst_count; i++) {
            if (g.skip_inst[i] == 1u || g.val_reg[i] < 0) { continue; }
            used_callee_mask |= (1u << (uint32_t)g.val_reg[i]);
        }
        uint32_t old_saved_cnt = g.saved_cnt;
        g.saved_cnt = 0u;
        static const uint32_t k_all_callee2[7] = {
            X64_RBX, X64_R12, X64_R13, X64_R14, X64_R15, X64_RSI, X64_RDI
        };
        uint32_t n_cg = is_win ? 7u : 5u;
        for (uint32_t r = 0u; r < n_cg; r++) {
            if ((used_callee_mask & (1u << k_all_callee2[r])) != 0u) {
                g.saved_regs[g.saved_cnt++] = k_all_callee2[r];
            }
        }
        if (g.saved_cnt == 0u && below_rbp == (uint64_t)old_saved_cnt * 8u) {
            below_rbp = 0u;
        }
    }

    /* Detect 256-bit AVX2 YMM usage (for vzeroupper hygiene & 32-byte spill slots) */
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        if (zeus_ir_type_is_vec256((ZeusIrType)fn->insts[i].type)) {
            g.uses_ymm256 = true;
            break;
        }
    }

    /* Spill slots for non-register SSA values (colored slot reuse when regalloc ran!) */
    if (has_ra && xra.spill_slot_count > 0u) {
        int32_t *slot_off = (int32_t *)calloc(xra.spill_slot_count, sizeof(int32_t));
        uint8_t *slot_vec_sz = (uint8_t *)calloc(xra.spill_slot_count, 1u);
        if (slot_off == NULL || slot_vec_sz == NULL) {
            free(slot_off); free(slot_vec_sz);
            goto fail;
        }
        for (uint32_t i = 0u; i < fn->inst_count; i++) {
            uint32_t sl = xra.spill_slot[i];
            if (sl < xra.spill_slot_count) {
                ZeusIrType ity = (ZeusIrType)fn->insts[i].type;
                if (zeus_ir_type_is_vec256(ity)) {
                    slot_vec_sz[sl] = 32u;
                } else if (zeus_ir_type_is_vec(ity) && slot_vec_sz[sl] < 16u) {
                    slot_vec_sz[sl] = 16u;
                }
            }
        }
        for (uint32_t i = 0u; i < fn->inst_count; i++) {
            const ZeusIrInst *ins = &fn->insts[i];
            if (ins->type == IR_VOID || ins->op == IR_ALLOCA || ins->op == IR_CONST_I ||
                ins->op == IR_CONST_F || ins->op == IR_NOP || g.skip_inst[i] == 1u ||
                g.val_reg[i] >= 0 || g.val_xmm[i] >= 0 ||
                zeus_x64_is_remat_inttoptr_const(fn, i, NULL)) {
                continue;
            }
            if (ins->next_inst != ZEUS_IR_NONE &&
                fn->insts[ins->next_inst].op == IR_BR &&
                fn->insts[ins->next_inst].a == i &&
                zeus_x64_is_fused_cmp(&g, i, ins->next_inst)) {
                continue;
            }
            uint32_t sl = xra.spill_slot[i];
            if (sl < xra.spill_slot_count) {
                if (slot_off[sl] == 0) {
                    uint64_t sz = slot_vec_sz[sl] > 0u ? (uint64_t)slot_vec_sz[sl] : 8u;
                    uint64_t al = sz >= 16u ? 16u : 8u;
                    if (!x64_frame_alloc(&below_rbp, sz, al, fn, diags, &slot_off[sl])) {
                        free(slot_off);
                        free(slot_vec_sz);
                        goto fail;
                    }
                }
                g.val_off[i] = slot_off[sl];
            } else {
                uint64_t sz = zeus_ir_type_is_vec256((ZeusIrType)ins->type) ? 32u
                            : (zeus_ir_type_is_vec((ZeusIrType)ins->type) ? 16u : 8u);
                uint64_t al = sz >= 16u ? 16u : 8u;
                if (!x64_frame_alloc(&below_rbp, sz, al, fn, diags, &g.val_off[i])) {
                    free(slot_off);
                    free(slot_vec_sz);
                    goto fail;
                }
            }
        }
        free(slot_off);
        free(slot_vec_sz);
    } else {
        for (uint32_t i = 0u; i < fn->inst_count; i++) {
            const ZeusIrInst *ins = &fn->insts[i];
            if (ins->type == IR_VOID || ins->op == IR_ALLOCA || ins->op == IR_CONST_I ||
                ins->op == IR_CONST_F || ins->op == IR_NOP || g.skip_inst[i] == 1u ||
                g.val_reg[i] >= 0 || g.val_xmm[i] >= 0 ||
                zeus_x64_is_remat_inttoptr_const(fn, i, NULL)) {
                continue;
            }
            if (ins->next_inst != ZEUS_IR_NONE &&
                fn->insts[ins->next_inst].op == IR_BR &&
                fn->insts[ins->next_inst].a == i &&
                zeus_x64_is_fused_cmp(&g, i, ins->next_inst)) {
                continue;
            }
            if (zeus_ir_type_is_vec256((ZeusIrType)ins->type)) {
                if (!x64_frame_alloc(&below_rbp, 32u, 16u, fn, diags, &g.val_off[i])) { goto fail; }
                continue;
            }
            if (zeus_ir_type_is_vec((ZeusIrType)ins->type)) {
                if (!x64_frame_alloc(&below_rbp, 16u, 16u, fn, diags, &g.val_off[i])) { goto fail; }
                continue;
            }
            if (!x64_frame_alloc(&below_rbp, 8u, 8u, fn, diags, &g.val_off[i])) { goto fail; }
        }
    }

    bool has_frame_addr = false;
    bool has_setjmp = false;
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        if (fn->insts[i].op == IR_FRAME_ADDR) { has_frame_addr = true; }
        if (fn->insts[i].op == IR_CALL && fn->insts[i].sym.ptr != NULL) {
            const char *cn = fn->insts[i].sym.ptr;
            if (strcmp(cn, "setjmp") == 0 || strcmp(cn, "_setjmp") == 0 ||
                strcmp(cn, "_setjmpex") == 0 || strcmp(cn, "sigsetjmp") == 0 ||
                strcmp(cn, "__sigsetjmp") == 0 || strcmp(cn, "vfork") == 0) {
                has_setjmp = true;
            }
        }
    }
    g.has_setjmp = has_setjmp;
    g.has_allocas = has_allocas;
    g.is_frameless = (opt_level >= ZEUS_OPT_O1 && !has_calls && !fn->is_variadic &&
                      !fn->has_dyn_alloca &&
                      !has_sret && !has_frame_addr && fixed_in_stk == 0u &&
                      g.saved_cnt == 0u && below_rbp == 0u && max_out_stk == 0u);

    g.out_arg_size = align_u32(max_out_stk, 16u);
    uint64_t total_below_sum = 0u;
    uint64_t total_below64 = 0u;
    if (!zeus_add_u64(below_rbp, (uint64_t)max_out_stk, &total_below_sum) ||
        !zeus_align_up_u64(total_below_sum, 16u, &total_below64) ||
        total_below64 > (uint64_t)INT32_MAX) {
        (void)x64_frame_err(fn, diags);
        goto fail;
    }
    uint32_t total_below = (uint32_t)total_below64;
    g.frame_size = g.is_frameless ? 0u : (total_below - g.saved_cnt * 8u);
#if defined(ZEUS_DEBUG) || !defined(NDEBUG)
    bool verify_frame = true;
#else
    bool verify_frame = obj->verify_ir;
#endif
    if (verify_frame &&
        !x64_frame_verify(&g, fn, is_win, has_calls, has_sret, needs_scratch16,
                          max_out_stk, diags)) {
        goto fail;
    }

    /* Entry-block early-return shrink-wrapping (-O2):
     * Defer prologue & callee-saved pushes into slow_bb when bb0 + early-return fast_bb
     * only use caller-saved regs (e.g. recursive base cases like fib(n <= 1)). */
    uint32_t deferred_arg_mask = 0u;
    if (opt_level >= ZEUS_OPT_O2 && has_ra && !g.is_frameless && !fn->is_variadic &&
        !fn->has_dyn_alloca && !has_sret && !needs_scratch16 && !has_frame_addr &&
        fixed_in_stk == 0u && fn->ret_abi.kind == ABI_SCALAR && fn->block_count >= 3u) {
        uint32_t b0_last = fn->blocks[0].last_inst;
        if (b0_last != ZEUS_IR_NONE && fn->insts[b0_last].op == IR_BR) {
            uint32_t bt = fn->insts[b0_last].b;
            uint32_t bf = fn->insts[b0_last].c;
            if (bt != bf && bt != 0u && bf != 0u && bt < fn->block_count && bf < fn->block_count) {
                uint32_t *pcnt = (uint32_t *)calloc(fn->block_count, sizeof(uint32_t));
                if (pcnt != NULL) {
                    for (uint32_t pbi = 0u; pbi < fn->block_count; pbi++) {
                        uint32_t tl = fn->blocks[pbi].last_inst;
                        if (tl == ZEUS_IR_NONE) { continue; }
                        const ZeusIrInst *ti = &fn->insts[tl];
                        if (ti->op == IR_JMP && ti->a < fn->block_count) { pcnt[ti->a]++; }
                        else if (ti->op == IR_BR) {
                            if (ti->b < fn->block_count) { pcnt[ti->b]++; }
                            if (ti->c < fn->block_count) { pcnt[ti->c]++; }
                        } else if (ti->op == IR_SWITCH) {
                            if (ti->b < fn->block_count) { pcnt[ti->b]++; }
                            for (uint32_t k = 0u; k < ti->arg_count; k++) {
                                uint32_t tb = fn->arg_pool[ti->arg_start + k];
                                if (tb < fn->block_count) { pcnt[tb]++; }
                            }
                        }
                    }
                    bool args_ok = (fn->param_count <= 32u);
                    uint32_t def_gp = 0u, def_fp = 0u;
                    if (args_ok) {
                        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
                             cur = fn->insts[cur].next_inst) {
                            const ZeusIrInst *ai = &fn->insts[cur];
                            if (ai->op != IR_ARG) { continue; }
                            uint32_t idx = (uint32_t)ai->imm_u64;
                            if (idx >= fn->param_count || fn->param_abis[idx].kind != ABI_SCALAR) {
                                args_ok = false;
                                break;
                            }
                            const X64ArgLoc *al = &param_locs[idx];
                            if (al->kind != X64_ARG_GP && al->kind != X64_ARG_FP) {
                                args_ok = false;
                                break;
                            }
                            bool fp = (al->kind == X64_ARG_FP);
                            int8_t dst_r = fp ? g.val_xmm[cur] : g.val_reg[cur];
                            if (dst_r < 0 || zeus_x64_reg_is_callee_saved(dst_r, fp, is_win)) {
                                deferred_arg_mask |= (1u << idx);
                                if (fp) { def_fp |= (1u << al->reg[0]); }
                                else { def_gp |= (1u << al->reg[0]); }
                            }
                        }
                    }
                    if (args_ok &&
                        zeus_x64_block_is_frameless_safe(&g, 0u, deferred_arg_mask, def_gp, def_fp, false)) {
                        bool bt_ok = zeus_x64_block_is_frameless_safe(&g, bt, deferred_arg_mask, def_gp, def_fp, true) &&
                                     (pcnt[bt] == 1u || fn->blocks[bt].first_inst == fn->blocks[bt].last_inst);
                        bool bf_ok = zeus_x64_block_is_frameless_safe(&g, bf, deferred_arg_mask, def_gp, def_fp, true) &&
                                     (pcnt[bf] == 1u || fn->blocks[bf].first_inst == fn->blocks[bf].last_inst);
                        if (bt_ok) {
                            g.shrink_fast_bb = bt;
                            g.shrink_slow_bb = bf;
                            g.shrink_prolog_bb = fn->block_count + 1u;
                            if (pcnt[bt] > 1u) { g.shrink_fast_stub_bb = fn->block_count + 2u; }
                        } else if (bf_ok) {
                            g.shrink_fast_bb = bf;
                            g.shrink_slow_bb = bt;
                            g.shrink_prolog_bb = fn->block_count + 1u;
                            if (pcnt[bf] > 1u) { g.shrink_fast_stub_bb = fn->block_count + 2u; }
                        }
                        if (g.shrink_prolog_bb != ZEUS_IR_NONE) {
                            g.shrink_deferred_mask = deferred_arg_mask;
                        }
                    }
                    free(pcnt);
                }
            }
        }
    }

    /* Detect switch-dispatch interpreter loops (-O2) for per-case indirect branch duplication
     * sharing a single PC-relative jump table (eliminates BTB bottleneck in VM loops). */
    if (opt_level >= ZEUS_OPT_O2 && has_ra && !fn->has_indirect_br &&
        g.shrink_prolog_bb == ZEUS_IR_NONE && fn->block_count >= 10u &&
        fn->inst_count <= 8192u) {
        uint32_t best_sw = ZEUS_IR_NONE;
        uint32_t best_span = 15u;
        for (uint32_t sbi = 1u; sbi < fn->block_count; sbi++) {
            uint32_t tl = fn->blocks[sbi].last_inst;
            if (tl == ZEUS_IR_NONE || fn->insts[tl].op != IR_SWITCH) { continue; }
            const ZeusIrInst *swi = &fn->insts[tl];
            if (swi->arg_count > best_span && swi->arg_count <= 128u) {
                bool cases_ok = true;
                for (uint32_t k = 0u; k < swi->arg_count; k++) {
                    if (zeus_x64_has_phi_moves(&g, sbi, fn->arg_pool[swi->arg_start + k])) {
                        cases_ok = false;
                        break;
                    }
                }
                if (!cases_ok) { continue; }
                uint32_t cnt = 0u;
                bool bok = true;
                for (uint32_t c = fn->blocks[sbi].first_inst; c != ZEUS_IR_NONE && c != tl;
                     c = fn->insts[c].next_inst) {
                    const ZeusIrInst *ci = &fn->insts[c];
                    if (ci->op == IR_PHI || ci->op == IR_NOP) { continue; }
                    if (ci->op == IR_CALL || ci->op == IR_STORE || ci->op == IR_ALLOCA ||
                        ci->op == IR_DYN_ALLOCA || ci->op == IR_VA_START || ci->op == IR_VA_ARG ||
                        ci->op == IR_BLOCK_ADDR || zeus_ir_op_is_atomic((ZeusIrOp)ci->op) ||
                        (ci->op == IR_LOAD && ci->is_volatile)) {
                        bok = false;
                        break;
                    }
                    if (++cnt > 16u) { bok = false; break; }
                }
                if (bok) {
                    best_sw = sbi;
                    best_span = swi->arg_count;
                }
            }
        }
        if (best_sw != ZEUS_IR_NONE) {
            uint32_t direct_back = 0u;
            for (uint32_t sbi = best_sw + 1u; sbi < fn->block_count; sbi++) {
                uint32_t tl = fn->blocks[sbi].last_inst;
                if (tl != ZEUS_IR_NONE && fn->insts[tl].op == IR_JMP &&
                    fn->insts[tl].a == best_sw) {
                    direct_back++;
                }
            }
            if (direct_back >= 8u) {
                g.sw_dup_hdr = best_sw;
                g.sw_dup_bb = best_sw;
            } else if (!zeus_x64_bb_starts_with_phi(fn, best_sw)) {
                for (uint32_t hb = 1u; hb < best_sw; hb++) {
                    uint32_t hl = fn->blocks[hb].last_inst;
                    if (hl == ZEUS_IR_NONE || fn->insts[hl].op != IR_BR) { continue; }
                    uint32_t t_bb = fn->insts[hl].b;
                    uint32_t f_bb = fn->insts[hl].c;
                    if (t_bb == f_bb || t_bb >= fn->block_count || f_bb >= fn->block_count) { continue; }
                    uint32_t cand_mid = ZEUS_IR_NONE, cand_slow = ZEUS_IR_NONE;
                    bool match_guard = false;
                    if (t_bb == best_sw) { cand_slow = f_bb; match_guard = true; }
                    else if (f_bb == best_sw) { cand_slow = t_bb; match_guard = true; }
                    else {
                        uint32_t pair[2] = { t_bb, f_bb };
                        uint32_t other[2] = { f_bb, t_bb };
                        for (int k = 0; k < 2; k++) {
                            uint32_t mb = pair[k];
                            uint32_t mf = fn->blocks[mb].first_inst;
                            uint32_t ml = fn->blocks[mb].last_inst;
                            if (mf != ZEUS_IR_NONE && mf == ml && fn->insts[ml].op == IR_JMP &&
                                fn->insts[ml].a == best_sw && !zeus_x64_bb_starts_with_phi(fn, mb)) {
                                cand_mid = mb;
                                cand_slow = other[k];
                                match_guard = true;
                                break;
                            }
                        }
                    }
                    if (!match_guard || zeus_x64_bb_starts_with_phi(fn, cand_slow)) { continue; }
                    uint32_t hcnt = 0u;
                    bool hok = true;
                    for (uint32_t c = fn->blocks[hb].first_inst; c != ZEUS_IR_NONE && c != hl;
                         c = fn->insts[c].next_inst) {
                        const ZeusIrInst *ci = &fn->insts[c];
                        if (ci->op == IR_PHI || ci->op == IR_NOP) { continue; }
                        if (ci->op == IR_CALL || ci->op == IR_STORE || ci->op == IR_ALLOCA ||
                            ci->op == IR_DYN_ALLOCA || ci->op == IR_VA_START || ci->op == IR_VA_ARG ||
                            ci->op == IR_BLOCK_ADDR || zeus_ir_op_is_atomic((ZeusIrOp)ci->op) ||
                            (ci->op == IR_LOAD && ci->is_volatile)) {
                            hok = false;
                            break;
                        }
                        if (++hcnt > 4u) { hok = false; break; }
                    }
                    if (!hok) { continue; }
                    uint32_t hback = 0u;
                    for (uint32_t sbi = hb + 1u; sbi < fn->block_count; sbi++) {
                        uint32_t tl = fn->blocks[sbi].last_inst;
                        if (tl != ZEUS_IR_NONE && fn->insts[tl].op == IR_JMP &&
                            fn->insts[tl].a == hb) {
                            hback++;
                        }
                    }
                    if (hback >= 8u) {
                        g.sw_dup_hdr = hb;
                        g.sw_dup_mid = cand_mid;
                        g.sw_dup_slow = cand_slow;
                        g.sw_dup_bb = best_sw;
                        break;
                    }
                }
            }
        }
    }

    ZeusBuf *b = &obj->text;

    /* 1. Prologue (omitted for frameless leaf functions, deferred to shrink_prolog_bb when shrink-wrapping!) */
    if (!g.is_frameless && g.shrink_slow_bb == ZEUS_IR_NONE) {
        if (!zeus_x64_emit_prologue_body(&g)) { goto fail; }
        fn_prolog_end = (uint32_t)b->len;
    }

    /* Save hidden sret pointer */
    if (has_sret) {
        uint32_t sret_reg = is_win ? X64_RCX : X64_RDI;
        if (!x64_store_mem(b, 8u, sret_reg, X64_RBP, -g.sret_off)) { goto fail; }
    }

    /* Save incoming variadic registers */
    if (fn->is_variadic) {
        if (is_win) {
            for (uint32_t r = 0u; r < 4u; r++) {
                if (!x64_store_mem(b, 8u, zeus_x64_win64_gp_args[r], X64_RBP, 16 + (int32_t)(r * 8u))) {
                    goto fail;
                }
            }
        } else {
            for (uint32_t r = 0u; r < 6u; r++) {
                if (!x64_store_mem(b, 8u, zeus_x64_sysv_gp_args[r], X64_RBP,
                                   -g.va_save_off + (int32_t)(r * 8u))) {
                    goto fail;
                }
            }
            for (uint32_t r = 0u; r < 8u; r++) {
                if (!x64_store_fp(b, true, r, X64_RBP,
                                  -g.va_save_off + 48 + (int32_t)(r * 16u))) {
                    goto fail;
                }
            }
        }
    }

    /* Save incoming fixed parameters into their SSA destinations / allocas.
     * Emit in 5 interference-free phases so register-allocated destinations
     * (e.g. arg0 -> R9 when arg2 arrives in R9 on Win64 sret) never clobber
     * unread incoming argument registers. */
    uint8_t gp_src[16], gp_dst[16];
    uint32_t gp_cnt = 0u;
    uint8_t fp_src[16], fp_dst[16];
    bool fp_f64[16];
    uint32_t fp_cnt = 0u;
    uint32_t gp2xmm_ids[16];
    uint8_t gp2xmm_src[16];
    uint32_t gp2xmm_cnt = 0u;
    uint32_t stk_ids[32];
    uint32_t stk_idx[32];
    uint32_t stk_cnt = 0u;

    /* Phase 1: aggregate params and stack-spilled register-incoming scalar params */
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op != IR_ARG) { continue; }
        uint32_t idx = (uint32_t)ins->imm_u64;
        if (g.shrink_slow_bb != ZEUS_IR_NONE && idx < 32u &&
            (deferred_arg_mask & (1u << idx)) != 0u) {
            continue;
        }
        const X64ArgLoc *pl = &param_locs[idx];
        const ZeusAbiType *pa = &fn->param_abis[idx];

        if (pa->kind == ABI_SCALAR) {
            if (pl->kind == X64_ARG_GP) {
                if (g.val_reg[cur] >= 0) {
                    if ((uint32_t)g.val_reg[cur] != pl->reg[0] && gp_cnt < 16u) {
                        gp_src[gp_cnt] = (uint8_t)pl->reg[0];
                        gp_dst[gp_cnt] = (uint8_t)g.val_reg[cur];
                        gp_cnt++;
                    }
                } else if (g.val_xmm[cur] >= 0) {
                    if (gp2xmm_cnt < 16u) {
                        gp2xmm_ids[gp2xmm_cnt] = cur;
                        gp2xmm_src[gp2xmm_cnt] = (uint8_t)pl->reg[0];
                        gp2xmm_cnt++;
                    }
                } else {
                    if (!zeus_x64_store_val_gp(&g, cur, pl->reg[0])) { goto fail; }
                }
            } else if (pl->kind == X64_ARG_FP) {
                if (g.val_xmm[cur] >= 0) {
                    if ((uint32_t)g.val_xmm[cur] != pl->reg[0] && fp_cnt < 16u) {
                        fp_src[fp_cnt] = (uint8_t)pl->reg[0];
                        fp_dst[fp_cnt] = (uint8_t)g.val_xmm[cur];
                        fp_f64[fp_cnt] = pl->is_f64;
                        fp_cnt++;
                    }
                } else {
                    if (!zeus_x64_store_val_fp(&g, cur, pl->is_f64, pl->reg[0])) { goto fail; }
                }
            } else {
                if (stk_cnt < 32u) {
                    stk_ids[stk_cnt] = cur;
                    stk_idx[stk_cnt] = idx;
                    stk_cnt++;
                } else {
                    int32_t coff = 16 + (int32_t)pl->stack_off;
                    if (zeus_ir_type_is_float((ZeusIrType)ins->type)) {
                        if (!x64_load_fp(b, pl->is_f64, X64_XMM0, X64_RBP, coff) ||
                            !zeus_x64_store_val_fp(&g, cur, pl->is_f64, X64_XMM0)) {
                            goto fail;
                        }
                    } else {
                        if (!x64_load_mem(b, 8u, false, X64_RAX, X64_RBP, coff) ||
                            !zeus_x64_store_val_gp(&g, cur, X64_RAX)) {
                            goto fail;
                        }
                    }
                }
            }
        } else {
            /* Aggregate parameter -> copy into callee's alloca slot ins->a */
            if (!zeus_x64_load_val_gp(&g, ins->a, X64_R10)) { goto fail; }
            if (pl->kind == X64_ARG_SYSV_STRUCT) {
                for (uint32_t e = 0u; e < pl->eb_cnt; e++) {
                    if (pl->eb_cls[e] == 3u) {
                        if (!x64_movdqu_store(b, pl->reg[e], X64_RBP, -g.scratch16_off)) {
                            goto fail;
                        }
                    } else if (pl->eb_cls[e] == 2u) {
                        if (!x64_store_fp(b, true, pl->reg[e], X64_RBP,
                                          -g.scratch16_off + (int32_t)(e * 8u))) {
                            goto fail;
                        }
                    } else {
                        if (!x64_store_mem(b, 8u, pl->reg[e], X64_RBP,
                                           -g.scratch16_off + (int32_t)(e * 8u))) {
                            goto fail;
                        }
                    }
                }
                if (!x64_lea_mem(b, X64_RAX, X64_RBP, -g.scratch16_off) ||
                    !zeus_x64_emit_memcpy_inline(b, X64_R10, X64_RAX, pl->size)) {
                    goto fail;
                }
            } else if (pl->kind == X64_ARG_GP) {
                if (!x64_store_mem(b, 8u, pl->reg[0], X64_RBP, -g.scratch16_off) ||
                    !x64_lea_mem(b, X64_RAX, X64_RBP, -g.scratch16_off) ||
                    !zeus_x64_emit_memcpy_inline(b, X64_R10, X64_RAX, pl->size)) {
                    goto fail;
                }
            } else if (pl->kind == X64_ARG_WIN_PTR) {
                if (!zeus_x64_emit_memcpy_inline(b, X64_R10, pl->reg[0], pl->size)) { goto fail; }
            } else if (pl->kind == X64_ARG_STACK_SCALAR) {
                if (!x64_load_mem(b, 8u, false, X64_RAX, X64_RBP, 16 + (int32_t)pl->stack_off) ||
                    !zeus_x64_emit_memcpy_inline(b, X64_R10, X64_RAX, pl->size)) {
                    goto fail;
                }
            } else {
                if (!x64_lea_mem(b, X64_RAX, X64_RBP, 16 + (int32_t)pl->stack_off) ||
                    !zeus_x64_emit_memcpy_inline(b, X64_R10, X64_RAX, pl->size)) {
                    goto fail;
                }
            }
        }
    }

    /* Phase 2: parallel copy of FP register-to-register scalar parameters
     * (XMM0/XMM1 are never allocated as destinations; pick whichever is not live in fp_src,
     *  or spill via stack if both are live in a cycle). */
    while (fp_cnt > 0u) {
        int ready = -1;
        for (uint32_t i = 0u; i < fp_cnt; i++) {
            bool blocked = false;
            for (uint32_t j = 0u; j < fp_cnt; j++) {
                if (j != i && fp_src[j] == fp_dst[i]) { blocked = true; break; }
            }
            if (!blocked) { ready = (int)i; break; }
        }
        if (ready >= 0) {
            uint32_t ri = (uint32_t)ready;
            if (!x64_movfp_rr(b, fp_f64[ri], fp_dst[ri], fp_src[ri])) { goto fail; }
            fp_src[ri] = fp_src[fp_cnt - 1u];
            fp_dst[ri] = fp_dst[fp_cnt - 1u];
            fp_f64[ri] = fp_f64[fp_cnt - 1u];
            fp_cnt--;
        } else {
            uint8_t saved = fp_src[0];
            uint32_t scr = X64_XMM0;
            bool scr_busy = false;
            for (uint32_t i = 0u; i < fp_cnt; i++) {
                if (fp_src[i] == scr || fp_dst[i] == scr) { scr_busy = true; break; }
            }
            if (scr_busy) {
                scr = X64_XMM1;
                scr_busy = false;
                for (uint32_t i = 0u; i < fp_cnt; i++) {
                    if (fp_src[i] == scr || fp_dst[i] == scr) { scr_busy = true; break; }
                }
            }
            if (!scr_busy) {
                if (!x64_movfp_rr(b, true, scr, saved)) { goto fail; }
                for (uint32_t i = 0u; i < fp_cnt; i++) {
                    if (fp_src[i] == saved) { fp_src[i] = (uint8_t)scr; }
                }
            } else {
                /* Both XMM0 & XMM1 are in remaining moves: temporarily break cycle via stack */
                if (!x64_sub_ri32(b, true, X64_RSP, 16) ||
                    !x64_store_fp(b, true, saved, X64_RSP, 0)) { goto fail; }
                uint8_t cur_d = saved;
                for (;;) {
                    int next_i = -1;
                    for (uint32_t i = 0u; i < fp_cnt; i++) {
                        if (fp_dst[i] == cur_d) { next_i = (int)i; break; }
                    }
                    if (next_i < 0) { break; }
                    uint32_t ni = (uint32_t)next_i;
                    uint8_t s_reg = fp_src[ni];
                    bool is_f64_m = fp_f64[ni];
                    fp_src[ni] = fp_src[fp_cnt - 1u];
                    fp_dst[ni] = fp_dst[fp_cnt - 1u];
                    fp_f64[ni] = fp_f64[fp_cnt - 1u];
                    fp_cnt--;
                    if (s_reg == saved) {
                        if (!x64_load_fp(b, is_f64_m, cur_d, X64_RSP, 0)) { goto fail; }
                        break;
                    }
                    if (!x64_movfp_rr(b, is_f64_m, cur_d, s_reg)) { goto fail; }
                    cur_d = s_reg;
                }
                if (!x64_add_ri32(b, true, X64_RSP, 16)) { goto fail; }
            }
        }
    }

    /* Phase 3: GP-to-XMM scalar parameters (safe after FP params moved, before GP moves) */
    for (uint32_t i = 0u; i < gp2xmm_cnt; i++) {
        if (!zeus_x64_store_val_gp(&g, gp2xmm_ids[i], gp2xmm_src[i])) { goto fail; }
    }

    /* Phase 4: parallel copy of GP register-to-register scalar parameters (scratch: RAX) */
    while (gp_cnt > 0u) {
        int ready = -1;
        for (uint32_t i = 0u; i < gp_cnt; i++) {
            bool blocked = false;
            for (uint32_t j = 0u; j < gp_cnt; j++) {
                if (j != i && gp_src[j] == gp_dst[i]) { blocked = true; break; }
            }
            if (!blocked) { ready = (int)i; break; }
        }
        if (ready >= 0) {
            uint32_t ri = (uint32_t)ready;
            if (!x64_mov_rr(b, true, gp_dst[ri], gp_src[ri])) { goto fail; }
            gp_src[ri] = gp_src[gp_cnt - 1u];
            gp_dst[ri] = gp_dst[gp_cnt - 1u];
            gp_cnt--;
        } else {
            uint8_t saved = gp_src[0];
            if (!x64_mov_rr(b, true, X64_RAX, saved)) { goto fail; }
            for (uint32_t i = 0u; i < gp_cnt; i++) {
                if (gp_src[i] == saved) { gp_src[i] = X64_RAX; }
            }
        }
    }

    /* Phase 5: stack-incoming scalar parameters (safe after all register params moved;
     * XMM0 and RAX are reserved scratch regs never allocated to val_xmm/val_reg). */
    for (uint32_t i = 0u; i < stk_cnt; i++) {
        uint32_t cur = stk_ids[i];
        const ZeusIrInst *ins = &fn->insts[cur];
        const X64ArgLoc *pl = &param_locs[stk_idx[i]];
        int32_t coff = 16 + (int32_t)pl->stack_off;
        if (zeus_ir_type_is_float((ZeusIrType)ins->type)) {
            if (!x64_load_fp(b, pl->is_f64, X64_XMM0, X64_RBP, coff) ||
                !zeus_x64_store_val_fp(&g, cur, pl->is_f64, X64_XMM0)) {
                goto fail;
            }
        } else {
            if (!x64_load_mem(b, 8u, false, X64_RAX, X64_RBP, coff) ||
                !zeus_x64_store_val_gp(&g, cur, X64_RAX)) {
                goto fail;
            }
        }
    }

    /* 2. Emit basic blocks (with inline switch-dispatch duplication & shrink-wrap prologue) */
    for (uint32_t outer_bi = 0u; outer_bi < fn->block_count; outer_bi++) {
        g.bb_off[outer_bi] = b->len;
        if (fn->blocks[outer_bi].addr_sym.ptr != NULL) {
            (void)zeus_obj_define_sym(obj, fn->blocks[outer_bi].addr_sym, ZEUS_SEC_TEXT, b->len, false);
        }
        uint32_t outer_next = outer_bi + 1u;
        while (outer_next < fn->block_count && fn->blocks[outer_next].first_inst == ZEUS_IR_NONE) {
            outer_next++;
        }
        g.in_shrink_pre = (g.shrink_prolog_bb != ZEUS_IR_NONE &&
                           (outer_bi == 0u ||
                            (outer_bi == g.shrink_fast_bb && g.shrink_fast_stub_bb == ZEUS_IR_NONE)));

        uint32_t emit_b[3] = { outer_bi, ZEUS_IR_NONE, ZEUS_IR_NONE };
        uint32_t emit_n = 1u;
        for (uint32_t ei = 0u; ei < emit_n; ei++) {
            uint32_t bi = emit_b[ei];
            g.in_sw_dup = (ei > 0u);
            for (uint32_t cur = fn->blocks[bi].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (g.skip_inst[cur] == 1u) { continue; }
                const ZeusIrInst *ins = &fn->insts[cur];
            if (obj->emit_debug_info && fn->inst_lines != NULL && cur < fn->inst_lines_cap &&
                fn->inst_lines[cur] != 0u) {
                ZeusIrOp dop = (ZeusIrOp)ins->op;
                if (dop != IR_NOP && dop != IR_PHI && dop != IR_ARG && dop != IR_ALLOCA) {
                    (void)zeus_obj_add_line(obj, (uint32_t)b->len, fn->inst_lines[cur]);
                }
            }

                if (!zeus_x64_emit_inst_full(&g, cur, bi, emit_b, &emit_n, ei, outer_next)) {
                    goto fail;
                }
            }
        }
        g.in_shrink_pre = false;
        if (outer_bi == 0u && g.shrink_prolog_bb != ZEUS_IR_NONE) {
            g.bb_off[g.shrink_prolog_bb] = b->len;
            if (!zeus_x64_emit_prologue_body(&g)) { goto fail; }
            for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ai = &fn->insts[cur];
                if (ai->op != IR_ARG) { continue; }
                uint32_t idx = (uint32_t)ai->imm_u64;
                if (idx >= fn->param_count || idx >= 32u ||
                    (deferred_arg_mask & (1u << idx)) == 0u) {
                    continue;
                }
                const X64ArgLoc *pl = &param_locs[idx];
                if (pl->kind == X64_ARG_GP) {
                    if (!zeus_x64_store_val_gp(&g, cur, pl->reg[0])) { goto fail; }
                } else if (pl->kind == X64_ARG_FP) {
                    if (!zeus_x64_store_val_fp(&g, cur, pl->is_f64, pl->reg[0])) { goto fail; }
                }
            }
            if (!zeus_x64_emit_phi_moves(&g, 0u, g.shrink_slow_bb)) { goto fail; }
            if (g.shrink_slow_bb != outer_next) {
                size_t doff = 0u;
                if (!x64_jmp_rel32(b, 0, &doff) || !zeus_x64_add_bfix(&g, doff, g.shrink_slow_bb)) {
                    goto fail;
                }
            }
        }
    }

    if (g.shrink_fast_stub_bb != ZEUS_IR_NONE) {
        g.bb_off[g.shrink_fast_stub_bb] = b->len;
        g.in_shrink_pre = true;
        uint32_t rlast = fn->blocks[g.shrink_fast_bb].last_inst;
        const ZeusIrInst *rins = &fn->insts[rlast];
        if (fn->ret_type != IR_VOID && rins->a != ZEUS_IR_NONE) {
            if (zeus_ir_type_is_float(fn->ret_type)) {
                if (!zeus_x64_load_val_fp(&g, rins->a, fn->ret_type == IR_F64, X64_XMM0)) { goto fail; }
            } else {
                if (!zeus_x64_load_val_gp(&g, rins->a, X64_RAX) ||
                    !zeus_x64_emit_extend_narrow(b, fn->ret_type, fn->ret_abi.is_signed, X64_RAX)) {
                    goto fail;
                }
            }
        }
        g.in_shrink_pre = false;
        if (!x64_ret(b)) { goto fail; }
    }

    /* 3. Patch intra-function branch rel32 displacements & jump-table entries */
    for (size_t i = 0u; i < g.fix_cnt; i++) {
        const X64BranchFix *fx = &g.fixes[i];
        if (fx->kind == X64_BFIX_JTABLE32) {
            size_t tgt = g.bb_off[fx->target_bb];
            int32_t rel = (int32_t)((int64_t)tgt - (int64_t)fx->base_off);
            zeus_write_le32(b->data + fx->disp_off, (uint32_t)rel);
        } else if (fx->kind == X64_BFIX_LEA_JTAB) {
            ZEUS_ASSERT(g.sw_dup_jtab_off != SIZE_MAX);
            int32_t rel = (int32_t)((int64_t)g.sw_dup_jtab_off - (int64_t)(fx->disp_off + 4u));
            zeus_write_le32(b->data + fx->disp_off, (uint32_t)rel);
        } else {
            size_t doff = fx->disp_off;
            size_t tgt = g.bb_off[fx->target_bb];
            int32_t rel = (int32_t)((int64_t)tgt - (int64_t)(doff + 4u));
            zeus_write_le32(b->data + doff, (uint32_t)rel);
        }
    }

    {
        ZeusObjFuncInfo fi;
        memset(&fi, 0, sizeof(fi));
        fi.sym_idx = f_sidx;
        fi.code_off = fn_code_off;
        fi.code_size = (uint32_t)b->len - fn_code_off;
        fi.frame_size = g.is_frameless ? 0u : (g.frame_size + g.saved_cnt * 8u);
        fi.prolog_size = fn_prolog_end - fn_code_off;
        fi.src_line = fn->src_line;
        fi.has_fp = (!g.is_frameless && g.shrink_slow_bb == ZEUS_IR_NONE);
        fi.cfa_off = fi.has_fp ? 16u : 8u;
        fi.ret_type_idx = UINT32_MAX;
        fi.fb_dwarf_reg = fi.has_fp ? 6u : 7u; /* RBP=6, RSP=7 in x86_64 DWARF */
        fi.fb_is_breg = !fi.has_fp;
        fi.fb_offset = 0;
        if (obj->emit_debug_info) {
            static const uint8_t k_x64_to_dw_gp[16] = {
                0u, 2u, 1u, 3u, 7u, 6u, 4u, 5u,
                8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u
            };
            if (fn->c_ret_type != NULL) {
                fi.ret_type_idx = zeus_dwarf_intern_type(obj, fn->c_ret_type);
            }
            fi.var_start = obj->dbg_var_count;
            for (uint32_t dvi = 0u; dvi < fn->dbg_var_count; dvi++) {
                const ZeusIrDbgVar *iv = &fn->dbg_vars[dvi];
                if (iv->name.ptr == NULL || iv->c_type == NULL) { continue; }
                uint32_t tidx = zeus_dwarf_intern_type(obj, iv->c_type);
                if (tidx == UINT32_MAX) { continue; }
                ZeusObjDbgVar dv;
                memset(&dv, 0, sizeof(dv));
                dv.name = iv->name.ptr;
                dv.type_idx = tidx;
                dv.decl_line = iv->decl_line;
                dv.is_param = iv->is_param;
                dv.loc_kind = ZEUS_DBG_LOC_NONE;

                uint32_t aid = iv->alloca_id;
                if (aid < fn->inst_count && fn->insts[aid].op == IR_ALLOCA &&
                    fn->insts[aid].block_id != ZEUS_IR_NONE && fi.has_fp &&
                    g.alloca_off[aid] > 0) {
                    dv.loc_kind = ZEUS_DBG_LOC_FBREG;
                    dv.loc_offset = -(int32_t)g.alloca_off[aid];
                } else if (iv->ssa_val < fn->inst_count) {
                    uint32_t sv = iv->ssa_val;
                    const ZeusIrInst *sins = &fn->insts[sv];
                    if (sins->op == IR_CONST_I && !zeus_type_is_float(iv->c_type)) {
                        dv.loc_kind = iv->c_type->is_unsigned ? ZEUS_DBG_LOC_CONST_U
                                                              : ZEUS_DBG_LOC_CONST_S;
                        dv.const_val = sins->imm_u64;
                    } else if (g.val_reg[sv] >= 0 && g.val_reg[sv] < 16) {
                        dv.loc_kind = ZEUS_DBG_LOC_REG;
                        dv.dwarf_reg = k_x64_to_dw_gp[g.val_reg[sv]];
                    } else if (g.val_xmm[sv] >= 0 && g.val_xmm[sv] < 16) {
                        dv.loc_kind = ZEUS_DBG_LOC_REG;
                        dv.dwarf_reg = 17u + (uint32_t)g.val_xmm[sv];
                    } else if (fi.has_fp && sins->block_id != ZEUS_IR_NONE && g.val_off[sv] != 0) {
                        dv.loc_kind = ZEUS_DBG_LOC_FBREG;
                        dv.loc_offset = -(int32_t)g.val_off[sv];
                    }
                }
                if (dv.loc_kind != ZEUS_DBG_LOC_NONE) {
                    (void)zeus_obj_add_dbg_var(obj, &dv);
                }
            }
            fi.var_count = obj->dbg_var_count - fi.var_start;
        }
        (void)zeus_obj_add_func_info(obj, &fi);
    }
    if (fn->is_constructor) {
        (void)zeus_obj_add_init(obj, f_sidx, fn->ctor_priority, false);
    }
    if (fn->is_destructor) {
        (void)zeus_obj_add_init(obj, f_sidx, fn->dtor_priority, true);
    }

    ok = true;

fail:
    if (has_ra) { zeus_regalloc_free(&xra); }
    free(g.val_reg);
    free(g.val_xmm);
    free(g.use_cnt);
    free(g.skip_inst);
    free(g.sib_slots);
    free(g.val_off);
    free(g.alloca_off);
    free(g.bb_off);
    free(g.fixes);
    free(param_locs);
    return ok;
}

/* =========================================================================
 * Module-Level Entry Point (Data + Functions)
 * ========================================================================= */

static bool emit_x64_data_lists(const ZeusIrData *rodata, const ZeusIrData *globals,
                                ZeusObjImage *obj) {
    for (const ZeusIrData *r = rodata; r != NULL; r = r->next) {
        size_t al = r->align > 0u ? (size_t)r->align : 1u;
        if (al > obj->rodata_align) { obj->rodata_align = (uint32_t)al; }
        if (!zeus_buf_align_zero(&obj->rodata, al)) { return false; }
        (void)zeus_obj_define_sym(obj, r->name, ZEUS_SEC_RODATA, obj->rodata.len, !r->is_static);
        if (r->bytes != NULL && r->len > 0u) {
            if (!zeus_buf_push_bytes(&obj->rodata, r->bytes, r->len)) { return false; }
        } else if (r->len > 0u) {
            if (!zeus_buf_push_zero(&obj->rodata, r->len)) { return false; }
        }
    }

    for (const ZeusIrData *g = globals; g != NULL; g = g->next) {
        if (!g->is_defined) {
            continue;
        }
        size_t al = g->align > 0u ? (size_t)g->align : 8u;
        if (g->is_tls) {
            if (al > obj->tls_align) { obj->tls_align = (uint32_t)al; }
            if (g->bytes == NULL) {
                uint64_t aligned = 0u;
                if (!zeus_align_up_u64(obj->tbss_size, al, &aligned)) { return false; }
                obj->tbss_size = aligned;
                uint32_t gs = zeus_obj_define_sym(obj, g->name, ZEUS_SEC_TBSS, obj->tbss_size, !g->is_static);
                obj->syms[gs].is_tls = true;
                if (g->is_weak) { obj->syms[gs].is_weak = true; }
                if (g->visibility == 2u) { obj->syms[gs].is_hidden = true; obj->syms[gs].vis_explicit = true; }
                else if (g->visibility == 3u) { obj->syms[gs].is_protected = true; obj->syms[gs].vis_explicit = true; }
                else if (g->visibility == 1u) { obj->syms[gs].vis_explicit = true; }
                obj->tbss_size += g->len;
            } else {
                if (!zeus_buf_align_zero(&obj->tdata, al)) { return false; }
                uint64_t base_off = obj->tdata.len;
                uint32_t gs = zeus_obj_define_sym(obj, g->name, ZEUS_SEC_TDATA, base_off, !g->is_static);
                obj->syms[gs].is_tls = true;
                if (g->is_weak) { obj->syms[gs].is_weak = true; }
                if (g->visibility == 2u) { obj->syms[gs].is_hidden = true; obj->syms[gs].vis_explicit = true; }
                else if (g->visibility == 3u) { obj->syms[gs].is_protected = true; obj->syms[gs].vis_explicit = true; }
                else if (g->visibility == 1u) { obj->syms[gs].vis_explicit = true; }
                if (g->len > 0u && !zeus_buf_push_bytes(&obj->tdata, g->bytes, g->len)) { return false; }
                for (const ZeusIrDataReloc *rel = g->relocs; rel != NULL; rel = rel->next) {
                    uint32_t sidx = zeus_obj_intern_sym(obj, rel->sym);
                    if (!zeus_obj_add_reloc(obj, ZEUS_SEC_TDATA, base_off + rel->offset,
                                           sidx, ZEUS_RELOC_ABS64, rel->addend)) {
                        return false;
                    }
                }
            }
            continue;
        }
        if (g->bytes == NULL) {
            if (al > obj->bss_align) { obj->bss_align = (uint32_t)al; }
            uint64_t aligned = 0u;
            if (!zeus_align_up_u64(obj->bss_size, al, &aligned)) { return false; }
            obj->bss_size = aligned;
            uint32_t gs = zeus_obj_define_sym(obj, g->name, ZEUS_SEC_BSS, obj->bss_size, !g->is_static);
            if (g->is_weak) { obj->syms[gs].is_weak = true; }
            if (g->visibility == 2u) { obj->syms[gs].is_hidden = true; obj->syms[gs].vis_explicit = true; }
            else if (g->visibility == 3u) { obj->syms[gs].is_protected = true; obj->syms[gs].vis_explicit = true; }
            else if (g->visibility == 1u) { obj->syms[gs].vis_explicit = true; }
            obj->bss_size += g->len;
        } else {
            if (al > obj->data_align) { obj->data_align = (uint32_t)al; }
            if (!zeus_buf_align_zero(&obj->data, al)) { return false; }
            uint64_t base_off = obj->data.len;
            uint32_t gs = zeus_obj_define_sym(obj, g->name, ZEUS_SEC_DATA, base_off, !g->is_static);
            if (g->is_weak) { obj->syms[gs].is_weak = true; }
            if (g->visibility == 2u) { obj->syms[gs].is_hidden = true; obj->syms[gs].vis_explicit = true; }
            else if (g->visibility == 3u) { obj->syms[gs].is_protected = true; obj->syms[gs].vis_explicit = true; }
            else if (g->visibility == 1u) { obj->syms[gs].vis_explicit = true; }
            if (g->len > 0u && !zeus_buf_push_bytes(&obj->data, g->bytes, g->len)) { return false; }
            for (const ZeusIrDataReloc *rel = g->relocs; rel != NULL; rel = rel->next) {
                uint32_t sidx = zeus_obj_intern_sym(obj, rel->sym);
                if (!zeus_obj_add_reloc(obj, ZEUS_SEC_DATA, base_off + rel->offset,
                                       sidx, ZEUS_RELOC_ABS64, rel->addend)) {
                    return false;
                }
            }
        }
    }
    return true;
}

bool zeus_x86_64_stream_emit_data(const ZeusIrData *rodata, const ZeusIrData *globals,
                                 ZeusObjImage *out_obj) {
    return emit_x64_data_lists(rodata, globals, out_obj);
}

bool zeus_x86_64_stream_emit_func(const ZeusIrFunc *fn, const ZeusTarget *target,
                                 ZeusOptLevel opt_level, ZeusDiagList *diags,
                                 ZeusObjImage *out_obj) {
    ZEUS_ASSERT(fn != NULL && target != NULL && diags != NULL && out_obj != NULL);
    if (!fn->is_defined) { return true; }
    return emit_x64_function(fn, target, opt_level, 0u, diags, out_obj);
}

bool zeus_x86_64_codegen(const ZeusIrModule *mod, ZeusOptLevel opt_level,
                        ZeusDiagList *diags, ZeusObjImage *out_obj) {
    ZEUS_ASSERT(mod != NULL && diags != NULL && out_obj != NULL);
    if (!emit_x64_data_lists(mod->rodata, mod->globals, out_obj)) { return false; }
    uint16_t inline_math_mask = zeus_compute_inline_math_mask(mod, opt_level);
    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (!fn->is_defined) {
            continue;
        }
        if (!emit_x64_function(fn, mod->target, opt_level, inline_math_mask, diags, out_obj)) {
            return false;
        }
    }
    return true;
}
