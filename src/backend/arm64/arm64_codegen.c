#include "backend/arm64/arm64_internal.h"
#include "emit/dwarf.h"

#include <stdarg.h>
#include <stdio.h>

typedef struct A64RelaxSite {
    size_t fix_idx;
    size_t insert_at;
    size_t add_bytes;
    size_t prefix_before;
} A64RelaxSite;

static int a64_relax_site_cmp(const void *a, const void *b) {
    const A64RelaxSite *sa = (const A64RelaxSite *)a;
    const A64RelaxSite *sb = (const A64RelaxSite *)b;
    if (sa->insert_at < sb->insert_at) { return -1; }
    if (sa->insert_at > sb->insert_at) { return 1; }
    return 0;
}

static size_t a64_relax_shift_for(const A64RelaxSite *sites, size_t n, size_t off) {
    size_t lo = 0u;
    size_t hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (sites[mid].insert_at <= off) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    if (lo == 0u) { return 0u; }
    return sites[lo - 1u].prefix_before + sites[lo - 1u].add_bytes;
}

typedef struct A64FrameSpan {
    uint64_t lo;
    uint64_t hi;
    const char *name;
} A64FrameSpan;

static bool arm64_frame_err(ZeusDiagList *diags, const ZeusIrFunc *fn, const char *fmt, ...)
    ZEUS_PRINTF_LIKE(3, 4);

static bool arm64_frame_err(ZeusDiagList *diags, const ZeusIrFunc *fn, const char *fmt, ...) {
    if (diags != NULL) {
        char buf[384];
        va_list ap;
        va_start(ap, fmt);
        (void)vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
        ZeusSourceLoc loc = {fn->name.ptr != NULL ? fn->name.ptr : "<arm64>", fn->src_line, 1u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "arm64 frame verify error in '%s': %s",
                       fn->name.ptr != NULL ? fn->name.ptr : "<anon>", buf);
    }
    return false;
}

static bool arm64_frame_verify(const Arm64FnGen *g, const ZeusIrFunc *fn, const ZeusTarget *target,
                               bool needs_scratch16, bool needs_sret, ZeusDiagList *diags) {
    if (g->is_frameless) {
        if (g->frame_size != 0u || g->saved_gp_cnt != 0u || g->saved_fp_cnt != 0u) {
            return arm64_frame_err(diags, fn, "frameless function has frame_size=%u saves=%u+%u",
                                   g->frame_size, g->saved_gp_cnt, g->saved_fp_cnt);
        }
        return true;
    }
    uint64_t total_frame = g->fast_frame ? ((uint64_t)g->frame_size + 16u) : (uint64_t)g->frame_size;
    if ((total_frame & 15u) != 0u || (g->frame_size & 15u) != 0u) {
        return arm64_frame_err(diags, fn, "frame size not 16-byte aligned (frame=%u total=%llu)",
                               g->frame_size, (unsigned long long)total_frame);
    }
    A64FrameSpan fixed[8];
    uint32_t fcnt = 0u;
    uint64_t region_min = 0u;
    if (g->fast_frame) {
        fixed[fcnt].lo = 0u; fixed[fcnt].hi = 16u; fixed[fcnt].name = "fp_lr"; fcnt++;
        region_min = 16u;
    }
    if (g->out_arg_size > 0u) {
        fixed[fcnt].lo = 0u; fixed[fcnt].hi = (uint64_t)g->out_arg_size; fixed[fcnt].name = "out_arg"; fcnt++;
    }
    if (needs_scratch16) {
        fixed[fcnt].lo = (uint64_t)g->scratch16_off;
        fixed[fcnt].hi = fixed[fcnt].lo + 16u;
        fixed[fcnt].name = "scratch16";
        fcnt++;
    }
    if (needs_sret) {
        fixed[fcnt].lo = (uint64_t)g->sret_off;
        fixed[fcnt].hi = fixed[fcnt].lo + 8u;
        fixed[fcnt].name = "sret";
        fcnt++;
    }
    if (fn->is_variadic && target->abi == ZEUS_ABI_ARM64_LINUX) {
        fixed[fcnt].lo = (uint64_t)g->va_vr_base_off;
        fixed[fcnt].hi = fixed[fcnt].lo + 128u;
        fixed[fcnt].name = "va_vr";
        fcnt++;
        fixed[fcnt].lo = (uint64_t)g->va_gr_base_off;
        fixed[fcnt].hi = fixed[fcnt].lo + 64u;
        fixed[fcnt].name = "va_gr";
        fcnt++;
    }
    uint64_t save_bytes = ((uint64_t)g->saved_gp_cnt + (uint64_t)g->saved_fp_cnt) * 8u;
    if (save_bytes > 0u) {
        fixed[fcnt].lo = (uint64_t)g->save_area_off;
        fixed[fcnt].hi = fixed[fcnt].lo + save_bytes;
        fixed[fcnt].name = "save_area";
        fcnt++;
    }
    for (uint32_t i = 0u; i < fcnt; i++) {
        if (fixed[i].hi > total_frame) {
            return arm64_frame_err(diags, fn, "region '%s' [%llu,%llu) exceeds total_frame %llu",
                                   fixed[i].name, (unsigned long long)fixed[i].lo,
                                   (unsigned long long)fixed[i].hi, (unsigned long long)total_frame);
        }
        for (uint32_t j = i + 1u; j < fcnt; j++) {
            if (fixed[i].lo < fixed[j].hi && fixed[j].lo < fixed[i].hi) {
                return arm64_frame_err(diags, fn, "regions '%s' [%llu,%llu) and '%s' [%llu,%llu) overlap",
                                       fixed[i].name, (unsigned long long)fixed[i].lo,
                                       (unsigned long long)fixed[i].hi,
                                       fixed[j].name, (unsigned long long)fixed[j].lo,
                                       (unsigned long long)fixed[j].hi);
            }
        }
    }
    uint64_t alloca_min = UINT64_MAX;
    uint64_t alloca_max = 0u;
    if (fn->block_count > 0u) {
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_ALLOCA || g->alloca_off[cur] == UINT32_MAX) { continue; }
            uint64_t align = ins->a >= 8u ? (uint64_t)ins->a : 8u;
            uint64_t sz = ins->imm_u64 > 0u ? ins->imm_u64 : 1u;
            uint64_t eff_sz = (align > 16u && (align & (align - 1u)) == 0u)
                                  ? (sz + (align - 16u))
                                  : sz;
            uint64_t lo = (uint64_t)g->alloca_off[cur];
            uint64_t hi = lo + eff_sz;
            if (lo < region_min || hi > total_frame) {
                return arm64_frame_err(diags, fn, "alloca v%u [%llu,%llu) outside [%llu,%llu)",
                                       cur, (unsigned long long)lo, (unsigned long long)hi,
                                       (unsigned long long)region_min, (unsigned long long)total_frame);
            }
            if (align <= 16u && (lo & (align - 1u)) != 0u) {
                return arm64_frame_err(diags, fn, "alloca v%u offset %llu misaligned (align=%llu)",
                                       cur, (unsigned long long)lo, (unsigned long long)align);
            }
            for (uint32_t i = 0u; i < fcnt; i++) {
                if (lo < fixed[i].hi && fixed[i].lo < hi) {
                    return arm64_frame_err(diags, fn, "alloca v%u [%llu,%llu) overlaps '%s' [%llu,%llu)",
                                           cur, (unsigned long long)lo, (unsigned long long)hi,
                                           fixed[i].name, (unsigned long long)fixed[i].lo,
                                           (unsigned long long)fixed[i].hi);
                }
            }
            if (lo < alloca_min) { alloca_min = lo; }
            if (hi > alloca_max) { alloca_max = hi; }
        }
    }
    for (uint32_t i = 0u; i < fn->inst_count; i++) {
        if (g->val_off[i] == UINT32_MAX) { continue; }
        uint64_t vbytes = zeus_ir_type_is_vec((ZeusIrType)fn->insts[i].type) ? 16u : 8u;
        uint64_t lo = (uint64_t)g->val_off[i];
        uint64_t hi = lo + vbytes;
        if (lo < region_min || hi > total_frame) {
            return arm64_frame_err(diags, fn, "spill v%u [%llu,%llu) outside [%llu,%llu)",
                                   i, (unsigned long long)lo, (unsigned long long)hi,
                                   (unsigned long long)region_min, (unsigned long long)total_frame);
        }
        if ((lo & (vbytes - 1u)) != 0u) {
            return arm64_frame_err(diags, fn, "spill v%u offset %llu misaligned (size=%llu)",
                                   i, (unsigned long long)lo, (unsigned long long)vbytes);
        }
        for (uint32_t k = 0u; k < fcnt; k++) {
            if (lo < fixed[k].hi && fixed[k].lo < hi) {
                return arm64_frame_err(diags, fn, "spill v%u [%llu,%llu) overlaps '%s' [%llu,%llu)",
                                       i, (unsigned long long)lo, (unsigned long long)hi,
                                       fixed[k].name, (unsigned long long)fixed[k].lo,
                                       (unsigned long long)fixed[k].hi);
            }
        }
        if (alloca_min < alloca_max && lo < alloca_max && alloca_min < hi) {
            return arm64_frame_err(diags, fn, "spill v%u [%llu,%llu) overlaps alloca band [%llu,%llu)",
                                   i, (unsigned long long)lo, (unsigned long long)hi,
                                   (unsigned long long)alloca_min, (unsigned long long)alloca_max);
        }
    }
    return true;
}

static bool emit_function(const ZeusIrFunc *fn, const ZeusTarget *target,
                          ZeusOptLevel opt_level, ZeusDiagList *diags,
                          ZeusObjImage *obj, Arm64CgPool *pool) {
    if (!zeus_buf_align_zero(&obj->text, 4u)) {
        return false;
    }
    uint32_t fn_code_off = (uint32_t)obj->text.len;
    uint32_t fn_prolog_end = fn_code_off;
    uint32_t fn_reloc_start = obj->reloc_count;
    uint32_t fn_line_start = obj->line_count;
    uint32_t f_sidx = zeus_obj_define_sym(obj, fn->name, ZEUS_SEC_TEXT, obj->text.len, !fn->is_static);
    if (fn->is_weak) { obj->syms[f_sidx].is_weak = true; }
    if (fn->visibility == 2u) { obj->syms[f_sidx].is_hidden = true; obj->syms[f_sidx].vis_explicit = true; }
    else if (fn->visibility == 3u) { obj->syms[f_sidx].is_protected = true; obj->syms[f_sidx].vis_explicit = true; }
    else if (fn->visibility == 1u) { obj->syms[f_sidx].vis_explicit = true; }
    if (obj->emit_debug_info && fn->src_line > 0u) {
        (void)zeus_obj_add_line(obj, fn_code_off, fn->src_line);
    }

    Arm64FnGen g;
    memset(&g, 0, sizeof(g));
    g.fn = fn;
    g.target = target;
    g.opt_level = opt_level;
    g.obj = obj;
    g.use_regalloc = true;
    g.inline_math_mask = pool->inline_math_mask;
    g.fp_base = fn->has_dyn_alloca ? 28u : ARM64_SP;

    uint32_t ninst = fn->inst_count > 0u ? fn->inst_count : 1u;
    uint32_t nbb = fn->block_count > 0u ? fn->block_count : 1u;
    if (!zeus_a64_cg_pool_ensure(pool, ninst, nbb + 3u, fn->param_count)) {
        goto fail;
    }
    g.val_off = pool->val_off;
    g.alloca_off = pool->alloca_off;
    g.use_count = pool->use_count;
    g.skip_inst = pool->skip_inst;
    g.bb_offsets = pool->bb_offsets;
    g.fixes = pool->fixes;
    g.fix_cap = pool->fix_cap;
    ArgLoc *param_locs = fn->param_count > 0u ? pool->param_locs : NULL;

    uint32_t max_out_stack_bytes = 0u;
    bool has_calls = false;
    bool uses_va = false;
    bool needs_scratch16 = (fn->ret_abi.kind == ABI_STRUCT_REGS &&
                            !(opt_level >= ZEUS_OPT_O1 &&
                              (fn->ret_abi.size == 1u || fn->ret_abi.size == 2u ||
                               fn->ret_abi.size == 4u || fn->ret_abi.size == 8u ||
                               fn->ret_abi.size == 12u || fn->ret_abi.size == 16u)));
    bool needs_sret = (fn->ret_abi.kind == ABI_STRUCT_INDIRECT);
    g.sret_inst_id = ZEUS_IR_NONE;
    if (needs_sret && fn->block_count > 0u) {
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (fn->insts[cur].op == IR_SRET_PTR) {
                g.sret_inst_id = cur;
                break;
            }
        }
        if (g.sret_inst_id != ZEUS_IR_NONE) {
            bool all_rets_sret = true;
            for (uint32_t bi = 0u; bi < fn->block_count && all_rets_sret; bi++) {
                uint32_t bl = fn->blocks[bi].last_inst;
                if (bl != ZEUS_IR_NONE && fn->insts[bl].op == IR_RET) {
                    if (zeus_a64_arm64_noop_alias(fn, fn->insts[bl].a) != g.sret_inst_id) {
                        all_rets_sret = false;
                    }
                }
            }
            if (all_rets_sret) {
                needs_sret = false;
            }
        }
    }
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        if (fn->param_abis[i].kind == ABI_STRUCT_REGS) {
            uint32_t psz = fn->param_abis[i].size;
            bool direct_ok = (opt_level >= ZEUS_OPT_O1 &&
                              (psz == 1u || psz == 2u || psz == 4u ||
                               psz == 8u || psz == 12u || psz == 16u));
            if (!direct_ok) {
                bool all_scalarized = (fn->block_count > 0u);
                if (all_scalarized) {
                    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
                         cur = fn->insts[cur].next_inst) {
                        if (fn->insts[cur].op == IR_ARG && fn->insts[cur].imm_u64 == i &&
                            fn->insts[cur].a != ZEUS_IR_NONE) {
                            all_scalarized = false;
                            break;
                        }
                    }
                }
                if (!all_scalarized) { needs_scratch16 = true; }
            }
        }
    }

    uint32_t o0_spill_bytes = 0u;
    uint32_t o0_val_base = 0u;
    bool fn_has_vec = false;
    if (opt_level == ZEUS_OPT_O0) {
        for (uint32_t bi = 0u; bi < fn->block_count && !fn_has_vec; bi++) {
            for (uint32_t ci = fn->blocks[bi].first_inst; ci != ZEUS_IR_NONE;
                 ci = fn->insts[ci].next_inst) {
                if (zeus_ir_type_is_vec((ZeusIrType)fn->insts[ci].type) ||
                    fn->insts[ci].op == IR_VSTORE) {
                    fn_has_vec = true;
                    break;
                }
            }
        }
    }
    bool use_o0_fast = (opt_level == ZEUS_OPT_O0 && !fn_has_vec);
    if (fn_has_vec && opt_level == ZEUS_OPT_O0) {
        opt_level = ZEUS_OPT_O1;
        g.opt_level = ZEUS_OPT_O1;
    }
    zeus_arena_reset(&pool->ra_arena);
    if (!use_o0_fast) {
        if (!zeus_regalloc_arm64(fn, target, pool->inline_math_mask, &pool->ra_arena, &g.ra)) {
            goto fail;
        }
#if defined(ZEUS_DEBUG) || !defined(NDEBUG)
        bool verify_ra = true;
#else
        bool verify_ra = obj->verify_ir;
#endif
        if (verify_ra &&
            !zeus_regalloc_verify(fn, target, pool->inline_math_mask, &g.ra, diags)) {
            goto fail;
        }
    } else {
        if (!zeus_a64_fast_regalloc_o0(fn, target, &pool->ra_arena, g.use_count, g.skip_inst,
                              g.val_off, &g.ra, &g.alloca_reg, &g.alloca_reg_limit, &g.alias,
                              &o0_spill_bytes,
                              &has_calls, &uses_va, &needs_scratch16, &max_out_stack_bytes)) {
            goto fail;
        }
    }
    if (opt_level == ZEUS_OPT_O0 && target->abi == ZEUS_ABI_ARM64_WIN64 &&
        has_calls && !needs_scratch16) {
        for (uint32_t b = 0u; b < fn->block_count && !needs_scratch16; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op != IR_CALL || !ins->call->is_variadic) { continue; }
                for (uint32_t k = ins->call->fixed_arg_count; k < ins->arg_count; k++) {
                    if (ins->call->arg_abis[k].kind == ABI_STRUCT_HFA &&
                        ins->call->arg_abis[k].size <= 16u) {
                        needs_scratch16 = true;
                        break;
                    }
                }
            }
        }
    }

    if (fn->has_dyn_alloca) {
        g.ra.callee_gp_mask |= (1u << 28u);
    }
    for (uint32_t r = 19u; r <= 28u; r++) {
        if ((g.ra.callee_gp_mask & (1u << r)) != 0u) {
            g.saved_gp[g.saved_gp_cnt++] = (uint8_t)r;
        }
    }
    for (uint32_t r = 8u; r <= 15u; r++) {
        if ((g.ra.callee_fp_mask & (1u << r)) != 0u) {
            g.saved_fp[g.saved_fp_cnt++] = (uint8_t)r;
        }
    }

    uint32_t fixed_in_stack = zeus_a64_compute_arg_locs_ex(target, fn->param_abis, fn->param_count,
                                                  false, fn->param_count, param_locs,
                                                  &g.va_fixed_ngr, &g.va_fixed_nvr);
    g.win_va_home = (fn->is_variadic && target->abi == ZEUS_ABI_ARM64_WIN64);
    if (g.win_va_home) {
        g.va_start_caller_off = 16u + (g.va_fixed_ngr < 8u
                                           ? g.va_fixed_ngr * 8u
                                           : 64u + align_u32(fixed_in_stack, 8u));
        uses_va = true;
    } else {
        g.va_start_caller_off = 16u + align_u32(fixed_in_stack, 8u);
    }
    if (fn->is_variadic && target->abi == ZEUS_ABI_ARM64_LINUX) {
        uses_va = true;
    }

    /* 1. Compute maximum outgoing stack argument area & detect if scratch16/sret/frame needed */
    if (opt_level >= ZEUS_OPT_O1) {
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op == IR_VA_START || ins->op == IR_VA_ARG || ins->op == IR_FRAME_ADDR) {
                    uses_va = true;
                }
                if (ins->op == IR_TLS_ADDR) {
                    has_calls = true;
                    continue;
                }
                if (ins->op != IR_CALL) { continue; }
                if (zeus_match_inline_math_call(fn, ins, target, pool->inline_math_mask) != 0) {
                    continue;
                }
                has_calls = true;
                if (ins->sym.ptr != NULL) {
                    const char *cn = ins->sym.ptr;
                    if (strcmp(cn, "setjmp") == 0 || strcmp(cn, "_setjmp") == 0 ||
                        strcmp(cn, "_setjmpex") == 0 || strcmp(cn, "sigsetjmp") == 0 ||
                        strcmp(cn, "__sigsetjmp") == 0 || strcmp(cn, "__intrinsic_setjmp") == 0 ||
                        strcmp(cn, "__intrinsic_setjmpex") == 0 || strcmp(cn, "vfork") == 0) {
                        g.has_setjmp = true;
                    }
                }
                if (ins->call->ret_abi.kind == ABI_STRUCT_REGS &&
                    !(ins->call->ret_abi.size == 8u || ins->call->ret_abi.size == 16u)) {
                    needs_scratch16 = true;
                }
                bool all_scalar = true;
                for (uint32_t k = 0u; k < ins->arg_count; k++) {
                    ZeusAbiClassKind ak = (ZeusAbiClassKind)ins->call->arg_abis[k].kind;
                    if (ak != ABI_SCALAR) {
                        all_scalar = false;
                        if (ak == ABI_STRUCT_REGS ||
                            (ak == ABI_STRUCT_HFA && target->abi == ZEUS_ABI_ARM64_WIN64 &&
                             ins->call->is_variadic && k >= ins->call->fixed_arg_count &&
                             ins->call->arg_abis[k].size <= 16u)) {
                            uint32_t asz = ins->call->arg_abis[k].size;
                            if (!(asz == 1u || asz == 2u || asz == 4u ||
                                  asz == 8u || asz == 12u || asz == 16u)) {
                                needs_scratch16 = true;
                            }
                        }
                    }
                }
                if (ins->arg_count > 0u &&
                    (ins->call->is_variadic || !all_scalar || ins->arg_count > 8u)) {
                    uint32_t bytes = zeus_a64_compute_arg_locs(target, ins->call->arg_abis, ins->arg_count,
                                                      ins->call->is_variadic, ins->call->fixed_arg_count, NULL);
                    if (bytes > max_out_stack_bytes) { max_out_stack_bytes = bytes; }
                }
            }
        }
    }

    uint64_t cur_off = align_u32(max_out_stack_bytes, 16u);
    g.out_arg_size = (uint32_t)cur_off;
    if (needs_scratch16) {
        g.scratch16_off = (uint32_t)cur_off;
        cur_off += 16u;
    }
    if (needs_sret) {
        g.sret_off = (uint32_t)cur_off;
        cur_off += 8u;
    }
    if (fn->is_variadic && target->abi == ZEUS_ABI_ARM64_LINUX) {
        if (!zeus_align_up_u64(cur_off, 16u, &cur_off)) { goto fail; }
        g.va_vr_base_off = (uint32_t)cur_off;
        cur_off += 128u;
        g.va_gr_base_off = (uint32_t)cur_off;
        cur_off += 64u;
    }

    /* 2a-pre. Campaign 16 P3: Elide constant-initialized <= 16 B ABI_STRUCT_REGS return
     * allocas directly into register immediates (mov x0, #lo; mov x1, #hi) with 0 stack! */
    g.ret_const_valid = NULL;
    g.ret_const_lo = NULL;
    g.ret_const_hi = NULL;
    if (opt_level >= ZEUS_OPT_O1 && fn->ret_abi.kind == ABI_STRUCT_REGS &&
        fn->ret_abi.size > 0u && fn->ret_abi.size <= 16u && fn->block_count > 0u) {
        uint32_t rsz = fn->ret_abi.size;
        uint32_t fn_ninst = fn->inst_count;
        /* Classify every IR_ALLOCA of size == rsz: check all uses in the function */
        int32_t *al_ret_bb = ZEUS_ARENA_ALLOC_ARRAY(&pool->ra_arena, int32_t, fn_ninst);
        uint8_t *al_bad = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint8_t, fn_ninst);
        uint32_t *al_ret_id = ZEUS_ARENA_ALLOC_ARRAY(&pool->ra_arena, uint32_t, fn_ninst);
        uint64_t *al_lo = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint64_t, fn_ninst);
        uint64_t *al_hi = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint64_t, fn_ninst);
        uint32_t *ptr_owner = ZEUS_ARENA_ALLOC_ARRAY(&pool->ra_arena, uint32_t, fn_ninst);
        int64_t *ptr_off = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, int64_t, fn_ninst);
        for (uint32_t i = 0u; i < fn_ninst; i++) {
            al_ret_bb[i] = -1;
            al_ret_id[i] = ZEUS_IR_NONE;
            ptr_owner[i] = ZEUS_IR_NONE;
        }
        uint32_t cand_cnt = 0u;
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_ALLOCA && !ins->is_volatile && ins->imm_u64 == (uint64_t)rsz) {
                ptr_owner[cur] = cur;
                ptr_off[cur] = 0;
                cand_cnt++;
            }
        }
        if (cand_cnt > 0u) {
            for (uint32_t b = 0u; b < fn->block_count; b++) {
                for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                     cur = fn->insts[cur].next_inst) {
                    const ZeusIrInst *ins = &fn->insts[cur];
                    ZeusIrOp op = (ZeusIrOp)ins->op;
                    if (op == IR_ALLOCA || op == IR_CONST_I || op == IR_CONST_F ||
                        op == IR_SYM_ADDR || op == IR_GLOBAL_ADDR ||
                        op == IR_TLS_ADDR || op == IR_JMP || op == IR_TRAP ||
                        op == IR_UNREACHABLE || op == IR_NOP) {
                        continue;
                    }
                    if (op == IR_ARG) {
                        if (ins->imm_u64 < fn->param_count &&
                            fn->param_abis[ins->imm_u64].kind != ABI_SCALAR &&
                            ins->a < fn_ninst && ptr_owner[ins->a] != ZEUS_IR_NONE) {
                            al_bad[ptr_owner[ins->a]] = 1u;
                        }
                        continue;
                    }
                    if (op == IR_PTRTOINT || op == IR_INTTOPTR || op == IR_COPY) {
                        if (ins->a < ninst && ptr_owner[ins->a] != ZEUS_IR_NONE) {
                            ptr_owner[cur] = ptr_owner[ins->a];
                            ptr_off[cur] = ptr_off[ins->a];
                        }
                        continue;
                    }
                    if (op == IR_ADD) {
                        uint32_t oa = (ins->a < ninst) ? ptr_owner[ins->a] : ZEUS_IR_NONE;
                        uint32_t ob = (ins->b < ninst) ? ptr_owner[ins->b] : ZEUS_IR_NONE;
                        if (oa != ZEUS_IR_NONE && ob == ZEUS_IR_NONE &&
                            ins->b < ninst && fn->insts[ins->b].op == IR_CONST_I) {
                            ptr_owner[cur] = oa;
                            ptr_off[cur] = ptr_off[ins->a] + (int64_t)fn->insts[ins->b].imm_u64;
                            continue;
                        }
                        if (ob != ZEUS_IR_NONE && oa == ZEUS_IR_NONE &&
                            ins->a < ninst && fn->insts[ins->a].op == IR_CONST_I) {
                            ptr_owner[cur] = ob;
                            ptr_off[cur] = ptr_off[ins->b] + (int64_t)fn->insts[ins->a].imm_u64;
                            continue;
                        }
                        if (oa != ZEUS_IR_NONE) { al_bad[oa] = 1u; }
                        if (ob != ZEUS_IR_NONE) { al_bad[ob] = 1u; }
                        continue;
                    }
                    if (op == IR_STORE) {
                        if (ins->b < ninst && ptr_owner[ins->b] != ZEUS_IR_NONE) {
                            al_bad[ptr_owner[ins->b]] = 1u;
                        }
                        if (ins->a < ninst && ptr_owner[ins->a] != ZEUS_IR_NONE) {
                            uint32_t own = ptr_owner[ins->a];
                            int64_t off = ptr_off[ins->a];
                            uint32_t vbytes = (ins->b < ninst) ? ir_type_bytes(fn->insts[ins->b].type) : 0u;
                            if (ins->is_volatile || ins->b >= ninst ||
                                fn->insts[ins->b].op != IR_CONST_I ||
                                off < 0 || vbytes == 0u || (uint64_t)off + vbytes > (uint64_t)rsz) {
                                al_bad[own] = 1u;
                            } else if (al_ret_bb[own] != -1 && al_ret_bb[own] != (int32_t)b) {
                                al_bad[own] = 1u;
                            } else {
                                al_ret_bb[own] = (int32_t)b;
                                uint64_t cv = fn->insts[ins->b].imm_u64;
                                for (uint32_t bi = 0u; bi < vbytes; bi++) {
                                    uint32_t pos = (uint32_t)off + bi;
                                    uint64_t bval = (cv >> (bi * 8u)) & 0xffu;
                                    if (pos < 8u) {
                                        al_lo[own] = (al_lo[own] & ~(UINT64_C(0xff) << (pos * 8u))) |
                                                     (bval << (pos * 8u));
                                    } else {
                                        uint32_t sh = (pos - 8u) * 8u;
                                        al_hi[own] = (al_hi[own] & ~(UINT64_C(0xff) << sh)) |
                                                     (bval << sh);
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    if (op == IR_RET) {
                        if (ins->a < ninst && ptr_owner[ins->a] != ZEUS_IR_NONE) {
                            uint32_t own = ptr_owner[ins->a];
                            if (ptr_off[ins->a] != 0 || al_ret_id[own] != ZEUS_IR_NONE ||
                                (al_ret_bb[own] != -1 && al_ret_bb[own] != (int32_t)b)) {
                                al_bad[own] = 1u;
                            } else {
                                al_ret_bb[own] = (int32_t)b;
                                al_ret_id[own] = cur;
                            }
                        }
                        continue;
                    }
                    if (op == IR_CALL) {
                        if (ins->call_ret_ptr < ninst && ptr_owner[ins->call_ret_ptr] != ZEUS_IR_NONE) {
                            al_bad[ptr_owner[ins->call_ret_ptr]] = 1u;
                        }
                        if (ins->sym.ptr == NULL && ins->a < ninst && ptr_owner[ins->a] != ZEUS_IR_NONE) {
                            al_bad[ptr_owner[ins->a]] = 1u;
                        }
                        for (uint32_t k = 0u; k < ins->arg_count; k++) {
                            uint32_t av = fn->arg_pool[ins->arg_start + k];
                            if (av < ninst && ptr_owner[av] != ZEUS_IR_NONE) {
                                al_bad[ptr_owner[av]] = 1u;
                            }
                        }
                        continue;
                    }
                    if (op == IR_PHI) {
                        for (uint32_t k = 0u; k < ins->arg_count; k += 2u) {
                            uint32_t pv = fn->arg_pool[ins->arg_start + k + 1u];
                            if (pv < ninst && ptr_owner[pv] != ZEUS_IR_NONE) {
                                al_bad[ptr_owner[pv]] = 1u;
                            }
                        }
                        continue;
                    }
                    if (ins->a < ninst && ptr_owner[ins->a] != ZEUS_IR_NONE) { al_bad[ptr_owner[ins->a]] = 1u; }
                    if (ins->b < ninst && ptr_owner[ins->b] != ZEUS_IR_NONE) { al_bad[ptr_owner[ins->b]] = 1u; }
                    if (ins->c < ninst && ptr_owner[ins->c] != ZEUS_IR_NONE) { al_bad[ptr_owner[ins->c]] = 1u; }
                }
            }
            /* Apply folded constant struct returns and skip dead allocas/stores/addr-ops */
            for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                if (ptr_owner[cur] == cur && !al_bad[cur] && al_ret_id[cur] != ZEUS_IR_NONE) {
                    if (g.ret_const_valid == NULL) {
                        g.ret_const_valid = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint8_t, ninst);
                        g.ret_const_lo = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint64_t, ninst);
                        g.ret_const_hi = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint64_t, ninst);
                    }
                    uint32_t rid = al_ret_id[cur];
                    g.ret_const_valid[rid] = 1u;
                    g.ret_const_lo[rid] = al_lo[cur];
                    g.ret_const_hi[rid] = al_hi[cur];
                    g.skip_inst[cur] = 1u;
                }
            }
            if (g.ret_const_valid != NULL) {
                for (uint32_t b = 0u; b < fn->block_count; b++) {
                    for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                         cur = fn->insts[cur].next_inst) {
                        const ZeusIrInst *ins = &fn->insts[cur];
                        if (ins->op == IR_STORE && ins->a < ninst &&
                            ptr_owner[ins->a] != ZEUS_IR_NONE &&
                            g.skip_inst[ptr_owner[ins->a]] == 1u) {
                            g.skip_inst[cur] = 1u;
                        } else if ((ins->op == IR_PTRTOINT || ins->op == IR_INTTOPTR ||
                                    ins->op == IR_COPY || ins->op == IR_ADD) &&
                                   ptr_owner[cur] != ZEUS_IR_NONE &&
                                   g.skip_inst[ptr_owner[cur]] == 1u) {
                            g.skip_inst[cur] = 1u;
                        }
                    }
                }
            }
        }
    }

    /* 2a. Assign stack offsets to live IR_ALLOCAs (all allocas live in entry block 0) */
    g.has_live_allocas = false;
    g.shrink_fast_bb = ZEUS_IR_NONE;
    g.shrink_slow_bb = ZEUS_IR_NONE;
    g.shrink_prolog_bb = ZEUS_IR_NONE;
    g.shrink_fast_stub_bb = ZEUS_IR_NONE;
    g.shrink_last_pre_bb = 0u;
    g.shrink_pre_cnt = 0u;
    g.shrink_deferred_mask = 0u;
    g.shrink_param_locs = param_locs;
    g.in_shrink_pre = false;
    g.sw_dup_hdr = ZEUS_IR_NONE;
    g.sw_dup_mid = ZEUS_IR_NONE;
    g.sw_dup_slow = ZEUS_IR_NONE;
    g.sw_dup_bb = ZEUS_IR_NONE;
    g.sw_dup_jtab_off = SIZE_MAX;
    g.fn_start_off = fn_code_off;
    g.in_sw_dup = false;
    if (fn->block_count > 0u) {
        /* Campaign 16 P5: Disjoint-scope / switch-case stack-slot coloring at -O1/-O2.
         * Two allocas whose CFG use-block sets cannot reach each other on any dynamic
         * execution path (e.g. mutually exclusive switch cases or if/else arms) safely
         * share the exact same stack offset range! */
        uint32_t color_ids[64];
        uint64_t color_sz[64];
        uint64_t color_al[64];
        uint32_t color_cnt = 0u;
        bool can_color = (opt_level >= ZEUS_OPT_O1 && fn->block_count >= 3u &&
                          fn->block_count <= 512u && !fn->has_indirect_br);
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op != IR_ALLOCA) { continue; }
            if (g.skip_inst[cur] == 1u) { continue; }
            if (g.alloca_reg != NULL && cur < g.alloca_reg_limit && g.alloca_reg[cur] >= 0) {
                continue;
            }
            g.has_live_allocas = true;
            uint64_t align = ins->a >= 8u ? (uint64_t)ins->a : 8u;
            uint64_t sz = ins->imm_u64 > 0u ? ins->imm_u64 : 1u;
            if (can_color && align <= 16u && !ins->is_volatile && color_cnt < 64u) {
                color_ids[color_cnt] = cur;
                color_sz[color_cnt] = sz;
                color_al[color_cnt] = align;
                color_cnt++;
            } else {
                if (align > 16u && (align & (align - 1u)) == 0u) {
                    if (!zeus_align_up_u64(cur_off, 16u, &cur_off)) { goto fail; }
                    g.alloca_off[cur] = (uint32_t)cur_off;
                    if (!zeus_add_u64(cur_off, sz + (align - 16u), &cur_off)) { goto fail; }
                } else {
                    if (!zeus_align_up_u64(cur_off, align, &cur_off)) { goto fail; }
                    g.alloca_off[cur] = (uint32_t)cur_off;
                    if (!zeus_add_u64(cur_off, sz, &cur_off)) { goto fail; }
                }
            }
        }
        if (color_cnt >= 2u) {
            uint32_t nb = fn->block_count;
            uint32_t bwords = (nb + 63u) >> 6u;
            uint32_t fn_ninst = fn->inst_count;
            /* Map each instruction to a bitmask of colorable allocas it may derive from */
            uint64_t *val_amask = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint64_t, fn_ninst);
            uint64_t *use_bbs = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint64_t, (size_t)color_cnt * bwords);
            for (uint32_t k = 0u; k < color_cnt; k++) {
                val_amask[color_ids[k]] = UINT64_C(1) << k;
            }
            /* Propagate alloca origin masks (2 passes to cover PHI backedges) */
            for (int pass = 0; pass < 2; pass++) {
                for (uint32_t bi = 0u; bi < nb; bi++) {
                    for (uint32_t cur = fn->blocks[bi].first_inst; cur != ZEUS_IR_NONE;
                         cur = fn->insts[cur].next_inst) {
                        const ZeusIrInst *ins = &fn->insts[cur];
                        if (ins->op == IR_ALLOCA) { continue; }
                        uint64_t m = 0u;
                        if (ins->op == IR_PHI) {
                            /* Record each PHI incoming alloca use in its predecessor block pb
                             * (NOT in merge block bi), so mutually exclusive switch/branch arms
                             * merging into a shared call tail do NOT falsely interfere! */
                            if (pass == 1) {
                                for (uint32_t p = 0u; p < ins->arg_count; p += 2u) {
                                    uint32_t pb = fn->arg_pool[ins->arg_start + p];
                                    uint32_t pv = fn->arg_pool[ins->arg_start + p + 1u];
                                    if (pb < nb && pv < fn_ninst) {
                                        uint64_t pm = val_amask[pv];
                                        for (uint32_t k = 0u; k < color_cnt; k++) {
                                            if ((pm & (UINT64_C(1) << k)) != 0u) {
                                                use_bbs[(size_t)k * bwords + (pb >> 6u)] |= UINT64_C(1) << (pb & 63u);
                                            }
                                        }
                                    }
                                }
                            }
                            continue;
                        } else if (ins->op == IR_CALL) {
                            if (ins->call_ret_ptr < fn_ninst) { m |= val_amask[ins->call_ret_ptr]; }
                            if (ins->sym.ptr == NULL && ins->a < fn_ninst) { m |= val_amask[ins->a]; }
                            for (uint32_t p = 0u; p < ins->arg_count; p++) {
                                uint32_t av = fn->arg_pool[ins->arg_start + p];
                                if (av < fn_ninst) { m |= val_amask[av]; }
                            }
                        } else if (ins->op == IR_BR || ins->op == IR_SWITCH ||
                                   ins->op == IR_INDIRECT_BR || ins->op == IR_RET) {
                            if (ins->a < fn_ninst) { m |= val_amask[ins->a]; }
                        } else if (ins->op != IR_JMP && ins->op != IR_CONST_I &&
                                   ins->op != IR_CONST_F && ins->op != IR_ARG &&
                                   ins->op != IR_SYM_ADDR && ins->op != IR_GLOBAL_ADDR &&
                                   ins->op != IR_TLS_ADDR && ins->op != IR_BLOCK_ADDR) {
                            if (ins->a < fn_ninst) { m |= val_amask[ins->a]; }
                            if (ins->b < fn_ninst) { m |= val_amask[ins->b]; }
                            if (ins->c < fn_ninst) { m |= val_amask[ins->c]; }
                        }
                        if (m != 0u) {
                            if (ins->op == IR_COPY || ins->op == IR_PTRTOINT ||
                                ins->op == IR_INTTOPTR || ins->op == IR_ADD ||
                                ins->op == IR_SUB || ins->op == IR_SELECT ||
                                ins->op == IR_PHI) {
                                val_amask[cur] |= m;
                            }
                            if (pass == 1) {
                                for (uint32_t k = 0u; k < color_cnt; k++) {
                                    if ((m & (UINT64_C(1) << k)) != 0u) {
                                        use_bbs[(size_t)k * bwords + (bi >> 6u)] |= UINT64_C(1) << (bi & 63u);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            /* Compute forward CFG reachability bitset reach[b] for each block b */
            uint64_t *reach = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint64_t, (size_t)nb * bwords);
            for (uint32_t bi = 0u; bi < nb; bi++) {
                reach[(size_t)bi * bwords + (bi >> 6u)] |= UINT64_C(1) << (bi & 63u);
            }
            bool rchg = true;
            for (uint32_t iter = 0u; iter < nb && rchg; iter++) {
                rchg = false;
                for (uint32_t bi = nb; bi-- > 0u; ) {
                    uint32_t tl = fn->blocks[bi].last_inst;
                    if (tl == ZEUS_IR_NONE) { continue; }
                    const ZeusIrInst *ti = &fn->insts[tl];
                    uint32_t nsucc = 0u;
                    if (ti->op == IR_JMP) { nsucc = 1u; }
                    else if (ti->op == IR_BR) { nsucc = 2u; }
                    else if (ti->op == IR_SWITCH) { nsucc = 1u + ti->arg_count; }
                    uint64_t *rb = reach + (size_t)bi * bwords;
                    for (uint32_t s = 0u; s < nsucc; s++) {
                        uint32_t sb = (ti->op == IR_JMP) ? ti->a
                                      : (ti->op == IR_BR ? (s == 0u ? ti->b : ti->c)
                                                         : (s == 0u ? ti->b
                                                                    : fn->arg_pool[ti->arg_start + s - 1u]));
                        if (sb >= nb) { continue; }
                        const uint64_t *rs = reach + (size_t)sb * bwords;
                        for (uint32_t w = 0u; w < bwords; w++) {
                            uint64_t merged = rb[w] | rs[w];
                            if (merged != rb[w]) { rb[w] = merged; rchg = true; }
                        }
                    }
                }
            }
            /* Compute per-alloca reach_from_uses[k] and pairwise interference bitmask */
            uint64_t *reach_u = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint64_t, (size_t)color_cnt * bwords);
            for (uint32_t k = 0u; k < color_cnt; k++) {
                uint64_t *ru = reach_u + (size_t)k * bwords;
                const uint64_t *ub = use_bbs + (size_t)k * bwords;
                for (uint32_t bi = 0u; bi < nb; bi++) {
                    if ((ub[bi >> 6u] & (UINT64_C(1) << (bi & 63u))) != 0u) {
                        const uint64_t *rb = reach + (size_t)bi * bwords;
                        for (uint32_t w = 0u; w < bwords; w++) { ru[w] |= rb[w]; }
                    }
                }
            }
            uint64_t interf[64];
            memset(interf, 0, sizeof(interf));
            for (uint32_t i = 0u; i < color_cnt; i++) {
                const uint64_t *ui = use_bbs + (size_t)i * bwords;
                const uint64_t *ri = reach_u + (size_t)i * bwords;
                for (uint32_t j = i + 1u; j < color_cnt; j++) {
                    const uint64_t *uj = use_bbs + (size_t)j * bwords;
                    const uint64_t *rj = reach_u + (size_t)j * bwords;
                    bool clash = false;
                    for (uint32_t w = 0u; w < bwords; w++) {
                        if (((ri[w] & uj[w]) | (rj[w] & ui[w])) != 0u) {
                            clash = true;
                            break;
                        }
                    }
                    if (clash) {
                        interf[i] |= UINT64_C(1) << j;
                        interf[j] |= UINT64_C(1) << i;
                    }
                }
            }
            /* Greedy largest-first offset assignment starting from base_off */
            uint32_t order[64];
            for (uint32_t k = 0u; k < color_cnt; k++) { order[k] = k; }
            for (uint32_t i = 1u; i < color_cnt; i++) {
                uint32_t key = order[i];
                uint32_t j = i;
                while (j > 0u && color_sz[order[j - 1u]] < color_sz[key]) {
                    order[j] = order[j - 1u];
                    j--;
                }
                order[j] = key;
            }
            uint64_t placed_off[64];
            uint8_t placed[64];
            memset(placed, 0, sizeof(placed));
            uint64_t base_off = cur_off;
            uint64_t max_end = cur_off;
            for (uint32_t oi = 0u; oi < color_cnt; oi++) {
                uint32_t k = order[oi];
                uint64_t cand = base_off;
                if (!zeus_align_up_u64(cand, color_al[k], &cand)) { goto fail; }
                bool moved = true;
                while (moved) {
                    moved = false;
                    uint64_t cend = 0u;
                    if (!zeus_add_u64(cand, color_sz[k], &cend)) { goto fail; }
                    for (uint32_t p = 0u; p < color_cnt; p++) {
                        if (!placed[p] || ((interf[k] & (UINT64_C(1) << p)) == 0u)) { continue; }
                        uint64_t pend = placed_off[p] + color_sz[p];
                        if (cand < pend && placed_off[p] < cend) {
                            cand = pend;
                            if (!zeus_align_up_u64(cand, color_al[k], &cand)) { goto fail; }
                            moved = true;
                            break;
                        }
                    }
                }
                placed_off[k] = cand;
                placed[k] = 1u;
                g.alloca_off[color_ids[k]] = (uint32_t)cand;
                uint64_t end = 0u;
                if (!zeus_add_u64(cand, color_sz[k], &end)) { goto fail; }
                if (end > max_end) { max_end = end; }
            }
            cur_off = max_end;
        } else if (color_cnt == 1u) {
            if (!zeus_align_up_u64(cur_off, color_al[0], &cur_off)) { goto fail; }
            g.alloca_off[color_ids[0]] = (uint32_t)cur_off;
            if (!zeus_add_u64(cur_off, color_sz[0], &cur_off)) { goto fail; }
        }
    }

    /* 2b. Fusion & register-targeting pre-scans (run BEFORE spill-slot assignment so
     *     fused/skipped instructions and X0-targeted ops consume ZERO stack frame bytes!) */
    if (opt_level >= ZEUS_OPT_O1) {
        zeus_a64_compute_use_counts(fn, g.use_count);
        /* Pre-mark address-computation and select-flag chains fused into LDR/STR/CSEL */
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op == IR_LOAD) {
                    /* Bitcast store->load on private non-volatile alloca: elide dead IR_STORE so
                     * IR_LOAD emits a single 1-cycle `fmov s/d, w/x` (or `w/x, s/d`) with 0 stack traffic! */
                    uint32_t prev_st = ins->prev_inst;
                    if (!ins->is_volatile && prev_st != ZEUS_IR_NONE &&
                        g.skip_inst[prev_st] == 0u && fn->insts[prev_st].op == IR_STORE &&
                        !fn->insts[prev_st].is_volatile && fn->insts[prev_st].a == ins->a &&
                        ins->a < fn->inst_count && fn->insts[ins->a].op == IR_ALLOCA &&
                        !fn->insts[ins->a].is_volatile && g.use_count[ins->a] == 2u &&
                        fn->insts[prev_st].b < fn->inst_count &&
                        g.skip_inst[fn->insts[prev_st].b] != 1u &&
                        g.skip_inst[fn->insts[prev_st].b] != 2u) {
                        ZeusIrType sty = fn->insts[fn->insts[prev_st].b].type;
                        ZeusIrType lty = ins->type;
                        if ((lty == IR_F32 && sty == IR_I32) || (lty == IR_F64 && sty == IR_I64) ||
                            (lty == IR_I32 && sty == IR_F32) || (lty == IR_I64 && sty == IR_F64)) {
                            g.skip_inst[prev_st] = 1u;
                        }
                    }
                    uint32_t bytes = ir_type_bytes(ins->type);
                    BaseImmAddrMatch bm;
                    if (zeus_a64_match_base_imm_addr(&g, b, cur, ins->a, bytes, &bm)) {
                        for (uint32_t k = 0u; k < bm.fused_cnt; k++) { g.skip_inst[bm.fused[k]] = 1u; }
                    } else {
                        IndexedAddrMatch m;
                        if (zeus_a64_match_indexed_addr(fn, g.use_count, b, cur, ins->a, bytes, &m)) {
                            for (uint32_t k = 0u; k < m.fused_cnt; k++) { g.skip_inst[m.fused[k]] = 1u; }
                        }
                    }
                } else if (ins->op == IR_STORE) {
                    ZeusIrType vty = fn->insts[ins->b].type;
                    uint32_t bytes = ir_type_bytes(vty);
                    BaseImmAddrMatch bm;
                    if (zeus_a64_match_base_imm_addr(&g, b, cur, ins->a, bytes, &bm)) {
                        for (uint32_t k = 0u; k < bm.fused_cnt; k++) { g.skip_inst[bm.fused[k]] = 1u; }
                    } else {
                        IndexedAddrMatch m;
                        if (zeus_a64_match_indexed_addr(fn, g.use_count, b, cur, ins->a, bytes, &m)) {
                            for (uint32_t k = 0u; k < m.fused_cnt; k++) { g.skip_inst[m.fused[k]] = 1u; }
                        }
                    }
                    /* Elide single-use IR_TRUNC right before narrow IR_STORE (`uxtb+strb` -> `strb`) */
                    if ((vty == IR_I8 || vty == IR_I16 || vty == IR_I32) &&
                        ins->b < fn->inst_count && fn->insts[ins->b].op == IR_TRUNC &&
                        fn->insts[ins->b].block_id == b && g.use_count[ins->b] == 1u &&
                        g.skip_inst[ins->b] == 0u && fn->insts[ins->b].a < fn->inst_count &&
                        g.skip_inst[fn->insts[ins->b].a] != 1u &&
                        !zeus_ir_type_is_float(fn->insts[fn->insts[ins->b].a].type) &&
                        ir_type_bytes(fn->insts[fn->insts[ins->b].a].type) >= bytes) {
                        uint32_t tr_src = fn->insts[ins->b].a;
                        bool same_live_reg = (g.use_regalloc && g.ra.reg[ins->b] >= 0 &&
                                              g.ra.reg[tr_src] == g.ra.reg[ins->b]);
                        bool no_intervening_emit = true;
                        if (!same_live_reg) {
                            for (uint32_t w = fn->insts[ins->b].next_inst;
                                 w != ZEUS_IR_NONE && w != cur; w = fn->insts[w].next_inst) {
                                if (g.skip_inst[w] == 1u || fn->insts[w].op == IR_NOP ||
                                    is_remat_const(&g, w)) {
                                    continue;
                                }
                                no_intervening_emit = false;
                                break;
                            }
                        }
                        if (same_live_reg || no_intervening_emit) {
                            g.skip_inst[ins->b] = 1u;
                        }
                    }
                } else if (ins->op == IR_SELECT && ins->a < fn->inst_count && g.skip_inst[cur] == 0u) {
                    uint32_t cid = ins->a;
                    const ZeusIrInst *cins = &fn->insts[cid];
                    if ((cins->op == IR_ICMP || cins->op == IR_FCMP) && cins->block_id == b &&
                        g.use_count[cid] >= 1u && g.use_count[cid] <= 8u &&
                        g.skip_inst[cid] == 0u) {
                        uint32_t sels[8];
                        uint32_t sel_cnt = 0u;
                        bool flags_ok = true;
                        for (uint32_t walk = cins->next_inst; walk != ZEUS_IR_NONE;
                             walk = fn->insts[walk].next_inst) {
                            const ZeusIrInst *wi = &fn->insts[walk];
                            if (wi->op == IR_SELECT && wi->a == cid &&
                                wi->b != cid && wi->c != cid && g.skip_inst[walk] == 0u) {
                                if (sel_cnt < 8u) { sels[sel_cnt++] = walk; }
                                if (sel_cnt == g.use_count[cid]) { break; }
                                /* Fused IR_SELECT emits CSEL/FCSEL which preserves NZCV flags! */
                                continue;
                            }
                            if (!zeus_a64_op_preserves_nzcv(wi->op)) {
                                flags_ok = false;
                                break;
                            }
                        }
                        if (flags_ok && sel_cnt == g.use_count[cid]) {
                            g.skip_inst[cid] = 2u; /* Emit flags only (no CSET) */
                            for (uint32_t si = 0u; si < sel_cnt; si++) {
                                g.skip_inst[sels[si]] = 3u; /* Emit CSEL/FCSEL directly (no CMP #0) */
                            }
                            uint32_t and_id = ZEUS_IR_NONE;
                            if (cins->op == IR_ICMP && sel_cnt == 1u &&
                                zeus_a64_match_tst_icmp(fn, g.use_count, cid, &and_id, NULL,
                                                       NULL, NULL, NULL, NULL)) {
                                g.skip_inst[and_id] = 1u;
                            }
                        }
                    }
                    /* CRC-step peephole: SELECT(cond, XOR(LSHR(v, s), k), LSHR(v, s)) ->
                     * CSEL tmp, k, wzr, cc; EOR rd, tmp, v, LSR #s (2-cycle latency vs 3!) */
                    if ((ins->type == IR_I32 || ins->type == IR_I64) &&
                        ins->b < fn->inst_count && ins->c < fn->inst_count) {
                        for (int arm = 0; arm < 2; arm++) {
                            uint32_t xid = (arm == 0) ? ins->b : ins->c;
                            uint32_t lid = (arm == 0) ? ins->c : ins->b;
                            const ZeusIrInst *xi = &fn->insts[xid];
                            const ZeusIrInst *li = &fn->insts[lid];
                            if (xi->op == IR_XOR && xi->type == ins->type && xi->block_id == b &&
                                g.use_count[xid] == 1u && g.skip_inst[xid] == 0u &&
                                li->op == IR_LSHR && li->type == ins->type && li->block_id == b &&
                                g.use_count[lid] == 2u && g.skip_inst[lid] == 0u &&
                                (xi->a == lid || xi->b == lid) &&
                                li->b < fn->inst_count && fn->insts[li->b].op == IR_CONST_I) {
                                uint64_t sh = fn->insts[li->b].imm_u64;
                                uint32_t max_sh = (ins->type == IR_I64) ? 63u : 31u;
                                if (sh >= 1u && sh <= max_sh) {
                                    g.skip_inst[xid] = 1u;
                                    g.skip_inst[lid] = 1u;
                                    /* 25u = CRC-step with fused flags; 26u = CRC-step without fused flags */
                                    g.skip_inst[cur] = (g.skip_inst[cur] == 3u) ? 25u : 26u;
                                    break;
                                }
                            }
                        }
                    }
                } else if (ins->op == IR_BR) {
                    /* Fuse signed ADD/SUB overflow idiom directly into ADDS/SUBS + B.VS/B.VC */
                    bool fused_ovf = false;
                    if (ins->a < fn->inst_count && g.skip_inst[cur] == 0u &&
                        fn->insts[ins->a].op == IR_ICMP && fn->insts[ins->a].block_id == b &&
                        fn->insts[ins->a].cmp == IR_CMP_SLT && g.use_count[ins->a] == 1u &&
                        g.skip_inst[ins->a] == 0u &&
                        fn->insts[ins->a].b < fn->inst_count &&
                        fn->insts[fn->insts[ins->a].b].op == IR_CONST_I &&
                        fn->insts[fn->insts[ins->a].b].imm_u64 == 0u) {
                        uint32_t ov_id = ins->a;
                        uint32_t top_id = fn->insts[ov_id].a;
                        uint32_t res_id = ZEUS_IR_NONE;
                        uint32_t x1_id = ZEUS_IR_NONE, x2_id = ZEUS_IR_NONE, both_id = ZEUS_IR_NONE;
                        if (top_id < fn->inst_count && fn->insts[top_id].block_id == b &&
                            g.use_count[top_id] == 1u && g.skip_inst[top_id] == 0u &&
                            fn->insts[top_id].op == IR_AND) {
                            both_id = top_id;
                            x1_id = fn->insts[both_id].a;
                            x2_id = fn->insts[both_id].b;
                            if (x1_id < fn->inst_count && x2_id < fn->inst_count && x1_id != x2_id &&
                                fn->insts[x1_id].block_id == b && fn->insts[x2_id].block_id == b &&
                                fn->insts[x1_id].op == IR_XOR && fn->insts[x2_id].op == IR_XOR &&
                                g.use_count[x1_id] == 1u && g.use_count[x2_id] == 1u &&
                                g.skip_inst[x1_id] == 0u && g.skip_inst[x2_id] == 0u) {
                                uint32_t cands[4] = {
                                    fn->insts[x1_id].a, fn->insts[x1_id].b,
                                    fn->insts[x2_id].a, fn->insts[x2_id].b
                                };
                                for (int ci = 0; ci < 4; ci++) {
                                    uint32_t cid = cands[ci];
                                    if (cid >= fn->inst_count || fn->insts[cid].block_id != b ||
                                        g.skip_inst[cid] != 0u) { continue; }
                                    const ZeusIrInst *ri = &fn->insts[cid];
                                    if ((ri->op != IR_ADD && ri->op != IR_SUB) ||
                                        (ri->type != IR_I32 && ri->type != IR_I64)) { continue; }
                                    uint32_t lhs = ri->a, rhs = ri->b;
                                    const ZeusIrInst *xi1 = &fn->insts[x1_id];
                                    const ZeusIrInst *xi2 = &fn->insts[x2_id];
                                    bool ok_pair = false;
                                    if (ri->op == IR_ADD) {
                                        bool m1a = (xi1->a == cid && xi1->b == lhs) || (xi1->b == cid && xi1->a == lhs);
                                        bool m2b = (xi2->a == cid && xi2->b == rhs) || (xi2->b == cid && xi2->a == rhs);
                                        bool m1b = (xi1->a == cid && xi1->b == rhs) || (xi1->b == cid && xi1->a == rhs);
                                        bool m2a = (xi2->a == cid && xi2->b == lhs) || (xi2->b == cid && xi2->a == lhs);
                                        ok_pair = (m1a && m2b) || (m1b && m2a);
                                    } else {
                                        bool m1a = (xi1->a == lhs && xi1->b == rhs) || (xi1->b == lhs && xi1->a == rhs);
                                        bool m2b = (xi2->a == lhs && xi2->b == cid) || (xi2->b == lhs && xi2->a == cid);
                                        bool m1b = (xi1->a == lhs && xi1->b == cid) || (xi1->b == lhs && xi1->a == cid);
                                        bool m2a = (xi2->a == lhs && xi2->b == rhs) || (xi2->b == lhs && xi2->a == rhs);
                                        ok_pair = (m1a && m2b) || (m1b && m2a);
                                    }
                                    if (ok_pair) { res_id = cid; break; }
                                }
                            }
                        } else if (top_id < fn->inst_count && fn->insts[top_id].block_id == b &&
                                   g.use_count[top_id] == 1u && g.skip_inst[top_id] == 0u &&
                                   fn->insts[top_id].op == IR_XOR) {
                            x1_id = top_id;
                            uint32_t cands[2] = { fn->insts[x1_id].a, fn->insts[x1_id].b };
                            for (int ci = 0; ci < 2; ci++) {
                                uint32_t cid = cands[ci];
                                uint32_t oth = cands[1 - ci];
                                if (cid < fn->inst_count && fn->insts[cid].block_id == b &&
                                    g.skip_inst[cid] == 0u && fn->insts[cid].op == IR_ADD &&
                                    (fn->insts[cid].type == IR_I32 || fn->insts[cid].type == IR_I64) &&
                                    fn->insts[cid].a == oth && fn->insts[cid].b == oth) {
                                    res_id = cid;
                                    break;
                                }
                            }
                        }
                        if (res_id != ZEUS_IR_NONE) {
                            bool clean = true;
                            uint32_t w = fn->insts[res_id].next_inst;
                            while (w != ZEUS_IR_NONE && w != cur) {
                                if (w != x1_id && w != x2_id && w != both_id && w != ov_id &&
                                    fn->insts[w].op != IR_CONST_I && fn->insts[w].op != IR_NOP) {
                                    clean = false;
                                    break;
                                }
                                w = fn->insts[w].next_inst;
                            }
                            if (clean && w == cur) {
                                if (x1_id != ZEUS_IR_NONE) { g.skip_inst[x1_id] = 1u; }
                                if (x2_id != ZEUS_IR_NONE) { g.skip_inst[x2_id] = 1u; }
                                if (both_id != ZEUS_IR_NONE) { g.skip_inst[both_id] = 1u; }
                                g.skip_inst[ov_id] = 1u;
                                g.skip_inst[res_id] = 29u; /* Fused ADDS/SUBS */
                                g.skip_inst[cur] = 30u;    /* Fused B.VS/B.VC */
                                fused_ovf = true;
                            }
                        }
                    }
                    if (fused_ovf) {
                        /* Fused signed overflow check into ADDS/SUBS + B.VS */
                    } else if (ins->a < fn->inst_count && fn->insts[ins->a].op == IR_VMOVMASK &&
                        fn->insts[ins->a].block_id == b && g.use_count[ins->a] == 1u &&
                        g.skip_inst[ins->a] == 0u &&
                        fn->insts[ins->a].a < fn->inst_count) {
                        /* Fused IR_VMOVMASK + IR_BR -> UMAXV.4S + FMOV + CBZ/CBNZ! */
                        g.skip_inst[ins->a] = 1u;
                        g.skip_inst[cur] = 16u;
                    } else if (!zeus_a64_match_tbz_branch(fn, g.use_count, g.skip_inst, cur,
                                          NULL, NULL, NULL, NULL)) {
                        uint32_t and_id = ZEUS_IR_NONE;
                        if (zeus_a64_match_tst_branch(fn, g.use_count, g.skip_inst, cur, 0u,
                                             &and_id, NULL, NULL, NULL, NULL, NULL, NULL)) {
                            g.skip_inst[and_id] = 1u;
                            g.skip_inst[cur] = 15u; /* Fused TST + B.NE/B.EQ */
                        }
                    }
                }
            }
        }
        /* Second pre-scan: fuse widening MUL/MADD, MADD/MSUB, shifted ALU/CMP, UBFX, LDRSB/H/W */
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                ZeusIrOp iop = (ZeusIrOp)fn->insts[cur].op;
                if (g.skip_inst[cur] == 2u) {
                    if (iop == IR_ICMP) {
                        uint32_t sh_id = ZEUS_IR_NONE, rn_id = 0u, rm_id = 0u, stype = 0u, sh = 0u;
                        bool swp = false;
                        if (zeus_a64_match_shifted_cmp(fn, g.use_count, g.skip_inst, cur, 0u,
                                              &sh_id, &rn_id, &rm_id, &stype, &sh, &swp)) {
                            g.skip_inst[sh_id] = 1u;
                        }
                    }
                    continue;
                }
                if (g.skip_inst[cur] != 0u) { continue; }
                uint32_t f_id = ZEUS_IR_NONE, a1 = 0u, a2 = 0u, a3 = 0u, a4 = 0u;
                bool w_signed = false;
                switch (iop) {
                    case IR_ICMP: {
                        const ZeusIrInst *ci = &fn->insts[cur];
                        /* Campaign 16 P6: `(x & (1 << k)) != 0` -> single `UBFX rd, rn, #k, #1`!
                         * Skip if `cur` is fused into an immediately following `IR_BR` (which
                         * lowers directly to TBZ/TBNZ/CBZ without materializing a boolean). */
                        bool fused_ubfx_bit = false;
                        bool br_owns_cmp = (g.use_count[cur] == 1u &&
                                            ci->next_inst != ZEUS_IR_NONE &&
                                            fn->insts[ci->next_inst].op == IR_BR &&
                                            fn->insts[ci->next_inst].a == cur);
                        if (!br_owns_cmp && ci->cmp == IR_CMP_NE &&
                            ci->a < fn->inst_count && ci->b < fn->inst_count) {
                            uint32_t cand_and = ZEUS_IR_NONE;
                            if (fn->insts[ci->b].op == IR_CONST_I && fn->insts[ci->b].imm_u64 == 0u) {
                                cand_and = ci->a;
                            } else if (fn->insts[ci->a].op == IR_CONST_I && fn->insts[ci->a].imm_u64 == 0u) {
                                cand_and = ci->b;
                            }
                            if (cand_and != ZEUS_IR_NONE && cand_and < fn->inst_count &&
                                fn->insts[cand_and].op == IR_AND && fn->insts[cand_and].block_id == b &&
                                g.use_count[cand_and] == 1u && g.skip_inst[cand_and] == 0u &&
                                (fn->insts[cand_and].type == IR_I32 || fn->insts[cand_and].type == IR_I64)) {
                                const ZeusIrInst *ai = &fn->insts[cand_and];
                                uint64_t mask = 0u;
                                if (ai->b < fn->inst_count && fn->insts[ai->b].op == IR_CONST_I) {
                                    mask = fn->insts[ai->b].imm_u64;
                                } else if (ai->a < fn->inst_count && fn->insts[ai->a].op == IR_CONST_I) {
                                    mask = fn->insts[ai->a].imm_u64;
                                }
                                if (ai->type == IR_I32) { mask &= 0xffffffffu; }
                                if (mask != 0u && (mask & (mask - 1u)) == 0u) {
                                    g.skip_inst[cand_and] = 1u;
                                    g.skip_inst[cur] = 27u; /* Single-instruction UBFX bit test */
                                    fused_ubfx_bit = true;
                                }
                            }
                        }
                        if (!fused_ubfx_bit &&
                            zeus_a64_match_shifted_cmp(fn, g.use_count, g.skip_inst, cur, 0u,
                                              &f_id, &a1, &a2, &a3, &a4, &w_signed)) {
                            g.skip_inst[f_id] = 1u;
                        }
                        break;
                    }
                    case IR_MUL:
                        if (zeus_a64_match_widening_mul(fn, g.use_count, g.skip_inst, cur, 0u,
                                               &w_signed, &a1, &a2, &a3, &a4)) {
                            if (a3 != ZEUS_IR_NONE) { g.skip_inst[a3] = 1u; }
                            if (a4 != ZEUS_IR_NONE) { g.skip_inst[a4] = 1u; }
                            g.skip_inst[cur] = 8u; /* SMULL / UMULL */
                        }
                        break;
                    case IR_ADD:
                    case IR_SUB:
                        if (iop == IR_SUB &&
                            (fn->insts[cur].type == IR_I32 || fn->insts[cur].type == IR_I64) &&
                            fn->insts[cur].a < fn->inst_count &&
                            fn->insts[fn->insts[cur].a].op == IR_CONST_I &&
                            fn->insts[fn->insts[cur].a].imm_u64 == 0u &&
                            fn->insts[cur].b < fn->inst_count) {
                            /* 0 - ((x [>> k]) & 1) -> single SBFX rd, rx, #k, #1 */
                            uint32_t aid = fn->insts[cur].b;
                            const ZeusIrInst *ai = &fn->insts[aid];
                            if (ai->op == IR_AND && ai->type == fn->insts[cur].type &&
                                ai->block_id == b && g.use_count[aid] == 1u &&
                                (g.skip_inst[aid] == 0u || g.skip_inst[aid] == 7u)) {
                                uint32_t src_id = ZEUS_IR_NONE;
                                if (ai->b < fn->inst_count && fn->insts[ai->b].op == IR_CONST_I &&
                                    fn->insts[ai->b].imm_u64 == 1u) {
                                    src_id = ai->a;
                                } else if (ai->a < fn->inst_count && fn->insts[ai->a].op == IR_CONST_I &&
                                           fn->insts[ai->a].imm_u64 == 1u) {
                                    src_id = ai->b;
                                }
                                if (src_id != ZEUS_IR_NONE) {
                                    uint32_t bits = (fn->insts[cur].type == IR_I64) ? 64u : 32u;
                                    if (g.skip_inst[aid] == 0u && src_id < fn->inst_count &&
                                        fn->insts[src_id].op == IR_LSHR &&
                                        fn->insts[src_id].type == fn->insts[cur].type &&
                                        fn->insts[src_id].block_id == b &&
                                        g.use_count[src_id] == 1u && g.skip_inst[src_id] == 0u &&
                                        fn->insts[src_id].b < fn->inst_count &&
                                        fn->insts[fn->insts[src_id].b].op == IR_CONST_I &&
                                        fn->insts[fn->insts[src_id].b].imm_u64 < bits) {
                                        g.skip_inst[src_id] = 1u;
                                    }
                                    g.skip_inst[aid] = 1u;
                                    g.skip_inst[cur] = 28u; /* SBFX bit-mask */
                                    break;
                                }
                            }
                        }
                        if (zeus_a64_match_madd_sub(fn, g.use_count, g.skip_inst, cur, 8u,
                                                  &f_id, &a1, &a2, &a3)) {
                            g.skip_inst[f_id] = 1u;
                            g.skip_inst[cur] = 9u; /* SMADDL / SMSUBL / UMADDL / UMSUBL */
                        } else if (zeus_a64_match_madd_sub(fn, g.use_count, g.skip_inst, cur, 0u,
                                                  &f_id, &a1, &a2, &a3)) {
                            g.skip_inst[f_id] = 1u;
                            g.skip_inst[cur] = 4u;
                        } else if (zeus_a64_match_ext_add_sub(fn, g.use_count, g.skip_inst, cur, 0u,
                                                     &f_id, &a1, &a2, &a3, &w_signed, &a4)) {
                            if (f_id != ZEUS_IR_NONE) { g.skip_inst[f_id] = 1u; }
                            g.skip_inst[a1] = 1u;
                            g.skip_inst[cur] = 11u; /* ADD/SUB (extended register, SXTW/UXTW #0..4) */
                        } else if (zeus_a64_match_shifted_alu(fn, g.use_count, g.skip_inst, cur, 0u,
                                                     &f_id, &a1, &a2, &a3, &a4)) {
                            g.skip_inst[f_id] = 1u;
                            g.skip_inst[cur] = 5u;
                        }
                        break;
                    case IR_FADD:
                    case IR_FSUB:
                        if (opt_level >= ZEUS_OPT_O2 &&
                            (obj->target_features & ZEUS_FEAT_NO_FP_CONTRACT) == 0u &&
                            zeus_a64_match_fmadd_fmsub(fn, g.use_count, g.skip_inst, cur, 0u,
                                              &f_id, &a1, &a2, &a3)) {
                            g.skip_inst[f_id] = 1u;
                            g.skip_inst[cur] = 14u; /* FMADD / FMSUB */
                        }
                        break;
                    case IR_VADD:
                        if (opt_level >= ZEUS_OPT_O2) {
                            bool vfp = (fn->insts[cur].type == IR_V4F32 || fn->insts[cur].type == IR_V2F64);
                            if ((!vfp || (obj->target_features & ZEUS_FEAT_NO_FP_CONTRACT) == 0u) &&
                                zeus_a64_match_vmla(fn, g.use_count, g.skip_inst, cur, 0u,
                                                   &f_id, &a1, &a2, &a3)) {
                                g.skip_inst[f_id] = 1u;
                                g.skip_inst[cur] = 15u; /* NEON MLA.4S / FMLA.4S / FMLA.2D */
                            } else if (zeus_a64_match_vsmlal(fn, g.use_count, g.skip_inst, cur, 0u,
                                                            &f_id, &a1, &a2, &a3)) {
                                g.skip_inst[f_id] = 1u;
                                g.skip_inst[cur] = 21u; /* NEON SMLAL + SMLAL2 */
                            } else if (zeus_a64_match_vsadalp(fn, g.use_count, g.skip_inst, cur, 0u,
                                                             &f_id, &a1, &a2)) {
                                g.skip_inst[f_id] = 1u;
                                g.skip_inst[cur] = 22u; /* NEON SADALP.2D */
                            }
                        }
                        break;
                    case IR_AND:
                        if (zeus_a64_match_ubfx(fn, g.use_count, g.skip_inst, cur, 0u,
                                              &f_id, &a1, &a2, &a3)) {
                            g.skip_inst[f_id] = 1u;
                            g.skip_inst[cur] = 7u;
                        } else if (zeus_a64_match_shifted_alu(fn, g.use_count, g.skip_inst, cur, 0u,
                                                     &f_id, &a1, &a2, &a3, &a4)) {
                            g.skip_inst[f_id] = 1u;
                            g.skip_inst[cur] = 5u;
                        } else if (fn->insts[cur].type == IR_I32 || fn->insts[cur].type == IR_I64) {
                            /* Fuse adjacent single-use IR_NOT into ARM64 BIC (and(x, ~y) -> bic rd, x, y) */
                            uint32_t prev = fn->insts[cur].prev_inst;
                            if (prev != ZEUS_IR_NONE && g.skip_inst[prev] == 0u &&
                                g.use_count[prev] == 1u && fn->insts[prev].op == IR_NOT &&
                                fn->insts[prev].type == fn->insts[cur].type &&
                                (fn->insts[cur].a == prev || fn->insts[cur].b == prev) &&
                                fn->insts[cur].a != fn->insts[cur].b) {
                                g.skip_inst[prev] = 1u;
                                g.skip_inst[cur] = 16u; /* BIC */
                            }
                        }
                        break;
                    case IR_OR:
                    case IR_XOR:
                        if (iop == IR_OR &&
                            (fn->insts[cur].type == IR_I32 || fn->insts[cur].type == IR_I64) &&
                            fn->insts[cur].a < fn->inst_count && fn->insts[cur].b < fn->inst_count) {
                            /* (x >> k) | (y << (W - k)) -> single EXTR rd, y, x, #k */
                            uint32_t wbits = (fn->insts[cur].type == IR_I64) ? 64u : 32u;
                            uint32_t pa = fn->insts[cur].a, pb = fn->insts[cur].b;
                            uint32_t lshr_id = ZEUS_IR_NONE, shl_id = ZEUS_IR_NONE;
                            if (fn->insts[pa].op == IR_LSHR && fn->insts[pb].op == IR_SHL) {
                                lshr_id = pa; shl_id = pb;
                            } else if (fn->insts[pa].op == IR_SHL && fn->insts[pb].op == IR_LSHR) {
                                lshr_id = pb; shl_id = pa;
                            }
                            if (lshr_id != ZEUS_IR_NONE &&
                                fn->insts[lshr_id].block_id == b && fn->insts[shl_id].block_id == b &&
                                fn->insts[lshr_id].type == fn->insts[cur].type &&
                                fn->insts[shl_id].type == fn->insts[cur].type &&
                                g.use_count[lshr_id] == 1u && g.use_count[shl_id] == 1u &&
                                g.skip_inst[lshr_id] == 0u && g.skip_inst[shl_id] == 0u &&
                                fn->insts[lshr_id].b < fn->inst_count &&
                                fn->insts[shl_id].b < fn->inst_count &&
                                fn->insts[fn->insts[lshr_id].b].op == IR_CONST_I &&
                                fn->insts[fn->insts[shl_id].b].op == IR_CONST_I) {
                                uint64_t kr = fn->insts[fn->insts[lshr_id].b].imm_u64;
                                uint64_t kl = fn->insts[fn->insts[shl_id].b].imm_u64;
                                if (kr >= 1u && kr < wbits && kl == (uint64_t)wbits - kr) {
                                    g.skip_inst[lshr_id] = 1u;
                                    g.skip_inst[shl_id] = 1u;
                                    g.skip_inst[cur] = 29u; /* EXTR */
                                    break;
                                }
                            }
                        }
                        if (zeus_a64_match_shifted_alu(fn, g.use_count, g.skip_inst, cur, 0u,
                                                     &f_id, &a1, &a2, &a3, &a4)) {
                            g.skip_inst[f_id] = 1u;
                            g.skip_inst[cur] = 5u;
                        } else if (fn->insts[cur].type == IR_I32 || fn->insts[cur].type == IR_I64) {
                            /* Fuse adjacent single-use IR_NOT into ARM64 ORN / EON */
                            uint32_t prev = fn->insts[cur].prev_inst;
                            if (prev != ZEUS_IR_NONE && g.skip_inst[prev] == 0u &&
                                g.use_count[prev] == 1u && fn->insts[prev].op == IR_NOT &&
                                fn->insts[prev].type == fn->insts[cur].type &&
                                (fn->insts[cur].a == prev || fn->insts[cur].b == prev) &&
                                fn->insts[cur].a != fn->insts[cur].b) {
                                g.skip_inst[prev] = 1u;
                                g.skip_inst[cur] = 16u; /* ORN / EON */
                            }
                        }
                        break;
                    case IR_NEG:
                        if ((fn->insts[cur].type == IR_I32 || fn->insts[cur].type == IR_I64) &&
                            fn->insts[cur].a < fn->inst_count) {
                            uint32_t aid = fn->insts[cur].a;
                            const ZeusIrInst *ai = &fn->insts[aid];
                            if (ai->op == IR_AND && ai->type == fn->insts[cur].type &&
                                ai->block_id == b && g.use_count[aid] == 1u &&
                                (g.skip_inst[aid] == 0u || g.skip_inst[aid] == 7u)) {
                                uint32_t src_id = ZEUS_IR_NONE;
                                if (ai->b < fn->inst_count && fn->insts[ai->b].op == IR_CONST_I &&
                                    fn->insts[ai->b].imm_u64 == 1u) {
                                    src_id = ai->a;
                                } else if (ai->a < fn->inst_count && fn->insts[ai->a].op == IR_CONST_I &&
                                           fn->insts[ai->a].imm_u64 == 1u) {
                                    src_id = ai->b;
                                }
                                if (src_id != ZEUS_IR_NONE) {
                                    uint32_t bits = (fn->insts[cur].type == IR_I64) ? 64u : 32u;
                                    if (g.skip_inst[aid] == 0u && src_id < fn->inst_count &&
                                        fn->insts[src_id].op == IR_LSHR &&
                                        fn->insts[src_id].type == fn->insts[cur].type &&
                                        fn->insts[src_id].block_id == b &&
                                        g.use_count[src_id] == 1u && g.skip_inst[src_id] == 0u &&
                                        fn->insts[src_id].b < fn->inst_count &&
                                        fn->insts[fn->insts[src_id].b].op == IR_CONST_I &&
                                        fn->insts[fn->insts[src_id].b].imm_u64 < bits) {
                                        g.skip_inst[src_id] = 1u;
                                    }
                                    g.skip_inst[aid] = 1u;
                                    g.skip_inst[cur] = 28u; /* SBFX bit-mask */
                                }
                            }
                        }
                        break;
                    case IR_SEXT:
                        if ((fn->insts[cur].type == IR_I32 || fn->insts[cur].type == IR_I64) &&
                            fn->insts[cur].a < fn->inst_count &&
                            g.skip_inst[fn->insts[cur].a] == 0u &&
                            g.use_count[fn->insts[cur].a] == 1u) {
                            const ZeusIrInst *ld = &fn->insts[fn->insts[cur].a];
                            if (ld->op == IR_LOAD && ld->block_id == b && ld->next_inst == cur &&
                                (ld->type == IR_I8 || ld->type == IR_I16 ||
                                 (ld->type == IR_I32 && fn->insts[cur].type == IR_I64))) {
                                g.skip_inst[fn->insts[cur].a] = 1u; /* Fused into LDRSB/LDRSH/LDRSW */
                                g.skip_inst[cur] = 6u;
                            }
                        }
                        break;
                    case IR_SITOFP:
                        if (fn->insts[cur].type == IR_F32 &&
                            fn->insts[cur].a < fn->inst_count &&
                            g.skip_inst[fn->insts[cur].a] == 0u &&
                            g.use_count[fn->insts[cur].a] == 1u) {
                            const ZeusIrInst *vr = &fn->insts[fn->insts[cur].a];
                            if (vr->op == IR_VREDUCE_ADD && vr->type == IR_I32 &&
                                vr->block_id == b && vr->next_inst == cur) {
                                g.skip_inst[fn->insts[cur].a] = 1u; /* Fused into ADDV.4S + SCVTF S,S */
                                g.skip_inst[cur] = 29u;
                            }
                        }
                        break;
                    case IR_VNEON:
                        if (fn->insts[cur].cmp == (uint8_t)IR_VNEON_SCALAR_F16_TO_F32 &&
                            fn->insts[cur].a < fn->inst_count &&
                            g.skip_inst[fn->insts[cur].a] == 0u &&
                            g.use_count[fn->insts[cur].a] == 1u) {
                            const ZeusIrInst *ld = &fn->insts[fn->insts[cur].a];
                            if (ld->op == IR_LOAD && !ld->is_volatile && ld->type == IR_I16 &&
                                ld->block_id == b && ld->next_inst == cur) {
                                BaseImmAddrMatch f16_bm;
                                bool f16_has_bm = zeus_a64_match_base_imm_addr(
                                    &g, b, fn->insts[cur].a, ld->a, 2u, &f16_bm);
                                bool f16_sp_alloca = (!f16_has_bm && ld->a < fn->inst_count &&
                                                      fn->insts[ld->a].op == IR_ALLOCA &&
                                                      fn->insts[ld->a].a <= 16u &&
                                                      (g.alloca_off[ld->a] & 1u) == 0u &&
                                                      g.alloca_off[ld->a] <= 0xfffu * 2u);
                                if (f16_has_bm || f16_sp_alloca ||
                                    (ld->a < fn->inst_count && g.skip_inst[ld->a] == 0u)) {
                                    g.skip_inst[fn->insts[cur].a] = 1u; /* Fused into LDR H + FCVT S,H */
                                    g.skip_inst[cur] = 30u;
                                }
                            }
                        }
                        break;
                    default:
                        break;
                }
            }
        }
        /* Third pre-scan: ARM64 X0 register targeting for call results, call arg0, and return vals.
         * X0 is never allocated by regalloc, so single-use short-lived X0 targeting is interference-free. */
        /* X0-targeting: skip when regalloc pre-assigned IR_ARG 0 directly into X0 so X0 is never clobbered. */
        bool has_arg_x0 = false;
        if (g.use_regalloc && fn->block_count > 0u) {
            for (uint32_t a0 = fn->blocks[0].first_inst; a0 != ZEUS_IR_NONE;
                 a0 = fn->insts[a0].next_inst) {
                if (fn->insts[a0].op == IR_ARG && g.ra.reg[a0] == (int8_t)ARM64_X0) {
                    has_arg_x0 = true;
                    break;
                }
            }
        }
        if (g.use_regalloc) {
            for (uint32_t b = 0u; b < fn->block_count; b++) {
                for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                     cur = fn->insts[cur].next_inst) {
                    const ZeusIrInst *ins = &fn->insts[cur];
                    if (!has_arg_x0 &&
                        ins->op == IR_CALL && ins->call->ret_abi.kind == ABI_SCALAR &&
                        ins->type != IR_VOID && !zeus_ir_type_is_float(ins->type) &&
                        g.use_count[cur] == 1u && g.ra.is_fp[cur] == 0u) {
                        for (uint32_t w = ins->next_inst; w != ZEUS_IR_NONE;
                             w = fn->insts[w].next_inst) {
                            const ZeusIrInst *wins = &fn->insts[w];
                            if (zeus_a64_inst_directly_uses(fn, w, cur)) {
                                if (g.skip_inst[w] != 1u &&
                                    zeus_a64_arm64_noop_alias(fn, w) == w &&
                                    wins->op != IR_CALL && wins->op != IR_JMP &&
                                    wins->op != IR_BR && wins->op != IR_SWITCH &&
                                    (wins->op != IR_RET || fn->ret_abi.kind == ABI_SCALAR)) {
                                    g.ra.reg[cur] = (int8_t)ARM64_X0;
                                }
                                break;
                            }
                            if (wins->op == IR_CALL || wins->op == IR_TLS_ADDR ||
                                wins->op == IR_DYN_ALLOCA || g.ra.reg[w] == (int8_t)ARM64_X0) {
                                break;
                            }
                        }
                    }
                    if (ins->op == IR_RET && fn->ret_abi.kind == ABI_SCALAR &&
                        !zeus_ir_type_is_float(fn->ret_type) && ins->a != ZEUS_IR_NONE) {
                        uint32_t v = ins->a;
                        if (v == ins->prev_inst && g.use_count[v] == 1u &&
                            g.skip_inst[v] != 1u && g.ra.is_fp[v] == 0u &&
                            zeus_a64_is_x0_targetable_gp_op(fn->insts[v].op)) {
                            ZeusIrOp vop = (ZeusIrOp)fn->insts[v].op;
                            if (!has_arg_x0 || vop == IR_LOAD || vop == IR_SEXT ||
                                vop == IR_ZEXT || vop == IR_TRUNC || vop == IR_ADD ||
                                vop == IR_SUB || vop == IR_AND || vop == IR_OR || vop == IR_XOR) {
                                g.ra.reg[v] = (int8_t)ARM64_X0;
                            }
                        }
                    }
                    if (ins->op == IR_CALL && ins->arg_count >= 1u &&
                        (!ins->call->is_variadic || ins->call->fixed_arg_count >= 1u) &&
                        ins->call->arg_abis[0].kind == ABI_SCALAR) {
                        uint32_t arg0 = fn->arg_pool[ins->arg_start];
                        if (arg0 < fn->inst_count && !zeus_ir_type_is_float(fn->insts[arg0].type) &&
                            arg0 == ins->prev_inst && g.use_count[arg0] == 1u &&
                            g.skip_inst[arg0] != 1u && g.ra.is_fp[arg0] == 0u &&
                            zeus_a64_is_x0_targetable_gp_op(fn->insts[arg0].op)) {
                            ZeusIrOp aop = (ZeusIrOp)fn->insts[arg0].op;
                            bool safe_with_x0 = (ins->arg_count == 1u && ins->sym.ptr != NULL &&
                                                 ins->call_ret_ptr == ZEUS_IR_NONE &&
                                                 (aop == IR_LOAD || aop == IR_SEXT ||
                                                  aop == IR_ZEXT || aop == IR_TRUNC));
                            if (!has_arg_x0 || safe_with_x0) {
                                g.ra.reg[arg0] = (int8_t)ARM64_X0;
                            }
                        }
                    }
                }
            }
        }
        /* Third pre-scan: fold vectorized loop pointer bumps (+32 / +64) into post-index
         * LDP Q,Q [rp], #32 and STP Q,Q [rp], #32 when pointer PHI & bump share a register! */
        if (g.use_regalloc) {
            for (uint32_t b = 0u; b < fn->block_count; b++) {
                bool has_vec_mem = false;
                for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                     cur = fn->insts[cur].next_inst) {
                    if (fn->insts[cur].op == IR_VLOAD || fn->insts[cur].op == IR_VSTORE) {
                        has_vec_mem = true;
                        break;
                    }
                }
                if (!has_vec_mem) { continue; }
                for (uint32_t p_id = fn->blocks[b].first_inst; p_id != ZEUS_IR_NONE;
                     p_id = fn->insts[p_id].next_inst) {
                    if (fn->insts[p_id].op != IR_PHI) { break; }
                    if (fn->insts[p_id].type != IR_PTR || val_reg(&g, p_id) < 0) { continue; }
                    int8_t rp_reg = val_reg(&g, p_id);
                    uint32_t p2i_id = ZEUS_IR_NONE, add_id = ZEUS_IR_NONE;
                    uint64_t step_b = 0u;
                    uint32_t pairs[8];
                    uint8_t pair_is_st[8];
                    int64_t pair_off[8];
                    uint32_t npair = 0u;
                    uint32_t seen_uses = 0u;
                    bool ok_p = true;
                    for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE && ok_p;
                         cur = fn->insts[cur].next_inst) {
                        const ZeusIrInst *ci = &fn->insts[cur];
                        if (ci->op == IR_PHI) { continue; }
                        if (ci->op == IR_PTRTOINT && ci->a == p_id) {
                            if (p2i_id != ZEUS_IR_NONE) { ok_p = false; break; }
                            p2i_id = cur;
                            seen_uses++;
                        } else if (ci->op == IR_VLOAD && ci->a == p_id) {
                            uint32_t nxt = ci->next_inst;
                            if (add_id != ZEUS_IR_NONE || nxt == ZEUS_IR_NONE ||
                                fn->insts[nxt].op != IR_VLOAD || fn->insts[nxt].a != p_id ||
                                (int64_t)fn->insts[nxt].imm_u64 != (int64_t)ci->imm_u64 + 16 ||
                                val_reg(&g, cur) < 0 || val_reg(&g, nxt) < 0 ||
                                val_reg(&g, cur) == val_reg(&g, nxt) || npair >= 8u) {
                                ok_p = false; break;
                            }
                            pairs[npair] = cur;
                            pair_is_st[npair] = 0u;
                            pair_off[npair] = (int64_t)ci->imm_u64;
                            npair++;
                            seen_uses += 2u;
                            cur = nxt;
                        } else if (ci->op == IR_VSTORE && ci->a == p_id) {
                            uint32_t nxt = ci->next_inst;
                            if (add_id != ZEUS_IR_NONE || nxt == ZEUS_IR_NONE ||
                                fn->insts[nxt].op != IR_VSTORE || fn->insts[nxt].a != p_id ||
                                (int64_t)fn->insts[nxt].imm_u64 != (int64_t)ci->imm_u64 + 16 ||
                                npair >= 8u) {
                                ok_p = false; break;
                            }
                            pairs[npair] = cur;
                            pair_is_st[npair] = 1u;
                            pair_off[npair] = (int64_t)ci->imm_u64;
                            npair++;
                            seen_uses += 2u;
                            cur = nxt;
                        } else if (ci->op == IR_ADD && p2i_id != ZEUS_IR_NONE &&
                                   ci->a == p2i_id && ci->b < fn->inst_count &&
                                   fn->insts[ci->b].op == IR_CONST_I &&
                                   (fn->insts[ci->b].imm_u64 == 32u || fn->insts[ci->b].imm_u64 == 64u)) {
                            if (add_id != ZEUS_IR_NONE) { ok_p = false; break; }
                            add_id = cur;
                            step_b = fn->insts[ci->b].imm_u64;
                        } else if (ci->a == p_id || ci->b == p_id || ci->c == p_id) {
                            ok_p = false; break;
                        }
                    }
                    if (!ok_p || p2i_id == ZEUS_IR_NONE || add_id == ZEUS_IR_NONE ||
                        seen_uses != g.use_count[p_id] || g.use_count[p2i_id] != 1u ||
                        g.skip_inst[add_id] != 0u) {
                        continue;
                    }
                    if (val_reg(&g, add_id) != rp_reg) { continue; }
                    bool i2p_ok = true;
                    for (uint32_t cur = fn->insts[add_id].next_inst; cur != ZEUS_IR_NONE;
                         cur = fn->insts[cur].next_inst) {
                        if (fn->insts[cur].op == IR_INTTOPTR && fn->insts[cur].a == add_id) {
                            if (val_reg(&g, cur) != rp_reg) { i2p_ok = false; break; }
                        }
                    }
                    if (!i2p_ok) { continue; }

                    if (step_b == 32u && npair == 1u && pair_off[0] == 0) {
                        g.skip_inst[pairs[0]] = 23u;
                        g.skip_inst[add_id] = 1u;
                    } else if (step_b == 32u && npair == 2u && pair_off[0] == 0 && pair_off[1] == 0 &&
                               pair_is_st[0] == 0u && pair_is_st[1] == 1u) {
                        g.skip_inst[pairs[1]] = 23u;
                        g.skip_inst[add_id] = 1u;
                    } else if (step_b == 64u && npair == 2u && pair_off[0] == 0 && pair_off[1] == 32 &&
                               pair_is_st[0] == pair_is_st[1]) {
                        g.skip_inst[pairs[0]] = 23u;
                        g.skip_inst[pairs[1]] = 23u;
                        g.skip_inst[add_id] = 1u;
                    } else if (step_b == 64u && npair == 4u &&
                               pair_off[0] == 0 && pair_is_st[0] == 0u &&
                               pair_off[1] == 0 && pair_is_st[1] == 1u &&
                               pair_off[2] == 32 && pair_is_st[2] == 0u &&
                               pair_off[3] == 32 && pair_is_st[3] == 1u) {
                        g.skip_inst[pairs[1]] = 23u;
                        g.skip_inst[pairs[2]] = 24u;
                        g.skip_inst[pairs[3]] = 23u;
                        g.skip_inst[add_id] = 1u;
                    }
                }
            }
        }
    }

    /* 2c. Assign compacted stack offsets ONLY to live, non-skipped spilled SSA values */
    if (g.use_regalloc && g.ra.spill_slot_count > 0u) {
        uint32_t *slot_off = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint32_t, g.ra.spill_slot_count);
        for (uint32_t s = 0u; s < g.ra.spill_slot_count; s++) { slot_off[s] = UINT32_MAX; }
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op == IR_ALLOCA || ins->type == IR_VOID ||
                    zeus_a64_arm64_noop_alias(fn, cur) != cur ||
                    val_reg(&g, cur) >= 0 || is_remat_const(&g, cur) ||
                    g.skip_inst[cur] == 1u || g.skip_inst[cur] == 2u) {
                    continue;
                }
                if (opt_level >= ZEUS_OPT_O1 && ins->op == IR_CALL &&
                    ins->call->ret_abi.kind == ABI_SCALAR && g.use_count[cur] == 0u) {
                    continue;
                }
                if (opt_level >= ZEUS_OPT_O1 &&
                    (ins->op == IR_ICMP || ins->op == IR_FCMP) &&
                    g.use_count[cur] == 1u && ins->next_inst != ZEUS_IR_NONE &&
                    fn->insts[ins->next_inst].op == IR_BR &&
                    fn->insts[ins->next_inst].a == cur) {
                    continue;
                }
                if (zeus_ir_type_is_vec(ins->type)) {
                    if (!zeus_align_up_u64(cur_off, 16u, &cur_off)) { goto fail; }
                    g.val_off[cur] = (uint32_t)cur_off;
                    if (!zeus_add_u64(cur_off, 16u, &cur_off)) { goto fail; }
                    continue;
                }
                uint32_t sl = g.ra.spill_slot[cur];
                if (sl < g.ra.spill_slot_count) {
                    if (slot_off[sl] == UINT32_MAX) {
                        if (!zeus_align_up_u64(cur_off, 8u, &cur_off)) { goto fail; }
                        slot_off[sl] = (uint32_t)cur_off;
                        if (!zeus_add_u64(cur_off, 8u, &cur_off)) { goto fail; }
                    }
                    g.val_off[cur] = slot_off[sl];
                } else {
                    uint64_t vbytes = zeus_ir_type_is_vec(ins->type) ? 16u : 8u;
                    if (!zeus_align_up_u64(cur_off, vbytes, &cur_off)) { goto fail; }
                    g.val_off[cur] = (uint32_t)cur_off;
                    if (!zeus_add_u64(cur_off, vbytes, &cur_off)) { goto fail; }
                }
            }
        }
    } else if (use_o0_fast) {
        /* Spill offsets were already assigned relative to 0 during zeus_a64_fast_regalloc_o0 */
        if (o0_spill_bytes > 0u) {
            if (!zeus_align_up_u64(cur_off, 16u, &cur_off)) { goto fail; }
            o0_val_base = (uint32_t)cur_off;
            if (!zeus_add_u64(cur_off, o0_spill_bytes, &cur_off)) { goto fail; }
        }
    } else {
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op != IR_ALLOCA && ins->type != IR_VOID &&
                    resolve_alias(&g, cur) == cur &&
                    val_reg(&g, cur) < 0 && !is_remat_const(&g, cur) &&
                    g.skip_inst[cur] != 1u && g.skip_inst[cur] != 2u) {
                    if (opt_level >= ZEUS_OPT_O1 && ins->op == IR_CALL &&
                        ins->call->ret_abi.kind == ABI_SCALAR && g.use_count[cur] == 0u) {
                        continue;
                    }
                    if ((ins->op == IR_ICMP || ins->op == IR_FCMP) &&
                        g.use_count[cur] == 1u && ins->next_inst != ZEUS_IR_NONE &&
                        fn->insts[ins->next_inst].op == IR_BR &&
                        fn->insts[ins->next_inst].a == cur) {
                        continue;
                    }
                    uint64_t vbytes = zeus_ir_type_is_vec(ins->type) ? 16u : 8u;
                    if (!zeus_align_up_u64(cur_off, vbytes, &cur_off)) { goto fail; }
                    g.val_off[cur] = (uint32_t)cur_off;
                    if (!zeus_add_u64(cur_off, vbytes, &cur_off)) { goto fail; }
                }
            }
        }
    }

    /* Callee-saved register save area */
    if (g.saved_gp_cnt > 0u || g.saved_fp_cnt > 0u) {
        if (!zeus_align_up_u64(cur_off, 8u, &cur_off)) { goto fail; }
        g.save_area_off = (uint32_t)cur_off;
        cur_off += ((uint64_t)g.saved_gp_cnt + (uint64_t)g.saved_fp_cnt) * 8u;
    }

    /* Check if any non-tail calls remain (functions with only tail calls can be frameless!) */
    bool has_non_tail_calls = (opt_level < ZEUS_OPT_O2) ? has_calls : false;
    if (has_calls && opt_level >= ZEUS_OPT_O2) {
        for (uint32_t b = 0u; b < fn->block_count && !has_non_tail_calls; b++) {
            for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ins = &fn->insts[cur];
                if (ins->op == IR_TLS_ADDR) { has_non_tail_calls = true; continue; }
                if (ins->op != IR_CALL) { continue; }
                if (zeus_match_inline_math_call(fn, ins, target, g.inline_math_mask) != 0) {
                    continue;
                }
                uint32_t cbytes = ins->arg_count > 0u
                                      ? zeus_a64_compute_arg_locs(target, ins->call->arg_abis, ins->arg_count,
                                                         ins->call->is_variadic, ins->call->fixed_arg_count, NULL)
                                      : 0u;
                if (!zeus_a64_is_tail_call_inst(&g, cur, cbytes)) {
                    has_non_tail_calls = true;
                    break;
                }
            }
        }
    }

    if (!zeus_align_up_u64(cur_off, 16u, &cur_off) || cur_off > UINT32_MAX) {
        goto fail;
    }
    g.frame_size = (uint32_t)cur_off;
    g.is_frameless = (!has_non_tail_calls && !uses_va && !fn->has_dyn_alloca &&
                      !needs_scratch16 && !needs_sret && g.frame_size == 0u &&
                      g.saved_gp_cnt == 0u && g.saved_fp_cnt == 0u && fixed_in_stack == 0u);
    g.omit_fp_lr = (!g.is_frameless && !has_non_tail_calls && !uses_va && !fn->has_dyn_alloca &&
                    fixed_in_stack == 0u && g.frame_size < 4096u);
    g.fast_frame = (!g.is_frameless && !g.omit_fp_lr && !fn->has_dyn_alloca && g.frame_size > 0u &&
                    max_out_stack_bytes == 0u && !uses_va && fixed_in_stack == 0u &&
                    (16u + g.frame_size) <= 504u);

    if (g.fast_frame) {
        /* Shift all frame-relative offsets by +16 so [SP, #0..15] holds (FP, LR) */
        for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (fn->insts[cur].op == IR_ALLOCA && g.alloca_off[cur] != UINT32_MAX) {
                g.alloca_off[cur] += 16u;
            }
        }
        g.scratch16_off += 16u;
        g.sret_off += 16u;
        g.save_area_off += 16u;
    }
    uint32_t val_shift = (use_o0_fast ? o0_val_base : 0u) + (g.fast_frame ? 16u : 0u);
    if (val_shift > 0u && (!use_o0_fast || o0_spill_bytes > 0u)) {
        for (uint32_t i = 0u; i < fn->inst_count; i++) {
            if (g.val_off[i] != UINT32_MAX) {
                g.val_off[i] += val_shift;
            }
        }
    }
#if defined(ZEUS_DEBUG) || !defined(NDEBUG)
    bool verify_frame = true;
#else
    bool verify_frame = obj->verify_ir;
#endif
    if (verify_frame && !arm64_frame_verify(&g, fn, target, needs_scratch16, needs_sret, diags)) {
        goto fail;
    }

    /* 2d. Entry-block early-return shrink-wrapping (-O2):
     * If bb0 only uses caller-saved regs and branches directly to a frameless early-return
     * block (fast_bb) vs a single-pred slow_bb, defer prologue/callee-saves into slow_bb! */
    uint32_t deferred_arg_mask = 0u;
    if (opt_level >= ZEUS_OPT_O2 && g.use_regalloc && !g.is_frameless && !uses_va &&
        !fn->has_dyn_alloca &&
        !needs_sret && !needs_scratch16 && fixed_in_stack == 0u &&
        fn->ret_abi.kind == ABI_SCALAR && fn->block_count >= 3u) {
        uint32_t b0_last = fn->blocks[0].last_inst;
        if (b0_last != ZEUS_IR_NONE && fn->insts[b0_last].op == IR_BR) {
            uint32_t bt = fn->insts[b0_last].b;
            uint32_t bf = fn->insts[b0_last].c;
            if (bt != bf && bt != 0u && bf != 0u && bt < fn->block_count && bf < fn->block_count) {
                uint32_t *pcnt = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint32_t, fn->block_count);
                for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
                    uint32_t tl = fn->blocks[bi].last_inst;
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
                uint32_t nondef_gp = 0u, nondef_fp = 0u;
                if (args_ok) {
                    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
                         cur = fn->insts[cur].next_inst) {
                        const ZeusIrInst *ai = &fn->insts[cur];
                        if (ai->op != IR_ARG) { continue; }
                        uint32_t idx = (uint32_t)ai->imm_u64;
                        if (idx >= fn->param_count) {
                            args_ok = false;
                            break;
                        }
                        ZeusAbiClassKind pk = (ZeusAbiClassKind)fn->param_abis[idx].kind;
                        bool direct_sreg = (pk == ABI_STRUCT_REGS && ai->a == ZEUS_IR_NONE && ai->b < 2u);
                        bool direct_sind = (pk == ABI_STRUCT_INDIRECT && ai->a == ZEUS_IR_NONE);
                        if (pk != ABI_SCALAR && !direct_sreg && !direct_sind) {
                            args_ok = false;
                            break;
                        }
                        const ArgLoc *al = &param_locs[idx];
                        if (al->kind != ARG_GP_REG && al->kind != ARG_FP_REG &&
                            !(direct_sind && al->kind == ARG_GP_PTR)) {
                            args_ok = false;
                            break;
                        }
                        int8_t dst_r = val_reg(&g, cur);
                        bool fp = (al->kind == ARG_FP_REG);
                        uint32_t phys_in = al->reg_idx + (direct_sreg ? ai->b : 0u);
                        uint32_t dbit = fp ? (8u + phys_in) : phys_in;
                        if (phys_in >= 8u || dbit >= 32u) {
                            args_ok = false;
                            break;
                        }
                        if (dst_r < 0 || zeus_a64_reg_is_callee_saved_arm64(dst_r, fp)) {
                            deferred_arg_mask |= (1u << dbit);
                            if (fp) { def_fp |= (1u << phys_in); }
                            else { def_gp |= (1u << phys_in); }
                        } else {
                            if (fp) { nondef_fp |= (1u << (uint32_t)dst_r); }
                            else { nondef_gp |= (1u << (uint32_t)dst_r); }
                        }
                    }
                    if ((def_gp & nondef_gp) != 0u || (def_fp & nondef_fp) != 0u) {
                        args_ok = false;
                    }
                }
                if (args_ok) {
                    /* Campaign 14: Walk up to 4 frameless-safe early-guard blocks
                     * (skipping cold IR_TRAP-only branches like Safe C null/div guards!)
                     * until reaching a frameless early-return vs slow-path branch! */
                    uint32_t cur_pre = 0u;
                    uint32_t pre_chain[4];
                    uint32_t pre_cnt = 0u;
                    while (pre_cnt < 4u && cur_pre < fn->block_count) {
                        uint32_t clast = fn->blocks[cur_pre].last_inst;
                        if (clast == ZEUS_IR_NONE || fn->insts[clast].op != IR_BR) { break; }
                        if (!zeus_a64_block_is_frameless_safe(&g, cur_pre, deferred_arg_mask,
                                                              def_gp, def_fp, false)) {
                            break;
                        }
                        pre_chain[pre_cnt++] = cur_pre;
                        uint32_t cbt = fn->insts[clast].b;
                        uint32_t cbf = fn->insts[clast].c;
                        if (cbt == cbf || cbt == 0u || cbf == 0u ||
                            cbt >= fn->block_count || cbf >= fn->block_count) {
                            break;
                        }
                        bool cbt_ret_ok = zeus_a64_block_is_frameless_safe(&g, cbt, deferred_arg_mask,
                                                                           def_gp, def_fp, true) &&
                                          (pcnt[cbt] == 1u ||
                                           fn->blocks[cbt].first_inst == fn->blocks[cbt].last_inst);
                        bool cbf_ret_ok = zeus_a64_block_is_frameless_safe(&g, cbf, deferred_arg_mask,
                                                                           def_gp, def_fp, true) &&
                                          (pcnt[cbf] == 1u ||
                                           fn->blocks[cbf].first_inst == fn->blocks[cbf].last_inst);
                        if (cbt_ret_ok && !is_noop_trampoline(&g, cbf, NULL)) {
                            g.shrink_fast_bb = cbt;
                            g.shrink_slow_bb = cbf;
                            g.shrink_last_pre_bb = cur_pre;
                            g.shrink_prolog_bb = fn->block_count + 1u;
                            if (pcnt[cbt] > 1u) { g.shrink_fast_stub_bb = fn->block_count + 2u; }
                            break;
                        }
                        if (cbf_ret_ok && !is_noop_trampoline(&g, cbt, NULL)) {
                            g.shrink_fast_bb = cbf;
                            g.shrink_slow_bb = cbt;
                            g.shrink_last_pre_bb = cur_pre;
                            g.shrink_prolog_bb = fn->block_count + 1u;
                            if (pcnt[cbf] > 1u) { g.shrink_fast_stub_bb = fn->block_count + 2u; }
                            break;
                        }
                        /* Check if one target is a cold IR_TRAP block and the other is a single-pred
                         * forward guard block (`cur_pre < next_pre`, no PHIs) */
                        bool cbt_trap = (fn->blocks[cbt].first_inst == fn->blocks[cbt].last_inst &&
                                         fn->blocks[cbt].last_inst != ZEUS_IR_NONE &&
                                         fn->insts[fn->blocks[cbt].last_inst].op == IR_TRAP);
                        bool cbf_trap = (fn->blocks[cbf].first_inst == fn->blocks[cbf].last_inst &&
                                         fn->blocks[cbf].last_inst != ZEUS_IR_NONE &&
                                         fn->insts[fn->blocks[cbf].last_inst].op == IR_TRAP);
                        uint32_t nxt = ZEUS_IR_NONE;
                        if (cbt_trap && !cbf_trap && cbf > cur_pre && pcnt[cbf] == 1u &&
                            !zeus_a64_bb_starts_with_phi(fn, cbf)) {
                            nxt = cbf;
                        } else if (cbf_trap && !cbt_trap && cbt > cur_pre && pcnt[cbt] == 1u &&
                                   !zeus_a64_bb_starts_with_phi(fn, cbt)) {
                            nxt = cbt;
                        } else {
                            break;
                        }
                        cur_pre = nxt;
                    }
                    if (g.shrink_prolog_bb != ZEUS_IR_NONE) {
                        g.shrink_deferred_mask = deferred_arg_mask;
                        g.shrink_pre_cnt = pre_cnt;
                        for (uint32_t pk = 0u; pk < pre_cnt; pk++) {
                            g.shrink_pre_bbs[pk] = pre_chain[pk];
                        }
                    }
                }
            }
        }
    }

    /* 2e. Pre-loop entry guard shrink-wrapping (-O2):
     * If bb0 has only IR_ARG/CONST/NOP + IR_JMP(hdr), and hdr is pure PHIs + ICMP + BR
     * where one target is a trivial single-inst IR_RET (e.g. `while (lo < up) { ... }`),
     * emit a 2-instruction frameless early-exit check right before the prologue! */
    if (opt_level >= ZEUS_OPT_O2 && g.use_regalloc && !g.is_frameless &&
        g.shrink_prolog_bb == ZEUS_IR_NONE && !uses_va && !needs_sret && !needs_scratch16 &&
        fixed_in_stack == 0u && fn->ret_abi.kind == ABI_SCALAR && fn->block_count >= 3u) {
        uint32_t b0_last = fn->blocks[0].last_inst;
        if (b0_last != ZEUS_IR_NONE && fn->insts[b0_last].op == IR_JMP) {
            bool b0_trivial = true;
            for (uint32_t c = fn->blocks[0].first_inst; c != b0_last; c = fn->insts[c].next_inst) {
                ZeusIrOp op = fn->insts[c].op;
                if (op != IR_ARG && op != IR_CONST_I && op != IR_CONST_F && op != IR_NOP) {
                    b0_trivial = false;
                    break;
                }
            }
            uint32_t hdr = fn->insts[b0_last].a;
            if (b0_trivial && hdr > 0u && hdr < fn->block_count) {
                uint32_t hcur = fn->blocks[hdr].first_inst;
                while (hcur != ZEUS_IR_NONE && fn->insts[hcur].op == IR_PHI) {
                    hcur = fn->insts[hcur].next_inst;
                }
                if (hcur != ZEUS_IR_NONE && fn->insts[hcur].op == IR_ICMP) {
                    uint32_t hbr = fn->insts[hcur].next_inst;
                    if (hbr != ZEUS_IR_NONE && hbr == fn->blocks[hdr].last_inst &&
                        fn->insts[hbr].op == IR_BR && fn->insts[hbr].a == hcur) {
                        const ZeusIrInst *cins = &fn->insts[hcur];
                        ZeusIrType cty = fn->insts[cins->a].type;
                        if (cty == IR_I32 || cty == IR_I64 || cty == IR_PTR) {
                            uint32_t bt = fn->insts[hbr].b;
                            uint32_t bf = fn->insts[hbr].c;
                            uint32_t exit_bb = ZEUS_IR_NONE;
                            bool exit_on_true = false;
                            if (bt < fn->block_count &&
                                fn->blocks[bt].first_inst == fn->blocks[bt].last_inst &&
                                fn->blocks[bt].last_inst != ZEUS_IR_NONE &&
                                fn->insts[fn->blocks[bt].last_inst].op == IR_RET) {
                                exit_bb = bt;
                                exit_on_true = true;
                            } else if (bf < fn->block_count &&
                                       fn->blocks[bf].first_inst == fn->blocks[bf].last_inst &&
                                       fn->blocks[bf].last_inst != ZEUS_IR_NONE &&
                                       fn->insts[fn->blocks[bf].last_inst].op == IR_RET) {
                                exit_bb = bf;
                                exit_on_true = false;
                            }
                            if (exit_bb != ZEUS_IR_NONE) {
                                const ZeusIrInst *rins = &fn->insts[fn->blocks[exit_bb].last_inst];
                                bool ret_ok = (rins->a == ZEUS_IR_NONE) ||
                                              (rins->a < fn->inst_count &&
                                               fn->insts[rins->a].op == IR_CONST_I);
                                /* Resolve cmp operands through hdr PHIs for pred bb0 */
                                uint32_t op_ids[2] = {resolve_alias(&g, cins->a),
                                                      resolve_alias(&g, cins->b)};
                                for (int k = 0; k < 2; k++) {
                                    uint32_t v = op_ids[k];
                                    if (v < fn->inst_count && fn->insts[v].op == IR_PHI &&
                                        fn->insts[v].block_id == hdr) {
                                        const ZeusIrInst *phi = &fn->insts[v];
                                        uint32_t found = ZEUS_IR_NONE;
                                        for (uint32_t pi = 0u; pi < phi->arg_count; pi += 2u) {
                                            if (fn->arg_pool[phi->arg_start + pi] == 0u) {
                                                found = resolve_alias(&g, fn->arg_pool[phi->arg_start + pi + 1u]);
                                                break;
                                            }
                                        }
                                        op_ids[k] = found;
                                    }
                                }
                                bool ops_ok = ret_ok;
                                int op_reg[2] = {-1, -1};
                                bool op_const[2] = {false, false};
                                uint64_t op_imm[2] = {0u, 0u};
                                for (int k = 0; k < 2 && ops_ok; k++) {
                                    uint32_t v = op_ids[k];
                                    if (v >= fn->inst_count) { ops_ok = false; break; }
                                    if (fn->insts[v].op == IR_CONST_I) {
                                        op_const[k] = true;
                                        op_imm[k] = fn->insts[v].imm_u64;
                                    } else if (fn->insts[v].op == IR_ARG) {
                                        uint32_t aidx = (uint32_t)fn->insts[v].imm_u64;
                                        if (aidx < fn->param_count &&
                                            fn->param_abis[aidx].kind == ABI_SCALAR &&
                                            param_locs[aidx].kind == ARG_GP_REG) {
                                            op_reg[k] = (int)param_locs[aidx].reg_idx;
                                        } else {
                                            ops_ok = false;
                                        }
                                    } else {
                                        ops_ok = false;
                                    }
                                }
                                if (ops_ok && !op_const[0]) {
                                    bool c64 = ir_type_is_64(cty);
                                    Arm64Cond cc = zeus_a64_map_icmp_cond(cins->cmp);
                                    if (!exit_on_true) { cc = (Arm64Cond)((uint32_t)cc ^ 1u); }
                                    g.shrink_fast_bb = exit_bb;
                                    g.shrink_fast_stub_bb = fn->block_count + 2u;
                                    if (op_const[1] && op_imm[1] == 0u &&
                                        (cc == ARM64_COND_EQ || cc == ARM64_COND_NE)) {
                                        size_t br_off = obj->text.len;
                                        bool is_nz = (cc == ARM64_COND_NE);
                                        uint32_t w = is_nz ? arm64_cbnz(c64, (uint32_t)op_reg[0], 0)
                                                           : arm64_cbz(c64, (uint32_t)op_reg[0], 0);
                                        BranchFixKind fk = is_nz ? (c64 ? BFIX_CBNZ64 : BFIX_CBNZ32)
                                                                 : (c64 ? BFIX_CBZ64 : BFIX_CBZ32);
                                        if (!emit32(obj, w) ||
                                            !zeus_a64_add_branch_fix(&g, br_off, g.shrink_fast_stub_bb,
                                                            fk, (uint32_t)op_reg[0], ARM64_COND_AL)) {
                                            goto fail;
                                        }
                                    } else {
                                        if (op_const[1] && op_imm[1] <= 0xfffu) {
                                            if (!emit32(obj, arm64_cmp_imm(c64, (uint32_t)op_reg[0],
                                                                           (uint32_t)op_imm[1]))) {
                                                goto fail;
                                            }
                                        } else if (op_const[1]) {
                                            if (!arm64_emit_mov_imm64(&obj->text, ARM64_X9, op_imm[1]) ||
                                                !emit32(obj, arm64_cmp_reg(c64, (uint32_t)op_reg[0],
                                                                           ARM64_X9))) {
                                                goto fail;
                                            }
                                        } else {
                                            if (!emit32(obj, arm64_cmp_reg(c64, (uint32_t)op_reg[0],
                                                                           (uint32_t)op_reg[1]))) {
                                                goto fail;
                                            }
                                        }
                                        size_t br_off = obj->text.len;
                                        if (!emit32(obj, arm64_b_cond(cc, 0)) ||
                                            !zeus_a64_add_branch_fix(&g, br_off, g.shrink_fast_stub_bb,
                                                            BFIX_BCOND, 0u, cc)) {
                                            goto fail;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /* Pre-reserve code buffer for the whole function so emit32 stays on the inline fast path */
    if (!zeus_buf_reserve(&obj->text, obj->text.len + (size_t)fn->inst_count * 12u + 256u)) {
        goto fail;
    }

    /* 3. Function prologue (deferred to shrink_slow_bb if shrink-wrapping active) */
    if (!g.is_frameless && g.shrink_slow_bb == ZEUS_IR_NONE) {
        if (!zeus_a64_emit_prologue_body(&g, needs_sret)) { goto fail; }
        fn_prolog_end = (uint32_t)obj->text.len;
    }

    /* AAPCS64 Linux variadic register save area (must precede parameter moves) */
    if (fn->is_variadic && target->abi == ZEUS_ABI_ARM64_LINUX) {
        for (uint32_t r = g.va_fixed_ngr; r < 8u; r++) {
            if (!zeus_a64_emit_store_sp64(obj, r, g.va_gr_base_off + r * 8u)) { goto fail; }
        }
        for (uint32_t r = g.va_fixed_nvr; r < 8u; r++) {
            uint32_t off = g.va_vr_base_off + r * 16u;
            if (off <= 65520u && (off & 15u) == 0u) {
                if (!emit32(obj, arm64_str_q_uoff(r, ARM64_SP, off))) { goto fail; }
            } else {
                if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X16, ARM64_SP, off, false) ||
                    !emit32(obj, arm64_str_q_uoff(r, ARM64_X16, 0u))) {
                    goto fail;
                }
            }
        }
    }

    /* Save incoming IR_SRET_PTR (x8) if present (0 insns when preassigned to x8) */
    if (g.sret_inst_id != ZEUS_IR_NONE) {
        if (!emit_store_val(&g, g.sret_inst_id, ARM64_X8)) { goto fail; }
    }

    /* Save incoming parameters into their allocated registers or stack slots
     * (when shrink-wrapping, callee-saved/spilled args are deferred to slow_bb) */
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        const ZeusIrInst *ins = &fn->insts[cur];
        if (ins->op != IR_ARG) { continue; }
        uint32_t idx = (uint32_t)ins->imm_u64;
        ZEUS_ASSERT(idx < fn->param_count);
        const ArgLoc *pl = &param_locs[idx];
        const ZeusAbiType *pabi = &fn->param_abis[idx];
        if (g.shrink_slow_bb != ZEUS_IR_NONE) {
            bool fp = (pl->kind == ARG_FP_REG);
            uint32_t woff = (pabi->kind == ABI_STRUCT_REGS && ins->a == ZEUS_IR_NONE) ? ins->b : 0u;
            uint32_t dbit = fp ? (8u + pl->reg_idx) : (pl->reg_idx + woff);
            if (dbit < 32u && (deferred_arg_mask & (1u << dbit)) != 0u) {
                continue;
            }
        }

        if (pabi->kind == ABI_SCALAR) {
            if (pl->kind == ARG_GP_REG) {
                if (!emit_store_val(&g, cur, pl->reg_idx)) { goto fail; }
            } else if (pl->kind == ARG_FP_REG) {
                if (!zeus_a64_emit_store_val_fp(&g, cur, pl->is_f64, pl->reg_idx)) { goto fail; }
            } else {
                uint32_t caller_off = 16u + (g.win_va_home ? 64u : 0u) + pl->stack_off;
                uint32_t dst_r = get_gp_dst(&g, cur, ARM64_X9);
                if (zeus_ir_type_is_float(ins->type)) {
                    if (!zeus_a64_emit_load_base(obj, pl->size, ARM64_X9, ARM64_FP, caller_off) ||
                        !emit_store_val(&g, cur, ARM64_X9)) {
                        goto fail;
                    }
                } else {
                    if (!zeus_a64_emit_load_base(obj, pl->size, dst_r, ARM64_FP, caller_off) ||
                        !emit_store_val(&g, cur, dst_r)) {
                        goto fail;
                    }
                }
            }
        } else if (pabi->kind == ABI_STRUCT_INDIRECT && ins->a == ZEUS_IR_NONE) {
            /* Campaign 18 P12: Read-only >16B struct param passed directly via incoming pointer */
            if (pl->kind == ARG_GP_PTR) {
                if (!emit_store_val(&g, cur, pl->reg_idx)) { goto fail; }
            } else if (pl->kind == ARG_STACK_PTR) {
                uint32_t caller_off = 16u + (g.win_va_home ? 64u : 0u) + pl->stack_off;
                uint32_t dst_r = get_gp_dst(&g, cur, ARM64_X9);
                if (!zeus_a64_emit_load_base(obj, 8u, dst_r, ARM64_FP, caller_off) ||
                    !emit_store_val(&g, cur, dst_r)) {
                    goto fail;
                }
            }
        } else if (pabi->kind == ABI_STRUCT_REGS && ins->a == ZEUS_IR_NONE) {
            /* Scalarized read-only <=16B struct param word (ins->b = 0 or 1) */
            uint32_t woff = ins->b;
            if (pl->kind == ARG_GP_REG) {
                if (!emit_store_val(&g, cur, pl->reg_idx + woff)) { goto fail; }
            } else if (pl->kind == ARG_STACK_MEM) {
                uint32_t caller_off = 16u + (g.win_va_home ? 64u : 0u) + pl->stack_off + woff * 8u;
                uint32_t dst_r = get_gp_dst(&g, cur, ARM64_X9);
                if (!zeus_a64_emit_load_base(obj, 8u, dst_r, ARM64_FP, caller_off) ||
                    !emit_store_val(&g, cur, dst_r)) {
                    goto fail;
                }
            }
        } else {
            uint32_t dst_slot = ins->a;
            if (!zeus_a64_emit_load_val(&g, dst_slot, ARM64_X9)) { goto fail; }

            if (pl->kind == ARG_GP_REG) {
                if (opt_level >= ZEUS_OPT_O1 &&
                    (pl->size == 1u || pl->size == 2u || pl->size == 4u ||
                     pl->size == 8u || pl->size == 12u || pl->size == 16u)) {
                    if (pl->size == 16u) {
                        if (!emit32(obj, arm64_stp_off(pl->reg_idx, pl->reg_idx + 1u, ARM64_X9, 0))) {
                            goto fail;
                        }
                    } else if (pl->size == 12u) {
                        if (!emit32(obj, arm64_str_uoff(8u, pl->reg_idx, ARM64_X9, 0u)) ||
                            !emit32(obj, arm64_str_uoff(4u, pl->reg_idx + 1u, ARM64_X9, 8u))) {
                            goto fail;
                        }
                    } else {
                        if (!emit32(obj, arm64_str_uoff(pl->size, pl->reg_idx, ARM64_X9, 0u))) {
                            goto fail;
                        }
                    }
                } else {
                    if (!zeus_a64_emit_store_sp64(obj, pl->reg_idx, g.scratch16_off)) { goto fail; }
                    if (pl->reg_count > 1u &&
                        !zeus_a64_emit_store_sp64(obj, pl->reg_idx + 1u, g.scratch16_off + 8u)) {
                        goto fail;
                    }
                    if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X10, ARM64_SP, g.scratch16_off, false) ||
                        !zeus_a64_emit_memcpy_regs(obj, ARM64_X9, ARM64_X10, pl->size)) {
                        goto fail;
                    }
                }
            } else if (pl->kind == ARG_FP_REG) {
                uint32_t esz = pl->is_f128 ? 16u : (pl->is_f64 ? 8u : 4u);
                for (uint32_t k = 0u; k < pl->reg_count; k++) {
                    uint32_t w = pl->is_f128
                                     ? arm64_str_q_uoff(pl->reg_idx + k, ARM64_X9, k * esz)
                                     : arm64_str_fp_uoff(pl->is_f64, pl->reg_idx + k,
                                                         ARM64_X9, k * esz);
                    if (!emit32(obj, w)) {
                        goto fail;
                    }
                }
            } else if (pl->kind == ARG_GP_PTR) {
                if (!zeus_a64_emit_memcpy_regs(obj, ARM64_X9, pl->reg_idx, pl->size)) { goto fail; }
            } else if (pl->kind == ARG_STACK_PTR) {
                uint32_t caller_off = 16u + (g.win_va_home ? 64u : 0u) + pl->stack_off;
                if (!zeus_a64_emit_load_base(obj, 8u, ARM64_X10, ARM64_FP, caller_off) ||
                    !zeus_a64_emit_memcpy_regs(obj, ARM64_X9, ARM64_X10, pl->size)) {
                    goto fail;
                }
            } else if (pl->kind == ARG_STACK_MEM) {
                uint32_t caller_off = 16u + (g.win_va_home ? 64u : 0u) + pl->stack_off;
                if (!zeus_a64_emit_reg_add_imm(obj, ARM64_X10, ARM64_FP, caller_off, false) ||
                    !zeus_a64_emit_memcpy_regs(obj, ARM64_X9, ARM64_X10, pl->size)) {
                    goto fail;
                }
            }
        }
    }

    /* Count non-frameless IR_RET sites for shared epilogue deduplication */
    uint32_t shared_epilogue_bb = ZEUS_IR_NONE;
    if (opt_level >= ZEUS_OPT_O1 && !g.is_frameless &&
        (g.saved_gp_cnt + g.saved_fp_cnt) >= 2u) {
        uint32_t ret_cnt = 0u;
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            uint32_t last = fn->blocks[b].last_inst;
            if (last != ZEUS_IR_NONE && fn->insts[last].op == IR_RET &&
                (b != g.shrink_fast_bb || g.shrink_fast_stub_bb != ZEUS_IR_NONE)) {
                ret_cnt++;
            }
        }
        if (ret_cnt >= 3u) {
            shared_epilogue_bb = fn->block_count;
        }
    }

    /* Precompute resolved predecessor counts for fallthrough duplicate-CMP elision */
    uint32_t *bb_preds = NULL;
    if (opt_level >= ZEUS_OPT_O1 && fn->block_count > 1u) {
        bb_preds = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint32_t, fn->block_count);
        bb_preds[0] = 1u;
        for (uint32_t bi = 0u; bi < fn->block_count; bi++) {
            if (fn->blocks[bi].first_inst == ZEUS_IR_NONE ||
                (bi != g.shrink_slow_bb && is_noop_trampoline(&g, bi, NULL))) {
                continue;
            }
            uint32_t tl = fn->blocks[bi].last_inst;
            if (tl == ZEUS_IR_NONE) { continue; }
            const ZeusIrInst *ti = &fn->insts[tl];
            if (ti->op == IR_JMP) {
                uint32_t t = resolve_bb_target(&g, ti->a);
                if (t < fn->block_count) { bb_preds[t]++; }
            } else if (ti->op == IR_BR) {
                uint32_t t1 = resolve_bb_target(&g, ti->b);
                uint32_t t2 = resolve_bb_target(&g, ti->c);
                if (t1 < fn->block_count) { bb_preds[t1]++; }
                if (t2 < fn->block_count) { bb_preds[t2]++; }
            } else if (ti->op == IR_SWITCH) {
                uint32_t td = resolve_bb_target(&g, ti->b);
                if (td < fn->block_count) { bb_preds[td]++; }
                for (uint32_t k = 0u; k < ti->arg_count; k++) {
                    uint32_t tc = resolve_bb_target(&g, fn->arg_pool[ti->arg_start + k]);
                    if (tc < fn->block_count) { bb_preds[tc]++; }
                }
            }
        }
    }
    g.ft_cmp_valid = false;
    g.ft_cmp_next_bb = ZEUS_IR_NONE;
    uint8_t *ccmp_skip_bb = NULL;
    if (opt_level >= ZEUS_OPT_O2 && g.use_regalloc && bb_preds != NULL &&
        g.shrink_prolog_bb == ZEUS_IR_NONE && fn->block_count > 2u) {
        ccmp_skip_bb = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint8_t, fn->block_count);
    }

    bool fn_has_fp = (g.saved_fp_cnt > 0u || g.ra.callee_fp_mask != 0u);
    if (opt_level >= ZEUS_OPT_O2 && !fn_has_fp) {
        for (uint32_t ii = 0u; ii < fn->inst_count; ii++) {
            if (zeus_ir_type_is_float(fn->insts[ii].type)) { fn_has_fp = true; break; }
        }
    }

    /* Detect switch-dispatch interpreter loops (-O2) for per-case indirect branch duplication
     * sharing a single jump table (eliminates single-BTB misprediction in VM loops while
     * staying inside L1 I-cache by capping function size & switch span). */
    if (opt_level >= ZEUS_OPT_O2 && g.use_regalloc && !fn->has_indirect_br &&
        g.shrink_prolog_bb == ZEUS_IR_NONE && fn->block_count >= 10u &&
        fn->inst_count <= 8192u) {
        uint32_t best_sw = ZEUS_IR_NONE;
        uint32_t best_span = 15u;
        for (uint32_t bi = 1u; bi < fn->block_count; bi++) {
            uint32_t tl = fn->blocks[bi].last_inst;
            if (tl == ZEUS_IR_NONE || fn->insts[tl].op != IR_SWITCH) { continue; }
            if (fn->insts[tl].arg_count > best_span && fn->insts[tl].arg_count <= 128u) {
                /* Verify sw_bb body is tiny and side-effect-free (<= 16 pure/load insts) */
                uint32_t cnt = 0u;
                bool ok = true;
                for (uint32_t c = fn->blocks[bi].first_inst; c != ZEUS_IR_NONE && c != tl;
                     c = fn->insts[c].next_inst) {
                    const ZeusIrInst *ci = &fn->insts[c];
                    if (ci->op == IR_PHI || ci->op == IR_NOP) { continue; }
                    if (ci->op == IR_CALL || ci->op == IR_STORE || ci->op == IR_ALLOCA ||
                        ci->op == IR_DYN_ALLOCA || ci->op == IR_VA_START || ci->op == IR_VA_ARG ||
                        ci->op == IR_BLOCK_ADDR || zeus_ir_op_is_atomic((ZeusIrOp)ci->op) ||
                        (ci->op == IR_LOAD && ci->is_volatile)) {
                        ok = false;
                        break;
                    }
                    if (++cnt > 16u) { ok = false; break; }
                }
                if (ok) {
                    best_sw = bi;
                    best_span = fn->insts[tl].arg_count;
                }
            }
        }
        if (best_sw != ZEUS_IR_NONE) {
            /* Count backedge IR_JMPs directly targeting best_sw */
            uint32_t direct_back = 0u;
            for (uint32_t bi = best_sw + 1u; bi < fn->block_count; bi++) {
                uint32_t tl = fn->blocks[bi].last_inst;
                if (tl != ZEUS_IR_NONE && fn->insts[tl].op == IR_JMP &&
                    fn->insts[tl].a == best_sw) {
                    direct_back++;
                }
            }
            if (direct_back >= 8u) {
                g.sw_dup_hdr = best_sw;
                g.sw_dup_bb = best_sw;
            } else {
                /* Look for a guarded dispatch header: hdr (<= 4 pure insts + IR_BR) -> [mid (jmp)] -> best_sw */
                for (uint32_t hb = 1u; hb < best_sw; hb++) {
                    uint32_t hl = fn->blocks[hb].last_inst;
                    if (hl == ZEUS_IR_NONE || fn->insts[hl].op != IR_BR) { continue; }
                    uint32_t t_bb = fn->insts[hl].b;
                    uint32_t f_bb = fn->insts[hl].c;
                    if (t_bb == f_bb || t_bb >= fn->block_count || f_bb >= fn->block_count) { continue; }
                    uint32_t cand_mid = ZEUS_IR_NONE, cand_slow = ZEUS_IR_NONE;
                    bool match_guard = false;
                    if (t_bb == best_sw) {
                        cand_slow = f_bb;
                        match_guard = true;
                    } else if (f_bb == best_sw) {
                        cand_slow = t_bb;
                        match_guard = true;
                    } else {
                        /* Check if t_bb or f_bb is a pure trampoline `jmp best_sw` */
                        uint32_t pair[2] = {t_bb, f_bb};
                        uint32_t other[2] = {f_bb, t_bb};
                        for (int k = 0; k < 2; k++) {
                            uint32_t mb = pair[k];
                            uint32_t mf = fn->blocks[mb].first_inst;
                            uint32_t ml = fn->blocks[mb].last_inst;
                            if (mf != ZEUS_IR_NONE && mf == ml && fn->insts[ml].op == IR_JMP &&
                                fn->insts[ml].a == best_sw &&
                                !zeus_a64_bb_starts_with_phi(fn, mb)) {
                                cand_mid = mb;
                                cand_slow = other[k];
                                match_guard = true;
                                break;
                            }
                        }
                    }
                    if (!match_guard || zeus_a64_bb_starts_with_phi(fn, cand_slow)) { continue; }
                    uint32_t fast_res = resolve_bb_target(&g, cand_mid != ZEUS_IR_NONE ? cand_mid : best_sw);
                    if (fast_res == resolve_bb_target(&g, cand_slow)) { continue; }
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
                    for (uint32_t bi = hb + 1u; bi < fn->block_count; bi++) {
                        uint32_t tl = fn->blocks[bi].last_inst;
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

    /* 3b. Loop-triangle latch-before-header block layout (-O2):
     * For a loop `hdr -> (then_bb, latch_bb); then_bb -> latch_bb; latch_bb -> (hdr, exit)`,
     * rotating `latch_bb` immediately before `hdr` makes `latch_bb -> hdr` a zero-branch
     * fallthrough, cutting the skip path from 2 taken branches/iter to 1 taken branch/iter
     * while keeping the `then_bb` path at 1 taken branch/iter (dominating RPO for all P)! */
    if (opt_level >= ZEUS_OPT_O2 && g.use_regalloc && g.shrink_prolog_bb == ZEUS_IR_NONE &&
        !fn->has_indirect_br && g.sw_dup_hdr == ZEUS_IR_NONE && bb_preds != NULL &&
        fn->block_count >= 4u) {
        uint32_t nb = fn->block_count;
        uint32_t *order = ZEUS_ARENA_ALLOC_ARRAY(&pool->ra_arena, uint32_t, nb);
        uint32_t *pos = ZEUS_ARENA_ALLOC_ARRAY(&pool->ra_arena, uint32_t, nb);
        uint8_t *moved_latch = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint8_t, nb);
        for (uint32_t i = 0u; i < nb; i++) { order[i] = i; pos[i] = i; }
        bool any_reordered = false;
        for (uint32_t hdr = 1u; hdr < nb; hdr++) {
            if (fn->blocks[hdr].first_inst == ZEUS_IR_NONE ||
                fn->blocks[hdr].addr_sym.ptr != NULL ||
                is_noop_trampoline(&g, hdr, NULL)) {
                continue;
            }
            uint32_t hlast = fn->blocks[hdr].last_inst;
            if (hlast == ZEUS_IR_NONE || fn->insts[hlast].op != IR_BR) { continue; }
            uint32_t h_t = resolve_bb_target(&g, fn->insts[hlast].b);
            uint32_t h_f = resolve_bb_target(&g, fn->insts[hlast].c);
            if (h_t == h_f || h_t >= nb || h_f >= nb) { continue; }
            uint32_t cand_then[2] = { h_t, h_f };
            uint32_t cand_latch[2] = { h_f, h_t };
            for (int side = 0; side < 2; side++) {
                uint32_t tbb = cand_then[side];
                uint32_t lbb = cand_latch[side];
                if (moved_latch[lbb] != 0u || pos[tbb] <= pos[hdr] || pos[lbb] <= pos[tbb]) {
                    continue;
                }
                if (bb_preds[tbb] != 1u || fn->blocks[tbb].addr_sym.ptr != NULL ||
                    fn->blocks[lbb].addr_sym.ptr != NULL ||
                    is_noop_trampoline(&g, tbb, NULL) || is_noop_trampoline(&g, lbb, NULL)) {
                    continue;
                }
                uint32_t tlast = fn->blocks[tbb].last_inst;
                if (tlast == ZEUS_IR_NONE || fn->insts[tlast].op != IR_JMP ||
                    resolve_bb_target(&g, fn->insts[tlast].a) != lbb) {
                    continue;
                }
                uint32_t llast = fn->blocks[lbb].last_inst;
                if (llast == ZEUS_IR_NONE || fn->insts[llast].op != IR_BR) { continue; }
                uint32_t l_t = resolve_bb_target(&g, fn->insts[llast].b);
                uint32_t l_f = resolve_bb_target(&g, fn->insts[llast].c);
                if (l_t == l_f || (l_t != hdr && l_f != hdr)) { continue; }
                uint32_t l_exit = (l_t == hdr) ? l_f : l_t;
                if (l_exit == hdr || l_exit == tbb || l_exit == lbb) { continue; }
                /* Only rotate if latch->hdr edge itself has no PHI copy barrier blocking fallthrough */
                uint32_t back_raw = (l_t == hdr) ? fn->insts[llast].b : fn->insts[llast].c;
                if (back_raw == hdr && zeus_a64_bb_starts_with_phi(fn, hdr)) { continue; }
                /* Rotate lbb immediately before hdr in order[] */
                uint32_t ph = pos[hdr];
                uint32_t pl = pos[lbb];
                for (uint32_t k = pl; k > ph; k--) {
                    order[k] = order[k - 1u];
                    pos[order[k]] = k;
                }
                order[ph] = lbb;
                pos[lbb] = ph;
                moved_latch[lbb] = 1u;
                any_reordered = true;
                break;
            }
        }
        if (any_reordered) {
            g.emit_order = order;
            g.bb_pos = pos;
        }
    }

    /* 3c. Cold trap-block tail outlining (-O2): place all Safe C / UBSan IR_TRAP & IR_UNREACHABLE
     * blocks at the tail of emit_order[] for maximum hot-path I-cache density & branch prediction! */
    if (opt_level >= ZEUS_OPT_O2 && g.use_regalloc && !fn->has_indirect_br &&
        g.sw_dup_hdr == ZEUS_IR_NONE && fn->block_count >= 3u) {
        uint32_t nb = fn->block_count;
        uint32_t trap_cnt = 0u;
        for (uint32_t bi = 1u; bi < nb; bi++) {
            uint32_t bl = fn->blocks[bi].last_inst;
            if (bl != ZEUS_IR_NONE && fn->blocks[bi].addr_sym.ptr == NULL &&
                (fn->insts[bl].op == IR_TRAP || fn->insts[bl].op == IR_UNREACHABLE)) {
                trap_cnt++;
            }
        }
        if (trap_cnt > 0u && trap_cnt < nb - 1u) {
            uint32_t *src_ord = g.emit_order;
            uint32_t *ord2 = ZEUS_ARENA_ALLOC_ARRAY(&pool->ra_arena, uint32_t, nb);
            uint32_t *pos2 = ZEUS_ARENA_ALLOC_ARRAY(&pool->ra_arena, uint32_t, nb);
            uint32_t hot_w = 0u;
            uint32_t cold_w = nb - trap_cnt;
            for (uint32_t oi = 0u; oi < nb; oi++) {
                uint32_t bi = (src_ord != NULL) ? src_ord[oi] : oi;
                uint32_t bl = fn->blocks[bi].last_inst;
                bool is_cold_trap = (bi > 0u && bl != ZEUS_IR_NONE &&
                                     fn->blocks[bi].addr_sym.ptr == NULL &&
                                     (fn->insts[bl].op == IR_TRAP ||
                                      fn->insts[bl].op == IR_UNREACHABLE));
                if (is_cold_trap) {
                    ord2[cold_w] = bi;
                    pos2[bi] = cold_w++;
                } else {
                    ord2[hot_w] = bi;
                    pos2[bi] = hot_w++;
                }
            }
            g.emit_order = ord2;
            g.bb_pos = pos2;
        }
    }

    /* 4. Emit basic blocks */
    for (uint32_t bi = 0u; bi < nbb + 3u; bi++) {
        g.bb_offsets[bi] = SIZE_MAX;
    }
    if (use_o0_fast && !fn->has_indirect_br && !fn->has_dyn_alloca && !obj->emit_debug_info) {
        if (!zeus_a64_emit_blocks_o0(&g, shared_epilogue_bb)) { goto fail; }
    } else
    for (uint32_t oi = 0u; oi < fn->block_count; oi++) {
        uint32_t b = (g.emit_order != NULL) ? g.emit_order[oi] : oi;
        g.bb_offsets[b] = obj->text.len;
        g.last_label_off = obj->text.len;
        if (fn->blocks[b].addr_sym.ptr != NULL) {
            (void)zeus_obj_define_sym(obj, fn->blocks[b].addr_sym, ZEUS_SEC_TEXT, obj->text.len, false);
        }
        if (fn->blocks[b].first_inst == ZEUS_IR_NONE ||
            (ccmp_skip_bb != NULL && ccmp_skip_bb[b] != 0u) ||
            (fn->blocks[b].addr_sym.ptr == NULL && b != g.shrink_slow_bb &&
             is_noop_trampoline(&g, b, NULL))) {
            continue;
        }
        if (opt_level >= ZEUS_OPT_O2 && g.use_regalloc && !fn_has_fp && b > 0u) {
            (void)zeus_a64_try_emit_neon_sat_sub_u16_loop(&g, b);
        }
        g.in_shrink_pre = false;
        if (g.shrink_prolog_bb != ZEUS_IR_NONE) {
            if (b == g.shrink_fast_bb && g.shrink_fast_stub_bb == ZEUS_IR_NONE) {
                g.in_shrink_pre = true;
            } else {
                for (uint32_t pk = 0u; pk < g.shrink_pre_cnt; pk++) {
                    if (g.shrink_pre_bbs[pk] == b) { g.in_shrink_pre = true; break; }
                }
            }
        }
        g.ft_cmp_valid = (bb_preds != NULL && b == g.ft_cmp_next_bb &&
                          bb_preds[b] == 1u && obj->text.len == g.ft_cmp_end_off);
        g.ft_cmp_next_bb = ZEUS_IR_NONE;

        /* Find next non-empty, non-bypassed block in emission order for fallthrough elision */
        uint32_t next_non_empty = fn->block_count;
        for (uint32_t oi2 = oi + 1u; oi2 < fn->block_count; oi2++) {
            uint32_t cand = (g.emit_order != NULL) ? g.emit_order[oi2] : oi2;
            if (fn->blocks[cand].first_inst != ZEUS_IR_NONE &&
                (ccmp_skip_bb == NULL || ccmp_skip_bb[cand] == 0u) &&
                !is_noop_trampoline(&g, cand, NULL)) {
                next_non_empty = cand;
                break;
            }
        }
        uint32_t real_next_after_0 = next_non_empty;
        if (b == g.shrink_last_pre_bb && g.shrink_prolog_bb != ZEUS_IR_NONE) {
            next_non_empty = g.shrink_prolog_bb;
        }
        bool ret_in_x0 = false;

        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            if (g.skip_inst[cur] == 1u) {
                continue;
            }
            if (g.opt_level == ZEUS_OPT_O0) {
                if (g.alias != NULL && g.alias[cur] != cur) {
                    continue;
                }
                ZeusIrOp o0_op = (ZeusIrOp)fn->insts[cur].op;
                if (o0_op == IR_CONST_I || o0_op == IR_CONST_F ||
                    o0_op == IR_SYM_ADDR || o0_op == IR_GLOBAL_ADDR ||
                    o0_op == IR_ALLOCA || o0_op == IR_ARG || o0_op == IR_NOP) {
                    continue;
                }
            }
            const ZeusIrInst *ins = &fn->insts[cur];

            /* Skip ICMP/FCMP when fused directly with following IR_BR */
            if ((ins->op == IR_ICMP || ins->op == IR_FCMP) &&
                g.use_count[cur] == 1u &&
                ins->next_inst != ZEUS_IR_NONE &&
                fn->insts[ins->next_inst].op == IR_BR &&
                fn->insts[ins->next_inst].a == cur) {
                continue;
            }
            /* Skip IR_AND or IR_SEXT when fused into TBZ/TBNZ with following [IR_ICMP +] IR_BR */
            if (g.opt_level >= ZEUS_OPT_O1 &&
                (ins->op == IR_AND || ins->op == IR_SEXT)) {
                uint32_t n1 = zeus_a64_tbz_next_non_const(fn, cur);
                uint32_t cand_br = ZEUS_IR_NONE;
                if (n1 != ZEUS_IR_NONE && fn->insts[n1].op == IR_BR) {
                    cand_br = n1;
                } else if (n1 != ZEUS_IR_NONE && fn->insts[n1].op == IR_ICMP) {
                    uint32_t n2 = zeus_a64_tbz_next_non_const(fn, n1);
                    if (n2 != ZEUS_IR_NONE && fn->insts[n2].op == IR_BR) {
                        cand_br = n2;
                    }
                }
                uint32_t fused_id = ZEUS_IR_NONE;
                if (cand_br != ZEUS_IR_NONE &&
                    zeus_a64_match_tbz_branch(fn, g.use_count, g.skip_inst, cand_br,
                                     NULL, NULL, NULL, &fused_id) &&
                    fused_id == cur) {
                    continue;
                }
            }

            if (obj->emit_debug_info && fn->inst_lines != NULL && cur < fn->inst_lines_cap &&
                fn->inst_lines[cur] != 0u) {
                (void)zeus_obj_add_line(obj, (uint32_t)obj->text.len, fn->inst_lines[cur]);
            }

            if (!zeus_a64_emit_inst_full(&g, b, cur, next_non_empty, shared_epilogue_bb,
                                ccmp_skip_bb, bb_preds, &ret_in_x0)) {
                goto fail;
            }
        }
        g.in_shrink_pre = false;
        if (b == g.shrink_last_pre_bb && g.shrink_prolog_bb != ZEUS_IR_NONE) {
            g.bb_offsets[g.shrink_prolog_bb] = obj->text.len;
            g.last_label_off = obj->text.len;
            if (!zeus_a64_emit_prologue_body(&g, needs_sret)) { goto fail; }
            for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
                 cur = fn->insts[cur].next_inst) {
                const ZeusIrInst *ai = &fn->insts[cur];
                if (ai->op != IR_ARG) { continue; }
                uint32_t idx = (uint32_t)ai->imm_u64;
                if (idx >= fn->param_count) { continue; }
                const ArgLoc *al = &param_locs[idx];
                bool fp = (al->kind == ARG_FP_REG);
                uint32_t woff = (fn->param_abis[idx].kind == ABI_STRUCT_REGS &&
                                 ai->a == ZEUS_IR_NONE)
                                    ? ai->b
                                    : 0u;
                uint32_t phys_in = al->reg_idx + woff;
                uint32_t dbit = fp ? (8u + phys_in) : phys_in;
                if (dbit >= 32u || (deferred_arg_mask & (1u << dbit)) == 0u) {
                    continue;
                }
                if (al->kind == ARG_GP_REG || al->kind == ARG_GP_PTR) {
                    if (!emit_store_val(&g, cur, phys_in)) { goto fail; }
                } else if (al->kind == ARG_FP_REG) {
                    if (!zeus_a64_emit_store_val_fp(&g, cur, al->is_f64, al->reg_idx)) { goto fail; }
                }
            }
            if (!zeus_a64_emit_phi_moves(&g, g.shrink_last_pre_bb, g.shrink_slow_bb)) { goto fail; }
            uint32_t slow_tgt = resolve_bb_target(&g, g.shrink_slow_bb);
            if (slow_tgt != real_next_after_0) {
                size_t br_off = obj->text.len;
                if (!emit32(obj, arm64_b(0)) ||
                    !zeus_a64_add_branch_fix(&g, br_off, slow_tgt, BFIX_B, 0u, ARM64_COND_AL)) {
                    goto fail;
                }
            }
            g.last_label_off = obj->text.len;
        }
    }

    if (shared_epilogue_bb != ZEUS_IR_NONE) {
        g.bb_offsets[shared_epilogue_bb] = obj->text.len;
        if (!zeus_a64_emit_epilogue_only(&g) || !emit32(obj, arm64_ret())) {
            goto fail;
        }
    }

    if (g.shrink_fast_stub_bb != ZEUS_IR_NONE) {
        g.bb_offsets[g.shrink_fast_stub_bb] = obj->text.len;
        g.last_label_off = obj->text.len;
        g.in_shrink_pre = true;
        uint32_t rlast = fn->blocks[g.shrink_fast_bb].last_inst;
        const ZeusIrInst *rins = &fn->insts[rlast];
        if (rins->a != ZEUS_IR_NONE) {
            if (zeus_ir_type_is_float(fn->ret_type)) {
                if (!zeus_a64_emit_load_val_fp(&g, rins->a, fn->ret_type == IR_F64, 0u)) { goto fail; }
            } else {
                uint32_t rv = resolve_alias(&g, rins->a);
                if (rv < fn->inst_count && fn->insts[rv].op == IR_CONST_I) {
                    if (!arm64_emit_mov_imm64(&obj->text, ARM64_X0, fn->insts[rv].imm_u64)) {
                        goto fail;
                    }
                } else {
                    if (!zeus_a64_emit_load_val(&g, rins->a, ARM64_X0)) { goto fail; }
                }
                if (!zeus_a64_emit_abi_extend_narrow(obj, fn->ret_type,
                                                     fn->ret_abi.is_signed, ARM64_X0)) {
                    goto fail;
                }
            }
        }
        g.in_shrink_pre = false;
        if (!emit32(obj, arm64_ret())) { goto fail; }
    }

    /* 5. Relax out-of-range intra-function branches/ADR and patch offsets */
    uint8_t *fix_is_expanded = NULL;
    bool did_relax = false;
    for (uint32_t relax_pass = 0u; relax_pass < 8u && g.fix_count > 0u; relax_pass++) {
        size_t site_cnt = 0u;
        for (size_t i = 0u; i < g.fix_count; i++) {
            const BranchFix *f = &g.fixes[i];
            if (f->kind == BFIX_JTABLE32 || f->kind == BFIX_B) { continue; }
            if (f->kind == BFIX_ADR_JTAB) {
                if (g.sw_dup_jtab_off == SIZE_MAX) { goto fail; }
                if (fix_is_expanded != NULL && fix_is_expanded[i] != 0u) { continue; }
                int64_t rel = (int64_t)g.sw_dup_jtab_off - (int64_t)f->code_offset;
                if (!arm64_adr_fits(rel)) { site_cnt++; }
                continue;
            }
            if (f->target_bb >= nbb + 3u || g.bb_offsets[f->target_bb] == SIZE_MAX) { goto fail; }
            int64_t byte_delta = (int64_t)g.bb_offsets[f->target_bb] - (int64_t)f->code_offset;
            if ((byte_delta & 3) != 0) { goto fail; }
            int64_t inst_delta = byte_delta / 4;
            bool fits = (f->kind == BFIX_TBZ || f->kind == BFIX_TBNZ)
                            ? arm64_imm14_fits(inst_delta)
                            : arm64_imm19_fits(inst_delta);
            if (!fits) { site_cnt++; }
        }
        if (site_cnt == 0u) {
            break;
        }
        did_relax = true;
        if (fix_is_expanded == NULL) {
            fix_is_expanded = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint8_t, g.fix_count);
            if (fix_is_expanded == NULL) { goto fail; }
        }
        A64RelaxSite *sites = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, A64RelaxSite, site_cnt);
        uint8_t *pass_expanded = ZEUS_ARENA_NEW_ARRAY(&pool->ra_arena, uint8_t, g.fix_count);
        if (sites == NULL || pass_expanded == NULL) { goto fail; }

        size_t sc = 0u;
        for (size_t i = 0u; i < g.fix_count; i++) {
            const BranchFix *f = &g.fixes[i];
            if (f->kind == BFIX_JTABLE32 || f->kind == BFIX_B) { continue; }
            if (f->kind == BFIX_ADR_JTAB) {
                if (fix_is_expanded[i] != 0u) { continue; }
                int64_t rel = (int64_t)g.sw_dup_jtab_off - (int64_t)f->code_offset;
                if (!arm64_adr_fits(rel)) {
                    sites[sc].fix_idx = i;
                    sites[sc].insert_at = f->code_offset + 4u;
                    sites[sc].add_bytes = 12u;
                    sites[sc].prefix_before = 0u;
                    pass_expanded[i] = 1u;
                    sc++;
                }
                continue;
            }
            int64_t inst_delta = ((int64_t)g.bb_offsets[f->target_bb] - (int64_t)f->code_offset) / 4;
            bool fits = (f->kind == BFIX_TBZ || f->kind == BFIX_TBNZ)
                            ? arm64_imm14_fits(inst_delta)
                            : arm64_imm19_fits(inst_delta);
            if (!fits) {
                sites[sc].fix_idx = i;
                sites[sc].insert_at = f->code_offset + 4u;
                sites[sc].add_bytes = 4u;
                sites[sc].prefix_before = 0u;
                pass_expanded[i] = 1u;
                sc++;
            }
        }
        if (sc > 1u) {
            qsort(sites, sc, sizeof(A64RelaxSite), a64_relax_site_cmp);
        }
        uint64_t total_add_u64 = 0u;
        for (size_t k = 0u; k < sc; k++) {
            sites[k].prefix_before = (size_t)total_add_u64;
            if (!zeus_add_u64(total_add_u64, (uint64_t)sites[k].add_bytes, &total_add_u64)) {
                goto fail;
            }
        }
        uint64_t new_len_u64 = 0u;
        if (!zeus_add_u64((uint64_t)obj->text.len, total_add_u64, &new_len_u64) ||
            new_len_u64 > UINT32_MAX) {
            goto fail;
        }
        size_t old_len = obj->text.len;
        size_t new_len = (size_t)new_len_u64;
        if (!zeus_buf_reserve(&obj->text, new_len)) { goto fail; }
        obj->text.len = new_len;

        /* Shift code segments backward in one O(code_size) pass */
        size_t seg_end = old_len;
        for (size_t k = sc; k > 0u; k--) {
            const A64RelaxSite *s = &sites[k - 1u];
            size_t shift_after = s->prefix_before + s->add_bytes;
            size_t seg_start = s->insert_at;
            if (seg_end > seg_start) {
                memmove(obj->text.data + seg_start + shift_after,
                        obj->text.data + seg_start,
                        seg_end - seg_start);
            }
            seg_end = seg_start;
        }

        /* Materialize relaxed instruction sequences at each expansion site */
        for (size_t k = 0u; k < sc; k++) {
            const A64RelaxSite *s = &sites[k];
            BranchFix *f = &g.fixes[s->fix_idx];
            size_t new_off = (s->insert_at - 4u) + s->prefix_before;
            if (f->kind == BFIX_ADR_JTAB) {
                zeus_write_le32(obj->text.data + new_off + 0u, arm64_adr(f->reg, 0));
                zeus_write_le32(obj->text.data + new_off + 4u, 0xd503201fu);
                zeus_write_le32(obj->text.data + new_off + 8u, 0xd503201fu);
                zeus_write_le32(obj->text.data + new_off + 12u, 0xd503201fu);
                f->code_offset = new_off;
                fix_is_expanded[s->fix_idx] = 1u;
            } else {
                uint32_t inv_word = 0u;
                switch (f->kind) {
                    case BFIX_TBZ: inv_word = arm64_tbnz(f->reg, f->bit, 2); break;
                    case BFIX_TBNZ: inv_word = arm64_tbz(f->reg, f->bit, 2); break;
                    case BFIX_CBZ32: inv_word = arm64_cbnz(false, f->reg, 2); break;
                    case BFIX_CBNZ32: inv_word = arm64_cbz(false, f->reg, 2); break;
                    case BFIX_CBZ64: inv_word = arm64_cbnz(true, f->reg, 2); break;
                    case BFIX_CBNZ64: inv_word = arm64_cbz(true, f->reg, 2); break;
                    case BFIX_BCOND:
                        if (f->cond == ARM64_COND_AL) { goto fail; }
                        inv_word = arm64_b_cond((Arm64Cond)((uint32_t)f->cond ^ 1u), 2);
                        break;
                    default:
                        goto fail;
                }
                zeus_write_le32(obj->text.data + new_off + 0u, inv_word);
                zeus_write_le32(obj->text.data + new_off + 4u, arm64_b(0));
                f->kind = BFIX_B;
                f->code_offset = new_off + 4u;
                f->cond = ARM64_COND_AL;
            }
        }

        /* Shift all recorded offsets in O(log(sc)) per offset */
        for (uint32_t bi = 0u; bi < nbb + 3u; bi++) {
            if (g.bb_offsets[bi] != SIZE_MAX) {
                g.bb_offsets[bi] += a64_relax_shift_for(sites, sc, g.bb_offsets[bi]);
            }
        }
        for (size_t j = 0u; j < g.fix_count; j++) {
            if (pass_expanded[j] == 0u) {
                g.fixes[j].code_offset += a64_relax_shift_for(sites, sc, g.fixes[j].code_offset);
            }
            if (g.fixes[j].kind == BFIX_JTABLE32) {
                g.fixes[j].base_offset += a64_relax_shift_for(sites, sc, g.fixes[j].base_offset);
            }
        }
        if (g.sw_dup_jtab_off != SIZE_MAX) {
            g.sw_dup_jtab_off += a64_relax_shift_for(sites, sc, g.sw_dup_jtab_off);
        }
        for (uint32_t ri = fn_reloc_start; ri < obj->reloc_count; ri++) {
            if (obj->relocs[ri].section == ZEUS_SEC_TEXT) {
                obj->relocs[ri].offset +=
                    (uint64_t)a64_relax_shift_for(sites, sc, (size_t)obj->relocs[ri].offset);
            }
        }
        for (uint32_t li = fn_line_start; li < obj->line_count; li++) {
            obj->lines[li].code_off +=
                (uint32_t)a64_relax_shift_for(sites, sc, (size_t)obj->lines[li].code_off);
        }
        fn_prolog_end += (uint32_t)a64_relax_shift_for(sites, sc, (size_t)fn_prolog_end);
    }

    if (did_relax) {
        for (uint32_t b = 0u; b < fn->block_count; b++) {
            if (fn->blocks[b].addr_sym.ptr != NULL && g.bb_offsets[b] != SIZE_MAX) {
                uint32_t lsidx = zeus_obj_find_sym(obj, fn->blocks[b].addr_sym);
                if (lsidx != UINT32_MAX) {
                    obj->syms[lsidx].offset = g.bb_offsets[b];
                }
            }
        }
    }

    for (size_t i = 0u; i < g.fix_count; i++) {
        const BranchFix *f = &g.fixes[i];
        if (f->kind == BFIX_JTABLE32) {
            if (f->target_bb >= nbb + 3u || g.bb_offsets[f->target_bb] == SIZE_MAX) { goto fail; }
            int64_t rel = (int64_t)g.bb_offsets[f->target_bb] - (int64_t)f->base_offset;
            if (rel < INT32_MIN || rel > INT32_MAX) { goto fail; }
            if (!zeus_buf_patch_le32(&obj->text, f->code_offset, (uint32_t)(int32_t)rel)) {
                goto fail;
            }
            continue;
        }
        if (f->kind == BFIX_ADR_JTAB) {
            if (g.sw_dup_jtab_off == SIZE_MAX) { goto fail; }
            int64_t rel = (int64_t)g.sw_dup_jtab_off - (int64_t)f->code_offset;
            if (fix_is_expanded != NULL && fix_is_expanded[i] != 0u) {
                if (rel < INT32_MIN || rel > INT32_MAX) { goto fail; }
                uint32_t rel_u = (uint32_t)(int32_t)rel;
                if (!zeus_buf_patch_le32(&obj->text, f->code_offset + 0u, arm64_adr(f->reg, 0)) ||
                    !zeus_buf_patch_le32(&obj->text, f->code_offset + 4u,
                                         arm64_movz(false, ARM64_X11, (uint16_t)(rel_u & 0xffffu), 0u)) ||
                    !zeus_buf_patch_le32(&obj->text, f->code_offset + 8u,
                                         arm64_movk(false, ARM64_X11, (uint16_t)(rel_u >> 16), 1u)) ||
                    !zeus_buf_patch_le32(&obj->text, f->code_offset + 12u,
                                         arm64_add_ext(f->reg, f->reg, ARM64_X11, true, 0u))) {
                    goto fail;
                }
                continue;
            }
            if (!arm64_adr_fits(rel)) { goto fail; }
            if (!zeus_buf_patch_le32(&obj->text, f->code_offset, arm64_adr(f->reg, (int32_t)rel))) {
                goto fail;
            }
            continue;
        }
        if (f->target_bb >= nbb + 3u || g.bb_offsets[f->target_bb] == SIZE_MAX) { goto fail; }
        int64_t byte_delta = (int64_t)g.bb_offsets[f->target_bb] - (int64_t)f->code_offset;
        if ((byte_delta & 3) != 0) { goto fail; }
        int64_t inst_delta64 = byte_delta / 4;
        uint32_t patched = 0u;
        switch (f->kind) {
            case BFIX_B:
                if (!arm64_imm26_fits(inst_delta64)) { goto fail; }
                patched = arm64_b((int32_t)inst_delta64);
                break;
            case BFIX_CBZ32:
                if (!arm64_imm19_fits(inst_delta64)) { goto fail; }
                patched = arm64_cbz(false, f->reg, (int32_t)inst_delta64);
                break;
            case BFIX_CBNZ32:
                if (!arm64_imm19_fits(inst_delta64)) { goto fail; }
                patched = arm64_cbnz(false, f->reg, (int32_t)inst_delta64);
                break;
            case BFIX_CBZ64:
                if (!arm64_imm19_fits(inst_delta64)) { goto fail; }
                patched = arm64_cbz(true, f->reg, (int32_t)inst_delta64);
                break;
            case BFIX_CBNZ64:
                if (!arm64_imm19_fits(inst_delta64)) { goto fail; }
                patched = arm64_cbnz(true, f->reg, (int32_t)inst_delta64);
                break;
            case BFIX_BCOND:
                if (!arm64_imm19_fits(inst_delta64)) { goto fail; }
                patched = arm64_b_cond(f->cond, (int32_t)inst_delta64);
                break;
            case BFIX_TBZ:
                if (!arm64_imm14_fits(inst_delta64)) { goto fail; }
                patched = arm64_tbz(f->reg, f->bit, (int32_t)inst_delta64);
                break;
            case BFIX_TBNZ:
                if (!arm64_imm14_fits(inst_delta64)) { goto fail; }
                patched = arm64_tbnz(f->reg, f->bit, (int32_t)inst_delta64);
                break;
            case BFIX_JTABLE32:
            case BFIX_ADR_JTAB: ZEUS_UNREACHABLE();
        }
        if (!zeus_buf_patch_le32(&obj->text, f->code_offset, patched)) {
            goto fail;
        }
    }

    {
        ZeusObjFuncInfo fi;
        memset(&fi, 0, sizeof(fi));
        fi.sym_idx = f_sidx;
        fi.code_off = fn_code_off;
        fi.code_size = (uint32_t)obj->text.len - fn_code_off;
        fi.frame_size = g.is_frameless ? 0u : g.frame_size;
        fi.prolog_size = fn_prolog_end - fn_code_off;
        fi.src_line = fn->src_line;
        fi.has_fp = (!g.is_frameless && !g.omit_fp_lr && g.shrink_slow_bb == ZEUS_IR_NONE);
        fi.is_fast_frame = (fi.has_fp && g.fast_frame);
        fi.win_va_home = (fi.has_fp && !g.fast_frame && g.win_va_home);
        if (fi.has_fp) {
            fi.cfa_off = fi.is_fast_frame ? (16u + g.frame_size)
                                          : (16u + (fi.win_va_home ? 64u : 0u));
        } else if (!g.is_frameless && g.shrink_slow_bb == ZEUS_IR_NONE) {
            fi.cfa_off = g.frame_size;
        } else {
            fi.cfa_off = 0u;
        }
        fi.ret_type_idx = UINT32_MAX;
        fi.fb_dwarf_reg = fi.has_fp ? 29u : 31u;
        fi.fb_is_breg = !fi.has_fp;
        fi.fb_offset = 0;
        if (obj->emit_debug_info) {
            if (fn->c_ret_type != NULL) {
                fi.ret_type_idx = zeus_dwarf_intern_type(obj, fn->c_ret_type);
            }
            fi.var_start = obj->dbg_var_count;
            int32_t sp_to_fb = (fi.has_fp && !fi.is_fast_frame) ? -(int32_t)g.frame_size : 0;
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
                    fn->insts[aid].block_id != ZEUS_IR_NONE) {
                    if (g.alloca_reg != NULL && aid < g.alloca_reg_limit && g.alloca_reg[aid] >= 0) {
                        dv.loc_kind = ZEUS_DBG_LOC_REG;
                        dv.dwarf_reg = zeus_type_is_float(iv->c_type)
                                           ? (64u + (uint32_t)g.alloca_reg[aid])
                                           : (uint32_t)g.alloca_reg[aid];
                    } else if (g.alloca_off[aid] != UINT32_MAX) {
                        dv.loc_kind = ZEUS_DBG_LOC_FBREG;
                        dv.loc_offset = (int32_t)g.alloca_off[aid] + sp_to_fb;
                    }
                } else if (iv->ssa_val < fn->inst_count) {
                    uint32_t sv = resolve_alias(&g, iv->ssa_val);
                    const ZeusIrInst *sins = &fn->insts[sv];
                    if (sins->op == IR_CONST_I && !zeus_type_is_float(iv->c_type)) {
                        dv.loc_kind = iv->c_type->is_unsigned ? ZEUS_DBG_LOC_CONST_U
                                                              : ZEUS_DBG_LOC_CONST_S;
                        dv.const_val = sins->imm_u64;
                    } else if (g.use_regalloc && sv < g.ra.inst_count && g.ra.reg[sv] >= 0) {
                        dv.loc_kind = ZEUS_DBG_LOC_REG;
                        dv.dwarf_reg = g.ra.is_fp[sv] ? (64u + (uint32_t)g.ra.reg[sv])
                                                      : (uint32_t)g.ra.reg[sv];
                    } else if (sins->block_id != ZEUS_IR_NONE && g.val_off != NULL &&
                               g.val_off[sv] != UINT32_MAX) {
                        dv.loc_kind = ZEUS_DBG_LOC_FBREG;
                        dv.loc_offset = (int32_t)g.val_off[sv] + sp_to_fb;
                    } else if (iv->is_param && iv->param_idx < fn->param_count &&
                               (param_locs[iv->param_idx].kind == ARG_GP_REG ||
                                param_locs[iv->param_idx].kind == ARG_FP_REG)) {
                        dv.loc_kind = ZEUS_DBG_LOC_REG;
                        dv.dwarf_reg = (param_locs[iv->param_idx].kind == ARG_FP_REG)
                                           ? (64u + param_locs[iv->param_idx].reg_idx)
                                           : param_locs[iv->param_idx].reg_idx;
                    }
                } else if (iv->is_param && iv->param_idx < fn->param_count &&
                           (param_locs[iv->param_idx].kind == ARG_GP_REG ||
                            param_locs[iv->param_idx].kind == ARG_FP_REG)) {
                    dv.loc_kind = ZEUS_DBG_LOC_REG;
                    dv.dwarf_reg = (param_locs[iv->param_idx].kind == ARG_FP_REG)
                                       ? (64u + param_locs[iv->param_idx].reg_idx)
                                       : param_locs[iv->param_idx].reg_idx;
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

    pool->fixes = g.fixes;
    pool->fix_cap = g.fix_cap;
    zeus_regalloc_free(&g.ra);
    return true;

fail:
    pool->fixes = g.fixes;
    pool->fix_cap = g.fix_cap;
    zeus_regalloc_free(&g.ra);
    return false;
}

struct ZeusArm64Stream {
    Arm64CgPool pool;
};

ZeusArm64Stream *zeus_arm64_stream_new(void) {
    ZeusArm64Stream *st = (ZeusArm64Stream *)calloc(1u, sizeof(ZeusArm64Stream));
    if (st != NULL) {
        zeus_arena_init(&st->pool.ra_arena, 64u * 1024u);
    }
    return st;
}

void zeus_arm64_stream_free(ZeusArm64Stream *st) {
    if (st == NULL) { return; }
    zeus_a64_cg_pool_free(&st->pool);
    free(st);
}

bool zeus_arm64_stream_emit_data(const ZeusIrData *rodata, const ZeusIrData *globals,
                                ZeusObjImage *out_obj) {
    for (const ZeusIrData *d = rodata; d != NULL; d = d->next) {
        size_t align = d->align > 0u ? d->align : 1u;
        if (align > out_obj->rodata_align && align <= UINT32_MAX) {
            out_obj->rodata_align = (uint32_t)align;
        }
        if (!zeus_buf_align_zero(&out_obj->rodata, align)) { return false; }
        uint64_t off = out_obj->rodata.len;
        if (!zeus_buf_push_bytes(&out_obj->rodata, d->bytes, d->len)) { return false; }
        (void)zeus_obj_define_sym(out_obj, d->name, ZEUS_SEC_RODATA, off, false);
    }

    for (const ZeusIrData *g = globals; g != NULL; g = g->next) {
        if (!g->is_defined) {
            continue;
        }
        size_t align = g->align > 0u ? g->align : 1u;
        if (g->is_tls) {
            if (align > out_obj->tls_align && align <= UINT32_MAX) {
                out_obj->tls_align = (uint32_t)align;
            }
            if (g->bytes != NULL) {
                if (!zeus_buf_align_zero(&out_obj->tdata, align)) { return false; }
                uint64_t off = out_obj->tdata.len;
                if (!zeus_buf_push_bytes(&out_obj->tdata, g->bytes, g->len)) { return false; }
                uint32_t gs = zeus_obj_define_sym(out_obj, g->name, ZEUS_SEC_TDATA, off, !g->is_static);
                out_obj->syms[gs].is_tls = true;
                if (g->is_weak) { out_obj->syms[gs].is_weak = true; }
                if (g->visibility == 2u) { out_obj->syms[gs].is_hidden = true; out_obj->syms[gs].vis_explicit = true; }
                else if (g->visibility == 3u) { out_obj->syms[gs].is_protected = true; out_obj->syms[gs].vis_explicit = true; }
                else if (g->visibility == 1u) { out_obj->syms[gs].vis_explicit = true; }
                for (const ZeusIrDataReloc *r = g->relocs; r != NULL; r = r->next) {
                    uint32_t sym_idx = zeus_obj_intern_sym(out_obj, r->sym);
                    if (!zeus_obj_add_reloc(out_obj, ZEUS_SEC_TDATA, off + r->offset,
                                           sym_idx, ZEUS_RELOC_ABS64, r->addend)) {
                        return false;
                    }
                }
            } else {
                uint64_t off = 0u;
                if (!zeus_align_up_u64(out_obj->tbss_size, align, &off) ||
                    !zeus_add_u64(off, g->len, &out_obj->tbss_size)) {
                    return false;
                }
                uint32_t gs = zeus_obj_define_sym(out_obj, g->name, ZEUS_SEC_TBSS, off, !g->is_static);
                out_obj->syms[gs].is_tls = true;
                if (g->is_weak) { out_obj->syms[gs].is_weak = true; }
                if (g->visibility == 2u) { out_obj->syms[gs].is_hidden = true; out_obj->syms[gs].vis_explicit = true; }
                else if (g->visibility == 3u) { out_obj->syms[gs].is_protected = true; out_obj->syms[gs].vis_explicit = true; }
                else if (g->visibility == 1u) { out_obj->syms[gs].vis_explicit = true; }
            }
            continue;
        }
        if (g->bytes != NULL) {
            if (align > out_obj->data_align && align <= UINT32_MAX) {
                out_obj->data_align = (uint32_t)align;
            }
            if (!zeus_buf_align_zero(&out_obj->data, align)) { return false; }
            uint64_t off = out_obj->data.len;
            if (!zeus_buf_push_bytes(&out_obj->data, g->bytes, g->len)) { return false; }
            uint32_t gs = zeus_obj_define_sym(out_obj, g->name, ZEUS_SEC_DATA, off, !g->is_static);
            if (g->is_weak) { out_obj->syms[gs].is_weak = true; }
            if (g->visibility == 2u) { out_obj->syms[gs].is_hidden = true; out_obj->syms[gs].vis_explicit = true; }
            else if (g->visibility == 3u) { out_obj->syms[gs].is_protected = true; out_obj->syms[gs].vis_explicit = true; }
            else if (g->visibility == 1u) { out_obj->syms[gs].vis_explicit = true; }
            for (const ZeusIrDataReloc *r = g->relocs; r != NULL; r = r->next) {
                uint32_t sym_idx = zeus_obj_intern_sym(out_obj, r->sym);
                if (!zeus_obj_add_reloc(out_obj, ZEUS_SEC_DATA, off + r->offset,
                                       sym_idx, ZEUS_RELOC_ABS64, r->addend)) {
                    return false;
                }
            }
        } else {
            if (align > out_obj->bss_align && align <= UINT32_MAX) {
                out_obj->bss_align = (uint32_t)align;
            }
            uint64_t off = 0u;
            if (!zeus_align_up_u64(out_obj->bss_size, align, &off) ||
                !zeus_add_u64(off, g->len, &out_obj->bss_size)) {
                return false;
            }
            uint32_t gs = zeus_obj_define_sym(out_obj, g->name, ZEUS_SEC_BSS, off, !g->is_static);
            if (g->is_weak) { out_obj->syms[gs].is_weak = true; }
            if (g->visibility == 2u) { out_obj->syms[gs].is_hidden = true; out_obj->syms[gs].vis_explicit = true; }
            else if (g->visibility == 3u) { out_obj->syms[gs].is_protected = true; out_obj->syms[gs].vis_explicit = true; }
            else if (g->visibility == 1u) { out_obj->syms[gs].vis_explicit = true; }
        }
    }
    return true;
}

bool zeus_arm64_stream_emit_func(ZeusArm64Stream *st, const ZeusIrFunc *fn,
                                const ZeusTarget *target, ZeusOptLevel opt_level,
                                ZeusDiagList *diags, ZeusObjImage *out_obj) {
    ZEUS_ASSERT(st != NULL && fn != NULL && target != NULL && diags != NULL && out_obj != NULL);
    if (!fn->is_defined) {
        return true;
    }
    if (!emit_function(fn, target, opt_level, diags, out_obj, &st->pool)) {
        ZeusSourceLoc loc = {fn->name.ptr, 0u, 0u, 0u, 0u};
        zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                       "ARM64 codegen failed for function '%s'", fn->name.ptr);
        return false;
    }
    return true;
}

bool zeus_arm64_codegen(const ZeusIrModule *mod, ZeusOptLevel opt_level,
                       ZeusDiagList *diags, ZeusObjImage *out_obj) {
    ZEUS_ASSERT(mod != NULL && diags != NULL && out_obj != NULL);

    if (!zeus_arm64_stream_emit_data(mod->rodata, mod->globals, out_obj)) {
        return false;
    }

    size_t est_text = 0u;
    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (fn->is_defined) { est_text += (size_t)fn->inst_count * 12u + 32u; }
    }
    if (est_text > 0u) {
        (void)zeus_buf_reserve(&out_obj->text, est_text);
    }

    Arm64CgPool pool;
    memset(&pool, 0, sizeof(pool));
    zeus_arena_init(&pool.ra_arena, 512u * 1024u);

    /* Allow hardware FABS / FSQRT / ABS lowering unless the TU defines its own override. */
    pool.inline_math_mask = zeus_compute_inline_math_mask(mod, opt_level);

    for (const ZeusIrFunc *fn = mod->funcs; fn != NULL; fn = fn->next) {
        if (!fn->is_defined) {
            continue;
        }
        if (!emit_function(fn, mod->target, opt_level, diags, out_obj, &pool)) {
            zeus_a64_cg_pool_free(&pool);
            ZeusSourceLoc loc = {fn->name.ptr, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                           "ARM64 codegen failed for function '%s'", fn->name.ptr);
            return false;
        }
    }

    zeus_a64_cg_pool_free(&pool);
    return true;
}

