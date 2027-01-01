#include "opt/opt_internal.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct OptRunState {
    ZeusIrModule *mod;
    ZeusDiagList *diags;
    bool verify_each;
    int64_t fuel_limit;   /* < 0 = unlimited */
    int64_t fuel_used;
    const char *disable_list;
    const char *dump_after;
    bool opt_notes;
    FILE *dump_out;
    bool failed;
} OptRunState;

static bool opt_pass_disabled(const OptRunState *st, const char *name) {
    if (st == NULL || st->disable_list == NULL || st->disable_list[0] == '\0' || name == NULL) {
        return false;
    }
    size_t nlen = strlen(name);
    const char *p = st->disable_list;
    while (*p != '\0') {
        while (*p == ',' || *p == ' ' || *p == '\t') { p++; }
        if (*p == '\0') { break; }
        const char *start = p;
        while (*p != '\0' && *p != ',' && *p != ' ' && *p != '\t') { p++; }
        size_t tlen = (size_t)(p - start);
        if ((tlen == 3u && memcmp(start, "all", 3u) == 0) ||
            (tlen == nlen && memcmp(start, name, nlen) == 0)) {
            return true;
        }
    }
    return false;
}

static bool opt_pass_should_run(OptRunState *st, const char *name) {
    if (st->failed) { return false; }
    if (opt_pass_disabled(st, name)) { return false; }
    if (st->fuel_limit >= 0) {
        if (st->fuel_used >= st->fuel_limit) { return false; }
        st->fuel_used++;
    }
    return true;
}

static bool opt_want_dump(const OptRunState *st, const char *name) {
    if (st == NULL || st->dump_after == NULL || st->dump_after[0] == '\0' || name == NULL) {
        return false;
    }
    return strcmp(st->dump_after, "all") == 0 || strcmp(st->dump_after, name) == 0;
}

static bool opt_pass_finish_fn(OptRunState *st, const char *name, const ZeusIrFunc *fn, bool changed) {
    if (opt_want_dump(st, name)) {
        FILE *out = st->dump_out != NULL ? st->dump_out : stderr;
        fprintf(out, ";;; --- IR after pass '%s' in '@%s' (changed=%d, fuel=%" PRId64 ") ---\n",
                name, fn->name.ptr != NULL ? fn->name.ptr : "", changed ? 1 : 0, st->fuel_used);
        zeus_ir_dump_func(fn, out);
    }
    if (st->verify_each) {
        if (!zeus_ir_verify_func(fn, st->diags)) {
            ZeusSourceLoc loc = {fn->src_filename != NULL ? fn->src_filename : fn->name.ptr,
                                 fn->src_line, 0u, 0u, 0u};
            zeus_diag_emitf(st->diags, ZEUS_DIAG_ERROR, loc,
                           "IR verify failed after pass '%s' in '%s'",
                           name, fn->name.ptr != NULL ? fn->name.ptr : "");
            st->failed = true;
            return false;
        }
    }
    return true;
}

static bool opt_pass_finish_mod(OptRunState *st, const char *name, bool changed) {
    if (opt_want_dump(st, name)) {
        FILE *out = st->dump_out != NULL ? st->dump_out : stderr;
        fprintf(out, ";;; --- Module IR after pass '%s' (changed=%d, fuel=%" PRId64 ") ---\n",
                name, changed ? 1 : 0, st->fuel_used);
        zeus_ir_dump(st->mod, out);
    }
    if (st->verify_each) {
        if (!zeus_ir_verify(st->mod, st->diags)) {
            ZeusSourceLoc loc = {st->mod->src_filename, 0u, 0u, 0u, 0u};
            zeus_diag_emitf(st->diags, ZEUS_DIAG_ERROR, loc,
                           "IR verify failed after module pass '%s'", name);
            st->failed = true;
            return false;
        }
    }
    return true;
}

static void opt_emit_note(const OptRunState *st, const ZeusIrFunc *fn,
                          const char *pass_name, const char *detail) {
    if (!st->opt_notes || st->diags == NULL) { return; }
    const char *file = (fn != NULL && fn->src_filename != NULL)
                           ? fn->src_filename
                           : (st->mod != NULL ? st->mod->src_filename : NULL);
    uint32_t line = fn != NULL ? fn->src_line : 0u;
    ZeusSourceLoc loc = {file, line, 0u, 0u, 0u};
    if (fn != NULL && fn->name.ptr != NULL) {
        zeus_diag_emitf(st->diags, ZEUS_DIAG_NOTE, loc,
                       "opt-note [%s] in '%s': %s", pass_name, fn->name.ptr, detail);
    } else {
        zeus_diag_emitf(st->diags, ZEUS_DIAG_NOTE, loc,
                       "opt-note [%s]: %s", pass_name, detail);
    }
}

#define OPT_RUN_FN(st_ptr, pass_name, fn_ptr, expr, out_ch) \
    do {                                                    \
        (out_ch) = false;                                   \
        if (opt_pass_should_run((st_ptr), (pass_name))) {   \
            (out_ch) = (expr);                              \
            (void)opt_pass_finish_fn((st_ptr), (pass_name), (fn_ptr), (out_ch)); \
        }                                                   \
    } while (0)

#define OPT_RUN_FN_VOID(st_ptr, pass_name, fn_ptr, stmt)    \
    do {                                                    \
        if (opt_pass_should_run((st_ptr), (pass_name))) {   \
            stmt;                                           \
            (void)opt_pass_finish_fn((st_ptr), (pass_name), (fn_ptr), true); \
        }                                                   \
    } while (0)

static bool fn_has_alloca_bb0(const ZeusIrFunc *fn) {
    if (fn->block_count == 0u) { return false; }
    for (uint32_t cur = fn->blocks[0].first_inst; cur != ZEUS_IR_NONE;
         cur = fn->insts[cur].next_inst) {
        if (fn->insts[cur].op == IR_ALLOCA) { return true; }
    }
    return false;
}

static bool fn_has_trap_block(const ZeusIrFunc *fn) {
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last != ZEUS_IR_NONE && fn->insts[last].op == IR_TRAP) {
            return true;
        }
    }
    return false;
}

static bool fn_has_slp_store_cand(const ZeusIrFunc *fn) {
    for (uint32_t b = 0u; b < fn->block_count; b++) {
        uint32_t s32 = 0u, sf32 = 0u, sf64 = 0u;
        for (uint32_t cur = fn->blocks[b].first_inst; cur != ZEUS_IR_NONE;
             cur = fn->insts[cur].next_inst) {
            const ZeusIrInst *ins = &fn->insts[cur];
            if (ins->op == IR_STORE && !ins->is_volatile && ins->b < fn->inst_count) {
                ZeusIrType sty = (ZeusIrType)fn->insts[ins->b].type;
                if (sty == IR_I32 && ++s32 >= 4u) { return true; }
                if (sty == IR_F32 && ++sf32 >= 4u) { return true; }
                if (sty == IR_F64 && ++sf64 >= 2u) { return true; }
            }
        }
    }
    return false;
}

static bool fn_has_backedge(const ZeusIrFunc *fn) {
    uint32_t nb = fn->block_count;
    for (uint32_t b = 0u; b < nb; b++) {
        uint32_t last = fn->blocks[b].last_inst;
        if (last == ZEUS_IR_NONE) { continue; }
        const ZeusIrInst *term = &fn->insts[last];
        if (term->op == IR_JMP) {
            if (term->a <= b) { return true; }
        } else if (term->op == IR_BR) {
            if (term->b <= b || term->c <= b) { return true; }
        } else if (term->op == IR_SWITCH) {
            if (term->b <= b) { return true; }
            for (uint32_t k = 0u; k < term->arg_count; k++) {
                if (fn->arg_pool[term->arg_start + k] <= b) { return true; }
            }
        }
    }
    return false;
}

static bool verify_no_dangling_removed_statics(const ZeusIrModule *mod,
                                               const char *const *removed_names,
                                               uint32_t removed_cnt,
                                               ZeusDiagList *diags) {
    if (removed_cnt == 0u) { return true; }
    bool ok = true;
    for (const ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
        if (!f->is_defined) { continue; }
        for (uint32_t b = 0u; b < f->block_count; b++) {
            for (uint32_t cur = f->blocks[b].first_inst; cur != ZEUS_IR_NONE;
                 cur = f->insts[cur].next_inst) {
                const ZeusIrInst *ins = &f->insts[cur];
                if ((ins->op == IR_CALL || ins->op == IR_SYM_ADDR ||
                     ins->op == IR_GLOBAL_ADDR || ins->op == IR_TLS_ADDR) &&
                    ins->sym.ptr != NULL) {
                    for (uint32_t ri = 0u; ri < removed_cnt; ri++) {
                        if (ins->sym.ptr == removed_names[ri]) {
                            ZeusSourceLoc loc = {f->src_filename != NULL ? f->src_filename : f->name.ptr,
                                                 f->src_line, 0u, 0u, 0u};
                            zeus_diag_emitf(diags, ZEUS_DIAG_ERROR, loc,
                                           "IR verify error after pass 'dead_internal' in '%s': "
                                           "%%%u references deleted static function '%s'",
                                           f->name.ptr != NULL ? f->name.ptr : "",
                                           cur, removed_names[ri]);
                            ok = false;
                            break;
                        }
                    }
                }
            }
        }
    }
    return ok;
}

bool zeus_opt_module_ex(ZeusIrModule *mod, ZeusOptLevel level, bool verify_each,
                        const ZeusOptConfig *cfg, ZeusDiagList *diags) {
    ZEUS_ASSERT(mod != NULL && diags != NULL);
    if (level == ZEUS_OPT_O0) {
        return true;
    }
    size_t start_errors = diags->error_count;
    bool opt_size = (level == ZEUS_OPT_OS);

    OptRunState st;
    memset(&st, 0, sizeof(st));
    st.mod = mod;
    st.diags = diags;
    st.verify_each = verify_each;
    st.fuel_limit = (cfg != NULL) ? cfg->fuel : -1;
    st.disable_list = (cfg != NULL) ? cfg->disable_list : NULL;
    st.dump_after = (cfg != NULL) ? cfg->dump_after : NULL;
    st.opt_notes = (cfg != NULL) ? cfg->opt_notes : false;
    st.dump_out = (cfg != NULL && cfg->dump_out != NULL) ? cfg->dump_out : stderr;

    bool allow_memset = true, allow_memcpy = true, allow_memmove = true, allow_memcmp = true;
    for (ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
        if (!f->is_defined || f->name.ptr == NULL) { continue; }
        if (strcmp(f->name.ptr, "memset") == 0) { allow_memset = false; }
        else if (strcmp(f->name.ptr, "memcpy") == 0) { allow_memcpy = false; }
        else if (strcmp(f->name.ptr, "memmove") == 0) { allow_memmove = false; }
        else if (strcmp(f->name.ptr, "memcmp") == 0 || strcmp(f->name.ptr, "bcmp") == 0) { allow_memcmp = false; }
    }

    ZeusArena opt_arena;
    zeus_arena_init(&opt_arena, 512u * 1024u);

    /* Stage 0: Intra-TU IPCP for internal static functions before per-function passes */
    if (level >= ZEUS_OPT_O2 && mod->func_count >= 2u &&
        opt_pass_should_run(&st, "ipcp")) {
        zeus_arena_reset(&opt_arena);
        bool ipcp_ch = zeus_opt_pass_ipcp(mod, &opt_arena);
        if (!opt_pass_finish_mod(&st, "ipcp", ipcp_ch)) {
            zeus_arena_free(&opt_arena);
            return false;
        }
    }

    /* Stage 1: Per-function SSA & scalar/loop optimizations */
    for (ZeusIrFunc *fn = mod->funcs; fn != NULL && !st.failed; fn = fn->next) {
        if (!fn->is_defined || fn->block_count == 0u) {
            continue;
        }
        zeus_arena_reset(&opt_arena);
        bool ch = false;

        if (fn->block_count > 1u) {
            OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
        }

        CfgInfo shared_cfg;
        bool cfg_valid = false;
        zeus_opt_cfg_build(fn, &opt_arena, &shared_cfg);
        cfg_valid = true;

        bool has_alloca = fn_has_alloca_bb0(fn);

        if (level >= ZEUS_OPT_O2 && has_alloca) {
            bool sroa_ch = false;
            OPT_RUN_FN(&st, "sroa", fn, zeus_opt_pass_sroa(fn, mod->target, &opt_arena, &shared_cfg), sroa_ch);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
            if (st.opt_notes) {
                if (sroa_ch) {
                    opt_emit_note(&st, fn, "sroa", "scalarized local aggregate alloca(s)");
                } else {
                    opt_emit_note(&st, fn, "sroa", "alloca(s) not scalarized (scalar, address-taken, volatile, or dynamic offset)");
                }
            }
        }

        bool m2r_changed = false;
        if (has_alloca) {
            OPT_RUN_FN(&st, "mem2reg", fn, zeus_opt_pass_mem2reg(fn, mod->target, &opt_arena, &shared_cfg), m2r_changed);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
        }

        if (level >= ZEUS_OPT_O2 && has_alloca && fn->ret_abi.kind == ABI_STRUCT_INDIRECT) {
            OPT_RUN_FN(&st, "sret_nrvo", fn, zeus_opt_pass_sret_nrvo(fn, mod->target, &opt_arena, &shared_cfg), ch);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
        }

        if (level >= ZEUS_OPT_O2 && has_alloca && fn->param_count > 0u) {
            OPT_RUN_FN(&st, "ro_params", fn, zeus_opt_pass_ro_indirect_params(fn, mod->target, &opt_arena, &shared_cfg), ch);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
        }

        bool cf_changed = false;
        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), cf_changed);
        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
        if (level >= ZEUS_OPT_O2) {
            bool re_ch = false;
            OPT_RUN_FN(&st, "reassoc", fn, zeus_opt_pass_reassoc(fn, &opt_arena), re_ch);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
            if (re_ch) { cf_changed = true; }
        }

        if (level >= ZEUS_OPT_O2) {
            bool mb_ch = false;
            OPT_RUN_FN(&st, "mem_builtins", fn,
                       zeus_opt_pass_lower_mem_builtins(mod, fn, &opt_arena, allow_memset, allow_memcpy,
                                                        allow_memmove, allow_memcmp), mb_ch);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
            if (mb_ch) {
                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                if (ch) { cf_changed = true; }
                if (has_alloca && fn_has_alloca_bb0(fn)) {
                    bool s2 = false, m2 = false;
                    OPT_RUN_FN(&st, "sroa", fn, zeus_opt_pass_sroa(fn, mod->target, &opt_arena, &shared_cfg), s2);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    OPT_RUN_FN(&st, "mem2reg", fn, zeus_opt_pass_mem2reg(fn, mod->target, &opt_arena, &shared_cfg), m2);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    if (s2 || m2) {
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        if (ch) { cf_changed = true; }
                    }
                }
            }
        }

        if (level >= ZEUS_OPT_O2 && !fn->has_indirect_br && fn->block_count >= 4u) {
            bool has_phi_br = false;
            for (uint32_t b = 1u; b < fn->block_count; b++) {
                uint32_t f0 = fn->blocks[b].first_inst;
                uint32_t l0 = fn->blocks[b].last_inst;
                if (f0 != ZEUS_IR_NONE && l0 != ZEUS_IR_NONE &&
                    fn->insts[f0].op == IR_PHI && fn->insts[l0].op == IR_BR) {
                    has_phi_br = true;
                    break;
                }
            }
            if (has_phi_br) {
                if (m2r_changed) {
                    OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                }
                int jt_max = (fn->block_count > 128u) ? 1 : 3;
                for (int jt_it = 0; jt_it < jt_max; jt_it++) {
                    if (!cfg_valid) { zeus_opt_cfg_build(fn, &opt_arena, &shared_cfg); cfg_valid = true; }
                    bool jt_ch = false;
                    OPT_RUN_FN(&st, "jump_thread", fn, zeus_opt_pass_jump_thread(fn, &opt_arena, &shared_cfg), jt_ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    if (!jt_ch) { break; }
                    OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    if (fn->trap_info_count > 0u) {
                        zeus_opt_check_always_traps(fn, mod->target, &opt_arena, diags);
                    }
                    OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    cfg_valid = false;
                }
            }
        }

        if (cf_changed) {
            if (fn->trap_info_count > 0u) {
                zeus_opt_check_always_traps(fn, mod->target, &opt_arena, diags);
            }
            OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
            if (ch) { cfg_valid = false; }
        }
        if (level >= ZEUS_OPT_O2 && fn->block_count >= 3u && !fn->has_indirect_br) {
            bool lut_ch = false;
            OPT_RUN_FN(&st, "switch_lut", fn, zeus_opt_pass_switch_to_lut(mod, fn, &opt_arena), lut_ch);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
            if (lut_ch) {
                OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                cfg_valid = false;
            }
        }

        if (!cfg_valid) { zeus_opt_cfg_build(fn, &opt_arena, &shared_cfg); cfg_valid = true; }
        bool gvn_changed = false;
        OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &shared_cfg), gvn_changed);
        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
        if (gvn_changed) {
            bool cf_g = false;
            OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), cf_g);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
            if (cf_g) {
                if (fn->trap_info_count > 0u) {
                    zeus_opt_check_always_traps(fn, mod->target, &opt_arena, diags);
                }
                OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                if (ch) { cfg_valid = false; }
            } else if (fn->trap_info_count > 0u) {
                zeus_opt_check_always_traps(fn, mod->target, &opt_arena, diags);
            }
        } else if (fn->trap_info_count > 0u) {
            zeus_opt_check_always_traps(fn, mod->target, &opt_arena, diags);
        }

        if (level >= ZEUS_OPT_O2) {
            bool coal_ld = false, coal_st = false;
            OPT_RUN_FN(&st, "coalesce_loads", fn, zeus_opt_pass_coalesce_byte_loads(fn, &opt_arena), coal_ld);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
            OPT_RUN_FN(&st, "coalesce_stores", fn, zeus_opt_pass_coalesce_byte_stores(fn, mod->target, &opt_arena), coal_st);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
            if (coal_ld || coal_st) {
                OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
            }
            if (!cfg_valid) { zeus_opt_cfg_build(fn, &opt_arena, &shared_cfg); cfg_valid = true; }
            bool le_ch = false;
            OPT_RUN_FN(&st, "load_elim", fn, zeus_opt_pass_load_elim(fn, mod->target, &opt_arena, &shared_cfg), le_ch);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
            if (le_ch) {
                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                bool g2 = false;
                OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &shared_cfg), g2);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                if (g2) {
                    OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                }
                bool cs2 = false;
                OPT_RUN_FN(&st, "coalesce_stores", fn, zeus_opt_pass_coalesce_byte_stores(fn, mod->target, &opt_arena), cs2);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                if (cs2) {
                    OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                }
            }
            if (has_alloca && fn_has_alloca_bb0(fn)) {
                OPT_RUN_FN(&st, "local_dse", fn, zeus_opt_pass_local_dse(fn, &opt_arena, &shared_cfg), ch);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
            }
            if (!opt_size) {
                bool si_ch = false;
                OPT_RUN_FN(&st, "self_inline", fn, zeus_opt_pass_self_inline(fn, &opt_arena), si_ch);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                if (si_ch) {
                    OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    zeus_opt_cfg_build(fn, &opt_arena, &shared_cfg);
                    cfg_valid = true;
                    OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &shared_cfg), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                }
            }
            {
                bool tr_ch = false;
                OPT_RUN_FN(&st, "tail_rec", fn, zeus_opt_pass_tail_rec(fn, &opt_arena), tr_ch);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                if (tr_ch) {
                    OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    cfg_valid = false;
                }
            }
            if (fn->block_count >= 3u) {
                bool ic_ch = false;
                OPT_RUN_FN(&st, "if_convert", fn, zeus_opt_pass_if_convert(fn, mod->target, &opt_arena), ic_ch);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                if (ic_ch) {
                    OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    zeus_opt_cfg_build(fn, &opt_arena, &shared_cfg);
                    cfg_valid = true;
                    OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &shared_cfg), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                }
            }
            if (fn->block_count >= 2u && fn_has_backedge(fn)) {
                if (!cfg_valid) { zeus_opt_cfg_build(fn, &opt_arena, &shared_cfg); cfg_valid = true; }
                if (!opt_size) {
                    bool us_ch = false;
                    OPT_RUN_FN(&st, "unroll_small", fn, zeus_opt_pass_unroll_small_loops(fn, &opt_arena, &shared_cfg), us_ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    if (us_ch) {
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        if (fn_has_alloca_bb0(fn)) {
                            bool sr_u = false;
                            OPT_RUN_FN(&st, "sroa", fn, zeus_opt_pass_sroa(fn, mod->target, &opt_arena, NULL), sr_u);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            if (sr_u) {
                                OPT_RUN_FN(&st, "mem2reg", fn, zeus_opt_pass_mem2reg(fn, mod->target, &opt_arena, NULL), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                                OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            }
                        }
                        {
                            bool re_u = false;
                            OPT_RUN_FN(&st, "reassoc", fn, zeus_opt_pass_reassoc(fn, &opt_arena), re_u);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            if (re_u) {
                                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            }
                        }
                        zeus_opt_cfg_build(fn, &opt_arena, &shared_cfg);
                        cfg_valid = true;
                        {
                            bool le_u = false;
                            OPT_RUN_FN(&st, "load_elim", fn, zeus_opt_pass_load_elim(fn, mod->target, &opt_arena, &shared_cfg), le_u);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            if (le_u) {
                                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            }
                        }
                        if (fn_has_alloca_bb0(fn)) {
                            OPT_RUN_FN(&st, "local_dse", fn, zeus_opt_pass_local_dse(fn, &opt_arena, &shared_cfg), ch);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        }
                        OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &shared_cfg), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        {
                            bool crc_ch = false;
                            OPT_RUN_FN(&st, "crc32_idiom", fn, zeus_opt_pass_crc32_idiom(fn, mod->target, mod->target_features), crc_ch);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            if (crc_ch) {
                                OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            }
                        }
                    }
                }
                bool licm_changed = false;
                OPT_RUN_FN(&st, "licm", fn, zeus_opt_pass_licm(fn, mod->target, &opt_arena, &shared_cfg), licm_changed);
                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                if (licm_changed) {
                    OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    zeus_opt_cfg_build(fn, &opt_arena, &shared_cfg);
                    cfg_valid = true;
                    bool le_l = false;
                    OPT_RUN_FN(&st, "load_elim", fn, zeus_opt_pass_load_elim(fn, mod->target, &opt_arena, &shared_cfg), le_l);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    if (le_l) {
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    }
                    OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &shared_cfg), ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                }
                bool lbe_hit = false;
                bool lbe_had_trap = st.opt_notes && fn_has_trap_block(fn);
                if (!fn->has_indirect_br) {
                    bool rot_ch = false;
                    OPT_RUN_FN(&st, "loop_rotate", fn, zeus_opt_pass_loop_rotate(fn, &opt_arena, &shared_cfg), rot_ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    if (rot_ch) {
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        cfg_valid = false;
                        for (int licm_r = 0; licm_r < 4 && fn->block_count >= 2u && fn_has_backedge(fn);
                             licm_r++) {
                            bool lr_ch = false;
                            OPT_RUN_FN(&st, "licm", fn, zeus_opt_pass_licm(fn, mod->target, &opt_arena, NULL), lr_ch);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            if (!lr_ch) { break; }
                            OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        }
                        if (fn->block_count >= 4u && fn_has_backedge(fn)) {
                            bool b1 = false;
                            OPT_RUN_FN(&st, "loop_bounds_elim", fn, zeus_opt_pass_loop_bounds_elim(fn, &opt_arena, NULL), b1);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            if (b1) {
                                lbe_hit = true;
                                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                                OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                                OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            }
                        }
                    }
                }
                if (!fn->has_indirect_br && fn->block_count >= 4u && fn_has_backedge(fn)) {
                    bool b2 = false;
                    OPT_RUN_FN(&st, "loop_bounds_elim", fn, zeus_opt_pass_loop_bounds_elim(fn, &opt_arena, NULL), b2);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    if (b2) {
                        lbe_hit = true;
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        if (fn->trap_info_count > 0u) {
                            zeus_opt_check_always_traps(fn, mod->target, &opt_arena, diags);
                        }
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        cfg_valid = false;
                    }
                }
                if (st.opt_notes && lbe_had_trap) {
                    if (lbe_hit) {
                        opt_emit_note(&st, fn, "loop_bounds_elim", "widened/eliminated loop bounds check(s)");
                    } else {
                        opt_emit_note(&st, fn, "loop_bounds_elim", "loop bounds check(s) retained (non-counted loop or unprovable trip bound)");
                    }
                }
                if (!fn->has_indirect_br && fn->block_count >= 2u && fn->block_count <= 1024u &&
                    fn_has_backedge(fn)) {
                    bool lbf_ch = false;
                    OPT_RUN_FN(&st, "loop_backedge_fwd", fn,
                               zeus_opt_pass_loop_backedge_fwd(fn, &opt_arena, cfg_valid ? &shared_cfg : NULL), lbf_ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    if (lbf_ch) {
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        if (!cfg_valid) { zeus_opt_cfg_build(fn, &opt_arena, &shared_cfg); cfg_valid = true; }
                        OPT_RUN_FN(&st, "load_elim", fn, zeus_opt_pass_load_elim(fn, mod->target, &opt_arena, &shared_cfg), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &shared_cfg), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    }
                }
                if (!fn->has_indirect_br && fn->block_count >= 2u && fn_has_backedge(fn)) {
                    bool lm_ch = false;
                    OPT_RUN_FN(&st, "loop_memset", fn,
                               zeus_opt_pass_loop_memset_idiom(mod, fn, mod->target, &opt_arena, allow_memset), lm_ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    if (lm_ch) {
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        cfg_valid = false;
                    }
                }
                if (!opt_size && !fn->has_indirect_br &&
                    fn->block_count >= 2u && fn_has_backedge(fn)) {
                    bool ur_ch = false;
                    OPT_RUN_FN(&st, "unroll_runtime", fn, zeus_opt_pass_unroll_runtime_loops(fn, mod->target, &opt_arena), ur_ch);
                    if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    if (ur_ch) {
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        if (fn_has_alloca_bb0(fn)) {
                            bool us = false, um = false;
                            OPT_RUN_FN(&st, "sroa", fn, zeus_opt_pass_sroa(fn, mod->target, &opt_arena, NULL), us);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            OPT_RUN_FN(&st, "mem2reg", fn, zeus_opt_pass_mem2reg(fn, mod->target, &opt_arena, NULL), um);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            if (us || um) {
                                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                                OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            }
                        }
                        {
                            bool re_ur = false;
                            OPT_RUN_FN(&st, "reassoc", fn, zeus_opt_pass_reassoc(fn, &opt_arena), re_ur);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            if (re_ur) {
                                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            }
                        }
                        zeus_opt_cfg_build(fn, &opt_arena, &shared_cfg);
                        cfg_valid = true;
                        {
                            bool le_ur = false;
                            OPT_RUN_FN(&st, "load_elim", fn, zeus_opt_pass_load_elim(fn, mod->target, &opt_arena, &shared_cfg), le_ur);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            if (le_ur) {
                                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                                if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                            }
                        }
                        if (fn_has_alloca_bb0(fn)) {
                            OPT_RUN_FN(&st, "local_dse", fn, zeus_opt_pass_local_dse(fn, &opt_arena, &shared_cfg), ch);
                            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                        }
                        OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &shared_cfg), ch);
                        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
                    }
                }
            }
        }

        if (level >= ZEUS_OPT_O2 && !opt_size && !fn->has_indirect_br && fn->block_count >= 2u) {
            OPT_RUN_FN(&st, "tail_dup_ret", fn, zeus_opt_pass_tail_dup_ret(fn), ch);
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
        }
        OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
        if (fn->block_count > 1u) {
            OPT_RUN_FN_VOID(&st, "reorder_rpo", fn, zeus_opt_pass_reorder_blocks_rpo(fn, &opt_arena));
            if (st.failed) { zeus_arena_free(&opt_arena); return false; }
        }
        OPT_RUN_FN_VOID(&st, "compact", fn, zeus_opt_compact_insts(fn, &opt_arena));
        if (st.failed) { zeus_arena_free(&opt_arena); return false; }
    }

    /* Stage 2: Module-level small-function inlining at -O2 */
    uint8_t *ever_inlined = NULL;
    uint32_t orig_func_count = mod->func_count;
    if (level >= ZEUS_OPT_O2 && mod->func_count >= 2u && opt_pass_should_run(&st, "inline")) {
        ever_inlined = (uint8_t *)calloc(orig_func_count, 1u);
        if (ever_inlined == NULL) {
            zeus_arena_free(&opt_arena);
            return false;
        }
        zeus_arena_reset(&opt_arena);
        bool verify_failed = false;
        bool any_inlined = zeus_opt_pass_inline_module(
            mod, &opt_arena, opt_size ? 1 : 5, opt_size, ever_inlined, verify_each, diags, &verify_failed);
        if (verify_failed) {
            free(ever_inlined);
            zeus_arena_free(&opt_arena);
            return false;
        }
        if (st.opt_notes) {
            if (any_inlined) {
                uint32_t fi = 0u;
                for (ZeusIrFunc *f = mod->funcs; f != NULL && fi < orig_func_count; f = f->next, fi++) {
                    if (ever_inlined[fi]) {
                        opt_emit_note(&st, f, "inline", "inlined callee(s) into caller");
                    }
                }
            } else {
                opt_emit_note(&st, NULL, "inline", "no eligible call sites inlined (cost/size budget or indirect/recursive calls)");
            }
        }
        if (!opt_pass_finish_mod(&st, "inline", any_inlined)) {
            free(ever_inlined);
            zeus_arena_free(&opt_arena);
            return false;
        }
        if (!any_inlined) {
            free(ever_inlined);
            ever_inlined = NULL;
        }
    }

    /* Save modified caller pointers + dirty flags BEFORE dead_internal_elim! */
    ZeusIrFunc **inl_set = NULL;
    uint8_t *inl_flags_tab = NULL;
    uint32_t inl_set_mask = 0u;
    if (ever_inlined != NULL) {
        uint32_t n_mod = 0u;
        for (uint32_t i = 0u; i < orig_func_count; i++) {
            if (ever_inlined[i]) { n_mod++; }
        }
        if (n_mod > 0u) {
            uint32_t cap = 16u;
            while (cap < n_mod * 2u) { cap *= 2u; }
            inl_set = (ZeusIrFunc **)calloc(cap, sizeof(ZeusIrFunc *));
            inl_flags_tab = (uint8_t *)calloc(cap, 1u);
            if (inl_set != NULL && inl_flags_tab != NULL) {
                inl_set_mask = cap - 1u;
                uint32_t fi = 0u;
                for (ZeusIrFunc *f = mod->funcs; f != NULL && fi < orig_func_count; f = f->next, fi++) {
                    if (!ever_inlined[fi]) { continue; }
                    uintptr_t h = (uintptr_t)f;
                    h ^= h >> 16; h *= (uintptr_t)0x45d9f3bu; h ^= h >> 16;
                    uint32_t slot = (uint32_t)h & inl_set_mask;
                    while (inl_set[slot] != NULL) { slot = (slot + 1u) & inl_set_mask; }
                    inl_set[slot] = f;
                    inl_flags_tab[slot] = ever_inlined[fi];
                }
            } else {
                free(inl_set); free(inl_flags_tab);
                inl_set = NULL; inl_flags_tab = NULL;
            }
        }
        free(ever_inlined);
        ever_inlined = NULL;
    }

    /* Stage 2b: Eliminate dead static internal functions BEFORE post-inline + Stage 3 */
    if (level >= ZEUS_OPT_O2 && mod->func_count >= 2u && opt_pass_should_run(&st, "dead_internal")) {
        const char **pre_statics = NULL;
        uint32_t pre_static_cnt = 0u;
        if (verify_each) {
            pre_statics = (const char **)malloc(sizeof(const char *) * mod->func_count);
            if (pre_statics != NULL) {
                for (const ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
                    if (f->is_defined && f->is_static && f->name.ptr != NULL) {
                        pre_statics[pre_static_cnt++] = f->name.ptr;
                    }
                }
            }
        }
        zeus_opt_pass_dead_internal_elim(mod);
        if (verify_each && pre_statics != NULL) {
            /* Filter to those that were actually removed */
            uint32_t rem_cnt = 0u;
            for (uint32_t si = 0u; si < pre_static_cnt; si++) {
                bool still_present = false;
                for (const ZeusIrFunc *f = mod->funcs; f != NULL; f = f->next) {
                    if (f->name.ptr == pre_statics[si]) { still_present = true; break; }
                }
                if (!still_present) {
                    pre_statics[rem_cnt++] = pre_statics[si];
                }
            }
            if (!verify_no_dangling_removed_statics(mod, pre_statics, rem_cnt, diags)) {
                free(pre_statics);
                free(inl_set); free(inl_flags_tab);
                zeus_arena_free(&opt_arena);
                return false;
            }
            free(pre_statics);
        } else {
            free(pre_statics);
        }
        if (!opt_pass_finish_mod(&st, "dead_internal", true)) {
            free(inl_set); free(inl_flags_tab);
            zeus_arena_free(&opt_arena);
            return false;
        }
    }

    /* Stage 3 (fused with Stage 2 post-inline cleanup for hot L2 cache!) */
    for (ZeusIrFunc *fn = mod->funcs; fn != NULL && !st.failed; fn = fn->next) {
        if (!fn->is_defined || fn->block_count == 0u) {
            continue;
        }
        zeus_arena_reset(&opt_arena);
        bool ch = false;

        uint8_t inl_fl = 0u;
        if (inl_set != NULL) {
            uintptr_t h = (uintptr_t)fn;
            h ^= h >> 16; h *= (uintptr_t)0x45d9f3bu; h ^= h >> 16;
            uint32_t slot = (uint32_t)h & inl_set_mask;
            while (inl_set[slot] != NULL) {
                if (inl_set[slot] == fn) { inl_fl = inl_flags_tab[slot]; break; }
                slot = (slot + 1u) & inl_set_mask;
            }
        }

        if (inl_fl != 0u) {
            bool multi_bb = (inl_fl & 2u) != 0u;
            bool has_call = (inl_fl & 4u) != 0u;
            bool has_mem = (inl_fl & (4u | 8u | 16u)) != 0u;
            bool has_byte_ld = (inl_fl & 32u) != 0u;
            bool cf1 = false, re1 = false;
            OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), cf1);
            if (st.failed) { goto fail_s3; }
            OPT_RUN_FN(&st, "reassoc", fn, zeus_opt_pass_reassoc(fn, &opt_arena), re1);
            if (st.failed) { goto fail_s3; }
            if (re1) { cf1 = true; }
            if ((multi_bb || cf1) && fn->block_count > 1u) {
                if (fn->trap_info_count > 0u) {
                    zeus_opt_check_always_traps(fn, mod->target, &opt_arena, diags);
                }
                bool cfg_ch = false;
                OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), cfg_ch);
                if (st.failed) { goto fail_s3; }
                if (cfg_ch && multi_bb && fn->block_count > 64u) {
                    OPT_RUN_FN_VOID(&st, "reorder_rpo", fn, zeus_opt_pass_reorder_blocks_rpo(fn, &opt_arena));
                    if (st.failed) { goto fail_s3; }
                }
            }
            if (has_call) {
                bool mb_ch = false;
                OPT_RUN_FN(&st, "mem_builtins", fn,
                           zeus_opt_pass_lower_mem_builtins(mod, fn, &opt_arena, allow_memset, allow_memcpy,
                                                            allow_memmove, allow_memcmp), mb_ch);
                if (st.failed) { goto fail_s3; }
                if (mb_ch) {
                    OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                    if (st.failed) { goto fail_s3; }
                }
            }
            bool inl_has_alloca = has_mem && fn->block_count <= 1024u && fn_has_alloca_bb0(fn);
            bool inl_cfg_valid = false;
            bool inl_promoted = false;
            CfgInfo inl_cfg;
            if (inl_has_alloca) {
                zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg);
                inl_cfg_valid = true;
                bool sroa_ch = false, m2r_ch = false;
                OPT_RUN_FN(&st, "sroa", fn, zeus_opt_pass_sroa(fn, mod->target, &opt_arena, &inl_cfg), sroa_ch);
                if (st.failed) { goto fail_s3; }
                OPT_RUN_FN(&st, "mem2reg", fn, zeus_opt_pass_mem2reg(fn, mod->target, &opt_arena, &inl_cfg), m2r_ch);
                if (st.failed) { goto fail_s3; }
                if (sroa_ch || m2r_ch) {
                    inl_promoted = true;
                    bool cf_p = false;
                    OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), cf_p);
                    if (st.failed) { goto fail_s3; }
                    if (cf_p && fn->block_count > 1u) {
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        if (ch) { inl_cfg_valid = false; }
                    }
                    cf1 = true;
                }
            }
            if (multi_bb || has_mem || cf1 || (fn->block_count <= 32u && fn_has_backedge(fn))) {
                if (!inl_cfg_valid) { zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg); inl_cfg_valid = true; }
                if (!opt_size && multi_bb && !fn->has_indirect_br &&
                    fn->block_count >= 4u && fn->block_count <= 256u) {
                    OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                    if (st.failed) { goto fail_s3; }
                    for (int jt_it = 0; jt_it < 3; jt_it++) {
                        if (!inl_cfg_valid) {
                            zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg);
                            inl_cfg_valid = true;
                        }
                        bool jt_ch = false;
                        OPT_RUN_FN(&st, "jump_thread", fn, zeus_opt_pass_jump_thread(fn, &opt_arena, &inl_cfg), jt_ch);
                        if (st.failed) { goto fail_s3; }
                        if (!jt_ch) { break; }
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        inl_cfg_valid = false;
                    }
                    if (!inl_cfg_valid) {
                        zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg);
                        inl_cfg_valid = true;
                    }
                }
                if (multi_bb && fn->block_count >= 4u && fn->block_count <= 256u) {
                    bool ic_ch = false;
                    OPT_RUN_FN(&st, "if_convert", fn, zeus_opt_pass_if_convert(fn, mod->target, &opt_arena), ic_ch);
                    if (st.failed) { goto fail_s3; }
                    if (ic_ch) {
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg);
                    }
                }
                bool le = false, gc = false;
                if (has_mem || fn->block_count <= 64u) {
                    OPT_RUN_FN(&st, "load_elim", fn, zeus_opt_pass_load_elim(fn, mod->target, &opt_arena, &inl_cfg), le);
                    if (st.failed) { goto fail_s3; }
                }
                OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &inl_cfg), gc);
                if (st.failed) { goto fail_s3; }
                if (le || gc) {
                    bool cf_g = false;
                    OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), cf_g);
                    if (st.failed) { goto fail_s3; }
                    if ((cf_g || gc) && fn->block_count > 1u) {
                        bool cfg2 = false;
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), cfg2);
                        if (st.failed) { goto fail_s3; }
                        if (cfg2) {
                            inl_cfg_valid = false;
                            if (fn->block_count > 1u) {
                                zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg);
                                inl_cfg_valid = true;
                                bool g2 = false;
                                OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &inl_cfg), g2);
                                if (st.failed) { goto fail_s3; }
                                if (g2) {
                                    OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                                    if (st.failed) { goto fail_s3; }
                                    OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                                    if (st.failed) { goto fail_s3; }
                                    if (ch) { inl_cfg_valid = false; }
                                }
                            }
                        }
                    }
                }
                if (!opt_size && fn->block_count >= 2u && fn->block_count <= 256u && fn_has_backedge(fn)) {
                    if (!inl_cfg_valid) { zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg); inl_cfg_valid = true; }
                    bool us_ch = false;
                    OPT_RUN_FN(&st, "unroll_small", fn, zeus_opt_pass_unroll_small_loops(fn, &opt_arena, &inl_cfg), us_ch);
                    if (st.failed) { goto fail_s3; }
                    if (us_ch) {
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        if (fn_has_alloca_bb0(fn)) {
                            bool us = false, um = false;
                            OPT_RUN_FN(&st, "sroa", fn, zeus_opt_pass_sroa(fn, mod->target, &opt_arena, NULL), us);
                            if (st.failed) { goto fail_s3; }
                            OPT_RUN_FN(&st, "mem2reg", fn, zeus_opt_pass_mem2reg(fn, mod->target, &opt_arena, NULL), um);
                            if (st.failed) { goto fail_s3; }
                            if (us || um) {
                                inl_promoted = true;
                                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                                if (st.failed) { goto fail_s3; }
                                OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                                if (st.failed) { goto fail_s3; }
                            }
                        }
                        zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg);
                        inl_cfg_valid = true;
                        bool le_u = false;
                        OPT_RUN_FN(&st, "load_elim", fn, zeus_opt_pass_load_elim(fn, mod->target, &opt_arena, &inl_cfg), le_u);
                        if (st.failed) { goto fail_s3; }
                        if (le_u) {
                            OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                            if (st.failed) { goto fail_s3; }
                        }
                        if (fn_has_alloca_bb0(fn)) {
                            OPT_RUN_FN(&st, "local_dse", fn, zeus_opt_pass_local_dse(fn, &opt_arena, &inl_cfg), ch);
                            if (st.failed) { goto fail_s3; }
                        }
                        OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &inl_cfg), ch);
                        if (st.failed) { goto fail_s3; }
                    }
                }
                if (inl_has_alloca && fn_has_alloca_bb0(fn)) {
                    if (!inl_cfg_valid) { zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg); inl_cfg_valid = true; }
                    if (le || gc) {
                        bool s2 = false, m2 = false;
                        OPT_RUN_FN(&st, "sroa", fn, zeus_opt_pass_sroa(fn, mod->target, &opt_arena, &inl_cfg), s2);
                        if (st.failed) { goto fail_s3; }
                        OPT_RUN_FN(&st, "mem2reg", fn, zeus_opt_pass_mem2reg(fn, mod->target, &opt_arena, &inl_cfg), m2);
                        if (st.failed) { goto fail_s3; }
                        if (s2 || m2) {
                            inl_promoted = true;
                            OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                            if (st.failed) { goto fail_s3; }
                            if (fn->block_count > 1u) {
                                bool c3 = false;
                                OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), c3);
                                if (st.failed) { goto fail_s3; }
                                if (c3) { zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg); }
                            }
                        }
                    }
                    OPT_RUN_FN(&st, "local_dse", fn, zeus_opt_pass_local_dse(fn, &opt_arena, &inl_cfg), ch);
                    if (st.failed) { goto fail_s3; }
                }
                if ((has_mem || inl_promoted) && fn->block_count >= 2u &&
                    fn->block_count <= 1024u && fn_has_backedge(fn)) {
                    if (!inl_cfg_valid) { zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg); inl_cfg_valid = true; }
                    bool l_ch = false;
                    OPT_RUN_FN(&st, "licm", fn, zeus_opt_pass_licm(fn, mod->target, &opt_arena, &inl_cfg), l_ch);
                    if (st.failed) { goto fail_s3; }
                    if (l_ch) {
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &inl_cfg), ch);
                        if (st.failed) { goto fail_s3; }
                    }
                    if (!fn->has_indirect_br && fn->block_count >= 4u && fn_has_backedge(fn)) {
                        bool b_ch = false;
                        OPT_RUN_FN(&st, "loop_bounds_elim", fn, zeus_opt_pass_loop_bounds_elim(fn, &opt_arena, NULL), b_ch);
                        if (st.failed) { goto fail_s3; }
                        if (b_ch) {
                            OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                            if (st.failed) { goto fail_s3; }
                            OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                            if (st.failed) { goto fail_s3; }
                            OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                            if (st.failed) { goto fail_s3; }
                            inl_cfg_valid = false;
                        }
                    }
                    if (!fn->has_indirect_br && fn->block_count >= 2u && fn_has_backedge(fn)) {
                        bool lbf = false;
                        OPT_RUN_FN(&st, "loop_backedge_fwd", fn,
                                   zeus_opt_pass_loop_backedge_fwd(fn, &opt_arena, inl_cfg_valid ? &inl_cfg : NULL), lbf);
                        if (st.failed) { goto fail_s3; }
                        if (lbf) {
                            OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                            if (st.failed) { goto fail_s3; }
                            if (!inl_cfg_valid) { zeus_opt_cfg_build(fn, &opt_arena, &inl_cfg); inl_cfg_valid = true; }
                            OPT_RUN_FN(&st, "load_elim", fn, zeus_opt_pass_load_elim(fn, mod->target, &opt_arena, &inl_cfg), ch);
                            if (st.failed) { goto fail_s3; }
                            OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &inl_cfg), ch);
                            if (st.failed) { goto fail_s3; }
                        }
                    }
                } else if (!fn->has_indirect_br && fn->block_count >= 4u &&
                           fn->block_count <= 256u && fn_has_backedge(fn)) {
                    bool b_ch = false;
                    OPT_RUN_FN(&st, "loop_bounds_elim", fn, zeus_opt_pass_loop_bounds_elim(fn, &opt_arena, NULL), b_ch);
                    if (st.failed) { goto fail_s3; }
                    if (b_ch) {
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        inl_cfg_valid = false;
                    }
                }
                if (has_byte_ld) {
                    bool cl1 = false;
                    OPT_RUN_FN(&st, "coalesce_loads", fn, zeus_opt_pass_coalesce_byte_loads(fn, &opt_arena), cl1);
                    if (st.failed) { goto fail_s3; }
                    if (cl1) {
                        OPT_RUN_FN(&st, "coalesce_loads", fn, zeus_opt_pass_coalesce_byte_loads(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                    }
                }
                if (has_mem) {
                    OPT_RUN_FN(&st, "coalesce_stores", fn, zeus_opt_pass_coalesce_byte_stores(fn, mod->target, &opt_arena), ch);
                    if (st.failed) { goto fail_s3; }
                }
                if (!opt_size && multi_bb && !fn->has_indirect_br && fn->block_count >= 2u) {
                    OPT_RUN_FN(&st, "tail_dup_ret", fn, zeus_opt_pass_tail_dup_ret(fn), ch);
                    if (st.failed) { goto fail_s3; }
                }
            }
            OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
            if (st.failed) { goto fail_s3; }
        }

        bool s3_vec_changed = false;
        if (level >= ZEUS_OPT_O2 && fn->param_count > 0u && fn_has_alloca_bb0(fn)) {
            bool rsr = false;
            OPT_RUN_FN(&st, "ro_struct_regs", fn, zeus_opt_pass_ro_struct_regs_params(fn, mod->target, &opt_arena, NULL), rsr);
            if (st.failed) { goto fail_s3; }
            if (rsr) {
                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                if (st.failed) { goto fail_s3; }
                OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                if (st.failed) { goto fail_s3; }
                s3_vec_changed = true;
            }
        }
        if (level >= ZEUS_OPT_O2) {
            bool allow_vec = (mod->target->arch != ZEUS_ARCH_RISCV64) &&
                             !(zeus_arch_is_wasm(mod->target->arch) &&
                               (mod->target_features & ZEUS_FEAT_WASM_NO_SIMD) != 0u);
            bool has_loop_for_vec = (fn->block_count >= 2u && fn_has_backedge(fn));
            bool has_slp_cand = st.opt_notes && fn_has_slp_store_cand(fn);
            if (opt_size || fn->has_indirect_br || !allow_vec) {
                if (st.opt_notes && has_loop_for_vec) {
                    const char *why = opt_size ? "disabled under -Os"
                                      : (fn->has_indirect_br ? "function has indirect branches"
                                                             : "target lacks enabled SIMD");
                    opt_emit_note(&st, fn, "autovec", why);
                }
            } else {
                bool vec_changed = false;
                if (has_loop_for_vec) {
                    bool av_ch = false;
                    OPT_RUN_FN(&st, "autovec", fn,
                               zeus_opt_pass_auto_vectorize(fn, mod->target, mod->target_features, &opt_arena), av_ch);
                    if (st.failed) { goto fail_s3; }
                    if (av_ch) { vec_changed = true; }
                    if (st.opt_notes) {
                        if (av_ch) {
                            opt_emit_note(&st, fn, "autovec", "vectorized loop");
                        } else {
                            opt_emit_note(&st, fn, "autovec", "loop not vectorized (shape, aliasing, trip count, or unsupported op)");
                        }
                    }
                }
                {
                    bool slp_ch = false;
                    OPT_RUN_FN(&st, "slp", fn, zeus_opt_pass_slp_vectorize(fn, mod->target, &opt_arena), slp_ch);
                    if (st.failed) { goto fail_s3; }
                    if (slp_ch) { vec_changed = true; }
                    if (st.opt_notes && (slp_ch || has_slp_cand)) {
                        if (slp_ch) {
                            opt_emit_note(&st, fn, "slp", "SLP-vectorized contiguous stores");
                        } else {
                            opt_emit_note(&st, fn, "slp", "candidate stores not SLP-vectorized (aliasing, non-contiguous, or mismatched ops)");
                        }
                    }
                }
                if (!vec_changed && inl_fl != 0u && fn->block_count >= 2u &&
                    fn->block_count <= 64u && fn_has_backedge(fn)) {
                    bool ur2 = false;
                    OPT_RUN_FN(&st, "unroll_runtime", fn, zeus_opt_pass_unroll_runtime_loops(fn, mod->target, &opt_arena), ur2);
                    if (st.failed) { goto fail_s3; }
                    if (ur2) {
                        OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                        if (fn_has_alloca_bb0(fn)) {
                            bool sr3 = false;
                            OPT_RUN_FN(&st, "sroa", fn, zeus_opt_pass_sroa(fn, mod->target, &opt_arena, NULL), sr3);
                            if (st.failed) { goto fail_s3; }
                            if (sr3) {
                                OPT_RUN_FN(&st, "mem2reg", fn, zeus_opt_pass_mem2reg(fn, mod->target, &opt_arena, NULL), ch);
                                if (st.failed) { goto fail_s3; }
                                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                                if (st.failed) { goto fail_s3; }
                                OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                                if (st.failed) { goto fail_s3; }
                            }
                        }
                        {
                            bool re3 = false;
                            OPT_RUN_FN(&st, "reassoc", fn, zeus_opt_pass_reassoc(fn, &opt_arena), re3);
                            if (st.failed) { goto fail_s3; }
                            if (re3) {
                                OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                                if (st.failed) { goto fail_s3; }
                            }
                        }
                        CfgInfo u_cfg;
                        zeus_opt_cfg_build(fn, &opt_arena, &u_cfg);
                        bool le3 = false;
                        OPT_RUN_FN(&st, "load_elim", fn, zeus_opt_pass_load_elim(fn, mod->target, &opt_arena, &u_cfg), le3);
                        if (st.failed) { goto fail_s3; }
                        if (le3) {
                            OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                            if (st.failed) { goto fail_s3; }
                        }
                        if (fn_has_alloca_bb0(fn)) {
                            OPT_RUN_FN(&st, "local_dse", fn, zeus_opt_pass_local_dse(fn, &opt_arena, &u_cfg), ch);
                            if (st.failed) { goto fail_s3; }
                        }
                        OPT_RUN_FN(&st, "gvn", fn, zeus_opt_pass_gvn_cse(fn, &opt_arena, &u_cfg), ch);
                        if (st.failed) { goto fail_s3; }
                        OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                        if (st.failed) { goto fail_s3; }
                    }
                }
                if (vec_changed) {
                    s3_vec_changed = true;
                    OPT_RUN_FN(&st, "constfold", fn, zeus_opt_pass_const_fold_and_simplify(fn, &opt_arena), ch);
                    if (st.failed) { goto fail_s3; }
                    OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                    if (st.failed) { goto fail_s3; }
                    OPT_RUN_FN(&st, "dce", fn, zeus_opt_pass_dce(fn, &opt_arena), ch);
                    if (st.failed) { goto fail_s3; }
                }
            }
        }

        OPT_RUN_FN(&st, "sink_addr", fn, zeus_opt_pass_sink_addr(fn, &opt_arena), ch);
        if (st.failed) { goto fail_s3; }
        if (level >= ZEUS_OPT_O1) {
            OPT_RUN_FN(&st, "sink_local_pure", fn, zeus_opt_pass_sink_local_pure(fn, &opt_arena), ch);
            if (st.failed) { goto fail_s3; }
        }
        if (level >= ZEUS_OPT_O2 && mod->target->arch == ZEUS_ARCH_ARM64) {
            OPT_RUN_FN(&st, "pair_mem", fn, zeus_opt_pass_pair_mem_ops(fn, &opt_arena), ch);
            if (st.failed) { goto fail_s3; }
        }
        if (fn->trap_info_count > 0u) {
            zeus_opt_check_always_traps(fn, mod->target, &opt_arena, diags);
        }
        if (fn->block_count > 1u) {
            bool traps_merged = false;
            OPT_RUN_FN(&st, "merge_cold_traps", fn,
                       zeus_opt_pass_merge_cold_traps(fn, &opt_arena, mod->preserve_trap_info), traps_merged);
            if (st.failed) { goto fail_s3; }
            if (level >= ZEUS_OPT_O2 && !fn->has_indirect_br) {
                bool tm_ch = false;
                OPT_RUN_FN(&st, "tail_merge", fn, zeus_opt_pass_tail_merge(fn, &opt_arena), tm_ch);
                if (st.failed) { goto fail_s3; }
                if (tm_ch) { traps_merged = true; }
            }
            if (traps_merged) {
                OPT_RUN_FN(&st, "cfg_simplify", fn, zeus_opt_pass_cfg_simplify(fn, &opt_arena), ch);
                if (st.failed) { goto fail_s3; }
                s3_vec_changed = true;
            }
            OPT_RUN_FN_VOID(&st, "split_crit_edges", fn, zeus_opt_split_critical_edges(fn));
            if (st.failed) { goto fail_s3; }
            if (level >= ZEUS_OPT_O2 && !opt_size && !fn->has_indirect_br && fn->block_count >= 2u) {
                OPT_RUN_FN(&st, "tail_dup_ret", fn, zeus_opt_pass_tail_dup_ret(fn), ch);
                if (st.failed) { goto fail_s3; }
            }
            if (level >= ZEUS_OPT_O2) {
                OPT_RUN_FN(&st, "sink_single_pred", fn, zeus_opt_pass_sink_to_single_pred_succ(fn, &opt_arena), ch);
                if (st.failed) { goto fail_s3; }
                if (!opt_size && !fn->has_indirect_br) {
                    bool lrs_ch = false;
                    OPT_RUN_FN(&st, "live_range_split", fn,
                               zeus_opt_pass_live_range_split(fn, mod->target, &opt_arena), lrs_ch);
                    if (st.failed) { goto fail_s3; }
                    if (lrs_ch) {
                        OPT_RUN_FN_VOID(&st, "split_crit_edges", fn, zeus_opt_split_critical_edges(fn));
                        if (st.failed) { goto fail_s3; }
                        s3_vec_changed = true;
                    }
                }
                OPT_RUN_FN_VOID(&st, "block_layout", fn, zeus_opt_pass_reorder_blocks_layout(fn, &opt_arena));
                if (st.failed) { goto fail_s3; }
            } else {
                OPT_RUN_FN_VOID(&st, "reorder_rpo", fn, zeus_opt_pass_reorder_blocks_rpo(fn, &opt_arena));
                if (st.failed) { goto fail_s3; }
            }
        }
        if (inl_fl != 0u || s3_vec_changed) {
            OPT_RUN_FN_VOID(&st, "compact", fn, zeus_opt_compact_insts(fn, &opt_arena));
            if (st.failed) { goto fail_s3; }
        }
    }

    free(inl_set);
    free(inl_flags_tab);
    zeus_arena_free(&opt_arena);
    return !st.failed && diags->error_count == start_errors;

fail_s3:
    free(inl_set);
    free(inl_flags_tab);
    zeus_arena_free(&opt_arena);
    return false;
}

bool zeus_opt_module(ZeusIrModule *mod, ZeusOptLevel level, bool verify_each, ZeusDiagList *diags) {
    return zeus_opt_module_ex(mod, level, verify_each, NULL, diags);
}
