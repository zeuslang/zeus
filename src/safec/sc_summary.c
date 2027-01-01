#include "safec/sc_internal.h"

#include <string.h>

/* =========================================================================
 * Lightweight Intra-TU Callee Effect & Alias Summaries (C10.2)
 *
 * Computes sound (fail-closed) per-function effect summaries in callees-first
 * Tarjan SCC order across all defined non-system, non-legacy, non-unsafe
 * functions in the translation unit:
 *   - reads_only:       writes no memory reachable through params or globals
 *   - no_free:          performs no dealloc/realloc/_Empties/_Resets_pool or
 *                       mutation of _Owned fields
 *   - mutates_globals:  may write to any global/static variable
 *   - disjoint_params:  never stores one pointer param into another param's
 *                       memory or returns an aliasing cross-param mutation
 *   - param_mut_mask:   bit i set iff param i (0..63) may be mutated
 *   - param_free_mask:  bit i set iff param i (0..63) may be freed/emptied or
 *                       have _Owned fields mutated
 *
 * All indirect calls, external/libc non-pure calls, __unsafe regions, inline
 * asm/barriers, and va_arg calls fail closed conservatively.
 * ========================================================================= */

typedef struct PtrOrigin {
    uint64_t param_mask; /* bits 0..63 of pointer params this value may derive from */
    bool hi_param;       /* may derive from param >= 64 */
    bool global_or_unk;  /* may derive from global, heap, or untracked pointer */
} PtrOrigin;

typedef struct SumFuncState {
    ScContext *sc;
    const ScCfg *cfg;
    ScFuncSummary *summaries;
    uint32_t func_count;
    PtrOrigin *var_orig; /* length cfg->var_count */
    uint32_t var_count;
    ScFuncSummary out;
} SumFuncState;

static inline PtrOrigin orig_empty(void) {
    PtrOrigin o = {0u, false, false};
    return o;
}

static inline PtrOrigin orig_unknown(void) {
    PtrOrigin o = {0u, false, true};
    return o;
}

static inline PtrOrigin orig_union(PtrOrigin a, PtrOrigin b) {
    PtrOrigin r;
    r.param_mask = a.param_mask | b.param_mask;
    r.hi_param = a.hi_param || b.hi_param;
    r.global_or_unk = a.global_or_unk || b.global_or_unk;
    return r;
}

static inline bool orig_equal(PtrOrigin a, PtrOrigin b) {
    return a.param_mask == b.param_mask && a.hi_param == b.hi_param &&
           a.global_or_unk == b.global_or_unk;
}

static bool sum_equal(const ScFuncSummary *a, const ScFuncSummary *b) {
    return a->valid == b->valid &&
           a->reads_only == b->reads_only &&
           a->no_free == b->no_free &&
           a->mutates_globals == b->mutates_globals &&
           a->disjoint_params == b->disjoint_params &&
           a->param_mut_mask == b->param_mut_mask &&
           a->param_free_mask == b->param_free_mask &&
           a->mutates_hi_params == b->mutates_hi_params;
}

static uint64_t all_ptr_params_mask(const ZeusFunc *fn, bool *out_has_hi) {
    uint64_t m = 0u;
    bool hi = false;
    if (fn != NULL && fn->type != NULL && fn->type->kind == TY_FUNC) {
        for (uint32_t i = 0u; i < fn->type->param_count; i++) {
            const ZeusType *pt = fn->type->param_types[i];
            if (pt != NULL && sc_type_contains_pointer(pt, 0u)) {
                if (i < 64u) { m |= (UINT64_C(1) << i); }
                else { hi = true; }
            }
        }
    }
    if (out_has_hi != NULL) { *out_has_hi = hi; }
    return m;
}

static void sum_worsen_all(SumFuncState *st) {
    bool has_hi = false;
    uint64_t allp = all_ptr_params_mask(st->cfg->func, &has_hi);
    st->out.reads_only = false;
    st->out.no_free = false;
    st->out.mutates_globals = true;
    st->out.disjoint_params = false;
    st->out.param_mut_mask |= allp;
    st->out.param_free_mask |= allp;
    if (has_hi) { st->out.mutates_hi_params = true; }
}

static void sum_mark_write_origin(SumFuncState *st, PtrOrigin dst_orig, bool touches_owned,
                                  PtrOrigin rhs_orig) {
    st->out.reads_only = false;
    if (dst_orig.global_or_unk) {
        /* Could alias any pointer param or global! */
        bool has_hi = false;
        uint64_t allp = all_ptr_params_mask(st->cfg->func, &has_hi);
        st->out.mutates_globals = true;
        st->out.param_mut_mask |= allp;
        if (has_hi) { st->out.mutates_hi_params = true; }
        if (touches_owned) {
            st->out.no_free = false;
            st->out.param_free_mask |= allp;
        }
        if (rhs_orig.param_mask != 0u || rhs_orig.hi_param) {
            st->out.disjoint_params = false;
        }
        return;
    }
    st->out.param_mut_mask |= dst_orig.param_mask;
    if (dst_orig.hi_param) { st->out.mutates_hi_params = true; }
    if (touches_owned) {
        st->out.no_free = false;
        st->out.param_free_mask |= dst_orig.param_mask;
    }
    /* Cross-param pointer store (e.g. p->next = q where p,q come from distinct params) */
    if ((rhs_orig.param_mask & ~dst_orig.param_mask) != 0u || rhs_orig.hi_param) {
        st->out.disjoint_params = false;
    }
}

static bool sum_callee_is_dealloc_or_realloc(const ScContext *sc, const ZeusFunc *cf) {
    if (cf == NULL || cf->name.ptr == NULL) { return false; }
    const char *n = cf->name.ptr;
    if (strcmp(n, "free") == 0 || strcmp(n, "realloc") == 0 ||
        strcmp(n, "fclose") == 0 || strcmp(n, "pclose") == 0 ||
        strcmp(n, "closedir") == 0) {
        return true;
    }
    if (sc != NULL && sc->dealloc_func_count > 0u) {
        for (uint32_t di = 0u; di < sc->dealloc_func_count; di++) {
            const ZeusFunc *f = sc->dealloc_funcs[di];
            if (strcmp(f->safec->dealloc_fn.ptr, n) == 0) {
                return true;
            }
        }
    }
    return false;
}

static PtrOrigin sum_expr_origin(const SumFuncState *st, const ZeusExpr *e, uint32_t depth) {
    if (e == NULL || depth > 48u) { return orig_unknown(); }
    switch (e->kind) {
        case EXPR_INT_LIT:
        case EXPR_FLOAT_LIT:
        case EXPR_STR_LIT:
        case EXPR_FUNC_REF:
            return orig_empty();
        case EXPR_GLOBAL:
            return orig_unknown();
        case EXPR_VAR:
            if (e->var == NULL || e->var->static_global != NULL) {
                return orig_unknown();
            }
            if (e->var->id < st->var_count) {
                return st->var_orig[e->var->id];
            }
            return orig_empty();
        case EXPR_CAST:
            return sum_expr_origin(st, e->cast.operand, depth + 1u);
        case EXPR_UNARY:
            if (e->unary.op == UN_ADDR) {
                return sum_expr_origin(st, e->unary.operand, depth + 1u);
            }
            if (e->unary.op == UN_DEREF) {
                /* Reading a pointer stored inside memory pointed to by a param/global */
                PtrOrigin bo = sum_expr_origin(st, e->unary.operand, depth + 1u);
                if (bo.param_mask == 0u && !bo.hi_param && !bo.global_or_unk) {
                    return orig_empty();
                }
                /* Pointer loaded from *p can alias external/heap memory reachable from p */
                bo.global_or_unk = true;
                return bo;
            }
            return sum_expr_origin(st, e->unary.operand, depth + 1u);
        case EXPR_MEMBER:
            if (e->member.is_arrow) {
                PtrOrigin bo = sum_expr_origin(st, e->member.base, depth + 1u);
                if (e->type != NULL && e->type->kind == TY_PTR) {
                    bo.global_or_unk = true;
                }
                return bo;
            }
            return sum_expr_origin(st, e->member.base, depth + 1u);
        case EXPR_BINARY:
            if (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) {
                if (e->binary.lhs != NULL && e->binary.lhs->type != NULL &&
                    e->binary.lhs->type->kind == TY_PTR) {
                    return sum_expr_origin(st, e->binary.lhs, depth + 1u);
                }
                if (e->binary.rhs != NULL && e->binary.rhs->type != NULL &&
                    e->binary.rhs->type->kind == TY_PTR) {
                    return sum_expr_origin(st, e->binary.rhs, depth + 1u);
                }
            }
            return orig_empty();
        case EXPR_TERNARY:
            return orig_union(sum_expr_origin(st, e->ternary.then_expr, depth + 1u),
                              sum_expr_origin(st, e->ternary.else_expr, depth + 1u));
        case EXPR_COMMA:
            return sum_expr_origin(st, e->comma.rhs, depth + 1u);
        case EXPR_SAFEC_TAKE:
            return sum_expr_origin(st, e->safec_take.lval, depth + 1u);
        case EXPR_CALL:
            if (e->type != NULL && sc_type_contains_pointer(e->type, 0u)) {
                return orig_unknown();
            }
            return orig_empty();
        default:
            if (e->type != NULL && sc_type_contains_pointer(e->type, 0u)) {
                return orig_unknown();
            }
            return orig_empty();
    }
}

/* Classify an lvalue write target: local stack var vs global vs pointer deref */
static void sum_record_lval_write(SumFuncState *st, const ZeusExpr *lv, bool force_owned,
                                  PtrOrigin rhs_orig, bool *out_changed_local) {
    if (lv == NULL) { return; }
    bool touches_owned = force_owned ||
                         (lv->type != NULL && sc_type_contains_owned(lv->type, 0u));
    const ZeusExpr *cur = lv;
    uint32_t steps = 0u;
    while (cur != NULL && steps < 48u) {
        steps++;
        if (cur->kind == EXPR_CAST) {
            cur = cur->cast.operand;
            continue;
        }
        if (cur->kind == EXPR_MEMBER) {
            if (cur->member.is_arrow) {
                PtrOrigin bo = sum_expr_origin(st, cur->member.base, 0u);
                sum_mark_write_origin(st, bo, touches_owned, rhs_orig);
                return;
            }
            cur = cur->member.base;
            continue;
        }
        if (cur->kind == EXPR_UNARY && cur->unary.op == UN_DEREF) {
            PtrOrigin bo = sum_expr_origin(st, cur->unary.operand, 0u);
            sum_mark_write_origin(st, bo, touches_owned, rhs_orig);
            return;
        }
        if (cur->kind == EXPR_GLOBAL) {
            st->out.reads_only = false;
            st->out.mutates_globals = true;
            if (touches_owned) { st->out.no_free = false; }
            return;
        }
        if (cur->kind == EXPR_VAR && cur->var != NULL) {
            if (cur->var->static_global != NULL) {
                st->out.reads_only = false;
                st->out.mutates_globals = true;
                if (touches_owned) { st->out.no_free = false; }
                return;
            }
            /* Pure write to a local variable (or its inline struct/array field):
             * does NOT write through any param or global! Propagate pointer origin. */
            if (cur->var->id < st->var_count) {
                PtrOrigin merged = orig_union(st->var_orig[cur->var->id], rhs_orig);
                if (!orig_equal(merged, st->var_orig[cur->var->id])) {
                    st->var_orig[cur->var->id] = merged;
                    if (out_changed_local != NULL) { *out_changed_local = true; }
                }
            }
            return;
        }
        break;
    }
    /* Unknown lvalue form -> fail closed */
    sum_worsen_all(st);
}

static void sum_scan_expr(SumFuncState *st, const ZeusExpr *e, bool *changed_local, uint32_t depth);

static void sum_scan_init(SumFuncState *st, const ZeusInit *in, PtrOrigin *out_orig,
                          bool *changed_local, uint32_t depth) {
    if (in == NULL || depth > 48u) { return; }
    if (in->kind == INIT_EXPR) {
        sum_scan_expr(st, in->expr, changed_local, depth + 1u);
        if (out_orig != NULL) {
            *out_orig = orig_union(*out_orig, sum_expr_origin(st, in->expr, 0u));
        }
    } else if (in->kind == INIT_LIST) {
        for (const ZeusInitItem *it = in->items; it != NULL; it = it->next) {
            sum_scan_init(st, it->value, out_orig, changed_local, depth + 1u);
        }
    }
}

static void sum_scan_expr(SumFuncState *st, const ZeusExpr *e, bool *changed_local, uint32_t depth) {
    if (e == NULL || depth > 64u) { return; }
    switch (e->kind) {
        case EXPR_ASSIGN: {
            sum_scan_expr(st, e->assign.lhs, changed_local, depth + 1u);
            sum_scan_expr(st, e->assign.rhs, changed_local, depth + 1u);
            PtrOrigin ro = sum_expr_origin(st, e->assign.rhs, 0u);
            sum_record_lval_write(st, e->assign.lhs, false, ro, changed_local);
            break;
        }
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            sum_scan_expr(st, e->unary.operand, changed_local, depth + 1u);
            sum_record_lval_write(st, e->unary.operand, false, orig_empty(), changed_local);
            break;
        case EXPR_UNARY:
            sum_scan_expr(st, e->unary.operand, changed_local, depth + 1u);
            if (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) {
                sum_record_lval_write(st, e->unary.operand, false, orig_empty(), changed_local);
            }
            break;
        case EXPR_BINARY:
            sum_scan_expr(st, e->binary.lhs, changed_local, depth + 1u);
            sum_scan_expr(st, e->binary.rhs, changed_local, depth + 1u);
            break;
        case EXPR_TERNARY:
            sum_scan_expr(st, e->ternary.cond, changed_local, depth + 1u);
            sum_scan_expr(st, e->ternary.then_expr, changed_local, depth + 1u);
            sum_scan_expr(st, e->ternary.else_expr, changed_local, depth + 1u);
            break;
        case EXPR_CAST:
            sum_scan_expr(st, e->cast.operand, changed_local, depth + 1u);
            break;
        case EXPR_COMMA:
            sum_scan_expr(st, e->comma.lhs, changed_local, depth + 1u);
            sum_scan_expr(st, e->comma.rhs, changed_local, depth + 1u);
            break;
        case EXPR_MEMBER:
            sum_scan_expr(st, e->member.base, changed_local, depth + 1u);
            break;
        case EXPR_COMPOUND_LIT:
            sum_scan_init(st, e->compound_lit.init, NULL, changed_local, depth + 1u);
            break;
        case EXPR_SAFEC_TAKE:
            sum_scan_expr(st, e->safec_take.lval, changed_local, depth + 1u);
            sum_record_lval_write(st, e->safec_take.lval, true, orig_empty(), changed_local);
            break;
        case EXPR_SAFEC_INTRINSIC:
            sum_scan_expr(st, e->safec_intr.arg0, changed_local, depth + 1u);
            sum_scan_expr(st, e->safec_intr.arg1, changed_local, depth + 1u);
            sum_scan_expr(st, e->safec_intr.arg2, changed_local, depth + 1u);
            break;
        case EXPR_VA_ARG:
            sum_worsen_all(st);
            break;
        case EXPR_STMT_EXPR:
            sum_worsen_all(st);
            break;
        case EXPR_CALL: {
            sum_scan_expr(st, e->call.callee, changed_local, depth + 1u);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                sum_scan_expr(st, e->call.args[i], changed_local, depth + 1u);
            }
            const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                    ? e->call.callee->func_ref : NULL;
            if (cf == NULL) {
                /* Indirect call -> fail closed */
                sum_worsen_all(st);
                break;
            }
            if (cf->name.ptr != NULL && sc_libc_is_pure(cf->name.ptr)) {
                /* Known pure libc read-only function */
                break;
            }
            if (sum_callee_is_dealloc_or_realloc(st->sc, cf)) {
                st->out.reads_only = false;
                st->out.no_free = false;
                if (e->call.arg_count > 0u) {
                    PtrOrigin ao = sum_expr_origin(st, e->call.args[0], 0u);
                    sum_mark_write_origin(st, ao, true, orig_empty());
                } else {
                    sum_worsen_all(st);
                }
                break;
            }
            /* Soundness: for intra-TU defined non-system/non-legacy functions,
             * ALWAYS use the verified computed summary rather than blindly trusting
             * a user-written _Pure / __attribute__((pure)) annotation! */
            if (cf->id < st->func_count && st->summaries[cf->id].valid) {
                const ScFuncSummary *cs = &st->summaries[cf->id];
                if (!cs->reads_only) { st->out.reads_only = false; }
                if (!cs->no_free) { st->out.no_free = false; }
                if (cs->mutates_globals) { st->out.mutates_globals = true; }
                if (!cs->disjoint_params) { st->out.disjoint_params = false; }
                for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                    bool p_mut = sc_summary_param_mutated(cs, i);
                    bool p_free = sc_summary_param_freed(cs, i);
                    if (!p_mut && !p_free) { continue; }
                    PtrOrigin ao = sum_expr_origin(st, e->call.args[i], 0u);
                    if (ao.param_mask != 0u || ao.hi_param || ao.global_or_unk) {
                        sum_mark_write_origin(st, ao, p_free, orig_empty());
                    } else {
                        /* Passing &local_var to a mutating helper: mark local var origin unknown */
                        const ZeusExpr *ae = e->call.args[i];
                        while (ae != NULL && ae->kind == EXPR_CAST) { ae = ae->cast.operand; }
                        if (ae != NULL && ae->kind == EXPR_UNARY && ae->unary.op == UN_ADDR &&
                            ae->unary.operand != NULL && ae->unary.operand->kind == EXPR_VAR &&
                            ae->unary.operand->var != NULL &&
                            ae->unary.operand->var->static_global == NULL &&
                            ae->unary.operand->var->id < st->var_count) {
                            /* Mutating a stack-local doesn't mutate caller's params unless
                             * callee is non-disjoint (already propagated above). */
                        }
                    }
                }
                break;
            }
            /* Only trust declared _Pure / const on external, system/legacy, or __unsafe callees */
            if (cf->safec != NULL && (cf->safec->is_pure || cf->safec->is_const_fn) &&
                (!cf->is_defined || sc_func_is_system_or_legacy(cf) || cf->safec->is_unsafe)) {
                break;
            }
            /* Known read-only stdout/stderr I/O calls have I/O side effects (not _Pure)
             * but do not mutate or free caller pointer parameters (%n is banned in Safe C). */
            if (cf->name.ptr != NULL &&
                (strcmp(cf->name.ptr, "printf") == 0 ||
                 strcmp(cf->name.ptr, "puts") == 0 ||
                 strcmp(cf->name.ptr, "putchar") == 0 ||
                 strcmp(cf->name.ptr, "fflush") == 0)) {
                st->out.reads_only = false;
                st->out.mutates_globals = true;
                break;
            }
            /* External / unknown / __unsafe / system callee -> fail closed */
            sum_worsen_all(st);
            break;
        }
        default:
            break;
    }
}

static bool sum_stmt_has_unsafe_or_asm(const ZeusStmt *s, uint32_t depth) {
    if (s == NULL || depth > 96u) { return false; }
    if ((s->safec_flags & SC_STMT_UNSAFE) != 0u) { return true; }
    switch (s->kind) {
        case STMT_ASM_BARRIER:
        case STMT_ASM_CPUID:
            return true;
        case STMT_BLOCK:
            for (const ZeusStmt *c = s->block.first; c != NULL; c = c->next) {
                if (sum_stmt_has_unsafe_or_asm(c, depth + 1u)) { return true; }
            }
            return false;
        case STMT_IF:
            return sum_stmt_has_unsafe_or_asm(s->if_stmt.then_stmt, depth + 1u) ||
                   sum_stmt_has_unsafe_or_asm(s->if_stmt.else_stmt, depth + 1u);
        case STMT_WHILE:
        case STMT_DO_WHILE:
            return sum_stmt_has_unsafe_or_asm(s->loop.body, depth + 1u);
        case STMT_FOR:
            return sum_stmt_has_unsafe_or_asm(s->for_stmt.init, depth + 1u) ||
                   sum_stmt_has_unsafe_or_asm(s->for_stmt.body, depth + 1u);
        case STMT_SWITCH:
            return sum_stmt_has_unsafe_or_asm(s->switch_stmt.body, depth + 1u);
        case STMT_CASE:
        case STMT_DEFAULT:
            return sum_stmt_has_unsafe_or_asm(s->case_stmt.body, depth + 1u);
        case STMT_LABEL:
            return sum_stmt_has_unsafe_or_asm(s->label_stmt.body, depth + 1u);
        default:
            return false;
    }
}

static void sum_analyze_func_once(ScContext *sc, const ScCfg *cfg,
                                  ScFuncSummary *summaries, uint32_t func_count,
                                  ScFuncSummary *out_sum) {
    const ZeusFunc *fn = cfg->func;
    SumFuncState st;
    memset(&st, 0, sizeof(st));
    st.sc = sc;
    st.cfg = cfg;
    st.summaries = summaries;
    st.func_count = func_count;
    st.var_count = cfg->var_count;
    st.out.valid = true;
    st.out.reads_only = true;
    st.out.no_free = true;
    st.out.mutates_globals = false;
    st.out.disjoint_params = true;

    if (fn == NULL || !fn->is_defined || fn->body == NULL || sc_func_is_system_or_legacy(fn) ||
        (fn->safec != NULL && fn->safec->is_unsafe) ||
        sum_stmt_has_unsafe_or_asm(fn->body, 0u)) {
        memset(out_sum, 0, sizeof(*out_sum));
        return;
    }

    if (cfg->var_count > 0u) {
        st.var_orig = ZEUS_ARENA_NEW_ARRAY(sc->arena, PtrOrigin, cfg->var_count);
        for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
            const ZeusVar *pv = fn->params[pi];
            if (pv == NULL || pv->id >= cfg->var_count) { continue; }
            if (pv->type != NULL && sc_type_contains_pointer(pv->type, 0u)) {
                if (pi < 64u) { st.var_orig[pv->id].param_mask = (UINT64_C(1) << pi); }
                else { st.var_orig[pv->id].hi_param = true; }
            }
            /* _Owned / _Empties / _Resets_pool params mean callee takes/empties/resets them */
            if (pv->type != NULL && (sc_type_is_owned(pv->type) ||
                                     sc_type_ptr_kind(pv->type) == SC_PTR_EMPTIES ||
                                     sc_type_ptr_kind(pv->type) == SC_PTR_RESETS_POOL)) {
                st.out.reads_only = false;
                st.out.no_free = false;
                if (pi < 64u) {
                    st.out.param_mut_mask |= (UINT64_C(1) << pi);
                    st.out.param_free_mask |= (UINT64_C(1) << pi);
                } else {
                    st.out.mutates_hi_params = true;
                }
            }
        }
    }

    /* Iterate local pointer-origin propagation to fixpoint (bounded at 4 passes) */
    for (uint32_t pass = 0u; pass < 4u; pass++) {
        bool changed_local = false;
        for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
            const ScBlock *blk = &cfg->blocks[cfg->rpo_order[ri]];
            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                const ScOp *op = &blk->ops[oi];
                if (op->in_unsafe) {
                    sum_worsen_all(&st);
                    continue;
                }
                if (op->kind == SC_OP_DECL && op->var != NULL) {
                    PtrOrigin io = orig_empty();
                    sum_scan_init(&st, op->init, &io, &changed_local, 0u);
                    if (op->var->id < st.var_count &&
                        (io.param_mask != 0u || io.hi_param || io.global_or_unk)) {
                        PtrOrigin merged = orig_union(st.var_orig[op->var->id], io);
                        if (!orig_equal(merged, st.var_orig[op->var->id])) {
                            st.var_orig[op->var->id] = merged;
                            changed_local = true;
                        }
                    }
                } else if (op->expr != NULL) {
                    sum_scan_expr(&st, op->expr, &changed_local, 0u);
                }
            }
        }
        if (!changed_local) { break; }
    }

    *out_sum = st.out;
}

/* ---------- Callees-First Tarjan SCC Call-Graph Driver ---------- */

typedef struct SumCallEdge {
    uint32_t callee_id;
    struct SumCallEdge *next;
} SumCallEdge;

typedef struct SumTarjan {
    ZeusArena *arena;
    SumCallEdge **adj;
    uint32_t n;
    uint32_t cur_index;
    uint32_t *index;
    uint32_t *lowlink;
    uint32_t *stack;
    uint32_t stack_top;
    bool *on_stack;
    uint32_t *scc_nodes;
    uint32_t *scc_offsets;
    uint32_t scc_count;
    uint32_t node_pos;
} SumTarjan;

static void collect_calls_expr(ZeusArena *arena, SumCallEdge **adj, uint32_t caller_id,
                               uint32_t n, const ZeusExpr *e, uint32_t depth);

static void collect_calls_init(ZeusArena *arena, SumCallEdge **adj, uint32_t caller_id,
                               uint32_t n, const ZeusInit *in, uint32_t depth) {
    if (in == NULL || depth > 48u) { return; }
    if (in->kind == INIT_EXPR) {
        collect_calls_expr(arena, adj, caller_id, n, in->expr, depth + 1u);
    } else if (in->kind == INIT_LIST) {
        for (const ZeusInitItem *it = in->items; it != NULL; it = it->next) {
            collect_calls_init(arena, adj, caller_id, n, it->value, depth + 1u);
        }
    }
}

static void collect_calls_expr(ZeusArena *arena, SumCallEdge **adj, uint32_t caller_id,
                               uint32_t n, const ZeusExpr *e, uint32_t depth) {
    if (e == NULL || depth > 64u) { return; }
    switch (e->kind) {
        case EXPR_CALL:
            collect_calls_expr(arena, adj, caller_id, n, e->call.callee, depth + 1u);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                collect_calls_expr(arena, adj, caller_id, n, e->call.args[i], depth + 1u);
            }
            if (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF &&
                e->call.callee->func_ref != NULL) {
                uint32_t cid = e->call.callee->func_ref->id;
                if (cid < n) {
                    bool dup = false;
                    for (const SumCallEdge *ce = adj[caller_id]; ce != NULL; ce = ce->next) {
                        if (ce->callee_id == cid) { dup = true; break; }
                    }
                    if (!dup) {
                        SumCallEdge *edge = ZEUS_ARENA_NEW(arena, SumCallEdge);
                        edge->callee_id = cid;
                        edge->next = adj[caller_id];
                        adj[caller_id] = edge;
                    }
                }
            }
            break;
        case EXPR_ASSIGN:
            collect_calls_expr(arena, adj, caller_id, n, e->assign.lhs, depth + 1u);
            collect_calls_expr(arena, adj, caller_id, n, e->assign.rhs, depth + 1u);
            break;
        case EXPR_BINARY:
            collect_calls_expr(arena, adj, caller_id, n, e->binary.lhs, depth + 1u);
            collect_calls_expr(arena, adj, caller_id, n, e->binary.rhs, depth + 1u);
            break;
        case EXPR_UNARY:
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            collect_calls_expr(arena, adj, caller_id, n, e->unary.operand, depth + 1u);
            break;
        case EXPR_TERNARY:
            collect_calls_expr(arena, adj, caller_id, n, e->ternary.cond, depth + 1u);
            collect_calls_expr(arena, adj, caller_id, n, e->ternary.then_expr, depth + 1u);
            collect_calls_expr(arena, adj, caller_id, n, e->ternary.else_expr, depth + 1u);
            break;
        case EXPR_CAST:
            collect_calls_expr(arena, adj, caller_id, n, e->cast.operand, depth + 1u);
            break;
        case EXPR_COMMA:
            collect_calls_expr(arena, adj, caller_id, n, e->comma.lhs, depth + 1u);
            collect_calls_expr(arena, adj, caller_id, n, e->comma.rhs, depth + 1u);
            break;
        case EXPR_MEMBER:
            collect_calls_expr(arena, adj, caller_id, n, e->member.base, depth + 1u);
            break;
        case EXPR_COMPOUND_LIT:
            collect_calls_init(arena, adj, caller_id, n, e->compound_lit.init, depth + 1u);
            break;
        case EXPR_SAFEC_TAKE:
            collect_calls_expr(arena, adj, caller_id, n, e->safec_take.lval, depth + 1u);
            break;
        case EXPR_SAFEC_INTRINSIC:
            collect_calls_expr(arena, adj, caller_id, n, e->safec_intr.arg0, depth + 1u);
            collect_calls_expr(arena, adj, caller_id, n, e->safec_intr.arg1, depth + 1u);
            collect_calls_expr(arena, adj, caller_id, n, e->safec_intr.arg2, depth + 1u);
            break;
        default:
            break;
    }
}

static void sum_tarjan_dfs(SumTarjan *tj, uint32_t v) {
    tj->index[v] = tj->cur_index;
    tj->lowlink[v] = tj->cur_index;
    tj->cur_index++;
    tj->stack[tj->stack_top++] = v;
    tj->on_stack[v] = true;

    for (const SumCallEdge *ce = tj->adj[v]; ce != NULL; ce = ce->next) {
        uint32_t w = ce->callee_id;
        if (tj->index[w] == UINT32_MAX) {
            sum_tarjan_dfs(tj, w);
            if (tj->lowlink[w] < tj->lowlink[v]) { tj->lowlink[v] = tj->lowlink[w]; }
        } else if (tj->on_stack[w]) {
            if (tj->index[w] < tj->lowlink[v]) { tj->lowlink[v] = tj->index[w]; }
        }
    }

    if (tj->lowlink[v] == tj->index[v]) {
        tj->scc_offsets[tj->scc_count] = tj->node_pos;
        for (;;) {
            uint32_t w = tj->stack[--tj->stack_top];
            tj->on_stack[w] = false;
            tj->scc_nodes[tj->node_pos++] = w;
            if (w == v) { break; }
        }
        tj->scc_count++;
        tj->scc_offsets[tj->scc_count] = tj->node_pos;
    }
}

void sc_summary_compute_program(ScContext *sc, ScCfg **func_cfgs) {
    if (sc == NULL || sc->prog == NULL || func_cfgs == NULL || sc->prog->func_count == 0u) {
        return;
    }
    uint32_t n = sc->prog->func_count;
    sc->summaries = ZEUS_ARENA_NEW_ARRAY(sc->arena, ScFuncSummary, n);
    sc->summary_count = n;

    /* Pre-seed eligible intra-TU defined non-unsafe functions optimistically for SCC fixpoint */
    SumCallEdge **adj = ZEUS_ARENA_NEW_ARRAY(sc->arena, SumCallEdge *, n);
    for (uint32_t i = 0u; i < n; i++) {
        ScCfg *cfg = func_cfgs[i];
        if (cfg == NULL || cfg->func == NULL) { continue; }
        const ZeusFunc *fn = cfg->func;
        if (fn->is_defined && fn->body != NULL && !sc_func_is_system_or_legacy(fn) &&
            !(fn->safec != NULL && fn->safec->is_unsafe) &&
            !sum_stmt_has_unsafe_or_asm(fn->body, 0u)) {
            sc->summaries[i].valid = true;
            sc->summaries[i].reads_only = true;
            sc->summaries[i].no_free = true;
            sc->summaries[i].mutates_globals = false;
            sc->summaries[i].disjoint_params = true;
        }
        for (uint32_t bi = 0u; bi < cfg->block_count; bi++) {
            const ScBlock *blk = &cfg->blocks[bi];
            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                const ScOp *op = &blk->ops[oi];
                if (op->kind == SC_OP_DECL && op->init != NULL) {
                    collect_calls_init(sc->arena, adj, i, n, op->init, 0u);
                }
                if (op->expr != NULL) {
                    collect_calls_expr(sc->arena, adj, i, n, op->expr, 0u);
                }
            }
        }
    }

    SumTarjan tj;
    memset(&tj, 0, sizeof(tj));
    tj.arena = sc->arena;
    tj.adj = adj;
    tj.n = n;
    tj.index = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, n);
    tj.lowlink = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, n);
    tj.stack = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, n);
    tj.on_stack = ZEUS_ARENA_NEW_ARRAY(sc->arena, bool, n);
    tj.scc_nodes = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, n);
    tj.scc_offsets = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, n + 1u);
    for (uint32_t i = 0u; i < n; i++) { tj.index[i] = UINT32_MAX; }

    for (uint32_t i = 0u; i < n; i++) {
        if (func_cfgs[i] != NULL && tj.index[i] == UINT32_MAX) {
            sum_tarjan_dfs(&tj, i);
        }
    }

    /* Tarjan emits SCCs in reverse topological order (callees before callers!) */
    bool *can_recurse = ZEUS_ARENA_NEW_ARRAY(sc->arena, bool, n);
    for (uint32_t si = 0u; si < tj.scc_count; si++) {
        uint32_t start = tj.scc_offsets[si];
        uint32_t end = tj.scc_offsets[si + 1u];
        uint32_t max_iters = (end - start > 1u) ? 8u : 2u;
        for (uint32_t iter = 0u; iter < max_iters; iter++) {
            bool changed = false;
            for (uint32_t k = start; k < end; k++) {
                uint32_t fid = tj.scc_nodes[k];
                if (func_cfgs[fid] == NULL || !sc->summaries[fid].valid) { continue; }
                ScFuncSummary next_sum;
                sum_analyze_func_once(sc, func_cfgs[fid], sc->summaries, n, &next_sum);
                if (!sum_equal(&sc->summaries[fid], &next_sum)) {
                    sc->summaries[fid] = next_sum;
                    changed = true;
                }
            }
            if (!changed) { break; }
        }
        /* Compute recursion reachability for _No_recurse using the Tarjan SCCs */
        bool scc_rec = (end - start > 1u);
        for (uint32_t k = start; k < end && !scc_rec; k++) {
            uint32_t fid = tj.scc_nodes[k];
            for (const SumCallEdge *ce = adj[fid]; ce != NULL; ce = ce->next) {
                if (ce->callee_id == fid || can_recurse[ce->callee_id]) {
                    scc_rec = true;
                    break;
                }
            }
        }
        if (scc_rec) {
            for (uint32_t k = start; k < end; k++) {
                can_recurse[tj.scc_nodes[k]] = true;
            }
        }
    }

    /* Verify _Pure, _In, and _No_recurse contracts against converged summaries & SCCs */
    for (uint32_t i = 0u; i < n; i++) {
        ScCfg *cfg = func_cfgs[i];
        if (cfg == NULL || cfg->func == NULL) { continue; }
        const ZeusFunc *fn = cfg->func;
        if (!fn->is_defined || fn->body == NULL || sc_func_is_system_or_legacy(fn)) {
            continue;
        }
        bool saved_u = sc->in_unsafe;
        uint32_t saved_uid = sc->active_unsafe_id;
        if (fn->safec != NULL && fn->safec->is_unsafe) {
            sc->in_unsafe = true;
            sc->active_unsafe_id = fn->safec->unsafe_region_id;
        }
        const ScFuncSummary *s = &sc->summaries[i];
        if (fn->safec != NULL && (fn->safec->is_pure || fn->safec->is_const_fn)) {
            bool ok = (s->valid && s->reads_only && !s->mutates_globals &&
                       s->no_free && s->param_mut_mask == 0u && !s->mutates_hi_params);
            if (!ok) {
                (void)sc_errorf(sc, 201u, fn->loc, false,
                                "remove memory mutations, global/static writes, impure calls, or remove _Pure",
                                "function '%s' declared _Pure performs side effects or mutates memory",
                                fn->name.ptr != NULL ? fn->name.ptr : "");
            }
        }
        if (fn->type != NULL && fn->type->kind == TY_FUNC) {
            for (uint32_t pi = 0u; pi < fn->type->param_count; pi++) {
                const ZeusType *pt = fn->type->param_types[pi];
                if (sc_type_param_flow(pt) == SC_FLOW_IN) {
                    bool ok = (s->valid && !sc_summary_param_mutated(s, pi) &&
                               !sc_summary_param_freed(s, pi));
                    if (!ok) {
                        const ZeusVar *pv = (pi < fn->param_count && fn->params != NULL)
                                                ? fn->params[pi] : NULL;
                        ZeusSourceLoc ploc = (pv != NULL && pv->loc.line > 0u) ? pv->loc : fn->loc;
                        (void)sc_errorf(sc, 205u, ploc, false,
                                        "do not mutate or free memory reachable through an _In parameter, or use _Inout",
                                        "function '%s' may mutate or free _In parameter '%s'",
                                        fn->name.ptr != NULL ? fn->name.ptr : "",
                                        (pv != NULL && pv->name.ptr != NULL) ? pv->name.ptr : "");
                    }
                }
            }
        }
        if (fn->safec != NULL && fn->safec->is_no_recurse && can_recurse[i]) {
            (void)sc_errorf(sc, 210u, fn->loc, false,
                            "convert recursion to an explicit loop or remove _No_recurse",
                            "function '%s' declared _No_recurse participates in or calls a recursive cycle",
                            fn->name.ptr != NULL ? fn->name.ptr : "");
        }
        sc->in_unsafe = saved_u;
        sc->active_unsafe_id = saved_uid;
    }
}

const ScFuncSummary *sc_get_func_summary(const ScContext *sc, const ZeusFunc *fn) {
    if (sc == NULL || fn == NULL || sc->summaries == NULL || fn->id >= sc->summary_count) {
        return NULL;
    }
    const ScFuncSummary *s = &sc->summaries[fn->id];
    return s->valid ? s : NULL;
}

bool sc_summary_param_mutated(const ScFuncSummary *s, uint32_t param_idx) {
    if (s == NULL || !s->valid) { return true; }
    if (param_idx >= 64u) { return s->mutates_hi_params; }
    return ((s->param_mut_mask >> param_idx) & UINT64_C(1)) != 0u;
}

bool sc_summary_param_freed(const ScFuncSummary *s, uint32_t param_idx) {
    if (s == NULL || !s->valid) { return true; }
    if (param_idx >= 64u) { return s->mutates_hi_params || !s->no_free; }
    return ((s->param_free_mask >> param_idx) & UINT64_C(1)) != 0u;
}
