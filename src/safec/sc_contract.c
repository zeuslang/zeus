#include "safec/sc_internal.h"
#include "ir/ir.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* ---------- Deterministic 64-bit FNV-1a Canonical Signature Hasher ---------- */

typedef struct SigHasher {
    uint64_t h;
    const ZeusType *visited[32];
    uint32_t visited_cnt;
} SigHasher;

static void sh_init(SigHasher *sh) {
    sh->h = UINT64_C(0xcbf29ce484222325);
    sh->visited_cnt = 0u;
}

static void sh_bytes(SigHasher *sh, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0u; i < len; i++) {
        sh->h ^= (uint64_t)p[i];
        sh->h *= UINT64_C(0x100000001b3);
    }
}

static void sh_str(SigHasher *sh, const char *s) {
    if (s == NULL) {
        sh_bytes(sh, "\0", 1u);
        return;
    }
    sh_bytes(sh, s, strlen(s) + 1u);
}

static void sh_u64(SigHasher *sh, uint64_t v) {
    uint8_t b[8];
    for (uint32_t i = 0u; i < 8u; i++) {
        b[i] = (uint8_t)((v >> (i * 8u)) & 0xffu);
    }
    sh_bytes(sh, b, 8u);
}

static void sh_expr(SigHasher *sh, const ZeusExpr *e, uint32_t depth) {
    if (e == NULL || depth > 16u) {
        sh_u64(sh, 0u);
        return;
    }
    sh_u64(sh, (uint64_t)e->kind + 1u);
    switch (e->kind) {
        case EXPR_INT_LIT:
            sh_u64(sh, e->int_val);
            break;
        case EXPR_VAR:
            if (e->var != NULL) {
                if (e->var->is_param) {
                    sh_str(sh, "$P");
                    sh_u64(sh, e->var->param_idx);
                } else {
                    sh_str(sh, "$V");
                    sh_str(sh, e->var->name.ptr);
                }
            }
            break;
        case EXPR_GLOBAL:
            sh_str(sh, "$G");
            sh_str(sh, e->global != NULL ? e->global->name.ptr : "");
            break;
        case EXPR_MEMBER:
            sh_expr(sh, e->member.base, depth + 1u);
            sh_str(sh, e->member.field != NULL ? e->member.field->name.ptr : "");
            break;
        case EXPR_UNARY:
            sh_u64(sh, (uint64_t)e->unary.op);
            sh_expr(sh, e->unary.operand, depth + 1u);
            break;
        case EXPR_BINARY:
            sh_u64(sh, (uint64_t)e->binary.op);
            sh_expr(sh, e->binary.lhs, depth + 1u);
            sh_expr(sh, e->binary.rhs, depth + 1u);
            break;
        case EXPR_CAST:
            sh_expr(sh, e->cast.operand, depth + 1u);
            break;
        default:
            break;
    }
}

static void sh_type(SigHasher *sh, const ZeusType *ty, uint32_t depth) {
    if (ty == NULL || depth > 16u) {
        sh_str(sh, "<null>");
        return;
    }
    sh_u64(sh, (uint64_t)ty->kind);
    sh_u64(sh, ty->size);
    sh_u64(sh, ty->align);
    uint64_t qbits = ((uint64_t)(ty->is_unsigned ? 1u : 0u) << 0) |
                     ((uint64_t)(ty->is_const ? 1u : 0u) << 1) |
                     ((uint64_t)(ty->is_volatile ? 1u : 0u) << 2) |
                     ((uint64_t)(ty->is_atomic ? 1u : 0u) << 3) |
                     ((uint64_t)(ty->is_restrict ? 1u : 0u) << 4);
    sh_u64(sh, qbits);

    /* Safe C type metadata (ignore purely diagnostic flags such as decayed-array warnings) */
    bool has_sc_contract = false;
    if (ty->safec != NULL) {
        const ZeusSafeCTypeMeta *m = ty->safec;
        has_sc_contract = (m->ptr_kind != SC_PTR_DEFAULT ||
                           m->nullability != SC_NULL_UNSPEC ||
                           m->bounds_kind != SC_BND_DEFAULT ||
                           m->param_flow != SC_FLOW_NONE ||
                           m->is_noescape || m->is_lifetime_bound || m->is_until_next_call || m->is_zeroed ||
                           m->is_send || m->is_view || m->is_interface || m->is_private ||
                           m->is_capability || m->is_null_terminated ||
                           m->is_no_padding || m->is_must_init || m->is_distinct ||
                           m->is_owned_handle || m->is_inits || m->is_inits_on_zero ||
                           m->is_consumes_on_nonnull ||
                           m->owned_by_fn.ptr != NULL ||
                           m->bounds_ref_param >= 0 || m->bounds_ref_field != NULL ||
                           m->bounds_expr != NULL || m->pool_ref_param >= 0 ||
                           m->tagged_by_field.ptr != NULL);
    }
    if (has_sc_contract) {
        const ZeusSafeCTypeMeta *m = ty->safec;
        sh_str(sh, "#SC");
        sh_u64(sh, (uint64_t)m->ptr_kind);
        sh_u64(sh, (uint64_t)m->nullability);
        sh_u64(sh, (uint64_t)m->bounds_kind);
        uint64_t mbits = ((uint64_t)(m->is_noescape ? 1u : 0u) << 0) |
                         ((uint64_t)(m->is_until_next_call ? 1u : 0u) << 1) |
                         ((uint64_t)(m->is_zeroed ? 1u : 0u) << 2) |
                         ((uint64_t)(m->is_send ? 1u : 0u) << 3) |
                         ((uint64_t)(m->is_view ? 1u : 0u) << 4) |
                         ((uint64_t)(m->is_private ? 1u : 0u) << 5) |
                         ((uint64_t)(m->is_capability ? 1u : 0u) << 6) |
                         ((uint64_t)(m->is_null_terminated ? 1u : 0u) << 7) |
                         ((uint64_t)(m->is_interface ? 1u : 0u) << 8) |
                         ((uint64_t)(m->is_no_padding ? 1u : 0u) << 9) |
                         ((uint64_t)(m->is_must_init ? 1u : 0u) << 10) |
                         ((uint64_t)m->param_flow << 11) |
                         ((uint64_t)(m->is_distinct ? 1u : 0u) << 14) |
                         ((uint64_t)(m->is_lifetime_bound ? 1u : 0u) << 15) |
                         ((uint64_t)(m->is_owned_handle ? 1u : 0u) << 16) |
                         ((uint64_t)(m->is_inits ? 1u : 0u) << 17) |
                         ((uint64_t)(m->is_inits_on_zero ? 1u : 0u) << 18) |
                         ((uint64_t)(m->is_consumes_on_nonnull ? 1u : 0u) << 19);
        sh_u64(sh, mbits);
        if (m->is_owned_handle) {
            sh_str(sh, "hsent");
            sh_u64(sh, (uint64_t)m->owned_sentinel);
        }
        if (m->is_distinct && m->distinct_name.ptr != NULL) {
            sh_str(sh, "dist");
            sh_str(sh, m->distinct_name.ptr);
        }
        if (m->owned_by_fn.ptr != NULL) { sh_str(sh, m->owned_by_fn.ptr); }
        if (m->bounds_ref_param >= 0) {
            sh_str(sh, "bp");
            sh_u64(sh, (uint64_t)m->bounds_ref_param);
        } else if (m->bounds_ref_field != NULL) {
            sh_str(sh, "bf");
            sh_str(sh, m->bounds_ref_field->name.ptr);
        } else if (m->bounds_expr != NULL) {
            sh_str(sh, "be");
            sh_expr(sh, m->bounds_expr, 0u);
        }
        if (m->pool_ref_param >= 0) {
            sh_str(sh, "pp");
            sh_u64(sh, (uint64_t)m->pool_ref_param);
        }
        if (m->bounds_kind == SC_BND_TERMINATED_BY) {
            sh_u64(sh, (uint64_t)m->terminated_val);
        }
        if (m->tagged_by_field.ptr != NULL) {
            sh_str(sh, "tb");
            sh_str(sh, m->tagged_by_field.ptr);
        }
    } else {
        sh_str(sh, "#NO");
    }

    switch (ty->kind) {
        case TY_NULLPTR:
            break;
        case TY_PTR:
            if (ty->base != NULL &&
                (ty->base->kind == TY_STRUCT || ty->base->kind == TY_UNION)) {
                const ZeusType *pb = ty->base;
                const ZeusType *pc = pb->canon != NULL ? pb->canon : pb;
                if (pc->tag.ptr != NULL && pc->tag.ptr[0] != '\0') {
                    /* Hash named struct/union pointer targets by kind, cv-quals, and tag
                     * without descending into pointee fields/completeness so forward-declared
                     * opaque struct handles match their defining TU across TUs. */
                    sh_u64(sh, (uint64_t)pb->kind);
                    uint64_t pqbits = ((uint64_t)(pb->is_const ? 1u : 0u) << 1) |
                                      ((uint64_t)(pb->is_volatile ? 1u : 0u) << 2) |
                                      ((uint64_t)(pb->is_atomic ? 1u : 0u) << 3);
                    sh_u64(sh, pqbits);
                    sh_str(sh, "#TAG");
                    sh_str(sh, pc->tag.ptr);
                    break;
                }
            }
            sh_type(sh, ty->base, depth + 1u);
            break;
        case TY_ARRAY:
        case TY_VECTOR:
            sh_u64(sh, ty->is_incomplete ? UINT64_MAX : ty->array_len);
            sh_type(sh, ty->base, depth + 1u);
            break;
        case TY_FUNC:
            sh_type(sh, ty->ret, depth + 1u);
            sh_u64(sh, ty->param_count);
            sh_u64(sh, ty->is_variadic ? 1u : 0u);
            for (uint32_t i = 0u; i < ty->param_count; i++) {
                sh_type(sh, ty->param_types[i], depth + 1u);
            }
            break;
        case TY_STRUCT:
        case TY_UNION: {
            const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
            sh_str(sh, c->tag.ptr);
            sh_u64(sh, (uint64_t)c->field_count);
            sh_u64(sh, c->is_packed ? 1u : 0u);
            /* Cycle guard */
            for (uint32_t i = 0u; i < sh->visited_cnt; i++) {
                if (sh->visited[i] == c) {
                    sh_str(sh, "@rec");
                    return;
                }
            }
            if (sh->visited_cnt < 32u) {
                sh->visited[sh->visited_cnt++] = c;
            }
            for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
                sh_str(sh, f->name.ptr);
                sh_u64(sh, f->offset);
                if (f->is_bitfield) {
                    sh_str(sh, "bf");
                    sh_u64(sh, (uint64_t)f->bit_offset);
                    sh_u64(sh, (uint64_t)f->bit_width);
                }
                sh_type(sh, f->type, depth + 1u);
                if (f->safec != NULL && f->safec->has_when) {
                    sh_str(sh, "when");
                    for (const ZeusSafeCExprItem *it = f->safec->when_vals; it != NULL; it = it->next) {
                        if (it->has_const_val) { sh_u64(sh, (uint64_t)it->const_val); }
                    }
                }
                if (f->safec != NULL) {
                    if (f->safec->is_must_init) { sh_str(sh, "mi"); }
                    if (f->safec->has_guarded_by) {
                        sh_str(sh, "fgb");
                        sh_str(sh, f->safec->guarded_by_name.ptr);
                    }
                    if (f->safec->has_pt_guarded_by) {
                        sh_str(sh, "fpgb");
                        sh_str(sh, f->safec->pt_guarded_by_name.ptr);
                    }
                    if (f->safec->has_lock_rank) {
                        sh_str(sh, "flr");
                        sh_u64(sh, (uint64_t)f->safec->lock_rank);
                    }
                }
            }
            break;
        }
        default:
            break;
    }
}

static uint64_t hash_func_contract(const ZeusFunc *fn, bool no_strict_aliasing) {
    SigHasher sh;
    sh_init(&sh);
    sh_str(&sh, "FN");
    sh_u64(&sh, no_strict_aliasing ? 1u : 0u);
    sh_str(&sh, fn->name.ptr);
    sh_type(&sh, fn->type, 0u);
    /* Note: fm->bounds_proven is a callee-body proof obligation, not a
     * caller/ABI contract, so omit it from the cross-TU signature hash.
     * Always hash fbits unconditionally so fn->safec == NULL matches a
     * non-NULL ZeusSafeCFuncMeta that only sets bounds_proven. */
    uint64_t fbits = 0u;
    if (fn->safec != NULL) {
        const ZeusSafeCFuncMeta *fm = fn->safec;
        fbits = ((uint64_t)(fm->is_unsafe ? 1u : 0u) << 0) |
                ((uint64_t)(fm->no_bounds_checks ? 1u : 0u) << 2) |
                ((uint64_t)(fm->is_malloc_attr ? 1u : 0u) << 3) |
                ((uint64_t)(fm->has_dealloc ? 1u : 0u) << 4) |
                ((uint64_t)(fm->has_alloc_size ? 1u : 0u) << 5) |
                ((uint64_t)(fm->has_callback ? 1u : 0u) << 6) |
                ((uint64_t)(fm->is_pure ? 1u : 0u) << 7) |
                ((uint64_t)(fm->is_const_fn ? 1u : 0u) << 8) |
                ((uint64_t)(fm->has_format ? 1u : 0u) << 9) |
                ((uint64_t)(fm->format_is_scanf ? 1u : 0u) << 10) |
                ((uint64_t)(fm->is_warn_unused ? 1u : 0u) << 11) |
                ((uint64_t)(fm->is_no_recurse ? 1u : 0u) << 12);
    }
    sh_u64(&sh, fbits);
    if (fn->safec != NULL) {
        const ZeusSafeCFuncMeta *fm = fn->safec;
        if (fm->has_dealloc) {
            sh_str(&sh, fm->dealloc_fn.ptr);
            sh_u64(&sh, fm->dealloc_arg_idx);
        }
        if (fm->has_alloc_size) {
            sh_u64(&sh, fm->alloc_size_arg1);
            sh_u64(&sh, fm->alloc_size_arg2);
        }
        if (fm->has_callback) {
            sh_u64(&sh, fm->callback_fn_idx);
            sh_u64(&sh, fm->callback_user_idx);
        }
        if (fm->has_format) {
            sh_u64(&sh, fm->format_str_idx);
            sh_u64(&sh, fm->format_va_idx);
        }
        for (const ZeusSafeCExprItem *it = fm->pre_conds; it != NULL; it = it->next) {
            sh_str(&sh, "pre");
            sh_expr(&sh, it->expr, 0u);
        }
        for (const ZeusSafeCExprItem *it = fm->post_conds; it != NULL; it = it->next) {
            sh_str(&sh, "post");
            sh_expr(&sh, it->expr, 0u);
        }
        for (const ZeusSafeCExprItem *it = fm->requires_locks; it != NULL; it = it->next) {
            sh_str(&sh, "req");
            sh_expr(&sh, it->expr, 0u);
        }
        for (const ZeusSafeCExprItem *it = fm->acquires_locks; it != NULL; it = it->next) {
            sh_str(&sh, "acq");
            sh_expr(&sh, it->expr, 0u);
        }
        for (const ZeusSafeCExprItem *it = fm->releases_locks; it != NULL; it = it->next) {
            sh_str(&sh, "rel");
            sh_expr(&sh, it->expr, 0u);
        }
        if (fm->excludes_locks != NULL) {
            uint32_t excl_cap = 0u;
            for (const ZeusSafeCExprItem *it = fm->excludes_locks; it != NULL; it = it->next) {
                excl_cap++;
            }
            const char *excl_buf[64];
            const char **excl_names = (excl_cap <= 64u)
                                          ? excl_buf
                                          : (const char **)malloc(excl_cap * sizeof(const char *));
            uint32_t excl_cnt = 0u;
            if (excl_names != NULL) {
                for (const ZeusSafeCExprItem *it = fm->excludes_locks; it != NULL; it = it->next) {
                    const ZeusExpr *le = it->expr;
                    while (le != NULL) {
                        if (le->kind == EXPR_CAST) { le = le->cast.operand; }
                        else if (le->kind == EXPR_UNARY && le->unary.op == UN_ADDR) { le = le->unary.operand; }
                        else { break; }
                    }
                    const char *nm = NULL;
                    if (le != NULL && le->kind == EXPR_GLOBAL && le->global != NULL) {
                        nm = le->global->name.ptr;
                    } else if (le != NULL && le->kind == EXPR_VAR && le->var != NULL &&
                               le->var->static_global != NULL) {
                        nm = le->var->static_global->name.ptr;
                    } else if (it->name.ptr != NULL) {
                        nm = it->name.ptr;
                    }
                    if (nm == NULL) { continue; }
                    bool dup = false;
                    for (uint32_t ei = 0u; ei < excl_cnt; ei++) {
                        if (strcmp(excl_names[ei], nm) == 0) { dup = true; break; }
                    }
                    if (!dup && excl_cnt < excl_cap) {
                        excl_names[excl_cnt++] = nm;
                    }
                }
                for (uint32_t i = 0u; i < excl_cnt; i++) {
                    for (uint32_t j = i + 1u; j < excl_cnt; j++) {
                        if (strcmp(excl_names[j], excl_names[i]) < 0) {
                            const char *tmp = excl_names[i];
                            excl_names[i] = excl_names[j];
                            excl_names[j] = tmp;
                        }
                    }
                }
                for (uint32_t i = 0u; i < excl_cnt; i++) {
                    sh_str(&sh, "excl");
                    sh_str(&sh, excl_names[i]);
                }
                if (excl_names != excl_buf) { free(excl_names); }
            }
        }
    }
    return sh.h;
}

static uint64_t hash_global_contract(const ZeusGlobal *g, bool no_strict_aliasing) {
    SigHasher sh;
    sh_init(&sh);
    sh_str(&sh, "GL");
    sh_u64(&sh, no_strict_aliasing ? 1u : 0u);
    sh_str(&sh, g->name.ptr);
    sh_type(&sh, g->type, 0u);
    sh_u64(&sh, g->is_tls ? 1u : 0u);
    if (g->safec != NULL) {
        if (g->safec->has_guarded_by) {
            sh_str(&sh, "gb");
            sh_str(&sh, g->safec->guarded_by_name.ptr);
        }
        if (g->safec->has_pt_guarded_by) {
            sh_str(&sh, "pgb");
            sh_str(&sh, g->safec->pt_guarded_by_name.ptr);
        }
        if (g->safec->has_lock_rank) {
            sh_str(&sh, "lr");
            sh_u64(&sh, (uint64_t)g->safec->lock_rank);
        }
        if (g->safec->is_unsafe) {
            sh_str(&sh, "gu");
        }
        for (const ZeusSafeCExprItem *it = g->safec->acquired_before_locks; it != NULL; it = it->next) {
            sh_str(&sh, "ab");
            if (it->expr != NULL) { sh_expr(&sh, it->expr, 0u); }
            else if (it->name.ptr != NULL) { sh_str(&sh, it->name.ptr); }
        }
        for (const ZeusSafeCExprItem *it = g->safec->acquired_after_locks; it != NULL; it = it->next) {
            sh_str(&sh, "aa");
            if (it->expr != NULL) { sh_expr(&sh, it->expr, 0u); }
            else if (it->name.ptr != NULL) { sh_str(&sh, it->name.ptr); }
        }
    }
    return sh.h;
}

/* ---------- Reference Collector (only emit refs for actually-used externs) ---------- */

typedef struct RefSet {
    uint8_t *func_used;
    uint32_t func_cap;
    const ZeusGlobal **glob_used;
    uint32_t glob_cnt;
    uint32_t glob_cap;
} RefSet;

static void mark_glob_used(RefSet *rs, const ZeusGlobal *g) {
    if (g == NULL) { return; }
    for (uint32_t i = 0u; i < rs->glob_cnt; i++) {
        if (rs->glob_used[i] == g) { return; }
    }
    if (rs->glob_cnt < rs->glob_cap) {
        rs->glob_used[rs->glob_cnt++] = g;
    }
}

static void collect_expr_refs(RefSet *rs, const ZeusExpr *e);
static void collect_init_refs(RefSet *rs, const ZeusInit *init);
static void collect_stmt_refs(RefSet *rs, const ZeusStmt *s);

static void collect_expr_refs(RefSet *rs, const ZeusExpr *e) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_FUNC_REF:
            if (e->func_ref != NULL && e->func_ref->id < rs->func_cap) {
                rs->func_used[e->func_ref->id] = 1u;
            }
            break;
        case EXPR_GLOBAL:
            mark_glob_used(rs, e->global);
            break;
        case EXPR_UNARY:
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            collect_expr_refs(rs, e->unary.operand);
            break;
        case EXPR_BINARY:
            collect_expr_refs(rs, e->binary.lhs);
            collect_expr_refs(rs, e->binary.rhs);
            break;
        case EXPR_ASSIGN:
            collect_expr_refs(rs, e->assign.lhs);
            collect_expr_refs(rs, e->assign.rhs);
            break;
        case EXPR_TERNARY:
            collect_expr_refs(rs, e->ternary.cond);
            collect_expr_refs(rs, e->ternary.then_expr);
            collect_expr_refs(rs, e->ternary.else_expr);
            break;
        case EXPR_CAST:
            collect_expr_refs(rs, e->cast.operand);
            break;
        case EXPR_MEMBER:
            collect_expr_refs(rs, e->member.base);
            break;
        case EXPR_COMMA:
            collect_expr_refs(rs, e->comma.lhs);
            collect_expr_refs(rs, e->comma.rhs);
            break;
        case EXPR_CALL:
            collect_expr_refs(rs, e->call.callee);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                collect_expr_refs(rs, e->call.args[i]);
            }
            break;
        case EXPR_COMPOUND_LIT:
            collect_init_refs(rs, e->compound_lit.init);
            break;
        case EXPR_SAFEC_TAKE:
            collect_expr_refs(rs, e->safec_take.lval);
            break;
        case EXPR_SAFEC_INTRINSIC:
            collect_expr_refs(rs, e->safec_intr.arg0);
            collect_expr_refs(rs, e->safec_intr.arg1);
            collect_expr_refs(rs, e->safec_intr.arg2);
            break;
        default:
            break;
    }
}

static void collect_init_refs(RefSet *rs, const ZeusInit *init) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        collect_expr_refs(rs, init->expr);
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            collect_init_refs(rs, it->value);
        }
    }
}

static void collect_stmt_refs(RefSet *rs, const ZeusStmt *s) {
    if (s == NULL) { return; }
    switch (s->kind) {
        case STMT_BLOCK:
            for (const ZeusStmt *c = s->block.first; c != NULL; c = c->next) {
                collect_stmt_refs(rs, c);
            }
            break;
        case STMT_VAR_DECL:
            collect_init_refs(rs, s->var_decl.init);
            break;
        case STMT_EXPR:
            collect_expr_refs(rs, s->expr);
            break;
        case STMT_IF:
            collect_expr_refs(rs, s->if_stmt.cond);
            collect_stmt_refs(rs, s->if_stmt.then_stmt);
            collect_stmt_refs(rs, s->if_stmt.else_stmt);
            break;
        case STMT_WHILE:
        case STMT_DO_WHILE:
            collect_expr_refs(rs, s->loop.cond);
            collect_stmt_refs(rs, s->loop.body);
            break;
        case STMT_FOR:
            collect_stmt_refs(rs, s->for_stmt.init);
            collect_expr_refs(rs, s->for_stmt.cond);
            collect_expr_refs(rs, s->for_stmt.post);
            collect_stmt_refs(rs, s->for_stmt.body);
            break;
        case STMT_SWITCH:
            collect_expr_refs(rs, s->switch_stmt.cond);
            collect_stmt_refs(rs, s->switch_stmt.body);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            collect_stmt_refs(rs, s->case_stmt.body);
            break;
        case STMT_LABEL:
            collect_stmt_refs(rs, s->label_stmt.body);
            break;
        case STMT_RETURN:
            collect_expr_refs(rs, s->ret.value);
            break;
        default:
            break;
    }
}

/* ---------- IR Global Contract Symbol Emission ---------- */

static void append_ir_global(ZeusIrModule *mod, ZeusIrData *d) {
    d->next = NULL;
    if (mod->globals_tail == NULL) {
        mod->globals = d;
        mod->globals_tail = d;
    } else {
        mod->globals_tail->next = d;
        mod->globals_tail = d;
    }
    mod->global_count++;
}

static ZeusStr make_sig_sym_name(ZeusInterner *interner, const char *base_name, uint64_t hash) {
    char buf[256];
    (void)snprintf(buf, sizeof(buf), "__safec_sig_%s_%016" PRIx64,
                   base_name != NULL ? base_name : "anon", hash);
    return zeus_intern(interner, buf);
}

static void emit_contract_ref(ZeusIrModule *mod, const ZeusTarget *target, ZeusArena *arena,
                              ZeusInterner *interner, ZeusStr sig_sym, uint32_t ref_idx);

static void emit_contract_def(ZeusIrModule *mod, ZeusArena *arena, ZeusStr sig_sym, bool is_weak) {
    ZeusIrData *d = ZEUS_ARENA_NEW(arena, ZeusIrData);
    uint8_t *one = ZEUS_ARENA_NEW_ARRAY(arena, uint8_t, 1u);
    if (d == NULL || one == NULL) { return; }
    one[0] = 1u;
    d->name = sig_sym;
    d->bytes = one;
    d->len = 1u;
    d->align = 1u;
    d->is_static = false;
    d->is_defined = true;
    d->is_weak = is_weak;
    d->is_rodata = false;
    append_ir_global(mod, d);
}

typedef struct StructEmitHashSet {
    const ZeusType **keys;
    uint32_t cap;
    uint32_t count;
} StructEmitHashSet;

typedef struct StructEmitSet {
    StructEmitHashSet defs;
    StructEmitHashSet refs;
} StructEmitSet;

static bool struct_emit_set_insert(ZeusArena *arena, StructEmitHashSet *hs, const ZeusType *c) {
    if (hs->cap == 0u) {
        hs->cap = 128u;
        hs->keys = ZEUS_ARENA_NEW_ARRAY(arena, const ZeusType *, hs->cap);
    } else if (hs->count * 2u >= hs->cap) {
        uint32_t ncap = hs->cap * 2u;
        const ZeusType **nkeys = ZEUS_ARENA_NEW_ARRAY(arena, const ZeusType *, ncap);
        uint32_t nmask = ncap - 1u;
        for (uint32_t i = 0u; i < hs->cap; i++) {
            const ZeusType *k = hs->keys[i];
            if (k == NULL) { continue; }
            uint32_t h = (uint32_t)(((uintptr_t)k >> 3) * UINT32_C(2654435761)) & nmask;
            while (nkeys[h] != NULL) { h = (h + 1u) & nmask; }
            nkeys[h] = k;
        }
        hs->keys = nkeys;
        hs->cap = ncap;
    }
    uint32_t mask = hs->cap - 1u;
    uint32_t h = (uint32_t)(((uintptr_t)c >> 3) * UINT32_C(2654435761)) & mask;
    while (hs->keys[h] != NULL) {
        if (hs->keys[h] == c) { return false; }
        h = (h + 1u) & mask;
    }
    hs->keys[h] = c;
    hs->count++;
    return true;
}

static uint64_t hash_struct_contract(const ZeusType *c, bool no_strict_aliasing) {
    SigHasher sh;
    sh_init(&sh);
    sh_str(&sh, "ST");
    sh_u64(&sh, no_strict_aliasing ? 1u : 0u);
    sh_type(&sh, c, 0u);
    return sh.h;
}

static ZeusStr make_owner_type_sig_sym_name(ZeusInterner *interner, const char *kind_tag,
                                            const char *owner_name, const char *tag, uint64_t hash) {
    char buf[256];
    (void)snprintf(buf, sizeof(buf), "__safec_sig_type_%s_%s_%s_%016" PRIx64,
                   tag != NULL ? tag : "anon",
                   kind_tag, owner_name != NULL ? owner_name : "anon", hash);
    return zeus_intern(interner, buf);
}

/* Walk through pointers, arrays, vectors, functions, anonymous nested records, AND _Atomic
 * qualifiers ('_Atomic(struct S *)' / '_Atomic struct S'). Emit per-(owner, struct) contract
 * defs/refs for every complete named struct/union referenced in an exported signature so
 * two TUs with disagreeing complete definitions fail to link even if both export functions,
 * while opaque forward-declared handles stay compatible via '#TAG'. */
static void collect_complete_structs_from_type(ZeusIrModule *mod, const ZeusTarget *target,
                                               ZeusArena *arena, ZeusInterner *interner,
                                               const ZeusType *ty, bool is_def,
                                               bool no_strict_aliasing,
                                               const char *owner_kind, const char *owner_name,
                                               StructEmitHashSet *seen, uint32_t *ref_counter,
                                               uint32_t depth) {
    if (ty == NULL || depth > 16u) { return; }
    /* Unwrap pointers, arrays, vectors (and _Atomic qualifiers live on ZeusType itself) */
    if (ty->kind == TY_PTR || ty->kind == TY_ARRAY || ty->kind == TY_VECTOR) {
        collect_complete_structs_from_type(mod, target, arena, interner, ty->base,
                                           is_def, no_strict_aliasing, owner_kind, owner_name,
                                           seen, ref_counter, depth + 1u);
        return;
    }
    if (ty->kind == TY_FUNC) {
        collect_complete_structs_from_type(mod, target, arena, interner, ty->ret,
                                           is_def, no_strict_aliasing, owner_kind, owner_name,
                                           seen, ref_counter, depth + 1u);
        for (uint32_t i = 0u; i < ty->param_count; i++) {
            collect_complete_structs_from_type(mod, target, arena, interner, ty->param_types[i],
                                               is_def, no_strict_aliasing, owner_kind, owner_name,
                                               seen, ref_counter, depth + 1u);
        }
        return;
    }
    if (ty->kind == TY_STRUCT || ty->kind == TY_UNION) {
        const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
        if (c->fields == NULL) {
            return; /* Opaque forward declaration */
        }
        if (!struct_emit_set_insert(arena, seen, c)) { return; }

        if (c->tag.ptr != NULL && c->tag.ptr[0] != '\0') {
            uint64_t h = hash_struct_contract(c, no_strict_aliasing);
            ZeusStr sym = make_owner_type_sig_sym_name(interner, owner_kind, owner_name,
                                                       c->tag.ptr, h);
            if (is_def) {
                emit_contract_def(mod, arena, sym, true);
            } else {
                emit_contract_ref(mod, target, arena, interner, sym, (*ref_counter)++);
            }
        }
        /* Traverse nested field types (looking through _Atomic/ptr/array/anonymous struct fields) */
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            collect_complete_structs_from_type(mod, target, arena, interner, f->type,
                                               is_def, no_strict_aliasing, owner_kind, owner_name,
                                               seen, ref_counter, depth + 1u);
        }
    }
}

static void emit_contract_ref(ZeusIrModule *mod, const ZeusTarget *target, ZeusArena *arena,
                              ZeusInterner *interner, ZeusStr sig_sym, uint32_t ref_idx) {
    /* 1. Undefined external symbol declaration */
    ZeusIrData *ext = ZEUS_ARENA_NEW(arena, ZeusIrData);
    ext->name = sig_sym;
    ext->is_defined = false;
    ext->is_static = false;
    append_ir_global(mod, ext);

    /* 2. Static pointer-sized .data slot with ABS relocation referencing sig_sym */
    uint32_t psz = (target != NULL && target->ptr_size > 0u) ? (uint32_t)target->ptr_size : 8u;
    char rbuf[64];
    (void)snprintf(rbuf, sizeof(rbuf), "__safec_ref_%u", ref_idx);
    ZeusIrData *ref = ZEUS_ARENA_NEW(arena, ZeusIrData);
    ref->name = zeus_intern(interner, rbuf);
    ref->bytes = ZEUS_ARENA_NEW_ARRAY(arena, uint8_t, psz);
    ref->len = psz;
    ref->align = psz;
    ref->is_static = true;
    ref->is_defined = true;
    ref->is_rodata = false;

    ZeusIrDataReloc *rel = ZEUS_ARENA_NEW(arena, ZeusIrDataReloc);
    rel->offset = 0u;
    rel->sym = sig_sym;
    rel->addend = 0;
    rel->next = NULL;
    ref->relocs = rel;
    append_ir_global(mod, ref);
}

static bool is_user_contract_origin(uint8_t origin_flags) {
    return (origin_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY | ZEUS_FILE_TYPES |
                            ZEUS_FILE_BUILTIN_SAFEC)) == 0u;
}

void sc_contract_emit_ir(ZeusIrModule *mod, const ZeusProgram *prog, const ZeusTarget *target,
                         ZeusArena *arena, ZeusInterner *interner, uint32_t safec_flags) {
    if (mod == NULL || prog == NULL || arena == NULL || interner == NULL) { return; }
    if ((safec_flags & ZEUS_SAFEC_ENABLE) == 0u ||
        (safec_flags & ZEUS_SAFEC_NO_LINK_CHECK) != 0u) {
        return;
    }

    RefSet rs;
    memset(&rs, 0, sizeof(rs));
    rs.func_cap = prog->func_count + 1u;
    rs.func_used = ZEUS_ARENA_NEW_ARRAY(arena, uint8_t, rs.func_cap);
    uint32_t gcount = 0u;
    for (const ZeusGlobal *g = prog->globals; g != NULL; g = g->next) { gcount++; }
    rs.glob_cap = gcount + 1u;
    rs.glob_used = ZEUS_ARENA_NEW_ARRAY(arena, const ZeusGlobal *, rs.glob_cap);

    for (const ZeusFunc *fn = prog->funcs; fn != NULL; fn = fn->next) {
        if (fn->is_defined && fn->body != NULL) {
            collect_stmt_refs(&rs, fn->body);
        }
    }
    for (const ZeusGlobal *g = prog->globals; g != NULL; g = g->next) {
        if (g->init != NULL) {
            collect_init_refs(&rs, g->init);
        }
    }

    uint32_t ref_counter = 0u;
    bool no_sa = ((safec_flags & ZEUS_SAFEC_NO_STRICT_ALIASING) != 0u);

    /* Functions */
    for (const ZeusFunc *fn = prog->funcs; fn != NULL; fn = fn->next) {
        if (fn->is_static || fn->name.ptr == NULL) { continue; }
        if (strcmp(fn->name.ptr, "main") == 0) { continue; }
        if (strncmp(fn->name.ptr, "__", 2u) == 0) { continue; }
        if (!is_user_contract_origin(fn->origin_flags)) { continue; }

        if (fn->is_defined && fn->body != NULL) {
            uint64_t h = hash_func_contract(fn, no_sa);
            ZeusStr sym = make_sig_sym_name(interner, fn->name.ptr, h);
            emit_contract_def(mod, arena, sym, false);
            StructEmitHashSet seen;
            memset(&seen, 0, sizeof(seen));
            collect_complete_structs_from_type(mod, target, arena, interner, fn->type,
                                               true, no_sa, "ft", fn->name.ptr,
                                               &seen, &ref_counter, 0u);
        } else if (fn->id < rs.func_cap && rs.func_used[fn->id] != 0u) {
            uint64_t h = hash_func_contract(fn, no_sa);
            ZeusStr sym = make_sig_sym_name(interner, fn->name.ptr, h);
            emit_contract_ref(mod, target, arena, interner, sym, ref_counter++);
            StructEmitHashSet seen;
            memset(&seen, 0, sizeof(seen));
            collect_complete_structs_from_type(mod, target, arena, interner, fn->type,
                                               false, no_sa, "ft", fn->name.ptr,
                                               &seen, &ref_counter, 0u);
        }
    }

    /* Globals */
    for (const ZeusGlobal *g = prog->globals; g != NULL; g = g->next) {
        if (g->is_static || g->name.ptr == NULL) { continue; }
        if (strncmp(g->name.ptr, "__", 2u) == 0) { continue; }
        if (!is_user_contract_origin(g->origin_flags)) { continue; }

        if (!g->is_extern) {
            uint64_t h = hash_global_contract(g, no_sa);
            ZeusStr sym = make_sig_sym_name(interner, g->name.ptr, h);
            emit_contract_def(mod, arena, sym, false);
            StructEmitHashSet seen;
            memset(&seen, 0, sizeof(seen));
            collect_complete_structs_from_type(mod, target, arena, interner, g->type,
                                               true, no_sa, "gt", g->name.ptr,
                                               &seen, &ref_counter, 0u);
        } else {
            bool used = false;
            for (uint32_t i = 0u; i < rs.glob_cnt; i++) {
                if (rs.glob_used[i] == g) { used = true; break; }
            }
            if (used) {
                uint64_t h = hash_global_contract(g, no_sa);
                ZeusStr sym = make_sig_sym_name(interner, g->name.ptr, h);
                emit_contract_ref(mod, target, arena, interner, sym, ref_counter++);
                StructEmitHashSet seen;
                memset(&seen, 0, sizeof(seen));
                collect_complete_structs_from_type(mod, target, arena, interner, g->type,
                                                   false, no_sa, "gt", g->name.ptr,
                                                   &seen, &ref_counter, 0u);
            }
        }
    }
}
