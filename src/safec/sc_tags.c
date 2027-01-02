#include "safec/sc_internal.h"

#include <string.h>

#define SC_TAG_MAX_SLOTS 64u
#define SC_TAG_MAX_VALS  16u

typedef struct TagUnionInfo {
    const ZeusType *struct_ty;
    const ZeusField *tag_field;
    const ZeusField *union_field; /* NULL if union fields are flattened, else the union ZeusField */
    const ZeusType *union_ty;
    int64_t all_when_vals[64];
    uint32_t all_when_count;
} TagUnionInfo;

typedef struct TagSlotKey {
    uint32_t var_id;
    const ZeusField *union_field;
    const ZeusType *struct_ty;
    const ZeusField *tag_field;
    const ZeusType *union_ty;
    bool is_ptr_root;
    bool is_addr_taken;
    bool is_param;
} TagSlotKey;

typedef struct TagValState {
    bool is_top;
    uint32_t val_count;
    int64_t vals[SC_TAG_MAX_VALS];
    bool written;
} TagValState;

typedef struct TagBlockState {
    bool reachable;
    TagValState slots[SC_TAG_MAX_SLOTS];
} TagBlockState;

typedef struct TagCtx {
    ScContext *sc;
    const ScCfg *cfg;
    bool emit_diags;
    TagSlotKey keys[SC_TAG_MAX_SLOTS];
    uint32_t slot_count;
} TagCtx;

/* ---------- Tagged Union Structural Helpers ---------- */

static ZeusStr union_tagged_by_name(const ZeusType *uty) {
    ZeusStr empty = {NULL, 0u, 0u};
    if (uty == NULL || uty->kind != TY_UNION) { return empty; }
    if (uty->safec != NULL && uty->safec->tagged_by_field.ptr != NULL) {
        return uty->safec->tagged_by_field;
    }
    if (uty->canon != NULL && uty->canon->safec != NULL &&
        uty->canon->safec->tagged_by_field.ptr != NULL) {
        return uty->canon->safec->tagged_by_field;
    }
    return empty;
}

static const ZeusField *find_field_by_name(const ZeusType *st, ZeusStr name) {
    if (st == NULL || name.ptr == NULL) { return NULL; }
    const ZeusType *c = st->canon != NULL ? st->canon : st;
    for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
        if (f->name.ptr == name.ptr) { return f; }
    }
    return NULL;
}

static bool get_tagged_union_for_struct(const ZeusType *st, const ZeusField *uf,
                                        TagUnionInfo *out) {
    if (st == NULL || uf == NULL || uf->type == NULL) { return false; }
    const ZeusType *c = st->canon != NULL ? st->canon : st;
    if (c->kind != TY_STRUCT) { return false; }
    const ZeusType *ut = uf->type->canon != NULL ? uf->type->canon : uf->type;
    if (ut->kind != TY_UNION) { return false; }
    ZeusStr tag_name = union_tagged_by_name(uf->type);
    if (tag_name.ptr == NULL) { tag_name = union_tagged_by_name(ut); }
    if (tag_name.ptr == NULL) { return false; }
    const ZeusField *tf = find_field_by_name(c, tag_name);
    if (tf == NULL) { return false; }
    memset(out, 0, sizeof(*out));
    out->struct_ty = c;
    out->tag_field = tf;
    out->union_field = uf;
    out->union_ty = ut;
    for (const ZeusField *mf = ut->fields; mf != NULL; mf = mf->next) {
        if (mf->safec == NULL || !mf->safec->has_when) { continue; }
        for (const ZeusSafeCExprItem *it = mf->safec->when_vals; it != NULL; it = it->next) {
            if (it->has_const_val && out->all_when_count < 64u) {
                out->all_when_vals[out->all_when_count++] = it->const_val;
            }
        }
    }
    return true;
}

static bool field_allows_tag_val(const ZeusField *mf, int64_t val) {
    if (mf == NULL || mf->safec == NULL || !mf->safec->has_when) { return false; }
    for (const ZeusSafeCExprItem *it = mf->safec->when_vals; it != NULL; it = it->next) {
        if (it->has_const_val && it->const_val == val) { return true; }
    }
    return false;
}

static bool tag_val_has_payload(const ZeusType *union_ty, int64_t val) {
    if (union_ty == NULL) { return true; }
    const ZeusType *ut = union_ty->canon != NULL ? union_ty->canon : union_ty;
    if (ut->kind != TY_UNION) { return true; }
    for (const ZeusField *mf = ut->fields; mf != NULL; mf = mf->next) {
        if (field_allows_tag_val(mf, val)) { return true; }
    }
    return false;
}

static const ZeusField *find_tagged_union_by_tag_field(const ZeusType *st, const ZeusField *tf,
                                                      TagUnionInfo *out) {
    if (st == NULL || tf == NULL) { return NULL; }
    const ZeusType *c = st->canon != NULL ? st->canon : st;
    if (c->kind != TY_STRUCT) { return NULL; }
    for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
        if (f->type != NULL && f->type->kind == TY_UNION) {
            TagUnionInfo info;
            if (get_tagged_union_for_struct(c, f, &info) && info.tag_field == tf) {
                if (out != NULL) { *out = info; }
                return f;
            }
        }
    }
    return NULL;
}

/* ---------- Structural Validation of All Tagged Unions ---------- */

static void validate_tagged_union_struct(ScContext *sc, const ZeusType *st, ZeusSourceLoc loc) {
    if (st == NULL) { return; }
    const ZeusType *c = st->canon != NULL ? st->canon : st;
    if (c->kind != TY_STRUCT) { return; }
    if ((c->origin_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u) { return; }

    for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
        if (f->type == NULL || f->type->kind != TY_UNION) { continue; }
        const ZeusType *ut = f->type->canon != NULL ? f->type->canon : f->type;
        ZeusStr tag_name = union_tagged_by_name(f->type);
        if (tag_name.ptr == NULL) { tag_name = union_tagged_by_name(ut); }
        if (tag_name.ptr == NULL) { continue; }

        const ZeusField *tf = find_field_by_name(c, tag_name);
        if (tf == NULL) {
            (void)sc_errorf(sc, 41u, loc, false,
                            "ensure the tag field named in _Tagged_union() exists in the enclosing struct",
                            "_Tagged_union(%s) references missing field in struct '%s'",
                            tag_name.ptr, c->tag.ptr != NULL ? c->tag.ptr : "<anon>");
            continue;
        }
        if (tf->type == NULL || (!zeus_type_is_integer(tf->type) && tf->type->kind != TY_ENUM &&
                                 tf->type->kind != TY_BOOL)) {
            (void)sc_errorf(sc, 41u, loc, false,
                            "use an integer, enum, or _Bool type for the _Tagged_union() tag field",
                            "_Tagged_union(%s) tag field must have an integer or enum type",
                            tag_name.ptr);
            continue;
        }

        int64_t seen[64];
        uint32_t seen_cnt = 0u;
        for (const ZeusField *mf = ut->fields; mf != NULL; mf = mf->next) {
            if (mf->safec == NULL || !mf->safec->has_when || mf->safec->when_vals == NULL) {
                (void)sc_errorf(sc, 41u, loc, false,
                                "annotate every member of a _Tagged_union union with _When(TAG_VALUE)",
                                "tagged union member '%s' is missing _When(...) annotation",
                                mf->name.ptr != NULL ? mf->name.ptr : "<anon>");
                continue;
            }
            for (const ZeusSafeCExprItem *it = mf->safec->when_vals; it != NULL; it = it->next) {
                if (!it->has_const_val) {
                    (void)sc_errorf(sc, 41u, it->loc, false,
                                    "use integer or enum constant expressions in _When(...)",
                                    "_When(...) argument on member '%s' is not an integer constant",
                                    mf->name.ptr != NULL ? mf->name.ptr : "<anon>");
                    continue;
                }
                bool dup = false;
                for (uint32_t k = 0u; k < seen_cnt; k++) {
                    if (seen[k] == it->const_val) { dup = true; break; }
                }
                if (dup) {
                    (void)sc_errorf(sc, 41u, it->loc, false,
                                    "assign each tag value to at most one tagged union member",
                                    "duplicate _When(%lld) tag value in tagged union",
                                    (long long)it->const_val);
                } else if (seen_cnt < 64u) {
                    seen[seen_cnt++] = it->const_val;
                }
            }
        }
    }
}

/* ---------- Tag Value Set Lattice Operations ---------- */

static void tag_set_exact(TagValState *ts, int64_t val, bool written) {
    ts->is_top = false;
    ts->val_count = 1u;
    ts->vals[0] = val;
    ts->written = written;
}

static void tag_set_top(TagValState *ts, bool written) {
    ts->is_top = true;
    ts->val_count = 0u;
    ts->written = written;
}

static void tag_narrow_eq(TagValState *ts, int64_t val) {
    /* Narrowing NEVER forges written = true! */
    ts->is_top = false;
    ts->val_count = 1u;
    ts->vals[0] = val;
}

static void tag_narrow_ne(TagValState *ts, int64_t val) {
    if (ts->is_top) { return; }
    uint32_t out = 0u;
    for (uint32_t i = 0u; i < ts->val_count; i++) {
        if (ts->vals[i] != val) {
            ts->vals[out++] = ts->vals[i];
        }
    }
    ts->val_count = out;
}

static bool tag_state_join_slot(TagValState *dst, const TagValState *src) {
    bool changed = false;
    bool new_written = dst->written && src->written;
    if (new_written != dst->written) {
        dst->written = new_written;
        changed = true;
    }
    if (dst->is_top) { return changed; }
    if (src->is_top) {
        dst->is_top = true;
        dst->val_count = 0u;
        return true;
    }
    for (uint32_t i = 0u; i < src->val_count; i++) {
        int64_t v = src->vals[i];
        bool found = false;
        for (uint32_t j = 0u; j < dst->val_count; j++) {
            if (dst->vals[j] == v) { found = true; break; }
        }
        if (!found) {
            if (dst->val_count < SC_TAG_MAX_VALS) {
                dst->vals[dst->val_count++] = v;
            } else {
                dst->is_top = true;
                dst->val_count = 0u;
            }
            changed = true;
            if (dst->is_top) { break; }
        }
    }
    return changed;
}

static bool tag_block_join(TagBlockState *dst, const TagBlockState *src, uint32_t slot_count) {
    if (!src->reachable) { return false; }
    if (!dst->reachable) {
        *dst = *src;
        return true;
    }
    bool changed = false;
    for (uint32_t i = 0u; i < slot_count; i++) {
        if (tag_state_join_slot(&dst->slots[i], &src->slots[i])) {
            changed = true;
        }
    }
    return changed;
}

static bool tag_state_matches_member(const TagValState *ts, const ZeusField *mf) {
    if (ts->is_top || ts->val_count == 0u) { return false; }
    for (uint32_t i = 0u; i < ts->val_count; i++) {
        if (!field_allows_tag_val(mf, ts->vals[i])) { return false; }
    }
    return true;
}

/* ---------- Expression Matching for Tagged Union Accesses ---------- */

static const ZeusType *unwrap_struct_ty(const ZeusType *ty) {
    if (ty == NULL) { return NULL; }
    if (ty->kind == TY_PTR && ty->base != NULL) { ty = ty->base; }
    if (ty->canon != NULL) { ty = ty->canon; }
    return ty->kind == TY_STRUCT ? ty : NULL;
}

static bool extract_const_int(const ZeusExpr *e, int64_t *out) {
    if (e == NULL) { return false; }
    while (e->kind == EXPR_CAST && e->cast.operand != NULL &&
           (zeus_type_is_integer(e->type) || e->type->kind == TY_ENUM || e->type->kind == TY_BOOL)) {
        e = e->cast.operand;
    }
    if (e->kind == EXPR_INT_LIT) {
        *out = (int64_t)e->int_val;
        return true;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_NEG) {
        int64_t v = 0;
        if (extract_const_int(e->unary.operand, &v)) {
            *out = -v;
            return true;
        }
    }
    return false;
}

static int32_t find_slot(const TagCtx *tc, uint32_t var_id, const ZeusField *union_field) {
    for (uint32_t i = 0u; i < tc->slot_count; i++) {
        if (tc->keys[i].var_id == var_id && tc->keys[i].union_field == union_field) {
            return (int32_t)i;
        }
    }
    return -1;
}

/* Match `s.tag` or `s->tag`; returns slot index or -1 */
static int32_t match_tag_access(const TagCtx *tc, const ZeusExpr *e, TagUnionInfo *out_info) {
    if (e == NULL) { return -1; }
    while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e == NULL || e->kind != EXPR_MEMBER || e->member.field == NULL || e->member.base == NULL) {
        return -1;
    }
    const ZeusExpr *b = e->member.base;
    while (b->kind == EXPR_CAST && b->cast.is_implicit) { b = b->cast.operand; }
    if (b->kind != EXPR_VAR || b->var == NULL || b->var->static_global != NULL) { return -1; }
    const ZeusType *st = unwrap_struct_ty(b->type);
    TagUnionInfo info;
    const ZeusField *uf = find_tagged_union_by_tag_field(st, e->member.field, &info);
    if (uf == NULL) { return -1; }
    if (out_info != NULL) { *out_info = info; }
    return find_slot(tc, b->var->id, uf);
}

/* Match `s.u.member` or `s->u.member` (or anonymous union `s.member`); returns slot index or -1 */
static int32_t match_union_member_access(const TagCtx *tc, const ZeusExpr *e,
                                         const ZeusField **out_member) {
    if (e == NULL || e->kind != EXPR_MEMBER || e->member.field == NULL || e->member.base == NULL) {
        return -1;
    }
    const ZeusExpr *base = e->member.base;
    while (base->kind == EXPR_CAST && base->cast.is_implicit) { base = base->cast.operand; }
    /* Case 1: named union field `s.u.m` or `s->u.m` */
    if (base->kind == EXPR_MEMBER && base->member.field != NULL && base->member.base != NULL &&
        base->type != NULL && base->type->kind == TY_UNION) {
        const ZeusExpr *sb = base->member.base;
        while (sb->kind == EXPR_CAST && sb->cast.is_implicit) { sb = sb->cast.operand; }
        if (sb->kind == EXPR_VAR && sb->var != NULL && sb->var->static_global == NULL) {
            int32_t sl = find_slot(tc, sb->var->id, base->member.field);
            if (sl >= 0) {
                if (out_member != NULL) { *out_member = e->member.field; }
                return sl;
            }
        }
    }
    /* Case 2: anonymous union member flattened into `s.m` or `s->m` */
    if (base->kind == EXPR_VAR && base->var != NULL && base->var->static_global == NULL) {
        const ZeusType *st = unwrap_struct_ty(base->type);
        if (st != NULL) {
            for (uint32_t i = 0u; i < tc->slot_count; i++) {
                if (tc->keys[i].var_id == base->var->id && tc->keys[i].struct_ty == st &&
                    tc->keys[i].union_ty != NULL) {
                    for (const ZeusField *mf = tc->keys[i].union_ty->fields; mf != NULL;
                         mf = mf->next) {
                        if (mf == e->member.field ||
                            (mf->name.ptr != NULL && mf->name.ptr == e->member.field->name.ptr)) {
                            if (out_member != NULL) { *out_member = mf; }
                            return (int32_t)i;
                        }
                    }
                }
            }
        }
    }
    return -1;
}

/* ---------- CFG Transfer & Branch Narrowing ---------- */

static void tag_apply_cond(const TagCtx *tc, TagBlockState *st, const ZeusExpr *cond, bool is_true) {
    if (cond == NULL || !st->reachable) { return; }
    while (cond->kind == EXPR_CAST && cond->cast.is_implicit) { cond = cond->cast.operand; }
    if (cond->kind == EXPR_UNARY && cond->unary.op == UN_LOGNOT) {
        tag_apply_cond(tc, st, cond->unary.operand, !is_true);
        return;
    }
    if (cond->kind == EXPR_BINARY) {
        if (cond->binary.op == BIN_LOGAND && is_true) {
            tag_apply_cond(tc, st, cond->binary.lhs, true);
            tag_apply_cond(tc, st, cond->binary.rhs, true);
            return;
        }
        if (cond->binary.op == BIN_LOGOR && !is_true) {
            tag_apply_cond(tc, st, cond->binary.lhs, false);
            tag_apply_cond(tc, st, cond->binary.rhs, false);
            return;
        }
        if (cond->binary.op == BIN_EQ || cond->binary.op == BIN_NE) {
            bool eq = (cond->binary.op == BIN_EQ) ? is_true : !is_true;
            int64_t cv = 0;
            int32_t sl = match_tag_access(tc, cond->binary.lhs, NULL);
            if (sl >= 0 && extract_const_int(cond->binary.rhs, &cv)) {
                if (eq) { tag_narrow_eq(&st->slots[(uint32_t)sl], cv); }
                else    { tag_narrow_ne(&st->slots[(uint32_t)sl], cv); }
                return;
            }
            sl = match_tag_access(tc, cond->binary.rhs, NULL);
            if (sl >= 0 && extract_const_int(cond->binary.lhs, &cv)) {
                if (eq) { tag_narrow_eq(&st->slots[(uint32_t)sl], cv); }
                else    { tag_narrow_ne(&st->slots[(uint32_t)sl], cv); }
                return;
            }
        }
    }
}

static void tag_transfer_expr(const TagCtx *tc, TagBlockState *st, const ZeusExpr *e, bool is_write);

static void mark_addr_taken_init(TagCtx *tc, const ZeusInit *init);

static void mark_addr_taken_target(TagCtx *tc, const ZeusExpr *op) {
    while (op != NULL) {
        if (op->kind == EXPR_CAST) { op = op->cast.operand; continue; }
        if (op->kind == EXPR_COMMA) { op = op->comma.rhs; continue; }
        if (op->kind == EXPR_UNARY && op->unary.op == UN_DEREF &&
            op->unary.operand != NULL && op->unary.operand->kind == EXPR_UNARY &&
            op->unary.operand->unary.op == UN_ADDR) {
            op = op->unary.operand->unary.operand;
            continue;
        }
        break;
    }
    if (op != NULL && op->kind == EXPR_VAR && op->var != NULL) {
        for (uint32_t k = 0u; k < tc->slot_count; k++) {
            if (tc->keys[k].var_id == op->var->id) {
                tc->keys[k].is_addr_taken = true;
            }
        }
    }
}

static void mark_addr_taken_expr(TagCtx *tc, const ZeusExpr *e) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_UNARY:
            if (e->unary.op == UN_ADDR && e->unary.operand != NULL) {
                mark_addr_taken_target(tc, e->unary.operand);
            }
            mark_addr_taken_expr(tc, e->unary.operand);
            break;
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            mark_addr_taken_expr(tc, e->unary.operand);
            break;
        case EXPR_BINARY:
            mark_addr_taken_expr(tc, e->binary.lhs);
            mark_addr_taken_expr(tc, e->binary.rhs);
            break;
        case EXPR_ASSIGN:
            mark_addr_taken_expr(tc, e->assign.lhs);
            mark_addr_taken_expr(tc, e->assign.rhs);
            break;
        case EXPR_TERNARY:
            mark_addr_taken_expr(tc, e->ternary.cond);
            mark_addr_taken_expr(tc, e->ternary.then_expr);
            mark_addr_taken_expr(tc, e->ternary.else_expr);
            break;
        case EXPR_CAST:
            mark_addr_taken_expr(tc, e->cast.operand);
            break;
        case EXPR_COMMA:
            mark_addr_taken_expr(tc, e->comma.lhs);
            mark_addr_taken_expr(tc, e->comma.rhs);
            break;
        case EXPR_MEMBER:
            mark_addr_taken_expr(tc, e->member.base);
            break;
        case EXPR_CALL:
            mark_addr_taken_expr(tc, e->call.callee);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                mark_addr_taken_expr(tc, e->call.args[i]);
            }
            break;
        case EXPR_COMPOUND_LIT:
            mark_addr_taken_init(tc, e->compound_lit.init);
            break;
        case EXPR_SAFEC_TAKE:
            mark_addr_taken_expr(tc, e->safec_take.lval);
            break;
        case EXPR_SAFEC_INTRINSIC:
            mark_addr_taken_expr(tc, e->safec_intr.arg0);
            mark_addr_taken_expr(tc, e->safec_intr.arg1);
            mark_addr_taken_expr(tc, e->safec_intr.arg2);
            break;
        case EXPR_STMT_EXPR:
            mark_addr_taken_expr(tc, e->stmt_expr.result);
            break;
        default:
            break;
    }
}

static void mark_addr_taken_init(TagCtx *tc, const ZeusInit *init) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        mark_addr_taken_expr(tc, init->expr);
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            mark_addr_taken_init(tc, it->value);
        }
    }
}

static void invalidate_aliased_slots(const TagCtx *tc, TagBlockState *st, int32_t exclude_slot,
                                     const ZeusType *sty, const ZeusField *tag_field,
                                     bool force_unwritten) {
    if (sty == NULL) { return; }
    const ZeusType *c = sty->canon != NULL ? sty->canon : sty;
    for (uint32_t k = 0u; k < tc->slot_count; k++) {
        if ((int32_t)k == exclude_slot) { continue; }
        if (tc->keys[k].struct_ty != c) { continue; }
        if (tag_field != NULL && tc->keys[k].tag_field != tag_field) { continue; }
        if (tc->keys[k].is_ptr_root || tc->keys[k].is_addr_taken) {
            bool w = force_unwritten ? false : st->slots[k].written;
            tag_set_top(&st->slots[k], w);
        }
    }
}

static void analyze_struct_init_list_slot(const TagCtx *tc, const ZeusInit *init,
                                          const ZeusType *struct_ty, const ZeusField *tf,
                                          const ZeusField *uf, const ZeusType *union_ty,
                                          TagValState *out_state, bool emit_mismatch) {
    bool saw_tag = false;
    int64_t tag_val = 0;
    bool tag_is_const = false;
    bool saw_union_val = false;
    const ZeusField *init_member = NULL;
    ZeusSourceLoc union_loc = init->loc;

    uint32_t pos = 0u;
    for (const ZeusInitItem *it = init->items; it != NULL; it = it->next, pos++) {
        const ZeusField *f = it->field;
        if (f == NULL && struct_ty != NULL) {
            uint32_t idx = 0u;
            for (const ZeusField *sf = struct_ty->fields; sf != NULL; sf = sf->next, idx++) {
                if (idx == pos) { f = sf; break; }
            }
        }
        if (f == tf) {
            saw_tag = true;
            if (it->value != NULL && it->value->kind == INIT_EXPR) {
                tag_is_const = extract_const_int(it->value->expr, &tag_val);
            }
        } else if (f == uf && it->value != NULL) {
            saw_union_val = true;
            union_loc = it->value->loc;
            if (it->value->kind == INIT_LIST && it->value->items != NULL) {
                init_member = it->value->items->field;
                if (init_member == NULL && union_ty != NULL) {
                    init_member = union_ty->fields;
                }
            }
        } else if (f != NULL && union_ty != NULL && uf != NULL && uf->name.ptr == NULL) {
            /* Anonymous union member initialized directly by name */
            for (const ZeusField *mf = union_ty->fields; mf != NULL; mf = mf->next) {
                if (mf == f || (mf->name.ptr != NULL && mf->name.ptr == f->name.ptr)) {
                    saw_union_val = true;
                    init_member = mf;
                    union_loc = it->value != NULL ? it->value->loc : init->loc;
                    break;
                }
            }
        }
    }

    if (saw_tag && tag_is_const) {
        tag_set_exact(out_state, tag_val, !tag_val_has_payload(union_ty, tag_val));
    } else if (saw_tag) {
        tag_set_top(out_state, false);
    } else {
        tag_set_exact(out_state, 0, !tag_val_has_payload(union_ty, 0));
    }
    if (saw_union_val && init_member != NULL) {
        if (tag_state_matches_member(out_state, init_member)) {
            out_state->written = true;
        } else if (emit_mismatch && tc->emit_diags) {
            (void)sc_errorf(tc->sc, 40u, union_loc, false,
                            "initialize the tag field to a matching _When(...) constant for this member",
                            "tagged union member '%s' initialized with mismatching tag",
                            init_member->name.ptr != NULL ? init_member->name.ptr : "");
        }
    }
}

static bool eval_expr_tag_state(const TagCtx *tc, const TagBlockState *st, const ZeusExpr *e,
                                const TagSlotKey *dst_key, TagValState *out, uint32_t depth) {
    if (e == NULL || depth > 32u) { return false; }
    switch (e->kind) {
        case EXPR_CAST:
            return eval_expr_tag_state(tc, st, e->cast.operand, dst_key, out, depth + 1u);
        case EXPR_COMMA:
            return eval_expr_tag_state(tc, st, e->comma.rhs, dst_key, out, depth + 1u);
        case EXPR_SAFEC_TAKE:
            return eval_expr_tag_state(tc, st, e->safec_take.lval, dst_key, out, depth + 1u);
        case EXPR_UNARY:
            if (e->unary.op == UN_ADDR || e->unary.op == UN_DEREF) {
                return eval_expr_tag_state(tc, st, e->unary.operand, dst_key, out, depth + 1u);
            }
            return false;
        case EXPR_TERNARY: {
            TagValState ts, fs;
            bool ok_t = eval_expr_tag_state(tc, st, e->ternary.then_expr, dst_key, &ts, depth + 1u);
            bool ok_f = eval_expr_tag_state(tc, st, e->ternary.else_expr, dst_key, &fs, depth + 1u);
            if (!ok_t) { tag_set_top(&ts, true); }
            if (!ok_f) { tag_set_top(&fs, true); }
            if (!ok_t && !ok_f) { return false; }
            *out = ts;
            (void)tag_state_join_slot(out, &fs);
            return true;
        }
        case EXPR_VAR:
            if (e->var != NULL && dst_key != NULL) {
                int32_t src_sl = find_slot(tc, e->var->id, dst_key->union_field);
                if (src_sl >= 0) {
                    *out = st->slots[(uint32_t)src_sl];
                    return true;
                }
            }
            return false;
        case EXPR_COMPOUND_LIT:
            if (dst_key != NULL && e->compound_lit.init != NULL &&
                e->compound_lit.init->kind == INIT_LIST &&
                unwrap_struct_ty(e->type) == dst_key->struct_ty) {
                analyze_struct_init_list_slot(tc, e->compound_lit.init, dst_key->struct_ty,
                                              dst_key->tag_field, dst_key->union_field,
                                              dst_key->union_ty, out, false);
                return true;
            }
            return false;
        default:
            return false;
    }
}

static void check_expr_tagged_written(const TagCtx *tc, const TagBlockState *st, const ZeusExpr *e,
                                      ZeusSourceLoc loc, const char *ctx_msg, uint32_t depth) {
    if (e == NULL || !tc->emit_diags || depth > 32u) { return; }
    switch (e->kind) {
        case EXPR_CAST:
            check_expr_tagged_written(tc, st, e->cast.operand, loc, ctx_msg, depth + 1u);
            break;
        case EXPR_COMMA:
            check_expr_tagged_written(tc, st, e->comma.rhs, loc, ctx_msg, depth + 1u);
            break;
        case EXPR_SAFEC_TAKE:
            check_expr_tagged_written(tc, st, e->safec_take.lval, loc, ctx_msg, depth + 1u);
            break;
        case EXPR_UNARY:
            if (e->unary.op == UN_ADDR || e->unary.op == UN_DEREF) {
                check_expr_tagged_written(tc, st, e->unary.operand, loc, ctx_msg, depth + 1u);
            }
            break;
        case EXPR_TERNARY:
            check_expr_tagged_written(tc, st, e->ternary.then_expr, loc, ctx_msg, depth + 1u);
            check_expr_tagged_written(tc, st, e->ternary.else_expr, loc, ctx_msg, depth + 1u);
            break;
        case EXPR_VAR:
            if (e->var != NULL) {
                for (uint32_t k = 0u; k < tc->slot_count; k++) {
                    if (tc->keys[k].var_id == e->var->id && !st->slots[k].written) {
                        (void)sc_errorf(tc->sc, 40u, loc, false,
                                        "write the active union member after setting the tag before passing, returning, or storing the tagged struct",
                                        "%s tagged struct '%s' with unwritten active union member",
                                        ctx_msg, e->var->name.ptr != NULL ? e->var->name.ptr : "");
                        return;
                    }
                }
            }
            break;
        case EXPR_COMPOUND_LIT: {
            const ZeusType *st_ty = unwrap_struct_ty(e->type);
            if (st_ty != NULL && e->compound_lit.init != NULL &&
                e->compound_lit.init->kind == INIT_LIST) {
                for (const ZeusField *f = st_ty->fields; f != NULL; f = f->next) {
                    TagUnionInfo info;
                    if (f->type != NULL && f->type->kind == TY_UNION &&
                        get_tagged_union_for_struct(st_ty, f, &info)) {
                        TagValState tmp;
                        memset(&tmp, 0, sizeof(tmp));
                        analyze_struct_init_list_slot(tc, e->compound_lit.init, info.struct_ty,
                                                      info.tag_field, info.union_field,
                                                      info.union_ty, &tmp, false);
                        if (!tmp.written) {
                            (void)sc_errorf(tc->sc, 40u, loc, false,
                                            "initialize both the tag and its matching _When(...) union member in the compound literal",
                                            "%s tagged struct compound literal with unwritten active union member",
                                            ctx_msg);
                            return;
                        }
                    }
                }
            }
            break;
        }
        default:
            break;
    }
}

static void tag_walk_init_exprs(const TagCtx *tc, TagBlockState *st, const ZeusInit *init) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        tag_transfer_expr(tc, st, init->expr, false);
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            tag_walk_init_exprs(tc, st, it->value);
        }
    }
}

static void tag_transfer_init(const TagCtx *tc, TagBlockState *st, const ZeusVar *var,
                              const ZeusInit *init) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        tag_transfer_expr(tc, st, init->expr, false);
        /* Struct or pointer copy inherits exact tag & written state (including comma/deref/ternary) */
        if (var != NULL) {
            for (uint32_t i = 0u; i < tc->slot_count; i++) {
                if (tc->keys[i].var_id == var->id) {
                    TagValState rhs_val;
                    if (eval_expr_tag_state(tc, st, init->expr, &tc->keys[i], &rhs_val, 0u)) {
                        st->slots[i] = rhs_val;
                    } else {
                        tag_set_top(&st->slots[i], true);
                    }
                }
            }
        }
        return;
    }
    if (init->kind == INIT_LIST && var != NULL) {
        tag_walk_init_exprs(tc, st, init);
        /* Designated / positional struct initializer: track tag & union field init */
        for (uint32_t i = 0u; i < tc->slot_count; i++) {
            if (tc->keys[i].var_id != var->id) { continue; }
            analyze_struct_init_list_slot(tc, init, tc->keys[i].struct_ty,
                                          tc->keys[i].tag_field, tc->keys[i].union_field,
                                          tc->keys[i].union_ty, &st->slots[i], true);
        }
    } else if (init->kind == INIT_LIST) {
        tag_walk_init_exprs(tc, st, init);
    }
}

/* Detect ANY tagged-union member access even when base is not a tracked local var
 * (e.g. arr[i].u.f, outer.inner.u.f, get_ptr()->u.f, global.u.f) */
static bool is_any_tagged_union_member(const ZeusExpr *e) {
    if (e == NULL || e->kind != EXPR_MEMBER || e->member.field == NULL || e->member.base == NULL) {
        return false;
    }
    const ZeusExpr *base = e->member.base;
    while (base->kind == EXPR_CAST && base->cast.is_implicit) { base = base->cast.operand; }
    if (base->type != NULL && base->type->kind == TY_UNION &&
        union_tagged_by_name(base->type).ptr != NULL) {
        return true;
    }
    const ZeusType *st = unwrap_struct_ty(base->type);
    if (st != NULL) {
        for (const ZeusField *f = st->fields; f != NULL; f = f->next) {
            TagUnionInfo info;
            if (f->type != NULL && f->type->kind == TY_UNION &&
                get_tagged_union_for_struct(st, f, &info)) {
                for (const ZeusField *mf = info.union_ty->fields; mf != NULL; mf = mf->next) {
                    if (mf == e->member.field ||
                        (mf->name.ptr != NULL && mf->name.ptr == e->member.field->name.ptr)) {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

static bool is_any_tagged_union_tag_field(const ZeusExpr *e) {
    if (e == NULL || e->kind != EXPR_MEMBER || e->member.field == NULL || e->member.base == NULL) {
        return false;
    }
    const ZeusType *st = unwrap_struct_ty(e->member.base->type);
    return find_tagged_union_by_tag_field(st, e->member.field, NULL) != NULL;
}

static void tag_transfer_expr(const TagCtx *tc, TagBlockState *st, const ZeusExpr *e, bool is_write) {
    if (e == NULL || !st->reachable) { return; }

    switch (e->kind) {
        case EXPR_INT_LIT:
        case EXPR_FLOAT_LIT:
        case EXPR_STR_LIT:
        case EXPR_VAR:
        case EXPR_GLOBAL:
        case EXPR_FUNC_REF:
        case EXPR_LABEL_ADDR:
            break;

        case EXPR_MEMBER: {
            const ZeusField *um = NULL;
            int32_t sl = match_union_member_access(tc, e, &um);
            if (sl >= 0 && um != NULL) {
                TagValState *ts = &st->slots[(uint32_t)sl];
                if (is_write) {
                    if (!tag_state_matches_member(ts, um)) {
                        if (tc->emit_diags) {
                            (void)sc_errorf(tc->sc, 40u, e->loc, false,
                                            "set the tag field to a matching _When(...) constant before writing this member",
                                            "cannot write tagged union member '%s' without matching tag",
                                            um->name.ptr != NULL ? um->name.ptr : "");
                        }
                    } else {
                        ts->written = true;
                    }
                } else {
                    if (!tag_state_matches_member(ts, um)) {
                        if (tc->emit_diags) {
                            (void)sc_errorf(tc->sc, 40u, e->loc, false,
                                            "guard reads with 'if (s.tag == ...)' or 'switch (s.tag)'",
                                            "cannot read tagged union member '%s' without proving active tag",
                                            um->name.ptr != NULL ? um->name.ptr : "");
                        }
                    } else if (!ts->written) {
                        if (tc->emit_diags) {
                            (void)sc_errorf(tc->sc, 40u, e->loc, false,
                                            "write the active union member after setting the tag before reading it",
                                            "cannot read tagged union member '%s' before writing it after tag change",
                                            um->name.ptr != NULL ? um->name.ptr : "");
                        }
                    }
                }
                break;
            }
            if (tc->emit_diags && is_any_tagged_union_member(e)) {
                (void)sc_errorf(tc->sc, 40u, e->loc, false,
                                "copy the tagged struct into a local variable and guard access with switch/if on its tag",
                                "cannot access tagged union member '%s' through untracked expression without proving active tag",
                                e->member.field != NULL && e->member.field->name.ptr != NULL
                                    ? e->member.field->name.ptr : "");
            }
            /* Sub-field access (e.g. e.u.pair.lhs = x) requires the enclosing union member
             * to ALREADY be active and written; it must NOT mark the whole union member written! */
            tag_transfer_expr(tc, st, e->member.base, false);
            break;
        }

        case EXPR_UNARY:
            if (e->unary.op == UN_ADDR && e->unary.operand != NULL) {
                const ZeusExpr *op = e->unary.operand;
                bool is_forbidden_addr = false;
                if (match_tag_access(tc, op, NULL) >= 0 || is_any_tagged_union_tag_field(op)) {
                    is_forbidden_addr = true;
                    if (tc->emit_diags) {
                        (void)sc_error(tc->sc, 41u, e->loc, false,
                                       "cannot take address of a _Tagged_union tag field",
                                       "assign or inspect the tag field directly on the struct");
                    }
                } else if (match_union_member_access(tc, op, NULL) >= 0 ||
                           is_any_tagged_union_member(op)) {
                    is_forbidden_addr = true;
                    if (tc->emit_diags) {
                        (void)sc_error(tc->sc, 41u, e->loc, false,
                                       "cannot take address of a tagged union member",
                                       "access the tagged union member directly under a tag guard");
                    }
                } else if (op->kind == EXPR_MEMBER && op->type != NULL &&
                           op->type->kind == TY_UNION && sc_type_is_tagged_union(op->type)) {
                    is_forbidden_addr = true;
                    if (tc->emit_diags) {
                        (void)sc_error(tc->sc, 41u, e->loc, false,
                                       "cannot take address of a _Tagged_union union field",
                                       "pass a pointer to the enclosing tagged struct instead");
                    }
                }
                if (!is_forbidden_addr && op->kind != EXPR_VAR) {
                    tag_transfer_expr(tc, st, op, false);
                }
                break;
            }
            tag_transfer_expr(tc, st, e->unary.operand, false);
            break;

        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            tag_transfer_expr(tc, st, e->unary.operand, false);
            break;

        case EXPR_ASSIGN: {
            tag_transfer_expr(tc, st, e->assign.rhs, false);
            const ZeusExpr *lhs = e->assign.lhs;

            /* 1. Writing `s.tag = V` or `p->tag = V` resets written = false (unless V is a
             * payload-less unit variant with zero matching _When(...) fields) & invalidates aliases! */
            int32_t tag_sl = match_tag_access(tc, lhs, NULL);
            if (tag_sl >= 0) {
                int64_t cv = 0;
                bool is_unit_variant = false;
                if (!e->assign.is_compound && extract_const_int(e->assign.rhs, &cv)) {
                    is_unit_variant = !tag_val_has_payload(tc->keys[(uint32_t)tag_sl].union_ty, cv);
                    tag_set_exact(&st->slots[(uint32_t)tag_sl], cv, is_unit_variant);
                } else {
                    tag_set_top(&st->slots[(uint32_t)tag_sl], false);
                }
                if (tc->keys[(uint32_t)tag_sl].is_ptr_root ||
                    tc->keys[(uint32_t)tag_sl].is_addr_taken) {
                    invalidate_aliased_slots(tc, st, tag_sl,
                                             tc->keys[(uint32_t)tag_sl].struct_ty,
                                             tc->keys[(uint32_t)tag_sl].tag_field,
                                             !is_unit_variant);
                }
                break;
            }

            /* 1b. Writing tag through an untracked expression (e.g. arr[i].tag = 2, (*pp)->tag = 2) */
            if (is_any_tagged_union_tag_field(lhs)) {
                const ZeusType *sty = unwrap_struct_ty(lhs->member.base->type);
                invalidate_aliased_slots(tc, st, -1, sty, lhs->member.field, true);
                tag_transfer_expr(tc, st, lhs->member.base, false);
                break;
            }

            /* 2. Writing `s.u.member = rhs` */
            const ZeusField *um = NULL;
            int32_t um_sl = match_union_member_access(tc, lhs, &um);
            if (um_sl >= 0 && um != NULL) {
                if (e->assign.is_compound) {
                    /* Compound assignment also reads! */
                    tag_transfer_expr(tc, st, lhs, false);
                }
                tag_transfer_expr(tc, st, lhs, true);
                break;
            }

            /* 3a. Whole tagged struct or pointer-to-tagged-struct assignment `s1 = rhs` / `p = rhs` */
            if (lhs->kind == EXPR_VAR && lhs->var != NULL && lhs->var->static_global == NULL) {
                bool updated_any = false;
                for (uint32_t i = 0u; i < tc->slot_count; i++) {
                    if (tc->keys[i].var_id == lhs->var->id) {
                        updated_any = true;
                        TagValState rhs_val;
                        if (eval_expr_tag_state(tc, st, e->assign.rhs, &tc->keys[i], &rhs_val, 0u)) {
                            st->slots[i] = rhs_val;
                        } else {
                            tag_set_top(&st->slots[i], true);
                        }
                        if (!tc->keys[i].is_ptr_root && tc->keys[i].is_addr_taken) {
                            invalidate_aliased_slots(tc, st, (int32_t)i,
                                                     tc->keys[i].struct_ty,
                                                     tc->keys[i].tag_field,
                                                     !st->slots[i].written);
                        }
                    }
                }
                if (updated_any) { break; }
            }

            /* 3b. Whole tagged struct write through dereference `*p = rhs` */
            if (lhs->kind == EXPR_UNARY && lhs->unary.op == UN_DEREF &&
                unwrap_struct_ty(lhs->type) != NULL) {
                const ZeusType *sty = unwrap_struct_ty(lhs->type);
                check_expr_tagged_written(tc, st, e->assign.rhs, e->loc, "cannot copy", 0u);
                const ZeusExpr *ptr_e = lhs->unary.operand;
                while (ptr_e != NULL && ptr_e->kind == EXPR_CAST && ptr_e->cast.is_implicit) {
                    ptr_e = ptr_e->cast.operand;
                }
                int32_t updated_sl = -1;
                if (ptr_e != NULL && ptr_e->kind == EXPR_VAR && ptr_e->var != NULL) {
                    for (uint32_t i = 0u; i < tc->slot_count; i++) {
                        if (tc->keys[i].var_id == ptr_e->var->id &&
                            tc->keys[i].struct_ty == sty) {
                            TagValState rhs_val;
                            if (eval_expr_tag_state(tc, st, e->assign.rhs, &tc->keys[i], &rhs_val, 0u)) {
                                st->slots[i] = rhs_val;
                            } else {
                                tag_set_top(&st->slots[i], true);
                            }
                            updated_sl = (int32_t)i;
                        }
                    }
                }
                invalidate_aliased_slots(tc, st, updated_sl, sty, NULL, false);
                tag_transfer_expr(tc, st, lhs->unary.operand, false);
                break;
            }

            /* 3c. Storing a tagged struct or pointer to one into an untracked location (array/field/global) */
            check_expr_tagged_written(tc, st, e->assign.rhs, e->loc, "cannot store", 0u);
            tag_transfer_expr(tc, st, lhs, true);
            break;
        }

        case EXPR_BINARY:
            if (e->binary.op == BIN_LOGAND || e->binary.op == BIN_LOGOR) {
                tag_transfer_expr(tc, st, e->binary.lhs, false);
                TagBlockState short_st = *st;
                TagBlockState rhs_st = *st;
                tag_apply_cond(tc, &short_st, e->binary.lhs, e->binary.op == BIN_LOGOR);
                tag_apply_cond(tc, &rhs_st, e->binary.lhs, e->binary.op == BIN_LOGAND);
                tag_transfer_expr(tc, &rhs_st, e->binary.rhs, false);
                *st = short_st;
                (void)tag_block_join(st, &rhs_st, tc->slot_count);
                break;
            }
            tag_transfer_expr(tc, st, e->binary.lhs, false);
            tag_transfer_expr(tc, st, e->binary.rhs, false);
            break;

        case EXPR_TERNARY: {
            tag_transfer_expr(tc, st, e->ternary.cond, false);
            TagBlockState ts = *st;
            TagBlockState fs = *st;
            tag_apply_cond(tc, &ts, e->ternary.cond, true);
            tag_apply_cond(tc, &fs, e->ternary.cond, false);
            tag_transfer_expr(tc, &ts, e->ternary.then_expr, false);
            tag_transfer_expr(tc, &fs, e->ternary.else_expr, false);
            *st = ts;
            (void)tag_block_join(st, &fs, tc->slot_count);
            break;
        }

        case EXPR_CAST:
            tag_transfer_expr(tc, st, e->cast.operand, false);
            break;

        case EXPR_COMMA:
            tag_transfer_expr(tc, st, e->comma.lhs, false);
            tag_transfer_expr(tc, st, e->comma.rhs, false);
            break;

        case EXPR_COMPOUND_LIT:
            tag_walk_init_exprs(tc, st, e->compound_lit.init);
            break;

        case EXPR_STMT_EXPR:
            tag_transfer_expr(tc, st, e->stmt_expr.result, false);
            break;

        case EXPR_SAFEC_TAKE:
            tag_transfer_expr(tc, st, e->safec_take.lval, false);
            break;

        case EXPR_SAFEC_INTRINSIC:
            tag_transfer_expr(tc, st, e->safec_intr.arg0, false);
            tag_transfer_expr(tc, st, e->safec_intr.arg1, false);
            tag_transfer_expr(tc, st, e->safec_intr.arg2, false);
            break;

        case EXPR_CALL: {
            tag_transfer_expr(tc, st, e->call.callee, false);
            const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                    ? e->call.callee->func_ref : NULL;
            const ScFuncSummary *csum = sc_get_func_summary(tc->sc, cf);
            bool is_pure_call = (cf != NULL &&
                                 ((csum != NULL && csum->reads_only) ||
                                  (csum == NULL && cf->safec != NULL && (cf->safec->is_pure || cf->safec->is_const_fn)) ||
                                  (cf->name.ptr != NULL && sc_libc_is_pure(cf->name.ptr))));
            bool is_free_call = (cf != NULL && cf->name.ptr != NULL &&
                                 strcmp(cf->name.ptr, "free") == 0);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                const ZeusExpr *ae = e->call.args[i];
                tag_transfer_expr(tc, st, ae, false);
                if (!is_free_call) {
                    check_expr_tagged_written(tc, st, ae, ae->loc, "cannot pass", 0u);
                }
                /* Passing mutable pointer `&s` or `p` to a call resets tag knowledge
                 * without forging written = true (skipped when intra-TU summary proves read-only). */
                if (csum != NULL && !sc_summary_param_mutated(csum, i) && csum->reads_only) {
                    continue;
                }
                const ZeusExpr *b = ae;
                while (b != NULL && b->kind == EXPR_CAST && b->cast.is_implicit) {
                    b = b->cast.operand;
                }
                if (b != NULL && b->kind == EXPR_UNARY && b->unary.op == UN_ADDR) {
                    b = b->unary.operand;
                }
                if (b != NULL && b->kind == EXPR_VAR && b->var != NULL) {
                    bool is_const_ptr = (ae->type != NULL && ae->type->kind == TY_PTR &&
                                         ae->type->base != NULL && ae->type->base->is_const);
                    if (!is_const_ptr) {
                        for (uint32_t k = 0u; k < tc->slot_count; k++) {
                            if (tc->keys[k].var_id == b->var->id) {
                                tag_set_top(&st->slots[k], st->slots[k].written);
                            }
                        }
                    }
                }
            }
            /* Any non-pure call can mutate heap/aliased tagged structs reached through pointers,
             * preserving written (never forging written = true). */
            if (!is_pure_call) {
                for (uint32_t k = 0u; k < tc->slot_count; k++) {
                    if (tc->keys[k].is_ptr_root || tc->keys[k].is_addr_taken) {
                        tag_set_top(&st->slots[k], st->slots[k].written);
                    }
                }
            }
            break;
        }

        default:
            break;
    }
}

static void check_switch_exhaustiveness(const TagCtx *tc, const ScBlock *blk,
                                        const ZeusExpr *sw_expr, const ZeusStmt *sw_stmt,
                                        ZeusSourceLoc loc) {
    TagUnionInfo info;
    if (match_tag_access(tc, sw_expr, &info) < 0) { return; }
    if (sw_stmt != NULL && sw_stmt->kind == STMT_SWITCH && sw_stmt->switch_stmt.has_default) {
        return;
    }
    /* P2-2: Exhaustive enum-variant switch checking ([SC0190]) on _Tagged_union / _Tagged_by */
    const ZeusType *tty = info.tag_field != NULL ? info.tag_field->type : NULL;
    if (tty != NULL && tty->canon != NULL) { tty = tty->canon; }
    if (tty != NULL && tty->kind == TY_ENUM && tty->enum_consts != NULL) {
        for (const ZeusEnumConst *ec = tty->enum_consts; ec != NULL; ec = ec->next) {
            bool covered = false;
            for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
                if (blk->succs[ei].kind == SC_EDGE_CASE && blk->succs[ei].case_val == ec->value) {
                    covered = true;
                    break;
                }
            }
            if (!covered) {
                (void)sc_errorf(tc->sc, 190u, loc, false,
                                "handle every variant of the _Tagged_union enum tag in switch or add a default: branch",
                                "non-exhaustive switch on _Tagged_union tag '%s' (missing variant '%s' = %lld)",
                                info.tag_field->name.ptr != NULL ? info.tag_field->name.ptr : "",
                                ec->name.ptr != NULL ? ec->name.ptr : "",
                                (long long)ec->value);
                return;
            }
        }
    }
    for (uint32_t k = 0u; k < info.all_when_count; k++) {
        int64_t want = info.all_when_vals[k];
        bool covered = false;
        for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
            if (blk->succs[ei].kind == SC_EDGE_CASE && blk->succs[ei].case_val == want) {
                covered = true;
                break;
            }
        }
        if (!covered) {
            (void)sc_errorf(tc->sc, 41u, loc, false,
                            "handle every _When(...) tag case in switch or add a default: branch",
                            "non-exhaustive switch on tagged union tag '%s' (missing case %lld)",
                            info.tag_field->name.ptr != NULL ? info.tag_field->name.ptr : "",
                            (long long)want);
            return;
        }
    }
}

static void analyze_func_tags(ScContext *sc, const ScCfg *cfg) {
    if (cfg == NULL || cfg->block_count == 0u) { return; }
    const ZeusFunc *fn = cfg->func;

    TagCtx tc;
    memset(&tc, 0, sizeof(tc));
    tc.sc = sc;
    tc.cfg = cfg;

    /* Validate & register slots for every param/local of tagged-union struct type (or ptr to it) */
    bool saved_u = sc->in_unsafe;
    uint32_t saved_uid = sc->active_unsafe_id;
    if (fn->safec != NULL && fn->safec->is_unsafe) {
        sc->in_unsafe = true;
        sc->active_unsafe_id = fn->safec->unsafe_region_id;
    }
    for (uint32_t i = 0u; i < cfg->var_count; i++) {
        const ZeusVar *v = cfg->vars[i];
        if (v == NULL || v->static_global != NULL || v->type == NULL) { continue; }
        const ZeusType *st = unwrap_struct_ty(v->type);
        if (st == NULL) { continue; }
        validate_tagged_union_struct(sc, st, v->loc);
        for (const ZeusField *f = st->fields; f != NULL; f = f->next) {
            TagUnionInfo info;
            if (f->type != NULL && f->type->kind == TY_UNION &&
                get_tagged_union_for_struct(st, f, &info) &&
                tc.slot_count < SC_TAG_MAX_SLOTS) {
                uint32_t idx = tc.slot_count++;
                tc.keys[idx].var_id = v->id;
                tc.keys[idx].union_field = f;
                tc.keys[idx].struct_ty = info.struct_ty;
                tc.keys[idx].tag_field = info.tag_field;
                tc.keys[idx].union_ty = info.union_ty;
                tc.keys[idx].is_ptr_root = (v->type->kind == TY_PTR);
                tc.keys[idx].is_addr_taken = false;
                tc.keys[idx].is_param = v->is_param;
            }
        }
    }
    sc->in_unsafe = saved_u;
    sc->active_unsafe_id = saved_uid;

    /* Pre-scan CFG ops to record which local tagged-union variables have their address taken */
    if (tc.slot_count > 0u) {
        for (uint32_t b = 0u; b < cfg->block_count; b++) {
            const ScBlock *blk = &cfg->blocks[b];
            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                const ScOp *op = &blk->ops[oi];
                if (op->expr != NULL) { mark_addr_taken_expr(&tc, op->expr); }
                if (op->init != NULL) { mark_addr_taken_init(&tc, op->init); }
            }
        }
    }

    /* Even when tc.slot_count == 0 (e.g. tagged union inside an array or outer struct),
     * still walk the CFG once with emit_diags=true to reject untracked member accesses & &s.u.f! */
    uint32_t nb = cfg->block_count;
    TagBlockState *in_st = ZEUS_ARENA_NEW_ARRAY(sc->arena, TagBlockState, nb);
    in_st[cfg->entry_bb].reachable = true;
    for (uint32_t i = 0u; i < tc.slot_count; i++) {
        /* Params start with unknown tag, written = true (caller invariant);
         * non-param locals start with written = false until initialized. */
        tag_set_top(&in_st[cfg->entry_bb].slots[i], tc.keys[i].is_param);
    }

    bool changed = (tc.slot_count > 0u);
    if (tc.slot_count == 0u) {
        for (uint32_t b = 0u; b < nb; b++) {
            in_st[b].reachable = cfg->blocks[b].reachable;
        }
    }
    for (uint32_t iter = 0u; iter < 32u && changed; iter++) {
        changed = false;
        for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
            uint32_t b = cfg->rpo_order[ri];
            if (!in_st[b].reachable) { continue; }
            TagBlockState cur = in_st[b];
            const ScBlock *blk = &cfg->blocks[b];
            const ZeusExpr *br_cond = NULL;
            const ZeusExpr *sw_expr = NULL;

            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                const ScOp *op = &blk->ops[oi];
                if (op->kind == SC_OP_DECL && op->var != NULL) {
                    if (op->init != NULL) {
                        tag_transfer_init(&tc, &cur, op->var, op->init);
                    } else {
                        for (uint32_t k = 0u; k < tc.slot_count; k++) {
                            if (tc.keys[k].var_id == op->var->id) {
                                tag_set_exact(&cur.slots[k], 0, false);
                            }
                        }
                    }
                } else if (op->kind == SC_OP_EVAL && op->expr != NULL) {
                    tag_transfer_expr(&tc, &cur, op->expr, false);
                } else if (op->kind == SC_OP_BRANCH && op->expr != NULL) {
                    tag_transfer_expr(&tc, &cur, op->expr, false);
                    br_cond = op->expr;
                } else if (op->kind == SC_OP_SWITCH && op->expr != NULL) {
                    tag_transfer_expr(&tc, &cur, op->expr, false);
                    sw_expr = op->expr;
                } else if (op->kind == SC_OP_RETURN && op->expr != NULL) {
                    tag_transfer_expr(&tc, &cur, op->expr, false);
                }
            }

            int32_t sw_sl = (sw_expr != NULL) ? match_tag_access(&tc, sw_expr, NULL) : -1;
            for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
                const ScEdge *ed = &blk->succs[ei];
                TagBlockState edge = cur;
                if (br_cond != NULL && (ed->kind == SC_EDGE_TRUE || ed->kind == SC_EDGE_FALSE)) {
                    tag_apply_cond(&tc, &edge, br_cond, ed->kind == SC_EDGE_TRUE);
                } else if (sw_sl >= 0) {
                    if (ed->kind == SC_EDGE_CASE) {
                        tag_narrow_eq(&edge.slots[(uint32_t)sw_sl], ed->case_val);
                    } else if (ed->kind == SC_EDGE_DEFAULT) {
                        for (uint32_t ej = 0u; ej < blk->succ_count; ej++) {
                            if (blk->succs[ej].kind == SC_EDGE_CASE) {
                                tag_narrow_ne(&edge.slots[(uint32_t)sw_sl], blk->succs[ej].case_val);
                            }
                        }
                    }
                }
                if (tag_block_join(&in_st[ed->target], &edge, tc.slot_count)) {
                    changed = true;
                }
            }
        }
    }

    /* Final pass: emit diagnostics */
    tc.emit_diags = true;
    for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
        uint32_t b = cfg->rpo_order[ri];
        if (!in_st[b].reachable) { continue; }
        TagBlockState cur = in_st[b];
        const ScBlock *blk = &cfg->blocks[b];

        for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
            const ScOp *op = &blk->ops[oi];
            bool su = sc->in_unsafe;
            uint32_t suid = sc->active_unsafe_id;
            sc->in_unsafe = op->in_unsafe;
            sc->active_unsafe_id = op->unsafe_id;

            if (op->kind == SC_OP_DECL && op->var != NULL) {
                if (op->init != NULL) {
                    tag_transfer_init(&tc, &cur, op->var, op->init);
                } else {
                    for (uint32_t k = 0u; k < tc.slot_count; k++) {
                        if (tc.keys[k].var_id == op->var->id) {
                            tag_set_exact(&cur.slots[k], 0, false);
                        }
                    }
                }
            } else if (op->kind == SC_OP_EVAL && op->expr != NULL) {
                tag_transfer_expr(&tc, &cur, op->expr, false);
            } else if (op->kind == SC_OP_BRANCH && op->expr != NULL) {
                tag_transfer_expr(&tc, &cur, op->expr, false);
            } else if (op->kind == SC_OP_SWITCH && op->expr != NULL) {
                tag_transfer_expr(&tc, &cur, op->expr, false);
                check_switch_exhaustiveness(&tc, blk, op->expr, op->stmt, op->loc);
            } else if (op->kind == SC_OP_RETURN) {
                if (op->expr != NULL) {
                    tag_transfer_expr(&tc, &cur, op->expr, false);
                    check_expr_tagged_written(&tc, &cur, op->expr, op->loc, "cannot return", 0u);
                }
                for (uint32_t k = 0u; k < tc.slot_count; k++) {
                    if (tc.keys[k].is_ptr_root && tc.keys[k].is_param && !cur.slots[k].written) {
                        const ZeusVar *pv = (tc.keys[k].var_id < cfg->var_count)
                                                ? cfg->vars[tc.keys[k].var_id] : NULL;
                        (void)sc_errorf(sc, 40u, op->loc, false,
                                        "write the matching _When() union member before returning",
                                        "tagged union parameter '%s' had its tag changed without writing the matching union member",
                                        (pv != NULL && pv->name.ptr != NULL) ? pv->name.ptr : "");
                    }
                }
            }

            sc->in_unsafe = su;
            sc->active_unsafe_id = suid;
        }
        /* Check implicit void fallthrough exit for modified tagged-union pointer parameters */
        if (b != cfg->exit_bb) {
            bool has_ret = false;
            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                if (blk->ops[oi].kind == SC_OP_RETURN) { has_ret = true; break; }
            }
            bool falls_to_exit = false;
            if (!has_ret) {
                for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
                    if (blk->succs[ei].target == cfg->exit_bb) { falls_to_exit = true; break; }
                }
            }
            if (falls_to_exit) {
                bool su = sc->in_unsafe;
                uint32_t suid = sc->active_unsafe_id;
                if (fn->safec != NULL && fn->safec->is_unsafe) {
                    sc->in_unsafe = true;
                    sc->active_unsafe_id = fn->safec->unsafe_region_id;
                }
                for (uint32_t k = 0u; k < tc.slot_count; k++) {
                    if (tc.keys[k].is_ptr_root && tc.keys[k].is_param && !cur.slots[k].written) {
                        const ZeusVar *pv = (tc.keys[k].var_id < cfg->var_count)
                                                ? cfg->vars[tc.keys[k].var_id] : NULL;
                        (void)sc_errorf(sc, 40u, fn->loc, false,
                                        "write the matching _When() union member before exiting",
                                        "tagged union parameter '%s' had its tag changed without writing the matching union member",
                                        (pv != NULL && pv->name.ptr != NULL) ? pv->name.ptr : "");
                    }
                }
                sc->in_unsafe = su;
                sc->active_unsafe_id = suid;
            }
        }
    }
}

void sc_tags_check_program(ScContext *sc, ScCfg **func_cfgs) {
    if (sc == NULL || sc->prog == NULL || func_cfgs == NULL) { return; }
    /* Also validate globals with tagged union struct types */
    for (const ZeusGlobal *g = sc->prog->globals; g != NULL; g = g->next) {
        if (sc_global_is_system_or_legacy(g)) { continue; }
        const ZeusType *st = unwrap_struct_ty(g->type);
        if (st != NULL) { validate_tagged_union_struct(sc, st, g->loc); }
    }
    for (uint32_t i = 0u; i < sc->prog->func_count; i++) {
        if (func_cfgs[i] != NULL) {
            analyze_func_tags(sc, func_cfgs[i]);
        }
    }
}
