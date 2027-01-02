#include "safec/sc_internal.h"
#include "safec/sc_os_contracts_gen.h"

#include <stdio.h>
#include <string.h>

#define SC_NULL_SANITY_MAX_VARS 65536u
#define SC_NULL_MAX_MEMBERS     64u
#define SC_NULL_MAX_PATH_DEPTH  4u
#define SC_NULL_MAX_GUARDS      16u
#define SC_NULL_MAX_ALIASES     24u

typedef struct MemberKey {
    uint32_t root_var;
    uint8_t depth;
    const ZeusField *fields[SC_NULL_MAX_PATH_DEPTH];
} MemberKey;

typedef struct BoolGuard {
    uint32_t bool_var;
    bool is_member;
    uint32_t target_var;
    MemberKey target_member;
    const ZeusField *iface_sibling; /* Coupled sibling field of struct _Interface (vtable <-> ctx) */
    bool true_means_nonnull;
} BoolGuard;

typedef struct VarAlias {
    uint32_t alias_var;
    bool is_member;
    uint32_t src_var;
    MemberKey src_member;
} VarAlias;

typedef struct AddrTarget {
    uint32_t ptr_var;
    uint32_t target_var;
} AddrTarget;

typedef struct NullState {
    bool reachable;
    bool has_untracked_addr;
    uint64_t out_written_mask; /* bit pi = 1 iff _Out param pi (0..63) has been written on all paths */
    uint64_t *init_bits;
    uint64_t *narrowed_bits;
    uint64_t *nullable_bits;
    uint64_t *deref_narrowed_bits;
    uint64_t *must_init_pending; /* bit v = 1 iff _Must_init local v is in scope & still uninit */

    MemberKey narrowed_m[SC_NULL_MAX_MEMBERS];
    uint32_t narrowed_m_cnt;

    BoolGuard guards[SC_NULL_MAX_GUARDS];
    uint32_t guard_cnt;

    VarAlias aliases[SC_NULL_MAX_ALIASES];
    uint32_t alias_cnt;

    AddrTarget addrs[SC_NULL_MAX_ALIASES];
    uint32_t addr_cnt;
} NullState;

static void null_state_alloc(ZeusArena *arena, NullState *s, uint32_t words) {
    memset(s, 0, sizeof(*s));
    uint64_t *slab = ZEUS_ARENA_NEW_ARRAY(arena, uint64_t, (size_t)words * 5u);
    s->init_bits = slab;
    s->narrowed_bits = slab + words;
    s->nullable_bits = slab + (size_t)words * 2u;
    s->deref_narrowed_bits = slab + (size_t)words * 3u;
    s->must_init_pending = slab + (size_t)words * 4u;
}

static void null_state_copy(NullState *dst, const NullState *src, uint32_t words) {
    dst->reachable = src->reachable;
    dst->has_untracked_addr = src->has_untracked_addr;
    dst->out_written_mask = src->out_written_mask;
    memcpy(dst->init_bits, src->init_bits, sizeof(uint64_t) * (size_t)words);
    memcpy(dst->narrowed_bits, src->narrowed_bits, sizeof(uint64_t) * (size_t)words);
    memcpy(dst->nullable_bits, src->nullable_bits, sizeof(uint64_t) * (size_t)words);
    memcpy(dst->deref_narrowed_bits, src->deref_narrowed_bits, sizeof(uint64_t) * (size_t)words);
    memcpy(dst->must_init_pending, src->must_init_pending, sizeof(uint64_t) * (size_t)words);
    dst->narrowed_m_cnt = src->narrowed_m_cnt;
    if (src->narrowed_m_cnt > 0u) {
        memcpy(dst->narrowed_m, src->narrowed_m, sizeof(MemberKey) * src->narrowed_m_cnt);
    }
    dst->guard_cnt = src->guard_cnt;
    if (src->guard_cnt > 0u) {
        memcpy(dst->guards, src->guards, sizeof(BoolGuard) * src->guard_cnt);
    }
    dst->alias_cnt = src->alias_cnt;
    if (src->alias_cnt > 0u) {
        memcpy(dst->aliases, src->aliases, sizeof(VarAlias) * src->alias_cnt);
    }
    dst->addr_cnt = src->addr_cnt;
    if (src->addr_cnt > 0u) {
        memcpy(dst->addrs, src->addrs, sizeof(AddrTarget) * src->addr_cnt);
    }
}

static inline bool bs_get(const uint64_t *bits, uint32_t var_count, uint32_t id) {
    if (id >= var_count) { return false; }
    return ((bits[id >> 6] >> (id & 63u)) & 1u) != 0u;
}

static inline void bs_set(uint64_t *bits, uint32_t var_count, uint32_t id) {
    if (id < var_count) {
        bits[id >> 6] |= (UINT64_C(1) << (id & 63u));
    }
}

static inline void bs_clr(uint64_t *bits, uint32_t var_count, uint32_t id) {
    if (id < var_count) {
        bits[id >> 6] &= ~(UINT64_C(1) << (id & 63u));
    }
}

static bool member_key_eq(const MemberKey *a, const MemberKey *b) {
    if (a->root_var != b->root_var || a->depth != b->depth) { return false; }
    for (uint8_t i = 0u; i < a->depth; i++) {
        if (a->fields[i] != b->fields[i]) { return false; }
    }
    return true;
}

static bool member_key_has_field(const MemberKey *mk, const ZeusField *f) {
    if (f == NULL) { return true; }
    for (uint8_t i = 0u; i < mk->depth; i++) {
        if (mk->fields[i] == f) { return true; }
    }
    return false;
}

static bool member_list_has(const MemberKey *list, uint32_t cnt, const MemberKey *mk) {
    for (uint32_t i = 0u; i < cnt; i++) {
        if (member_key_eq(&list[i], mk)) { return true; }
    }
    return false;
}

static void member_list_add(MemberKey *list, uint32_t *cnt, const MemberKey *mk) {
    if (member_list_has(list, *cnt, mk)) { return; }
    if (*cnt < SC_NULL_MAX_MEMBERS) {
        list[*cnt] = *mk;
        (*cnt)++;
    }
}

static void member_list_remove_root(MemberKey *list, uint32_t *cnt, uint32_t root,
                                    const ZeusField *f) {
    for (uint32_t i = 0u; i < *cnt; i++) {
        if (list[i].root_var == root && member_key_has_field(&list[i], f)) {
            list[i] = list[*cnt - 1u];
            (*cnt)--;
            i--;
        }
    }
}

static void member_list_remove_key(MemberKey *list, uint32_t *cnt, const MemberKey *mk) {
    for (uint32_t i = 0u; i < *cnt; i++) {
        if (member_key_eq(&list[i], mk)) {
            list[i] = list[*cnt - 1u];
            (*cnt)--;
            return;
        }
    }
}

static bool null_var_is_addr_taken(const NullState *s, uint32_t var_id) {
    if (s->has_untracked_addr) { return true; }
    for (uint32_t i = 0u; i < s->addr_cnt; i++) {
        if (s->addrs[i].target_var == var_id) { return true; }
    }
    return false;
}

/* Invalidate narrowed struct fields, member guards, and member aliases for a single root variable. */
static void state_invalidate_members_of_root(NullState *s, uint32_t root_var,
                                             const ZeusField *only_field) {
    member_list_remove_root(s->narrowed_m, &s->narrowed_m_cnt, root_var, only_field);
    for (uint32_t i = 0u; i < s->guard_cnt; i++) {
        if (s->guards[i].is_member && s->guards[i].target_var == root_var &&
            member_key_has_field(&s->guards[i].target_member, only_field)) {
            s->guards[i] = s->guards[--s->guard_cnt];
            i--;
        }
    }
    for (uint32_t i = 0u; i < s->alias_cnt; i++) {
        if (s->aliases[i].is_member && s->aliases[i].src_var == root_var &&
            member_key_has_field(&s->aliases[i].src_member, only_field)) {
            s->aliases[i] = s->aliases[--s->alias_cnt];
            i--;
        }
    }
}

static const ZeusVar *extract_local_nonarrow_root(const ZeusExpr *e) {
    while (e != NULL) {
        if (e->kind == EXPR_CAST && e->cast.is_implicit) {
            e = e->cast.operand;
        } else if (e->kind == EXPR_MEMBER && !e->member.is_arrow) {
            e = e->member.base;
        } else {
            break;
        }
    }
    if (e != NULL && e->kind == EXPR_VAR && e->var != NULL && e->var->static_global == NULL) {
        return e->var;
    }
    return NULL;
}

static bool type_may_reach_struct_rec(const ZeusType *ty, const ZeusType *target_st,
                                      uint32_t depth) {
    if (ty == NULL || target_st == NULL) { return true; }
    if (depth > 8u) { return true; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    if (c == target_st) { return true; }
    if (c->kind == TY_VOID) { return false; }
    if (c->kind == TY_PTR) {
        if (c->base == NULL) { return false; }
        const ZeusType *bc = c->base->canon != NULL ? c->base->canon : c->base;
        if (bc->kind == TY_VOID) { return !bc->is_const; }
        if (bc->is_const && !sc_type_contains_pointer(bc, 0u)) { return false; }
        return type_may_reach_struct_rec(bc, target_st, depth + 1u);
    }
    if (c->kind == TY_ARRAY || c->kind == TY_VECTOR) {
        return type_may_reach_struct_rec(c->base, target_st, depth + 1u);
    }
    if (c->kind == TY_STRUCT || c->kind == TY_UNION) {
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            if (type_may_reach_struct_rec(f->type, target_st, depth + 1u)) { return true; }
        }
        return false;
    }
    return false;
}

/* ZEUS-038: Check whether a non-pure call is provably disjoint from narrowed member `root_var`. */
static bool call_can_preserve_member_root(const ScContext *sc, const ScCfg *cfg, const NullState *s,
                                          const ZeusExpr *call_e, const ZeusFunc *cf,
                                          uint32_t root_var) {
    if (cfg == NULL || cf == NULL || cf->name.ptr == NULL || root_var >= cfg->var_count) {
        return false;
    }
    const ZeusVar *rv = cfg->vars[root_var];
    if (rv == NULL || rv->type == NULL) { return false; }

    /* 1. memset/memcpy/memmove only write arg[0]; if arg[0] is &local_var for a distinct
     * non-address-taken local variable, narrowed fields of root_var cannot be overwritten. */
    if (strcmp(cf->name.ptr, "memset") == 0 ||
        strcmp(cf->name.ptr, "memcpy") == 0 ||
        strcmp(cf->name.ptr, "memmove") == 0) {
        if (call_e->call.arg_count == 0u) { return false; }
        const ZeusExpr *a0 = call_e->call.args[0];
        while (a0 != NULL && a0->kind == EXPR_CAST) { a0 = a0->cast.operand; }
        if (a0 != NULL && a0->kind == EXPR_UNARY && a0->unary.op == UN_ADDR) {
            const ZeusVar *lv = extract_local_nonarrow_root(a0->unary.operand);
            if (lv != NULL && lv->id != root_var && !null_var_is_addr_taken(s, lv->id)) {
                return true;
            }
        }
        return false;
    }

    /* 2. Direct checked Safe C call (no mutable globals by [SC0024]): preserve root_var's
     * narrowed fields when every argument is provably disjoint from root_var or unmutated. */
    if (sc_func_is_system_or_legacy(cf) || cf->type == NULL || cf->type->kind != TY_FUNC) {
        return false;
    }
    if (cf->safec != NULL && cf->safec->is_unsafe) {
        return false;
    }
    const ZeusType *ft = cf->type;
    const ScFuncSummary *csum = sc_get_func_summary(sc, cf);
    /* Pointers or address-taken locals may alias _Guarded_by globals mutated by extern or
     * global-mutating callees; only preserve across callees proven not to mutate globals. */
    if ((rv->type->kind == TY_PTR || null_var_is_addr_taken(s, root_var)) &&
        (csum == NULL || csum->mutates_globals)) {
        return false;
    }
    const ZeusType *root_st = NULL;
    if (rv->type->kind == TY_PTR && rv->type->base != NULL &&
        (rv->type->base->kind == TY_STRUCT || rv->type->base->kind == TY_UNION)) {
        root_st = rv->type->base->canon != NULL ? rv->type->base->canon : rv->type->base;
    } else if (rv->type->kind == TY_STRUCT || rv->type->kind == TY_UNION) {
        root_st = rv->type->canon != NULL ? rv->type->canon : rv->type;
    }

    for (uint32_t i = 0u; i < call_e->call.arg_count; i++) {
        const ZeusExpr *ae = call_e->call.args[i];
        if (ae == NULL || ae->type == NULL) { return false; }
        /* Scalar / pointer-free by-value argument cannot carry a mutable capability */
        if (!sc_type_contains_pointer(ae->type, 0u)) { continue; }
        /* Intra-TU callee summary proves parameter i is not mutated */
        if (csum != NULL && !csum->mutates_globals && !sc_summary_param_mutated(csum, i)) {
            continue;
        }
        const ZeusType *pt = (i < ft->param_count) ? ft->param_types[i] : NULL;
        /* _In parameter guarantees callee does not mutate pointee */
        if (sc_type_param_flow(pt) == SC_FLOW_IN) {
            continue;
        }
        /* &local_var for a distinct pointer-free local (e.g. mix(&h, ...)) is disjoint */
        const ZeusExpr *raw = ae;
        while (raw->kind == EXPR_CAST && raw->cast.is_implicit) { raw = raw->cast.operand; }
        if (raw->kind == EXPR_UNARY && raw->unary.op == UN_ADDR) {
            const ZeusVar *lv = extract_local_nonarrow_root(raw->unary.operand);
            if (lv != NULL && lv->id != root_var &&
                !sc_type_contains_pointer(lv->type, 0u) &&
                !null_var_is_addr_taken(s, lv->id)) {
                continue;
            }
        }
        /* Pointer to const pointer-free type (e.g. const char *, const uint32_t *) */
        if (pt != NULL && pt->kind == TY_PTR && pt->base != NULL &&
            pt->base->is_const && !sc_type_contains_pointer(pt->base, 0u)) {
            continue;
        }
        /* Pointer to unrelated type that cannot reach root_st (Safe C forbids type punning) */
        if (root_st != NULL && pt != NULL && pt->kind == TY_PTR) {
            bool is_root_arg = (raw->kind == EXPR_VAR && raw->var != NULL &&
                                raw->var->id == root_var);
            if (!is_root_arg && !type_may_reach_struct_rec(pt, root_st, 0u)) {
                continue;
            }
        }
        return false;
    }
    return true;
}

/* Invalidate narrowed struct fields, member guards, and member aliases.
 * If only_field == NULL, clears all member facts; otherwise clears entries matching only_field. */
static void state_invalidate_members(NullState *s, const ZeusField *only_field) {
    if (only_field == NULL) {
        s->narrowed_m_cnt = 0u;
    } else {
        for (uint32_t i = 0u; i < s->narrowed_m_cnt; i++) {
            if (member_key_has_field(&s->narrowed_m[i], only_field)) {
                s->narrowed_m[i] = s->narrowed_m[--s->narrowed_m_cnt];
                i--;
            }
        }
    }
    for (uint32_t i = 0u; i < s->guard_cnt; i++) {
        if (s->guards[i].is_member &&
            member_key_has_field(&s->guards[i].target_member, only_field)) {
            s->guards[i] = s->guards[--s->guard_cnt];
            i--;
        }
    }
    for (uint32_t i = 0u; i < s->alias_cnt; i++) {
        if (s->aliases[i].is_member &&
            member_key_has_field(&s->aliases[i].src_member, only_field)) {
            s->aliases[i] = s->aliases[--s->alias_cnt];
            i--;
        }
    }
}

static void state_clear_var_relations(NullState *s, uint32_t var_id) {
    /* Kill guards, aliases, member narrowing referencing var_id */
    member_list_remove_root(s->narrowed_m, &s->narrowed_m_cnt, var_id, NULL);
    for (uint32_t i = 0u; i < s->guard_cnt; i++) {
        if (s->guards[i].bool_var == var_id || s->guards[i].target_var == var_id) {
            s->guards[i] = s->guards[--s->guard_cnt];
            i--;
        }
    }
    for (uint32_t i = 0u; i < s->alias_cnt; i++) {
        if (s->aliases[i].alias_var == var_id || s->aliases[i].src_var == var_id) {
            s->aliases[i] = s->aliases[--s->alias_cnt];
            i--;
        }
    }
    for (uint32_t i = 0u; i < s->addr_cnt; i++) {
        if (s->addrs[i].ptr_var == var_id) {
            s->addrs[i] = s->addrs[--s->addr_cnt];
            i--;
        }
    }
}

static void state_narrow_var(NullState *s, uint32_t var_count, uint32_t var_id) {
    bs_set(s->narrowed_bits, var_count, var_id);
    /* Propagate narrowing to alias target (if q = p and if (q)) */
    for (uint32_t i = 0u; i < s->alias_cnt; i++) {
        if (s->aliases[i].alias_var == var_id) {
            if (s->aliases[i].is_member) {
                member_list_add(s->narrowed_m, &s->narrowed_m_cnt, &s->aliases[i].src_member);
            } else {
                bs_set(s->narrowed_bits, var_count, s->aliases[i].src_var);
            }
        }
    }
}

static void state_unnarrow_var(NullState *s, uint32_t var_count, uint32_t var_id,
                               bool mark_nullable) {
    bs_clr(s->narrowed_bits, var_count, var_id);
    if (mark_nullable) { bs_set(s->nullable_bits, var_count, var_id); }
}

static void state_unnarrow_all_addr_targets(NullState *s, uint32_t var_count, uint32_t words) {
    if (s->has_untracked_addr) {
        memset(s->narrowed_bits, 0, sizeof(uint64_t) * (size_t)words);
        for (uint32_t w = 0u; w < words; w++) {
            s->nullable_bits[w] = UINT64_MAX;
        }
        return;
    }
    for (uint32_t i = 0u; i < s->addr_cnt; i++) {
        state_unnarrow_var(s, var_count, s->addrs[i].target_var, true);
    }
}

static bool state_join(NullState *dst, const NullState *src, uint32_t words) {
    if (!src->reachable) { return false; }
    if (!dst->reachable) {
        null_state_copy(dst, src, words);
        return true;
    }
    bool changed = false;
    if (src->has_untracked_addr && !dst->has_untracked_addr) {
        dst->has_untracked_addr = true;
        changed = true;
    }
    uint64_t now = dst->out_written_mask & src->out_written_mask;
    if (now != dst->out_written_mask) {
        dst->out_written_mask = now;
        changed = true;
    }
    for (uint32_t w = 0u; w < words; w++) {
        uint64_t ni = dst->init_bits[w] & src->init_bits[w];
        uint64_t nn = dst->narrowed_bits[w] & src->narrowed_bits[w];
        uint64_t nu = dst->nullable_bits[w] | src->nullable_bits[w];
        uint64_t nd = dst->deref_narrowed_bits[w] & src->deref_narrowed_bits[w];
        uint64_t nm = dst->must_init_pending[w] | src->must_init_pending[w];
        if (ni != dst->init_bits[w] || nn != dst->narrowed_bits[w] ||
            nu != dst->nullable_bits[w] || nd != dst->deref_narrowed_bits[w] ||
            nm != dst->must_init_pending[w]) {
            dst->init_bits[w] = ni;
            dst->narrowed_bits[w] = nn;
            dst->nullable_bits[w] = nu;
            dst->deref_narrowed_bits[w] = nd;
            dst->must_init_pending[w] = nm;
            changed = true;
        }
    }
    /* Intersect narrowed_members */
    for (uint32_t i = 0u; i < dst->narrowed_m_cnt; i++) {
        if (!member_list_has(src->narrowed_m, src->narrowed_m_cnt, &dst->narrowed_m[i])) {
            dst->narrowed_m[i] = dst->narrowed_m[--dst->narrowed_m_cnt];
            i--;
            changed = true;
        }
    }
    /* Intersect guards & aliases conservatively */
    for (uint32_t i = 0u; i < dst->guard_cnt; i++) {
        bool found = false;
        for (uint32_t j = 0u; j < src->guard_cnt; j++) {
            if (dst->guards[i].bool_var == src->guards[j].bool_var &&
                dst->guards[i].is_member == src->guards[j].is_member &&
                dst->guards[i].target_var == src->guards[j].target_var &&
                (!dst->guards[i].is_member ||
                 member_key_eq(&dst->guards[i].target_member, &src->guards[j].target_member)) &&
                dst->guards[i].true_means_nonnull == src->guards[j].true_means_nonnull) {
                found = true;
                break;
            }
        }
        if (!found) {
            dst->guards[i] = dst->guards[--dst->guard_cnt];
            i--;
            changed = true;
        }
    }
    for (uint32_t i = 0u; i < dst->alias_cnt; i++) {
        bool found = false;
        for (uint32_t j = 0u; j < src->alias_cnt; j++) {
            if (dst->aliases[i].alias_var == src->aliases[j].alias_var &&
                dst->aliases[i].is_member == src->aliases[j].is_member &&
                dst->aliases[i].src_var == src->aliases[j].src_var &&
                (!dst->aliases[i].is_member ||
                 member_key_eq(&dst->aliases[i].src_member, &src->aliases[j].src_member))) {
                found = true;
                break;
            }
        }
        if (!found) {
            dst->aliases[i] = dst->aliases[--dst->alias_cnt];
            i--;
            changed = true;
        }
    }
    /* Union addrs conservatively so indirect-write tracking is preserved across merges */
    for (uint32_t j = 0u; j < src->addr_cnt; j++) {
        bool found = false;
        for (uint32_t i = 0u; i < dst->addr_cnt; i++) {
            if (dst->addrs[i].ptr_var == src->addrs[j].ptr_var &&
                dst->addrs[i].target_var == src->addrs[j].target_var) {
                found = true;
                break;
            }
        }
        if (!found) {
            if (dst->addr_cnt < SC_NULL_MAX_ALIASES) {
                dst->addrs[dst->addr_cnt++] = src->addrs[j];
            } else {
                dst->has_untracked_addr = true;
            }
            changed = true;
        }
    }
    return changed;
}

static bool extract_member_path(const ZeusExpr *e, MemberKey *out) {
    if (e == NULL || e->kind != EXPR_MEMBER || e->member.field == NULL || out == NULL) {
        return false;
    }
    const ZeusField *rev[SC_NULL_MAX_PATH_DEPTH];
    uint8_t d = 0u;
    const ZeusExpr *cur = e;
    while (cur != NULL) {
        while (cur->kind == EXPR_CAST && cur->cast.is_implicit) { cur = cur->cast.operand; }
        if (cur->kind == EXPR_MEMBER && cur->member.field != NULL) {
            if (d >= SC_NULL_MAX_PATH_DEPTH) { return false; }
            rev[d++] = cur->member.field;
            cur = cur->member.base;
            continue;
        }
        break;
    }
    if (d > 0u && cur != NULL && cur->kind == EXPR_VAR && cur->var != NULL &&
        cur->var->static_global == NULL) {
        memset(out, 0, sizeof(*out));
        out->root_var = cur->var->id;
        out->depth = d;
        for (uint8_t i = 0u; i < d; i++) {
            out->fields[i] = rev[d - 1u - i];
        }
        return true;
    }
    return false;
}

static bool is_null_const(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    if (e->kind == EXPR_INT_LIT && e->int_val == 0u) { return true; }
    if (e->kind == EXPR_CAST) { return is_null_const(e->cast.operand); }
    return false;
}

static const ZeusField *iface_sibling_field(const ZeusExpr *e) {
    if (e == NULL) { return NULL; }
    while (e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e->kind != EXPR_MEMBER || e->member.base == NULL || e->member.field == NULL) {
        return NULL;
    }
    const ZeusType *bt = e->member.base->type;
    if (e->member.is_arrow) {
        if (bt == NULL || bt->kind != TY_PTR) { return NULL; }
        bt = bt->base;
    }
    if (bt == NULL || !sc_type_is_interface(bt)) { return NULL; }
    const ZeusType *c = bt->canon != NULL ? bt->canon : bt;
    if (c->fields == NULL || c->fields->next == NULL) { return NULL; }
    if (e->member.field == c->fields) { return c->fields->next; }
    if (e->member.field == c->fields->next) { return c->fields; }
    return NULL;
}

static void member_apply_iface_sibling(NullState *s, const MemberKey *mk,
                                       const ZeusField *sibling, bool becomes_nonnull) {
    if (sibling == NULL || mk == NULL || mk->depth == 0u) { return; }
    MemberKey smk = *mk;
    smk.fields[smk.depth - 1u] = sibling;
    if (becomes_nonnull) {
        member_list_add(s->narrowed_m, &s->narrowed_m_cnt, &smk);
    } else {
        member_list_remove_key(s->narrowed_m, &s->narrowed_m_cnt, &smk);
    }
}

static bool expr_is_null_test(const ZeusExpr *cond, const ZeusExpr **out_target,
                              bool *out_true_means_nonnull) {
    if (cond == NULL) { return false; }
    cond = sc_unwrap_truthy_cast(cond);
    if (cond == NULL) { return false; }
    if (cond->kind == EXPR_UNARY && cond->unary.op == UN_LOGNOT) {
        if (expr_is_null_test(cond->unary.operand, out_target, out_true_means_nonnull)) {
            *out_true_means_nonnull = !(*out_true_means_nonnull);
            return true;
        }
        return false;
    }
    if (cond->kind == EXPR_BINARY && (cond->binary.op == BIN_EQ || cond->binary.op == BIN_NE)) {
        const ZeusExpr *l = cond->binary.lhs;
        const ZeusExpr *r = cond->binary.rhs;
        if (is_null_const(r) && l != NULL && l->type != NULL && l->type->kind == TY_PTR) {
            *out_target = l;
            *out_true_means_nonnull = (cond->binary.op == BIN_NE);
            return true;
        }
        if (is_null_const(l) && r != NULL && r->type != NULL && r->type->kind == TY_PTR) {
            *out_target = r;
            *out_true_means_nonnull = (cond->binary.op == BIN_NE);
            return true;
        }
    }
    if (cond->type != NULL && cond->type->kind == TY_PTR) {
        *out_target = cond;
        *out_true_means_nonnull = true;
        return true;
    }
    return false;
}

static void apply_branch_edge(NullState *s, uint32_t var_count, const ZeusExpr *cond,
                              bool is_true_edge) {
    if (cond == NULL) { return; }
    const ZeusExpr *unwrapped = sc_unwrap_truthy_cast(cond);
    bool neg = false;
    while (unwrapped != NULL) {
        unwrapped = sc_unwrap_truthy_cast(unwrapped);
        if (unwrapped != NULL && unwrapped->kind == EXPR_UNARY && unwrapped->unary.op == UN_LOGNOT) {
            neg = !neg;
            unwrapped = unwrapped->unary.operand;
            continue;
        }
        break;
    }
    if (unwrapped == NULL) { return; }
    bool eff_true = neg ? !is_true_edge : is_true_edge;

    /* ZEUS-032: propagate nullability narrowing across && (true edge) and || (false edge),
     * e.g. (p != NULL && p->f != 0) ? p->f : fallback and (p == NULL || p->f == 0) ? fallback : p->f. */
    if (unwrapped->kind == EXPR_BINARY) {
        if (unwrapped->binary.op == BIN_LOGAND && eff_true) {
            apply_branch_edge(s, var_count, unwrapped->binary.lhs, true);
            apply_branch_edge(s, var_count, unwrapped->binary.rhs, true);
            return;
        }
        if (unwrapped->binary.op == BIN_LOGOR && !eff_true) {
            apply_branch_edge(s, var_count, unwrapped->binary.lhs, false);
            apply_branch_edge(s, var_count, unwrapped->binary.rhs, false);
            return;
        }
    }

    /* Check bool guard variable (`bool ok = p != NULL; if (ok)`) */
    if (unwrapped->kind == EXPR_VAR && unwrapped->var != NULL &&
        unwrapped->var->static_global == NULL &&
        unwrapped->type != NULL && unwrapped->type->kind != TY_PTR) {
        uint32_t bv = unwrapped->var->id;
        for (uint32_t i = 0u; i < s->guard_cnt; i++) {
            if (s->guards[i].bool_var == bv) {
                bool is_nonnull = (s->guards[i].true_means_nonnull == eff_true);
                if (s->guards[i].is_member) {
                    if (is_nonnull) {
                        member_list_add(s->narrowed_m, &s->narrowed_m_cnt,
                                        &s->guards[i].target_member);
                    } else {
                        member_list_remove_key(s->narrowed_m, &s->narrowed_m_cnt,
                                               &s->guards[i].target_member);
                    }
                    member_apply_iface_sibling(s, &s->guards[i].target_member,
                                               s->guards[i].iface_sibling, is_nonnull);
                } else {
                    if (is_nonnull) { state_narrow_var(s, var_count, s->guards[i].target_var); }
                    else { state_unnarrow_var(s, var_count, s->guards[i].target_var, true); }
                }
            }
        }
        return;
    }

    const ZeusExpr *tgt = NULL;
    bool true_nonnull = true;
    if (!expr_is_null_test(cond, &tgt, &true_nonnull)) { return; }
    while (tgt != NULL && tgt->kind == EXPR_CAST && tgt->cast.is_implicit) {
        tgt = tgt->cast.operand;
    }
    if (tgt == NULL) { return; }

    bool becomes_nonnull = (true_nonnull == is_true_edge);
    if (tgt->kind == EXPR_VAR && tgt->var != NULL && tgt->var->static_global == NULL) {
        if (becomes_nonnull) { state_narrow_var(s, var_count, tgt->var->id); }
        else {
            /* Do not poison a pointer that is already proven non-null on all reaching paths
             * (e.g., redundant `while (p != NULL && ...)` after `if (!p) return;`). */
            bool already_nonnull = bs_get(s->narrowed_bits, var_count, tgt->var->id) &&
                                   !bs_get(s->nullable_bits, var_count, tgt->var->id);
            if (!already_nonnull) {
                state_unnarrow_var(s, var_count, tgt->var->id, true);
            }
            /* On a branch where a _Nullable _Out param is provably NULL, writing it is vacuously satisfied */
            if (tgt->var->is_param && tgt->var->param_idx < 64u &&
                sc_type_param_flow(tgt->var->type) == SC_FLOW_OUT &&
                sc_type_is_nullable(tgt->var->type)) {
                s->out_written_mask |= (UINT64_C(1) << tgt->var->param_idx);
            }
        }
    } else if (tgt->kind == EXPR_UNARY && tgt->unary.op == UN_DEREF) {
        const ZeusExpr *u = tgt->unary.operand;
        while (u != NULL && u->kind == EXPR_CAST && u->cast.is_implicit) { u = u->cast.operand; }
        if (u != NULL && u->kind == EXPR_VAR && u->var != NULL && u->var->static_global == NULL) {
            if (becomes_nonnull) { bs_set(s->deref_narrowed_bits, var_count, u->var->id); }
            else { bs_clr(s->deref_narrowed_bits, var_count, u->var->id); }
        }
    } else {
        MemberKey mk;
        if (extract_member_path(tgt, &mk)) {
            if (becomes_nonnull) {
                member_list_add(s->narrowed_m, &s->narrowed_m_cnt, &mk);
            } else {
                member_list_remove_key(s->narrowed_m, &s->narrowed_m_cnt, &mk);
            }
            member_apply_iface_sibling(s, &mk, iface_sibling_field(tgt), becomes_nonnull);
        }
    }
}

typedef struct NullCtx {
    ScContext *sc;
    const ScCfg *cfg;
    const bool *inferred_nonnull_ret;
    uint32_t func_cap;
    uint32_t var_count;
    uint32_t words;
    bool emit_diags;
    bool all_returns_nonnull;
} NullCtx;

static const char *null_normalize_libc_alias(const char *name) {
    if (name == NULL) { return NULL; }
    if (strncmp(name, "__isoc99_", 9u) == 0) { return name + 9; }
    if (strncmp(name, "__isoc23_", 9u) == 0) { return name + 9; }
    if (strncmp(name, "__mingw_", 8u) == 0) { return name + 8; }
    return name;
}

static bool expr_is_nullable(NullCtx *nc, const NullState *s, const ZeusExpr *e) {
    if (e == NULL) { return false; }
    if (is_null_const(e)) { return true; }
    switch (e->kind) {
        case EXPR_STR_LIT:
        case EXPR_FUNC_REF:
            return false;
        case EXPR_UNARY:
            if (e->unary.op == UN_ADDR) { return false; }
            if (e->unary.op == UN_DEREF) {
                const ZeusExpr *u = e->unary.operand;
                while (u != NULL && u->kind == EXPR_CAST && u->cast.is_implicit) {
                    u = u->cast.operand;
                }
                if (u != NULL && u->kind == EXPR_VAR && u->var != NULL &&
                    u->var->static_global == NULL &&
                    bs_get(s->deref_narrowed_bits, nc->var_count, u->var->id)) {
                    return false;
                }
                return sc_type_is_nullable(e->type);
            }
            return expr_is_nullable(nc, s, e->unary.operand);
        case EXPR_VAR:
            if (e->var == NULL || e->var->static_global != NULL) {
                return sc_type_is_nullable(e->type);
            }
            if (bs_get(s->narrowed_bits, nc->var_count, e->var->id)) { return false; }
            if (bs_get(s->nullable_bits, nc->var_count, e->var->id)) { return true; }
            return sc_type_is_nullable(e->type);
        case EXPR_GLOBAL:
            return sc_type_is_nullable(e->type);
        case EXPR_MEMBER: {
            MemberKey mk;
            if (extract_member_path(e, &mk) &&
                member_list_has(s->narrowed_m, s->narrowed_m_cnt, &mk)) {
                return false;
            }
            return sc_type_is_nullable(e->type);
        }
        case EXPR_CAST:
            if (is_null_const(e->cast.operand)) { return true; }
            return expr_is_nullable(nc, s, e->cast.operand);
        case EXPR_BINARY:
            if ((e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) &&
                e->type != NULL && e->type->kind == TY_PTR) {
                const ZeusExpr *pe = (e->binary.lhs != NULL && e->binary.lhs->type != NULL &&
                                     e->binary.lhs->type->kind == TY_PTR)
                                        ? e->binary.lhs : e->binary.rhs;
                return expr_is_nullable(nc, s, pe);
            }
            return sc_type_is_nullable(e->type);
        case EXPR_SAFEC_TAKE:
            return expr_is_nullable(nc, s, e->safec_take.lval);
        case EXPR_TERNARY: {
            bool then_nr = sc_expr_is_noreturn(e->ternary.then_expr);
            bool else_nr = sc_expr_is_noreturn(e->ternary.else_expr);
            NullState ts;
            NullState fs;
            null_state_alloc(nc->sc->arena, &ts, nc->words);
            null_state_alloc(nc->sc->arena, &fs, nc->words);
            null_state_copy(&ts, s, nc->words);
            null_state_copy(&fs, s, nc->words);
            apply_branch_edge(&ts, nc->var_count, e->ternary.cond, true);
            apply_branch_edge(&fs, nc->var_count, e->ternary.cond, false);
            if (then_nr && !else_nr) {
                return expr_is_nullable(nc, &fs, e->ternary.else_expr);
            }
            if (else_nr && !then_nr) {
                return expr_is_nullable(nc, &ts, e->ternary.then_expr);
            }
            return expr_is_nullable(nc, &ts, e->ternary.then_expr) ||
                   expr_is_nullable(nc, &fs, e->ternary.else_expr);
        }
        case EXPR_COMMA:
            return expr_is_nullable(nc, s, e->comma.rhs);
        case EXPR_CALL: {
            if (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF &&
                e->call.callee->func_ref != NULL) {
                const ZeusFunc *cf = e->call.callee->func_ref;
                if (cf->name.ptr != NULL && nc->sc != NULL && nc->sc->user_contracts != NULL) {
                    const ZeusSafeCUserContract *uc =
                        zeus_safec_user_contract_find(nc->sc->user_contracts, cf->name.ptr);
                    if (uc != NULL && (uc->flags & SC_CONTRACT_FLAG_RET_NULLABLE) != 0u) {
                        return true;
                    }
                }
                if (cf->name.ptr != NULL && sc_libc_returns_nullable(cf->name.ptr)) {
                    return true;
                }
                if (cf->name.ptr != NULL) {
                    const ZeusSafeCOsContract *osc =
                        zeus_safec_os_contract_find(null_normalize_libc_alias(cf->name.ptr));
                    if (osc != NULL && (osc->flags & SC_OS_RET_NULLABLE) != 0u) {
                        return true;
                    }
                }
                if (cf->type != NULL && cf->type->ret != NULL &&
                    sc_type_is_nullable(cf->type->ret)) {
                    return true;
                }
                if (cf->id < nc->func_cap && nc->inferred_nonnull_ret[cf->id]) {
                    return false;
                }
            }
            return sc_type_is_nullable(e->type);
        }
        default:
            return sc_type_is_nullable(e->type);
    }
}

static bool param_accepts_null(const ScContext *sc, const ZeusFunc *cf, uint32_t idx,
                               const ZeusType *pt) {
    if (sc_type_is_nullable(pt)) { return true; }
    if (cf != NULL && cf->name.ptr != NULL && idx < 32u) {
        const char *norm = null_normalize_libc_alias(cf->name.ptr);
        if (sc != NULL && sc->user_contracts != NULL) {
            const ZeusSafeCUserContract *uc =
                zeus_safec_user_contract_find(sc->user_contracts, norm);
            if (uc != NULL && (uc->null_arg_mask & (1u << idx)) != 0u) {
                return true;
            }
        }
        const ZeusSafeCOsContract *c = zeus_safec_os_contract_find(norm);
        if (c != NULL && (c->null_arg_mask & (1u << idx)) != 0u) {
            return true;
        }
    }
    return false;
}

static void transfer_expr_ex(NullCtx *nc, NullState *s, const ZeusExpr *e,
                             bool is_lval_write, bool is_null_test_op);

static void transfer_expr(NullCtx *nc, NullState *s, const ZeusExpr *e, bool is_lval_write) {
    transfer_expr_ex(nc, s, e, is_lval_write, false);
}

static void transfer_init(NullCtx *nc, NullState *s, const ZeusInit *init) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        transfer_expr(nc, s, init->expr, false);
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            transfer_init(nc, s, it->value);
        }
    }
}

static bool var_is_must_init(const ZeusVar *v) {
    if (v == NULL) { return false; }
    if (v->safec != NULL && v->safec->is_must_init) { return true; }
    return sc_type_is_must_init(v->type);
}

static const ZeusVar *extract_out_param_root(const ZeusExpr *ptr_e) {
    while (ptr_e != NULL) {
        if (ptr_e->kind == EXPR_CAST) {
            ptr_e = ptr_e->cast.operand;
        } else if (ptr_e->kind == EXPR_BINARY &&
                   (ptr_e->binary.op == BIN_ADD || ptr_e->binary.op == BIN_SUB)) {
            if (ptr_e->binary.lhs != NULL && ptr_e->binary.lhs->type != NULL &&
                ptr_e->binary.lhs->type->kind == TY_PTR) {
                ptr_e = ptr_e->binary.lhs;
            } else if (ptr_e->binary.rhs != NULL && ptr_e->binary.rhs->type != NULL &&
                       ptr_e->binary.rhs->type->kind == TY_PTR) {
                ptr_e = ptr_e->binary.rhs;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    if (ptr_e != NULL && ptr_e->kind == EXPR_VAR && ptr_e->var != NULL &&
        ptr_e->var->is_param && ptr_e->var->param_idx < 64u &&
        sc_type_param_flow(ptr_e->var->type) == SC_FLOW_OUT) {
        return ptr_e->var;
    }
    return NULL;
}

static void record_var_assign_facts(NullCtx *nc, NullState *s, uint32_t dst_id,
                                    const ZeusType *dst_ty, const ZeusExpr *rhs) {
    state_clear_var_relations(s, dst_id);
    bs_clr(s->deref_narrowed_bits, nc->var_count, dst_id);
    bs_set(s->init_bits, nc->var_count, dst_id);
    bs_clr(s->must_init_pending, nc->var_count, dst_id);
    if (dst_ty != NULL && (dst_ty->kind == TY_STRUCT || dst_ty->kind == TY_UNION)) {
        if (!null_var_is_addr_taken(s, dst_id)) {
            state_invalidate_members_of_root(s, dst_id, NULL);
        } else {
            state_invalidate_members(s, NULL);
        }
    }
    if (rhs == NULL) { return; }

    /* Record bool guard: `bool ok = (p != NULL);` */
    if (dst_ty != NULL && dst_ty->kind != TY_PTR) {
        const ZeusExpr *gtgt = NULL;
        bool gtnn = true;
        if (expr_is_null_test(rhs, &gtgt, &gtnn) && gtgt != NULL) {
            while (gtgt->kind == EXPR_CAST && gtgt->cast.is_implicit) { gtgt = gtgt->cast.operand; }
            if (s->guard_cnt < SC_NULL_MAX_GUARDS) {
                MemberKey mk;
                if (gtgt->kind == EXPR_VAR && gtgt->var != NULL && gtgt->var->static_global == NULL) {
                    s->guards[s->guard_cnt].bool_var = dst_id;
                    s->guards[s->guard_cnt].is_member = false;
                    s->guards[s->guard_cnt].target_var = gtgt->var->id;
                    memset(&s->guards[s->guard_cnt].target_member, 0, sizeof(MemberKey));
                    s->guards[s->guard_cnt].iface_sibling = NULL;
                    s->guards[s->guard_cnt].true_means_nonnull = gtnn;
                    s->guard_cnt++;
                } else if (extract_member_path(gtgt, &mk)) {
                    s->guards[s->guard_cnt].bool_var = dst_id;
                    s->guards[s->guard_cnt].is_member = true;
                    s->guards[s->guard_cnt].target_var = mk.root_var;
                    s->guards[s->guard_cnt].target_member = mk;
                    s->guards[s->guard_cnt].iface_sibling = iface_sibling_field(gtgt);
                    s->guards[s->guard_cnt].true_means_nonnull = gtnn;
                    s->guard_cnt++;
                }
            }
        }
        /* Assigning _Make_interface(IfaceT, &vt, &impl) guarantees both fields are non-null */
        const ZeusExpr *ur_if = rhs;
        while (ur_if != NULL && ur_if->kind == EXPR_CAST && ur_if->cast.is_implicit) {
            ur_if = ur_if->cast.operand;
        }
        if (ur_if != NULL && ur_if->kind == EXPR_SAFEC_INTRINSIC &&
            ur_if->safec_intr.intr_kind == SC_INTR_MAKE_INTERFACE &&
            sc_type_is_interface(dst_ty) &&
            !expr_is_nullable(nc, s, ur_if->safec_intr.arg0) &&
            !expr_is_nullable(nc, s, ur_if->safec_intr.arg1)) {
            const ZeusType *ic = dst_ty->canon != NULL ? dst_ty->canon : dst_ty;
            if (ic->fields != NULL && ic->fields->next != NULL) {
                MemberKey mk0;
                memset(&mk0, 0, sizeof(mk0));
                mk0.root_var = dst_id;
                mk0.depth = 1u;
                mk0.fields[0] = ic->fields;
                member_list_add(s->narrowed_m, &s->narrowed_m_cnt, &mk0);
                mk0.fields[0] = ic->fields->next;
                member_list_add(s->narrowed_m, &s->narrowed_m_cnt, &mk0);
            }
        }
        return;
    }

    /* Pointer assignment */
    if (dst_ty != NULL && dst_ty->kind == TY_PTR) {
        bool rhs_null = expr_is_nullable(nc, s, rhs);
        if (rhs_null) {
            bs_clr(s->narrowed_bits, nc->var_count, dst_id);
            bs_set(s->nullable_bits, nc->var_count, dst_id);
            if (nc->emit_diags && !sc_type_is_nullable(dst_ty)) {
                (void)sc_error(nc->sc, 22u, rhs->loc, false,
                               "assigning possibly-null pointer to non-null pointer variable",
                               "check for NULL first (if (p != NULL)) or mark the destination _Nullable");
            }
        } else {
            bs_set(s->narrowed_bits, nc->var_count, dst_id);
            bs_clr(s->nullable_bits, nc->var_count, dst_id);
        }

        const ZeusExpr *ur = rhs;
        while (ur != NULL && ur->kind == EXPR_CAST && ur->cast.is_implicit) { ur = ur->cast.operand; }
        /* Record alias `q = p` or `q = s->p` */
        if (ur != NULL && s->alias_cnt < SC_NULL_MAX_ALIASES) {
            MemberKey mk;
            if (ur->kind == EXPR_VAR && ur->var != NULL && ur->var->static_global == NULL) {
                s->aliases[s->alias_cnt].alias_var = dst_id;
                s->aliases[s->alias_cnt].is_member = false;
                s->aliases[s->alias_cnt].src_var = ur->var->id;
                memset(&s->aliases[s->alias_cnt].src_member, 0, sizeof(MemberKey));
                s->alias_cnt++;
            } else if (extract_member_path(ur, &mk)) {
                s->aliases[s->alias_cnt].alias_var = dst_id;
                s->aliases[s->alias_cnt].is_member = true;
                s->aliases[s->alias_cnt].src_var = mk.root_var;
                s->aliases[s->alias_cnt].src_member = mk;
                s->alias_cnt++;
            }
        }
        /* Record address-of target `pp = &p` */
        if (ur != NULL && ur->kind == EXPR_UNARY && ur->unary.op == UN_ADDR &&
            ur->unary.operand != NULL && ur->unary.operand->kind == EXPR_VAR &&
            ur->unary.operand->var != NULL && ur->unary.operand->var->static_global == NULL) {
            if (s->addr_cnt < SC_NULL_MAX_ALIASES) {
                s->addrs[s->addr_cnt].ptr_var = dst_id;
                s->addrs[s->addr_cnt].target_var = ur->unary.operand->var->id;
                s->addr_cnt++;
            } else {
                s->has_untracked_addr = true;
            }
        }
    }
}

static void transfer_stmt_expr_stmt(NullCtx *nc, NullState *s, const ZeusStmt *st, uint32_t depth);

static void transfer_expr_ex(NullCtx *nc, NullState *s, const ZeusExpr *e,
                             bool is_lval_write, bool is_null_test_op) {
    if (e == NULL) { return; }

    switch (e->kind) {
        case EXPR_INT_LIT:
        case EXPR_FLOAT_LIT:
        case EXPR_STR_LIT:
        case EXPR_FUNC_REF:
        case EXPR_LABEL_ADDR:
            break;

        case EXPR_VAR:
            if (!is_lval_write && e->var != NULL && e->var->static_global == NULL) {
                if (e->var->id >= nc->var_count) {
                    if (nc->emit_diags) {
                        (void)sc_errorf(nc->sc, 18u, e->loc, true,
                                        "split this function into smaller helper functions",
                                        "local variable '%s' exceeds Safe C nullability tracking table",
                                        e->var->name.ptr != NULL ? e->var->name.ptr : "");
                    }
                } else if (!bs_get(s->init_bits, nc->var_count, e->var->id)) {
                    if (nc->emit_diags) {
                        uint32_t ecode = var_is_must_init(e->var) ? 211u : 18u;
                        (void)sc_errorf(nc->sc, ecode, e->loc, false,
                                        "initialize the variable at declaration before reading it",
                                        "use of possibly uninitialized %slocal variable '%s'",
                                        var_is_must_init(e->var) ? "_Must_init " : "",
                                        e->var->name.ptr != NULL ? e->var->name.ptr : "");
                    }
                }
            }
            break;

        case EXPR_GLOBAL:
            /* Soundness backstop (Lean Finding 3): reading a _Nonnull global pointer
             * gets a runtime null check in case it was zero-initialized, except when
             * solely testing it against NULL (`p != NULL`). */
            if (nc->emit_diags && !is_lval_write && !is_null_test_op &&
                e->type != NULL && e->type->kind == TY_PTR &&
                !sc_type_is_nullable(e->type)) {
                ((ZeusExpr *)(uintptr_t)e)->safec_flags |= SC_EXPR_NEEDS_NULL_TRAP;
            }
            break;

        case EXPR_MEMBER:
            if (e->member.is_arrow) {
                transfer_expr(nc, s, e->member.base, false);
                if (nc->emit_diags && expr_is_nullable(nc, s, e->member.base)) {
                    (void)sc_error(nc->sc, 20u, e->loc, false,
                                   "dereference of possibly-null pointer via '->'",
                                   "check 'if (p != NULL)' before accessing 'p->field'");
                }
                if (!is_lval_write && nc->emit_diags) {
                    const ZeusVar *opv = extract_out_param_root(e->member.base);
                    if (opv != NULL && ((s->out_written_mask >> opv->param_idx) & UINT64_C(1)) == 0u) {
                        (void)sc_errorf(nc->sc, 207u, e->loc, false,
                                        "write to the _Out parameter before reading through it, or use _Inout",
                                        "reading _Out parameter '%s' before it has been written",
                                        opv->name.ptr != NULL ? opv->name.ptr : "");
                    }
                }
            } else {
                transfer_expr(nc, s, e->member.base, is_lval_write);
            }
            /* Soundness backstop (Lean Findings 1 & 3): reading a _Nonnull pointer field
             * marks readIsNullChecked so ir_build emits a runtime null check, unless already
             * flow-sensitively refined non-null on all reaching paths or solely tested vs NULL! */
            if (nc->emit_diags && !is_lval_write && !is_null_test_op &&
                e->type != NULL && e->type->kind == TY_PTR &&
                !sc_type_is_nullable(e->type)) {
                MemberKey mk;
                if (!(extract_member_path(e, &mk) &&
                      member_list_has(s->narrowed_m, s->narrowed_m_cnt, &mk))) {
                    ((ZeusExpr *)(uintptr_t)e)->safec_flags |= SC_EXPR_NEEDS_NULL_TRAP;
                }
            }
            break;

        case EXPR_UNARY:
            if (e->unary.op == UN_DEREF) {
                transfer_expr(nc, s, e->unary.operand, false);
                if (nc->emit_diags && expr_is_nullable(nc, s, e->unary.operand)) {
                    (void)sc_error(nc->sc, 20u, e->loc, false,
                                   "dereference of possibly-null pointer",
                                   "check 'if (p != NULL)' before dereferencing");
                }
                if (!is_lval_write && nc->emit_diags) {
                    const ZeusVar *opv = extract_out_param_root(e->unary.operand);
                    if (opv != NULL && ((s->out_written_mask >> opv->param_idx) & UINT64_C(1)) == 0u) {
                        (void)sc_errorf(nc->sc, 207u, e->loc, false,
                                        "write to the _Out parameter before reading through it, or use _Inout",
                                        "reading _Out parameter '%s' before it has been written",
                                        opv->name.ptr != NULL ? opv->name.ptr : "");
                    }
                }
                /* Soundness backstop: reading a _Nonnull pointer via deref/subscript
                 * (e.g. arr[i] or *pp) gets a runtime null trap in case the element was zeroed,
                 * unless already narrowed non-null via deref_narrowed_bits (`while (*cur != NULL)`)
                 * or solely tested against NULL. */
                if (nc->emit_diags && !is_lval_write && !is_null_test_op &&
                    e->type != NULL && e->type->kind == TY_PTR &&
                    !sc_type_is_nullable(e->type)) {
                    const ZeusExpr *du = e->unary.operand;
                    while (du != NULL && du->kind == EXPR_CAST && du->cast.is_implicit) {
                        du = du->cast.operand;
                    }
                    bool deref_proved = (du != NULL && du->kind == EXPR_VAR && du->var != NULL &&
                                         du->var->static_global == NULL &&
                                         bs_get(s->deref_narrowed_bits, nc->var_count, du->var->id));
                    if (!deref_proved) {
                        ((ZeusExpr *)(uintptr_t)e)->safec_flags |= SC_EXPR_NEEDS_NULL_TRAP;
                    }
                }
            } else if (e->unary.op == UN_ADDR) {
                /* Taking &local initializes local (out-param idiom); if local pointer was
                 * uninitialized or _Nullable, mark it nullable (cannot assume non-null yet).
                 * Reject taking address of an uninitialized struct _Interface local directly
                 * (call sites with _Inits/_Out pre-mark it initialized before calling transfer_expr). */
                if (e->unary.operand != NULL && e->unary.operand->kind == EXPR_VAR &&
                    e->unary.operand->var != NULL && e->unary.operand->var->static_global == NULL) {
                    const ZeusVar *lv = e->unary.operand->var;
                    uint32_t vid = lv->id;
                    bool was_init = bs_get(s->init_bits, nc->var_count, vid);
                    if (!was_init && sc_type_contains_interface(lv->type, 0u)) {
                        if (nc->emit_diags) {
                            (void)sc_errorf(
                                nc->sc, 18u, e->loc, false,
                                "initialize the _Interface variable via _Make_interface() or '= { NULL, NULL }' before taking its address",
                                "taking address of uninitialized local '%s' containing _Interface",
                                lv->name.ptr != NULL ? lv->name.ptr : "");
                        }
                    } else {
                        bs_set(s->init_bits, nc->var_count, vid);
                        bs_clr(s->must_init_pending, nc->var_count, vid);
                        if (e->unary.operand->type != NULL && e->unary.operand->type->kind == TY_PTR &&
                            (!was_init || sc_type_is_nullable(e->unary.operand->type))) {
                            state_unnarrow_var(s, nc->var_count, vid, true);
                        }
                    }
                } else {
                    transfer_expr(nc, s, e->unary.operand, true);
                }
            } else if (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) {
                transfer_expr(nc, s, e->unary.operand, false);
                if (nc->emit_diags && e->type != NULL && e->type->kind == TY_PTR &&
                    expr_is_nullable(nc, s, e->unary.operand)) {
                    (void)sc_error(nc->sc, 21u, e->loc, false,
                                   "pointer arithmetic on possibly-null pointer",
                                   "check 'if (p != NULL)' before incrementing/decrementing");
                }
            } else if (e->unary.op == UN_LOGNOT) {
                bool op_ptr = (e->unary.operand != NULL && e->unary.operand->type != NULL &&
                               e->unary.operand->type->kind == TY_PTR);
                transfer_expr_ex(nc, s, e->unary.operand, false, op_ptr);
            } else {
                transfer_expr(nc, s, e->unary.operand, false);
            }
            break;

        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            transfer_expr(nc, s, e->unary.operand, false);
            if (nc->emit_diags && e->type != NULL && e->type->kind == TY_PTR &&
                expr_is_nullable(nc, s, e->unary.operand)) {
                (void)sc_error(nc->sc, 21u, e->loc, false,
                               "pointer arithmetic on possibly-null pointer",
                               "check 'if (p != NULL)' before incrementing/decrementing");
            }
            break;

        case EXPR_BINARY:
            if (e->binary.op == BIN_LOGAND || e->binary.op == BIN_LOGOR) {
                bool l_ptr = (e->binary.lhs != NULL && e->binary.lhs->type != NULL &&
                              e->binary.lhs->type->kind == TY_PTR);
                bool r_ptr = (e->binary.rhs != NULL && e->binary.rhs->type != NULL &&
                              e->binary.rhs->type->kind == TY_PTR);
                transfer_expr_ex(nc, s, e->binary.lhs, false, l_ptr);
                NullState rhs_s;
                null_state_alloc(nc->sc->arena, &rhs_s, nc->words);
                null_state_copy(&rhs_s, s, nc->words);
                apply_branch_edge(&rhs_s, nc->var_count, e->binary.lhs, e->binary.op == BIN_LOGAND);
                transfer_expr_ex(nc, &rhs_s, e->binary.rhs, false, r_ptr);
                if (sc_expr_is_noreturn(e->binary.rhs)) {
                    apply_branch_edge(s, nc->var_count, e->binary.lhs, e->binary.op == BIN_LOGOR);
                } else {
                    (void)state_join(s, &rhs_s, nc->words);
                }
                break;
            }
            if (e->binary.op == BIN_EQ || e->binary.op == BIN_NE) {
                bool lhs_null_cmp = is_null_const(e->binary.rhs) && e->binary.lhs != NULL &&
                                    e->binary.lhs->type != NULL && e->binary.lhs->type->kind == TY_PTR;
                bool rhs_null_cmp = is_null_const(e->binary.lhs) && e->binary.rhs != NULL &&
                                    e->binary.rhs->type != NULL && e->binary.rhs->type->kind == TY_PTR;
                transfer_expr_ex(nc, s, e->binary.lhs, false, lhs_null_cmp);
                transfer_expr_ex(nc, s, e->binary.rhs, false, rhs_null_cmp);
                break;
            }
            transfer_expr(nc, s, e->binary.lhs, false);
            transfer_expr(nc, s, e->binary.rhs, false);
            if (nc->emit_diags && (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) &&
                e->type != NULL && e->type->kind == TY_PTR) {
                const ZeusExpr *pe = (e->binary.lhs->type != NULL && e->binary.lhs->type->kind == TY_PTR)
                                        ? e->binary.lhs : e->binary.rhs;
                if (expr_is_nullable(nc, s, pe)) {
                    (void)sc_error(nc->sc, 21u, e->loc, false,
                                   "pointer arithmetic on possibly-null pointer",
                                   "check 'if (p != NULL)' before offsetting the pointer");
                }
            }
            break;

        case EXPR_ASSIGN: {
            bool rhs_null_before = expr_is_nullable(nc, s, e->assign.rhs);
            transfer_expr(nc, s, e->assign.rhs, false);
            if (e->assign.is_compound) {
                transfer_expr(nc, s, e->assign.lhs, false);
                if (nc->emit_diags && e->type != NULL && e->type->kind == TY_PTR &&
                    expr_is_nullable(nc, s, e->assign.lhs)) {
                    (void)sc_error(nc->sc, 21u, e->loc, false,
                                   "pointer arithmetic on possibly-null pointer",
                                   "check 'if (p != NULL)' before offsetting");
                }
                break;
            }
            const ZeusExpr *lhs = e->assign.lhs;
            if (lhs->kind == EXPR_VAR && lhs->var != NULL && lhs->var->static_global == NULL) {
                if (e->assign.rhs != NULL && e->assign.rhs->kind == EXPR_SAFEC_TAKE) {
                    bs_set(s->init_bits, nc->var_count, lhs->var->id);
                    bs_clr(s->must_init_pending, nc->var_count, lhs->var->id);
                    state_clear_var_relations(s, lhs->var->id);
                    bs_clr(s->deref_narrowed_bits, nc->var_count, lhs->var->id);
                    if (lhs->type != NULL && lhs->type->kind == TY_PTR) {
                        if (!rhs_null_before) {
                            bs_set(s->narrowed_bits, nc->var_count, lhs->var->id);
                            bs_clr(s->nullable_bits, nc->var_count, lhs->var->id);
                        } else {
                            bs_clr(s->narrowed_bits, nc->var_count, lhs->var->id);
                            bs_set(s->nullable_bits, nc->var_count, lhs->var->id);
                            if (nc->emit_diags && !sc_type_is_nullable(lhs->type)) {
                                (void)sc_error(nc->sc, 22u, e->loc, false,
                                               "assigning possibly-null pointer to non-null variable",
                                               "check 'if (p != NULL)' before _Take() or annotate _Nullable");
                            }
                        }
                    }
                } else {
                    record_var_assign_facts(nc, s, lhs->var->id, lhs->type, e->assign.rhs);
                }
            } else {
                transfer_expr(nc, s, lhs, true);
                /* Non-compound write through an _Out parameter satisfies its write obligation */
                if (lhs->kind == EXPR_UNARY && lhs->unary.op == UN_DEREF) {
                    const ZeusVar *opv = extract_out_param_root(lhs->unary.operand);
                    if (opv != NULL) {
                        s->out_written_mask |= (UINT64_C(1) << opv->param_idx);
                    }
                } else if (lhs->kind == EXPR_MEMBER && lhs->member.is_arrow) {
                    const ZeusVar *opv = extract_out_param_root(lhs->member.base);
                    if (opv != NULL) {
                        s->out_written_mask |= (UINT64_C(1) << opv->param_idx);
                    }
                }
                /* Check nullability for ALL pointer lvalues (arrays, derefs, globals, nested fields) */
                if (lhs->type != NULL && lhs->type->kind == TY_PTR &&
                    rhs_null_before && nc->emit_diags && !sc_type_is_nullable(lhs->type)) {
                    (void)sc_error(nc->sc, 22u, e->loc, false,
                                   "storing possibly-null pointer into non-null location",
                                   "check for NULL first or annotate the target pointer type _Nullable");
                }
                /* Invalidate narrowed fields & address-taken locals on indirect writes.
                 * In Safe C, byte-view/pointer-punning casts to non-POD structs are forbidden,
                 * so an indirect scalar non-pointer write (e.g. t->buf[i] = ch) cannot overwrite
                 * a pointer member; only pointer/aggregate indirect writes can. */
                if (lhs->kind == EXPR_UNARY && lhs->unary.op == UN_DEREF) {
                    if (lhs->type == NULL || lhs->type->kind == TY_PTR ||
                        lhs->type->kind == TY_STRUCT || lhs->type->kind == TY_UNION ||
                        lhs->type->kind == TY_ARRAY || lhs->type->kind == TY_VECTOR) {
                        state_invalidate_members(s, NULL);
                        memset(s->deref_narrowed_bits, 0, sizeof(uint64_t) * (size_t)nc->words);
                    }
                    if (lhs->type != NULL && lhs->type->kind == TY_PTR) {
                        state_unnarrow_all_addr_targets(s, nc->var_count, nc->words);
                        if (!rhs_null_before && lhs->unary.operand != NULL &&
                            lhs->unary.operand->kind == EXPR_VAR &&
                            lhs->unary.operand->var != NULL &&
                            lhs->unary.operand->var->static_global == NULL) {
                            bs_set(s->deref_narrowed_bits, nc->var_count,
                                   lhs->unary.operand->var->id);
                        }
                    } else if (lhs->unary.operand != NULL &&
                               lhs->unary.operand->kind == EXPR_VAR &&
                               lhs->unary.operand->var != NULL) {
                        uint32_t ppid = lhs->unary.operand->var->id;
                        for (uint32_t i = 0u; i < s->addr_cnt; i++) {
                            if (s->addrs[i].ptr_var == ppid) {
                                state_unnarrow_var(s, nc->var_count, s->addrs[i].target_var, true);
                            }
                        }
                    }
                } else if (lhs->kind == EXPR_MEMBER) {
                    const ZeusField *wf = lhs->member.field;
                    bool kills_all = (wf == NULL ||
                                      (wf->type != NULL &&
                                       (wf->type->kind == TY_STRUCT ||
                                        wf->type->kind == TY_UNION ||
                                        wf->type->kind == TY_ARRAY ||
                                        wf->type->kind == TY_VECTOR)));
                    if (kills_all || (wf != NULL && wf->type != NULL && wf->type->kind == TY_PTR)) {
                        memset(s->deref_narrowed_bits, 0, sizeof(uint64_t) * (size_t)nc->words);
                    }
                    if (kills_all) {
                        const ZeusVar *lv = extract_local_nonarrow_root(lhs);
                        if (lv != NULL && lv->type != NULL &&
                            (lv->type->kind == TY_STRUCT || lv->type->kind == TY_UNION) &&
                            !null_var_is_addr_taken(s, lv->id)) {
                            state_invalidate_members_of_root(s, lv->id, NULL);
                        } else {
                            state_invalidate_members(s, NULL);
                        }
                    } else {
                        state_invalidate_members(s, wf);
                    }
                    MemberKey mk;
                    if (extract_member_path(lhs, &mk) &&
                        lhs->type != NULL && lhs->type->kind == TY_PTR && !rhs_null_before) {
                        member_list_add(s->narrowed_m, &s->narrowed_m_cnt, &mk);
                    }
                }
            }
            break;
        }

        case EXPR_SAFEC_TAKE: {
            const ZeusExpr *lv = e->safec_take.lval;
            transfer_expr(nc, s, lv, false);
            if (nc->emit_diags && lv != NULL && lv->type != NULL &&
                lv->type->kind == TY_PTR && !sc_type_is_nullable(lv->type)) {
                const char *hint = (lv->kind == EXPR_VAR && sc_type_is_owned(lv->type))
                                       ? "move non-_Nullable _Owned variables directly without _Take() (e.g. 'dst = p' or 'free(p)'), or declare '_Nullable' if _Take() is needed"
                                       : "declare the variable or field as '_Nullable' before using _Take()";
                (void)sc_error(nc->sc, 23u, e->loc, false,
                               "'_Take' leaves null behind, so its operand must be declared '_Nullable'",
                               hint);
            }
            /* _Take(p) sets p = NULL! */
            if (lv != NULL && lv->kind == EXPR_VAR && lv->var != NULL &&
                lv->var->static_global == NULL) {
                state_clear_var_relations(s, lv->var->id);
                bs_clr(s->deref_narrowed_bits, nc->var_count, lv->var->id);
                state_unnarrow_var(s, nc->var_count, lv->var->id, true);
            } else if (lv != NULL && lv->kind == EXPR_MEMBER) {
                state_invalidate_members(s, lv->member.field);
                memset(s->deref_narrowed_bits, 0, sizeof(uint64_t) * (size_t)nc->words);
            } else if (lv != NULL && lv->kind == EXPR_UNARY && lv->unary.op == UN_DEREF) {
                state_invalidate_members(s, NULL);
                memset(s->deref_narrowed_bits, 0, sizeof(uint64_t) * (size_t)nc->words);
                state_unnarrow_all_addr_targets(s, nc->var_count, nc->words);
            }
            break;
        }

        case EXPR_CAST: {
            /* Standard C idiom `(void)var;` suppresses unused-var warnings without reading value */
            if (e->type != NULL && e->type->kind == TY_VOID && !e->cast.is_implicit &&
                e->cast.operand != NULL && e->cast.operand->kind == EXPR_VAR) {
                break;
            }
            bool prop_null_test = (e->cast.is_implicit && is_null_test_op) ||
                                  (e->type != NULL && e->type->kind == TY_BOOL &&
                                   e->cast.operand != NULL && e->cast.operand->type != NULL &&
                                   e->cast.operand->type->kind == TY_PTR);
            transfer_expr_ex(nc, s, e->cast.operand, false, prop_null_test);
            break;
        }

        case EXPR_TERNARY: {
            bool c_ptr = (e->ternary.cond != NULL && e->ternary.cond->type != NULL &&
                          e->ternary.cond->type->kind == TY_PTR);
            transfer_expr_ex(nc, s, e->ternary.cond, false, c_ptr);
            bool then_nr = sc_expr_is_noreturn(e->ternary.then_expr);
            bool else_nr = sc_expr_is_noreturn(e->ternary.else_expr);
            NullState ts;
            NullState fs;
            null_state_alloc(nc->sc->arena, &ts, nc->words);
            null_state_alloc(nc->sc->arena, &fs, nc->words);
            null_state_copy(&ts, s, nc->words);
            null_state_copy(&fs, s, nc->words);
            apply_branch_edge(&ts, nc->var_count, e->ternary.cond, true);
            apply_branch_edge(&fs, nc->var_count, e->ternary.cond, false);
            transfer_expr(nc, &ts, e->ternary.then_expr, false);
            transfer_expr(nc, &fs, e->ternary.else_expr, false);
            if (then_nr && !else_nr) {
                null_state_copy(s, &fs, nc->words);
            } else if (else_nr && !then_nr) {
                null_state_copy(s, &ts, nc->words);
            } else {
                null_state_copy(s, &ts, nc->words);
                (void)state_join(s, &fs, nc->words);
            }
            break;
        }

        case EXPR_COMMA:
            transfer_expr(nc, s, e->comma.lhs, false);
            transfer_expr(nc, s, e->comma.rhs, false);
            break;

        case EXPR_COMPOUND_LIT:
            transfer_init(nc, s, e->compound_lit.init);
            break;

        case EXPR_STMT_EXPR:
            if (e->stmt_expr.block != NULL) {
                transfer_stmt_expr_stmt(nc, s, e->stmt_expr.block, 0u);
            }
            if (e->stmt_expr.result != NULL) {
                transfer_expr(nc, s, e->stmt_expr.result, false);
            }
            break;

        case EXPR_VA_ARG:
            /* va_arg(ap, T) mutates va_list ap; do not emit false [SC0018] on ap itself
             * while still validating pointer dereferences (e.g. p->ap). */
            transfer_expr(nc, s, e->va_arg_expr.ap, true);
            break;

        case EXPR_SAFEC_INTRINSIC:
            transfer_expr(nc, s, e->safec_intr.arg0, false);
            transfer_expr(nc, s, e->safec_intr.arg1, false);
            transfer_expr(nc, s, e->safec_intr.arg2, false);
            if (nc->emit_diags && e->safec_intr.intr_kind == SC_INTR_MAKE_INTERFACE &&
                e->type != NULL && sc_type_is_interface(e->type)) {
                const ZeusType *ic = e->type->canon != NULL ? e->type->canon : e->type;
                if (ic->fields != NULL && ic->fields->next != NULL) {
                    if (e->safec_intr.arg0 != NULL && !sc_type_is_nullable(ic->fields->type) &&
                        expr_is_nullable(nc, s, e->safec_intr.arg0)) {
                        (void)sc_error(nc->sc, 22u, e->safec_intr.arg0->loc, false,
                                       "passing possibly-null vtable pointer to _Make_interface()",
                                       "check 'if (vt != NULL)' before constructing the interface");
                    }
                    if (e->safec_intr.arg1 != NULL && !sc_type_is_nullable(ic->fields->next->type) &&
                        expr_is_nullable(nc, s, e->safec_intr.arg1)) {
                        (void)sc_error(nc->sc, 22u, e->safec_intr.arg1->loc, false,
                                       "passing possibly-null implementation pointer to _Make_interface()",
                                       "check 'if (impl != NULL)' before constructing the interface");
                    }
                }
            }
            break;

        case EXPR_CALL: {
            transfer_expr(nc, s, e->call.callee, false);
            const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                    ? e->call.callee->func_ref : NULL;
            const ZeusType *ft = NULL;
            if (cf != NULL) { ft = cf->type; }
            else if (e->call.callee != NULL && e->call.callee->type != NULL) {
                ft = (e->call.callee->type->kind == TY_PTR) ? e->call.callee->type->base : e->call.callee->type;
            }
            bool is_va_init_call = false;
            bool is_va_end_call = false;
            if (cf != NULL && cf->name.ptr != NULL) {
                const char *cn = cf->name.ptr;
                if (strcmp(cn, "__builtin_va_start") == 0 ||
                    strcmp(cn, "__builtin_va_copy") == 0 ||
                    strcmp(cn, "va_start") == 0 ||
                    strcmp(cn, "va_copy") == 0) {
                    is_va_init_call = true;
                } else if (strcmp(cn, "__builtin_va_end") == 0 ||
                           strcmp(cn, "va_end") == 0) {
                    is_va_end_call = true;
                }
            }
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                const ZeusExpr *ae = e->call.args[i];
                if (i == 0u && (is_va_init_call || is_va_end_call)) {
                    const ZeusExpr *va_raw = ae;
                    while (va_raw != NULL && va_raw->kind == EXPR_CAST) {
                        va_raw = va_raw->cast.operand;
                    }
                    if (va_raw != NULL && va_raw->kind == EXPR_UNARY && va_raw->unary.op == UN_ADDR) {
                        va_raw = va_raw->unary.operand;
                    }
                    if (is_va_init_call && va_raw != NULL && va_raw->kind == EXPR_VAR &&
                        va_raw->var != NULL && va_raw->var->static_global == NULL &&
                        va_raw->var->id < nc->var_count) {
                        bs_set(s->init_bits, nc->var_count, va_raw->var->id);
                        bs_clr(s->must_init_pending, nc->var_count, va_raw->var->id);
                        if (va_raw->var->type != NULL && va_raw->var->type->kind == TY_PTR) {
                            state_narrow_var(s, nc->var_count, va_raw->var->id);
                        }
                    }
                    transfer_expr(nc, s, ae, true);
                    continue;
                }
                bool arg_null = expr_is_nullable(nc, s, ae);
                /* ZEUS-030 / ZEUS-053.4: Reject passing &uninit_local when the local is a
                 * struct/union containing _Owned fields, UNLESS the parameter is annotated
                 * `_Inits` (dual of `_Empties`, which initializes the struct from scratch). */
                bool param_is_inits = (ft != NULL && ft->kind == TY_FUNC && i < ft->param_count &&
                                       ft->param_types[i] != NULL &&
                                       ft->param_types[i]->safec != NULL &&
                                       (ft->param_types[i]->safec->is_inits ||
                                        ft->param_types[i]->safec->is_inits_on_zero ||
                                        ft->param_types[i]->safec->param_flow == SC_FLOW_OUT));
                const ZeusVar *inits_local_var = NULL;
                /* Passing an _Out param directly to a callee's _Out/_Inits param or memset/memcpy writes it */
                {
                    const ZeusVar *opv = extract_out_param_root(ae);
                    bool writes_arg = param_is_inits ||
                                      (i == 0u && cf != NULL && cf->name.ptr != NULL &&
                                       (strcmp(cf->name.ptr, "memcpy") == 0 ||
                                        strcmp(cf->name.ptr, "memmove") == 0 ||
                                        strcmp(cf->name.ptr, "memset") == 0));
                    if (opv != NULL && writes_arg) {
                        s->out_written_mask |= (UINT64_C(1) << opv->param_idx);
                    }
                }
                {
                    const ZeusExpr *raw_ae = ae;
                    while (raw_ae != NULL && raw_ae->kind == EXPR_CAST) {
                        raw_ae = raw_ae->cast.operand;
                    }
                    if (raw_ae != NULL && raw_ae->kind == EXPR_UNARY &&
                        raw_ae->unary.op == UN_ADDR &&
                        raw_ae->unary.operand != NULL &&
                        raw_ae->unary.operand->kind == EXPR_VAR &&
                        raw_ae->unary.operand->var != NULL &&
                        raw_ae->unary.operand->var->static_global == NULL) {
                        const ZeusVar *lv = raw_ae->unary.operand->var;
                        if (param_is_inits) {
                            inits_local_var = lv;
                        } else if (nc->emit_diags && lv->id < nc->var_count &&
                                   !bs_get(s->init_bits, nc->var_count, lv->id) &&
                                   var_is_must_init(lv)) {
                            (void)sc_errorf(
                                nc->sc, 211u, ae->loc, false,
                                "initialize the _Must_init variable before passing its address (or annotate parameter _Out/_Inits)",
                                "passing address of uninitialized _Must_init local '%s' to '%s'",
                                lv->name.ptr != NULL ? lv->name.ptr : "",
                                (cf != NULL && cf->name.ptr != NULL) ? cf->name.ptr : "<fn>");
                        } else if (nc->emit_diags && lv->id < nc->var_count &&
                                   !bs_get(s->init_bits, nc->var_count, lv->id) &&
                                   lv->type != NULL &&
                                   (lv->type->kind == TY_STRUCT || lv->type->kind == TY_UNION) &&
                                   sc_type_contains_owned(lv->type, 0u)) {
                            (void)sc_errorf(
                                nc->sc, 18u, ae->loc, false,
                                "zero-initialize the struct at declaration (e.g. '= { 0 }') before passing its address",
                                "passing address of uninitialized local '%s' containing _Owned fields to '%s'",
                                lv->name.ptr != NULL ? lv->name.ptr : "",
                                (cf != NULL && cf->name.ptr != NULL) ? cf->name.ptr : "<fn>");
                        }
                    }
                }
                if (inits_local_var != NULL && inits_local_var->id < nc->var_count) {
                    bs_set(s->init_bits, nc->var_count, inits_local_var->id);
                    bs_clr(s->must_init_pending, nc->var_count, inits_local_var->id);
                }
                transfer_expr(nc, s, ae, false);
                if (nc->emit_diags && ft != NULL && ft->kind == TY_FUNC && i < ft->param_count &&
                    ft->param_types[i] != NULL && ft->param_types[i]->kind == TY_PTR &&
                    !param_accepts_null(nc->sc, cf, i, ft->param_types[i]) && arg_null) {
                    (void)sc_errorf(nc->sc, 22u, ae->loc, false,
                                    "check 'if (arg != NULL)' before the call or annotate the parameter _Nullable",
                                    "passing possibly-null pointer to non-null parameter %u of '%s'",
                                    i + 1u,
                                    (cf != NULL && cf->name.ptr != NULL) ? cf->name.ptr : "<fn>");
                }
                /* Passing pp (where pp = &p) to a function invalidates p's narrowing */
                if (ae->kind == EXPR_VAR && ae->var != NULL) {
                    for (uint32_t k = 0u; k < s->addr_cnt; k++) {
                        if (s->addrs[k].ptr_var == ae->var->id) {
                            state_unnarrow_var(s, nc->var_count, s->addrs[k].target_var, true);
                        }
                    }
                }
            }
            /* Any non-pure call can mutate heap/struct fields and escaped address-taken pointers */
            const ScFuncSummary *csum = sc_get_func_summary(nc->sc, cf);
            const ZeusSafeCUserContract *uc =
                (cf != NULL && cf->name.ptr != NULL && nc->sc != NULL && nc->sc->user_contracts != NULL)
                    ? zeus_safec_user_contract_find(nc->sc->user_contracts, cf->name.ptr)
                    : NULL;
            const ZeusSafeCOsContract *osc =
                (cf != NULL && cf->name.ptr != NULL)
                    ? zeus_safec_os_contract_find(null_normalize_libc_alias(cf->name.ptr))
                    : NULL;
            bool is_pure_call = (cf != NULL &&
                                 ((csum != NULL && csum->reads_only) ||
                                  (csum == NULL && cf->safec != NULL && (cf->safec->is_pure || cf->safec->is_const_fn)) ||
                                  (cf->name.ptr != NULL && sc_libc_is_pure(cf->name.ptr)) ||
                                  (uc != NULL && (uc->flags & (SC_CONTRACT_FLAG_PURE | SC_CONTRACT_FLAG_READS_ONLY)) != 0u) ||
                                  (osc != NULL && (osc->flags & (SC_OS_PURE | SC_OS_READS_ONLY)) != 0u)));
            if (!is_pure_call) {
                memset(s->deref_narrowed_bits, 0, sizeof(uint64_t) * (size_t)nc->words);
                for (uint32_t k = 0u; k < s->narrowed_m_cnt; k++) {
                    if (!call_can_preserve_member_root(nc->sc, nc->cfg, s, e, cf, s->narrowed_m[k].root_var)) {
                        s->narrowed_m[k] = s->narrowed_m[--s->narrowed_m_cnt];
                        k--;
                    }
                }
                for (uint32_t k = 0u; k < s->guard_cnt; k++) {
                    if (s->guards[k].is_member &&
                        !call_can_preserve_member_root(nc->sc, nc->cfg, s, e, cf, s->guards[k].target_var)) {
                        s->guards[k] = s->guards[--s->guard_cnt];
                        k--;
                    }
                }
                for (uint32_t k = 0u; k < s->alias_cnt; k++) {
                    if (s->aliases[k].is_member &&
                        !call_can_preserve_member_root(nc->sc, nc->cfg, s, e, cf, s->aliases[k].src_var)) {
                        s->aliases[k] = s->aliases[--s->alias_cnt];
                        k--;
                    }
                }
                if (s->has_untracked_addr) {
                    state_unnarrow_all_addr_targets(s, nc->var_count, nc->words);
                }
            }
            break;
        }
    }
}

static void transfer_stmt_expr_stmt(NullCtx *nc, NullState *s, const ZeusStmt *st, uint32_t depth) {
    if (st == NULL || depth > 16u) { return; }
    bool saved_u = nc->sc->in_unsafe;
    uint32_t saved_uid = nc->sc->active_unsafe_id;
    if ((st->safec_flags & SC_STMT_UNSAFE) != 0u) {
        nc->sc->in_unsafe = true;
        nc->sc->active_unsafe_id = st->unsafe_region_id;
    }
    switch (st->kind) {
        case STMT_BLOCK:
            for (const ZeusStmt *sub = st->block.first; sub != NULL; sub = sub->next) {
                transfer_stmt_expr_stmt(nc, s, sub, depth + 1u);
            }
            break;
        case STMT_VAR_DECL:
            if (st->var_decl.var != NULL && st->var_decl.var->static_global == NULL) {
                const ZeusVar *v = st->var_decl.var;
                if (st->var_decl.init != NULL) {
                    transfer_init(nc, s, st->var_decl.init);
                    if (st->var_decl.init->kind == INIT_EXPR) {
                        record_var_assign_facts(nc, s, v->id, v->type, st->var_decl.init->expr);
                    } else if (v->id < nc->var_count) {
                        bs_set(s->init_bits, nc->var_count, v->id);
                        bs_clr(s->must_init_pending, nc->var_count, v->id);
                    }
                } else if (v->id < nc->var_count) {
                    if (var_is_must_init(v)) {
                        bs_set(s->must_init_pending, nc->var_count, v->id);
                    }
                    if (v->type != NULL && v->type->kind == TY_PTR && sc_type_is_nullable(v->type)) {
                        bs_set(s->nullable_bits, nc->var_count, v->id);
                        bs_clr(s->narrowed_bits, nc->var_count, v->id);
                    }
                }
            }
            break;
        case STMT_EXPR:
            if (st->expr != NULL) { transfer_expr(nc, s, st->expr, false); }
            break;
        case STMT_IF: {
            bool c_ptr = (st->if_stmt.cond != NULL && st->if_stmt.cond->type != NULL &&
                          st->if_stmt.cond->type->kind == TY_PTR);
            transfer_expr_ex(nc, s, st->if_stmt.cond, false, c_ptr);
            NullState ts;
            NullState fs;
            null_state_alloc(nc->sc->arena, &ts, nc->words);
            null_state_alloc(nc->sc->arena, &fs, nc->words);
            null_state_copy(&ts, s, nc->words);
            null_state_copy(&fs, s, nc->words);
            apply_branch_edge(&ts, nc->var_count, st->if_stmt.cond, true);
            apply_branch_edge(&fs, nc->var_count, st->if_stmt.cond, false);
            transfer_stmt_expr_stmt(nc, &ts, st->if_stmt.then_stmt, depth + 1u);
            if (st->if_stmt.else_stmt != NULL) {
                transfer_stmt_expr_stmt(nc, &fs, st->if_stmt.else_stmt, depth + 1u);
            }
            null_state_copy(s, &ts, nc->words);
            (void)state_join(s, &fs, nc->words);
            break;
        }
        case STMT_WHILE:
        case STMT_DO_WHILE: {
            if (st->loop.cond != NULL) {
                bool c_ptr = (st->loop.cond->type != NULL && st->loop.cond->type->kind == TY_PTR);
                transfer_expr_ex(nc, s, st->loop.cond, false, c_ptr);
            }
            NullState ls;
            null_state_alloc(nc->sc->arena, &ls, nc->words);
            null_state_copy(&ls, s, nc->words);
            if (st->loop.cond != NULL) {
                apply_branch_edge(&ls, nc->var_count, st->loop.cond, true);
            }
            transfer_stmt_expr_stmt(nc, &ls, st->loop.body, depth + 1u);
            (void)state_join(s, &ls, nc->words);
            break;
        }
        case STMT_FOR:
            for (const ZeusStmt *is = st->for_stmt.init; is != NULL; is = is->next) {
                transfer_stmt_expr_stmt(nc, s, is, depth + 1u);
            }
            if (st->for_stmt.cond != NULL) {
                bool c_ptr = (st->for_stmt.cond->type != NULL && st->for_stmt.cond->type->kind == TY_PTR);
                transfer_expr_ex(nc, s, st->for_stmt.cond, false, c_ptr);
            }
            transfer_stmt_expr_stmt(nc, s, st->for_stmt.body, depth + 1u);
            if (st->for_stmt.post != NULL) {
                transfer_expr(nc, s, st->for_stmt.post, false);
            }
            break;
        case STMT_SWITCH:
            if (st->switch_stmt.cond != NULL) { transfer_expr(nc, s, st->switch_stmt.cond, false); }
            transfer_stmt_expr_stmt(nc, s, st->switch_stmt.body, depth + 1u);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            transfer_stmt_expr_stmt(nc, s, st->case_stmt.body, depth + 1u);
            break;
        case STMT_LABEL:
            transfer_stmt_expr_stmt(nc, s, st->label_stmt.body, depth + 1u);
            break;
        case STMT_RETURN:
            if (st->ret.value != NULL) { transfer_expr(nc, s, st->ret.value, false); }
            break;
        default:
            break;
    }
    nc->sc->in_unsafe = saved_u;
    nc->sc->active_unsafe_id = saved_uid;
}

static void analyze_func_init_null(ScContext *sc, const ScCfg *cfg,
                                   bool *inferred_nonnull_ret, uint32_t func_cap) {
    if (cfg == NULL || cfg->block_count == 0u) { return; }
    const ZeusFunc *fn = cfg->func;
    if (cfg->var_count > SC_NULL_SANITY_MAX_VARS) {
        (void)sc_errorf(sc, 18u, fn->loc, true,
                        "split this function into smaller helper functions",
                        "function '%s' has %u local variables, exceeding Safe C nullability analysis limit (%u)",
                        fn->name.ptr != NULL ? fn->name.ptr : "<anon>",
                        cfg->var_count, SC_NULL_SANITY_MAX_VARS);
        return;
    }

    uint32_t nb = cfg->block_count;
    uint32_t var_count = cfg->var_count;
    uint32_t words = (var_count + 63u) / 64u;
    if (words == 0u) { words = 1u; }

    NullState *in_st = ZEUS_ARENA_NEW_ARRAY(sc->arena, NullState, nb);
    for (uint32_t b = 0u; b < nb; b++) {
        null_state_alloc(sc->arena, &in_st[b], words);
    }
    NullState entry;
    null_state_alloc(sc->arena, &entry, words);
    entry.reachable = true;

    /* Initialize parameters */
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        const ZeusVar *pv = fn->params[i];
        if (pv == NULL || pv->id >= var_count) { continue; }
        bs_set(entry.init_bits, var_count, pv->id);
        if (pv->type != NULL && pv->type->kind == TY_PTR) {
            if (sc_type_is_nullable(pv->type)) {
                bs_set(entry.nullable_bits, var_count, pv->id);
            } else {
                bs_set(entry.narrowed_bits, var_count, pv->id);
            }
        }
    }
    /* Arrays are always considered initialized (element zeroing / aggregate), unless _Must_init or _Interface */
    for (uint32_t i = 0u; i < var_count; i++) {
        const ZeusVar *v = cfg->vars[i];
        if (v != NULL && !v->is_param && !var_is_must_init(v) && v->type != NULL &&
            !sc_type_contains_interface(v->type, 0u) &&
            (v->type->kind == TY_ARRAY || v->type->kind == TY_VECTOR)) {
            bs_set(entry.init_bits, var_count, i);
        }
    }
    null_state_copy(&in_st[cfg->entry_bb], &entry, words);

    NullCtx nc;
    memset(&nc, 0, sizeof(nc));
    nc.sc = sc;
    nc.cfg = cfg;
    nc.inferred_nonnull_ret = inferred_nonnull_ret;
    nc.func_cap = func_cap;
    nc.var_count = var_count;
    nc.words = words;
    nc.emit_diags = false;
    nc.all_returns_nonnull = true;

    NullState cur;
    NullState edge_s;
    null_state_alloc(sc->arena, &cur, words);
    null_state_alloc(sc->arena, &edge_s, words);

    /* RPO worklist fixpoint (converges in <= 8 iterations) */
    bool changed = true;
    for (uint32_t iter = 0u; iter < 16u && changed; iter++) {
        changed = false;
        for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
            uint32_t b = cfg->rpo_order[ri];
            if (!in_st[b].reachable) { continue; }
            null_state_copy(&cur, &in_st[b], words);
            const ScBlock *blk = &cfg->blocks[b];
            const ZeusExpr *branch_cond = NULL;
            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                const ScOp *op = &blk->ops[oi];
                if (op->kind == SC_OP_DECL && op->var != NULL) {
                    if (op->init != NULL) {
                        transfer_init(&nc, &cur, op->init);
                        if (op->init->kind == INIT_EXPR) {
                            record_var_assign_facts(&nc, &cur, op->var->id, op->var->type, op->init->expr);
                        } else {
                            bs_set(cur.init_bits, var_count, op->var->id);
                            bs_clr(cur.must_init_pending, var_count, op->var->id);
                        }
                    } else if (var_is_must_init(op->var)) {
                        bs_set(cur.must_init_pending, var_count, op->var->id);
                    } else if (op->var->type != NULL &&
                               !sc_type_contains_interface(op->var->type, 0u) &&
                               (op->var->type->kind == TY_ARRAY || op->var->type->kind == TY_VECTOR ||
                                ((op->var->type->kind == TY_STRUCT || op->var->type->kind == TY_UNION) &&
                                 !sc_type_contains_owned(op->var->type, 0u)))) {
                        bs_set(cur.init_bits, var_count, op->var->id);
                    }
                } else if (op->kind == SC_OP_SCOPE_END) {
                    for (uint32_t sv = 0u; sv < op->scope_var_count; sv++) {
                        if (op->scope_vars[sv] != NULL && op->scope_vars[sv]->id < var_count) {
                            bs_clr(cur.must_init_pending, var_count, op->scope_vars[sv]->id);
                        }
                    }
                } else if (op->kind == SC_OP_EVAL && op->expr != NULL) {
                    transfer_expr(&nc, &cur, op->expr, false);
                } else if (op->kind == SC_OP_BRANCH && op->expr != NULL) {
                    bool c_ptr = (op->expr->type != NULL && op->expr->type->kind == TY_PTR);
                    transfer_expr_ex(&nc, &cur, op->expr, false, c_ptr);
                    branch_cond = op->expr;
                } else if (op->kind == SC_OP_SWITCH && op->expr != NULL) {
                    transfer_expr(&nc, &cur, op->expr, false);
                } else if (op->kind == SC_OP_RETURN && op->expr != NULL) {
                    transfer_expr(&nc, &cur, op->expr, false);
                }
            }
            for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
                const ScEdge *ed = &blk->succs[ei];
                null_state_copy(&edge_s, &cur, words);
                if (branch_cond != NULL && (ed->kind == SC_EDGE_TRUE || ed->kind == SC_EDGE_FALSE)) {
                    apply_branch_edge(&edge_s, var_count, branch_cond, ed->kind == SC_EDGE_TRUE);
                }
                if (state_join(&in_st[ed->target], &edge_s, words)) {
                    changed = true;
                }
            }
        }
    }

    /* Final diagnostic pass on converged fixpoint */
    nc.emit_diags = true;
    nc.all_returns_nonnull = (fn->type != NULL && fn->type->ret != NULL &&
                              fn->type->ret->kind == TY_PTR &&
                              !sc_type_is_nullable(fn->type->ret));
    for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
        uint32_t b = cfg->rpo_order[ri];
        if (!in_st[b].reachable) { continue; }
        null_state_copy(&cur, &in_st[b], words);
        const ScBlock *blk = &cfg->blocks[b];
        bool saw_return = false;
        for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
            const ScOp *op = &blk->ops[oi];
            bool saved_u = sc->in_unsafe;
            uint32_t saved_uid = sc->active_unsafe_id;
            sc->in_unsafe = op->in_unsafe;
            sc->active_unsafe_id = op->unsafe_id;

            if (op->kind == SC_OP_DECL && op->var != NULL) {
                if (op->init != NULL) {
                    transfer_init(&nc, &cur, op->init);
                    if (op->init->kind == INIT_EXPR) {
                        record_var_assign_facts(&nc, &cur, op->var->id, op->var->type, op->init->expr);
                    } else {
                        bs_set(cur.init_bits, var_count, op->var->id);
                        bs_clr(cur.must_init_pending, var_count, op->var->id);
                    }
                } else if (var_is_must_init(op->var)) {
                    bs_set(cur.must_init_pending, var_count, op->var->id);
                } else if (op->var->type != NULL &&
                           !sc_type_contains_interface(op->var->type, 0u) &&
                           (op->var->type->kind == TY_ARRAY || op->var->type->kind == TY_VECTOR ||
                            ((op->var->type->kind == TY_STRUCT || op->var->type->kind == TY_UNION) &&
                             !sc_type_contains_owned(op->var->type, 0u)))) {
                    bs_set(cur.init_bits, var_count, op->var->id);
                }
            } else if (op->kind == SC_OP_SCOPE_END) {
                for (uint32_t sv = 0u; sv < op->scope_var_count; sv++) {
                    const ZeusVar *v = op->scope_vars[sv];
                    if (v != NULL && v->id < var_count) {
                        if (bs_get(cur.must_init_pending, var_count, v->id) &&
                            !bs_get(cur.init_bits, var_count, v->id)) {
                            (void)sc_errorf(sc, 211u, v->loc, false,
                                            "initialize the _Must_init variable on every path before it leaves scope",
                                            "_Must_init variable '%s' may leave scope uninitialized",
                                            v->name.ptr != NULL ? v->name.ptr : "");
                        }
                        bs_clr(cur.must_init_pending, var_count, v->id);
                    }
                }
            } else if (op->kind == SC_OP_EVAL && op->expr != NULL) {
                transfer_expr(&nc, &cur, op->expr, false);
            } else if (op->kind == SC_OP_BRANCH && op->expr != NULL) {
                bool c_ptr = (op->expr->type != NULL && op->expr->type->kind == TY_PTR);
                transfer_expr_ex(&nc, &cur, op->expr, false, c_ptr);
            } else if (op->kind == SC_OP_SWITCH && op->expr != NULL) {
                transfer_expr(&nc, &cur, op->expr, false);
            } else if (op->kind == SC_OP_RETURN) {
                saw_return = true;
                if (op->expr != NULL) {
                    bool ret_null = expr_is_nullable(&nc, &cur, op->expr);
                    transfer_expr(&nc, &cur, op->expr, false);
                    if (fn->type != NULL && fn->type->ret != NULL && fn->type->ret->kind == TY_PTR) {
                        if (ret_null) {
                            nc.all_returns_nonnull = false;
                            if (!sc_type_is_nullable(fn->type->ret)) {
                                (void)sc_error(sc, 23u, op->loc, false,
                                               "returning possibly-null pointer from non-null function",
                                               "annotate the return type _Nullable or ensure the returned pointer is non-null");
                            }
                        }
                    }
                }
                for (uint32_t pi = 0u; pi < fn->param_count && pi < 64u; pi++) {
                    const ZeusVar *pv = fn->params[pi];
                    if (pv != NULL && sc_type_param_flow(pv->type) == SC_FLOW_OUT &&
                        ((cur.out_written_mask >> pi) & UINT64_C(1)) == 0u) {
                        const char *p_name = pv->name.ptr != NULL ? pv->name.ptr : "";
                        char hint_buf[160];
                        (void)snprintf(hint_buf, sizeof(hint_buf),
                                       "assign to *%s on every path before returning", p_name);
                        (void)sc_errorf(sc, 208u, op->loc, false,
                                        hint_buf,
                                        "function '%s' may return without writing _Out parameter '%s'",
                                        fn->name.ptr != NULL ? fn->name.ptr : "",
                                        p_name);
                    }
                }
            }

            sc->in_unsafe = saved_u;
            sc->active_unsafe_id = saved_uid;
        }
        /* Check implicit fallthrough exit (e.g., void function reaching closing '}') */
        if (!saw_return && b != cfg->exit_bb) {
            bool falls_to_exit = false;
            for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
                if (blk->succs[ei].target == cfg->exit_bb) { falls_to_exit = true; break; }
            }
            if (falls_to_exit) {
                bool saved_u = sc->in_unsafe;
                uint32_t saved_uid = sc->active_unsafe_id;
                if (fn->safec != NULL && fn->safec->is_unsafe) {
                    sc->in_unsafe = true;
                    sc->active_unsafe_id = fn->safec->unsafe_region_id;
                }
                for (uint32_t pi = 0u; pi < fn->param_count && pi < 64u; pi++) {
                    const ZeusVar *pv = fn->params[pi];
                    if (pv != NULL && sc_type_param_flow(pv->type) == SC_FLOW_OUT &&
                        ((cur.out_written_mask >> pi) & UINT64_C(1)) == 0u) {
                        const char *p_name = pv->name.ptr != NULL ? pv->name.ptr : "";
                        char hint_buf[160];
                        (void)snprintf(hint_buf, sizeof(hint_buf),
                                       "assign to *%s on every path before returning", p_name);
                        (void)sc_errorf(sc, 208u, fn->loc, false,
                                        hint_buf,
                                        "function '%s' may exit without writing _Out parameter '%s'",
                                        fn->name.ptr != NULL ? fn->name.ptr : "",
                                        p_name);
                    }
                }
                sc->in_unsafe = saved_u;
                sc->active_unsafe_id = saved_uid;
            }
        }
    }

    if (nc.all_returns_nonnull && fn->id < func_cap) {
        inferred_nonnull_ret[fn->id] = true;
    }
}

/* =========================================================================
 * Tarjan SCC Callees-First Ordering across TU
 * ========================================================================= */

typedef struct CallEdge {
    uint32_t callee_id;
    struct CallEdge *next;
} CallEdge;

static void collect_calls_expr(ZeusArena *arena, const ZeusExpr *e, CallEdge **adj, uint32_t fn_id,
                               uint32_t func_cap) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_CALL:
            if (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF &&
                e->call.callee->func_ref != NULL && e->call.callee->func_ref->id < func_cap) {
                CallEdge *ce = ZEUS_ARENA_NEW(arena, CallEdge);
                ce->callee_id = e->call.callee->func_ref->id;
                ce->next = adj[fn_id];
                adj[fn_id] = ce;
            }
            collect_calls_expr(arena, e->call.callee, adj, fn_id, func_cap);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                collect_calls_expr(arena, e->call.args[i], adj, fn_id, func_cap);
            }
            break;
        case EXPR_UNARY:
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            collect_calls_expr(arena, e->unary.operand, adj, fn_id, func_cap);
            break;
        case EXPR_BINARY:
            collect_calls_expr(arena, e->binary.lhs, adj, fn_id, func_cap);
            collect_calls_expr(arena, e->binary.rhs, adj, fn_id, func_cap);
            break;
        case EXPR_ASSIGN:
            collect_calls_expr(arena, e->assign.lhs, adj, fn_id, func_cap);
            collect_calls_expr(arena, e->assign.rhs, adj, fn_id, func_cap);
            break;
        case EXPR_TERNARY:
            collect_calls_expr(arena, e->ternary.cond, adj, fn_id, func_cap);
            collect_calls_expr(arena, e->ternary.then_expr, adj, fn_id, func_cap);
            collect_calls_expr(arena, e->ternary.else_expr, adj, fn_id, func_cap);
            break;
        case EXPR_CAST:
            collect_calls_expr(arena, e->cast.operand, adj, fn_id, func_cap);
            break;
        case EXPR_COMMA:
            collect_calls_expr(arena, e->comma.lhs, adj, fn_id, func_cap);
            collect_calls_expr(arena, e->comma.rhs, adj, fn_id, func_cap);
            break;
        case EXPR_MEMBER:
            collect_calls_expr(arena, e->member.base, adj, fn_id, func_cap);
            break;
        case EXPR_SAFEC_TAKE:
            collect_calls_expr(arena, e->safec_take.lval, adj, fn_id, func_cap);
            break;
        default:
            break;
    }
}

typedef struct TarjanState {
    CallEdge **adj;
    uint32_t n;
    uint32_t *index;
    uint32_t *lowlink;
    uint8_t *on_stack;
    uint32_t *stack;
    uint32_t sp;
    uint32_t cur_index;
    uint32_t *order;
    uint32_t order_cnt;
} TarjanState;

static void tarjan_dfs(TarjanState *ts, uint32_t v) {
    ts->index[v] = ts->lowlink[v] = ++ts->cur_index;
    ts->stack[ts->sp++] = v;
    ts->on_stack[v] = 1u;

    for (const CallEdge *e = ts->adj[v]; e != NULL; e = e->next) {
        uint32_t w = e->callee_id;
        if (w >= ts->n) { continue; }
        if (ts->index[w] == 0u) {
            tarjan_dfs(ts, w);
            if (ts->lowlink[w] < ts->lowlink[v]) { ts->lowlink[v] = ts->lowlink[w]; }
        } else if (ts->on_stack[w]) {
            if (ts->index[w] < ts->lowlink[v]) { ts->lowlink[v] = ts->index[w]; }
        }
    }

    if (ts->lowlink[v] == ts->index[v]) {
        /* Pop SCC — emitted in topological callees-first order! */
        for (;;) {
            uint32_t w = ts->stack[--ts->sp];
            ts->on_stack[w] = 0u;
            ts->order[ts->order_cnt++] = w;
            if (w == v) { break; }
        }
    }
}

void sc_init_null_check_program(ScContext *sc, ScCfg **func_cfgs) {
    if (sc == NULL || sc->prog == NULL || sc->prog->func_count == 0u) { return; }
    uint32_t n = sc->prog->func_count;

    CallEdge **adj = ZEUS_ARENA_NEW_ARRAY(sc->arena, CallEdge *, n);
    for (uint32_t i = 0u; i < n; i++) {
        ScCfg *cfg = func_cfgs[i];
        if (cfg == NULL) { continue; }
        for (uint32_t b = 0u; b < cfg->block_count; b++) {
            const ScBlock *blk = &cfg->blocks[b];
            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                const ScOp *op = &blk->ops[oi];
                if (op->expr != NULL) {
                    collect_calls_expr(sc->arena, op->expr, adj, i, n);
                } else if (op->init != NULL && op->init->kind == INIT_EXPR) {
                    collect_calls_expr(sc->arena, op->init->expr, adj, i, n);
                }
            }
        }
    }

    TarjanState ts;
    memset(&ts, 0, sizeof(ts));
    ts.adj = adj;
    ts.n = n;
    ts.index = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, n);
    ts.lowlink = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, n);
    ts.on_stack = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint8_t, n);
    ts.stack = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, n);
    ts.order = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint32_t, n);
    for (uint32_t i = 0u; i < n; i++) {
        if (func_cfgs[i] != NULL && ts.index[i] == 0u) {
            tarjan_dfs(&ts, i);
        }
    }

    bool *inferred_nonnull = ZEUS_ARENA_NEW_ARRAY(sc->arena, bool, n);
    for (uint32_t k = 0u; k < ts.order_cnt; k++) {
        uint32_t fid = ts.order[k];
        if (func_cfgs[fid] != NULL) {
            analyze_func_init_null(sc, func_cfgs[fid], inferred_nonnull, n);
        }
    }
}
