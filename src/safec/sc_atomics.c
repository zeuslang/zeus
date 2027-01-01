#include "safec/sc_internal.h"
#include "frontend/const_eval.h"

#include <string.h>

/* =========================================================================
 * C11 <stdatomic.h> Memory-Ordering Static Analyzer (Campaign 17 M3)
 *
 * Modeled on Odin's check_atomics.cpp — operates directly on standard ISO C11
 * `<stdatomic.h>` / `_Atomic` code with ZERO new syntax and ZERO mutable globals:
 *   [SC0220] Unpaired release / acquire ordering on an atomic location
 *   [SC0221] Ignored boolean return value of atomic_compare_exchange_weak*
 *   [SC0222] Mixing `volatile` and `_Atomic` on the same type/location
 *   [SC0223] Non-escaping stack-local `_Atomic` variable
 *   [SC0224] Dekker store-then-load pattern missing memory_order_seq_cst
 *   [SC0225] Mixed-size atomic operations on the same memory location
 * ========================================================================= */

#define SC_ATOM_RELAXED 0
#define SC_ATOM_CONSUME 1
#define SC_ATOM_ACQUIRE 2
#define SC_ATOM_RELEASE 3
#define SC_ATOM_ACQ_REL 4
#define SC_ATOM_SEQ_CST 5

typedef enum AtomicOpKind {
    AOP_NONE = 0,
    AOP_LOAD,
    AOP_STORE,
    AOP_RMW,
    AOP_THREAD_FENCE,
    AOP_SIGNAL_FENCE
} AtomicOpKind;

typedef enum AtomicLocKind {
    ALOC_NONE = 0,
    ALOC_GLOBAL,
    ALOC_FIELD,
    ALOC_LOCAL
} AtomicLocKind;

typedef struct AtomicLocKey {
    AtomicLocKind kind;
    const void *ptr; /* ZeusGlobal*, ZeusField*, or ZeusVar* */
} AtomicLocKey;

typedef struct AtomicLocStats {
    AtomicLocKey key;
    const char *name;
    bool is_external_global;
    bool escaped;
    bool has_load;
    bool has_store;
    bool has_acquire;
    bool has_release;
    bool has_explicit_acquire;
    bool has_explicit_release;
    bool has_volatile_access;
    ZeusSourceLoc explicit_acq_loc;
    ZeusSourceLoc explicit_rel_loc;
    ZeusSourceLoc first_load_loc;
    ZeusSourceLoc first_store_loc;
    ZeusSourceLoc first_atomic_loc;
    ZeusSourceLoc volatile_loc;
    uint64_t first_size;
    ZeusSourceLoc first_size_loc;
    bool reported_mixed_size;
    bool reported_volatile;
    bool in_unsafe_rel;
    bool in_unsafe_acq;
} AtomicLocStats;

typedef struct AtomicStoreRec {
    AtomicLocKey loc;
    ZeusSourceLoc site;
    bool is_seq_cst;
    bool fenced_seq_cst;
    bool in_unsafe;
} AtomicStoreRec;

typedef struct AtomicStoreLoadPair {
    AtomicLocKey store_loc;
    AtomicLocKey load_loc;
    ZeusSourceLoc store_site;
    ZeusSourceLoc load_site;
    bool ordered_seq_cst;
    bool in_unsafe;
    uint32_t fn_id;
} AtomicStoreLoadPair;

typedef struct AtomicLocalInfo {
    const ZeusVar *var;
    bool has_atomic_op;
    bool escaped;
    bool in_unsafe;
    ZeusSourceLoc loc;
} AtomicLocalInfo;

typedef struct AtomicsCtx {
    ScContext *sc;
    AtomicLocStats *locs;
    uint32_t loc_count;
    uint32_t loc_cap;

    AtomicStoreLoadPair *sl_pairs;
    uint32_t sl_count;
    uint32_t sl_cap;

    /* Per-function scratch */
    const ZeusFunc *cur_fn;
    AtomicLocalInfo *locals;
    uint32_t local_count;
    uint32_t local_cap;

    AtomicStoreRec *fn_stores;
    uint32_t fn_store_count;
    uint32_t fn_store_cap;

    bool fn_has_rel_fence;
    bool fn_has_acq_fence;
    uint32_t *fn_relaxed_loads;
    uint32_t fn_relaxed_load_cnt;
    uint32_t fn_relaxed_load_cap;
    uint32_t *fn_relaxed_stores;
    uint32_t fn_relaxed_store_cnt;
    uint32_t fn_relaxed_store_cap;
} AtomicsCtx;

static bool aloc_eq(AtomicLocKey a, AtomicLocKey b) {
    return a.kind != ALOC_NONE && a.kind == b.kind && a.ptr == b.ptr;
}

static uint32_t atom_find_or_add_loc(AtomicsCtx *ac, AtomicLocKey key, const char *name,
                                     bool is_ext_global) {
    if (key.kind == ALOC_NONE || key.ptr == NULL) { return UINT32_MAX; }
    for (uint32_t i = 0u; i < ac->loc_count; i++) {
        if (aloc_eq(ac->locs[i].key, key)) { return i; }
    }
    if (ac->loc_count >= ac->loc_cap) {
        uint32_t ncap = ac->loc_cap != 0u ? ac->loc_cap * 2u : 32u;
        AtomicLocStats *nl = ZEUS_ARENA_NEW_ARRAY(ac->sc->arena, AtomicLocStats, ncap);
        if (ac->loc_count > 0u) {
            memcpy(nl, ac->locs, sizeof(AtomicLocStats) * ac->loc_count);
        }
        ac->locs = nl;
        ac->loc_cap = ncap;
    }
    uint32_t idx = ac->loc_count++;
    memset(&ac->locs[idx], 0, sizeof(ac->locs[idx]));
    ac->locs[idx].key = key;
    ac->locs[idx].name = name != NULL ? name : "<atomic>";
    ac->locs[idx].is_external_global = is_ext_global;
    return idx;
}

static void atom_push_u32(ZeusArena *arena, uint32_t **arr, uint32_t *cnt, uint32_t *cap,
                          uint32_t val) {
    for (uint32_t i = 0u; i < *cnt; i++) {
        if ((*arr)[i] == val) { return; }
    }
    if (*cnt >= *cap) {
        uint32_t ncap = (*cap != 0u) ? (*cap * 2u) : 16u;
        uint32_t *na = ZEUS_ARENA_NEW_ARRAY(arena, uint32_t, ncap);
        if (*cnt > 0u) { memcpy(na, *arr, sizeof(uint32_t) * (*cnt)); }
        *arr = na;
        *cap = ncap;
    }
    (*arr)[(*cnt)++] = val;
}

static void atom_push_fn_store(AtomicsCtx *ac, AtomicStoreRec rec) {
    if (ac->fn_store_count >= 128u) { return; }
    if (ac->fn_store_count >= ac->fn_store_cap) {
        uint32_t ncap = ac->fn_store_cap != 0u ? ac->fn_store_cap * 2u : 16u;
        AtomicStoreRec *na = ZEUS_ARENA_NEW_ARRAY(ac->sc->arena, AtomicStoreRec, ncap);
        if (ac->fn_store_count > 0u) {
            memcpy(na, ac->fn_stores, sizeof(AtomicStoreRec) * ac->fn_store_count);
        }
        ac->fn_stores = na;
        ac->fn_store_cap = ncap;
    }
    ac->fn_stores[ac->fn_store_count++] = rec;
}

static void atom_push_sl_pair(AtomicsCtx *ac, AtomicStoreLoadPair p) {
    if (ac->sl_count >= 1024u) { return; }
    for (uint32_t i = 0u; i < ac->sl_count; i++) {
        if (aloc_eq(ac->sl_pairs[i].store_loc, p.store_loc) &&
            aloc_eq(ac->sl_pairs[i].load_loc, p.load_loc) &&
            ac->sl_pairs[i].fn_id == p.fn_id &&
            ac->sl_pairs[i].ordered_seq_cst == p.ordered_seq_cst) {
            return;
        }
    }
    if (ac->sl_count >= ac->sl_cap) {
        uint32_t ncap = ac->sl_cap != 0u ? ac->sl_cap * 2u : 32u;
        AtomicStoreLoadPair *na = ZEUS_ARENA_NEW_ARRAY(ac->sc->arena, AtomicStoreLoadPair, ncap);
        if (ac->sl_count > 0u) {
            memcpy(na, ac->sl_pairs, sizeof(AtomicStoreLoadPair) * ac->sl_count);
        }
        ac->sl_pairs = na;
        ac->sl_cap = ncap;
    }
    ac->sl_pairs[ac->sl_count++] = p;
}

/* Extract canonical memory location targeted by an atomic lvalue or address expression.
 * Unwraps casts (to catch mixed-size pointer punning) and normalizes union fields to the
 * enclosing union object so aliasing union members share one location key. */
static AtomicLocKey extract_atomic_lval_loc(const ZeusExpr *lv, const char **out_name,
                                            bool *out_ext_global, uint32_t depth) {
    AtomicLocKey none = {ALOC_NONE, NULL};
    if (lv == NULL || depth > 32u) { return none; }

    while (lv != NULL) {
        if (lv->kind == EXPR_CAST) {
            lv = lv->cast.operand;
        } else if (lv->kind == EXPR_UNARY && lv->unary.op == UN_DEREF) {
            /* Array subscript a[i] lowers to *(a + i); unwrap pointer arithmetic to base */
            const ZeusExpr *op = lv->unary.operand;
            while (op != NULL) {
                if (op->kind == EXPR_CAST) {
                    op = op->cast.operand;
                } else if (op->kind == EXPR_BINARY &&
                           (op->binary.op == BIN_ADD || op->binary.op == BIN_SUB)) {
                    if (op->binary.lhs != NULL && op->binary.lhs->type != NULL &&
                        op->binary.lhs->type->kind == TY_PTR) {
                        op = op->binary.lhs;
                    } else if (op->binary.rhs != NULL && op->binary.rhs->type != NULL &&
                               op->binary.rhs->type->kind == TY_PTR) {
                        op = op->binary.rhs;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            if (op != NULL && op->kind == EXPR_UNARY && op->unary.op == UN_ADDR &&
                op->unary.operand != NULL) {
                lv = op->unary.operand;
                continue;
            }
            return none;
        } else {
            break;
        }
    }
    if (lv == NULL) { return none; }

    if (lv->kind == EXPR_GLOBAL && lv->global != NULL) {
        if (out_name != NULL) { *out_name = lv->global->name.ptr; }
        if (out_ext_global != NULL) { *out_ext_global = !lv->global->is_static; }
        return (AtomicLocKey){ALOC_GLOBAL, lv->global};
    }
    if (lv->kind == EXPR_VAR && lv->var != NULL) {
        if (lv->var->static_global != NULL) {
            if (out_name != NULL) { *out_name = lv->var->name.ptr; }
            if (out_ext_global != NULL) { *out_ext_global = false; }
            return (AtomicLocKey){ALOC_GLOBAL, lv->var->static_global};
        }
        if (!lv->var->is_param) {
            if (out_name != NULL) { *out_name = lv->var->name.ptr; }
            if (out_ext_global != NULL) { *out_ext_global = false; }
            return (AtomicLocKey){ALOC_LOCAL, lv->var};
        }
        return none;
    }
    if (lv->kind == EXPR_MEMBER && lv->member.field != NULL) {
        const ZeusType *bt = (lv->member.base != NULL) ? lv->member.base->type : NULL;
        if (lv->member.is_arrow && bt != NULL && bt->kind == TY_PTR) { bt = bt->base; }
        if (bt != NULL && bt->canon != NULL) { bt = bt->canon; }
        /* Union members alias the same storage -> normalize to the union object if addressable */
        if (bt != NULL && bt->kind == TY_UNION) {
            AtomicLocKey base_k = extract_atomic_lval_loc(lv->member.base, out_name,
                                                          out_ext_global, depth + 1u);
            if (base_k.kind != ALOC_NONE) { return base_k; }
            if (out_name != NULL) { *out_name = bt->tag.ptr != NULL ? bt->tag.ptr : "<union>"; }
            if (out_ext_global != NULL) { *out_ext_global = false; }
            return (AtomicLocKey){ALOC_FIELD, bt};
        }
        if (out_name != NULL) { *out_name = lv->member.field->name.ptr; }
        if (out_ext_global != NULL) { *out_ext_global = false; }
        return (AtomicLocKey){ALOC_FIELD, lv->member.field};
    }
    return none;
}

static AtomicLocKey extract_atomic_ptr_loc(const ZeusExpr *ptr_e, const char **out_name,
                                           bool *out_ext_global, uint64_t *out_op_size,
                                           bool *out_volatile_ptr) {
    AtomicLocKey none = {ALOC_NONE, NULL};
    if (ptr_e == NULL) { return none; }

    /* Capture operation element size & volatile qualification BEFORE unwrapping casts */
    if (out_op_size != NULL) { *out_op_size = 0u; }
    if (out_volatile_ptr != NULL) { *out_volatile_ptr = false; }
    const ZeusExpr *raw = ptr_e;
    while (raw != NULL && raw->kind == EXPR_CAST && raw->cast.is_implicit) {
        raw = raw->cast.operand;
    }
    if (raw != NULL && raw->type != NULL && raw->type->kind == TY_PTR && raw->type->base != NULL) {
        if (out_op_size != NULL) { *out_op_size = raw->type->base->size; }
        if (out_volatile_ptr != NULL && raw->type->base->is_volatile) {
            *out_volatile_ptr = true;
        }
    }

    const ZeusExpr *cur = ptr_e;
    uint32_t steps = 0u;
    while (cur != NULL && steps < 32u) {
        steps++;
        if (cur->kind == EXPR_CAST) {
            cur = cur->cast.operand;
        } else if (cur->kind == EXPR_BINARY &&
                   (cur->binary.op == BIN_ADD || cur->binary.op == BIN_SUB)) {
            if (cur->binary.lhs != NULL && cur->binary.lhs->type != NULL &&
                cur->binary.lhs->type->kind == TY_PTR) {
                cur = cur->binary.lhs;
            } else if (cur->binary.rhs != NULL && cur->binary.rhs->type != NULL &&
                       cur->binary.rhs->type->kind == TY_PTR) {
                cur = cur->binary.rhs;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    if (cur != NULL && cur->kind == EXPR_UNARY && cur->unary.op == UN_ADDR &&
        cur->unary.operand != NULL) {
        return extract_atomic_lval_loc(cur->unary.operand, out_name, out_ext_global, 0u);
    }
    return none;
}

/* Classify a direct builtin atomic call; returns AOP_NONE for non-atomic calls */
static AtomicOpKind classify_atomic_call(const ZeusExpr *call, int *out_order,
                                         bool *out_is_weak_cas, const ZeusExpr **out_ptr_arg) {
    if (call == NULL || call->kind != EXPR_CALL || call->call.callee == NULL) {
        return AOP_NONE;
    }
    const ZeusExpr *ce = call->call.callee;
    while (ce != NULL && ce->kind == EXPR_CAST && ce->cast.is_implicit) { ce = ce->cast.operand; }
    if (ce == NULL || ce->kind != EXPR_FUNC_REF || ce->func_ref == NULL ||
        ce->func_ref->name.ptr == NULL) {
        return AOP_NONE;
    }
    const char *n = ce->func_ref->name.ptr;
    uint32_t argc = call->call.arg_count;
    *out_order = SC_ATOM_SEQ_CST;
    *out_is_weak_cas = false;
    *out_ptr_arg = (argc > 0u) ? call->call.args[0] : NULL;

    int ord_idx = -1;
    AtomicOpKind kind = AOP_NONE;

    if (strcmp(n, "__c11_atomic_load") == 0 || strcmp(n, "__atomic_load_n") == 0) {
        kind = AOP_LOAD; ord_idx = 1;
    } else if (strcmp(n, "__atomic_load") == 0) {
        kind = AOP_LOAD; ord_idx = 2;
    } else if (strcmp(n, "__c11_atomic_store") == 0 || strcmp(n, "__atomic_store_n") == 0 ||
               strcmp(n, "__atomic_store") == 0) {
        kind = AOP_STORE; ord_idx = 2;
    } else if (strcmp(n, "__atomic_clear") == 0) {
        kind = AOP_STORE; ord_idx = 1;
    } else if (strcmp(n, "__c11_atomic_exchange") == 0 || strcmp(n, "__atomic_exchange_n") == 0) {
        kind = AOP_RMW; ord_idx = 2;
    } else if (strcmp(n, "__atomic_exchange") == 0) {
        kind = AOP_RMW; ord_idx = 3;
    } else if (strcmp(n, "__atomic_test_and_set") == 0) {
        kind = AOP_RMW; ord_idx = 1;
    } else if (strcmp(n, "__c11_atomic_compare_exchange_strong") == 0) {
        kind = AOP_RMW; ord_idx = 3;
    } else if (strcmp(n, "__c11_atomic_compare_exchange_weak") == 0) {
        kind = AOP_RMW; ord_idx = 3; *out_is_weak_cas = true;
    } else if (strcmp(n, "__atomic_compare_exchange_n") == 0 ||
               strcmp(n, "__atomic_compare_exchange") == 0) {
        kind = AOP_RMW; ord_idx = 4;
        if (argc >= 4u) {
            int64_t wv = 0;
            if (zeus_eval_const_int(call->call.args[3], NULL, &wv) && wv != 0) {
                *out_is_weak_cas = true;
            }
        }
    } else if (strncmp(n, "__c11_atomic_fetch_", 19u) == 0 ||
               strncmp(n, "__atomic_fetch_", 15u) == 0 ||
               strncmp(n, "__atomic_add_fetch", 18u) == 0 ||
               strncmp(n, "__atomic_sub_fetch", 18u) == 0 ||
               strncmp(n, "__atomic_and_fetch", 18u) == 0 ||
               strncmp(n, "__atomic_or_fetch", 17u) == 0 ||
               strncmp(n, "__atomic_xor_fetch", 18u) == 0 ||
               strncmp(n, "__atomic_nand_fetch", 19u) == 0) {
        kind = AOP_RMW; ord_idx = 2;
    } else if (strcmp(n, "__atomic_thread_fence") == 0) {
        kind = AOP_THREAD_FENCE; ord_idx = 0; *out_ptr_arg = NULL;
    } else if (strcmp(n, "__atomic_signal_fence") == 0) {
        kind = AOP_SIGNAL_FENCE; ord_idx = 0; *out_ptr_arg = NULL;
    }

    if (kind != AOP_NONE && ord_idx >= 0 && (uint32_t)ord_idx < argc) {
        int64_t ov = SC_ATOM_SEQ_CST;
        if (zeus_eval_const_int(call->call.args[(uint32_t)ord_idx], NULL, &ov) &&
            ov >= SC_ATOM_RELAXED && ov <= SC_ATOM_SEQ_CST) {
            *out_order = (int)ov;
        }
    }
    return kind;
}

static bool order_is_acquire(int ord) {
    return ord == SC_ATOM_CONSUME || ord == SC_ATOM_ACQUIRE ||
           ord == SC_ATOM_ACQ_REL || ord == SC_ATOM_SEQ_CST;
}

static bool order_is_release(int ord) {
    return ord == SC_ATOM_RELEASE || ord == SC_ATOM_ACQ_REL || ord == SC_ATOM_SEQ_CST;
}

static void atom_mark_local_op(AtomicsCtx *ac, const ZeusVar *v, ZeusSourceLoc loc) {
    if (v == NULL || v->is_param || v->static_global != NULL) { return; }
    for (uint32_t i = 0u; i < ac->local_count; i++) {
        if (ac->locals[i].var == v) {
            ac->locals[i].has_atomic_op = true;
            if (ac->sc->in_unsafe) { ac->locals[i].in_unsafe = true; }
            return;
        }
    }
    if (ac->local_count >= ac->local_cap) {
        uint32_t ncap = ac->local_cap != 0u ? ac->local_cap * 2u : 16u;
        AtomicLocalInfo *na = ZEUS_ARENA_NEW_ARRAY(ac->sc->arena, AtomicLocalInfo, ncap);
        if (ac->local_count > 0u) {
            memcpy(na, ac->locals, sizeof(AtomicLocalInfo) * ac->local_count);
        }
        ac->locals = na;
        ac->local_cap = ncap;
    }
    AtomicLocalInfo *li = &ac->locals[ac->local_count++];
    memset(li, 0, sizeof(*li));
    li->var = v;
    li->has_atomic_op = true;
    li->in_unsafe = ac->sc->in_unsafe;
    li->loc = loc;
}

static void atom_mark_local_escaped(AtomicsCtx *ac, const ZeusVar *v) {
    if (v == NULL || v->is_param || v->static_global != NULL) { return; }
    for (uint32_t i = 0u; i < ac->local_count; i++) {
        if (ac->locals[i].var == v) {
            ac->locals[i].escaped = true;
            return;
        }
    }
    if (ac->local_count >= ac->local_cap) {
        uint32_t ncap = ac->local_cap != 0u ? ac->local_cap * 2u : 16u;
        AtomicLocalInfo *na = ZEUS_ARENA_NEW_ARRAY(ac->sc->arena, AtomicLocalInfo, ncap);
        if (ac->local_count > 0u) {
            memcpy(na, ac->locals, sizeof(AtomicLocalInfo) * ac->local_count);
        }
        ac->locals = na;
        ac->local_cap = ncap;
    }
    AtomicLocalInfo *li = &ac->locals[ac->local_count++];
    memset(li, 0, sizeof(*li));
    li->var = v;
    li->escaped = true;
    li->loc = v->loc;
}

static void atom_record_op(AtomicsCtx *ac, AtomicOpKind kind, int order,
                           AtomicLocKey key, const char *name, bool is_ext_global,
                           uint64_t op_size, bool vol_ptr, ZeusSourceLoc loc) {
    if (kind == AOP_THREAD_FENCE) {
        if (order_is_release(order)) { ac->fn_has_rel_fence = true; }
        if (order_is_acquire(order)) { ac->fn_has_acq_fence = true; }
        if (order == SC_ATOM_SEQ_CST) {
            for (uint32_t i = 0u; i < ac->fn_store_count; i++) {
                ac->fn_stores[i].fenced_seq_cst = true;
            }
        }
        return;
    }
    if (kind == AOP_SIGNAL_FENCE || kind == AOP_NONE) { return; }

    if (key.kind == ALOC_LOCAL && key.ptr != NULL) {
        atom_mark_local_op(ac, (const ZeusVar *)key.ptr, loc);
    }

    uint32_t idx = atom_find_or_add_loc(ac, key, name, is_ext_global);
    if (idx == UINT32_MAX) { return; }
    AtomicLocStats *ls = &ac->locs[idx];
    if (ls->first_atomic_loc.line == 0u) { ls->first_atomic_loc = loc; }

    /* Check 6: Mixed-size atomics on the same memory location */
    if (op_size > 0u) {
        if (ls->first_size == 0u) {
            ls->first_size = op_size;
            ls->first_size_loc = loc;
        } else if (ls->first_size != op_size && !ls->reported_mixed_size) {
            ls->reported_mixed_size = true;
            (void)sc_errorf_span2(
                ac->sc, 225u, loc, ls->first_size_loc,
                "previous atomic operation with different size here", false,
                "access each atomic object with a single consistent width",
                "atomic location '%s' accessed with mixed sizes (%llu bytes vs %llu bytes)",
                ls->name, (unsigned long long)op_size, (unsigned long long)ls->first_size);
        }
    }

    /* Check 3: Volatile pointer passed to atomic op */
    if (vol_ptr && !ls->reported_volatile) {
        ls->reported_volatile = true;
        (void)sc_errorf(ac->sc, 222u, loc, false,
                        "remove 'volatile' and use '_Atomic' with explicit C11 memory ordering",
                        "mixing 'volatile' and atomic operation on '%s'", ls->name);
    }

    bool does_load = (kind == AOP_LOAD || kind == AOP_RMW);
    bool does_store = (kind == AOP_STORE || kind == AOP_RMW);
    bool is_acq = does_load && order_is_acquire(order);
    bool is_rel = does_store && order_is_release(order);

    if (does_load) {
        if (!ls->has_load) { ls->first_load_loc = loc; }
        ls->has_load = true;
        if (is_acq) {
            ls->has_acquire = true;
            if (order == SC_ATOM_ACQUIRE || order == SC_ATOM_CONSUME || order == SC_ATOM_ACQ_REL) {
                if (!ls->has_explicit_acquire) {
                    ls->has_explicit_acquire = true;
                    ls->explicit_acq_loc = loc;
                    ls->in_unsafe_acq = ac->sc->in_unsafe;
                }
            }
        } else {
            atom_push_u32(ac->sc->arena, &ac->fn_relaxed_loads, &ac->fn_relaxed_load_cnt,
                          &ac->fn_relaxed_load_cap, idx);
        }
    }
    if (does_store) {
        if (!ls->has_store) { ls->first_store_loc = loc; }
        ls->has_store = true;
        if (is_rel) {
            ls->has_release = true;
            if (order == SC_ATOM_RELEASE || order == SC_ATOM_ACQ_REL) {
                if (!ls->has_explicit_release) {
                    ls->has_explicit_release = true;
                    ls->explicit_rel_loc = loc;
                    ls->in_unsafe_rel = ac->sc->in_unsafe;
                }
            }
        } else {
            atom_push_u32(ac->sc->arena, &ac->fn_relaxed_stores, &ac->fn_relaxed_store_cnt,
                          &ac->fn_relaxed_store_cap, idx);
        }
    }

    /* Check 5: Record Dekker store-then-load pairs on distinct global/field locations */
    if (key.kind == ALOC_GLOBAL || key.kind == ALOC_FIELD) {
        if (kind == AOP_STORE) {
            AtomicStoreRec sr;
            sr.loc = key;
            sr.site = loc;
            sr.is_seq_cst = (order == SC_ATOM_SEQ_CST);
            sr.fenced_seq_cst = false;
            sr.in_unsafe = ac->sc->in_unsafe;
            atom_push_fn_store(ac, sr);
        } else if (kind == AOP_LOAD) {
            bool load_sc = (order == SC_ATOM_SEQ_CST);
            for (uint32_t i = 0u; i < ac->fn_store_count; i++) {
                const AtomicStoreRec *sr = &ac->fn_stores[i];
                if (aloc_eq(sr->loc, key)) { continue; }
                AtomicStoreLoadPair pair;
                pair.store_loc = sr->loc;
                pair.load_loc = key;
                pair.store_site = sr->site;
                pair.load_site = loc;
                pair.ordered_seq_cst = (sr->is_seq_cst && load_sc) || sr->fenced_seq_cst;
                pair.in_unsafe = sr->in_unsafe || ac->sc->in_unsafe;
                pair.fn_id = ac->cur_fn != NULL ? ac->cur_fn->id : 0u;
                atom_push_sl_pair(ac, pair);
            }
        }
    }
}

static void atom_check_discarded_weak_cas(AtomicsCtx *ac, const ZeusExpr *e) {
    if (e == NULL) { return; }
    while (e != NULL) {
        if (e->kind == EXPR_CAST &&
            (e->cast.is_implicit || (e->type != NULL && e->type->kind == TY_VOID))) {
            e = e->cast.operand;
        } else if (e->kind == EXPR_COMMA) {
            e = e->comma.rhs;
        } else {
            break;
        }
    }
    if (e == NULL || e->kind != EXPR_CALL) { return; }
    int ord = SC_ATOM_SEQ_CST;
    bool is_weak = false;
    const ZeusExpr *parg = NULL;
    if (classify_atomic_call(e, &ord, &is_weak, &parg) != AOP_NONE && is_weak) {
        (void)sc_error(ac->sc, 221u, e->loc, false,
                       "check the boolean return value in a retry loop or use atomic_compare_exchange_strong",
                       "ignoring boolean return value of atomic_compare_exchange_weak (may fail spuriously)");
    }
}

static void atom_check_mixed_vol_type(ScContext *sc, const ZeusType *ty, ZeusSourceLoc loc,
                                      const char *name) {
    if (ty == NULL) { return; }
    if (ty->is_volatile && ty->is_atomic) {
        (void)sc_errorf(sc, 222u, loc, false,
                        "remove 'volatile' and rely on '_Atomic' with explicit memory ordering",
                        "declaration '%s' mixes 'volatile' and '_Atomic'",
                        name != NULL ? name : "");
    }
}

static void atom_scan_expr(AtomicsCtx *ac, const ZeusExpr *e, bool is_lval_write,
                           bool is_addr_of_direct_atomic, uint32_t depth);

static void atom_scan_init(AtomicsCtx *ac, const ZeusInit *in, uint32_t depth) {
    if (in == NULL || depth > 48u) { return; }
    if (in->kind == INIT_EXPR) {
        atom_scan_expr(ac, in->expr, false, false, depth + 1u);
    } else if (in->kind == INIT_LIST) {
        for (const ZeusInitItem *it = in->items; it != NULL; it = it->next) {
            atom_scan_init(ac, it->value, depth + 1u);
        }
    }
}

static void atom_record_escape(AtomicsCtx *ac, const ZeusExpr *op) {
    const char *nm = NULL;
    bool ext = false;
    AtomicLocKey k = extract_atomic_lval_loc(op, &nm, &ext, 0u);
    if (k.kind == ALOC_LOCAL && k.ptr != NULL) {
        atom_mark_local_escaped(ac, (const ZeusVar *)k.ptr);
    } else if (k.kind == ALOC_GLOBAL || k.kind == ALOC_FIELD) {
        uint32_t idx = atom_find_or_add_loc(ac, k, nm, ext);
        if (idx != UINT32_MAX) { ac->locs[idx].escaped = true; }
    }
}

static void atom_scan_expr(AtomicsCtx *ac, const ZeusExpr *e, bool is_lval_write,
                           bool is_addr_of_direct_atomic, uint32_t depth) {
    if (e == NULL || depth > 64u) { return; }
    switch (e->kind) {
        case EXPR_INT_LIT:
        case EXPR_FLOAT_LIT:
        case EXPR_STR_LIT:
        case EXPR_FUNC_REF:
        case EXPR_LABEL_ADDR:
            break;

        case EXPR_VAR:
        case EXPR_GLOBAL: {
            if (!is_lval_write && !is_addr_of_direct_atomic && e->type != NULL) {
                if (e->type->is_atomic) {
                    const char *nm = NULL;
                    bool ext = false;
                    AtomicLocKey k = extract_atomic_lval_loc(e, &nm, &ext, 0u);
                    atom_record_op(ac, AOP_LOAD, SC_ATOM_SEQ_CST, k, nm, ext,
                                   e->type->size, e->type->is_volatile, e->loc);
                } else if (e->type->is_volatile) {
                    const char *nm = NULL;
                    bool ext = false;
                    AtomicLocKey k = extract_atomic_lval_loc(e, &nm, &ext, 0u);
                    uint32_t idx = atom_find_or_add_loc(ac, k, nm, ext);
                    if (idx != UINT32_MAX) {
                        ac->locs[idx].has_volatile_access = true;
                        if (ac->locs[idx].volatile_loc.line == 0u) {
                            ac->locs[idx].volatile_loc = e->loc;
                        }
                    }
                }
            }
            break;
        }

        case EXPR_MEMBER: {
            atom_scan_expr(ac, e->member.base,
                           e->member.is_arrow ? false : is_lval_write,
                           e->member.is_arrow ? false : is_addr_of_direct_atomic,
                           depth + 1u);
            if (!is_lval_write && !is_addr_of_direct_atomic && e->type != NULL &&
                e->type->is_atomic) {
                const char *nm = NULL;
                bool ext = false;
                AtomicLocKey k = extract_atomic_lval_loc(e, &nm, &ext, 0u);
                atom_record_op(ac, AOP_LOAD, SC_ATOM_SEQ_CST, k, nm, ext,
                               e->type->size, e->type->is_volatile, e->loc);
            }
            break;
        }

        case EXPR_UNARY:
            if (e->unary.op == UN_ADDR) {
                if (!is_addr_of_direct_atomic) {
                    atom_record_escape(ac, e->unary.operand);
                }
                atom_scan_expr(ac, e->unary.operand, true, true, depth + 1u);
            } else if (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) {
                if (e->unary.operand != NULL && e->unary.operand->type != NULL &&
                    e->unary.operand->type->is_atomic) {
                    const char *nm = NULL;
                    bool ext = false;
                    AtomicLocKey k = extract_atomic_lval_loc(e->unary.operand, &nm, &ext, 0u);
                    atom_record_op(ac, AOP_RMW, SC_ATOM_SEQ_CST, k, nm, ext,
                                   e->unary.operand->type->size,
                                   e->unary.operand->type->is_volatile, e->loc);
                    atom_scan_expr(ac, e->unary.operand, true, false, depth + 1u);
                } else {
                    atom_scan_expr(ac, e->unary.operand, false, false, depth + 1u);
                }
            } else if (e->unary.op == UN_DEREF) {
                atom_scan_expr(ac, e->unary.operand, false, false, depth + 1u);
                if (!is_lval_write && !is_addr_of_direct_atomic && e->type != NULL) {
                    if (e->type->is_atomic) {
                        const char *nm = NULL;
                        bool ext = false;
                        AtomicLocKey k = extract_atomic_lval_loc(e, &nm, &ext, 0u);
                        atom_record_op(ac, AOP_LOAD, SC_ATOM_SEQ_CST, k, nm, ext,
                                       e->type->size, e->type->is_volatile, e->loc);
                    } else if (e->type->is_volatile) {
                        const char *nm = NULL;
                        bool ext = false;
                        AtomicLocKey k = extract_atomic_lval_loc(e, &nm, &ext, 0u);
                        uint32_t idx = atom_find_or_add_loc(ac, k, nm, ext);
                        if (idx != UINT32_MAX) {
                            ac->locs[idx].has_volatile_access = true;
                            if (ac->locs[idx].volatile_loc.line == 0u) {
                                ac->locs[idx].volatile_loc = e->loc;
                            }
                        }
                    }
                }
            } else {
                atom_scan_expr(ac, e->unary.operand, false, false, depth + 1u);
            }
            break;

        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            if (e->unary.operand != NULL && e->unary.operand->type != NULL &&
                e->unary.operand->type->is_atomic) {
                const char *nm = NULL;
                bool ext = false;
                AtomicLocKey k = extract_atomic_lval_loc(e->unary.operand, &nm, &ext, 0u);
                atom_record_op(ac, AOP_RMW, SC_ATOM_SEQ_CST, k, nm, ext,
                               e->unary.operand->type->size,
                               e->unary.operand->type->is_volatile, e->loc);
                atom_scan_expr(ac, e->unary.operand, true, false, depth + 1u);
            } else {
                atom_scan_expr(ac, e->unary.operand, false, false, depth + 1u);
            }
            break;

        case EXPR_ASSIGN:
            atom_scan_expr(ac, e->assign.rhs, false, false, depth + 1u);
            if (e->assign.lhs != NULL && e->assign.lhs->type != NULL &&
                e->assign.lhs->type->is_atomic) {
                const char *nm = NULL;
                bool ext = false;
                AtomicLocKey k = extract_atomic_lval_loc(e->assign.lhs, &nm, &ext, 0u);
                atom_record_op(ac, e->assign.is_compound ? AOP_RMW : AOP_STORE,
                               SC_ATOM_SEQ_CST, k, nm, ext,
                               e->assign.lhs->type->size,
                               e->assign.lhs->type->is_volatile, e->loc);
                atom_scan_expr(ac, e->assign.lhs, true, false, depth + 1u);
            } else {
                if (e->assign.lhs != NULL && e->assign.lhs->type != NULL &&
                    e->assign.lhs->type->is_volatile) {
                    const char *nm = NULL;
                    bool ext = false;
                    AtomicLocKey k = extract_atomic_lval_loc(e->assign.lhs, &nm, &ext, 0u);
                    uint32_t idx = atom_find_or_add_loc(ac, k, nm, ext);
                    if (idx != UINT32_MAX) {
                        ac->locs[idx].has_volatile_access = true;
                        if (ac->locs[idx].volatile_loc.line == 0u) {
                            ac->locs[idx].volatile_loc = e->loc;
                        }
                    }
                }
                atom_scan_expr(ac, e->assign.lhs, !e->assign.is_compound, false, depth + 1u);
            }
            break;

        case EXPR_BINARY:
            atom_scan_expr(ac, e->binary.lhs, false, false, depth + 1u);
            atom_scan_expr(ac, e->binary.rhs, false, false, depth + 1u);
            break;

        case EXPR_TERNARY:
            atom_scan_expr(ac, e->ternary.cond, false, false, depth + 1u);
            atom_scan_expr(ac, e->ternary.then_expr, false, false, depth + 1u);
            atom_scan_expr(ac, e->ternary.else_expr, false, false, depth + 1u);
            break;

        case EXPR_CAST:
            atom_scan_expr(ac, e->cast.operand, is_lval_write, is_addr_of_direct_atomic, depth + 1u);
            break;

        case EXPR_COMMA:
            atom_check_discarded_weak_cas(ac, e->comma.lhs);
            atom_scan_expr(ac, e->comma.lhs, false, false, depth + 1u);
            atom_scan_expr(ac, e->comma.rhs, false, false, depth + 1u);
            break;

        case EXPR_COMPOUND_LIT:
            atom_scan_init(ac, e->compound_lit.init, depth + 1u);
            break;

        case EXPR_SAFEC_TAKE:
            atom_scan_expr(ac, e->safec_take.lval, false, false, depth + 1u);
            break;

        case EXPR_SAFEC_INTRINSIC:
            atom_scan_expr(ac, e->safec_intr.arg0, false, false, depth + 1u);
            atom_scan_expr(ac, e->safec_intr.arg1, false, false, depth + 1u);
            atom_scan_expr(ac, e->safec_intr.arg2, false, false, depth + 1u);
            break;

        case EXPR_VA_ARG:
            atom_scan_expr(ac, e->va_arg_expr.ap, false, false, depth + 1u);
            break;

        case EXPR_CALL: {
            int ord = SC_ATOM_SEQ_CST;
            bool is_weak = false;
            const ZeusExpr *parg = NULL;
            AtomicOpKind ak = classify_atomic_call(e, &ord, &is_weak, &parg);
            if (ak != AOP_NONE) {
                for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                    bool is_target_ptr = (parg != NULL && i == 0u);
                    atom_scan_expr(ac, e->call.args[i], false, is_target_ptr, depth + 1u);
                }
                const char *nm = NULL;
                bool ext = false;
                uint64_t op_sz = 0u;
                bool vol_ptr = false;
                AtomicLocKey k = (parg != NULL)
                                     ? extract_atomic_ptr_loc(parg, &nm, &ext, &op_sz, &vol_ptr)
                                     : (AtomicLocKey){ALOC_NONE, NULL};
                atom_record_op(ac, ak, ord, k, nm, ext, op_sz, vol_ptr, e->loc);
                break;
            }
            atom_scan_expr(ac, e->call.callee, false, false, depth + 1u);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                atom_scan_expr(ac, e->call.args[i], false, false, depth + 1u);
            }
            break;
        }

        default:
            break;
    }
}

static void atom_check_discarded_in_stmt(AtomicsCtx *ac, const ZeusStmt *s, uint32_t depth) {
    if (s == NULL || depth > 96u) { return; }
    bool saved_u = ac->sc->in_unsafe;
    uint32_t saved_uid = ac->sc->active_unsafe_id;
    if ((s->safec_flags & SC_STMT_UNSAFE) != 0u) {
        ac->sc->in_unsafe = true;
        ac->sc->active_unsafe_id = s->unsafe_region_id;
    }
    switch (s->kind) {
        case STMT_EXPR:
            atom_check_discarded_weak_cas(ac, s->expr);
            break;
        case STMT_BLOCK:
            for (const ZeusStmt *c = s->block.first; c != NULL; c = c->next) {
                atom_check_discarded_in_stmt(ac, c, depth + 1u);
            }
            break;
        case STMT_IF:
            atom_check_discarded_in_stmt(ac, s->if_stmt.then_stmt, depth + 1u);
            atom_check_discarded_in_stmt(ac, s->if_stmt.else_stmt, depth + 1u);
            break;
        case STMT_WHILE:
        case STMT_DO_WHILE:
            atom_check_discarded_in_stmt(ac, s->loop.body, depth + 1u);
            break;
        case STMT_FOR:
            for (const ZeusStmt *is = s->for_stmt.init; is != NULL; is = is->next) {
                atom_check_discarded_in_stmt(ac, is, depth + 1u);
            }
            atom_check_discarded_weak_cas(ac, s->for_stmt.post);
            atom_check_discarded_in_stmt(ac, s->for_stmt.body, depth + 1u);
            break;
        case STMT_SWITCH:
            atom_check_discarded_in_stmt(ac, s->switch_stmt.body, depth + 1u);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            atom_check_discarded_in_stmt(ac, s->case_stmt.body, depth + 1u);
            break;
        case STMT_LABEL:
            atom_check_discarded_in_stmt(ac, s->label_stmt.body, depth + 1u);
            break;
        default:
            break;
    }
    ac->sc->in_unsafe = saved_u;
    ac->sc->active_unsafe_id = saved_uid;
}

void sc_atomics_check_program(ScContext *sc, ScCfg **func_cfgs) {
    if (sc == NULL || sc->prog == NULL || func_cfgs == NULL) { return; }

    AtomicsCtx ac;
    memset(&ac, 0, sizeof(ac));
    ac.sc = sc;

    /* 1. Check file-scope globals and struct/union type declarations for mixed volatile+_Atomic */
    for (const ZeusGlobal *g = sc->prog->globals; g != NULL; g = g->next) {
        if (sc_global_is_system_or_legacy(g)) { continue; }
        bool saved_u = sc->in_unsafe;
        uint32_t saved_uid = sc->active_unsafe_id;
        if (g->safec != NULL && g->safec->is_unsafe) {
            sc->in_unsafe = true;
            sc->active_unsafe_id = g->safec->unsafe_region_id;
        }
        atom_check_mixed_vol_type(sc, g->type, g->loc, g->name.ptr);
        sc->in_unsafe = saved_u;
        sc->active_unsafe_id = saved_uid;
    }
    for (const ZeusTypeDecl *td = sc->prog->type_decls; td != NULL; td = td->next) {
        const ZeusType *ty = td->type;
        if (ty == NULL || (ty->kind != TY_STRUCT && ty->kind != TY_UNION)) { continue; }
        const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
        if (((ty->origin_flags | c->origin_flags) & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u) {
            continue;
        }
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            atom_check_mixed_vol_type(sc, f->type, f->loc, f->name.ptr);
        }
    }

    /* 2. Scan each defined non-system/non-legacy function */
    for (uint32_t fi = 0u; fi < sc->prog->func_count; fi++) {
        const ScCfg *cfg = func_cfgs[fi];
        if (cfg == NULL || cfg->func == NULL) { continue; }
        const ZeusFunc *fn = cfg->func;
        if (!fn->is_defined || fn->body == NULL || sc_func_is_system_or_legacy(fn)) {
            continue;
        }
        bool fn_unsafe = (fn->safec != NULL && fn->safec->is_unsafe);
        bool saved_u = sc->in_unsafe;
        uint32_t saved_uid = sc->active_unsafe_id;
        if (fn_unsafe) {
            sc->in_unsafe = true;
            sc->active_unsafe_id = fn->safec->unsafe_region_id;
        }

        ac.cur_fn = fn;
        ac.local_count = 0u;
        ac.fn_store_count = 0u;
        ac.fn_has_rel_fence = false;
        ac.fn_has_acq_fence = false;
        ac.fn_relaxed_load_cnt = 0u;
        ac.fn_relaxed_store_cnt = 0u;

        /* Check params & locals for mixed volatile+_Atomic and seed _Atomic locals */
        for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
            const ZeusVar *pv = fn->params[pi];
            if (pv != NULL) {
                atom_check_mixed_vol_type(sc, pv->type, pv->loc, pv->name.ptr);
            }
        }
        for (const ZeusVar *v = fn->locals_head; v != NULL; v = v->next_local) {
            atom_check_mixed_vol_type(sc, v->type, v->loc, v->name.ptr);
            if (v->static_global == NULL && v->type != NULL && v->type->is_atomic) {
                atom_mark_local_op(&ac, v, v->loc);
            }
        }

        /* Check discarded atomic_compare_exchange_weak calls on AST statements */
        atom_check_discarded_in_stmt(&ac, fn->body, 0u);

        /* Scan CFG ops in RPO order for atomic ops, escapes, fences & Dekker store->load */
        for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
            const ScBlock *blk = &cfg->blocks[cfg->rpo_order[ri]];
            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                const ScOp *op = &blk->ops[oi];
                bool op_su = sc->in_unsafe;
                uint32_t op_suid = sc->active_unsafe_id;
                sc->in_unsafe = op->in_unsafe;
                sc->active_unsafe_id = op->unsafe_id;

                if (op->kind == SC_OP_DECL && op->init != NULL) {
                    atom_scan_init(&ac, op->init, 0u);
                } else if (op->expr != NULL) {
                    atom_scan_expr(&ac, op->expr, false, false, 0u);
                }

                sc->in_unsafe = op_su;
                sc->active_unsafe_id = op_suid;
            }
        }

        /* Fence pairing: a relaxed load with an acquire thread fence in this fn acquires;
         * a relaxed store with a release thread fence in this fn releases. */
        if (ac.fn_has_acq_fence) {
            for (uint32_t i = 0u; i < ac.fn_relaxed_load_cnt; i++) {
                ac.locs[ac.fn_relaxed_loads[i]].has_acquire = true;
            }
        }
        if (ac.fn_has_rel_fence) {
            for (uint32_t i = 0u; i < ac.fn_relaxed_store_cnt; i++) {
                ac.locs[ac.fn_relaxed_stores[i]].has_release = true;
            }
        }

        /* Check 4: Non-escaping stack-local _Atomic variable */
        if (!fn_unsafe) {
            for (uint32_t i = 0u; i < ac.local_count; i++) {
                const AtomicLocalInfo *li = &ac.locals[i];
                if (li->has_atomic_op && !li->escaped && !li->in_unsafe && li->var != NULL) {
                    (void)sc_errorf(sc, 223u, li->var->loc, false,
                                    "use a plain non-atomic local variable or share the address with another thread",
                                    "stack-local '_Atomic' variable '%s' never escapes '%s'; atomic operations have no cross-thread effect",
                                    li->var->name.ptr != NULL ? li->var->name.ptr : "",
                                    fn->name.ptr != NULL ? fn->name.ptr : "");
                }
            }
        }

        sc->in_unsafe = saved_u;
        sc->active_unsafe_id = saved_uid;
    }

    /* 3. Whole-TU checks across all tracked atomic locations */
    for (uint32_t i = 0u; i < ac.loc_count; i++) {
        const AtomicLocStats *ls = &ac.locs[i];
        if (ls->key.kind != ALOC_GLOBAL && ls->key.kind != ALOC_FIELD) { continue; }

        /* Check 3b: Location accessed both atomically and through volatile */
        if (ls->has_volatile_access && ls->first_atomic_loc.line > 0u && !ls->reported_volatile) {
            (void)sc_errorf_span2(
                sc, 222u, ls->volatile_loc, ls->first_atomic_loc,
                "accessed atomically here", false,
                "access shared variables exclusively via C11 <stdatomic.h>, never mixing volatile",
                "location '%s' mixes 'volatile' and atomic accesses", ls->name);
        }

        /* Check 1: Unpaired release / acquire ordering */
        if (!ls->escaped) {
            if (ls->has_explicit_release && !ls->has_acquire && !ls->in_unsafe_rel &&
                (ls->has_load || !ls->is_external_global)) {
                if (ls->has_load && ls->first_load_loc.line > 0u) {
                    (void)sc_errorf_span2(
                        sc, 220u, ls->explicit_rel_loc, ls->first_load_loc,
                        "only loaded without acquire ordering here", false,
                        "pair memory_order_release stores with memory_order_acquire (or seq_cst) loads, or use memory_order_relaxed",
                        "atomic location '%s' is stored with release ordering but never loaded with acquire ordering",
                        ls->name);
                } else {
                    (void)sc_errorf(
                        sc, 220u, ls->explicit_rel_loc, false,
                        "pair memory_order_release stores with memory_order_acquire (or seq_cst) loads, or use memory_order_relaxed",
                        "atomic location '%s' is stored with release ordering but nothing acquires it",
                        ls->name);
                }
            }
            if (ls->has_explicit_acquire && !ls->has_release && !ls->in_unsafe_acq &&
                (ls->has_store || !ls->is_external_global)) {
                if (ls->has_store && ls->first_store_loc.line > 0u) {
                    (void)sc_errorf_span2(
                        sc, 220u, ls->explicit_acq_loc, ls->first_store_loc,
                        "only stored without release ordering here", false,
                        "pair memory_order_acquire loads with memory_order_release (or seq_cst) stores, or use memory_order_relaxed",
                        "atomic location '%s' is loaded with acquire ordering but never stored with release ordering",
                        ls->name);
                } else {
                    (void)sc_errorf(
                        sc, 220u, ls->explicit_acq_loc, false,
                        "pair memory_order_acquire loads with memory_order_release (or seq_cst) stores, or use memory_order_relaxed",
                        "atomic location '%s' is loaded with acquire ordering but nothing releases it",
                        ls->name);
                }
            }
        }
    }

    /* 4. Check 5: Dekker store-then-load cross-pair missing memory_order_seq_cst */
    for (uint32_t i = 0u; i < ac.sl_count; i++) {
        const AtomicStoreLoadPair *p1 = &ac.sl_pairs[i];
        if (p1->in_unsafe) { continue; }
        for (uint32_t j = i + 1u; j < ac.sl_count; j++) {
            const AtomicStoreLoadPair *p2 = &ac.sl_pairs[j];
            if (p2->in_unsafe) { continue; }
            if (aloc_eq(p1->store_loc, p2->load_loc) && aloc_eq(p1->load_loc, p2->store_loc)) {
                if (!p1->ordered_seq_cst || !p2->ordered_seq_cst) {
                    ZeusSourceLoc pri = !p1->ordered_seq_cst ? p1->load_site : p2->load_site;
                    ZeusSourceLoc sec = !p1->ordered_seq_cst ? p2->load_site : p1->load_site;
                    (void)sc_errorf_span2(
                        sc, 224u, pri, sec,
                        "reverse store-then-load pair here", false,
                        "use memory_order_seq_cst on both the store and load (or an atomic_thread_fence(memory_order_seq_cst) between them)",
                        "Dekker store-then-load pattern on distinct atomics requires memory_order_seq_cst on both sides");
                    /* Avoid flooding duplicate reports for the same pair */
                    goto done_dekker;
                }
            }
        }
    }
done_dekker:
    return;
}
