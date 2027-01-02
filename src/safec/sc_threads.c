#include "safec/sc_internal.h"

#include <string.h>

#define SC_LOCK_MAX_HELD        16u
#define SC_LOCK_SANITY_MAX_VARS 65536u

typedef enum LockKeyKind {
    LK_NONE = 0,
    LK_GLOBAL,
    LK_LOCAL
} LockKeyKind;

typedef struct LockKey {
    uint8_t kind;
    const ZeusGlobal *global;
    uint32_t var_id;
    const ZeusField *field; /* NULL if the global/local itself is the lock */
} LockKey;

typedef struct LockBorrowInfo {
    bool is_guarded;
    bool dead_after_unlock;
    LockKey lock;
    ZeusSourceLoc unlock_loc;
} LockBorrowInfo;

typedef struct LockBlockState {
    bool reachable;
    LockKey held[SC_LOCK_MAX_HELD];
    uint32_t held_cnt;
    LockBorrowInfo *borrows;
    const ZeusFunc **fn_vals;
    /* Branch-sensitive trylock tracking (`int r = pthread_mutex_trylock(&m); if (r == 0) ...`) */
    uint32_t trylock_var_id;
    bool trylock_has_var;
    bool trylock_zero_is_acquired;
    LockKey trylock_key;
} LockBlockState;

typedef struct LockOrder LockOrder;

typedef struct ThreadCtx {
    ScContext *sc;
    const ScCfg *cfg;
    LockOrder *lock_order;
    uint32_t var_count;
    bool *sig_checked;
    uint32_t func_cap;
    bool emit_diags;
    LockKey expected_exit[SC_LOCK_MAX_HELD];
    uint32_t expected_exit_cnt;
} ThreadCtx;

static void lock_state_alloc(ZeusArena *arena, LockBlockState *st, uint32_t var_count) {
    memset(st, 0, sizeof(*st));
    if (var_count > 0u) {
        st->borrows = ZEUS_ARENA_NEW_ARRAY(arena, LockBorrowInfo, var_count);
        st->fn_vals = ZEUS_ARENA_NEW_ARRAY(arena, const ZeusFunc *, var_count);
    }
}

static void lock_state_copy(LockBlockState *dst, const LockBlockState *src, uint32_t var_count) {
    dst->reachable = src->reachable;
    dst->held_cnt = src->held_cnt;
    if (src->held_cnt > 0u) {
        memcpy(dst->held, src->held, sizeof(LockKey) * src->held_cnt);
    }
    dst->trylock_var_id = src->trylock_var_id;
    dst->trylock_has_var = src->trylock_has_var;
    dst->trylock_zero_is_acquired = src->trylock_zero_is_acquired;
    dst->trylock_key = src->trylock_key;
    if (var_count > 0u) {
        memcpy(dst->borrows, src->borrows, sizeof(LockBorrowInfo) * (size_t)var_count);
        memcpy(dst->fn_vals, src->fn_vals, sizeof(const ZeusFunc *) * (size_t)var_count);
    }
}

/* ---------- LockKey Helpers ---------- */

static bool lock_key_eq(LockKey a, LockKey b) {
    if (a.kind != b.kind || a.kind == LK_NONE) { return false; }
    if (a.kind == LK_GLOBAL) { return a.global == b.global && a.field == b.field; }
    return a.var_id == b.var_id && a.field == b.field;
}

static bool lockset_contains(const LockKey *arr, uint32_t cnt, LockKey k) {
    for (uint32_t i = 0u; i < cnt; i++) {
        if (lock_key_eq(arr[i], k)) { return true; }
    }
    return false;
}

static bool lockset_add(LockKey *arr, uint32_t *cnt, LockKey k) {
    if (k.kind == LK_NONE) { return false; }
    if (lockset_contains(arr, *cnt, k)) { return false; }
    if (*cnt < SC_LOCK_MAX_HELD) {
        arr[(*cnt)++] = k;
        return true;
    }
    return false;
}

static bool lockset_remove(LockKey *arr, uint32_t *cnt, LockKey k) {
    for (uint32_t i = 0u; i < *cnt; i++) {
        if (lock_key_eq(arr[i], k)) {
            for (uint32_t j = i + 1u; j < *cnt; j++) {
                arr[j - 1u] = arr[j];
            }
            (*cnt)--;
            return true;
        }
    }
    return false;
}

static bool lockset_equal(const LockKey *a, uint32_t ac, const LockKey *b, uint32_t bc) {
    if (ac != bc) { return false; }
    for (uint32_t i = 0u; i < ac; i++) {
        if (!lockset_contains(b, bc, a[i])) { return false; }
    }
    return true;
}

/* P0-4 / ZEUS-042: Query optional _Lock_rank(N) on a LockKey (field, global, or local). */
static bool lock_key_rank(const ThreadCtx *tc, LockKey k, int64_t *out_rank) {
    if (k.kind == LK_NONE) { return false; }
    if (k.field != NULL) {
        if (k.field->safec != NULL && k.field->safec->has_lock_rank) {
            *out_rank = k.field->safec->lock_rank;
            return true;
        }
        return false;
    }
    if (k.kind == LK_GLOBAL && k.global != NULL) {
        if (k.global->safec != NULL && k.global->safec->has_lock_rank) {
            *out_rank = k.global->safec->lock_rank;
            return true;
        }
        return false;
    }
    if (k.kind == LK_LOCAL && tc != NULL && tc->cfg != NULL && k.var_id < tc->cfg->var_count) {
        const ZeusVar *v = tc->cfg->vars[k.var_id];
        if (v != NULL && v->safec != NULL && v->safec->has_lock_rank) {
            *out_rank = v->safec->lock_rank;
            return true;
        }
    }
    return false;
}

/* Enforce strict ascending _Lock_rank(N) acquisition order to prevent ABBA deadlocks ([SC0181]). */
static bool check_lock_rank_order(const ThreadCtx *tc, const LockBlockState *st,
                                  LockKey acq_lk, ZeusSourceLoc loc, const char *callee_name) {
    if (tc == NULL || !tc->emit_diags || st == NULL) { return false; }
    int64_t acq_rank = 0;
    if (!lock_key_rank(tc, acq_lk, &acq_rank)) { return false; }
    bool all_ranked = true;
    for (uint32_t i = 0u; i < st->held_cnt; i++) {
        int64_t held_rank = 0;
        if (!lock_key_rank(tc, st->held[i], &held_rank)) {
            all_ranked = false;
            continue;
        }
        if (held_rank >= acq_rank) {
            (void)sc_errorf(tc->sc, 181u, loc, false,
                            "always acquire locks in strictly ascending _Lock_rank(N) order (lower rank before higher rank)",
                            "lock-order violation calling '%s': acquiring _Lock_rank(%lld) while holding _Lock_rank(%lld)",
                            callee_name != NULL ? callee_name : "",
                            (long long)acq_rank, (long long)held_rank);
            return true;
        }
    }
    return all_ranked && st->held_cnt > 0u;
}

static uint32_t resolve_var_id(const ZeusFunc *fn, const ZeusVar *v);
static LockKey extract_lock_key(const ZeusFunc *cur_fn, const ZeusExpr *e,
                                const ZeusExpr *const *call_args, uint32_t arg_count);

/* ---------- Global Lock Order DAG & Transitive Lock Analysis ([SC0053]) ---------- */

typedef struct GlobalLockSet {
    const ZeusGlobal **items;
    uint32_t count;
    uint32_t cap;
} GlobalLockSet;

typedef struct LockOrderNode {
    const ZeusGlobal *lock;
    ZeusSourceLoc decl_loc;
    bool has_order_decl;
    GlobalLockSet after;
} LockOrderNode;

typedef struct LockKeptRef {
    const ZeusFunc *fn;
    ZeusSourceLoc loc;
    bool in_unsafe;
    uint32_t unsafe_id;
} LockKeptRef;

typedef struct LockFuncBody {
    bool computed;
    bool skipped;
    GlobalLockSet takes;
    const ZeusFunc **calls;
    uint32_t call_count;
    uint32_t call_cap;
    LockKeptRef *kept;
    uint32_t kept_count;
    uint32_t kept_cap;
} LockFuncBody;

struct LockOrder {
    ScContext *sc;
    LockOrderNode *nodes;
    uint32_t node_count;
    uint32_t node_cap;
    LockFuncBody *bodies;
    GlobalLockSet *takes_cache;
    bool *takes_done;
    uint32_t func_cap;
};

static bool glset_contains(const GlobalLockSet *s, const ZeusGlobal *g) {
    if (s == NULL || g == NULL) { return false; }
    for (uint32_t i = 0u; i < s->count; i++) {
        if (s->items[i] == g) { return true; }
    }
    return false;
}

static void glset_add(ZeusArena *arena, GlobalLockSet *s, const ZeusGlobal *g) {
    if (g == NULL || glset_contains(s, g)) { return; }
    if (s->count >= s->cap) {
        uint32_t ncap = (s->cap == 0u) ? 4u : s->cap * 2u;
        const ZeusGlobal **ni = ZEUS_ARENA_NEW_ARRAY(arena, const ZeusGlobal *, ncap);
        if (s->count > 0u) {
            memcpy(ni, s->items, sizeof(const ZeusGlobal *) * s->count);
        }
        s->items = ni;
        s->cap = ncap;
    }
    s->items[s->count++] = g;
}

static const ZeusGlobal *named_global_lock(const ZeusExpr *e) {
    if (e == NULL) { return NULL; }
    while (e != NULL) {
        if (e->kind == EXPR_CAST) {
            e = e->cast.operand;
        } else if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR) {
            e = e->unary.operand;
        } else {
            break;
        }
    }
    if (e == NULL) { return NULL; }
    if (e->kind == EXPR_GLOBAL && e->global != NULL && !e->global->is_tls) {
        return e->global;
    }
    if (e->kind == EXPR_VAR && e->var != NULL && e->var->static_global != NULL &&
        !e->var->static_global->is_tls) {
        return e->var->static_global;
    }
    return NULL;
}

static const ZeusFunc *unwrap_func_ref(const ZeusExpr *e) {
    if (e == NULL) { return NULL; }
    while (e != NULL) {
        if (e->kind == EXPR_CAST) {
            e = e->cast.operand;
        } else if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR) {
            e = e->unary.operand;
        } else {
            break;
        }
    }
    if (e != NULL && e->kind == EXPR_FUNC_REF && e->func_ref != NULL) {
        return e->func_ref;
    }
    return NULL;
}

static bool lock_is_builtin_blocking_acquire(const char *cname) {
    if (cname == NULL) { return false; }
    return strcmp(cname, "pthread_mutex_lock") == 0 ||
           strcmp(cname, "pthread_rwlock_rdlock") == 0 ||
           strcmp(cname, "pthread_rwlock_wrlock") == 0 ||
           strcmp(cname, "mtx_lock") == 0 ||
           strcmp(cname, "os_unfair_lock_lock") == 0;
}

static bool lock_is_builtin_release(const char *cname) {
    if (cname == NULL) { return false; }
    return strcmp(cname, "pthread_mutex_unlock") == 0 ||
           strcmp(cname, "pthread_rwlock_unlock") == 0 ||
           strcmp(cname, "mtx_unlock") == 0 ||
           strcmp(cname, "os_unfair_lock_unlock") == 0;
}

static int32_t lock_thread_spawn_entry_arg(const ZeusFunc *cf) {
    if (cf == NULL || cf->name.ptr == NULL) { return -1; }
    if (!sc_func_is_system_or_legacy(cf) && cf->is_defined) { return -1; }
    const char *n = cf->name.ptr;
    if (strcmp(n, "pthread_create") == 0) { return 2; }
    if (strcmp(n, "thrd_create") == 0) { return 1; }
    return -1;
}

static bool lock_arg_is_at_once(const ZeusFunc *cf, uint32_t arg_idx) {
    if (cf == NULL) { return false; }
    if (cf->safec != NULL) {
        if (cf->safec->is_unsafe) { return true; }
        if (cf->safec->has_callback) {
            return cf->safec->callback_fn_idx == 0u || (arg_idx + 1u == cf->safec->callback_fn_idx);
        }
    }
    if (sc_func_is_system_or_legacy(cf) && cf->name.ptr != NULL) {
        const char *n = cf->name.ptr;
        return strcmp(n, "qsort") == 0 || strcmp(n, "qsort_r") == 0 ||
               strcmp(n, "qsort_s") == 0 || strcmp(n, "bsearch") == 0 ||
               strcmp(n, "bsearch_s") == 0 || strcmp(n, "lfind") == 0 ||
               strcmp(n, "lsearch") == 0 || strcmp(n, "twalk") == 0 ||
               strcmp(n, "tdestroy") == 0 || strcmp(n, "ftw") == 0 ||
               strcmp(n, "nftw") == 0;
    }
    return false;
}

static int32_t lock_order_find_idx(const LockOrder *lo, const ZeusGlobal *g) {
    if (lo == NULL || g == NULL) { return -1; }
    for (uint32_t i = 0u; i < lo->node_count; i++) {
        if (lo->nodes[i].lock == g) { return (int32_t)i; }
    }
    return -1;
}

static LockOrderNode *lock_order_find_node(const LockOrder *lo, const ZeusGlobal *g) {
    int32_t idx = lock_order_find_idx(lo, g);
    return (idx >= 0) ? &lo->nodes[(uint32_t)idx] : NULL;
}

static LockOrderNode *lock_order_get_node(LockOrder *lo, const ZeusGlobal *g) {
    LockOrderNode *n = lock_order_find_node(lo, g);
    if (n != NULL) { return n; }
    if (lo->node_count >= lo->node_cap) {
        uint32_t ncap = (lo->node_cap == 0u) ? 16u : lo->node_cap * 2u;
        LockOrderNode *nn = ZEUS_ARENA_NEW_ARRAY(lo->sc->arena, LockOrderNode, ncap);
        if (lo->node_count > 0u) {
            memcpy(nn, lo->nodes, sizeof(LockOrderNode) * lo->node_count);
        }
        lo->nodes = nn;
        lo->node_cap = ncap;
    }
    n = &lo->nodes[lo->node_count++];
    memset(n, 0, sizeof(*n));
    n->lock = g;
    n->decl_loc = g->loc;
    return n;
}

static bool lock_order_comes_before(const LockOrder *lo, const ZeusGlobal *a, const ZeusGlobal *b) {
    if (lo == NULL || a == NULL || b == NULL || lo->node_count == 0u) { return false; }
    int32_t start_idx = lock_order_find_idx(lo, a);
    if (start_idx < 0) { return false; }

    uint32_t n = lo->node_count;
    uint8_t seen_buf[128];
    uint32_t work_buf[128];
    uint8_t *seen = (n <= 128u) ? seen_buf : (uint8_t *)calloc(n, sizeof(uint8_t));
    uint32_t *work = (n <= 128u) ? work_buf : (uint32_t *)malloc(n * sizeof(uint32_t));
    if (seen == NULL || work == NULL) {
        if (seen != seen_buf) { free(seen); }
        if (work != work_buf) { free(work); }
        return false;
    }
    if (n <= 128u) {
        memset(seen_buf, 0, n);
    }

    uint32_t work_cnt = 0u;
    work[work_cnt++] = (uint32_t)start_idx;
    bool found = false;
    while (work_cnt > 0u) {
        uint32_t cur_idx = work[--work_cnt];
        const LockOrderNode *nd = &lo->nodes[cur_idx];
        for (uint32_t i = 0u; i < nd->after.count; i++) {
            const ZeusGlobal *nxt = nd->after.items[i];
            if (nxt == b) {
                found = true;
                break;
            }
            int32_t nxt_idx = lock_order_find_idx(lo, nxt);
            if (nxt_idx >= 0 && !seen[(uint32_t)nxt_idx]) {
                seen[(uint32_t)nxt_idx] = 1u;
                work[work_cnt++] = (uint32_t)nxt_idx;
            }
        }
        if (found) { break; }
    }
    if (seen != seen_buf) { free(seen); }
    if (work != work_buf) { free(work); }
    return found;
}

static void lock_body_add_call(ZeusArena *arena, LockFuncBody *b, const ZeusFunc *cf) {
    if (cf == NULL) { return; }
    for (uint32_t i = 0u; i < b->call_count; i++) {
        if (b->calls[i] == cf) { return; }
    }
    if (b->call_count >= b->call_cap) {
        uint32_t ncap = (b->call_cap == 0u) ? 8u : b->call_cap * 2u;
        const ZeusFunc **nc = ZEUS_ARENA_NEW_ARRAY(arena, const ZeusFunc *, ncap);
        if (b->call_count > 0u) {
            memcpy(nc, b->calls, sizeof(const ZeusFunc *) * b->call_count);
        }
        b->calls = nc;
        b->call_cap = ncap;
    }
    b->calls[b->call_count++] = cf;
}

static void lock_body_add_kept(ZeusArena *arena, LockFuncBody *b, const ZeusFunc *fn,
                               ZeusSourceLoc loc, bool in_unsafe, uint32_t unsafe_id) {
    if (fn == NULL) { return; }
    if (b->kept_count >= b->kept_cap) {
        uint32_t ncap = (b->kept_cap == 0u) ? 4u : b->kept_cap * 2u;
        LockKeptRef *nk = ZEUS_ARENA_NEW_ARRAY(arena, LockKeptRef, ncap);
        if (b->kept_count > 0u) {
            memcpy(nk, b->kept, sizeof(LockKeptRef) * b->kept_count);
        }
        b->kept = nk;
        b->kept_cap = ncap;
    }
    LockKeptRef *kr = &b->kept[b->kept_count++];
    kr->fn = fn;
    kr->loc = loc;
    kr->in_unsafe = in_unsafe;
    kr->unsafe_id = unsafe_id;
}

static void lock_walk_stmt(ZeusArena *arena, const ZeusFunc *cur_fn, LockFuncBody *b,
                           const ZeusStmt *s, bool in_unsafe, uint32_t unsafe_id);
static void lock_walk_expr(ZeusArena *arena, const ZeusFunc *cur_fn, LockFuncBody *b,
                           const ZeusExpr *e, bool in_unsafe, uint32_t unsafe_id);

static void lock_walk_init(ZeusArena *arena, const ZeusFunc *cur_fn, LockFuncBody *b,
                           const ZeusInit *init, bool in_unsafe, uint32_t unsafe_id) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        lock_walk_expr(arena, cur_fn, b, init->expr, in_unsafe, unsafe_id);
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            lock_walk_init(arena, cur_fn, b, it->value, in_unsafe, unsafe_id);
        }
    }
}

static void lock_walk_expr(ZeusArena *arena, const ZeusFunc *cur_fn, LockFuncBody *b,
                           const ZeusExpr *e, bool in_unsafe, uint32_t unsafe_id) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_FUNC_REF:
            if (e->func_ref != NULL) {
                lock_body_add_kept(arena, b, e->func_ref, e->loc, in_unsafe, unsafe_id);
            }
            break;
        case EXPR_CALL: {
            const ZeusFunc *cf = unwrap_func_ref(e->call.callee);
            if (cf != NULL) {
                lock_body_add_call(arena, b, cf);
                if (cf->safec != NULL && cf->safec->acquires_locks != NULL) {
                    for (const ZeusSafeCExprItem *it = cf->safec->acquires_locks;
                         it != NULL; it = it->next) {
                        LockKey lk = extract_lock_key(cur_fn, it->expr,
                                                      (const ZeusExpr *const *)e->call.args,
                                                      e->call.arg_count);
                        if (lk.kind == LK_GLOBAL && lk.field == NULL &&
                            lk.global != NULL && !lk.global->is_tls) {
                            glset_add(arena, &b->takes, lk.global);
                        }
                    }
                } else if (cf->name.ptr != NULL &&
                           lock_is_builtin_blocking_acquire(cf->name.ptr) &&
                           e->call.arg_count >= 1u) {
                    LockKey lk = extract_lock_key(cur_fn, e->call.args[0], NULL, 0u);
                    if (lk.kind == LK_GLOBAL && lk.field == NULL &&
                        lk.global != NULL && !lk.global->is_tls) {
                        glset_add(arena, &b->takes, lk.global);
                    }
                }
                int32_t spawn_arg = lock_thread_spawn_entry_arg(cf);
                for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                    bool at_once = lock_arg_is_at_once(cf, i);
                    bool is_spawn_entry = (spawn_arg >= 0 && i == (uint32_t)spawn_arg);
                    const ZeusFunc *af = (at_once || is_spawn_entry) ? unwrap_func_ref(e->call.args[i]) : NULL;
                    if (af != NULL) {
                        if (at_once) {
                            lock_body_add_call(arena, b, af);
                        }
                    } else {
                        lock_walk_expr(arena, cur_fn, b, e->call.args[i], in_unsafe, unsafe_id);
                    }
                }
            } else {
                lock_walk_expr(arena, cur_fn, b, e->call.callee, in_unsafe, unsafe_id);
                for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                    lock_walk_expr(arena, cur_fn, b, e->call.args[i], in_unsafe, unsafe_id);
                }
            }
            break;
        }
        case EXPR_UNARY:
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            lock_walk_expr(arena, cur_fn, b, e->unary.operand, in_unsafe, unsafe_id);
            break;
        case EXPR_BINARY:
            lock_walk_expr(arena, cur_fn, b, e->binary.lhs, in_unsafe, unsafe_id);
            lock_walk_expr(arena, cur_fn, b, e->binary.rhs, in_unsafe, unsafe_id);
            break;
        case EXPR_ASSIGN:
            lock_walk_expr(arena, cur_fn, b, e->assign.lhs, in_unsafe, unsafe_id);
            lock_walk_expr(arena, cur_fn, b, e->assign.rhs, in_unsafe, unsafe_id);
            break;
        case EXPR_TERNARY:
            lock_walk_expr(arena, cur_fn, b, e->ternary.cond, in_unsafe, unsafe_id);
            lock_walk_expr(arena, cur_fn, b, e->ternary.then_expr, in_unsafe, unsafe_id);
            lock_walk_expr(arena, cur_fn, b, e->ternary.else_expr, in_unsafe, unsafe_id);
            break;
        case EXPR_CAST:
            lock_walk_expr(arena, cur_fn, b, e->cast.operand, in_unsafe, unsafe_id);
            break;
        case EXPR_COMMA:
            lock_walk_expr(arena, cur_fn, b, e->comma.lhs, in_unsafe, unsafe_id);
            lock_walk_expr(arena, cur_fn, b, e->comma.rhs, in_unsafe, unsafe_id);
            break;
        case EXPR_MEMBER:
            lock_walk_expr(arena, cur_fn, b, e->member.base, in_unsafe, unsafe_id);
            break;
        case EXPR_COMPOUND_LIT:
            lock_walk_init(arena, cur_fn, b, e->compound_lit.init, in_unsafe, unsafe_id);
            break;
        case EXPR_SAFEC_TAKE:
            lock_walk_expr(arena, cur_fn, b, e->safec_take.lval, in_unsafe, unsafe_id);
            break;
        case EXPR_SAFEC_INTRINSIC:
            lock_walk_expr(arena, cur_fn, b, e->safec_intr.arg0, in_unsafe, unsafe_id);
            lock_walk_expr(arena, cur_fn, b, e->safec_intr.arg1, in_unsafe, unsafe_id);
            lock_walk_expr(arena, cur_fn, b, e->safec_intr.arg2, in_unsafe, unsafe_id);
            break;
        case EXPR_STMT_EXPR:
            lock_walk_stmt(arena, cur_fn, b, e->stmt_expr.block, in_unsafe, unsafe_id);
            lock_walk_expr(arena, cur_fn, b, e->stmt_expr.result, in_unsafe, unsafe_id);
            break;
        case EXPR_VA_ARG:
            lock_walk_expr(arena, cur_fn, b, e->va_arg_expr.ap, in_unsafe, unsafe_id);
            break;
        default:
            break;
    }
}

static void lock_walk_stmt(ZeusArena *arena, const ZeusFunc *cur_fn, LockFuncBody *b,
                           const ZeusStmt *s, bool in_unsafe, uint32_t unsafe_id) {
    if (s == NULL) { return; }
    bool u = in_unsafe;
    uint32_t uid = unsafe_id;
    if ((s->safec_flags & SC_STMT_UNSAFE) != 0u) {
        u = true;
        uid = s->unsafe_region_id;
    }
    switch (s->kind) {
        case STMT_BLOCK:
            for (const ZeusStmt *c = s->block.first; c != NULL; c = c->next) {
                lock_walk_stmt(arena, cur_fn, b, c, u, uid);
            }
            break;
        case STMT_VAR_DECL:
            lock_walk_init(arena, cur_fn, b, s->var_decl.init, u, uid);
            break;
        case STMT_EXPR:
            lock_walk_expr(arena, cur_fn, b, s->expr, u, uid);
            break;
        case STMT_IF:
            lock_walk_expr(arena, cur_fn, b, s->if_stmt.cond, u, uid);
            lock_walk_stmt(arena, cur_fn, b, s->if_stmt.then_stmt, u, uid);
            lock_walk_stmt(arena, cur_fn, b, s->if_stmt.else_stmt, u, uid);
            break;
        case STMT_WHILE:
        case STMT_DO_WHILE:
            lock_walk_expr(arena, cur_fn, b, s->loop.cond, u, uid);
            lock_walk_stmt(arena, cur_fn, b, s->loop.body, u, uid);
            break;
        case STMT_FOR:
            lock_walk_stmt(arena, cur_fn, b, s->for_stmt.init, u, uid);
            lock_walk_expr(arena, cur_fn, b, s->for_stmt.cond, u, uid);
            lock_walk_expr(arena, cur_fn, b, s->for_stmt.post, u, uid);
            lock_walk_stmt(arena, cur_fn, b, s->for_stmt.body, u, uid);
            break;
        case STMT_SWITCH:
            lock_walk_expr(arena, cur_fn, b, s->switch_stmt.cond, u, uid);
            lock_walk_stmt(arena, cur_fn, b, s->switch_stmt.body, u, uid);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            lock_walk_stmt(arena, cur_fn, b, s->case_stmt.body, u, uid);
            break;
        case STMT_LABEL:
            lock_walk_stmt(arena, cur_fn, b, s->label_stmt.body, u, uid);
            break;
        case STMT_GOTO_EXPR:
            lock_walk_expr(arena, cur_fn, b, s->goto_expr.target, u, uid);
            break;
        case STMT_RETURN:
            lock_walk_expr(arena, cur_fn, b, s->ret.value, u, uid);
            break;
        case STMT_ASM_CPUID:
            if (s->asm_cpuid != NULL) {
                lock_walk_expr(arena, cur_fn, b, s->asm_cpuid->in_eax, u, uid);
                lock_walk_expr(arena, cur_fn, b, s->asm_cpuid->in_ecx, u, uid);
                lock_walk_expr(arena, cur_fn, b, s->asm_cpuid->out_eax, u, uid);
                lock_walk_expr(arena, cur_fn, b, s->asm_cpuid->out_ebx, u, uid);
                lock_walk_expr(arena, cur_fn, b, s->asm_cpuid->out_ecx, u, uid);
                lock_walk_expr(arena, cur_fn, b, s->asm_cpuid->out_edx, u, uid);
            }
            break;
        default:
            break;
    }
}

static const LockFuncBody *lock_order_body(LockOrder *lo, const ZeusFunc *fn) {
    if (lo == NULL || fn == NULL || fn->id >= lo->func_cap) { return NULL; }
    LockFuncBody *b = &lo->bodies[fn->id];
    if (!b->computed) {
        b->computed = true;
        if (!fn->is_defined || fn->body == NULL || sc_func_is_system_or_legacy(fn) ||
            (fn->safec != NULL && fn->safec->is_unsafe)) {
            b->skipped = true;
        } else {
            lock_walk_stmt(lo->sc->arena, fn, b, fn->body, false, UINT32_MAX);
        }
    }
    return b->skipped ? NULL : b;
}

static void lock_order_promised(ZeusArena *arena, const ZeusFunc *fn, GlobalLockSet *out) {
    if (fn == NULL || fn->safec == NULL) { return; }
    for (const ZeusSafeCExprItem *it = fn->safec->acquires_locks; it != NULL; it = it->next) {
        const ZeusGlobal *g = named_global_lock(it->expr);
        if (g != NULL) { glset_add(arena, out, g); }
    }
    for (const ZeusSafeCExprItem *it = fn->safec->excludes_locks; it != NULL; it = it->next) {
        const ZeusGlobal *g = named_global_lock(it->expr);
        if (g != NULL) { glset_add(arena, out, g); }
    }
}

static const GlobalLockSet *lock_order_takes(LockOrder *lo, const ZeusFunc *fn) {
    if (lo == NULL || fn == NULL || fn->id >= lo->func_cap) { return NULL; }
    if (lo->takes_done[fn->id]) {
        return &lo->takes_cache[fn->id];
    }
    GlobalLockSet out;
    memset(&out, 0, sizeof(out));
    uint32_t rcap = 16u;
    const ZeusFunc **reached = ZEUS_ARENA_NEW_ARRAY(lo->sc->arena, const ZeusFunc *, rcap);
    uint32_t rcnt = 0u;
    reached[rcnt++] = fn;

    for (uint32_t i = 0u; i < rcnt; i++) {
        const ZeusFunc *g = reached[i];
        lock_order_promised(lo->sc->arena, g, &out);
        if (g->is_static) {
            const LockFuncBody *b = lock_order_body(lo, g);
            if (b != NULL) {
                for (uint32_t ti = 0u; ti < b->takes.count; ti++) {
                    glset_add(lo->sc->arena, &out, b->takes.items[ti]);
                }
                for (uint32_t ci = 0u; ci < b->call_count; ci++) {
                    const ZeusFunc *cal = b->calls[ci];
                    bool seen = false;
                    for (uint32_t ri = 0u; ri < rcnt; ri++) {
                        if (reached[ri] == cal) { seen = true; break; }
                    }
                    if (!seen) {
                        if (rcnt >= rcap) {
                            uint32_t ncap = rcap * 2u;
                            const ZeusFunc **nr = ZEUS_ARENA_NEW_ARRAY(lo->sc->arena, const ZeusFunc *, ncap);
                            memcpy(nr, reached, sizeof(const ZeusFunc *) * rcnt);
                            reached = nr;
                            rcap = ncap;
                        }
                        reached[rcnt++] = cal;
                    }
                }
            }
        }
    }
    lo->takes_cache[fn->id] = out;
    lo->takes_done[fn->id] = true;
    return &lo->takes_cache[fn->id];
}

static void lock_order_check_kept(LockOrder *lo, const LockFuncBody *b) {
    if (lo == NULL || b == NULL) { return; }
    ScContext *sc = lo->sc;
    for (uint32_t i = 0u; i < b->kept_count; i++) {
        const LockKeptRef *kr = &b->kept[i];
        const ZeusFunc *f = kr->fn;
        if (f == NULL) { continue; }
        bool has_acq = (f->safec != NULL && f->safec->acquires_locks != NULL);
        const GlobalLockSet *ts = lock_order_takes(lo, f);
        bool has_takes = (ts != NULL && ts->count > 0u);
        if (!has_acq && !has_takes) { continue; }
        bool su = sc->in_unsafe;
        uint32_t suid = sc->active_unsafe_id;
        sc->in_unsafe = kr->in_unsafe;
        sc->active_unsafe_id = kr->unsafe_id;
        if (has_takes) {
            const char *lname = ts->items[0]->name.ptr != NULL ? ts->items[0]->name.ptr : "";
            (void)sc_errorf(sc, 53u, kr->loc, false,
                            "call it by name, or take the lock before the call through the pointer",
                            "'%s' takes '%s', and a call through a pointer doesn't say so",
                            f->name.ptr != NULL ? f->name.ptr : "", lname);
        } else {
            (void)sc_errorf(sc, 53u, kr->loc, false,
                            "call it by name, or take the lock before the call through the pointer",
                            "'%s' takes a lock, and a call through a pointer doesn't say so",
                            f->name.ptr != NULL ? f->name.ptr : "");
        }
        sc->in_unsafe = su;
        sc->active_unsafe_id = suid;
    }
}

static void lock_order_check_definition(LockOrder *lo, const ZeusFunc *fn) {
    if (lo == NULL || fn == NULL || !fn->is_defined || fn->body == NULL) { return; }
    if (sc_func_is_system_or_legacy(fn)) { return; }
    const LockFuncBody *b = lock_order_body(lo, fn);
    if (b == NULL) { return; }
    lock_order_check_kept(lo, b);
    if (fn->is_static) { return; }
    if (fn->name.ptr != NULL && strcmp(fn->name.ptr, "main") == 0) { return; }

    GlobalLockSet told;
    memset(&told, 0, sizeof(told));
    lock_order_promised(lo->sc->arena, fn, &told);

    GlobalLockSet does;
    memset(&does, 0, sizeof(does));
    for (uint32_t i = 0u; i < b->takes.count; i++) {
        glset_add(lo->sc->arena, &does, b->takes.items[i]);
    }
    for (uint32_t ci = 0u; ci < b->call_count; ci++) {
        const GlobalLockSet *ts = lock_order_takes(lo, b->calls[ci]);
        if (ts != NULL) {
            for (uint32_t ti = 0u; ti < ts->count; ti++) {
                glset_add(lo->sc->arena, &does, ts->items[ti]);
            }
        }
    }
    for (uint32_t i = 0u; i < does.count; i++) {
        const ZeusGlobal *l = does.items[i];
        if (!glset_contains(&told, l)) {
            const char *fname = fn->name.ptr != NULL ? fn->name.ptr : "";
            const char *lname = l->name.ptr != NULL ? l->name.ptr : "";
            (void)sc_errorf(lo->sc, 53u, fn->loc, false,
                            "declare the function '_Excludes(&lock)', or make it 'static' if it is only called in this file",
                            "'%s' takes '%s', and its callers in other files have to know; declare it '_Excludes(&%s)', or make it 'static' if it is only called here",
                            fname, lname, lname);
            return;
        }
    }
}

static void lock_order_check_initializer(LockOrder *lo, const ZeusGlobal *g) {
    if (lo == NULL || g == NULL || g->init == NULL || sc_global_is_system_or_legacy(g)) {
        return;
    }
    LockFuncBody b;
    memset(&b, 0, sizeof(b));
    bool u = (g->safec != NULL && g->safec->is_unsafe);
    uint32_t uid = (g->safec != NULL) ? g->safec->unsafe_region_id : UINT32_MAX;
    lock_walk_init(lo->sc->arena, NULL, &b, g->init, u, uid);
    lock_order_check_kept(lo, &b);
}

static void lock_order_init(LockOrder *lo, ScContext *sc) {
    memset(lo, 0, sizeof(*lo));
    lo->sc = sc;
    lo->func_cap = sc->prog->func_count;
    if (lo->func_cap > 0u) {
        lo->bodies = ZEUS_ARENA_NEW_ARRAY(sc->arena, LockFuncBody, lo->func_cap);
        lo->takes_cache = ZEUS_ARENA_NEW_ARRAY(sc->arena, GlobalLockSet, lo->func_cap);
        lo->takes_done = ZEUS_ARENA_NEW_ARRAY(sc->arena, bool, lo->func_cap);
    }

    for (const ZeusGlobal *g = sc->prog->globals; g != NULL; g = g->next) {
        if (sc_global_is_system_or_legacy(g) || g->safec == NULL) { continue; }
        bool su = sc->in_unsafe;
        uint32_t suid = sc->active_unsafe_id;
        if (g->safec->is_unsafe) {
            sc->in_unsafe = true;
            sc->active_unsafe_id = g->safec->unsafe_region_id;
        }
        for (const ZeusSafeCExprItem *it = g->safec->acquired_before_locks;
             it != NULL; it = it->next) {
            const ZeusGlobal *m = (!g->is_tls) ? named_global_lock(it->expr) : NULL;
            if (m == NULL || !sc_type_is_capability(g->type) || !sc_type_is_capability(m->type)) {
                (void)sc_error(sc, 53u, it->loc.line != 0u ? it->loc : g->loc, false,
                               "the order of locks is declared only between global locks, by name",
                               "use _Acquired_before(other_global_lock) on a global mutex");
                continue;
            }
            LockOrderNode *ng = lock_order_get_node(lo, g);
            ng->has_order_decl = true;
            ng->decl_loc = g->loc;
            glset_add(sc->arena, &ng->after, m);
        }
        for (const ZeusSafeCExprItem *it = g->safec->acquired_after_locks;
             it != NULL; it = it->next) {
            const ZeusGlobal *m = (!g->is_tls) ? named_global_lock(it->expr) : NULL;
            if (m == NULL || !sc_type_is_capability(g->type) || !sc_type_is_capability(m->type)) {
                (void)sc_error(sc, 53u, it->loc.line != 0u ? it->loc : g->loc, false,
                               "the order of locks is declared only between global locks, by name",
                               "use _Acquired_after(other_global_lock) on a global mutex");
                continue;
            }
            LockOrderNode *ng = lock_order_get_node(lo, g);
            ng->has_order_decl = true;
            ng->decl_loc = g->loc;
            LockOrderNode *nm = lock_order_get_node(lo, m);
            glset_add(sc->arena, &nm->after, g);
        }
        sc->in_unsafe = su;
        sc->active_unsafe_id = suid;
    }

    for (uint32_t i = 0u; i < lo->node_count; i++) {
        const LockOrderNode *nd = &lo->nodes[i];
        if (!nd->has_order_decl) { continue; }
        if (lock_order_comes_before(lo, nd->lock, nd->lock)) {
            const char *lname = nd->lock->name.ptr != NULL ? nd->lock->name.ptr : "";
            (void)sc_errorf(sc, 53u, nd->decl_loc, false,
                            "remove one '_Acquired_before' or '_Acquired_after' of the circle",
                            "'%s' is declared to come before itself, through the order of the other locks; remove one '_Acquired_before' or '_Acquired_after' of the circle",
                            lname);
        }
    }
}

static bool check_lock_order_global(const ThreadCtx *tc, const LockBlockState *st,
                                    const ZeusGlobal *acq_g, ZeusSourceLoc loc,
                                    const char *by_name) {
    if (tc == NULL || !tc->emit_diags || tc->lock_order == NULL || st == NULL || acq_g == NULL) {
        return true;
    }
    const char *aname = acq_g->name.ptr != NULL ? acq_g->name.ptr : "";
    for (uint32_t i = 0u; i < st->held_cnt; i++) {
        LockKey h = st->held[i];
        if (h.kind != LK_GLOBAL || h.field != NULL || h.global == NULL || h.global->is_tls) {
            continue;
        }
        if (h.global == acq_g) {
            if (by_name != NULL && by_name[0] != '\0') {
                (void)sc_errorf(tc->sc, 25u, loc, false,
                                "release the lock before calling a function that acquires it",
                                "'%s' takes '%s', which is already held here, so the call would wait forever; give it back first",
                                by_name, aname);
            } else {
                (void)sc_errorf(tc->sc, 25u, loc, false,
                                "release the lock before re-acquiring it",
                                "'%s' is already held here, so taking it again would wait forever; give it back first",
                                aname);
            }
            return false;
        }
        /* Preserve _Lock_rank(N) ascending order when both locks are ranked */
        int64_t hr = 0;
        int64_t ar = 0;
        LockKey acq_lk;
        memset(&acq_lk, 0, sizeof(acq_lk));
        acq_lk.kind = LK_GLOBAL;
        acq_lk.global = acq_g;
        if (lock_key_rank(tc, h, &hr) && lock_key_rank(tc, acq_lk, &ar)) {
            if (hr < ar) { continue; }
            (void)sc_errorf(tc->sc, 181u, loc, false,
                            "always acquire locks in strictly ascending _Lock_rank(N) order (lower rank before higher rank)",
                            "lock-order violation calling '%s': acquiring _Lock_rank(%lld) while holding _Lock_rank(%lld)",
                            by_name != NULL ? by_name : "",
                            (long long)ar, (long long)hr);
            return false;
        }
        const char *hname = h.global->name.ptr != NULL ? h.global->name.ptr : "";
        if (lock_order_comes_before(tc->lock_order, acq_g, h.global)) {
            if (by_name != NULL && by_name[0] != '\0') {
                (void)sc_errorf(tc->sc, 53u, loc, false,
                                "acquire locks in their declared _Acquired_before/_Acquired_after order",
                                "'%s' takes '%s' while '%s' is held, and '%s' is declared to come first; take '%s' before '%s'",
                                by_name, aname, hname, aname, aname, hname);
            } else {
                (void)sc_errorf(tc->sc, 53u, loc, false,
                                "acquire locks in their declared _Acquired_before/_Acquired_after order",
                                "'%s' is taken while '%s' is held, and '%s' is declared to come first; take '%s' before '%s'",
                                aname, hname, aname, aname, hname);
            }
            return false;
        }
        if (!lock_order_comes_before(tc->lock_order, h.global, acq_g)) {
            if (by_name != NULL && by_name[0] != '\0') {
                (void)sc_errorf(tc->sc, 53u, loc, false,
                                "declare an acquisition order with _Acquired_after() or _Acquired_before()",
                                "'%s' takes '%s' while '%s' is held, and no order is declared for the two, so two threads could wait for each other forever; declare '%s' '_Acquired_after(%s)'",
                                by_name, aname, hname, aname, hname);
            } else {
                (void)sc_errorf(tc->sc, 53u, loc, false,
                                "declare an acquisition order with _Acquired_after() or _Acquired_before()",
                                "'%s' is taken while '%s' is held, and no order is declared for the two, so two threads could wait for each other forever; declare '%s' '_Acquired_after(%s)'",
                                aname, hname, aname, hname);
            }
            return false;
        }
    }
    return true;
}

static void check_lock_order_acquire(const ThreadCtx *tc, const LockBlockState *st,
                                     LockKey acq_lk, ZeusSourceLoc loc, const char *callee_name) {
    if (tc == NULL || !tc->emit_diags || st == NULL) { return; }
    if (acq_lk.kind == LK_GLOBAL && acq_lk.field == NULL &&
        acq_lk.global != NULL && !acq_lk.global->is_tls) {
        (void)check_lock_order_global(tc, st, acq_lk.global, loc, NULL);
        return;
    }
    (void)check_lock_rank_order(tc, st, acq_lk, loc, callee_name);
}

static bool match_trylock_call(const ZeusFunc *fn, const ZeusExpr *e,
                               LockKey *out_lk, bool *out_zero_is_acq) {
    if (e == NULL) { return false; }
    while (e != NULL && e->kind == EXPR_CAST && e->cast.is_implicit) { e = e->cast.operand; }
    if (e == NULL || e->kind != EXPR_CALL || e->call.callee == NULL ||
        e->call.callee->kind != EXPR_FUNC_REF || e->call.callee->func_ref == NULL ||
        e->call.arg_count < 1u) {
        return false;
    }
    const char *cn = e->call.callee->func_ref->name.ptr;
    if (cn == NULL) { return false; }
    bool zero_acq = false;
    bool is_try = false;
    if (strcmp(cn, "pthread_mutex_trylock") == 0 ||
        strcmp(cn, "pthread_rwlock_tryrdlock") == 0 ||
        strcmp(cn, "pthread_rwlock_trywrlock") == 0 ||
        strcmp(cn, "mtx_trylock") == 0) {
        is_try = true;
        zero_acq = true;
    } else if (strcmp(cn, "os_unfair_lock_trylock") == 0) {
        is_try = true;
        zero_acq = false; /* returns true (non-zero) when acquired */
    }
    if (!is_try) { return false; }
    LockKey lk = extract_lock_key(fn, e->call.args[0], NULL, 0u);
    if (lk.kind == LK_NONE) { return false; }
    *out_lk = lk;
    *out_zero_is_acq = zero_acq;
    return true;
}

static void lock_apply_branch_trylock(const ThreadCtx *tc, LockBlockState *st,
                                      const ZeusExpr *cond, bool taken, ZeusSourceLoc loc) {
    if (cond == NULL || st == NULL) { return; }
    const ZeusFunc *fn = tc->cfg->func;
    while (cond != NULL && cond->kind == EXPR_CAST && cond->cast.is_implicit) {
        cond = cond->cast.operand;
    }
    if (cond == NULL) { return; }
    if (cond->kind == EXPR_UNARY && cond->unary.op == UN_LOGNOT) {
        lock_apply_branch_trylock(tc, st, cond->unary.operand, !taken, loc);
        return;
    }
    LockKey lk;
    bool zero_acq = false;
    bool matched = false;
    bool acq_on_true = false;

    if (match_trylock_call(fn, cond, &lk, &zero_acq)) {
        matched = true;
        acq_on_true = !zero_acq; /* if(trylock()) true iff non-zero */
    } else if (cond->kind == EXPR_VAR && cond->var != NULL && st->trylock_has_var &&
               resolve_var_id(fn, cond->var) == st->trylock_var_id) {
        matched = true;
        lk = st->trylock_key;
        acq_on_true = !st->trylock_zero_is_acquired;
    } else if (cond->kind == EXPR_BINARY &&
               (cond->binary.op == BIN_EQ || cond->binary.op == BIN_NE)) {
        const ZeusExpr *lhs = cond->binary.lhs;
        const ZeusExpr *rhs = cond->binary.rhs;
        int64_t cv = 0;
        const ZeusExpr *other = NULL;
        if (rhs != NULL && rhs->kind == EXPR_INT_LIT && rhs->int_val == 0u) {
            other = lhs;
        } else if (lhs != NULL && lhs->kind == EXPR_INT_LIT && lhs->int_val == 0u) {
            other = rhs;
        }
        (void)cv;
        if (other != NULL) {
            while (other->kind == EXPR_CAST && other->cast.is_implicit) {
                other = other->cast.operand;
            }
            if (match_trylock_call(fn, other, &lk, &zero_acq)) {
                matched = true;
                acq_on_true = (cond->binary.op == BIN_EQ) ? zero_acq : !zero_acq;
            } else if (other->kind == EXPR_VAR && other->var != NULL && st->trylock_has_var &&
                       resolve_var_id(fn, other->var) == st->trylock_var_id) {
                matched = true;
                lk = st->trylock_key;
                acq_on_true = (cond->binary.op == BIN_EQ) ? st->trylock_zero_is_acquired
                                                          : !st->trylock_zero_is_acquired;
            }
        }
    }

    if (matched && (taken == acq_on_true)) {
        check_lock_rank_order(tc, st, lk, loc, "trylock");
        (void)lockset_add(st->held, &st->held_cnt, lk);
    }
}

static uint32_t resolve_var_id(const ZeusFunc *fn, const ZeusVar *v) {
    if (v == NULL) { return 0u; }
    if (v->is_param && fn != NULL && v->param_idx < fn->param_count &&
        fn->params[v->param_idx] != NULL) {
        return fn->params[v->param_idx]->id;
    }
    return v->id;
}

/* Extract canonical LockKey from an expression (with optional call-site param substitution) */
static LockKey extract_lock_key(const ZeusFunc *cur_fn, const ZeusExpr *e,
                                const ZeusExpr *const *call_args, uint32_t arg_count) {
    LockKey k;
    memset(&k, 0, sizeof(k));
    if (e == NULL) { return k; }

    while (e != NULL) {
        if (e->kind == EXPR_CAST) {
            e = e->cast.operand;
        } else if (e->kind == EXPR_UNARY && (e->unary.op == UN_ADDR || e->unary.op == UN_DEREF)) {
            e = e->unary.operand;
        } else {
            break;
        }
    }
    if (e == NULL) { return k; }

    if (e->kind == EXPR_GLOBAL && e->global != NULL) {
        k.kind = LK_GLOBAL;
        k.global = e->global;
        return k;
    }
    if (e->kind == EXPR_VAR && e->var != NULL) {
        if (call_args != NULL && e->var->is_param && e->var->param_idx < arg_count) {
            return extract_lock_key(cur_fn, call_args[e->var->param_idx], NULL, 0u);
        }
        if (e->var->static_global != NULL) {
            k.kind = LK_GLOBAL;
            k.global = e->var->static_global;
            return k;
        }
        k.kind = LK_LOCAL;
        k.var_id = resolve_var_id(cur_fn, e->var);
        return k;
    }
    if (e->kind == EXPR_MEMBER && e->member.field != NULL && e->member.base != NULL) {
        LockKey base_k = extract_lock_key(cur_fn, e->member.base, call_args, arg_count);
        if (base_k.kind != LK_NONE) {
            base_k.field = e->member.field;
            return base_k;
        }
    }
    return k;
}

static const ZeusGlobal *find_global_by_name(const ZeusProgram *prog, ZeusStr name) {
    if (prog == NULL || name.ptr == NULL) { return NULL; }
    for (const ZeusGlobal *g = prog->globals; g != NULL; g = g->next) {
        if (g->name.ptr == name.ptr) { return g; }
    }
    return NULL;
}

/* Resolve the LockKey guarding a global variable `g` (_Guarded_by or _Pt_guarded_by) */
static LockKey lock_for_global_meta(const ZeusProgram *prog, const ZeusFunc *fn,
                                    const ZeusGlobal *g, bool is_pt) {
    LockKey k;
    memset(&k, 0, sizeof(k));
    if (g == NULL || g->safec == NULL) { return k; }
    bool has = is_pt ? g->safec->has_pt_guarded_by : g->safec->has_guarded_by;
    if (!has) { return k; }
    const ZeusExpr *expr = is_pt ? g->safec->pt_guarded_by_expr : g->safec->guarded_by_expr;
    ZeusStr lname = is_pt ? g->safec->pt_guarded_by_name : g->safec->guarded_by_name;
    if (expr != NULL) {
        k = extract_lock_key(fn, expr, NULL, 0u);
        if (k.kind != LK_NONE) { return k; }
    }
    if (lname.ptr != NULL) {
        const ZeusGlobal *lg = find_global_by_name(prog, lname);
        if (lg != NULL) {
            k.kind = LK_GLOBAL;
            k.global = lg;
            return k;
        }
    }
    return k;
}

static LockKey lock_for_global(const ZeusProgram *prog, const ZeusFunc *fn, const ZeusGlobal *g) {
    return lock_for_global_meta(prog, fn, g, false);
}

/* Resolve the LockKey guarding a local variable `v` (_Pt_guarded_by) */
static LockKey lock_for_var_pt(const ZeusProgram *prog, const ZeusFunc *fn, const ZeusVar *v) {
    LockKey k;
    memset(&k, 0, sizeof(k));
    if (v == NULL || v->safec == NULL || !v->safec->has_pt_guarded_by) { return k; }
    if (v->safec->pt_guarded_by_expr != NULL) {
        k = extract_lock_key(fn, v->safec->pt_guarded_by_expr, NULL, 0u);
        if (k.kind != LK_NONE) { return k; }
    }
    if (v->safec->pt_guarded_by_name.ptr != NULL) {
        const ZeusGlobal *lg = find_global_by_name(prog, v->safec->pt_guarded_by_name);
        if (lg != NULL) {
            k.kind = LK_GLOBAL;
            k.global = lg;
            return k;
        }
    }
    return k;
}

/* Resolve the LockKey guarding a struct field `base.f` or `base->f` (_Guarded_by or _Pt_guarded_by) */
static LockKey lock_for_member_meta(const ZeusProgram *prog, const ZeusFunc *fn,
                                    const ZeusExpr *base, const ZeusField *f, bool is_pt) {
    LockKey k;
    memset(&k, 0, sizeof(k));
    if (f == NULL || f->safec == NULL) { return k; }
    bool has = is_pt ? f->safec->has_pt_guarded_by : f->safec->has_guarded_by;
    if (!has) { return k; }
    const ZeusExpr *expr = is_pt ? f->safec->pt_guarded_by_expr : f->safec->guarded_by_expr;
    ZeusStr lname = is_pt ? f->safec->pt_guarded_by_name : f->safec->guarded_by_name;
    if (expr != NULL && expr->kind == EXPR_GLOBAL) {
        k.kind = LK_GLOBAL;
        k.global = expr->global;
        return k;
    }
    if (lname.ptr != NULL && base != NULL && base->type != NULL) {
        const ZeusType *st = (base->type->kind == TY_PTR) ? base->type->base : base->type;
        if (st != NULL && st->canon != NULL) { st = st->canon; }
        if (st != NULL && st->kind == TY_STRUCT) {
            for (const ZeusField *sf = st->fields; sf != NULL; sf = sf->next) {
                if (sf->name.ptr == lname.ptr) {
                    LockKey bk = extract_lock_key(fn, base, NULL, 0u);
                    if (bk.kind != LK_NONE) {
                        bk.field = sf;
                        return bk;
                    }
                }
            }
        }
        const ZeusGlobal *lg = find_global_by_name(prog, lname);
        if (lg != NULL) {
            k.kind = LK_GLOBAL;
            k.global = lg;
            return k;
        }
    }
    return k;
}

static LockKey lock_for_member(const ZeusProgram *prog, const ZeusFunc *fn,
                               const ZeusExpr *base, const ZeusField *f) {
    return lock_for_member_meta(prog, fn, base, f, false);
}

/* ---------- S5: Mutable Global / Static Ban (SC0024) & Lock Validation ---------- */

static bool type_tag_is_os_sync(const ZeusType *c) {
    if (c == NULL || (c->kind != TY_STRUCT && c->kind != TY_UNION && c->kind != TY_ENUM)) {
        return false;
    }
    if (c->tag.ptr != NULL) {
        const char *t = c->tag.ptr;
        if (strcmp(t, "_opaque_pthread_cond_t") == 0 ||
            strcmp(t, "_opaque_pthread_once_t") == 0 ||
            strcmp(t, "pthread_cond_t") == 0 ||
            strcmp(t, "pthread_once_t") == 0 ||
            strcmp(t, "__pthread_cond_s") == 0 ||
            strcmp(t, "cnd_t") == 0 ||
            strcmp(t, "once_flag") == 0) {
            return true;
        }
    }
    if (c->kind == TY_UNION && c->fields != NULL && c->fields->type != NULL) {
        const ZeusType *fc = c->fields->type->canon != NULL
                                 ? c->fields->type->canon : c->fields->type;
        if ((fc->kind == TY_STRUCT || fc->kind == TY_UNION) &&
            fc->tag.ptr != NULL && strcmp(fc->tag.ptr, "__pthread_cond_s") == 0) {
            return true;
        }
    }
    return false;
}

/* ZEUS-043 / ZEUS-053.4: Arrays of _Atomic elements and standard OS synchronization
 * primitives (pthread_mutex_t, pthread_rwlock_t, pthread_cond_t, pthread_once_t)
 * are concurrency-safe at file/static scope. */
static bool type_is_atomic_or_lock_rec(const ZeusType *ty, uint32_t depth) {
    if (ty == NULL || depth > 32u) { return false; }
    if (ty->is_atomic || sc_type_is_capability(ty)) { return true; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    if (c->is_atomic || sc_type_is_capability(c) || type_tag_is_os_sync(c)) { return true; }
    if (c->kind == TY_ARRAY) {
        return type_is_atomic_or_lock_rec(c->base, depth + 1u);
    }
    return false;
}

static bool type_is_atomic_or_lock(const ZeusType *ty) {
    return type_is_atomic_or_lock_rec(ty, 0u);
}

static bool type_is_capability_or_ptr(const ZeusType *ty) {
    if (ty == NULL) { return false; }
    if (sc_type_is_capability(ty)) { return true; }
    if (ty->kind == TY_PTR && ty->base != NULL && sc_type_is_capability(ty->base)) {
        return true;
    }
    return false;
}

/* Deep constness: pointer targets and struct fields must also be deeply immutable */
static bool type_is_effectively_const_rec(const ZeusType *ty, uint32_t depth,
                                          bool inherited_const) {
    if (ty == NULL || depth > 32u) { return false; }
    bool is_c = inherited_const || ty->is_const;
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    if (c->kind == TY_ARRAY) {
        return type_is_effectively_const_rec(c->base, depth + 1u, is_c);
    }
    if (c->kind == TY_PTR) {
        if (!is_c) { return false; }
        if (c->base == NULL || c->base->kind == TY_FUNC) { return true; }
        if (c->base->kind == TY_VOID) { return c->base->is_const; }
        if (type_is_atomic_or_lock(c->base)) { return true; }
        return type_is_effectively_const_rec(c->base, depth + 1u, false);
    }
    if (c->kind == TY_STRUCT || c->kind == TY_UNION) {
        if (!is_c) { return false; }
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            if (type_is_atomic_or_lock(f->type)) { continue; }
            if (!type_is_effectively_const_rec(f->type, depth + 1u, true)) {
                return false;
            }
        }
        return true;
    }
    return is_c;
}

static bool type_is_effectively_const(const ZeusType *ty) {
    return type_is_effectively_const_rec(ty, 0u, false);
}

static bool func_has_lock_contract(const ZeusFunc *fn) {
    return fn != NULL && fn->safec != NULL &&
           (fn->safec->requires_locks != NULL ||
            fn->safec->acquires_locks != NULL ||
            fn->safec->releases_locks != NULL);
}

static bool validate_struct_field_lock(ScContext *sc, const ZeusType *st, const ZeusField *f,
                                       ZeusSourceLoc loc, bool is_pt) {
    if (f == NULL || f->safec == NULL) { return true; }
    bool has = is_pt ? f->safec->has_pt_guarded_by : f->safec->has_guarded_by;
    if (!has) { return true; }
    const ZeusExpr *expr = is_pt ? f->safec->pt_guarded_by_expr : f->safec->guarded_by_expr;
    ZeusStr lname = is_pt ? f->safec->pt_guarded_by_name : f->safec->guarded_by_name;
    bool valid = false;

    if (expr != NULL && expr->kind == EXPR_GLOBAL && expr->global != NULL) {
        valid = type_is_capability_or_ptr(expr->global->type);
    } else if (lname.ptr != NULL) {
        if (st != NULL && st->kind == TY_STRUCT) {
            for (const ZeusField *sf = st->fields; sf != NULL; sf = sf->next) {
                if (sf->name.ptr == lname.ptr) {
                    valid = type_is_capability_or_ptr(sf->type);
                    break;
                }
            }
        }
        if (!valid) {
            const ZeusGlobal *lg = find_global_by_name(sc->prog, lname);
            if (lg != NULL) {
                valid = type_is_capability_or_ptr(lg->type);
            }
        }
    }
    if (!valid) {
        (void)sc_errorf(sc, 24u, loc, false,
                        "guard field with a sibling or global _Capability(\"mutex\") lock",
                        "%s lock for field '%s' does not resolve to a _Capability mutex",
                        is_pt ? "_Pt_guarded_by" : "_Guarded_by",
                        f->name.ptr != NULL ? f->name.ptr : "");
    }
    return valid;
}

static void validate_struct_locks_rec(ScContext *sc, const ZeusType *ty, ZeusSourceLoc loc,
                                      uint32_t depth) {
    if (ty == NULL || depth > 32u) { return; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    if (c->kind == TY_ARRAY) {
        validate_struct_locks_rec(sc, c->base, loc, depth + 1u);
        return;
    }
    if (c->kind != TY_STRUCT && c->kind != TY_UNION) { return; }
    for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
        ZeusSourceLoc floc = f->loc.line != 0u ? f->loc : loc;
        (void)validate_struct_field_lock(sc, c, f, floc, false);
        (void)validate_struct_field_lock(sc, c, f, floc, true);
        if (f->safec != NULL &&
            (f->safec->acquired_before_locks != NULL || f->safec->acquired_after_locks != NULL)) {
            (void)sc_error(sc, 53u, floc, false,
                           "the order of locks is declared only between global locks, by name",
                           "use _Lock_rank(N) for struct-field locks, or _Acquired_before/_Acquired_after on global locks");
        }
        validate_struct_locks_rec(sc, f->type, floc, depth + 1u);
    }
}

static void validate_sig_handler_func(ScContext *sc, bool *sig_checked, uint32_t func_cap,
                                      const ZeusFunc *hf);

static bool type_is_sigaction_struct(const ZeusType *ty) {
    if (ty == NULL) { return false; }
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    if (c->kind == TY_PTR && c->base != NULL) {
        c = c->base->canon != NULL ? c->base->canon : c->base;
    }
    return c != NULL && c->kind == TY_STRUCT && c->tag.ptr != NULL &&
           strcmp(c->tag.ptr, "sigaction") == 0;
}

static bool field_is_sigaction_handler(const ZeusField *f) {
    if (f == NULL || f->name.ptr == NULL) { return false; }
    return strcmp(f->name.ptr, "sa_handler") == 0 ||
           strcmp(f->name.ptr, "__sa_handler") == 0 ||
           strcmp(f->name.ptr, "sa_sigaction") == 0 ||
           strcmp(f->name.ptr, "__sa_sigaction") == 0;
}

static void check_global_init_expr(ScContext *sc, const ZeusGlobal *dst_g,
                                   const ZeusExpr *e, bool in_sigaction,
                                   bool *sig_checked, uint32_t func_cap);

static void check_global_init(ScContext *sc, const ZeusGlobal *dst_g,
                              const ZeusInit *init, bool in_sigaction,
                              bool *sig_checked, uint32_t func_cap) {
    if (init == NULL) { return; }
    bool sig = in_sigaction || type_is_sigaction_struct(init->type);
    if (init->kind == INIT_EXPR) {
        check_global_init_expr(sc, dst_g, init->expr, sig, sig_checked, func_cap);
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            bool item_sig = sig || field_is_sigaction_handler(it->field);
            check_global_init(sc, dst_g, it->value, item_sig, sig_checked, func_cap);
        }
    }
}

static void check_global_init_expr(ScContext *sc, const ZeusGlobal *dst_g,
                                   const ZeusExpr *e, bool in_sigaction,
                                   bool *sig_checked, uint32_t func_cap) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_GLOBAL:
            if (e->global != NULL && e->global->safec != NULL && e->global->safec->has_guarded_by) {
                LockKey src_lk = lock_for_global(sc->prog, NULL, e->global);
                LockKey dst_lk = lock_for_global(sc->prog, NULL, dst_g);
                LockKey dst_pt = lock_for_global_meta(sc->prog, NULL, dst_g, true);
                bool same_guard = (src_lk.kind != LK_NONE &&
                                   (lock_key_eq(src_lk, dst_lk) || lock_key_eq(src_lk, dst_pt)));
                if (!same_guard) {
                    (void)sc_errorf(sc, 24u, e->loc, false,
                                    "do not escape a pointer to a _Guarded_by global into an unguarded global",
                                    "initializer for global '%s' references _Guarded_by global '%s' without matching guard",
                                    dst_g->name.ptr != NULL ? dst_g->name.ptr : "<anon>",
                                    e->global->name.ptr != NULL ? e->global->name.ptr : "");
                }
            }
            break;
        case EXPR_MEMBER:
            check_global_init_expr(sc, dst_g, e->member.base, in_sigaction, sig_checked, func_cap);
            if (e->member.field != NULL && e->member.field->safec != NULL &&
                e->member.field->safec->has_guarded_by) {
                LockKey src_lk = lock_for_member(sc->prog, NULL, e->member.base, e->member.field);
                LockKey dst_lk = lock_for_global(sc->prog, NULL, dst_g);
                LockKey dst_pt = lock_for_global_meta(sc->prog, NULL, dst_g, true);
                bool same_guard = (src_lk.kind != LK_NONE &&
                                   (lock_key_eq(src_lk, dst_lk) || lock_key_eq(src_lk, dst_pt)));
                if (!same_guard) {
                    (void)sc_errorf(sc, 24u, e->loc, false,
                                    "do not escape a pointer to a _Guarded_by field into an unguarded global",
                                    "initializer for global '%s' references _Guarded_by field '%s' without matching guard",
                                    dst_g->name.ptr != NULL ? dst_g->name.ptr : "<anon>",
                                    e->member.field->name.ptr != NULL ? e->member.field->name.ptr : "");
                }
            }
            break;
        case EXPR_FUNC_REF:
            if (e->func_ref != NULL) {
                if (func_has_lock_contract(e->func_ref)) {
                    (void)sc_errorf(sc, 25u, e->loc, false,
                                    "call lock-annotated functions directly rather than storing them in function pointers",
                                    "cannot take address of function '%s' which carries _Requires_lock/_Acquires_lock/_Releases_lock contracts",
                                    e->func_ref->name.ptr != NULL ? e->func_ref->name.ptr : "");
                }
                if (in_sigaction) {
                    validate_sig_handler_func(sc, sig_checked, func_cap, e->func_ref);
                }
            }
            break;
        case EXPR_UNARY:
            check_global_init_expr(sc, dst_g, e->unary.operand, in_sigaction, sig_checked, func_cap);
            break;
        case EXPR_BINARY:
            check_global_init_expr(sc, dst_g, e->binary.lhs, in_sigaction, sig_checked, func_cap);
            check_global_init_expr(sc, dst_g, e->binary.rhs, in_sigaction, sig_checked, func_cap);
            break;
        case EXPR_TERNARY:
            check_global_init_expr(sc, dst_g, e->ternary.cond, in_sigaction, sig_checked, func_cap);
            check_global_init_expr(sc, dst_g, e->ternary.then_expr, in_sigaction, sig_checked, func_cap);
            check_global_init_expr(sc, dst_g, e->ternary.else_expr, in_sigaction, sig_checked, func_cap);
            break;
        case EXPR_CAST:
            check_global_init_expr(sc, dst_g, e->cast.operand, in_sigaction, sig_checked, func_cap);
            break;
        case EXPR_COMMA:
            check_global_init_expr(sc, dst_g, e->comma.lhs, in_sigaction, sig_checked, func_cap);
            check_global_init_expr(sc, dst_g, e->comma.rhs, in_sigaction, sig_checked, func_cap);
            break;
        case EXPR_COMPOUND_LIT:
            check_global_init(sc, dst_g, e->compound_lit.init,
                              in_sigaction || type_is_sigaction_struct(e->type),
                              sig_checked, func_cap);
            break;
        default:
            break;
    }
}

static void check_mutable_globals(ScContext *sc, bool *sig_checked, uint32_t func_cap) {
    /* Validate _Guarded_by / _Pt_guarded_by locks on all user-defined struct type declarations */
    for (const ZeusTypeDecl *td = sc->prog->type_decls; td != NULL; td = td->next) {
        if (td->type == NULL) { continue; }
        if ((td->type->origin_flags & (ZEUS_FILE_SYSTEM | ZEUS_FILE_LEGACY)) != 0u) { continue; }
        validate_struct_locks_rec(sc, td->type, td->loc, 0u);
    }

    for (const ZeusGlobal *g = sc->prog->globals; g != NULL; g = g->next) {
        if (sc_global_is_system_or_legacy(g)) { continue; }
        if (g->is_extern && g->loc.filename != NULL &&
            strcmp(g->loc.filename, "<repl-vars>") == 0) {
            continue;
        }
        if (g->name.ptr != NULL && strncmp(g->name.ptr, "__", 2u) == 0) { continue; }
        if (g->type == NULL || g->type->kind == TY_FUNC) { continue; }

        bool saved_u = sc->in_unsafe;
        uint32_t saved_uid = sc->active_unsafe_id;
        if (g->safec != NULL && g->safec->is_unsafe) {
            sc->in_unsafe = true;
            sc->active_unsafe_id = g->safec->unsafe_region_id;
        }

        bool ptr_const_pt_guarded = (g->type->kind == TY_PTR && g->type->is_const &&
                                     g->safec != NULL && g->safec->has_pt_guarded_by);

        bool ok = type_is_effectively_const(g->type) ||
                  g->is_tls ||
                  type_is_atomic_or_lock(g->type) ||
                  (g->safec != NULL && g->safec->has_guarded_by) ||
                  ptr_const_pt_guarded;

        /* Struct globals whose every non-const/non-lock field is _Guarded_by or _Atomic */
        if (!ok && g->type->kind == TY_STRUCT) {
            const ZeusType *st = g->type->canon != NULL ? g->type->canon : g->type;
            bool all_safe = (st->fields != NULL);
            for (const ZeusField *f = st->fields; f != NULL; f = f->next) {
                bool f_const_pt = (f->type != NULL && f->type->kind == TY_PTR &&
                                   f->type->is_const && f->safec != NULL &&
                                   f->safec->has_pt_guarded_by);
                if (type_is_effectively_const(f->type) || type_is_atomic_or_lock(f->type) ||
                    (f->safec != NULL && f->safec->has_guarded_by) || f_const_pt) {
                    continue;
                }
                all_safe = false;
                break;
            }
            if (all_safe) { ok = true; }
        }

        if (!ok) {
            (void)sc_errorf(sc, 24u, g->loc, false,
                            "mark global/static variable const (with const pointee), _Thread_local, _Atomic, _Guarded_by(lock), or __unsafe",
                            "mutable global or static variable '%s' is not thread-safe in Safe C",
                            g->name.ptr != NULL ? g->name.ptr : "<anon>");
        }
        if (g->safec != NULL && g->safec->has_guarded_by) {
            LockKey lk = lock_for_global(sc->prog, NULL, g);
            if (lk.kind == LK_NONE || lk.global == NULL ||
                !type_is_capability_or_ptr(lk.global->type)) {
                (void)sc_errorf(sc, 24u, g->loc, false,
                                "guard global with a _Capability(\"mutex\") lock variable",
                                "_Guarded_by lock for global '%s' is not a _Capability mutex",
                                g->name.ptr != NULL ? g->name.ptr : "");
            }
        }
        if (g->safec != NULL && g->safec->has_pt_guarded_by) {
            LockKey lk = lock_for_global_meta(sc->prog, NULL, g, true);
            if (lk.kind == LK_NONE || lk.global == NULL ||
                !type_is_capability_or_ptr(lk.global->type)) {
                (void)sc_errorf(sc, 24u, g->loc, false,
                                "guard pointee with a _Capability(\"mutex\") lock variable",
                                "_Pt_guarded_by lock for global '%s' is not a _Capability mutex",
                                g->name.ptr != NULL ? g->name.ptr : "");
            }
        }
        validate_struct_locks_rec(sc, g->type, g->loc, 0u);

        if (g->init != NULL && !g->is_tls) {
            check_global_init(sc, g, g->init, type_is_sigaction_struct(g->type),
                              sig_checked, func_cap);
        }

        sc->in_unsafe = saved_u;
        sc->active_unsafe_id = saved_uid;
    }
}

/* ---------- S1-S2: _Send Recursive Ownership Check (SC0028) ---------- */

static bool type_is_sendable_rec(const ZeusType *ty, uint32_t depth, bool at_root_ptr) {
    if (ty == NULL) { return true; }
    if (depth > 8u) { return false; } /* fail closed on deeply nested types */
    const ZeusType *c = ty->canon != NULL ? ty->canon : ty;
    if (c->kind == TY_ARRAY || c->kind == TY_VECTOR) {
        return type_is_sendable_rec(c->base, depth + 1u, false);
    }
    if (c->kind == TY_PTR) {
        ZeusSafeCPtrKind pk = sc_type_ptr_kind(ty);
        if (pk == SC_PTR_STATIC) { return true; }
        if (pk == SC_PTR_IN_POOL || pk == SC_PTR_IN_POOL_OF) { return false; }
        if (pk != SC_PTR_OWNED && !at_root_ptr) { return false; }
        if (c->base != NULL && c->base->kind == TY_FUNC) { return true; }
        return type_is_sendable_rec(c->base, depth + 1u, false);
    }
    if (c->kind == TY_STRUCT || c->kind == TY_UNION) {
        if (sc_type_is_view(c)) { return false; }
        for (const ZeusField *f = c->fields; f != NULL; f = f->next) {
            if (!type_is_sendable_rec(f->type, depth + 1u, false)) {
                return false;
            }
        }
    }
    return true;
}

static bool expr_is_sendable(const ZeusExpr *e) {
    if (e == NULL) { return true; }
    while (e->kind == EXPR_CAST && e->cast.operand != NULL) {
        /* Reject casts from non-sendable pointer types */
        if (e->cast.operand->type != NULL && e->cast.operand->type->kind == TY_PTR) {
            e = e->cast.operand;
        } else {
            break;
        }
    }
    if (e->kind == EXPR_INT_LIT && e->int_val == 0u) { return true; }
    if (e->kind == EXPR_STR_LIT) { return true; }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR) {
        /* &local or &_Thread_local is NEVER sendable across threads! */
        const ZeusExpr *op = e->unary.operand;
        if (op != NULL && op->kind == EXPR_GLOBAL && op->global != NULL) {
            if (op->global->is_tls) { return false; }
            return type_is_effectively_const(op->global->type) ||
                   type_is_atomic_or_lock(op->global->type);
        }
        return false;
    }
    if (e->kind == EXPR_SAFEC_TAKE && e->safec_take.lval != NULL) {
        return type_is_sendable_rec(e->safec_take.lval->type, 0u, true);
    }
    if (e->type != NULL && e->type->kind == TY_PTR) {
        ZeusSafeCPtrKind pk = sc_type_ptr_kind(e->type);
        if (pk == SC_PTR_STATIC) { return true; }
        if (pk == SC_PTR_IN_POOL || pk == SC_PTR_IN_POOL_OF) { return false; }
        if (pk == SC_PTR_OWNED) {
            return type_is_sendable_rec(e->type, 0u, true);
        }
        /* Unannotated borrow pointer cannot be sent across threads */
        return false;
    }
    return type_is_sendable_rec(e->type, 0u, false);
}

/* ---------- Signal Handler Async-Signal-Safe Check (SC0029) ---------- */

static void check_signal_handler_stmt(ScContext *sc, const ZeusStmt *s, const char *hname);
static void check_signal_handler_expr(ScContext *sc, const ZeusExpr *e, const char *hname);

static void check_signal_handler_init(ScContext *sc, const ZeusInit *init, const char *hname) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        check_signal_handler_expr(sc, init->expr, hname);
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            check_signal_handler_init(sc, it->value, hname);
        }
    }
}

static void check_signal_handler_expr(ScContext *sc, const ZeusExpr *e, const char *hname) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_CALL: {
            const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                    ? e->call.callee->func_ref : NULL;
            const char *cn = (cf != NULL && cf->name.ptr != NULL) ? cf->name.ptr : "";
            if (strcmp(cn, "write") != 0 && strcmp(cn, "_exit") != 0 &&
                strcmp(cn, "_Exit") != 0) {
                (void)sc_errorf(sc, 29u, e->loc, false,
                                "only write() and _exit() may be called in a Safe C signal handler",
                                "signal handler '%s' calls async-signal-unsafe function '%s'",
                                hname, cn);
            }
            if (cf == NULL) {
                check_signal_handler_expr(sc, e->call.callee, hname);
            }
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                check_signal_handler_expr(sc, e->call.args[i], hname);
            }
            break;
        }
        case EXPR_UNARY:
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            check_signal_handler_expr(sc, e->unary.operand, hname);
            break;
        case EXPR_BINARY:
            check_signal_handler_expr(sc, e->binary.lhs, hname);
            check_signal_handler_expr(sc, e->binary.rhs, hname);
            break;
        case EXPR_ASSIGN:
            check_signal_handler_expr(sc, e->assign.lhs, hname);
            check_signal_handler_expr(sc, e->assign.rhs, hname);
            break;
        case EXPR_TERNARY:
            check_signal_handler_expr(sc, e->ternary.cond, hname);
            check_signal_handler_expr(sc, e->ternary.then_expr, hname);
            check_signal_handler_expr(sc, e->ternary.else_expr, hname);
            break;
        case EXPR_CAST:
            check_signal_handler_expr(sc, e->cast.operand, hname);
            break;
        case EXPR_COMMA:
            check_signal_handler_expr(sc, e->comma.lhs, hname);
            check_signal_handler_expr(sc, e->comma.rhs, hname);
            break;
        case EXPR_MEMBER:
            check_signal_handler_expr(sc, e->member.base, hname);
            break;
        case EXPR_COMPOUND_LIT:
            check_signal_handler_init(sc, e->compound_lit.init, hname);
            break;
        case EXPR_SAFEC_TAKE:
            check_signal_handler_expr(sc, e->safec_take.lval, hname);
            break;
        case EXPR_SAFEC_INTRINSIC:
            check_signal_handler_expr(sc, e->safec_intr.arg0, hname);
            check_signal_handler_expr(sc, e->safec_intr.arg1, hname);
            check_signal_handler_expr(sc, e->safec_intr.arg2, hname);
            break;
        case EXPR_STMT_EXPR:
            check_signal_handler_stmt(sc, e->stmt_expr.block, hname);
            check_signal_handler_expr(sc, e->stmt_expr.result, hname);
            break;
        case EXPR_VA_ARG:
            check_signal_handler_expr(sc, e->va_arg_expr.ap, hname);
            break;
        default:
            break;
    }
}

static void check_signal_handler_stmt(ScContext *sc, const ZeusStmt *s, const char *hname) {
    if (s == NULL) { return; }
    bool su = sc->in_unsafe;
    uint32_t suid = sc->active_unsafe_id;
    if ((s->safec_flags & SC_STMT_UNSAFE) != 0u) {
        sc->in_unsafe = true;
        sc->active_unsafe_id = s->unsafe_region_id;
    }
    switch (s->kind) {
        case STMT_BLOCK:
            for (const ZeusStmt *c = s->block.first; c != NULL; c = c->next) {
                check_signal_handler_stmt(sc, c, hname);
            }
            break;
        case STMT_VAR_DECL:
            check_signal_handler_init(sc, s->var_decl.init, hname);
            break;
        case STMT_EXPR:
            check_signal_handler_expr(sc, s->expr, hname);
            break;
        case STMT_IF:
            check_signal_handler_expr(sc, s->if_stmt.cond, hname);
            check_signal_handler_stmt(sc, s->if_stmt.then_stmt, hname);
            check_signal_handler_stmt(sc, s->if_stmt.else_stmt, hname);
            break;
        case STMT_WHILE:
        case STMT_DO_WHILE:
            check_signal_handler_expr(sc, s->loop.cond, hname);
            check_signal_handler_stmt(sc, s->loop.body, hname);
            break;
        case STMT_FOR:
            check_signal_handler_stmt(sc, s->for_stmt.init, hname);
            check_signal_handler_expr(sc, s->for_stmt.cond, hname);
            check_signal_handler_expr(sc, s->for_stmt.post, hname);
            check_signal_handler_stmt(sc, s->for_stmt.body, hname);
            break;
        case STMT_SWITCH:
            check_signal_handler_expr(sc, s->switch_stmt.cond, hname);
            check_signal_handler_stmt(sc, s->switch_stmt.body, hname);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            check_signal_handler_stmt(sc, s->case_stmt.body, hname);
            break;
        case STMT_LABEL:
            check_signal_handler_stmt(sc, s->label_stmt.body, hname);
            break;
        case STMT_GOTO_EXPR:
            check_signal_handler_expr(sc, s->goto_expr.target, hname);
            break;
        case STMT_RETURN:
            check_signal_handler_expr(sc, s->ret.value, hname);
            break;
        default:
            break;
    }
    sc->in_unsafe = su;
    sc->active_unsafe_id = suid;
}

static void validate_sig_handler_func(ScContext *sc, bool *sig_checked, uint32_t func_cap,
                                      const ZeusFunc *hf) {
    if (hf == NULL || !hf->is_defined || hf->body == NULL) { return; }
    if (hf->safec != NULL && hf->safec->is_unsafe) { return; }
    if (sig_checked != NULL && hf->id < func_cap) {
        if (sig_checked[hf->id]) { return; }
        sig_checked[hf->id] = true;
    }
    check_signal_handler_stmt(sc, hf->body, hf->name.ptr != NULL ? hf->name.ptr : "");
}

static const ZeusFunc *resolve_handler_func(const ThreadCtx *tc, const LockBlockState *st,
                                            const ZeusExpr *e) {
    while (e != NULL && e->kind == EXPR_CAST) { e = e->cast.operand; }
    if (e == NULL) { return NULL; }
    if (e->kind == EXPR_FUNC_REF) { return e->func_ref; }
    if (e->kind == EXPR_VAR && e->var != NULL && e->var->static_global == NULL &&
        e->var->id < tc->var_count) {
        return st->fn_vals[e->var->id];
    }
    return NULL;
}

static bool expr_targets_sigaction_handler(const ZeusExpr *lhs) {
    if (lhs == NULL || lhs->kind != EXPR_MEMBER || lhs->member.field == NULL) { return false; }
    if (field_is_sigaction_handler(lhs->member.field)) { return true; }
    const ZeusExpr *cur = lhs->member.base;
    while (cur != NULL) {
        if (type_is_sigaction_struct(cur->type)) {
            if (lhs->type != NULL && lhs->type->kind == TY_PTR &&
                lhs->type->base != NULL && lhs->type->base->kind == TY_FUNC) {
                return true;
            }
            break;
        }
        if (cur->kind == EXPR_MEMBER) { cur = cur->member.base; }
        else if (cur->kind == EXPR_CAST) { cur = cur->cast.operand; }
        else { break; }
    }
    return false;
}

static void validate_sigaction_init(const ThreadCtx *tc, const LockBlockState *st,
                                    const ZeusInit *init, bool in_sigaction) {
    if (init == NULL || !tc->emit_diags) { return; }
    bool sig = in_sigaction || type_is_sigaction_struct(init->type);
    if (init->kind == INIT_EXPR) {
        if (sig && init->expr != NULL) {
            const ZeusFunc *hf = resolve_handler_func(tc, st, init->expr);
            if (hf != NULL) {
                validate_sig_handler_func(tc->sc, tc->sig_checked, tc->func_cap, hf);
            }
        }
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            bool item_sig = sig || field_is_sigaction_handler(it->field);
            validate_sigaction_init(tc, st, it->value, item_sig);
        }
    }
}

/* ---------- CFG Lockset + Atomic/Sync Transfer ---------- */

static bool types_same_unqual_shallow(const ZeusType *a, const ZeusType *b) {
    if (a == b) { return true; }
    if (a == NULL || b == NULL || a->kind != b->kind) { return false; }
    if (a->kind == TY_STRUCT || a->kind == TY_UNION || a->kind == TY_ENUM) {
        const ZeusType *ca = a->canon != NULL ? a->canon : a;
        const ZeusType *cb = b->canon != NULL ? b->canon : b;
        return ca == cb;
    }
    if (a->kind == TY_ARRAY) {
        return a->array_len == b->array_len && types_same_unqual_shallow(a->base, b->base);
    }
    if (a->kind == TY_PTR) {
        return types_same_unqual_shallow(a->base, b->base);
    }
    return a->size == b->size && a->is_unsigned == b->is_unsigned;
}

/* Check if ptr_expr refers to a _Pt_guarded_by pointer */
static LockKey expr_pt_guarded_lock(const ThreadCtx *tc, const ZeusExpr *ptr_expr,
                                    bool *out_has_pt, const char **out_name) {
    LockKey none;
    memset(&none, 0, sizeof(none));
    *out_has_pt = false;
    *out_name = NULL;
    const ZeusExpr *e = ptr_expr;
    while (e != NULL) {
        if (e->kind == EXPR_CAST) {
            e = e->cast.operand;
        } else if (e->kind == EXPR_BINARY && (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) &&
                   e->type != NULL && e->type->kind == TY_PTR) {
            e = (e->binary.lhs != NULL && e->binary.lhs->type != NULL &&
                 e->binary.lhs->type->kind == TY_PTR)
                    ? e->binary.lhs : e->binary.rhs;
        } else {
            break;
        }
    }
    if (e == NULL) { return none; }
    const ZeusFunc *fn = tc->cfg->func;
    if (e->kind == EXPR_GLOBAL && e->global != NULL && e->global->safec != NULL &&
        e->global->safec->has_pt_guarded_by) {
        *out_has_pt = true;
        *out_name = e->global->name.ptr;
        return lock_for_global_meta(tc->sc->prog, fn, e->global, true);
    }
    if (e->kind == EXPR_VAR && e->var != NULL) {
        if (e->var->static_global != NULL && e->var->static_global->safec != NULL &&
            e->var->static_global->safec->has_pt_guarded_by) {
            *out_has_pt = true;
            *out_name = e->var->name.ptr;
            return lock_for_global_meta(tc->sc->prog, fn, e->var->static_global, true);
        }
        if (e->var->safec != NULL && e->var->safec->has_pt_guarded_by) {
            *out_has_pt = true;
            *out_name = e->var->name.ptr;
            return lock_for_var_pt(tc->sc->prog, fn, e->var);
        }
    }
    if (e->kind == EXPR_MEMBER && e->member.field != NULL && e->member.field->safec != NULL &&
        e->member.field->safec->has_pt_guarded_by) {
        *out_has_pt = true;
        *out_name = e->member.field->name.ptr;
        return lock_for_member_meta(tc->sc->prog, fn, e->member.base, e->member.field, true);
    }
    return none;
}

static LockKey expr_guarded_lock_origin(const ThreadCtx *tc, const LockBlockState *st,
                                        const ZeusExpr *e) {
    LockKey none;
    memset(&none, 0, sizeof(none));
    if (e == NULL) { return none; }
    while (e->kind == EXPR_CAST) { e = e->cast.operand; }
    if (e->kind == EXPR_BINARY && (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) &&
        e->type != NULL && e->type->kind == TY_PTR) {
        const ZeusExpr *pe = (e->binary.lhs->type != NULL && e->binary.lhs->type->kind == TY_PTR)
                                ? e->binary.lhs : e->binary.rhs;
        return expr_guarded_lock_origin(tc, st, pe);
    }
    {
        bool has_pt = false;
        const char *pt_name = NULL;
        LockKey ptlk = expr_pt_guarded_lock(tc, e, &has_pt, &pt_name);
        if (has_pt && ptlk.kind != LK_NONE) { return ptlk; }
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR && e->unary.operand != NULL) {
        const ZeusExpr *op = e->unary.operand;
        if (op->kind == EXPR_GLOBAL && op->global != NULL) {
            return lock_for_global(tc->sc->prog, tc->cfg->func, op->global);
        }
        if (op->kind == EXPR_VAR && op->var != NULL && op->var->static_global != NULL) {
            return lock_for_global(tc->sc->prog, tc->cfg->func, op->var->static_global);
        }
        if (op->kind == EXPR_MEMBER && op->member.field != NULL) {
            LockKey mk = lock_for_member(tc->sc->prog, tc->cfg->func, op->member.base, op->member.field);
            if (mk.kind != LK_NONE) { return mk; }
            return expr_guarded_lock_origin(tc, st, op->member.base);
        }
        if (op->kind == EXPR_UNARY && op->unary.op == UN_DEREF) {
            return expr_guarded_lock_origin(tc, st, op->unary.operand);
        }
    }
    if (e->kind == EXPR_VAR && e->var != NULL && e->var->static_global == NULL &&
        e->var->id < tc->var_count && st->borrows[e->var->id].is_guarded) {
        return st->borrows[e->var->id].lock;
    }
    return none;
}

static void kill_guarded_borrows_for_lock(LockBlockState *st, uint32_t var_count,
                                          LockKey lk, ZeusSourceLoc loc) {
    for (uint32_t i = 0u; i < var_count; i++) {
        if (st->borrows[i].is_guarded && lock_key_eq(st->borrows[i].lock, lk)) {
            st->borrows[i].dead_after_unlock = true;
            st->borrows[i].unlock_loc = loc;
        }
    }
}

/* Reject reassigning a local variable currently serving as a LK_LOCAL base in st->held[] */
static void check_and_drop_held_local(const ThreadCtx *tc, LockBlockState *st,
                                      uint32_t vid, const char *vname, ZeusSourceLoc loc) {
    bool found = false;
    for (uint32_t i = 0u; i < st->held_cnt; i++) {
        if (st->held[i].kind == LK_LOCAL && st->held[i].var_id == vid) {
            found = true;
            kill_guarded_borrows_for_lock(st, tc->var_count, st->held[i], loc);
            for (uint32_t j = i + 1u; j < st->held_cnt; j++) {
                st->held[j - 1u] = st->held[j];
            }
            st->held_cnt--;
            i--;
        }
    }
    if (found && tc->emit_diags) {
        (void)sc_errorf(tc->sc, 25u, loc, false,
                        "release the held lock before reassigning or modifying the lock/struct pointer",
                        "cannot reassign variable '%s' while a lock derived from it is currently held",
                        vname != NULL ? vname : "");
    }
}

static bool lock_block_join(const ThreadCtx *tc, LockBlockState *dst, const LockBlockState *src,
                            ZeusSourceLoc join_loc);

static void thread_transfer_expr(const ThreadCtx *tc, LockBlockState *st, const ZeusExpr *e);

static void thread_transfer_init(const ThreadCtx *tc, LockBlockState *st, const ZeusVar *var,
                                 const ZeusInit *init) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        thread_transfer_expr(tc, st, init->expr);
        if (var != NULL && var->id < tc->var_count) {
            LockKey gl = expr_guarded_lock_origin(tc, st, init->expr);
            if (gl.kind != LK_NONE) {
                st->borrows[var->id].is_guarded = true;
                st->borrows[var->id].dead_after_unlock = false;
                st->borrows[var->id].lock = gl;
            }
            st->fn_vals[var->id] = resolve_handler_func(tc, st, init->expr);
            if (tc->emit_diags && var->type != NULL &&
                (var->type->kind == TY_STRUCT || var->type->kind == TY_UNION) &&
                sc_type_contains_atomic_or_lock(var->type, 0u)) {
                (void)sc_error(tc->sc, 29u, init->loc, false,
                               "initialize structs containing _Atomic or _Capability fields in place rather than copying",
                               "cannot copy-initialize a struct containing _Atomic or _Capability lock");
            }
        }
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            thread_transfer_init(tc, st, NULL, it->value);
        }
        if (tc->emit_diags &&
            ((var != NULL && type_is_sigaction_struct(var->type)) ||
             type_is_sigaction_struct(init->type))) {
            validate_sigaction_init(tc, st, init, true);
        }
    }
}

static void check_guarded_access_required(const ThreadCtx *tc, const LockBlockState *st,
                                          LockKey need, ZeusSourceLoc loc, const char *name,
                                          bool is_pt) {
    if (!tc->emit_diags) { return; }
    if (need.kind == LK_NONE || !lockset_contains(st->held, st->held_cnt, need)) {
        (void)sc_errorf(tc->sc, 26u, loc, false,
                        "acquire the protecting mutex before accessing guarded data (or annotate the function with _Requires_lock)",
                        "accessing %s data '%s' without holding its protecting lock",
                        is_pt ? "_Pt_guarded_by" : "_Guarded_by",
                        name != NULL ? name : "");
    }
}

static void check_ptr_deref_guards(const ThreadCtx *tc, const LockBlockState *st,
                                   const ZeusExpr *ptr_expr, ZeusSourceLoc loc) {
    if (!tc->emit_diags || ptr_expr == NULL) { return; }
    bool has_pt = false;
    const char *pt_name = NULL;
    LockKey ptlk = expr_pt_guarded_lock(tc, ptr_expr, &has_pt, &pt_name);
    if (has_pt) {
        check_guarded_access_required(tc, st, ptlk, loc, pt_name, true);
        return;
    }
    /* Also check deref of a local pointer borrowed from _Pt_guarded_by / _Guarded_by data */
    const ZeusExpr *e = ptr_expr;
    while (e != NULL) {
        if (e->kind == EXPR_CAST) { e = e->cast.operand; }
        else if (e->kind == EXPR_BINARY && (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) &&
                 e->type != NULL && e->type->kind == TY_PTR) {
            e = (e->binary.lhs != NULL && e->binary.lhs->type != NULL &&
                 e->binary.lhs->type->kind == TY_PTR)
                    ? e->binary.lhs : e->binary.rhs;
        } else {
            break;
        }
    }
    if (e != NULL && e->kind == EXPR_VAR && e->var != NULL && e->var->static_global == NULL &&
        e->var->id < tc->var_count && st->borrows[e->var->id].is_guarded &&
        !st->borrows[e->var->id].dead_after_unlock) {
        check_guarded_access_required(tc, st, st->borrows[e->var->id].lock, loc,
                                      e->var->name.ptr, true);
    }
}

static void thread_transfer_expr(const ThreadCtx *tc, LockBlockState *st, const ZeusExpr *e) {
    if (e == NULL || !st->reachable) { return; }
    const ZeusFunc *fn = tc->cfg->func;

    switch (e->kind) {
        case EXPR_INT_LIT:
        case EXPR_FLOAT_LIT:
        case EXPR_STR_LIT:
        case EXPR_LABEL_ADDR:
            break;

        case EXPR_FUNC_REF:
            /* Non-direct-callee function reference (taking address of function):
             * reject functions with _Requires/_Acquires/_Releases lock contracts! */
            if (tc->emit_diags && e->func_ref != NULL && func_has_lock_contract(e->func_ref)) {
                (void)sc_errorf(tc->sc, 25u, e->loc, false,
                                "call lock-annotated functions directly rather than through function pointers",
                                "cannot take address of function '%s' which carries _Requires_lock/_Acquires_lock/_Releases_lock contracts",
                                e->func_ref->name.ptr != NULL ? e->func_ref->name.ptr : "");
            }
            break;

        case EXPR_GLOBAL:
            if (e->global != NULL && e->global->safec != NULL && e->global->safec->has_guarded_by) {
                LockKey lk = lock_for_global(tc->sc->prog, fn, e->global);
                check_guarded_access_required(tc, st, lk, e->loc, e->global->name.ptr, false);
            }
            break;

        case EXPR_VAR:
            if (e->var != NULL) {
                if (e->var->static_global != NULL && e->var->static_global->safec != NULL &&
                    e->var->static_global->safec->has_guarded_by) {
                    LockKey lk = lock_for_global(tc->sc->prog, fn, e->var->static_global);
                    check_guarded_access_required(tc, st, lk, e->loc, e->var->name.ptr, false);
                } else if (e->var->static_global == NULL) {
                    if (e->var->id >= tc->var_count) {
                        if (tc->emit_diags) {
                            (void)sc_errorf(tc->sc, 25u, e->loc, true,
                                            "split this function into smaller helper functions",
                                            "local variable '%s' exceeds Safe C concurrency tracking table",
                                            e->var->name.ptr != NULL ? e->var->name.ptr : "");
                        }
                    } else if (st->borrows[e->var->id].dead_after_unlock && tc->emit_diags) {
                        if (sc_errorf(tc->sc, 27u, e->loc, false,
                                      "keep the lock held while using pointers into _Guarded_by data",
                                      "use of pointer '%s' derived from _Guarded_by data after lock was released",
                                      e->var->name.ptr != NULL ? e->var->name.ptr : "")) {
                            sc_note(tc->sc, st->borrows[e->var->id].unlock_loc,
                                    "protecting lock was released here");
                        }
                    }
                }
            }
            break;

        case EXPR_MEMBER:
            thread_transfer_expr(tc, st, e->member.base);
            if (e->member.is_arrow) {
                check_ptr_deref_guards(tc, st, e->member.base, e->loc);
            }
            if (e->member.field != NULL && e->member.field->safec != NULL &&
                e->member.field->safec->has_guarded_by) {
                LockKey lk = lock_for_member(tc->sc->prog, fn, e->member.base, e->member.field);
                check_guarded_access_required(tc, st, lk, e->loc, e->member.field->name.ptr, false);
            }
            break;

        case EXPR_UNARY:
            if (e->unary.op == UN_DEREF) {
                thread_transfer_expr(tc, st, e->unary.operand);
                check_ptr_deref_guards(tc, st, e->unary.operand, e->loc);
                break;
            }
            if (e->unary.op == UN_ADDR && e->unary.operand != NULL &&
                e->unary.operand->kind == EXPR_VAR && e->unary.operand->var != NULL &&
                e->unary.operand->var->static_global == NULL &&
                e->unary.operand->type != NULL && e->unary.operand->type->kind == TY_PTR) {
                /* Taking &p of a local pointer p that is a held lock base could repoint p */
                uint32_t vid = resolve_var_id(fn, e->unary.operand->var);
                check_and_drop_held_local(tc, st, vid, e->unary.operand->var->name.ptr, e->loc);
            }
            if (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) {
                if (tc->emit_diags &&
                    e->unary.operand != NULL && e->unary.operand->type != NULL &&
                    e->unary.operand->type->is_atomic && e->unary.operand->type->kind == TY_BOOL) {
                    (void)sc_error(tc->sc, 29u, e->loc, false,
                                   "use explicit atomic_store() on _Atomic _Bool instead of ++/--",
                                   "arithmetic increment/decrement is forbidden on _Atomic _Bool");
                }
                if (e->unary.operand != NULL && e->unary.operand->kind == EXPR_VAR &&
                    e->unary.operand->var != NULL && e->unary.operand->var->static_global == NULL) {
                    uint32_t vid = resolve_var_id(fn, e->unary.operand->var);
                    check_and_drop_held_local(tc, st, vid, e->unary.operand->var->name.ptr, e->loc);
                }
            }
            thread_transfer_expr(tc, st, e->unary.operand);
            break;

        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            if (tc->emit_diags && e->unary.operand != NULL && e->unary.operand->type != NULL &&
                e->unary.operand->type->is_atomic && e->unary.operand->type->kind == TY_BOOL) {
                (void)sc_error(tc->sc, 29u, e->loc, false,
                               "use explicit atomic_store() on _Atomic _Bool instead of ++/--",
                               "arithmetic increment/decrement is forbidden on _Atomic _Bool");
            }
            if (e->unary.operand != NULL && e->unary.operand->kind == EXPR_VAR &&
                e->unary.operand->var != NULL && e->unary.operand->var->static_global == NULL) {
                uint32_t vid = resolve_var_id(fn, e->unary.operand->var);
                check_and_drop_held_local(tc, st, vid, e->unary.operand->var->name.ptr, e->loc);
            }
            thread_transfer_expr(tc, st, e->unary.operand);
            break;

        case EXPR_CAST:
            thread_transfer_expr(tc, st, e->cast.operand);
            if (tc->emit_diags && e->type != NULL && e->type->kind == TY_PTR &&
                e->cast.operand != NULL && e->cast.operand->type != NULL &&
                e->cast.operand->type->kind == TY_PTR &&
                e->cast.operand->type->base != NULL &&
                sc_type_contains_atomic_or_lock(e->cast.operand->type->base, 0u)) {
                const ZeusType *sb = e->cast.operand->type->base;
                const ZeusType *db = e->type->base;
                bool ok_cast = (db != NULL &&
                                types_same_unqual_shallow(db, sb) &&
                                (!sb->is_atomic || db->is_atomic));
                if (!ok_cast) {
                    (void)sc_error(tc->sc, 29u, e->loc, false,
                                   "access _Atomic and _Capability objects only via matching qualified pointers",
                                   "cannot cast pointer to _Atomic or _Capability object to incompatible pointer type");
                }
            }
            break;

        case EXPR_ASSIGN: {
            thread_transfer_expr(tc, st, e->assign.rhs);
            const ZeusExpr *lhs = e->assign.lhs;
            /* Ban whole-struct assignment of struct containing _Atomic or _Capability */
            if (tc->emit_diags && lhs->type != NULL &&
                (lhs->type->kind == TY_STRUCT || lhs->type->kind == TY_UNION) &&
                sc_type_contains_atomic_or_lock(lhs->type, 0u)) {
                (void)sc_error(tc->sc, 29u, e->loc, false,
                               "copy individual non-atomic fields under lock instead of whole-struct assignment",
                               "cannot assign struct containing _Atomic or _Capability lock");
            }
            if (e->assign.is_compound && tc->emit_diags && lhs->type != NULL &&
                lhs->type->is_atomic && lhs->type->kind == TY_BOOL) {
                (void)sc_error(tc->sc, 29u, e->loc, false,
                               "use atomic_store() on _Atomic _Bool instead of compound arithmetic",
                               "compound arithmetic is forbidden on _Atomic _Bool");
            }
            /* Validate sigaction handler assignment `sa.sa_handler = fn;` */
            if (tc->emit_diags && expr_targets_sigaction_handler(lhs)) {
                const ZeusFunc *hf = resolve_handler_func(tc, st, e->assign.rhs);
                if (hf != NULL) {
                    validate_sig_handler_func(tc->sc, tc->sig_checked, tc->func_cap, hf);
                }
            }
            /* Track guarded borrow & forbid reassigning held lock/struct local pointer */
            if (lhs->kind == EXPR_VAR && lhs->var != NULL && lhs->var->static_global == NULL) {
                if (e->assign.is_compound) {
                    thread_transfer_expr(tc, st, lhs);
                }
                uint32_t vid = resolve_var_id(fn, lhs->var);
                check_and_drop_held_local(tc, st, vid, lhs->var->name.ptr, e->loc);
                if (lhs->var->id < tc->var_count && !e->assign.is_compound) {
                    LockKey gl = expr_guarded_lock_origin(tc, st, e->assign.rhs);
                    if (gl.kind != LK_NONE) {
                        st->borrows[lhs->var->id].is_guarded = true;
                        st->borrows[lhs->var->id].dead_after_unlock = false;
                        st->borrows[lhs->var->id].lock = gl;
                    } else {
                        st->borrows[lhs->var->id].is_guarded = false;
                        st->borrows[lhs->var->id].dead_after_unlock = false;
                    }
                    st->fn_vals[lhs->var->id] = resolve_handler_func(tc, st, e->assign.rhs);
                } else if (lhs->var->id < tc->var_count && e->assign.is_compound) {
                    st->fn_vals[lhs->var->id] = NULL;
                }
            } else {
                if (lhs->kind == EXPR_MEMBER) {
                    LockKey lk = extract_lock_key(fn, lhs, NULL, 0u);
                    if (lk.kind != LK_NONE && lockset_contains(st->held, st->held_cnt, lk)) {
                        if (tc->emit_diags) {
                            (void)sc_error(tc->sc, 25u, e->loc, false,
                                           "release the held lock before reassigning its field",
                                           "cannot reassign field while its lock is currently held");
                        }
                        (void)lockset_remove(st->held, &st->held_cnt, lk);
                        kill_guarded_borrows_for_lock(st, tc->var_count, lk, e->loc);
                    }
                }
                thread_transfer_expr(tc, st, lhs);
            }
            break;
        }

        case EXPR_BINARY:
            if (e->binary.op == BIN_LOGAND || e->binary.op == BIN_LOGOR) {
                thread_transfer_expr(tc, st, e->binary.lhs);
                LockBlockState rhs_st;
                lock_state_alloc(tc->sc->arena, &rhs_st, tc->var_count);
                lock_state_copy(&rhs_st, st, tc->var_count);
                thread_transfer_expr(tc, &rhs_st, e->binary.rhs);
                (void)lock_block_join(tc, st, &rhs_st, e->loc);
                break;
            }
            thread_transfer_expr(tc, st, e->binary.lhs);
            thread_transfer_expr(tc, st, e->binary.rhs);
            break;

        case EXPR_TERNARY: {
            thread_transfer_expr(tc, st, e->ternary.cond);
            LockBlockState ts;
            LockBlockState fs;
            lock_state_alloc(tc->sc->arena, &ts, tc->var_count);
            lock_state_alloc(tc->sc->arena, &fs, tc->var_count);
            lock_state_copy(&ts, st, tc->var_count);
            lock_state_copy(&fs, st, tc->var_count);
            thread_transfer_expr(tc, &ts, e->ternary.then_expr);
            thread_transfer_expr(tc, &fs, e->ternary.else_expr);
            (void)lock_block_join(tc, &ts, &fs, e->loc);
            lock_state_copy(st, &ts, tc->var_count);
            break;
        }

        case EXPR_COMMA:
            thread_transfer_expr(tc, st, e->comma.lhs);
            thread_transfer_expr(tc, st, e->comma.rhs);
            break;

        case EXPR_COMPOUND_LIT:
            thread_transfer_init(tc, st, NULL, e->compound_lit.init);
            break;

        case EXPR_SAFEC_TAKE:
            thread_transfer_expr(tc, st, e->safec_take.lval);
            break;

        case EXPR_SAFEC_INTRINSIC:
            thread_transfer_expr(tc, st, e->safec_intr.arg0);
            thread_transfer_expr(tc, st, e->safec_intr.arg1);
            thread_transfer_expr(tc, st, e->safec_intr.arg2);
            break;

        case EXPR_CALL: {
            const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                    ? e->call.callee->func_ref : NULL;
            const char *cname = (cf != NULL && cf->name.ptr != NULL) ? cf->name.ptr : "";

            /* Allow free((void *)atomic_ptr) without triggering atomic-ptr cast error */
            bool is_free_call = (strcmp(cname, "free") == 0);
            /* Only visit callee when not a direct EXPR_FUNC_REF (which is a direct call, not addr-of) */
            if (cf == NULL) {
                thread_transfer_expr(tc, st, e->call.callee);
            }
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                const ZeusExpr *ae = e->call.args[i];
                if (is_free_call && i == 0u && ae->kind == EXPR_CAST && ae->cast.is_implicit) {
                    thread_transfer_expr(tc, st, ae->cast.operand);
                } else {
                    thread_transfer_expr(tc, st, ae);
                }
            }

            if (tc->emit_diags) {
                /* Ban atomic_init */
                if (strcmp(cname, "atomic_init") == 0 ||
                    strcmp(cname, "__c11_atomic_init") == 0) {
                    (void)sc_error(tc->sc, 29u, e->loc, false,
                                   "use atomic_store() or declaration initialization instead of atomic_init()",
                                   "atomic_init() is forbidden in Safe C (non-atomic write)");
                }
                /* Ban memcpy/memmove/memset on structs containing _Atomic or _Capability */
                if (strcmp(cname, "memcpy") == 0 || strcmp(cname, "memmove") == 0 ||
                    strcmp(cname, "memset") == 0) {
                    for (uint32_t i = 0u; i < e->call.arg_count && i < 2u; i++) {
                        const ZeusExpr *a = e->call.args[i];
                        while (a != NULL && a->kind == EXPR_CAST) { a = a->cast.operand; }
                        if (a != NULL && a->type != NULL && a->type->kind == TY_PTR &&
                            sc_type_contains_atomic_or_lock(a->type->base, 0u)) {
                            (void)sc_errorf(tc->sc, 29u, e->loc, false,
                                            "do not bitwise copy/zero _Atomic or _Capability lock objects",
                                            "cannot pass struct containing _Atomic or _Capability to '%s'",
                                            cname);
                        }
                    }
                }
                /* Signal handler validation for signal() and sigaction() */
                if (strcmp(cname, "signal") == 0 && e->call.arg_count >= 2u) {
                    const ZeusFunc *hf = resolve_handler_func(tc, st, e->call.args[1]);
                    if (hf != NULL) {
                        validate_sig_handler_func(tc->sc, tc->sig_checked, tc->func_cap, hf);
                    }
                }
                if (strcmp(cname, "sigaction") == 0 && e->call.arg_count >= 2u) {
                    const ZeusExpr *act = e->call.args[1];
                    while (act != NULL && act->kind == EXPR_CAST) { act = act->cast.operand; }
                    if (act != NULL && act->kind == EXPR_UNARY && act->unary.op == UN_ADDR &&
                        act->unary.operand != NULL) {
                        const ZeusExpr *op = act->unary.operand;
                        if (op->kind == EXPR_COMPOUND_LIT) {
                            validate_sigaction_init(tc, st, op->compound_lit.init, true);
                        } else if (op->kind == EXPR_GLOBAL && op->global != NULL &&
                                   op->global->init != NULL) {
                            validate_sigaction_init(tc, st, op->global->init, true);
                        }
                    }
                }
                /* Pass-by-value of struct containing _Atomic/_Capability & _Send parameter check
                 * (enforced for BOTH direct calls and indirect function-pointer calls!) */
                const ZeusType *ft = NULL;
                if (cf != NULL) {
                    ft = cf->type;
                } else if (e->call.callee != NULL && e->call.callee->type != NULL) {
                    ft = (e->call.callee->type->kind == TY_PTR)
                             ? e->call.callee->type->base
                             : e->call.callee->type;
                }
                if (ft != NULL && ft->kind == TY_FUNC) {
                    const char *disp_name = (cname[0] != '\0') ? cname : "<fnptr>";
                    for (uint32_t i = 0u; i < e->call.arg_count && i < ft->param_count; i++) {
                        const ZeusType *pt = ft->param_types[i];
                        if (pt != NULL && (pt->kind == TY_STRUCT || pt->kind == TY_UNION) &&
                            sc_type_contains_atomic_or_lock(pt, 0u)) {
                            (void)sc_error(tc->sc, 29u, e->call.args[i]->loc, false,
                                           "pass structs containing _Atomic or _Capability by pointer",
                                           "cannot pass struct containing _Atomic or _Capability by value");
                        }
                        if (pt != NULL && pt->safec != NULL && pt->safec->is_send) {
                            if (!expr_is_sendable(e->call.args[i])) {
                                (void)sc_errorf(tc->sc, 28u, e->call.args[i]->loc, false,
                                                "pass an _Owned pointer whose pointee contains only _Owned/_Static pointers and values",
                                                "argument %u passed to _Send parameter of '%s' is not safely sendable",
                                                i + 1u, disp_name);
                            }
                        }
                    }
                }
            }

            /* Lockset transitions: _Requires, _Releases, transitive takes/callbacks, _Acquires */
            if (cf != NULL && cf->safec != NULL) {
                for (const ZeusSafeCExprItem *it = cf->safec->requires_locks; it != NULL; it = it->next) {
                    LockKey lk = extract_lock_key(fn, it->expr,
                                                  (const ZeusExpr *const *)e->call.args,
                                                  e->call.arg_count);
                    if (lk.kind == LK_NONE || !lockset_contains(st->held, st->held_cnt, lk)) {
                        if (tc->emit_diags) {
                            (void)sc_errorf(tc->sc, 25u, e->loc, false,
                                            "acquire the required lock before calling this function",
                                            "calling '%s' without holding required lock (_Requires_lock)",
                                            cname);
                        }
                    }
                }
                for (const ZeusSafeCExprItem *it = cf->safec->releases_locks; it != NULL; it = it->next) {
                    LockKey lk = extract_lock_key(fn, it->expr,
                                                  (const ZeusExpr *const *)e->call.args,
                                                  e->call.arg_count);
                    if (lk.kind != LK_NONE) {
                        if (!lockset_contains(st->held, st->held_cnt, lk)) {
                            if (tc->emit_diags) {
                                (void)sc_errorf(tc->sc, 25u, e->loc, false,
                                                "only release locks that are currently held",
                                                "calling '%s' releases a lock that is not held",
                                                cname);
                            }
                        } else {
                            /* S4: Forbid passing a borrow derived from guarded data to a callee that releases its lock! */
                            if (tc->emit_diags) {
                                for (uint32_t ai = 0u; ai < e->call.arg_count; ai++) {
                                    LockKey gl = expr_guarded_lock_origin(tc, st, e->call.args[ai]);
                                    if (gl.kind != LK_NONE && lock_key_eq(gl, lk)) {
                                        (void)sc_errorf(tc->sc, 27u, e->call.args[ai]->loc, false,
                                                        "copy values out of guarded data before releasing its lock",
                                                        "passing pointer derived from _Guarded_by data to '%s' which releases its lock",
                                                        cname);
                                    }
                                }
                            }
                            (void)lockset_remove(st->held, &st->held_cnt, lk);
                            /* S4: Unlock ends all borrows derived from _Guarded_by(lk)! */
                            kill_guarded_borrows_for_lock(st, tc->var_count, lk, e->loc);
                        }
                    }
                }
            }
            /* Check global locks taken inside callee (transitive static + _Excludes) and by callback args */
            if (tc->emit_diags && tc->lock_order != NULL && cf != NULL) {
                const GlobalLockSet *ctakes = lock_order_takes(tc->lock_order, cf);
                if (ctakes != NULL) {
                    for (uint32_t ti = 0u; ti < ctakes->count; ti++) {
                        const ZeusGlobal *lg = ctakes->items[ti];
                        bool directly_acq = false;
                        if (cf->safec != NULL) {
                            for (const ZeusSafeCExprItem *ait = cf->safec->acquires_locks;
                                 ait != NULL; ait = ait->next) {
                                LockKey alk = extract_lock_key(fn, ait->expr,
                                                               (const ZeusExpr *const *)e->call.args,
                                                               e->call.arg_count);
                                if (alk.kind == LK_GLOBAL && alk.field == NULL && alk.global == lg) {
                                    directly_acq = true;
                                    break;
                                }
                            }
                        }
                        if (!directly_acq && !check_lock_order_global(tc, st, lg, e->loc, cname)) {
                            break;
                        }
                    }
                }
                for (uint32_t ai = 0u; ai < e->call.arg_count; ai++) {
                    if (!lock_arg_is_at_once(cf, ai)) { continue; }
                    const ZeusFunc *af = unwrap_func_ref(e->call.args[ai]);
                    if (af == NULL) { continue; }
                    const GlobalLockSet *atakes = lock_order_takes(tc->lock_order, af);
                    bool af_has_acq = (af->safec != NULL && af->safec->acquires_locks != NULL);
                    if (((atakes != NULL && atakes->count > 0u) || af_has_acq) &&
                        cf->safec != NULL && cf->safec->is_unsafe) {
                        sc_mark_unsafe_used(tc->sc, cf->safec->unsafe_region_id);
                    }
                    if (atakes == NULL) { continue; }
                    for (uint32_t ti = 0u; ti < atakes->count; ti++) {
                        if (!check_lock_order_global(tc, st, atakes->items[ti], e->loc,
                                                     af->name.ptr != NULL ? af->name.ptr : "")) {
                            break;
                        }
                    }
                }
            }
            if (cf != NULL && cf->safec != NULL) {
                for (const ZeusSafeCExprItem *it = cf->safec->acquires_locks; it != NULL; it = it->next) {
                    LockKey lk = extract_lock_key(fn, it->expr,
                                                  (const ZeusExpr *const *)e->call.args,
                                                  e->call.arg_count);
                    if (lk.kind != LK_NONE) {
                            if (lockset_contains(st->held, st->held_cnt, lk)) {
                                if (tc->emit_diags) {
                                    (void)sc_errorf(tc->sc, 25u, e->loc, false,
                                                    "release the lock before re-acquiring it",
                                                    "calling '%s' would re-acquire an already held lock",
                                                    cname);
                                }
                            } else {
                                check_lock_order_acquire(tc, st, lk, e->loc, cname);
                                if (!lockset_add(st->held, &st->held_cnt, lk)) {
                                    if (tc->emit_diags) {
                                        (void)sc_errorf(tc->sc, 25u, e->loc, true,
                                                        "reduce the number of simultaneously held locks",
                                                        "exceeded maximum simultaneously held locks (%u) calling '%s'",
                                                        SC_LOCK_MAX_HELD, cname);
                                    }
                                }
                            }
                    }
                }
            }
            /* ZEUS-053.4: Built-in POSIX/C11/Darwin mutex lock/unlock transitions for
             * pthread_mutex_t / pthread_rwlock_t / mtx_t / os_unfair_lock_t when no
             * explicit _Acquires/_Releases attribute was attached to the system header decl. */
            if (cf != NULL &&
                (cf->safec == NULL ||
                 (cf->safec->acquires_locks == NULL && cf->safec->releases_locks == NULL)) &&
                e->call.arg_count >= 1u) {
                bool is_builtin_acq = lock_is_builtin_blocking_acquire(cname);
                bool is_builtin_rel = lock_is_builtin_release(cname);
                if (is_builtin_acq || is_builtin_rel) {
                    LockKey lk = extract_lock_key(fn, e->call.args[0], NULL, 0u);
                    if (lk.kind != LK_NONE) {
                        if (is_builtin_acq) {
                            if (lockset_contains(st->held, st->held_cnt, lk)) {
                                if (tc->emit_diags) {
                                    (void)sc_errorf(tc->sc, 25u, e->loc, false,
                                                    "release the lock before re-acquiring it",
                                                    "calling '%s' would re-acquire an already held lock",
                                                    cname);
                                }
                            } else {
                                check_lock_order_acquire(tc, st, lk, e->loc, cname);
                                (void)lockset_add(st->held, &st->held_cnt, lk);
                            }
                        } else {
                            if (lockset_contains(st->held, st->held_cnt, lk)) {
                                if (tc->emit_diags) {
                                    for (uint32_t ai = 0u; ai < e->call.arg_count; ai++) {
                                        LockKey gl = expr_guarded_lock_origin(tc, st, e->call.args[ai]);
                                        if (gl.kind != LK_NONE && lock_key_eq(gl, lk)) {
                                            (void)sc_errorf(tc->sc, 27u, e->call.args[ai]->loc, false,
                                                            "copy values out of guarded data before releasing its lock",
                                                            "passing pointer derived from _Guarded_by data to '%s' which releases its lock",
                                                            cname);
                                        }
                                    }
                                }
                                (void)lockset_remove(st->held, &st->held_cnt, lk);
                                kill_guarded_borrows_for_lock(st, tc->var_count, lk, e->loc);
                            } else if (tc->emit_diags) {
                                (void)sc_errorf(tc->sc, 25u, e->loc, false,
                                                "only release locks that are currently held",
                                                "calling '%s' releases a lock that is not held",
                                                cname);
                            }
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

static bool lock_block_join(const ThreadCtx *tc, LockBlockState *dst, const LockBlockState *src,
                            ZeusSourceLoc join_loc) {
    if (!src->reachable) { return false; }
    if (!dst->reachable) {
        lock_state_copy(dst, src, tc->var_count);
        return true;
    }
    bool changed = false;
    if (dst->trylock_has_var &&
        (!src->trylock_has_var ||
         dst->trylock_var_id != src->trylock_var_id ||
         dst->trylock_zero_is_acquired != src->trylock_zero_is_acquired ||
         !lock_key_eq(dst->trylock_key, src->trylock_key))) {
        dst->trylock_has_var = false;
        changed = true;
    }
    if (!lockset_equal(dst->held, dst->held_cnt, src->held, src->held_cnt)) {
        if (tc->emit_diags) {
            (void)sc_error(tc->sc, 25u, join_loc, false,
                           "ensure every incoming control-flow path holds the exact same set of locks",
                           "mismatched held locks at control-flow merge");
        }
        /* Intersect to guarantee monotone termination */
        LockKey inter[SC_LOCK_MAX_HELD];
        uint32_t ic = 0u;
        for (uint32_t i = 0u; i < dst->held_cnt; i++) {
            if (lockset_contains(src->held, src->held_cnt, dst->held[i])) {
                inter[ic++] = dst->held[i];
            }
        }
        if (ic != dst->held_cnt) {
            memcpy(dst->held, inter, sizeof(LockKey) * ic);
            dst->held_cnt = ic;
            changed = true;
        }
    }
    for (uint32_t i = 0u; i < tc->var_count; i++) {
        if (src->borrows[i].is_guarded && !dst->borrows[i].is_guarded) {
            dst->borrows[i] = src->borrows[i];
            changed = true;
        } else if (src->borrows[i].dead_after_unlock && !dst->borrows[i].dead_after_unlock) {
            dst->borrows[i].dead_after_unlock = true;
            dst->borrows[i].unlock_loc = src->borrows[i].unlock_loc;
            changed = true;
        }
        if (dst->fn_vals[i] != src->fn_vals[i] && dst->fn_vals[i] != NULL) {
            dst->fn_vals[i] = NULL;
            changed = true;
        }
    }
    return changed;
}

static void analyze_func_threads(ScContext *sc, const ScCfg *cfg, LockOrder *lock_order,
                                 bool *sig_checked, uint32_t func_cap) {
    if (cfg == NULL || cfg->block_count == 0u) { return; }
    const ZeusFunc *fn = cfg->func;

    if (cfg->var_count > SC_LOCK_SANITY_MAX_VARS) {
        (void)sc_errorf(sc, 25u, fn->loc, true,
                        "split this function into smaller helper functions",
                        "function '%s' has %u local variables, exceeding Safe C concurrency analysis limit (%u)",
                        fn->name.ptr != NULL ? fn->name.ptr : "<anon>",
                        cfg->var_count, SC_LOCK_SANITY_MAX_VARS);
        return;
    }

    /* Check return-by-value of struct containing _Atomic or _Capability */
    if (fn->type != NULL && fn->type->ret != NULL &&
        (fn->type->ret->kind == TY_STRUCT || fn->type->ret->kind == TY_UNION) &&
        sc_type_contains_atomic_or_lock(fn->type->ret, 0u)) {
        bool su = sc->in_unsafe;
        uint32_t suid = sc->active_unsafe_id;
        if (fn->safec != NULL && fn->safec->is_unsafe) {
            sc->in_unsafe = true;
            sc->active_unsafe_id = fn->safec->unsafe_region_id;
        }
        (void)sc_error(sc, 29u, fn->loc, false,
                       "return structs containing _Atomic or _Capability by out-parameter or _Owned pointer",
                       "cannot return struct containing _Atomic or _Capability by value");
        sc->in_unsafe = su;
        sc->active_unsafe_id = suid;
    }

    /* Validate _Pt_guarded_by locks and reject _Acquired_before/_Acquired_after on non-global locals */
    for (uint32_t i = 0u; i < cfg->var_count; i++) {
        const ZeusVar *v = cfg->vars[i];
        if (v == NULL) { continue; }
        if (v->static_global == NULL && v->safec != NULL &&
            (v->safec->acquired_before_locks != NULL || v->safec->acquired_after_locks != NULL)) {
            (void)sc_error(sc, 53u, v->loc, false,
                           "the order of locks is declared only between global locks, by name",
                           "use _Acquired_before/_Acquired_after only on global locks, or _Lock_rank(N) on local/struct locks");
        }
        if (v->safec != NULL && v->safec->has_pt_guarded_by) {
            LockKey lk = lock_for_var_pt(sc->prog, fn, v);
            bool valid = false;
            if (lk.kind == LK_GLOBAL && lk.global != NULL) {
                valid = type_is_capability_or_ptr(lk.global->type);
            } else if (lk.kind == LK_LOCAL && lk.var_id < cfg->var_count &&
                       cfg->vars[lk.var_id] != NULL) {
                const ZeusType *lty = (lk.field != NULL) ? lk.field->type
                                                         : cfg->vars[lk.var_id]->type;
                valid = type_is_capability_or_ptr(lty);
            }
            if (!valid) {
                (void)sc_errorf(sc, 24u, v->loc, false,
                                "guard pointee with a _Capability(\"mutex\") lock",
                                "_Pt_guarded_by lock for variable '%s' does not resolve to a _Capability mutex",
                                v->name.ptr != NULL ? v->name.ptr : "");
            }
        }
    }

    ThreadCtx tc;
    memset(&tc, 0, sizeof(tc));
    tc.sc = sc;
    tc.cfg = cfg;
    tc.lock_order = lock_order;
    tc.var_count = cfg->var_count;
    tc.sig_checked = sig_checked;
    tc.func_cap = func_cap;

    uint32_t nb = cfg->block_count;
    LockBlockState *in_st = ZEUS_ARENA_NEW_ARRAY(sc->arena, LockBlockState, nb);
    for (uint32_t b = 0u; b < nb; b++) {
        lock_state_alloc(sc->arena, &in_st[b], tc.var_count);
    }
    in_st[cfg->entry_bb].reachable = true;

    /* Seed entry held_locks from _Requires(...), and expected_exit from (_Requires U _Acquires) \ _Releases */
    if (fn->safec != NULL) {
        for (const ZeusSafeCExprItem *it = fn->safec->requires_locks; it != NULL; it = it->next) {
            LockKey lk = extract_lock_key(fn, it->expr, NULL, 0u);
            (void)lockset_add(in_st[cfg->entry_bb].held, &in_st[cfg->entry_bb].held_cnt, lk);
            (void)lockset_add(tc.expected_exit, &tc.expected_exit_cnt, lk);
        }
        for (const ZeusSafeCExprItem *it = fn->safec->acquires_locks; it != NULL; it = it->next) {
            LockKey lk = extract_lock_key(fn, it->expr, NULL, 0u);
            (void)lockset_add(tc.expected_exit, &tc.expected_exit_cnt, lk);
        }
        for (const ZeusSafeCExprItem *it = fn->safec->releases_locks; it != NULL; it = it->next) {
            LockKey lk = extract_lock_key(fn, it->expr, NULL, 0u);
            (void)lockset_remove(tc.expected_exit, &tc.expected_exit_cnt, lk);
        }
    }

    LockBlockState cur;
    lock_state_alloc(sc->arena, &cur, tc.var_count);

    /* Fixpoint pass (no diagnostics) */
    bool changed = true;
    for (uint32_t iter = 0u; iter < 32u && changed; iter++) {
        changed = false;
        for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
            uint32_t b = cfg->rpo_order[ri];
            if (!in_st[b].reachable) { continue; }
            lock_state_copy(&cur, &in_st[b], tc.var_count);
            const ScBlock *blk = &cfg->blocks[b];

            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                const ScOp *op = &blk->ops[oi];
                if (op->kind == SC_OP_DECL && op->var != NULL && op->init != NULL) {
                    thread_transfer_init(&tc, &cur, op->var, op->init);
                    if (op->init->kind == INIT_EXPR && op->init->expr != NULL) {
                        LockKey tlk;
                        bool zacq = false;
                        if (match_trylock_call(fn, op->init->expr, &tlk, &zacq)) {
                            cur.trylock_has_var = true;
                            cur.trylock_var_id = resolve_var_id(fn, op->var);
                            cur.trylock_key = tlk;
                            cur.trylock_zero_is_acquired = zacq;
                        }
                    }
                } else if ((op->kind == SC_OP_EVAL || op->kind == SC_OP_BRANCH ||
                            op->kind == SC_OP_SWITCH || op->kind == SC_OP_RETURN) &&
                           op->expr != NULL) {
                    thread_transfer_expr(&tc, &cur, op->expr);
                    if (op->kind == SC_OP_EVAL && op->expr->kind == EXPR_ASSIGN &&
                        op->expr->assign.lhs != NULL && op->expr->assign.lhs->kind == EXPR_VAR &&
                        op->expr->assign.lhs->var != NULL) {
                        uint32_t lhs_id = resolve_var_id(fn, op->expr->assign.lhs->var);
                        LockKey tlk;
                        bool zacq = false;
                        if (!op->expr->assign.is_compound &&
                            match_trylock_call(fn, op->expr->assign.rhs, &tlk, &zacq)) {
                            cur.trylock_has_var = true;
                            cur.trylock_var_id = lhs_id;
                            cur.trylock_key = tlk;
                            cur.trylock_zero_is_acquired = zacq;
                        } else if (cur.trylock_has_var && cur.trylock_var_id == lhs_id) {
                            cur.trylock_has_var = false;
                        }
                    }
                }
            }
            const ScOp *br_op = (blk->op_count > 0u &&
                                 blk->ops[blk->op_count - 1u].kind == SC_OP_BRANCH)
                                    ? &blk->ops[blk->op_count - 1u] : NULL;
            for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
                uint32_t tgt = blk->succs[ei].target;
                if (br_op != NULL &&
                    (blk->succs[ei].kind == SC_EDGE_TRUE || blk->succs[ei].kind == SC_EDGE_FALSE)) {
                    LockBlockState edge_st;
                    lock_state_alloc(sc->arena, &edge_st, tc.var_count);
                    lock_state_copy(&edge_st, &cur, tc.var_count);
                    lock_apply_branch_trylock(&tc, &edge_st, br_op->expr,
                                              blk->succs[ei].kind == SC_EDGE_TRUE, br_op->loc);
                    if (lock_block_join(&tc, &in_st[tgt], &edge_st, fn->loc)) {
                        changed = true;
                    }
                } else if (lock_block_join(&tc, &in_st[tgt], &cur, fn->loc)) {
                    changed = true;
                }
            }
        }
    }

    /* Final diagnostic pass */
    tc.emit_diags = true;
    bool *join_checked = ZEUS_ARENA_NEW_ARRAY(sc->arena, bool, nb);
    for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
        uint32_t b = cfg->rpo_order[ri];
        if (!in_st[b].reachable) { continue; }
        lock_state_copy(&cur, &in_st[b], tc.var_count);
        const ScBlock *blk = &cfg->blocks[b];
        ZeusSourceLoc last_loc = fn->loc;
        bool last_in_unsafe = (fn->safec != NULL && fn->safec->is_unsafe);
        uint32_t last_uid = (fn->safec != NULL) ? fn->safec->unsafe_region_id : UINT32_MAX;

        for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
            const ScOp *op = &blk->ops[oi];
            bool su = sc->in_unsafe;
            uint32_t suid = sc->active_unsafe_id;
            sc->in_unsafe = op->in_unsafe;
            sc->active_unsafe_id = op->unsafe_id;
            last_loc = op->loc;
            last_in_unsafe = op->in_unsafe;
            last_uid = op->unsafe_id;

            if (op->kind == SC_OP_DECL && op->var != NULL && op->init != NULL) {
                thread_transfer_init(&tc, &cur, op->var, op->init);
                if (op->init->kind == INIT_EXPR && op->init->expr != NULL) {
                    LockKey tlk;
                    bool zacq = false;
                    if (match_trylock_call(fn, op->init->expr, &tlk, &zacq)) {
                        cur.trylock_has_var = true;
                        cur.trylock_var_id = resolve_var_id(fn, op->var);
                        cur.trylock_key = tlk;
                        cur.trylock_zero_is_acquired = zacq;
                    }
                }
            } else if (op->kind == SC_OP_RETURN) {
                if (op->expr != NULL) {
                    thread_transfer_expr(&tc, &cur, op->expr);
                    /* S4: Forbid returning pointer into _Guarded_by data unless lock remains held on exit */
                    LockKey rl = expr_guarded_lock_origin(&tc, &cur, op->expr);
                    if (rl.kind != LK_NONE &&
                        !lockset_contains(tc.expected_exit, tc.expected_exit_cnt, rl)) {
                        (void)sc_error(sc, 27u, op->loc, false,
                                       "copy the value under lock or return while holding the lock via _Requires_lock/_Acquires_lock",
                                       "cannot return pointer derived from _Guarded_by data");
                    }
                }
                if (!lockset_equal(cur.held, cur.held_cnt, tc.expected_exit, tc.expected_exit_cnt)) {
                    (void)sc_errorf(sc, 25u, op->loc, false,
                                    "release all acquired locks (or match _Acquires_lock/_Releases_lock annotations) before returning",
                                    "function '%s' returns with mismatched lockset",
                                    fn->name.ptr != NULL ? fn->name.ptr : "");
                }
            } else if ((op->kind == SC_OP_EVAL || op->kind == SC_OP_BRANCH ||
                        op->kind == SC_OP_SWITCH) && op->expr != NULL) {
                thread_transfer_expr(&tc, &cur, op->expr);
                if (op->kind == SC_OP_EVAL && op->expr->kind == EXPR_ASSIGN &&
                    op->expr->assign.lhs != NULL && op->expr->assign.lhs->kind == EXPR_VAR &&
                    op->expr->assign.lhs->var != NULL) {
                    uint32_t lhs_id = resolve_var_id(fn, op->expr->assign.lhs->var);
                    LockKey tlk;
                    bool zacq = false;
                    if (!op->expr->assign.is_compound &&
                        match_trylock_call(fn, op->expr->assign.rhs, &tlk, &zacq)) {
                        cur.trylock_has_var = true;
                        cur.trylock_var_id = lhs_id;
                        cur.trylock_key = tlk;
                        cur.trylock_zero_is_acquired = zacq;
                    } else if (cur.trylock_has_var && cur.trylock_var_id == lhs_id) {
                        cur.trylock_has_var = false;
                    }
                }
            }

            sc->in_unsafe = su;
            sc->active_unsafe_id = suid;
        }

        /* Check successor join lockset mismatches */
        const ScOp *br_op2 = (blk->op_count > 0u &&
                              blk->ops[blk->op_count - 1u].kind == SC_OP_BRANCH)
                                 ? &blk->ops[blk->op_count - 1u] : NULL;
        for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
            uint32_t tgt = blk->succs[ei].target;
            LockBlockState edge_st2;
            const LockBlockState *out_ref = &cur;
            if (br_op2 != NULL &&
                (blk->succs[ei].kind == SC_EDGE_TRUE || blk->succs[ei].kind == SC_EDGE_FALSE)) {
                lock_state_alloc(sc->arena, &edge_st2, tc.var_count);
                lock_state_copy(&edge_st2, &cur, tc.var_count);
                lock_apply_branch_trylock(&tc, &edge_st2, br_op2->expr,
                                          blk->succs[ei].kind == SC_EDGE_TRUE, br_op2->loc);
                out_ref = &edge_st2;
            }
            if (tgt == cfg->exit_bb) {
                /* Implicit fallthrough return of void function */
                if (blk->op_count == 0u || blk->ops[blk->op_count - 1u].kind != SC_OP_RETURN) {
                    bool su = sc->in_unsafe;
                    uint32_t suid = sc->active_unsafe_id;
                    sc->in_unsafe = last_in_unsafe;
                    sc->active_unsafe_id = last_uid;
                    if (!lockset_equal(out_ref->held, out_ref->held_cnt,
                                       tc.expected_exit, tc.expected_exit_cnt)) {
                        (void)sc_errorf(sc, 25u, last_loc, false,
                                        "release all acquired locks before exiting function",
                                        "function '%s' exits with mismatched lockset",
                                        fn->name.ptr != NULL ? fn->name.ptr : "");
                    }
                    sc->in_unsafe = su;
                    sc->active_unsafe_id = suid;
                }
            } else if (in_st[tgt].reachable && !join_checked[tgt] &&
                       !lockset_equal(out_ref->held, out_ref->held_cnt,
                                      in_st[tgt].held, in_st[tgt].held_cnt)) {
                join_checked[tgt] = true;
                bool su = sc->in_unsafe;
                uint32_t suid = sc->active_unsafe_id;
                sc->in_unsafe = last_in_unsafe;
                sc->active_unsafe_id = last_uid;
                (void)sc_error(sc, 25u, last_loc, false,
                               "ensure every branch holds the exact same locks at merge points",
                               "mismatched held locks at control-flow merge");
                sc->in_unsafe = su;
                sc->active_unsafe_id = suid;
            }
        }
    }
}

void sc_threads_check_program(ScContext *sc, ScCfg **func_cfgs) {
    if (sc == NULL || sc->prog == NULL) { return; }
    uint32_t func_cap = sc->prog->func_count;
    bool *sig_checked = (func_cap > 0u)
                            ? ZEUS_ARENA_NEW_ARRAY(sc->arena, bool, func_cap)
                            : NULL;

    /* Lock order DAG, cycle checks, cross-file _Excludes, and fn-ptr lock restrictions ([SC0053]) */
    LockOrder lock_order;
    lock_order_init(&lock_order, sc);
    for (const ZeusFunc *fn = sc->prog->funcs; fn != NULL; fn = fn->next) {
        lock_order_check_definition(&lock_order, fn);
    }
    for (const ZeusGlobal *g = sc->prog->globals; g != NULL; g = g->next) {
        lock_order_check_initializer(&lock_order, g);
    }

    /* S5: Mutable global/static ban & lock validation */
    check_mutable_globals(sc, sig_checked, func_cap);

    if (func_cfgs == NULL) { return; }
    for (uint32_t i = 0u; i < sc->prog->func_count; i++) {
        if (func_cfgs[i] != NULL) {
            analyze_func_threads(sc, func_cfgs[i], &lock_order, sig_checked, func_cap);
        }
    }
}
