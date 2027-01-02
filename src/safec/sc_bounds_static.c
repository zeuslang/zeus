#include "safec/sc_internal.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

#define SC_DBM_MAX_VARS  96u
#define SC_DBM_INF       (INT64_C(1) << 60)
#define SC_DBM_MAX_CONST (INT64_C(1) << 56)

typedef enum DbmVarKind {
    DBMV_ZERO = 0,
    DBMV_LOCAL,      /* integer local/param var_id */
    DBMV_MEMBER,     /* (base_var_id, field) integer count field */
    DBMV_PTR_OFF,    /* ghost offset of pointer var_id */
    DBMV_PTR_LEN,    /* ghost element count of pointer var_id */
    DBMV_RET         /* ghost _Result slot for _Post/_Ensures verification */
} DbmVarKind;

typedef struct DbmVarInfo {
    uint8_t kind;
    uint32_t var_id;
    const ZeusField *field;
    const ZeusType *type;
    bool is_unsigned;
    bool has_type_bounds;
    int64_t type_min;
    int64_t type_max;
    bool has_widen_hi;
    int64_t widen_hi_thresh;
    /* ZEUS-043: symbolic compound expression identity for DBMV_PTR_LEN / overflow builtins (a - b or a + b) */
    uint8_t sym_op;      /* 0=none, 1=sub (sym_a - sym_b), 2=add (sym_a + sym_b) */
    bool sym_conflict;
    uint32_t sym_a_dv;
    uint32_t sym_b_dv;
} DbmVarInfo;

typedef struct DbmOvfBind {
    uint32_t ov_var_id;
    uint32_t ov_dv;
    uint32_t a_dv;
    uint32_t b_dv;
    uint32_t out_dv;
    const ZeusExpr *call_expr;
} DbmOvfBind;

typedef struct DbmEnv {
    ScContext *sc;
    const ScCfg *cfg;
    bool require_proven;
    bool emit_diags;

    DbmVarInfo vars[SC_DBM_MAX_VARS];
    uint32_t nv; /* var 0 is always ZERO */
    uint32_t ret_dv; /* 0 if unused, else DBMV_RET slot for _Post verification */

    /* P2-3: map `bool ov = __builtin_*_overflow(a, b, &out)` for subsequent `if (ov)` */
    DbmOvfBind ovf_binds[32];
    uint32_t ovf_bind_cnt;

    /* Count-group & address-taken tracking (dynamically sized to var_cap) */
    uint8_t *is_count_var;
    uint8_t *is_addr_taken;
    uint32_t var_cap;

    /* _Post() parameter immutability tracking (params mutated in __unsafe lose entry-value equality) */
    const uint8_t *post_param_clobbered;
    uint32_t post_param_count;
} DbmEnv;

typedef struct DbmMatrix {
    bool reachable;
    int64_t *d; /* nv * nv flat array */
    uint64_t sym_valid[2]; /* path-sensitive validity bitset for env->vars[vi].sym_op */
    uint32_t ovf_valid_mask; /* path-sensitive validity bitset for env->ovf_binds[0..31] */
} DbmMatrix;

typedef struct LinTerm {
    bool valid;
    uint32_t var; /* 0 = pure constant */
    int64_t c;    /* represents vars[var] + c */
} LinTerm;

/* ---------- Safe Saturated 64-bit Arithmetic for DBM ---------- */

static inline int64_t dbm_add_sat(int64_t a, int64_t b) {
    if (a >= SC_DBM_INF || b >= SC_DBM_INF) { return SC_DBM_INF; }
    if (a > 0 && b > SC_DBM_INF - a) { return SC_DBM_INF; }
    if (a < 0 && b < -SC_DBM_INF - a) { return -SC_DBM_INF; }
    int64_t r = a + b;
    if (r >= SC_DBM_INF) { return SC_DBM_INF; }
    if (r <= -SC_DBM_INF) { return -SC_DBM_INF; }
    return r;
}

static inline int64_t dbm_get(const DbmMatrix *m, uint32_t nv, uint32_t x, uint32_t y) {
    return m->d[x * nv + y];
}

static inline void dbm_set(DbmMatrix *m, uint32_t nv, uint32_t x, uint32_t y, int64_t v) {
    m->d[x * nv + y] = v;
}

static inline bool dbm_sym_get(const DbmMatrix *m, uint32_t vi) {
    if (vi >= SC_DBM_MAX_VARS) { return false; }
    return ((m->sym_valid[vi >> 6] >> (vi & 63u)) & UINT64_C(1)) != 0u;
}

static inline void dbm_sym_set(DbmMatrix *m, uint32_t vi) {
    if (vi < SC_DBM_MAX_VARS) {
        m->sym_valid[vi >> 6] |= (UINT64_C(1) << (vi & 63u));
    }
}

static inline void dbm_sym_clr(DbmMatrix *m, uint32_t vi) {
    if (vi < SC_DBM_MAX_VARS) {
        m->sym_valid[vi >> 6] &= ~(UINT64_C(1) << (vi & 63u));
    }
}

static void dbm_sym_invalidate(DbmMatrix *m, const DbmEnv *env, uint32_t x) {
    if (x == 0u || env == NULL) { return; }
    dbm_sym_clr(m, x);
    for (uint32_t vi = 1u; vi < env->nv && vi < SC_DBM_MAX_VARS; vi++) {
        if (env->vars[vi].sym_op != 0u &&
            (env->vars[vi].sym_a_dv == x || env->vars[vi].sym_b_dv == x)) {
            dbm_sym_clr(m, vi);
        }
    }
    for (uint32_t bi = 0u; bi < env->ovf_bind_cnt && bi < 32u; bi++) {
        if (((m->ovf_valid_mask >> bi) & 1u) != 0u &&
            (env->ovf_binds[bi].ov_dv == x ||
             env->ovf_binds[bi].a_dv == x ||
             env->ovf_binds[bi].b_dv == x ||
             env->ovf_binds[bi].out_dv == x)) {
            m->ovf_valid_mask &= ~(UINT32_C(1) << bi);
        }
    }
}

static void dbm_sym_bind(DbmMatrix *m, DbmEnv *env, uint32_t vi,
                         uint8_t sop, uint32_t va, uint32_t vb) {
    if (vi == 0u || vi >= env->nv || vi >= SC_DBM_MAX_VARS ||
        va == 0u || vb == 0u || vi == va || vi == vb || sop == 0u) {
        return;
    }
    if (env->vars[vi].sym_conflict) { return; }
    if (env->vars[vi].sym_op != 0u &&
        (env->vars[vi].sym_op != sop ||
         env->vars[vi].sym_a_dv != va ||
         env->vars[vi].sym_b_dv != vb)) {
        env->vars[vi].sym_conflict = true;
        env->vars[vi].sym_op = 0u;
        dbm_sym_clr(m, vi);
        return;
    }
    env->vars[vi].sym_op = sop;
    env->vars[vi].sym_a_dv = va;
    env->vars[vi].sym_b_dv = vb;
    dbm_sym_set(m, vi);
}

static void dbm_init_top(DbmMatrix *m, uint32_t nv) {
    for (uint32_t i = 0u; i < nv; i++) {
        for (uint32_t j = 0u; j < nv; j++) {
            m->d[i * nv + j] = (i == j) ? 0 : SC_DBM_INF;
        }
    }
    m->sym_valid[0] = 0u;
    m->sym_valid[1] = 0u;
    m->ovf_valid_mask = 0u;
}

static void dbm_copy(DbmMatrix *dst, const DbmMatrix *src, uint32_t nv) {
    dst->reachable = src->reachable;
    memcpy(dst->d, src->d, sizeof(int64_t) * nv * nv);
    dst->sym_valid[0] = src->sym_valid[0];
    dst->sym_valid[1] = src->sym_valid[1];
    dst->ovf_valid_mask = src->ovf_valid_mask;
}

/* Incremental closure on adding constraint: x - y <= c */
static void dbm_add_le(DbmMatrix *m, uint32_t nv, uint32_t x, uint32_t y, int64_t c,
                       bool allow_unreachable) {
    if (x >= nv || y >= nv || c >= SC_DBM_INF) { return; }
    if (x == y) {
        if (c < 0 && allow_unreachable) { m->reachable = false; }
        return;
    }
    if (c >= dbm_get(m, nv, x, y)) { return; }
    /* Check if this creates a negative cycle (infeasible path): c + d[y][x] < 0 */
    int64_t yx = dbm_get(m, nv, y, x);
    if (yx < SC_DBM_INF && dbm_add_sat(c, yx) < 0) {
        if (allow_unreachable) { m->reachable = false; }
        return;
    }
    dbm_set(m, nv, x, y, c);
    for (uint32_t i = 0u; i < nv; i++) {
        int64_t dix = dbm_get(m, nv, i, x);
        if (dix >= SC_DBM_INF) { continue; }
        int64_t ix_c = dbm_add_sat(dix, c);
        for (uint32_t j = 0u; j < nv; j++) {
            int64_t dyj = dbm_get(m, nv, y, j);
            if (dyj >= SC_DBM_INF) { continue; }
            int64_t cand = dbm_add_sat(ix_c, dyj);
            if (cand < dbm_get(m, nv, i, j)) {
                dbm_set(m, nv, i, j, cand);
            }
        }
    }
}

static void dbm_seed_var_bounds(DbmMatrix *m, const DbmEnv *env, uint32_t x) {
    uint32_t nv = env->nv;
    if (x == 0u || x >= nv) { return; }
    if (env->vars[x].has_type_bounds) {
        dbm_add_le(m, nv, x, 0u, env->vars[x].type_max, false);
        dbm_add_le(m, nv, 0u, x, -env->vars[x].type_min, false);
    } else if (env->vars[x].is_unsigned) {
        dbm_add_le(m, nv, 0u, x, 0, false); /* unsigned: x >= 0 -> 0 - x <= 0 */
    }
}

static void dbm_kill(DbmMatrix *m, const DbmEnv *env, uint32_t x) {
    uint32_t nv = env->nv;
    if (x == 0u || x >= nv) { return; }
    dbm_sym_invalidate(m, env, x);
    for (uint32_t i = 0u; i < nv; i++) {
        if (i == x) { continue; }
        dbm_set(m, nv, x, i, SC_DBM_INF);
        dbm_set(m, nv, i, x, SC_DBM_INF);
    }
    dbm_seed_var_bounds(m, env, x);
}

static void dbm_shift(DbmMatrix *m, const DbmEnv *env, uint32_t x, int64_t k) {
    uint32_t nv = env->nv;
    if (x == 0u || x >= nv || k == 0) { return; }
    dbm_sym_invalidate(m, env, x);
    for (uint32_t j = 0u; j < nv; j++) {
        if (j == x) { continue; }
        int64_t dxj = dbm_get(m, nv, x, j);
        if (dxj < SC_DBM_INF) { dbm_set(m, nv, x, j, dbm_add_sat(dxj, k)); }
        int64_t djx = dbm_get(m, nv, j, x);
        if (djx < SC_DBM_INF) { dbm_set(m, nv, j, x, dbm_add_sat(djx, -k)); }
    }
}

static void dbm_assign_const(DbmMatrix *m, const DbmEnv *env, uint32_t x, int64_t c) {
    if (x == 0u || x >= env->nv) { return; }
    dbm_kill(m, env, x);
    if (c > SC_DBM_MAX_CONST || c < -SC_DBM_MAX_CONST) { return; }
    if (env->vars[x].has_type_bounds && (c < env->vars[x].type_min || c > env->vars[x].type_max)) {
        return;
    }
    if (env->vars[x].is_unsigned && c < 0) { return; }
    dbm_add_le(m, env->nv, x, 0u, c, false);
    dbm_add_le(m, env->nv, 0u, x, -c, false);
}

static bool dbm_term_fits_type(const DbmMatrix *m, const DbmEnv *env, LinTerm t,
                               const ZeusType *dst_ty);

static void dbm_assign_lin(DbmMatrix *m, const DbmEnv *env, uint32_t x, LinTerm rhs) {
    if (x == 0u || x >= env->nv) { return; }
    if (!rhs.valid || rhs.c > SC_DBM_MAX_CONST || rhs.c < -SC_DBM_MAX_CONST) {
        dbm_kill(m, env, x);
        return;
    }
    if (env->vars[x].type != NULL && !dbm_term_fits_type(m, env, rhs, env->vars[x].type)) {
        dbm_kill(m, env, x);
        return;
    }
    if (rhs.var == 0u) {
        dbm_assign_const(m, env, x, rhs.c);
        return;
    }
    if (rhs.var == x) {
        dbm_shift(m, env, x, rhs.c);
        return;
    }
    dbm_kill(m, env, x);
    dbm_add_le(m, env->nv, x, rhs.var, rhs.c, false);
    dbm_add_le(m, env->nv, rhs.var, x, -rhs.c, false);
}

static bool dbm_eval_const_int(const ZeusExpr *e, uint32_t depth, int64_t *out);
static LinTerm extract_linear(const DbmEnv *env, const DbmMatrix *m, const ZeusExpr *e);
static bool dbm_check_lin_cmp(const DbmMatrix *m, uint32_t nv, ZeusBinOp op, LinTerm l, LinTerm r);

/* ZEUS-043 / C17 M3: Non-linear range extraction for constant & symbolic bitmasks
 * (`x & K`, `x & (len - 1)`, `x & mask`), right-shifts (`x >> k`), and non-negative
 * modulo (`x % K`, `x % len`). Returns true with sound [out_lo, out_hi], optional
 * `out_le_var` (expr <= vars[out_le_var]), and optional `out_lt_var` (expr < vars[out_lt_var]). */
static bool dbm_extract_expr_range(const DbmEnv *env, const DbmMatrix *m, const ZeusExpr *e,
                                   int64_t *out_lo, int64_t *out_hi,
                                   uint32_t *out_le_var, uint32_t *out_lt_var) {
    if (e == NULL || env == NULL || m == NULL || !m->reachable) { return false; }
    *out_le_var = 0u;
    if (out_lt_var != NULL) { *out_lt_var = 0u; }
    while (e->kind == EXPR_CAST && e->cast.operand != NULL &&
           zeus_type_is_integer(e->type) && zeus_type_is_integer(e->cast.operand->type)) {
        if (e->cast.operand->type->size <= e->type->size &&
            (e->cast.operand->type->is_unsigned || !e->type->is_unsigned)) {
            e = e->cast.operand;
        } else {
            break;
        }
    }
    if (e->kind != EXPR_BINARY) { return false; }
    LinTerm zero = {true, 0u, 0};

    if (e->binary.op == BIN_BITAND) {
        int64_t kv = 0;
        const ZeusExpr *other = NULL;
        if (dbm_eval_const_int(e->binary.rhs, 0u, &kv) && kv >= 0 && kv <= SC_DBM_MAX_CONST) {
            other = e->binary.lhs;
        } else if (dbm_eval_const_int(e->binary.lhs, 0u, &kv) && kv >= 0 && kv <= SC_DBM_MAX_CONST) {
            other = e->binary.rhs;
        }
        if (other != NULL) {
            int64_t hi = kv;
            LinTerm ot = extract_linear(env, m, other);
            if (ot.valid && dbm_check_lin_cmp(m, env->nv, BIN_GE, ot, zero)) {
                if (ot.var == 0u) {
                    int64_t masked = (int64_t)((uint64_t)ot.c & (uint64_t)kv);
                    *out_lo = masked;
                    *out_hi = masked;
                    return true;
                }
                int64_t ub = dbm_get(m, env->nv, ot.var, 0u);
                if (ub < SC_DBM_INF) {
                    int64_t oub = dbm_add_sat(ub, ot.c);
                    if (oub >= 0 && oub < hi) { hi = oub; }
                }
                if (ot.c == 0) { *out_le_var = ot.var; }
            }
            *out_lo = 0;
            *out_hi = hi;
            return true;
        }
        /* Symbolic bitmask short-circuit: for any non-negative mask m >= 0,
         * 0 <= (x & m) <= m. In particular, x & (len - 1) with len > 0 satisfies
         * 0 <= (x & (len - 1)) <= len - 1 < len (and x & mask with mask >= 0 <= mask)! */
        for (int side = 0; side < 2; side++) {
            const ZeusExpr *me = (side == 0) ? e->binary.rhs : e->binary.lhs;
            LinTerm mt = extract_linear(env, m, me);
            if (mt.valid && mt.var != 0u && dbm_check_lin_cmp(m, env->nv, BIN_GE, mt, zero)) {
                int64_t hi = SC_DBM_MAX_CONST;
                int64_t ub = dbm_get(m, env->nv, mt.var, 0u);
                if (ub < SC_DBM_INF) {
                    int64_t mub = dbm_add_sat(ub, mt.c);
                    if (mub >= 0 && mub < hi) { hi = mub; }
                }
                if (mt.c == 0) {
                    *out_lo = 0;
                    *out_hi = hi;
                    *out_le_var = mt.var;
                    return true;
                }
                if (mt.c == -1 && out_lt_var != NULL) {
                    *out_lo = 0;
                    *out_hi = hi;
                    *out_lt_var = mt.var;
                    return true;
                }
            }
        }
        return false;
    }

    if (e->binary.op == BIN_SHR) {
        int64_t sh = 0;
        if (!dbm_eval_const_int(e->binary.rhs, 0u, &sh) || sh < 0 || sh >= 63) { return false; }
        const ZeusExpr *lhs = e->binary.lhs;
        if (lhs == NULL || lhs->type == NULL || !zeus_type_is_integer(lhs->type)) { return false; }
        LinTerm lt = extract_linear(env, m, lhs);
        int64_t sub_lo = 0, sub_hi = 0;
        uint32_t sub_le = 0u, sub_lt = 0u;
        bool has_sub = !lt.valid && dbm_extract_expr_range(env, m, lhs, &sub_lo, &sub_hi,
                                                           &sub_le, &sub_lt);
        bool nonneg = lhs->type->is_unsigned ||
                      (lt.valid && dbm_check_lin_cmp(m, env->nv, BIN_GE, lt, zero)) ||
                      (has_sub && sub_lo >= 0);
        if (!nonneg) { return false; }
        int64_t hi = SC_DBM_MAX_CONST;
        if (lt.valid && lt.var == 0u && lt.c >= 0) {
            int64_t shifted = (int64_t)((uint64_t)lt.c >> (uint32_t)sh);
            *out_lo = shifted;
            *out_hi = shifted;
            return true;
        }
        if (has_sub && sub_hi >= 0 && sub_hi <= SC_DBM_MAX_CONST) {
            hi = (int64_t)((uint64_t)sub_hi >> (uint32_t)sh);
            if (sub_le != 0u) { *out_le_var = sub_le; }
        }
        if (lt.valid && lt.var != 0u) {
            int64_t ub = dbm_get(m, env->nv, lt.var, 0u);
            if (ub < SC_DBM_INF) {
                int64_t lub = dbm_add_sat(ub, lt.c);
                if (lub >= 0 && lub < SC_DBM_INF) {
                    hi = (int64_t)((uint64_t)lub >> (uint32_t)sh);
                }
            }
            if (lt.c == 0) { *out_le_var = lt.var; }
        }
        if (hi == SC_DBM_MAX_CONST) {
            if (lhs->type->size == 1u) {
                hi = (int64_t)(UINT8_MAX >> (uint32_t)sh);
            } else if (lhs->type->size == 2u) {
                hi = (int64_t)(UINT16_MAX >> (uint32_t)sh);
            } else if (lhs->type->size == 4u) {
                uint64_t mx = lhs->type->is_unsigned ? (uint64_t)UINT32_MAX : (uint64_t)INT32_MAX;
                hi = (int64_t)(mx >> (uint32_t)sh);
            } else if (lhs->type->size == 8u && sh >= 8) {
                uint64_t mx = lhs->type->is_unsigned ? UINT64_MAX : (uint64_t)INT64_MAX;
                uint64_t shv = mx >> (uint32_t)sh;
                if (shv <= (uint64_t)SC_DBM_MAX_CONST) { hi = (int64_t)shv; }
            }
        }
        *out_lo = 0;
        *out_hi = hi;
        return true;
    }

    if (e->binary.op == BIN_MOD) {
        const ZeusExpr *lhs = e->binary.lhs;
        if (lhs == NULL || lhs->type == NULL || !zeus_type_is_integer(lhs->type)) { return false; }
        LinTerm lt = extract_linear(env, m, lhs);
        bool nonneg = lhs->type->is_unsigned ||
                      (lt.valid && dbm_check_lin_cmp(m, env->nv, BIN_GE, lt, zero));
        if (!nonneg) { return false; }

        int64_t kv = 0;
        if (dbm_eval_const_int(e->binary.rhs, 0u, &kv) && kv > 0 && kv <= SC_DBM_MAX_CONST) {
            *out_lo = 0;
            *out_hi = kv - 1;
            if (lt.valid && lt.var != 0u && lt.c == 0) { *out_le_var = lt.var; }
            return true;
        }
        /* Symbolic `% len` short-circuit: for lhs >= 0 and len > 0, 0 <= (lhs % len) < len */
        LinTerm rt = extract_linear(env, m, e->binary.rhs);
        if (rt.valid && rt.var != 0u && rt.c == 0 && out_lt_var != NULL &&
            dbm_check_lin_cmp(m, env->nv, BIN_GT, rt, zero)) {
            int64_t hi = SC_DBM_MAX_CONST;
            int64_t ub = dbm_get(m, env->nv, rt.var, 0u);
            if (ub > 0 && ub < SC_DBM_INF && ub - 1 < hi) { hi = ub - 1; }
            *out_lo = 0;
            *out_hi = hi;
            *out_lt_var = rt.var;
            if (lt.valid && lt.var != 0u && lt.c == 0) { *out_le_var = lt.var; }
            return true;
        }
        return false;
    }

    return false;
}

static bool dbm_join(DbmMatrix *dst, const DbmMatrix *src, const DbmEnv *env, bool widen);
static void dbm_apply_cond(DbmMatrix *m, const DbmEnv *env, const ZeusExpr *cond,
                           bool take_true, bool allow_unreachable);

/* Side-effect-free check for path-sensitive ternary DBM assignment. */
static bool dbm_expr_is_pure_for_ternary(const ZeusExpr *e, uint32_t depth) {
    if (e == NULL || depth > 32u) { return false; }
    switch (e->kind) {
        case EXPR_INT_LIT:
        case EXPR_FLOAT_LIT:
        case EXPR_STR_LIT:
        case EXPR_VAR:
        case EXPR_GLOBAL:
        case EXPR_FUNC_REF:
            return true;
        case EXPR_CAST:
            return dbm_expr_is_pure_for_ternary(e->cast.operand, depth + 1u);
        case EXPR_MEMBER:
            return dbm_expr_is_pure_for_ternary(e->member.base, depth + 1u);
        case EXPR_UNARY:
            if (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC || e->unary.op == UN_ADDR) {
                return false;
            }
            return dbm_expr_is_pure_for_ternary(e->unary.operand, depth + 1u);
        case EXPR_BINARY:
            return dbm_expr_is_pure_for_ternary(e->binary.lhs, depth + 1u) &&
                   dbm_expr_is_pure_for_ternary(e->binary.rhs, depth + 1u);
        case EXPR_TERNARY:
            return dbm_expr_is_pure_for_ternary(e->ternary.cond, depth + 1u) &&
                   dbm_expr_is_pure_for_ternary(e->ternary.then_expr, depth + 1u) &&
                   dbm_expr_is_pure_for_ternary(e->ternary.else_expr, depth + 1u);
        default:
            return false;
    }
}

static void dbm_assign_expr_rec(DbmMatrix *m, const DbmEnv *env, uint32_t x,
                                const ZeusExpr *rhs, uint32_t depth) {
    if (x == 0u || x >= env->nv || !m->reachable) { return; }
    if (rhs != NULL && depth < 8u) {
        const ZeusExpr *ur = rhs;
        while (ur != NULL && ur->kind == EXPR_CAST && ur->cast.is_implicit) {
            ur = ur->cast.operand;
        }
        if (ur != NULL && ur->kind == EXPR_TERNARY &&
            dbm_expr_is_pure_for_ternary(ur, 0u)) {
            uint32_t nv = env->nv;
            DbmMatrix tm = {m->reachable,
                            ZEUS_ARENA_NEW_ARRAY(env->sc->arena, int64_t, nv * nv),
                            {0u, 0u}, 0u};
            DbmMatrix fm = {m->reachable,
                            ZEUS_ARENA_NEW_ARRAY(env->sc->arena, int64_t, nv * nv),
                            {0u, 0u}, 0u};
            dbm_copy(&tm, m, nv);
            dbm_copy(&fm, m, nv);
            dbm_apply_cond(&tm, env, ur->ternary.cond, true, true);
            dbm_apply_cond(&fm, env, ur->ternary.cond, false, true);
            if (tm.reachable) {
                dbm_assign_expr_rec(&tm, env, x, ur->ternary.then_expr, depth + 1u);
            }
            if (fm.reachable) {
                dbm_assign_expr_rec(&fm, env, x, ur->ternary.else_expr, depth + 1u);
            }
            if (tm.reachable && fm.reachable) {
                dbm_copy(m, &tm, nv);
                (void)dbm_join(m, &fm, env, false);
            } else if (tm.reachable) {
                dbm_copy(m, &tm, nv);
            } else if (fm.reachable) {
                dbm_copy(m, &fm, nv);
            } else {
                m->reachable = false;
            }
            return;
        }
    }
    LinTerm lt = extract_linear(env, m, rhs);
    if (lt.valid) {
        dbm_assign_lin(m, env, x, lt);
        return;
    }
    int64_t lo = 0, hi = 0;
    uint32_t le_var = 0u, lt_var = 0u;
    if (dbm_extract_expr_range(env, m, rhs, &lo, &hi, &le_var, &lt_var)) {
        dbm_kill(m, env, x);
        if (lo >= -SC_DBM_MAX_CONST && hi <= SC_DBM_MAX_CONST && lo <= hi) {
            dbm_add_le(m, env->nv, 0u, x, -lo, false);
            dbm_add_le(m, env->nv, x, 0u, hi, false);
        }
        if (le_var != 0u && le_var != x) {
            dbm_add_le(m, env->nv, x, le_var, 0, false);
        }
        if (lt_var != 0u && lt_var != x) {
            dbm_add_le(m, env->nv, x, lt_var, -1, false);
        }
        return;
    }
    dbm_kill(m, env, x);
}

static void dbm_assign_expr(DbmMatrix *m, const DbmEnv *env, uint32_t x, const ZeusExpr *rhs) {
    dbm_assign_expr_rec(m, env, x, rhs, 0u);
}

static bool dbm_join(DbmMatrix *dst, const DbmMatrix *src, const DbmEnv *env, bool widen) {
    uint32_t nv = env->nv;
    if (!src->reachable) { return false; }
    if (!dst->reachable) {
        dbm_copy(dst, src, nv);
        return true;
    }
    bool changed = false;
    for (uint32_t i = 0u; i < nv; i++) {
        for (uint32_t j = 0u; j < nv; j++) {
            uint32_t idx = i * nv + j;
            int64_t a = dst->d[idx];
            int64_t b = src->d[idx];
            int64_t mx = a >= b ? a : b;
            if (widen && mx > a) {
                if (j == 0u && i > 0u && env->vars[i].has_type_bounds &&
                    mx <= env->vars[i].type_max) {
                    if (env->vars[i].has_widen_hi && mx <= env->vars[i].widen_hi_thresh &&
                        a < env->vars[i].widen_hi_thresh) {
                        mx = env->vars[i].widen_hi_thresh;
                    } else {
                        mx = env->vars[i].type_max;
                    }
                } else if (i == 0u && j > 0u && env->vars[j].has_type_bounds &&
                           mx <= -env->vars[j].type_min) {
                    mx = -env->vars[j].type_min;
                } else if (i == 0u && j > 0u && env->vars[j].is_unsigned && mx <= 0) {
                    mx = 0;
                } else {
                    mx = SC_DBM_INF;
                }
            }
            if (mx != a) {
                dst->d[idx] = mx;
                changed = true;
            }
        }
    }
    for (uint32_t k = 0u; k < 2u; k++) {
        uint64_t ns = dst->sym_valid[k] & src->sym_valid[k];
        if (ns != dst->sym_valid[k]) {
            dst->sym_valid[k] = ns;
            changed = true;
        }
    }
    uint32_t nov = dst->ovf_valid_mask & src->ovf_valid_mask;
    if (nov != dst->ovf_valid_mask) {
        dst->ovf_valid_mask = nov;
        changed = true;
    }
    if (widen && changed) {
        /* Re-close after widening so inductive relational invariants (e.g. i <= len
         * combined with len <= U) immediately restore upper bounds d[i][0] <= U. */
        for (uint32_t k = 0u; k < nv; k++) {
            for (uint32_t i = 0u; i < nv; i++) {
                int64_t dik = dst->d[i * nv + k];
                if (dik >= SC_DBM_INF) { continue; }
                for (uint32_t j = 0u; j < nv; j++) {
                    int64_t dkj = dst->d[k * nv + j];
                    if (dkj >= SC_DBM_INF) { continue; }
                    int64_t cand = dbm_add_sat(dik, dkj);
                    if (cand < dst->d[i * nv + j]) {
                        dst->d[i * nv + j] = cand;
                    }
                }
            }
        }
    }
    return changed;
}

/* ---------- Variable Table Management ---------- */

static void type_int_bounds(const ZeusType *ty, bool *out_has_bounds,
                            int64_t *out_min, int64_t *out_max) {
    *out_has_bounds = false;
    *out_min = 0;
    *out_max = 0;
    if (ty == NULL || !zeus_type_is_integer(ty)) { return; }
    if (ty->kind == TY_BOOL) {
        *out_has_bounds = true;
        *out_min = 0;
        *out_max = 1;
        return;
    }
    if (ty->size == 1u) {
        *out_has_bounds = true;
        if (ty->is_unsigned) { *out_min = 0; *out_max = 255; }
        else { *out_min = -128; *out_max = 127; }
    } else if (ty->size == 2u) {
        *out_has_bounds = true;
        if (ty->is_unsigned) { *out_min = 0; *out_max = 65535; }
        else { *out_min = -32768; *out_max = 32767; }
    } else if (ty->size == 4u) {
        *out_has_bounds = true;
        if (ty->is_unsigned) { *out_min = 0; *out_max = INT64_C(4294967295); }
        else { *out_min = INT64_C(-2147483648); *out_max = INT64_C(2147483647); }
    }
}

static uint32_t dbm_find_or_add(DbmEnv *env, uint8_t kind, uint32_t var_id,
                                const ZeusField *field, const ZeusType *type,
                                bool is_unsigned) {
    for (uint32_t i = 1u; i < env->nv; i++) {
        if (env->vars[i].kind == kind && env->vars[i].var_id == var_id &&
            env->vars[i].field == field) {
            return i;
        }
    }
    if (env->nv >= SC_DBM_MAX_VARS) { return 0u; }
    uint32_t id = env->nv++;
    env->vars[id].kind = kind;
    env->vars[id].var_id = var_id;
    env->vars[id].field = field;
    env->vars[id].type = type;
    env->vars[id].is_unsigned = is_unsigned;
    type_int_bounds(type, &env->vars[id].has_type_bounds,
                    &env->vars[id].type_min, &env->vars[id].type_max);
    return id;
}

static uint32_t dbm_lookup_local(const DbmEnv *env, uint32_t var_id) {
    for (uint32_t i = 1u; i < env->nv; i++) {
        if (env->vars[i].kind == DBMV_LOCAL && env->vars[i].var_id == var_id) { return i; }
    }
    return 0u;
}

static uint32_t dbm_lookup_member(const DbmEnv *env, uint32_t base_var_id, const ZeusField *f) {
    for (uint32_t i = 1u; i < env->nv; i++) {
        if (env->vars[i].kind == DBMV_MEMBER && env->vars[i].var_id == base_var_id &&
            env->vars[i].field == f) {
            return i;
        }
    }
    return 0u;
}

static uint32_t dbm_lookup_ptr_ghost(const DbmEnv *env, uint32_t var_id, uint8_t kind) {
    for (uint32_t i = 1u; i < env->nv; i++) {
        if (env->vars[i].kind == kind && env->vars[i].var_id == var_id) { return i; }
    }
    return 0u;
}

/* ---------- Integer Range, Lossless Cast & Wraparound Checks ---------- */

static bool is_lossless_int_cast(const ZeusType *src, const ZeusType *dst) {
    if (src == NULL || dst == NULL || !zeus_type_is_integer(src) || !zeus_type_is_integer(dst)) {
        return false;
    }
    if (src->size == 0u || dst->size == 0u || src->size > 8u || dst->size > 8u) {
        return false;
    }
    if (dst->kind == TY_BOOL) { return src->kind == TY_BOOL; }
    if (src->kind == TY_BOOL) { return true; }
    if (src->is_unsigned == dst->is_unsigned) {
        return dst->size >= src->size;
    }
    if (src->is_unsigned && !dst->is_unsigned) {
        return dst->size > src->size;
    }
    return false;
}

static bool var_max_le_type(const ZeusType *vty, const ZeusType *dst_ty) {
    if (vty == NULL || dst_ty == NULL || !zeus_type_is_integer(vty) || !zeus_type_is_integer(dst_ty)) {
        return false;
    }
    if (vty->size == 0u || dst_ty->size == 0u || vty->size > 8u || dst_ty->size > 8u) {
        return false;
    }
    if (vty->kind == TY_BOOL) { return true; }
    if (dst_ty->kind == TY_BOOL) { return false; }
    if (vty->is_unsigned == dst_ty->is_unsigned) { return vty->size <= dst_ty->size; }
    if (!vty->is_unsigned && dst_ty->is_unsigned) { return vty->size <= dst_ty->size; }
    /* vty unsigned, dst_ty signed */
    return vty->size < dst_ty->size;
}

static bool var_min_ge_type(const ZeusType *vty, const ZeusType *dst_ty) {
    if (vty == NULL || dst_ty == NULL || !zeus_type_is_integer(vty) || !zeus_type_is_integer(dst_ty)) {
        return false;
    }
    if (vty->size == 0u || dst_ty->size == 0u || vty->size > 8u || dst_ty->size > 8u) {
        return false;
    }
    if (vty->is_unsigned || vty->kind == TY_BOOL) { return true; }
    if (dst_ty->is_unsigned || dst_ty->kind == TY_BOOL) { return false; }
    return vty->size <= dst_ty->size;
}

static bool dbm_term_fits_type(const DbmMatrix *m, const DbmEnv *env, LinTerm t,
                               const ZeusType *dst_ty) {
    if (!t.valid || dst_ty == NULL || !zeus_type_is_integer(dst_ty)) { return false; }
    if (dst_ty->size == 0u || dst_ty->size > 8u) { return false; }
    if (t.c > SC_DBM_MAX_CONST || t.c < -SC_DBM_MAX_CONST) { return false; }

    bool has_b = false;
    int64_t tmin = 0;
    int64_t tmax = 0;
    type_int_bounds(dst_ty, &has_b, &tmin, &tmax);

    if (t.var == 0u) {
        if (has_b) { return t.c >= tmin && t.c <= tmax; }
        if (dst_ty->is_unsigned) { return t.c >= 0; }
        return true;
    }
    if (m == NULL || t.var >= env->nv) { return false; }

    /* Check lower bound: vars[t.var] + t.c >= min(dst_ty) */
    int64_t neg_lb = dbm_get(m, env->nv, 0u, t.var); /* vars[t.var] >= -neg_lb */
    bool lb_ok = false;
    if (dst_ty->kind == TY_BOOL || dst_ty->is_unsigned) {
        lb_ok = (neg_lb < SC_DBM_INF && neg_lb <= t.c);
    } else if (has_b) {
        lb_ok = (neg_lb < SC_DBM_INF && neg_lb <= t.c - tmin);
    } else {
        /* signed 64-bit */
        if (neg_lb < SC_DBM_INF && neg_lb <= SC_DBM_MAX_CONST) {
            lb_ok = true;
        } else if (t.c >= 0 && var_min_ge_type(env->vars[t.var].type, dst_ty)) {
            lb_ok = true;
        } else if (t.c < 0) {
            for (uint32_t y = 1u; y < env->nv; y++) {
                if (var_min_ge_type(env->vars[y].type, dst_ty) &&
                    dbm_get(m, env->nv, y, t.var) <= t.c) {
                    lb_ok = true;
                    break;
                }
            }
        }
    }
    if (!lb_ok) { return false; }

    /* Check upper bound: vars[t.var] + t.c <= max(dst_ty) */
    int64_t ub = dbm_get(m, env->nv, t.var, 0u); /* vars[t.var] <= ub */
    bool ub_ok = false;
    if (has_b) {
        ub_ok = (ub < SC_DBM_INF && ub <= tmax - t.c);
    } else {
        /* 64-bit signed or unsigned */
        if (ub < SC_DBM_INF && ub <= SC_DBM_MAX_CONST) {
            ub_ok = true;
        } else if (t.c <= 0 && var_max_le_type(env->vars[t.var].type, dst_ty)) {
            ub_ok = true;
        } else if (t.c > 0) {
            for (uint32_t y = 1u; y < env->nv; y++) {
                if (var_max_le_type(env->vars[y].type, dst_ty) &&
                    dbm_get(m, env->nv, t.var, y) <= -t.c) {
                    ub_ok = true;
                    break;
                }
            }
        }
    }
    return ub_ok;
}

static bool dbm_can_shift_in_type(const DbmMatrix *m, const DbmEnv *env, uint32_t var,
                                  int64_t delta, const ZeusType *ty) {
    if (var == 0u || var >= env->nv) { return false; }
    if (delta > SC_DBM_MAX_CONST || delta < -SC_DBM_MAX_CONST) { return false; }
    const ZeusType *check_ty = (ty != NULL && zeus_type_is_integer(ty)) ? ty : env->vars[var].type;
    if (check_ty == NULL) { return false; }
    LinTerm shifted = {true, var, delta};
    return dbm_term_fits_type(m, env, shifted, check_ty);
}

static bool dbm_add_const_checked(int64_t a, int64_t b, int64_t *out) {
    if (a > SC_DBM_MAX_CONST || a < -SC_DBM_MAX_CONST ||
        b > SC_DBM_MAX_CONST || b < -SC_DBM_MAX_CONST) {
        return false;
    }
    int64_t r = a + b;
    if (r > SC_DBM_MAX_CONST || r < -SC_DBM_MAX_CONST) { return false; }
    *out = r;
    return true;
}

static bool dbm_const_fits_type(int64_t v, const ZeusType *ty) {
    if (v > SC_DBM_MAX_CONST || v < -SC_DBM_MAX_CONST) { return false; }
    if (ty == NULL || !zeus_type_is_integer(ty)) { return true; }
    bool has_b = false;
    int64_t tmin = 0;
    int64_t tmax = 0;
    type_int_bounds(ty, &has_b, &tmin, &tmax);
    if (has_b) { return v >= tmin && v <= tmax; }
    if (ty->is_unsigned) { return v >= 0; }
    return true;
}

static bool dbm_eval_const_binop(ZeusBinOp op, int64_t lv, int64_t rv,
                                 const ZeusType *ty, int64_t *out) {
    if (lv > SC_DBM_MAX_CONST || lv < -SC_DBM_MAX_CONST ||
        rv > SC_DBM_MAX_CONST || rv < -SC_DBM_MAX_CONST) {
        return false;
    }
    int64_t res = 0;
    switch (op) {
        case BIN_ADD:
            if (!dbm_add_const_checked(lv, rv, &res)) { return false; }
            break;
        case BIN_SUB:
            if (!dbm_add_const_checked(lv, -rv, &res)) { return false; }
            break;
        case BIN_MUL: {
            bool neg = (lv < 0) != (rv < 0);
            uint64_t ul = (lv < 0) ? (uint64_t)(-lv) : (uint64_t)lv;
            uint64_t ur = (rv < 0) ? (uint64_t)(-rv) : (uint64_t)rv;
            uint64_t prod = 0u;
            if (!zeus_mul_u64(ul, ur, &prod) || prod > (uint64_t)SC_DBM_MAX_CONST) {
                return false;
            }
            res = neg ? -(int64_t)prod : (int64_t)prod;
            break;
        }
        case BIN_DIV:
            if (rv == 0) { return false; }
            res = lv / rv;
            break;
        case BIN_MOD:
            if (rv == 0) { return false; }
            res = lv % rv;
            break;
        case BIN_SHL: {
            if (lv < 0 || rv < 0 || rv >= 57) { return false; }
            uint32_t sh = (uint32_t)rv;
            if (ty != NULL && zeus_type_is_integer(ty) && ty->size > 0u &&
                (uint64_t)sh >= ty->size * 8u) {
                return false;
            }
            uint64_t ul = (uint64_t)lv;
            if (ul > ((uint64_t)SC_DBM_MAX_CONST >> sh)) { return false; }
            res = (int64_t)(ul << sh);
            break;
        }
        case BIN_SHR: {
            if (lv < 0 || rv < 0 || rv >= 64) { return false; }
            uint32_t sh = (uint32_t)rv;
            if (ty != NULL && zeus_type_is_integer(ty) && ty->size > 0u &&
                (uint64_t)sh >= ty->size * 8u) {
                return false;
            }
            res = (int64_t)((uint64_t)lv >> sh);
            break;
        }
        case BIN_BITOR: {
            if (lv < 0 || rv < 0) { return false; }
            uint64_t r = (uint64_t)lv | (uint64_t)rv;
            if (r > (uint64_t)SC_DBM_MAX_CONST) { return false; }
            res = (int64_t)r;
            break;
        }
        case BIN_BITAND: {
            if (lv < 0 || rv < 0) { return false; }
            uint64_t r = (uint64_t)lv & (uint64_t)rv;
            if (r > (uint64_t)SC_DBM_MAX_CONST) { return false; }
            res = (int64_t)r;
            break;
        }
        case BIN_BITXOR: {
            if (lv < 0 || rv < 0) { return false; }
            uint64_t r = (uint64_t)lv ^ (uint64_t)rv;
            if (r > (uint64_t)SC_DBM_MAX_CONST) { return false; }
            res = (int64_t)r;
            break;
        }
        default:
            return false;
    }
    if (!dbm_const_fits_type(res, ty)) { return false; }
    *out = res;
    return true;
}

static bool dbm_eval_const_int(const ZeusExpr *e, uint32_t depth, int64_t *out) {
    if (e == NULL || depth > 32u) { return false; }
    if (e->kind == EXPR_INT_LIT) {
        if (e->type != NULL && e->type->is_unsigned) {
            if (e->int_val > (uint64_t)SC_DBM_MAX_CONST) { return false; }
            *out = (int64_t)e->int_val;
            return true;
        }
        int64_t sv = (int64_t)e->int_val;
        if (sv > SC_DBM_MAX_CONST || sv < -SC_DBM_MAX_CONST) { return false; }
        *out = sv;
        return true;
    }
    if (e->kind == EXPR_CAST && e->cast.operand != NULL &&
        zeus_type_is_integer(e->type) && zeus_type_is_integer(e->cast.operand->type)) {
        int64_t iv = 0;
        if (!dbm_eval_const_int(e->cast.operand, depth + 1u, &iv)) { return false; }
        if (!dbm_const_fits_type(iv, e->type)) { return false; }
        *out = iv;
        return true;
    }
    if (e->kind == EXPR_UNARY && e->unary.operand != NULL) {
        if (e->unary.op == UN_POS) {
            int64_t iv = 0;
            if (!dbm_eval_const_int(e->unary.operand, depth + 1u, &iv)) { return false; }
            if (!dbm_const_fits_type(iv, e->type)) { return false; }
            *out = iv;
            return true;
        }
        if (e->unary.op == UN_NEG) {
            int64_t iv = 0;
            if (!dbm_eval_const_int(e->unary.operand, depth + 1u, &iv)) { return false; }
            if (iv > SC_DBM_MAX_CONST || iv < -SC_DBM_MAX_CONST) { return false; }
            if (!dbm_const_fits_type(-iv, e->type)) { return false; }
            *out = -iv;
            return true;
        }
        return false;
    }
    if (e->kind == EXPR_BINARY) {
        int64_t lv = 0;
        int64_t rv = 0;
        if (!dbm_eval_const_int(e->binary.lhs, depth + 1u, &lv) ||
            !dbm_eval_const_int(e->binary.rhs, depth + 1u, &rv)) {
            return false;
        }
        return dbm_eval_const_binop(e->binary.op, lv, rv, e->type, out);
    }
    return false;
}

/* ---------- Linear Expression Extraction ---------- */

static LinTerm extract_linear(const DbmEnv *env, const DbmMatrix *m, const ZeusExpr *e) {
    LinTerm t = {false, 0u, 0};
    if (e == NULL) { return t; }
    if (e->kind == EXPR_CAST && e->cast.operand != NULL &&
        zeus_type_is_integer(e->type) && zeus_type_is_integer(e->cast.operand->type)) {
        if (is_lossless_int_cast(e->cast.operand->type, e->type)) {
            return extract_linear(env, m, e->cast.operand);
        }
        LinTerm inner = extract_linear(env, m, e->cast.operand);
        if (inner.valid && dbm_term_fits_type(m, env, inner, e->type)) {
            return inner;
        }
        return t;
    }
    if (e->kind == EXPR_INT_LIT) {
        if (e->type != NULL && e->type->is_unsigned) {
            if (e->int_val > (uint64_t)SC_DBM_MAX_CONST) { return t; }
            t.valid = true;
            t.var = 0u;
            t.c = (int64_t)e->int_val;
            return t;
        }
        int64_t sv = (int64_t)e->int_val;
        if (sv > SC_DBM_MAX_CONST || sv < -SC_DBM_MAX_CONST) { return t; }
        t.valid = true;
        t.var = 0u;
        t.c = sv;
        return t;
    }
    if (e->kind == EXPR_VAR && e->var != NULL && e->var->static_global == NULL) {
        uint32_t vid = e->var->id;
        if (e->var->is_param && env->cfg != NULL && env->cfg->func != NULL &&
            e->var->param_idx < env->cfg->func->param_count &&
            env->cfg->func->params[e->var->param_idx] != NULL) {
            vid = env->cfg->func->params[e->var->param_idx]->id;
        }
        uint32_t dv = dbm_lookup_local(env, vid);
        if (dv != 0u) {
            t.valid = true;
            t.var = dv;
            t.c = 0;
        }
        return t;
    }
    if (e->kind == EXPR_MEMBER && e->member.field != NULL && e->member.base != NULL) {
        const ZeusExpr *b = e->member.base;
        while (b->kind == EXPR_CAST && b->cast.is_implicit) { b = b->cast.operand; }
        if (b->kind == EXPR_VAR && b->var != NULL && b->var->static_global == NULL) {
            uint32_t dv = dbm_lookup_member(env, b->var->id, e->member.field);
            if (dv != 0u) {
                t.valid = true;
                t.var = dv;
                t.c = 0;
            }
        }
        return t;
    }
    if (e->kind == EXPR_UNARY && (e->unary.op == UN_NEG || e->unary.op == UN_POS)) {
        LinTerm inner = extract_linear(env, m, e->unary.operand);
        if (inner.valid && e->unary.op == UN_POS) {
            if (e->type == NULL || !zeus_type_is_integer(e->type) ||
                dbm_term_fits_type(m, env, inner, e->type)) {
                return inner;
            }
        } else if (inner.valid && inner.var == 0u &&
                   inner.c <= SC_DBM_MAX_CONST && inner.c >= -SC_DBM_MAX_CONST) {
            LinTerm cand = {true, 0u, -inner.c};
            if (e->type == NULL || !zeus_type_is_integer(e->type) ||
                dbm_term_fits_type(m, env, cand, e->type)) {
                return cand;
            }
        }
        return t;
    }
    if (e->kind == EXPR_BINARY) {
        if (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) {
            LinTerm l = extract_linear(env, m, e->binary.lhs);
            LinTerm r = extract_linear(env, m, e->binary.rhs);
            if (l.valid && r.valid) {
                LinTerm cand = {false, 0u, 0};
                int64_t sum = 0;
                if (l.var == 0u && r.var == 0u) {
                    int64_t rhs_v = (e->binary.op == BIN_ADD) ? r.c : -r.c;
                    if (dbm_add_const_checked(l.c, rhs_v, &sum)) {
                        cand.valid = true;
                        cand.var = 0u;
                        cand.c = sum;
                    }
                } else if (l.var != 0u && r.var == 0u) {
                    int64_t rhs_v = (e->binary.op == BIN_ADD) ? r.c : -r.c;
                    if (dbm_add_const_checked(l.c, rhs_v, &sum)) {
                        cand.valid = true;
                        cand.var = l.var;
                        cand.c = sum;
                    }
                } else if (e->binary.op == BIN_ADD && l.var == 0u && r.var != 0u) {
                    if (dbm_add_const_checked(l.c, r.c, &sum)) {
                        cand.valid = true;
                        cand.var = r.var;
                        cand.c = sum;
                    }
                }
                if (cand.valid && e->type != NULL && zeus_type_is_integer(e->type) &&
                    dbm_term_fits_type(m, env, cand, e->type)) {
                    return cand;
                }
            }
            return t;
        }
        if (e->binary.op == BIN_MUL || e->binary.op == BIN_DIV || e->binary.op == BIN_MOD ||
            e->binary.op == BIN_SHL || e->binary.op == BIN_SHR || e->binary.op == BIN_BITOR ||
            e->binary.op == BIN_BITAND || e->binary.op == BIN_BITXOR) {
            int64_t cv = 0;
            if (dbm_eval_const_int(e, 0u, &cv)) {
                t.valid = true;
                t.var = 0u;
                t.c = cv;
            }
            return t;
        }
        return t;
    }
    return t;
}

/* Linear expression with parameter & _Result substitution (for _Pre and _Post/_Ensures) */
static LinTerm extract_linear_subst_ex(const DbmEnv *env, const DbmMatrix *m, const ZeusExpr *e,
                                       const ZeusExpr *const *call_args, uint32_t arg_count,
                                       LinTerm ret_term, const ZeusFunc *callee_fn) {
    LinTerm t = {false, 0u, 0};
    if (e == NULL) { return t; }
    if (e->kind == EXPR_CAST && e->cast.operand != NULL &&
        zeus_type_is_integer(e->type) && zeus_type_is_integer(e->cast.operand->type)) {
        if (is_lossless_int_cast(e->cast.operand->type, e->type)) {
            return extract_linear_subst_ex(env, m, e->cast.operand, call_args, arg_count,
                                           ret_term, callee_fn);
        }
        LinTerm inner = extract_linear_subst_ex(env, m, e->cast.operand, call_args, arg_count,
                                                ret_term, callee_fn);
        if (inner.valid && dbm_term_fits_type(m, env, inner, e->type)) {
            return inner;
        }
        return t;
    }
    if (e->kind == EXPR_INT_LIT) {
        if (e->type != NULL && e->type->is_unsigned) {
            if (e->int_val > (uint64_t)SC_DBM_MAX_CONST) { return t; }
            t.valid = true; t.var = 0u; t.c = (int64_t)e->int_val;
            return t;
        }
        int64_t sv = (int64_t)e->int_val;
        if (sv > SC_DBM_MAX_CONST || sv < -SC_DBM_MAX_CONST) { return t; }
        t.valid = true; t.var = 0u; t.c = sv;
        return t;
    }
    if (e->kind == EXPR_UNARY && e->unary.op == UN_NEG) {
        LinTerm inner = extract_linear_subst_ex(env, m, e->unary.operand, call_args, arg_count,
                                                ret_term, callee_fn);
        if (inner.valid && inner.var == 0u && inner.c > -SC_DBM_MAX_CONST && inner.c < SC_DBM_MAX_CONST) {
            t.valid = true; t.var = 0u; t.c = -inner.c;
        }
        return t;
    }
    if (e->kind == EXPR_VAR && e->var != NULL) {
        if (callee_fn != NULL && callee_fn->safec != NULL &&
            e->var == callee_fn->safec->post_result_var) {
            return ret_term;
        }
        if (call_args != NULL) {
            if (e->var->is_param && e->var->param_idx < arg_count) {
                return extract_linear(env, m, call_args[e->var->param_idx]);
            }
            return t;
        }
        /* Inside callee body: map param or local var to DBM slot */
        if (e->var->is_param && env->post_param_clobbered != NULL &&
            e->var->param_idx < env->post_param_count &&
            env->post_param_clobbered[e->var->param_idx] != 0u) {
            return t;
        }
        uint32_t vid = e->var->id;
        if (e->var->is_param && env->cfg != NULL && env->cfg->func != NULL &&
            e->var->param_idx < env->cfg->func->param_count &&
            env->cfg->func->params[e->var->param_idx] != NULL) {
            vid = env->cfg->func->params[e->var->param_idx]->id;
        }
        uint32_t dv = dbm_lookup_local(env, vid);
        if (dv != 0u) {
            t.valid = true; t.var = dv; t.c = 0;
        }
        return t;
    }
    if (e->kind == EXPR_MEMBER && e->member.field != NULL && e->member.base != NULL) {
        if (call_args == NULL) {
            if (env->post_param_clobbered != NULL) {
                const ZeusExpr *mb = e->member.base;
                while (mb != NULL) {
                    if (mb->kind == EXPR_CAST && mb->cast.is_implicit) {
                        mb = mb->cast.operand;
                    } else if (mb->kind == EXPR_MEMBER && !mb->member.is_arrow) {
                        mb = mb->member.base;
                    } else {
                        break;
                    }
                }
                if (mb != NULL && mb->kind == EXPR_VAR && mb->var != NULL &&
                    mb->var->is_param && mb->var->param_idx < env->post_param_count &&
                    env->post_param_clobbered[mb->var->param_idx] != 0u) {
                    return t;
                }
            }
            return extract_linear(env, m, e);
        }
        const ZeusExpr *mb = e->member.base;
        while (mb != NULL && mb->kind == EXPR_CAST && mb->cast.is_implicit) {
            mb = mb->cast.operand;
        }
        if (mb != NULL && mb->kind == EXPR_VAR && mb->var != NULL && mb->var->is_param &&
            mb->var->param_idx < arg_count) {
            const ZeusExpr *arg = call_args[mb->var->param_idx];
            while (arg != NULL && arg->kind == EXPR_CAST && arg->cast.is_implicit) {
                arg = arg->cast.operand;
            }
            if (arg != NULL && arg->kind == EXPR_UNARY && arg->unary.op == UN_ADDR) {
                arg = arg->unary.operand;
            }
            if (arg != NULL && arg->kind == EXPR_VAR && arg->var != NULL &&
                arg->var->static_global == NULL) {
                uint32_t dv = dbm_lookup_member(env, arg->var->id, e->member.field);
                if (dv != 0u) {
                    t.valid = true; t.var = dv; t.c = 0;
                    return t;
                }
            }
        }
        return t;
    }
    if (e->kind == EXPR_BINARY) {
        if (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) {
            LinTerm l = extract_linear_subst_ex(env, m, e->binary.lhs, call_args, arg_count,
                                                ret_term, callee_fn);
            LinTerm r = extract_linear_subst_ex(env, m, e->binary.rhs, call_args, arg_count,
                                                ret_term, callee_fn);
            if (l.valid && r.valid) {
                LinTerm cand = {false, 0u, 0};
                int64_t sum = 0;
                if (l.var == 0u && r.var == 0u) {
                    int64_t rhs_v = (e->binary.op == BIN_ADD) ? r.c : -r.c;
                    if (dbm_add_const_checked(l.c, rhs_v, &sum)) {
                        cand.valid = true; cand.var = 0u; cand.c = sum;
                    }
                } else if (l.var != 0u && r.var == 0u) {
                    int64_t rhs_v = (e->binary.op == BIN_ADD) ? r.c : -r.c;
                    if (dbm_add_const_checked(l.c, rhs_v, &sum)) {
                        cand.valid = true; cand.var = l.var; cand.c = sum;
                    }
                } else if (e->binary.op == BIN_ADD && l.var == 0u && r.var != 0u) {
                    if (dbm_add_const_checked(l.c, r.c, &sum)) {
                        cand.valid = true; cand.var = r.var; cand.c = sum;
                    }
                }
                if (cand.valid && e->type != NULL && zeus_type_is_integer(e->type) &&
                    dbm_term_fits_type(m, env, cand, e->type)) {
                    return cand;
                }
            }
            return t;
        }
        if (e->binary.op == BIN_MUL || e->binary.op == BIN_DIV || e->binary.op == BIN_MOD ||
            e->binary.op == BIN_SHL || e->binary.op == BIN_SHR || e->binary.op == BIN_BITOR ||
            e->binary.op == BIN_BITAND || e->binary.op == BIN_BITXOR) {
            int64_t cv = 0;
            if (dbm_eval_const_int(e, 0u, &cv)) {
                t.valid = true; t.var = 0u; t.c = cv;
            }
            return t;
        }
        return t;
    }
    return t;
}

/* Linear expression with parameter substitution (for checking caller _Pre(cond)) */
static LinTerm extract_linear_subst(const DbmEnv *env, const DbmMatrix *m, const ZeusExpr *e,
                                    const ZeusExpr *const *call_args, uint32_t arg_count) {
    LinTerm no_ret = {false, 0u, 0};
    return extract_linear_subst_ex(env, m, e, call_args, arg_count, no_ret, NULL);
}

static bool expr_has_side_effect(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    switch (e->kind) {
        case EXPR_ASSIGN:
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
        case EXPR_SAFEC_TAKE:
            return true;
        case EXPR_UNARY:
            if (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) { return true; }
            return expr_has_side_effect(e->unary.operand);
        case EXPR_BINARY:
            return expr_has_side_effect(e->binary.lhs) || expr_has_side_effect(e->binary.rhs);
        case EXPR_TERNARY:
            return expr_has_side_effect(e->ternary.cond) ||
                   expr_has_side_effect(e->ternary.then_expr) ||
                   expr_has_side_effect(e->ternary.else_expr);
        case EXPR_CAST:
            return expr_has_side_effect(e->cast.operand);
        case EXPR_COMMA:
            return expr_has_side_effect(e->comma.lhs) || expr_has_side_effect(e->comma.rhs);
        case EXPR_MEMBER:
            return expr_has_side_effect(e->member.base);
        case EXPR_CALL: {
            const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                    ? e->call.callee->func_ref : NULL;
            bool is_pure = (cf != NULL &&
                            ((cf->safec != NULL && (cf->safec->is_pure || cf->safec->is_const_fn)) ||
                             (cf->name.ptr != NULL && sc_libc_is_pure(cf->name.ptr))));
            if (!is_pure) { return true; }
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                if (expr_has_side_effect(e->call.args[i])) { return true; }
            }
            return false;
        }
        case EXPR_STMT_EXPR:
        case EXPR_VA_ARG:
            return true;
        default:
            return false;
    }
}

static bool dbm_check_lin_cmp(const DbmMatrix *m, uint32_t nv, ZeusBinOp op,
                              LinTerm l, LinTerm r) {
    if (!l.valid || !r.valid) { return false; }
    if (l.c > SC_DBM_MAX_CONST || l.c < -SC_DBM_MAX_CONST ||
        r.c > SC_DBM_MAX_CONST || r.c < -SC_DBM_MAX_CONST) {
        return false;
    }
    /* We want to check if (l.var + l.c) <op> (r.var + r.c) is entailed!
     * l - r = (l.var - r.var) + (l.c - r.c).
     *   l < r  <=> l.var - r.var <= (r.c - l.c) - 1
     *   l <= r <=> l.var - r.var <= (r.c - l.c)
     *   l > r  <=> r.var - l.var <= (l.c - r.c) - 1
     *   l >= r <=> r.var - l.var <= (l.c - r.c)
     *   l == r <=> both <= and >=
     */
    int64_t diff_rl = r.c - l.c;
    int64_t diff_lr = l.c - r.c;
    switch (op) {
        case BIN_LT: return dbm_get(m, nv, l.var, r.var) <= diff_rl - 1;
        case BIN_LE: return dbm_get(m, nv, l.var, r.var) <= diff_rl;
        case BIN_GT: return dbm_get(m, nv, r.var, l.var) <= diff_lr - 1;
        case BIN_GE: return dbm_get(m, nv, r.var, l.var) <= diff_lr;
        case BIN_EQ: return dbm_get(m, nv, l.var, r.var) <= diff_rl &&
                            dbm_get(m, nv, r.var, l.var) <= diff_lr;
        case BIN_NE: return dbm_get(m, nv, l.var, r.var) <= diff_rl - 1 ||
                            dbm_get(m, nv, r.var, l.var) <= diff_lr - 1;
        default: return false;
    }
}

static void dbm_assume_lin_cmp(DbmMatrix *m, uint32_t nv, ZeusBinOp op, LinTerm l, LinTerm r,
                               bool allow_unreachable) {
    if (!l.valid || !r.valid) { return; }
    if (l.c > SC_DBM_MAX_CONST || l.c < -SC_DBM_MAX_CONST ||
        r.c > SC_DBM_MAX_CONST || r.c < -SC_DBM_MAX_CONST) {
        return;
    }
    int64_t diff_rl = r.c - l.c;
    int64_t diff_lr = l.c - r.c;
    switch (op) {
        case BIN_LT: dbm_add_le(m, nv, l.var, r.var, diff_rl - 1, allow_unreachable); break;
        case BIN_LE: dbm_add_le(m, nv, l.var, r.var, diff_rl, allow_unreachable); break;
        case BIN_GT: dbm_add_le(m, nv, r.var, l.var, diff_lr - 1, allow_unreachable); break;
        case BIN_GE: dbm_add_le(m, nv, r.var, l.var, diff_lr, allow_unreachable); break;
        case BIN_EQ:
            dbm_add_le(m, nv, l.var, r.var, diff_rl, allow_unreachable);
            dbm_add_le(m, nv, r.var, l.var, diff_lr, allow_unreachable);
            break;
        case BIN_NE:
            /* If l >= r is already known (e.g. unsigned len >= 0 && len != 0), refine to l > r! */
            if (dbm_check_lin_cmp(m, nv, BIN_GE, l, r)) {
                dbm_add_le(m, nv, r.var, l.var, diff_lr - 1, allow_unreachable);
            } else if (dbm_check_lin_cmp(m, nv, BIN_LE, l, r)) {
                dbm_add_le(m, nv, l.var, r.var, diff_rl - 1, allow_unreachable);
            }
            break;
        default: break;
    }
}

static ZeusBinOp invert_cmp(ZeusBinOp op) {
    switch (op) {
        case BIN_LT: return BIN_GE;
        case BIN_LE: return BIN_GT;
        case BIN_GT: return BIN_LE;
        case BIN_GE: return BIN_LT;
        case BIN_EQ: return BIN_NE;
        case BIN_NE: return BIN_EQ;
        default: return op;
    }
}

static bool extract_var_diff(const DbmEnv *env, const DbmMatrix *m, const ZeusExpr *e,
                             LinTerm *out_a, LinTerm *out_b) {
    if (e == NULL || out_a == NULL || out_b == NULL) { return false; }
    while (e->kind == EXPR_CAST && e->cast.operand != NULL &&
           zeus_type_is_integer(e->type) && zeus_type_is_integer(e->cast.operand->type) &&
           is_lossless_int_cast(e->cast.operand->type, e->type)) {
        e = e->cast.operand;
    }
    if (e->kind != EXPR_BINARY || e->binary.op != BIN_SUB) { return false; }
    LinTerm a = extract_linear(env, m, e->binary.lhs);
    LinTerm b = extract_linear(env, m, e->binary.rhs);
    if (!a.valid || !b.valid || a.var == 0u || b.var == 0u) { return false; }
    /* Soundness: prove (a - b) cannot underflow or overflow in e->type. */
    if (e->type != NULL && zeus_type_is_integer(e->type)) {
        if (e->type->is_unsigned) {
            if (!dbm_check_lin_cmp(m, env->nv, BIN_LE, b, a)) { return false; }
        } else {
            LinTerm zero = {true, 0u, 0};
            if (!dbm_check_lin_cmp(m, env->nv, BIN_GE, b, zero) ||
                !dbm_check_lin_cmp(m, env->nv, BIN_LE, b, a)) {
                return false;
            }
        }
    }
    *out_a = a;
    *out_b = b;
    return true;
}

/* P2-3: Recognize __builtin_{add,sub,mul}_overflow (and typed variants) that write *arg2.
 * out_op: 1 = sub, 2 = add, 3 = mul. */
static bool dbm_is_overflow_builtin(const char *name, uint8_t *out_op) {
    if (name == NULL || strncmp(name, "__builtin_", 10u) != 0) { return false; }
    if (strstr(name, "_overflow_p") != NULL) { return false; }
    if (strcmp(name, "__builtin_add_overflow") == 0 ||
        strcmp(name, "__builtin_sadd_overflow") == 0 ||
        strcmp(name, "__builtin_saddl_overflow") == 0 ||
        strcmp(name, "__builtin_saddll_overflow") == 0 ||
        strcmp(name, "__builtin_uadd_overflow") == 0 ||
        strcmp(name, "__builtin_uaddl_overflow") == 0 ||
        strcmp(name, "__builtin_uaddll_overflow") == 0) {
        if (out_op != NULL) { *out_op = 2u; }
        return true;
    }
    if (strcmp(name, "__builtin_sub_overflow") == 0 ||
        strcmp(name, "__builtin_ssub_overflow") == 0 ||
        strcmp(name, "__builtin_ssubl_overflow") == 0 ||
        strcmp(name, "__builtin_ssubll_overflow") == 0 ||
        strcmp(name, "__builtin_usub_overflow") == 0 ||
        strcmp(name, "__builtin_usubl_overflow") == 0 ||
        strcmp(name, "__builtin_usubll_overflow") == 0) {
        if (out_op != NULL) { *out_op = 1u; }
        return true;
    }
    if (strcmp(name, "__builtin_mul_overflow") == 0 ||
        strcmp(name, "__builtin_smul_overflow") == 0 ||
        strcmp(name, "__builtin_smull_overflow") == 0 ||
        strcmp(name, "__builtin_smulll_overflow") == 0 ||
        strcmp(name, "__builtin_umul_overflow") == 0 ||
        strcmp(name, "__builtin_umull_overflow") == 0 ||
        strcmp(name, "__builtin_umulll_overflow") == 0) {
        if (out_op != NULL) { *out_op = 3u; }
        return true;
    }
    return false;
}

static const ZeusVar *dbm_ovf_out_var(const ZeusExpr *call_e) {
    if (call_e == NULL || call_e->kind != EXPR_CALL || call_e->call.arg_count != 3u) {
        return NULL;
    }
    const ZeusExpr *a2 = call_e->call.args[2];
    while (a2 != NULL && a2->kind == EXPR_CAST && a2->cast.is_implicit) { a2 = a2->cast.operand; }
    if (a2 != NULL && a2->kind == EXPR_UNARY && a2->unary.op == UN_ADDR &&
        a2->unary.operand != NULL && a2->unary.operand->kind == EXPR_VAR &&
        a2->unary.operand->var != NULL && a2->unary.operand->var->static_global == NULL) {
        return a2->unary.operand->var;
    }
    return NULL;
}

static uint32_t dbm_find_sym_sum(const DbmEnv *env, const DbmMatrix *m, uint32_t va, uint32_t vb) {
    if (env == NULL || m == NULL || !m->reachable || va == 0u || vb == 0u) { return 0u; }
    for (uint32_t vi = 1u; vi < env->nv; vi++) {
        if (!dbm_sym_get(m, vi)) { continue; }
        if (env->vars[vi].sym_op == 2u &&
            ((env->vars[vi].sym_a_dv == va && env->vars[vi].sym_b_dv == vb) ||
             (env->vars[vi].sym_a_dv == vb && env->vars[vi].sym_b_dv == va)) &&
            dbm_get(m, env->nv, va, vi) <= 0 &&
            dbm_get(m, env->nv, vb, vi) <= 0) {
            return vi;
        }
        /* vi == sym_a - sym_b (0 <= sym_b <= sym_a) => sym_b + vi == sym_a (exact, no overflow)! */
        if (env->vars[vi].sym_op == 1u) {
            uint32_t sa = env->vars[vi].sym_a_dv;
            uint32_t sb = env->vars[vi].sym_b_dv;
            if (((va == sb && vb == vi) || (vb == sb && va == vi)) &&
                dbm_get(m, env->nv, 0u, sb) <= 0 &&
                dbm_get(m, env->nv, sb, sa) <= 0 &&
                dbm_get(m, env->nv, vi, sa) <= 0) {
                return sa;
            }
        }
    }
    return 0u;
}

static void dbm_record_ovf_bind(DbmMatrix *m, DbmEnv *env, uint32_t ov_var_id,
                                const ZeusExpr *rhs) {
    if (env == NULL || m == NULL) { return; }
    const ZeusExpr *unw = rhs;
    while (unw != NULL && unw->kind == EXPR_CAST && unw->cast.is_implicit) {
        unw = unw->cast.operand;
    }
    const ZeusExpr *ov_call = NULL;
    if (unw != NULL && unw->kind == EXPR_CALL && unw->call.arg_count == 3u &&
        unw->call.callee != NULL && unw->call.callee->kind == EXPR_FUNC_REF &&
        unw->call.callee->func_ref != NULL &&
        dbm_is_overflow_builtin(unw->call.callee->func_ref->name.ptr, NULL)) {
        ov_call = unw;
    }
    uint32_t ov_dv = dbm_lookup_local(env, ov_var_id);
    uint32_t a_dv = 0u, b_dv = 0u, out_dv = 0u;
    if (ov_call != NULL) {
        LinTerm la = extract_linear(env, m, ov_call->call.args[0]);
        LinTerm lb = extract_linear(env, m, ov_call->call.args[1]);
        const ZeusVar *out_v = dbm_ovf_out_var(ov_call);
        if (la.valid) { a_dv = la.var; }
        if (lb.valid) { b_dv = lb.var; }
        if (out_v != NULL) { out_dv = dbm_lookup_local(env, out_v->id); }
    }
    for (uint32_t i = 0u; i < env->ovf_bind_cnt; i++) {
        if (env->ovf_binds[i].ov_var_id == ov_var_id) {
            if (ov_call != NULL && env->ovf_binds[i].call_expr == ov_call) {
                env->ovf_binds[i].ov_dv = ov_dv;
                env->ovf_binds[i].a_dv = a_dv;
                env->ovf_binds[i].b_dv = b_dv;
                env->ovf_binds[i].out_dv = out_dv;
                m->ovf_valid_mask |= (UINT32_C(1) << i);
                return;
            }
            m->ovf_valid_mask &= ~(UINT32_C(1) << i);
            if (ov_call == NULL) { return; }
        }
    }
    if (ov_call != NULL && env->ovf_bind_cnt < 32u) {
        uint32_t bi = env->ovf_bind_cnt++;
        env->ovf_binds[bi].ov_var_id = ov_var_id;
        env->ovf_binds[bi].ov_dv = ov_dv;
        env->ovf_binds[bi].a_dv = a_dv;
        env->ovf_binds[bi].b_dv = b_dv;
        env->ovf_binds[bi].out_dv = out_dv;
        env->ovf_binds[bi].call_expr = ov_call;
        m->ovf_valid_mask |= (UINT32_C(1) << bi);
    }
}

static void dbm_apply_ovf_no_overflow(DbmMatrix *m, DbmEnv *env, const ZeusExpr *call_e,
                                      bool allow_unreachable) {
    if (m == NULL || !m->reachable || env == NULL || call_e == NULL ||
        call_e->kind != EXPR_CALL || call_e->call.arg_count != 3u ||
        call_e->call.callee == NULL || call_e->call.callee->kind != EXPR_FUNC_REF ||
        call_e->call.callee->func_ref == NULL) {
        return;
    }
    uint8_t op = 0u;
    if (!dbm_is_overflow_builtin(call_e->call.callee->func_ref->name.ptr, &op)) { return; }
    const ZeusVar *out_v = dbm_ovf_out_var(call_e);
    if (out_v == NULL) { return; }
    uint32_t out_dv = dbm_lookup_local(env, out_v->id);
    if (out_dv == 0u || out_dv >= env->nv) { return; }

    LinTerm zero = {true, 0u, 0};
    LinTerm out_t = {true, out_dv, 0};
    LinTerm la = extract_linear(env, m, call_e->call.args[0]);
    LinTerm lb = extract_linear(env, m, call_e->call.args[1]);
    if (!la.valid || !lb.valid) { return; }

    if (op == 2u) { /* __builtin_add_overflow(a, b, &out) == false => exact non-overflowing sum */
        int64_t sc = 0;
        if (lb.var == 0u && dbm_add_const_checked(la.c, lb.c, &sc)) {
            LinTerm rhs = {true, la.var, sc};
            dbm_assume_lin_cmp(m, env->nv, BIN_EQ, out_t, rhs, allow_unreachable);
            return;
        }
        if (la.var == 0u && dbm_add_const_checked(la.c, lb.c, &sc)) {
            LinTerm rhs = {true, lb.var, sc};
            dbm_assume_lin_cmp(m, env->nv, BIN_EQ, out_t, rhs, allow_unreachable);
            return;
        }
        bool a_ge0 = dbm_check_lin_cmp(m, env->nv, BIN_GE, la, zero);
        bool b_ge0 = dbm_check_lin_cmp(m, env->nv, BIN_GE, lb, zero);
        if (a_ge0 && b_ge0) {
            dbm_assume_lin_cmp(m, env->nv, BIN_GE, out_t, la, allow_unreachable);
            dbm_assume_lin_cmp(m, env->nv, BIN_GE, out_t, lb, allow_unreachable);
            int64_t a_ub = dbm_add_sat(dbm_get(m, env->nv, la.var, 0u), la.c);
            int64_t b_ub = dbm_add_sat(dbm_get(m, env->nv, lb.var, 0u), lb.c);
            int64_t s_ub = 0;
            if (a_ub < SC_DBM_INF && b_ub < SC_DBM_INF &&
                dbm_add_const_checked(a_ub, b_ub, &s_ub)) {
                dbm_add_le(m, env->nv, out_dv, 0u, s_ub, allow_unreachable);
            }
            if (la.var != 0u && lb.var != 0u && la.c == 0 && lb.c == 0 &&
                out_dv != la.var && out_dv != lb.var) {
                dbm_sym_bind(m, env, out_dv, 2u, la.var, lb.var);
            }
        }
    } else if (op == 1u) { /* __builtin_sub_overflow(a, b, &out) == false => exact non-overflowing diff */
        int64_t sc = 0;
        if (lb.var == 0u && lb.c > -SC_DBM_MAX_CONST && dbm_add_const_checked(la.c, -lb.c, &sc)) {
            LinTerm rhs = {true, la.var, sc};
            dbm_assume_lin_cmp(m, env->nv, BIN_EQ, out_t, rhs, allow_unreachable);
            return;
        }
        if (env->vars[out_dv].is_unsigned ||
            dbm_check_lin_cmp(m, env->nv, BIN_GE, out_t, zero)) {
            dbm_assume_lin_cmp(m, env->nv, BIN_LE, lb, la, allow_unreachable);
        }
        if (dbm_check_lin_cmp(m, env->nv, BIN_GE, lb, zero)) {
            dbm_assume_lin_cmp(m, env->nv, BIN_LE, out_t, la, allow_unreachable);
        }
        if (la.var != 0u && lb.var != 0u && la.c == 0 && lb.c == 0 &&
            out_dv != la.var && out_dv != lb.var) {
            dbm_sym_bind(m, env, out_dv, 1u, la.var, lb.var);
        }
    } else if (op == 3u) { /* __builtin_mul_overflow(a, b, &out) == false */
        bool a_ge0 = dbm_check_lin_cmp(m, env->nv, BIN_GE, la, zero);
        bool b_ge0 = dbm_check_lin_cmp(m, env->nv, BIN_GE, lb, zero);
        if (a_ge0 && b_ge0) {
            dbm_add_le(m, env->nv, 0u, out_dv, 0, allow_unreachable);
            LinTerm one = {true, 0u, 1};
            if (dbm_check_lin_cmp(m, env->nv, BIN_GE, lb, one)) {
                dbm_assume_lin_cmp(m, env->nv, BIN_GE, out_t, la, allow_unreachable);
            }
            if (dbm_check_lin_cmp(m, env->nv, BIN_GE, la, one)) {
                dbm_assume_lin_cmp(m, env->nv, BIN_GE, out_t, lb, allow_unreachable);
            }
        }
    }
}

/* P2-3: Extract sound [out_lo, out_hi] interval for an integer expression from DBM. */
static bool dbm_get_expr_bounds(const DbmEnv *env, const DbmMatrix *m, const ZeusExpr *e,
                                int64_t *out_lo, int64_t *out_hi) {
    if (env == NULL || m == NULL || !m->reachable || e == NULL) { return false; }
    int64_t rlo = 0, rhi = 0;
    uint32_t lv = 0u, ltv = 0u;
    if (dbm_extract_expr_range(env, m, e, &rlo, &rhi, &lv, &ltv)) {
        *out_lo = rlo;
        *out_hi = rhi;
        return true;
    }
    LinTerm lt = extract_linear(env, m, e);
    if (!lt.valid) { return false; }
    if (lt.var == 0u) {
        *out_lo = lt.c;
        *out_hi = lt.c;
        return true;
    }
    int64_t ub = dbm_get(m, env->nv, lt.var, 0u);
    int64_t neg_lb = dbm_get(m, env->nv, 0u, lt.var);
    if (ub >= SC_DBM_INF || neg_lb >= SC_DBM_INF) { return false; }
    int64_t lb = -neg_lb;
    int64_t lo = 0, hi = 0;
    if (!dbm_add_const_checked(lb, lt.c, &lo) || !dbm_add_const_checked(ub, lt.c, &hi)) {
        return false;
    }
    *out_lo = lo;
    *out_hi = hi;
    return true;
}

static bool dbm_mul_i64_checked(int64_t a, int64_t b, int64_t *out) {
    if (a == 0 || b == 0) { *out = 0; return true; }
    if (a == INT64_MIN || b == INT64_MIN) { return false; }
    uint64_t ua = (a < 0) ? (uint64_t)(-a) : (uint64_t)a;
    uint64_t ub = (b < 0) ? (uint64_t)(-b) : (uint64_t)b;
    uint64_t prod = 0u;
    if (!zeus_mul_u64(ua, ub, &prod) || prod > (uint64_t)SC_DBM_MAX_CONST) {
        return false;
    }
    bool neg = ((a < 0) != (b < 0));
    *out = neg ? -(int64_t)prod : (int64_t)prod;
    return true;
}

/* P2-3: Check whether an integer arithmetic expression is DBM-proved overflow-free.
 * Marks SC_EXPR_OVERFLOW_PROVEN when proved; emits [SC0198] warning under -fsafe-c-overflow=warn. */
static void dbm_check_arith_overflow(const DbmEnv *env, const DbmMatrix *m, const ZeusExpr *e) {
    if (env == NULL || !env->emit_diags || m == NULL || !m->reachable || e == NULL ||
        e->type == NULL || e->type->kind == TY_PTR || e->type->kind == TY_BOOL ||
        !zeus_type_is_integer(e->type) ||
        e->type->kind == TY_INT128 || e->type->kind == TY_UINT128) {
        return;
    }
    bool want_ovf = ((env->sc->flags & (ZEUS_SAFEC_OVERFLOW_TRAP | ZEUS_SAFEC_OVERFLOW_WARN)) != 0u);
    if (!want_ovf) { return; }

    bool proven = false;
    if (e->kind == EXPR_UNARY && e->unary.op == UN_NEG && !e->type->is_unsigned) {
        int64_t lo = 0, hi = 0;
        if (dbm_get_expr_bounds(env, m, e->unary.operand, &lo, &hi)) {
            int64_t nlo = 0, nhi = 0;
            if (hi > INT64_MIN && lo > INT64_MIN) {
                nlo = -hi;
                nhi = -lo;
                if (dbm_const_fits_type(nlo, e->type) && dbm_const_fits_type(nhi, e->type)) {
                    proven = true;
                }
            }
        }
    } else if (e->kind == EXPR_BINARY &&
               (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB || e->binary.op == BIN_MUL)) {
        int64_t llo = 0, lhi = 0, rlo = 0, rhi = 0;
        if (dbm_get_expr_bounds(env, m, e->binary.lhs, &llo, &lhi) &&
            dbm_get_expr_bounds(env, m, e->binary.rhs, &rlo, &rhi)) {
            if (e->binary.op == BIN_ADD) {
                int64_t slo = 0, shi = 0;
                if (dbm_add_const_checked(llo, rlo, &slo) &&
                    dbm_add_const_checked(lhi, rhi, &shi) &&
                    dbm_const_fits_type(slo, e->type) &&
                    dbm_const_fits_type(shi, e->type)) {
                    proven = true;
                }
            } else if (e->binary.op == BIN_SUB) {
                int64_t slo = 0, shi = 0;
                if (rhi > -SC_DBM_MAX_CONST && rlo > -SC_DBM_MAX_CONST &&
                    dbm_add_const_checked(llo, -rhi, &slo) &&
                    dbm_add_const_checked(lhi, -rlo, &shi) &&
                    dbm_const_fits_type(slo, e->type) &&
                    dbm_const_fits_type(shi, e->type)) {
                    proven = true;
                }
            } else if (e->binary.op == BIN_MUL) {
                int64_t p0 = 0, p1 = 0, p2 = 0, p3 = 0;
                if (dbm_mul_i64_checked(llo, rlo, &p0) &&
                    dbm_mul_i64_checked(llo, rhi, &p1) &&
                    dbm_mul_i64_checked(lhi, rlo, &p2) &&
                    dbm_mul_i64_checked(lhi, rhi, &p3)) {
                    int64_t plo = p0, phi = p0;
                    if (p1 < plo) { plo = p1; } if (p1 > phi) { phi = p1; }
                    if (p2 < plo) { plo = p2; } if (p2 > phi) { phi = p2; }
                    if (p3 < plo) { plo = p3; } if (p3 > phi) { phi = p3; }
                    if (dbm_const_fits_type(plo, e->type) && dbm_const_fits_type(phi, e->type)) {
                        proven = true;
                    }
                }
            }
        }
        /* Relational DBM subtraction check (C18 M1):
         * - Unsigned `a - b` is overflow/underflow-free whenever DBM proves `a >= b`.
         * - Signed `a - b` is overflow-free whenever DBM bounds `d_lo <= a - b <= d_hi` fit `e->type`. */
        if (!proven && e->binary.op == BIN_SUB) {
            LinTerm la = extract_linear(env, m, e->binary.lhs);
            LinTerm lb = extract_linear(env, m, e->binary.rhs);
            if (la.valid && lb.valid) {
                if (e->type->is_unsigned) {
                    if (dbm_check_lin_cmp(m, env->nv, BIN_GE, la, lb)) {
                        proven = true;
                    }
                } else {
                    int64_t d_hi = dbm_get(m, env->nv, la.var, lb.var);
                    int64_t d_neg_lo = dbm_get(m, env->nv, lb.var, la.var);
                    int64_t dc = 0, slo = 0, shi = 0;
                    if (d_hi < SC_DBM_INF && d_neg_lo < SC_DBM_INF &&
                        lb.c > -SC_DBM_MAX_CONST &&
                        dbm_add_const_checked(la.c, -lb.c, &dc) &&
                        d_neg_lo > -SC_DBM_MAX_CONST &&
                        dbm_add_const_checked(-d_neg_lo, dc, &slo) &&
                        dbm_add_const_checked(d_hi, dc, &shi) &&
                        dbm_const_fits_type(slo, e->type) &&
                        dbm_const_fits_type(shi, e->type)) {
                        proven = true;
                    }
                }
            }
        }
        /* Also prove `a + b` non-overflowing if a prior __builtin_{add,sub}_overflow proved
         * `a + b <= sum` where `sum` fits `e->type`! */
        if (!proven && e->binary.op == BIN_ADD) {
            LinTerm la = extract_linear(env, m, e->binary.lhs);
            LinTerm lb = extract_linear(env, m, e->binary.rhs);
            if (la.valid && lb.valid && la.c == 0 && lb.c == 0) {
                if (dbm_find_sym_sum(env, m, la.var, lb.var) != 0u) {
                    proven = true;
                } else if (la.var != 0u && lb.var != 0u &&
                           dbm_get(m, env->nv, 0u, la.var) <= 0 &&
                           dbm_get(m, env->nv, 0u, lb.var) <= 0) {
                    for (uint32_t vi = 1u; vi < env->nv; vi++) {
                        if (!dbm_sym_get(m, vi)) { continue; }
                        if (env->vars[vi].sym_op == 1u) {
                            uint32_t va = env->vars[vi].sym_a_dv;
                            uint32_t vb = env->vars[vi].sym_b_dv;
                            const ZeusType *vat = env->vars[va].type;
                            bool va_fits = (vat != NULL && vat->size <= e->type->size &&
                                            (vat->is_unsigned == e->type->is_unsigned ||
                                             (vat->is_unsigned && vat->size < e->type->size)));
                            if (va_fits &&
                                dbm_get(m, env->nv, 0u, vb) <= 0 &&
                                dbm_get(m, env->nv, vb, va) <= 0 &&
                                ((la.var == vb && dbm_get(m, env->nv, lb.var, vi) <= 0) ||
                                 (lb.var == vb && dbm_get(m, env->nv, la.var, vi) <= 0))) {
                                proven = true;
                                break;
                            }
                        } else if (env->vars[vi].sym_op == 2u) {
                            uint32_t va = env->vars[vi].sym_a_dv;
                            uint32_t vb = env->vars[vi].sym_b_dv;
                            const ZeusType *vit = env->vars[vi].type;
                            bool vi_fits = (vit != NULL && vit->size <= e->type->size &&
                                            (vit->is_unsigned == e->type->is_unsigned ||
                                             (vit->is_unsigned && vit->size < e->type->size)));
                            if (vi_fits &&
                                dbm_get(m, env->nv, va, vi) <= 0 &&
                                dbm_get(m, env->nv, vb, vi) <= 0 &&
                                ((la.var == va && dbm_get(m, env->nv, lb.var, vb) <= 0) ||
                                 (la.var == vb && dbm_get(m, env->nv, lb.var, va) <= 0) ||
                                 (lb.var == va && dbm_get(m, env->nv, la.var, vb) <= 0) ||
                                 (lb.var == vb && dbm_get(m, env->nv, la.var, va) <= 0))) {
                                proven = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
    } else {
        return;
    }

    if (proven) {
        ((ZeusExpr *)(uintptr_t)e)->safec_flags |= SC_EXPR_OVERFLOW_PROVEN;
    } else if ((env->sc->flags & ZEUS_SAFEC_OVERFLOW_WARN) != 0u && !env->sc->in_unsafe) {
        zeus_diag_emitf(env->sc->diags, ZEUS_DIAG_WARNING, e->loc,
                        "[SC0198] integer arithmetic may overflow (guard operand bounds or use __builtin_*_overflow)");
    }
}

static void dbm_apply_cond(DbmMatrix *m, const DbmEnv *env, const ZeusExpr *cond,
                           bool is_true, bool allow_unreachable) {
    if (cond == NULL || !m->reachable) { return; }
    while (cond->kind == EXPR_CAST && cond->cast.is_implicit) { cond = cond->cast.operand; }
    if (cond->kind == EXPR_UNARY && cond->unary.op == UN_LOGNOT) {
        dbm_apply_cond(m, env, cond->unary.operand, !is_true, allow_unreachable);
        return;
    }
    /* P2-3: Direct `if (!__builtin_add_overflow(a, b, &out))` / `if (__builtin_add_overflow(...)) return;` */
    if (!is_true && cond->kind == EXPR_CALL && cond->call.arg_count == 3u &&
        cond->call.callee != NULL && cond->call.callee->kind == EXPR_FUNC_REF &&
        cond->call.callee->func_ref != NULL &&
        dbm_is_overflow_builtin(cond->call.callee->func_ref->name.ptr, NULL)) {
        dbm_apply_ovf_no_overflow(m, (DbmEnv *)(uintptr_t)env, cond, allow_unreachable);
        return;
    }
    /* P2-3: Indirect `bool ov = __builtin_add_overflow(a, b, &out); if (ov) return;` */
    if (!is_true && cond->kind == EXPR_VAR && cond->var != NULL && cond->var->static_global == NULL) {
        for (uint32_t bi = 0u; bi < env->ovf_bind_cnt && bi < 32u; bi++) {
            if (((m->ovf_valid_mask >> bi) & 1u) != 0u &&
                env->ovf_binds[bi].ov_var_id == cond->var->id &&
                env->ovf_binds[bi].call_expr != NULL) {
                dbm_apply_ovf_no_overflow(m, (DbmEnv *)(uintptr_t)env,
                                          env->ovf_binds[bi].call_expr, allow_unreachable);
                return;
            }
        }
    }
    if (cond->kind == EXPR_BINARY) {
        if (cond->binary.op == BIN_LOGAND && is_true) {
            if (!expr_has_side_effect(cond->binary.rhs)) {
                dbm_apply_cond(m, env, cond->binary.lhs, true, allow_unreachable);
            }
            dbm_apply_cond(m, env, cond->binary.rhs, true, allow_unreachable);
            return;
        }
        if (cond->binary.op == BIN_LOGOR && !is_true) {
            if (!expr_has_side_effect(cond->binary.rhs)) {
                dbm_apply_cond(m, env, cond->binary.lhs, false, allow_unreachable);
            }
            dbm_apply_cond(m, env, cond->binary.rhs, false, allow_unreachable);
            return;
        }
        if (cond->binary.op >= BIN_EQ && cond->binary.op <= BIN_GE) {
            if (expr_has_side_effect(cond->binary.lhs) || expr_has_side_effect(cond->binary.rhs)) {
                return;
            }
            ZeusBinOp op = is_true ? cond->binary.op : invert_cmp(cond->binary.op);
            LinTerm l = extract_linear(env, m, cond->binary.lhs);
            LinTerm r = extract_linear(env, m, cond->binary.rhs);
            if (l.valid && r.valid) {
                dbm_assume_lin_cmp(m, env->nv, op, l, r, allow_unreachable);
            } else {
                /* ZEUS-023 / ZEUS-043: handle difference-of-variables comparisons such as
                 * `N <= len - off`, `len - off >= N`, AND `i < cap - off` where a local
                 * _Slice ghost length `pl` represents `cap - off` (or `a + b`). */
                LinTerm da = {false, 0u, 0};
                LinTerm db = {false, 0u, 0};
                int64_t bc = 0;
                if (l.valid && l.var == 0u &&
                    extract_var_diff(env, m, cond->binary.rhs, &da, &db) &&
                    dbm_add_const_checked(db.c, l.c, &bc)) {
                    LinTerm lhs_shifted = {true, db.var, bc};
                    dbm_assume_lin_cmp(m, env->nv, op, lhs_shifted, da, allow_unreachable);
                } else if (r.valid && r.var == 0u &&
                           extract_var_diff(env, m, cond->binary.lhs, &da, &db) &&
                           dbm_add_const_checked(db.c, r.c, &bc)) {
                    LinTerm rhs_shifted = {true, db.var, bc};
                    dbm_assume_lin_cmp(m, env->nv, op, da, rhs_shifted, allow_unreachable);
                } else if (l.valid && extract_var_diff(env, m, cond->binary.rhs, &da, &db) &&
                           da.c == 0 && db.c == 0) {
                    for (uint32_t vi = 1u; vi < env->nv; vi++) {
                        if (env->vars[vi].kind == DBMV_PTR_LEN &&
                            env->vars[vi].sym_op == 1u &&
                            dbm_sym_get(m, vi) &&
                            env->vars[vi].sym_a_dv == da.var &&
                            env->vars[vi].sym_b_dv == db.var) {
                            LinTerm plt = {true, vi, 0};
                            dbm_assume_lin_cmp(m, env->nv, op, l, plt, allow_unreachable);
                        }
                    }
                } else if (r.valid && extract_var_diff(env, m, cond->binary.lhs, &da, &db) &&
                           da.c == 0 && db.c == 0) {
                    for (uint32_t vi = 1u; vi < env->nv; vi++) {
                        if (env->vars[vi].kind == DBMV_PTR_LEN &&
                            env->vars[vi].sym_op == 1u &&
                            dbm_sym_get(m, vi) &&
                            env->vars[vi].sym_a_dv == da.var &&
                            env->vars[vi].sym_b_dv == db.var) {
                            LinTerm plt = {true, vi, 0};
                            dbm_assume_lin_cmp(m, env->nv, op, plt, r, allow_unreachable);
                        }
                    }
                }
                /* Also match `i < a + b` against symbolic sum DBMV_PTR_LEN */
                const ZeusExpr *se = !r.valid ? cond->binary.rhs : (!l.valid ? cond->binary.lhs : NULL);
                if (se != NULL) {
                    while (se->kind == EXPR_CAST && se->cast.is_implicit) { se = se->cast.operand; }
                    if (se->kind == EXPR_BINARY && se->binary.op == BIN_ADD) {
                        LinTerm sa = extract_linear(env, m, se->binary.lhs);
                        LinTerm sb = extract_linear(env, m, se->binary.rhs);
                        if (sa.valid && sb.valid && sa.var != 0u && sb.var != 0u &&
                            sa.c == 0 && sb.c == 0) {
                            for (uint32_t vi = 1u; vi < env->nv; vi++) {
                                if (env->vars[vi].kind == DBMV_PTR_LEN &&
                                    env->vars[vi].sym_op == 2u &&
                                    dbm_sym_get(m, vi) &&
                                    ((env->vars[vi].sym_a_dv == sa.var && env->vars[vi].sym_b_dv == sb.var) ||
                                     (env->vars[vi].sym_a_dv == sb.var && env->vars[vi].sym_b_dv == sa.var))) {
                                    LinTerm plt = {true, vi, 0};
                                    if (!r.valid && l.valid) {
                                        dbm_assume_lin_cmp(m, env->nv, op, l, plt, allow_unreachable);
                                    } else if (!l.valid && r.valid) {
                                        dbm_assume_lin_cmp(m, env->nv, op, plt, r, allow_unreachable);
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

static bool dbm_verify_pre_expr(const DbmMatrix *m, const DbmEnv *env, const ZeusExpr *pre,
                                const ZeusExpr *const *args, uint32_t arg_count) {
    if (pre == NULL) { return true; }
    while (pre->kind == EXPR_CAST && pre->cast.is_implicit) { pre = pre->cast.operand; }
    if (pre->kind == EXPR_BINARY && pre->binary.op == BIN_LOGAND) {
        return dbm_verify_pre_expr(m, env, pre->binary.lhs, args, arg_count) &&
               dbm_verify_pre_expr(m, env, pre->binary.rhs, args, arg_count);
    }
    if (pre->kind == EXPR_BINARY && pre->binary.op >= BIN_EQ && pre->binary.op <= BIN_GE) {
        LinTerm l = extract_linear_subst(env, m, pre->binary.lhs, args, arg_count);
        LinTerm r = extract_linear_subst(env, m, pre->binary.rhs, args, arg_count);
        return dbm_check_lin_cmp(m, env->nv, pre->binary.op, l, r);
    }
    return false;
}

static bool dbm_verify_post_expr(const DbmMatrix *m, const DbmEnv *env, const ZeusExpr *post,
                                 LinTerm ret_term, const ZeusFunc *fn) {
    if (post == NULL) { return true; }
    while (post->kind == EXPR_CAST && post->cast.is_implicit) { post = post->cast.operand; }
    if (post->kind == EXPR_UNARY && post->unary.op == UN_LOGNOT) {
        const ZeusExpr *inner = post->unary.operand;
        while (inner != NULL && inner->kind == EXPR_CAST && inner->cast.is_implicit) {
            inner = inner->cast.operand;
        }
        if (inner != NULL && inner->kind == EXPR_BINARY &&
            inner->binary.op >= BIN_EQ && inner->binary.op <= BIN_GE) {
            LinTerm l = extract_linear_subst_ex(env, m, inner->binary.lhs, NULL, 0u, ret_term, fn);
            LinTerm r = extract_linear_subst_ex(env, m, inner->binary.rhs, NULL, 0u, ret_term, fn);
            return dbm_check_lin_cmp(m, env->nv, invert_cmp(inner->binary.op), l, r);
        }
        return false;
    }
    if (post->kind == EXPR_BINARY && post->binary.op == BIN_LOGAND) {
        return dbm_verify_post_expr(m, env, post->binary.lhs, ret_term, fn) &&
               dbm_verify_post_expr(m, env, post->binary.rhs, ret_term, fn);
    }
    if (post->kind == EXPR_BINARY && post->binary.op == BIN_LOGOR) {
        return dbm_verify_post_expr(m, env, post->binary.lhs, ret_term, fn) ||
               dbm_verify_post_expr(m, env, post->binary.rhs, ret_term, fn);
    }
    if (post->kind == EXPR_BINARY && post->binary.op >= BIN_EQ && post->binary.op <= BIN_GE) {
        LinTerm l = extract_linear_subst_ex(env, m, post->binary.lhs, NULL, 0u, ret_term, fn);
        LinTerm r = extract_linear_subst_ex(env, m, post->binary.rhs, NULL, 0u, ret_term, fn);
        return dbm_check_lin_cmp(m, env->nv, post->binary.op, l, r);
    }
    return false;
}

static void dbm_apply_post_expr(DbmMatrix *m, const DbmEnv *env, const ZeusExpr *post,
                                const ZeusExpr *const *args, uint32_t arg_count,
                                LinTerm ret_term, const ZeusFunc *callee_fn) {
    if (post == NULL || m == NULL || !m->reachable) { return; }
    while (post->kind == EXPR_CAST && post->cast.is_implicit) { post = post->cast.operand; }
    if (post->kind == EXPR_UNARY && post->unary.op == UN_LOGNOT) {
        const ZeusExpr *inner = post->unary.operand;
        while (inner != NULL && inner->kind == EXPR_CAST && inner->cast.is_implicit) {
            inner = inner->cast.operand;
        }
        if (inner != NULL && inner->kind == EXPR_BINARY &&
            inner->binary.op >= BIN_EQ && inner->binary.op <= BIN_GE) {
            LinTerm l = extract_linear_subst_ex(env, m, inner->binary.lhs, args, arg_count,
                                                ret_term, callee_fn);
            LinTerm r = extract_linear_subst_ex(env, m, inner->binary.rhs, args, arg_count,
                                                ret_term, callee_fn);
            dbm_assume_lin_cmp(m, env->nv, invert_cmp(inner->binary.op), l, r, false);
        }
        return;
    }
    if (post->kind == EXPR_BINARY && post->binary.op == BIN_LOGAND) {
        dbm_apply_post_expr(m, env, post->binary.lhs, args, arg_count, ret_term, callee_fn);
        dbm_apply_post_expr(m, env, post->binary.rhs, args, arg_count, ret_term, callee_fn);
        return;
    }
    if (post->kind == EXPR_BINARY && post->binary.op >= BIN_EQ && post->binary.op <= BIN_GE) {
        LinTerm l = extract_linear_subst_ex(env, m, post->binary.lhs, args, arg_count,
                                            ret_term, callee_fn);
        LinTerm r = extract_linear_subst_ex(env, m, post->binary.rhs, args, arg_count,
                                            ret_term, callee_fn);
        dbm_assume_lin_cmp(m, env->nv, post->binary.op, l, r, false);
    }
}

static void dbm_seed_call_post(DbmMatrix *m, const DbmEnv *env, const ZeusExpr *rhs,
                               uint32_t dst_dv) {
    if (m == NULL || !m->reachable || rhs == NULL) { return; }
    while (rhs != NULL && rhs->kind == EXPR_CAST && rhs->cast.is_implicit) {
        rhs = rhs->cast.operand;
    }
    if (rhs == NULL || rhs->kind != EXPR_CALL || rhs->call.callee == NULL) { return; }
    const ZeusExpr *ce = rhs->call.callee;
    while (ce != NULL && ce->kind == EXPR_CAST && ce->cast.is_implicit) {
        ce = ce->cast.operand;
    }
    const ZeusFunc *cf = (ce != NULL && ce->kind == EXPR_FUNC_REF) ? ce->func_ref : NULL;
    if (cf == NULL || cf->safec == NULL || cf->safec->post_conds == NULL) { return; }
    LinTerm ret_term = (dst_dv != 0u) ? (LinTerm){true, dst_dv, 0} : (LinTerm){false, 0u, 0};
    for (const ZeusSafeCExprItem *it = cf->safec->post_conds; it != NULL; it = it->next) {
        if (it->expr != NULL) {
            dbm_apply_post_expr(m, env, it->expr, (const ZeusExpr *const *)rhs->call.args,
                                rhs->call.arg_count, ret_term, cf);
        }
    }
}

/* ---------- Buffer Length Extraction & Dereference Proving ---------- */

typedef struct PtrBoundsInfo {
    bool valid;
    bool is_single;
    LinTerm offset; /* current element offset from base */
    LinTerm len;    /* total element count of buffer */
} PtrBoundsInfo;

static bool bounds_meta_elem_count(const DbmEnv *env, const DbmMatrix *m,
                                   const ZeusType *ptr_ty, const ZeusSafeCTypeMeta *pm,
                                   const ZeusExpr *member_base, LinTerm *out_len) {
    if (pm == NULL || out_len == NULL) { return false; }
    bool is_counted = (pm->bounds_kind == SC_BND_COUNTED_BY ||
                       pm->bounds_kind == SC_BND_COUNTED_BY_OR_NULL);
    bool is_sized = (pm->bounds_kind == SC_BND_SIZED_BY ||
                     pm->bounds_kind == SC_BND_SIZED_BY_OR_NULL);
    if (!is_counted && !is_sized) { return false; }

    uint64_t elem_sz = (ptr_ty != NULL && ptr_ty->base != NULL && ptr_ty->base->size > 0u)
                           ? ptr_ty->base->size : 1u;

    if (pm->bounds_ref_param >= 0 && env->cfg != NULL && env->cfg->func != NULL &&
        (uint32_t)pm->bounds_ref_param < env->cfg->func->param_count &&
        (is_counted || elem_sz == 1u)) {
        const ZeusVar *cv = env->cfg->func->params[(uint32_t)pm->bounds_ref_param];
        if (cv != NULL) {
            uint32_t dv = dbm_lookup_local(env, cv->id);
            if (dv != 0u) {
                *out_len = (LinTerm){true, dv, 0};
                return true;
            }
        }
    }
    if (pm->bounds_ref_field != NULL && member_base != NULL && (is_counted || elem_sz == 1u)) {
        const ZeusExpr *sb = member_base;
        while (sb != NULL && sb->kind == EXPR_CAST && sb->cast.is_implicit) { sb = sb->cast.operand; }
        if (sb != NULL && sb->kind == EXPR_VAR && sb->var != NULL) {
            uint32_t dv = dbm_lookup_member(env, sb->var->id, pm->bounds_ref_field);
            if (dv != 0u) {
                *out_len = (LinTerm){true, dv, 0};
                return true;
            }
        }
    }
    if (pm->bounds_expr != NULL) {
        int64_t cv = 0;
        if (dbm_eval_const_int(pm->bounds_expr, 0u, &cv) && cv >= 0) {
            if (is_counted) {
                *out_len = (LinTerm){true, 0u, cv};
                return true;
            }
            *out_len = (LinTerm){true, 0u, (int64_t)((uint64_t)cv / elem_sz)};
            return true;
        }
        if (is_counted || elem_sz == 1u) {
            LinTerm lt = extract_linear(env, m, pm->bounds_expr);
            if (lt.valid) {
                *out_len = lt;
                return true;
            }
        }
    }
    return false;
}

static bool is_null_zero_lit_bounds(const ZeusExpr *e) {
    if (e == NULL) { return false; }
    if (e->kind == EXPR_INT_LIT && e->int_val == 0u) { return true; }
    if (e->kind == EXPR_CAST && e->cast.operand != NULL) {
        return is_null_zero_lit_bounds(e->cast.operand);
    }
    return false;
}

static PtrBoundsInfo get_ptr_bounds_info(const DbmEnv *env, const DbmMatrix *m,
                                         const ZeusExpr *e) {
    PtrBoundsInfo info;
    memset(&info, 0, sizeof(info));
    if (e == NULL) { return info; }

    /* Array decay / &local: UN_ADDR(op) */
    if (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR && e->unary.operand != NULL) {
        const ZeusExpr *op = e->unary.operand;
        if (!e->unary.is_decay && op->kind == EXPR_UNARY && op->unary.op == UN_DEREF) {
            return get_ptr_bounds_info(env, m, op->unary.operand);
        }
        if (op->type != NULL &&
            ((op->type->kind == TY_ARRAY && !op->type->is_incomplete) ||
             (op->type->kind == TY_VECTOR && e->unary.is_decay))) {
            if (op->type->array_len > (uint64_t)SC_DBM_MAX_CONST) { return info; }
            info.valid = true;
            info.offset = (LinTerm){true, 0u, 0};
            info.len = (LinTerm){true, 0u, (int64_t)op->type->array_len};
            return info;
        }
        if (op->kind == EXPR_MEMBER && op->type != NULL && op->type->kind == TY_ARRAY &&
            op->type->is_incomplete && op->member.field != NULL &&
            op->member.field->type->safec != NULL &&
            op->member.field->type->safec->bounds_ref_field != NULL) {
            const ZeusExpr *sb = op->member.base;
            while (sb != NULL && sb->kind == EXPR_CAST && sb->cast.is_implicit) { sb = sb->cast.operand; }
            if (sb != NULL && sb->kind == EXPR_VAR && sb->var != NULL) {
                uint32_t dv = dbm_lookup_member(env, sb->var->id,
                                                op->member.field->type->safec->bounds_ref_field);
                if (dv != 0u) {
                    info.valid = true;
                    info.offset = (LinTerm){true, 0u, 0};
                    info.len = (LinTerm){true, dv, 0};
                }
            }
            return info;
        }
        /* &scalar -> length 1 */
        info.valid = true;
        info.offset = (LinTerm){true, 0u, 0};
        info.len = (LinTerm){true, 0u, 1};
        return info;
    }

    /* String literal */
    if (e->kind == EXPR_STR_LIT) {
        info.valid = true;
        info.offset = (LinTerm){true, 0u, 0};
        info.len = (LinTerm){true, 0u, (int64_t)(e->str_val.len + 1u)};
        return info;
    }

    /* Local or parameter pointer variable */
    if (e->kind == EXPR_VAR && e->var != NULL && e->var->static_global == NULL) {
        const ZeusVar *v = e->var;
        uint32_t off_v = dbm_lookup_ptr_ghost(env, v->id, DBMV_PTR_OFF);
        uint32_t len_v = dbm_lookup_ptr_ghost(env, v->id, DBMV_PTR_LEN);
        if (off_v != 0u && len_v != 0u) {
            info.valid = true;
            info.offset = (LinTerm){true, off_v, 0};
            info.len = (LinTerm){true, len_v, 0};
            return info;
        }
        if (v->type != NULL && v->type->kind == TY_PTR) {
            const ZeusSafeCTypeMeta *pm = v->type->safec;
            if (v->is_param && env->cfg != NULL && env->cfg->func != NULL &&
                env->cfg->func->type != NULL && v->param_idx < env->cfg->func->type->param_count &&
                env->cfg->func->type->param_types[v->param_idx] != NULL) {
                const ZeusSafeCTypeMeta *fpm = env->cfg->func->type->param_types[v->param_idx]->safec;
                if (pm == NULL || (pm->bounds_expr == NULL && pm->bounds_ref_param < 0 && fpm != NULL)) {
                    pm = fpm;
                }
            }
            LinTerm blen = {false, 0u, 0};
            if (bounds_meta_elem_count(env, m, v->type, pm, NULL, &blen)) {
                info.valid = true;
                info.offset = (LinTerm){true, 0u, 0};
                info.len = blen;
                return info;
            }
            if (((pm != NULL && pm->bounds_kind == SC_BND_SINGLE) ||
                 (v->is_param && (pm == NULL || pm->bounds_kind == SC_BND_DEFAULT))) &&
                !sc_type_is_null_terminated(v->type)) {
                info.valid = true;
                info.is_single = true;
                info.offset = (LinTerm){true, 0u, 0};
                info.len = (LinTerm){true, 0u, 1};
                return info;
            }
        }
        return info;
    }

    /* Struct member pointer: s->data with __counted_by/__sized_by or default __single */
    if (e->kind == EXPR_MEMBER && e->member.field != NULL && e->type != NULL &&
        e->type->kind == TY_PTR) {
        const ZeusSafeCTypeMeta *fm = e->type->safec;
        if (fm == NULL && e->member.field->type != NULL) {
            fm = e->member.field->type->safec;
        }
        LinTerm blen = {false, 0u, 0};
        if (bounds_meta_elem_count(env, m, e->type, fm, e->member.base, &blen)) {
            info.valid = true;
            info.offset = (LinTerm){true, 0u, 0};
            info.len = blen;
            return info;
        }
        if ((fm == NULL || fm->bounds_kind == SC_BND_DEFAULT ||
             fm->bounds_kind == SC_BND_SINGLE) &&
            !sc_type_is_null_terminated(e->type)) {
            info.valid = true;
            info.is_single = true;
            info.offset = (LinTerm){true, 0u, 0};
            info.len = (LinTerm){true, 0u, 1};
            return info;
        }
        return info;
    }

    /* Pointer arithmetic: p + idx or p - idx (note: parser scales byte offset by elem_size!) */
    if (e->kind == EXPR_BINARY && (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB) &&
        e->type != NULL && e->type->kind == TY_PTR) {
        const ZeusExpr *pe = (e->binary.lhs->type != NULL && e->binary.lhs->type->kind == TY_PTR)
                                ? e->binary.lhs : e->binary.rhs;
        const ZeusExpr *ie = (pe == e->binary.lhs) ? e->binary.rhs : e->binary.lhs;
        PtrBoundsInfo base_i = get_ptr_bounds_info(env, m, pe);
        if (!base_i.valid) { return info; }

        /* Unscale parser's `idx * sizeof(T)` back to element index! */
        uint64_t esz = (e->type->base != NULL && e->type->base->size > 0u) ? e->type->base->size : 1u;
        const ZeusExpr *unscaled = ie;
        if (unscaled == NULL) { return info; }
        bool was_unscaled = (esz == 1u);
        if (esz > 1u && ie->kind == EXPR_BINARY && ie->binary.op == BIN_MUL) {
            if (ie->binary.rhs != NULL && ie->binary.rhs->kind == EXPR_INT_LIT && ie->binary.rhs->int_val == esz) {
                unscaled = ie->binary.lhs;
                was_unscaled = true;
            } else if (ie->binary.lhs != NULL && ie->binary.lhs->kind == EXPR_INT_LIT && ie->binary.lhs->int_val == esz) {
                unscaled = ie->binary.rhs;
                was_unscaled = true;
            }
        }
        if (unscaled == NULL) { return info; }
        LinTerm idx_t = {false, 0u, 0};
        if (was_unscaled) {
            /* Strip ONLY the outer synthetic implicit size_t -> ptrdiff_t cast inserted by
             * parser's make_ptr_add() for pointer indexing/arithmetic (p[i] / p + i).
             * Explicit signed casts like (int)u in branch guards remain rejected by extract_linear(). */
            uint64_t ptr_sz = (env->sc != NULL && env->sc->target != NULL &&
                               env->sc->target->ptr_size > 0u)
                                  ? (uint64_t)env->sc->target->ptr_size
                                  : 8u;
            const ZeusExpr *idx_expr = unscaled;
            if (idx_expr->kind == EXPR_CAST && idx_expr->cast.is_implicit &&
                idx_expr->cast.operand != NULL &&
                idx_expr->type != NULL && idx_expr->cast.operand->type != NULL &&
                zeus_type_is_integer(idx_expr->type) &&
                zeus_type_is_integer(idx_expr->cast.operand->type) &&
                !idx_expr->type->is_unsigned &&
                idx_expr->cast.operand->type->is_unsigned &&
                idx_expr->type->size == ptr_sz &&
                idx_expr->cast.operand->type->size == ptr_sz) {
                idx_expr = idx_expr->cast.operand;
            }
            idx_t = extract_linear(env, m, idx_expr);
        } else if (unscaled->kind == EXPR_INT_LIT && esz > 0u &&
                   (unscaled->int_val % esz) == 0u) {
            uint64_t q = unscaled->int_val / esz;
            if (q <= (uint64_t)SC_DBM_MAX_CONST) {
                idx_t.valid = true;
                idx_t.var = 0u;
                idx_t.c = (int64_t)q;
            }
        }
        if (!idx_t.valid) { return info; }
        /* If base_i.offset is a local ghost variable known == 0 in DBM (e.g. _Slice),
         * collapse it to constant 0 so `slice[i]` combines cleanly with variable index `i`! */
        if (base_i.offset.var != 0u && m != NULL) {
            LinTerm zero_t = {true, 0u, 0};
            if (dbm_check_lin_cmp(m, env->nv, BIN_EQ, base_i.offset, zero_t)) {
                base_i.offset = zero_t;
            }
        }
        /* Combine base_i.offset + idx_t (only if at most one has a variable) */
        int64_t sum = 0;
        if (e->binary.op == BIN_ADD) {
            if (base_i.offset.var == 0u && dbm_add_const_checked(base_i.offset.c, idx_t.c, &sum)) {
                info.valid = true;
                info.is_single = base_i.is_single;
                info.offset = (LinTerm){true, idx_t.var, sum};
                info.len = base_i.len;
            } else if (idx_t.var == 0u && dbm_add_const_checked(base_i.offset.c, idx_t.c, &sum)) {
                info.valid = true;
                info.is_single = base_i.is_single;
                info.offset = (LinTerm){true, base_i.offset.var, sum};
                info.len = base_i.len;
            }
        } else {
            if (idx_t.var == 0u && dbm_add_const_checked(base_i.offset.c, -idx_t.c, &sum)) {
                info.valid = true;
                info.is_single = base_i.is_single;
                info.offset = (LinTerm){true, base_i.offset.var, sum};
                info.len = base_i.len;
            }
        }
        return info;
    }

    /* _Take(lv) preserves the bounds of lv */
    if (e->kind == EXPR_SAFEC_TAKE && e->safec_take.lval != NULL) {
        return get_ptr_bounds_info(env, m, e->safec_take.lval);
    }

    /* Call returning malloc/calloc byte buffer or __single pointer */
    if (e->kind == EXPR_CALL && e->type != NULL && e->type->kind == TY_PTR) {
        const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                ? e->call.callee->func_ref : NULL;
        if (cf != NULL && cf->name.ptr != NULL) {
            if (strcmp(cf->name.ptr, "malloc") == 0 && e->call.arg_count == 1u) {
                int64_t sz = 0;
                if (dbm_eval_const_int(e->call.args[0], 0u, &sz) &&
                    sz >= 0 && sz <= SC_DBM_MAX_CONST) {
                    info.valid = true;
                    info.offset = (LinTerm){true, 0u, 0};
                    info.len = (LinTerm){true, 0u, sz};
                    return info;
                }
            } else if (strcmp(cf->name.ptr, "calloc") == 0 && e->call.arg_count == 2u) {
                int64_t n = 0;
                int64_t sz = 0;
                uint64_t tot = 0u;
                if (dbm_eval_const_int(e->call.args[0], 0u, &n) &&
                    dbm_eval_const_int(e->call.args[1], 0u, &sz) &&
                    n >= 0 && sz >= 0 &&
                    zeus_mul_u64((uint64_t)n, (uint64_t)sz, &tot) &&
                    tot <= (uint64_t)SC_DBM_MAX_CONST) {
                    info.valid = true;
                    info.offset = (LinTerm){true, 0u, 0};
                    info.len = (LinTerm){true, 0u, (int64_t)tot};
                    return info;
                }
            }
        }
        const ZeusSafeCTypeMeta *rm = e->type->safec;
        if (e->type->base != NULL && e->type->base->kind != TY_VOID &&
            (rm == NULL || rm->bounds_kind == SC_BND_DEFAULT ||
             rm->bounds_kind == SC_BND_SINGLE) &&
            !sc_type_is_null_terminated(e->type)) {
            info.valid = true;
            info.is_single = true;
            info.offset = (LinTerm){true, 0u, 0};
            info.len = (LinTerm){true, 0u, 1};
            return info;
        }
        return info;
    }

    /* Pointer cast: rescale element offset and length when element sizes differ */
    if (e->kind == EXPR_CAST && e->cast.operand != NULL &&
        e->type != NULL && e->type->kind == TY_PTR &&
        e->cast.operand->type != NULL && e->cast.operand->type->kind == TY_PTR) {
        const ZeusType *sb = e->cast.operand->type->base;
        const ZeusType *db = e->type->base;
        uint64_t s_sz = (sb != NULL && sb->kind == TY_VOID) ? 1u
                        : (sb != NULL ? sb->size : 0u);
        uint64_t d_sz = (db != NULL && db->kind == TY_VOID) ? 1u
                        : (db != NULL ? db->size : 0u);
        if (s_sz == 0u || d_sz == 0u) {
            return info;
        }
        PtrBoundsInfo bi = get_ptr_bounds_info(env, m, e->cast.operand);
        if (!bi.valid) { return info; }
        if (s_sz == d_sz) {
            return bi;
        }
        if (bi.offset.var == 0u && bi.len.var == 0u &&
            bi.offset.c >= 0 && bi.len.c >= 0) {
            uint64_t byte_off = 0u;
            uint64_t byte_len = 0u;
            if (zeus_mul_u64((uint64_t)bi.offset.c, s_sz, &byte_off) &&
                zeus_mul_u64((uint64_t)bi.len.c, s_sz, &byte_len) &&
                (byte_off % d_sz) == 0u) {
                uint64_t new_off = byte_off / d_sz;
                uint64_t new_len = byte_len / d_sz;
                if (new_off <= (uint64_t)SC_DBM_MAX_CONST &&
                    new_len <= (uint64_t)SC_DBM_MAX_CONST) {
                    info.valid = true;
                    info.is_single = false;
                    info.offset = (LinTerm){true, 0u, (int64_t)new_off};
                    info.len = (LinTerm){true, 0u, (int64_t)new_len};
                }
            }
        }
        return info;
    }

    return info;
}

static bool dbm_prove_deref(const DbmMatrix *m, const DbmEnv *env, const ZeusExpr *ptr_expr) {
    PtrBoundsInfo bi = get_ptr_bounds_info(env, m, ptr_expr);
    LinTerm zero = {true, 0u, 0};
    if (bi.valid) {
        bool ge0 = dbm_check_lin_cmp(m, env->nv, BIN_GE, bi.offset, zero);
        bool lt_len = dbm_check_lin_cmp(m, env->nv, BIN_LT, bi.offset, bi.len);
        return ge0 && lt_len;
    }
    /* ZEUS-043: Inline non-linear index expressions like `arr[x & K]`, `arr[x >> k]`, `arr[x % K]` */
    if (ptr_expr != NULL && ptr_expr->kind == EXPR_BINARY && ptr_expr->binary.op == BIN_ADD &&
        ptr_expr->type != NULL && ptr_expr->type->kind == TY_PTR) {
        const ZeusExpr *pe = (ptr_expr->binary.lhs->type != NULL &&
                              ptr_expr->binary.lhs->type->kind == TY_PTR)
                                 ? ptr_expr->binary.lhs : ptr_expr->binary.rhs;
        const ZeusExpr *ie = (pe == ptr_expr->binary.lhs)
                                 ? ptr_expr->binary.rhs : ptr_expr->binary.lhs;
        PtrBoundsInfo base_i = get_ptr_bounds_info(env, m, pe);
        if (!base_i.valid || ie == NULL) { return false; }
        uint64_t esz = (ptr_expr->type->base != NULL && ptr_expr->type->base->size > 0u)
                           ? ptr_expr->type->base->size : 1u;
        const ZeusExpr *unscaled = ie;
        bool was_unscaled = (esz == 1u);
        if (esz > 1u && ie->kind == EXPR_BINARY && ie->binary.op == BIN_MUL) {
            if (ie->binary.rhs != NULL && ie->binary.rhs->kind == EXPR_INT_LIT &&
                ie->binary.rhs->int_val == esz) {
                unscaled = ie->binary.lhs;
                was_unscaled = true;
            } else if (ie->binary.lhs != NULL && ie->binary.lhs->kind == EXPR_INT_LIT &&
                       ie->binary.lhs->int_val == esz) {
                unscaled = ie->binary.rhs;
                was_unscaled = true;
            }
        }
        if (!was_unscaled || unscaled == NULL) { return false; }
        while (unscaled->kind == EXPR_CAST && unscaled->cast.is_implicit &&
               unscaled->cast.operand != NULL) {
            unscaled = unscaled->cast.operand;
        }
        /* Direct call index `arr[clamp_index(i, 4)]` proven via callee _Post() */
        if (unscaled->kind == EXPR_CALL && unscaled->call.callee != NULL &&
            base_i.offset.var == 0u && env->nv < SC_DBM_MAX_VARS) {
            const ZeusExpr *ce = unscaled->call.callee;
            while (ce != NULL && ce->kind == EXPR_CAST && ce->cast.is_implicit) {
                ce = ce->cast.operand;
            }
            const ZeusFunc *cf = (ce != NULL && ce->kind == EXPR_FUNC_REF) ? ce->func_ref : NULL;
            if (cf != NULL && cf->safec != NULL && cf->safec->post_conds != NULL &&
                cf->type != NULL && cf->type->ret != NULL && zeus_type_is_integer(cf->type->ret)) {
                DbmEnv tmp_env = *env;
                uint32_t scratch_dv = dbm_find_or_add(&tmp_env, DBMV_RET, UINT32_MAX - 1u, NULL,
                                                      cf->type->ret, cf->type->ret->is_unsigned);
                if (scratch_dv != 0u && scratch_dv < tmp_env.nv) {
                    uint32_t onv = env->nv;
                    uint32_t nnv = tmp_env.nv;
                    DbmMatrix tmp_m = {true,
                                       ZEUS_ARENA_NEW_ARRAY(env->sc->arena, int64_t, nnv * nnv),
                                       {m->sym_valid[0], m->sym_valid[1]},
                                       m->ovf_valid_mask};
                    dbm_init_top(&tmp_m, nnv);
                    for (uint32_t ri = 0u; ri < onv; ri++) {
                        memcpy(&tmp_m.d[ri * nnv], &m->d[ri * onv], onv * sizeof(int64_t));
                    }
                    dbm_seed_var_bounds(&tmp_m, &tmp_env, scratch_dv);
                    dbm_seed_call_post(&tmp_m, &tmp_env, unscaled, scratch_dv);
                    LinTerm call_off = {true, scratch_dv, base_i.offset.c};
                    if (dbm_check_lin_cmp(&tmp_m, nnv, BIN_GE, call_off, zero) &&
                        dbm_check_lin_cmp(&tmp_m, nnv, BIN_LT, call_off, base_i.len)) {
                        return true;
                    }
                }
            }
        }
        /* P2-3 / C18 M1: `buf[off + i]` or `(buf + off)[i]` where:
         *  - `__builtin_add_overflow(off, n, &end)` proved `off + n == end <= len` and `0 <= i < n`, OR
         *  - `__builtin_sub_overflow(hi, lo, &span)` proved `lo + span == hi <= len` and `0 <= i < span`! */
        if (unscaled->kind == EXPR_BINARY && unscaled->binary.op == BIN_ADD) {
            LinTerm sa = extract_linear(env, m, unscaled->binary.lhs);
            LinTerm sb = extract_linear(env, m, unscaled->binary.rhs);
            if (sa.valid && sb.valid && sa.var != 0u && sb.var != 0u &&
                sa.c == 0 && sb.c == 0 && base_i.offset.var == 0u && base_i.offset.c == 0 &&
                dbm_check_lin_cmp(m, env->nv, BIN_GE, sa, zero) &&
                dbm_check_lin_cmp(m, env->nv, BIN_GE, sb, zero)) {
                for (uint32_t vi = 1u; vi < env->nv; vi++) {
                    if (!dbm_sym_get(m, vi)) { continue; }
                    if (env->vars[vi].sym_op == 2u) {
                        uint32_t va = env->vars[vi].sym_a_dv;
                        uint32_t vb = env->vars[vi].sym_b_dv;
                        if (dbm_get(m, env->nv, va, vi) > 0 || dbm_get(m, env->nv, vb, vi) > 0) {
                            continue;
                        }
                        LinTerm sum_t = {true, vi, 0};
                        if (!dbm_check_lin_cmp(m, env->nv, BIN_LE, sum_t, base_i.len)) { continue; }
                        if ((sa.var == va && dbm_get(m, env->nv, sb.var, vb) <= -1) ||
                            (sa.var == vb && dbm_get(m, env->nv, sb.var, va) <= -1) ||
                            (sb.var == va && dbm_get(m, env->nv, sa.var, vb) <= -1) ||
                            (sb.var == vb && dbm_get(m, env->nv, sa.var, va) <= -1)) {
                            return true;
                        }
                    } else if (env->vars[vi].sym_op == 1u) {
                        uint32_t va = env->vars[vi].sym_a_dv;
                        uint32_t vb = env->vars[vi].sym_b_dv;
                        if (dbm_get(m, env->nv, 0u, vb) > 0 || dbm_get(m, env->nv, vb, va) > 0) {
                            continue;
                        }
                        LinTerm hi_t = {true, va, 0};
                        if (!dbm_check_lin_cmp(m, env->nv, BIN_LE, hi_t, base_i.len)) { continue; }
                        if ((sa.var == vb && dbm_get(m, env->nv, sb.var, vi) <= -1) ||
                            (sb.var == vb && dbm_get(m, env->nv, sa.var, vi) <= -1)) {
                            return true;
                        }
                    }
                }
            }
        }
        if (base_i.offset.var != 0u && base_i.offset.c == 0) {
            LinTerm idx_t = extract_linear(env, m, unscaled);
            if (idx_t.valid && idx_t.var != 0u && idx_t.c == 0 &&
                dbm_check_lin_cmp(m, env->nv, BIN_GE, base_i.offset, zero) &&
                dbm_check_lin_cmp(m, env->nv, BIN_GE, idx_t, zero)) {
                for (uint32_t vi = 1u; vi < env->nv; vi++) {
                    if (!dbm_sym_get(m, vi)) { continue; }
                    if (env->vars[vi].sym_op == 2u) {
                        uint32_t va = env->vars[vi].sym_a_dv;
                        uint32_t vb = env->vars[vi].sym_b_dv;
                        if (dbm_get(m, env->nv, va, vi) > 0 || dbm_get(m, env->nv, vb, vi) > 0) {
                            continue;
                        }
                        LinTerm sum_t = {true, vi, 0};
                        if (!dbm_check_lin_cmp(m, env->nv, BIN_LE, sum_t, base_i.len)) { continue; }
                        if ((base_i.offset.var == va && dbm_get(m, env->nv, idx_t.var, vb) <= -1) ||
                            (base_i.offset.var == vb && dbm_get(m, env->nv, idx_t.var, va) <= -1)) {
                            return true;
                        }
                    } else if (env->vars[vi].sym_op == 1u) {
                        uint32_t va = env->vars[vi].sym_a_dv;
                        uint32_t vb = env->vars[vi].sym_b_dv;
                        if (dbm_get(m, env->nv, 0u, vb) > 0 || dbm_get(m, env->nv, vb, va) > 0) {
                            continue;
                        }
                        LinTerm hi_t = {true, va, 0};
                        if (!dbm_check_lin_cmp(m, env->nv, BIN_LE, hi_t, base_i.len)) { continue; }
                        if ((base_i.offset.var == vb && dbm_get(m, env->nv, idx_t.var, vi) <= -1) ||
                            (idx_t.var == vb && dbm_get(m, env->nv, base_i.offset.var, vi) <= -1)) {
                            return true;
                        }
                    }
                }
            }
        }
        int64_t lo = 0, hi = 0;
        uint32_t le_var = 0u, lt_var = 0u;
        if (dbm_extract_expr_range(env, m, unscaled, &lo, &hi, &le_var, &lt_var)) {
            int64_t off_lo = 0, off_hi = 0;
            if (base_i.offset.var == 0u &&
                dbm_add_const_checked(base_i.offset.c, lo, &off_lo) &&
                dbm_add_const_checked(base_i.offset.c, hi, &off_hi)) {
                if (off_lo >= 0) {
                    LinTerm hi_t = {true, 0u, off_hi};
                    if (dbm_check_lin_cmp(m, env->nv, BIN_LT, hi_t, base_i.len)) {
                        return true;
                    }
                    if (le_var != 0u && base_i.offset.c == 0) {
                        LinTerm lv_t = {true, le_var, 0};
                        if (dbm_check_lin_cmp(m, env->nv, BIN_LT, lv_t, base_i.len)) {
                            return true;
                        }
                    }
                    if (lt_var != 0u && base_i.offset.c == 0) {
                        LinTerm lt_t = {true, lt_var, 0};
                        if (dbm_check_lin_cmp(m, env->nv, BIN_LE, lt_t, base_i.len)) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    return false;
}

/* ---------- Transfer Function & Coupled Count-Group Checks ---------- */

static bool is_coupled_count_field(const ZeusType *st, const ZeusField *fld) {
    if (st == NULL || st->kind != TY_STRUCT || fld == NULL) { return false; }
    for (const ZeusField *f = st->fields; f != NULL; f = f->next) {
        if (f->type != NULL && f->type->safec != NULL &&
            f->type->safec->bounds_ref_field == fld) {
            return true;
        }
    }
    return false;
}

static void dbm_transfer_expr(DbmEnv *env, DbmMatrix *m, const ZeusExpr *e, bool in_coupled_comma);

static void dbm_transfer_init(DbmEnv *env, DbmMatrix *m, const ZeusInit *init) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        dbm_transfer_expr(env, m, init->expr, false);
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            dbm_transfer_init(env, m, it->value);
        }
    }
}

static bool is_coupled_pair_for(const DbmEnv *env, const ZeusExpr *ptr_assign,
                                const ZeusExpr *cnt_assign) {
    if (ptr_assign == NULL || cnt_assign == NULL ||
        ptr_assign->kind != EXPR_ASSIGN || ptr_assign->assign.is_compound ||
        cnt_assign->kind != EXPR_ASSIGN || cnt_assign->assign.is_compound) {
        return false;
    }
    const ZeusExpr *pl = ptr_assign->assign.lhs;
    const ZeusExpr *cl = cnt_assign->assign.lhs;
    if (pl == NULL || cl == NULL || pl->type == NULL || pl->type->kind != TY_PTR ||
        pl->type->safec == NULL) {
        return false;
    }
    /* Case 1: parameter/local pointer `p` coupled to parameter/local count `n` */
    if (pl->kind == EXPR_VAR && pl->var != NULL && cl->kind == EXPR_VAR && cl->var != NULL) {
        int32_t rp = pl->type->safec->bounds_ref_param;
        if (rp >= 0 && env->cfg != NULL && env->cfg->func != NULL &&
            (uint32_t)rp < env->cfg->func->param_count &&
            env->cfg->func->params[(uint32_t)rp] == cl->var) {
            return true;
        }
        const ZeusExpr *be = pl->type->safec->bounds_expr;
        if (be != NULL && be->kind == EXPR_VAR && be->var == cl->var) {
            return true;
        }
        return false;
    }
    /* Case 2: struct member pointer `s->p` coupled to struct member count `s->n` */
    if (pl->kind == EXPR_MEMBER && pl->member.field != NULL &&
        cl->kind == EXPR_MEMBER && cl->member.field != NULL) {
        if (pl->type->safec->bounds_ref_field == cl->member.field) {
            return true;
        }
    }
    return false;
}

static bool is_coupled_set_comma(const DbmEnv *env, const ZeusExpr *lhs, const ZeusExpr *rhs) {
    /* Recognizes _Set(p, n, np, nn) -> (p = np, n = nn) ONLY when p and n are genuinely coupled! */
    return is_coupled_pair_for(env, lhs, rhs) || is_coupled_pair_for(env, rhs, lhs);
}

/* ZEUS-043: Check whether a binary bounds expression `a - b` or `a + b` is DBM-proved
 * non-overflowing / non-underflowing at the declaration point. */
static bool dbm_prove_bounds_binop(const DbmEnv *env, const DbmMatrix *m, const ZeusExpr *be,
                                   uint8_t *out_sym_op, uint32_t *out_a_dv, uint32_t *out_b_dv) {
    if (out_sym_op != NULL) { *out_sym_op = 0u; }
    if (out_a_dv != NULL) { *out_a_dv = 0u; }
    if (out_b_dv != NULL) { *out_b_dv = 0u; }
    if (env == NULL || m == NULL || !m->reachable || be == NULL || be->kind != EXPR_BINARY) {
        return false;
    }
    LinTerm zero = {true, 0u, 0};
    LinTerm la = extract_linear(env, m, be->binary.lhs);
    LinTerm lb = extract_linear(env, m, be->binary.rhs);
    if (!la.valid || !lb.valid) { return false; }

    if (be->binary.op == BIN_SUB) {
        bool ok = false;
        if (be->type != NULL && be->type->is_unsigned) {
            ok = dbm_check_lin_cmp(m, env->nv, BIN_LE, lb, la);
        } else {
            ok = dbm_check_lin_cmp(m, env->nv, BIN_GE, lb, zero) &&
                 dbm_check_lin_cmp(m, env->nv, BIN_LE, lb, la);
        }
        if (ok && la.var != 0u && lb.var != 0u && la.c == 0 && lb.c == 0) {
            if (out_sym_op != NULL) { *out_sym_op = 1u; }
            if (out_a_dv != NULL) { *out_a_dv = la.var; }
            if (out_b_dv != NULL) { *out_b_dv = lb.var; }
        }
        return ok;
    }
    if (be->binary.op == BIN_ADD) {
        if (!dbm_check_lin_cmp(m, env->nv, BIN_GE, la, zero) ||
            !dbm_check_lin_cmp(m, env->nv, BIN_GE, lb, zero)) {
            return false;
        }
        /* P2-3: Proved non-overflowing via prior __builtin_add_overflow(a, b, &out) */
        if (la.var != 0u && lb.var != 0u && la.c == 0 && lb.c == 0 &&
            dbm_find_sym_sum(env, m, la.var, lb.var) != 0u) {
            if (out_sym_op != NULL) { *out_sym_op = 2u; }
            if (out_a_dv != NULL) { *out_a_dv = la.var; }
            if (out_b_dv != NULL) { *out_b_dv = lb.var; }
            return true;
        }
        int64_t a_ub = (la.var == 0u) ? la.c : dbm_add_sat(dbm_get(m, env->nv, la.var, 0u), la.c);
        int64_t b_ub = (lb.var == 0u) ? lb.c : dbm_add_sat(dbm_get(m, env->nv, lb.var, 0u), lb.c);
        if (a_ub >= SC_DBM_INF || b_ub >= SC_DBM_INF) { return false; }
        int64_t sum_ub = 0;
        if (!dbm_add_const_checked(a_ub, b_ub, &sum_ub)) { return false; }
        if (!dbm_const_fits_type(sum_ub, be->type)) { return false; }
        if (la.var != 0u && lb.var != 0u && la.c == 0 && lb.c == 0) {
            if (out_sym_op != NULL) { *out_sym_op = 2u; }
            if (out_a_dv != NULL) { *out_a_dv = la.var; }
            if (out_b_dv != NULL) { *out_b_dv = lb.var; }
        }
        return true;
    }
    return false;
}

static void check_bounds_expr_overflow(ScContext *sc, const DbmEnv *env, const DbmMatrix *m,
                                       const ZeusType *ty, ZeusSourceLoc loc) {
    if (ty == NULL || ty->safec == NULL) { return; }
    uint8_t bk = ty->safec->bounds_kind;
    if (bk != SC_BND_COUNTED_BY && bk != SC_BND_COUNTED_BY_OR_NULL &&
        bk != SC_BND_SIZED_BY && bk != SC_BND_SIZED_BY_OR_NULL) {
        return;
    }
    const ZeusExpr *be = ty->safec->bounds_expr;
    if (be == NULL) { return; }
    while (be->kind == EXPR_CAST && be->cast.is_implicit) { be = be->cast.operand; }
    if (be->kind == EXPR_BINARY) {
        int64_t cv = 0;
        if (dbm_eval_const_int(be, 0u, &cv) && cv >= 0) {
            return;
        }
        if (dbm_prove_bounds_binop(env, m, be, NULL, NULL, NULL)) {
            return;
        }
        (void)sc_error(sc, 35u, loc, false,
                       "compound arithmetic expression inside __counted_by/__sized_by can integer-overflow",
                       "prove bounds before the declaration (e.g. 'if (off <= cap)') or compute the count in a checked variable");
    }
}

/* ZEUS-043: Seed DBM ghost length variable `pl` for local `__counted_by(a - b)` / `a + b` slices. */
static void dbm_seed_compound_slice_len(DbmEnv *env, DbmMatrix *m, uint32_t pl,
                                        const ZeusType *ptr_ty) {
    if (pl == 0u || pl >= env->nv || ptr_ty == NULL || ptr_ty->safec == NULL) { return; }
    const ZeusExpr *be = ptr_ty->safec->bounds_expr;
    if (be == NULL) { return; }
    while (be->kind == EXPR_CAST && be->cast.is_implicit) { be = be->cast.operand; }
    uint8_t sop = 0u;
    uint32_t sa = 0u, sb = 0u;
    if (!dbm_prove_bounds_binop(env, m, be, &sop, &sa, &sb)) {
        dbm_kill(m, env, pl);
        return;
    }
    dbm_kill(m, env, pl);
    if (sop != 0u && sa != 0u && sb != 0u) {
        dbm_sym_bind(m, env, pl, sop, sa, sb);
    }
    dbm_add_le(m, env->nv, 0u, pl, 0, false); /* pl >= 0 */
    if (sop == 1u && sa != 0u && sb != 0u) {
        /* pl = sa - sb; since sb >= 0, pl <= sa */
        if (dbm_get(m, env->nv, 0u, sb) <= 0) {
            dbm_add_le(m, env->nv, pl, sa, 0, false);
        }
        int64_t sb_ub = dbm_get(m, env->nv, sb, 0u);
        int64_t sb_neg_lb = dbm_get(m, env->nv, 0u, sb);
        if (sb_neg_lb < SC_DBM_INF && sb_neg_lb <= 0) {
            int64_t sb_lb = -sb_neg_lb;
            if (sb_lb <= SC_DBM_MAX_CONST) {
                dbm_add_le(m, env->nv, pl, sa, -sb_lb, false); /* pl <= sa - sb_lb */
            }
        }
        if (sb_ub < SC_DBM_INF && sb_ub >= 0 && sb_ub <= SC_DBM_MAX_CONST) {
            dbm_add_le(m, env->nv, sa, pl, sb_ub, false); /* sa - pl <= sb_ub => pl >= sa - sb_ub */
        }
    } else if (sop == 2u && sa != 0u && sb != 0u) {
        /* pl = sa + sb >= sa, pl >= sb */
        dbm_add_le(m, env->nv, sa, pl, 0, false);
        dbm_add_le(m, env->nv, sb, pl, 0, false);
        int64_t a_ub = dbm_get(m, env->nv, sa, 0u);
        int64_t b_ub = dbm_get(m, env->nv, sb, 0u);
        int64_t s_ub = 0;
        if (a_ub < SC_DBM_INF && b_ub < SC_DBM_INF && dbm_add_const_checked(a_ub, b_ub, &s_ub)) {
            dbm_add_le(m, env->nv, pl, 0u, s_ub, false);
        }
    }
}

static void dbm_bind_ptr_var_from_rhs(DbmEnv *env, DbmMatrix *m, const ZeusVar *var,
                                      const ZeusExpr *rhs, bool in_coupled_comma) {
    if (var == NULL) { return; }
    uint32_t po = dbm_lookup_ptr_ghost(env, var->id, DBMV_PTR_OFF);
    uint32_t pl = dbm_lookup_ptr_ghost(env, var->id, DBMV_PTR_LEN);
    if (po == 0u || pl == 0u) { return; }

    const ZeusSafeCTypeMeta *sm = (var->type != NULL && var->type->kind == TY_PTR)
                                      ? var->type->safec : NULL;
    bool has_explicit_bound = (sm != NULL &&
                               (sm->bounds_kind == SC_BND_COUNTED_BY ||
                                sm->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
                                sm->bounds_kind == SC_BND_SIZED_BY ||
                                sm->bounds_kind == SC_BND_SIZED_BY_OR_NULL ||
                                sm->bounds_kind == SC_BND_ENDED_BY));
    if (has_explicit_bound) {
        /* Never inherit wider RHS bounds when a local pointer declares explicit bounds. */
        if (in_coupled_comma || is_null_zero_lit_bounds(rhs)) {
            dbm_kill(m, env, po);
            dbm_kill(m, env, pl);
            return;
        }
        LinTerm decl_len = {false, 0u, 0};
        if (bounds_meta_elem_count(env, m, var->type, sm, NULL, &decl_len)) {
            dbm_assign_lin(m, env, po, (LinTerm){true, 0u, 0});
            dbm_assign_lin(m, env, pl, decl_len);
        } else if (sm->bounds_expr != NULL &&
                   (sm->bounds_kind == SC_BND_COUNTED_BY ||
                    sm->bounds_kind == SC_BND_SIZED_BY)) {
            dbm_assign_lin(m, env, po, (LinTerm){true, 0u, 0});
            dbm_seed_compound_slice_len(env, m, pl, var->type);
        } else {
            dbm_kill(m, env, po);
            dbm_kill(m, env, pl);
        }
        return;
    }

    PtrBoundsInfo bi = get_ptr_bounds_info(env, m, rhs);
    if (bi.valid) {
        dbm_assign_lin(m, env, po, bi.offset);
        dbm_assign_lin(m, env, pl, bi.len);
    } else {
        dbm_kill(m, env, po);
        dbm_kill(m, env, pl);
    }
}

/* ZEUS-043: Prove that `ptr_expr` has at least `len_expr` bytes available (for memcpy/memmove/memset). */
static bool dbm_prove_byte_span(const DbmEnv *env, const DbmMatrix *m,
                                const ZeusExpr *ptr_expr, const ZeusExpr *len_expr) {
    if (ptr_expr == NULL || len_expr == NULL || !m->reachable) { return false; }
    const ZeusExpr *raw_p = ptr_expr;
    while (raw_p->kind == EXPR_CAST && raw_p->cast.operand != NULL &&
           raw_p->type != NULL && raw_p->type->kind == TY_PTR &&
           raw_p->type->base != NULL && raw_p->type->base->kind == TY_VOID) {
        raw_p = raw_p->cast.operand;
    }
    PtrBoundsInfo bi = get_ptr_bounds_info(env, m, raw_p);
    if (!bi.valid) { return false; }
    uint64_t esz = 1u;
    if (raw_p->type != NULL && raw_p->type->kind == TY_PTR &&
        raw_p->type->base != NULL && raw_p->type->base->size > 0u) {
        esz = raw_p->type->base->size;
    }
    LinTerm zero = {true, 0u, 0};
    LinTerm req = {false, 0u, 0};
    int64_t cbytes = 0;
    if (dbm_eval_const_int(len_expr, 0u, &cbytes) && cbytes >= 0) {
        uint64_t need = (cbytes == 0) ? 0u : (((uint64_t)cbytes + esz - 1u) / esz);
        if (need <= (uint64_t)SC_DBM_MAX_CONST) {
            req = (LinTerm){true, 0u, (int64_t)need};
        }
    } else if (esz == 1u) {
        req = extract_linear(env, m, len_expr);
    } else if (len_expr->kind == EXPR_BINARY && len_expr->binary.op == BIN_MUL) {
        int64_t m_c = 0;
        if (dbm_eval_const_int(len_expr->binary.rhs, 0u, &m_c) && m_c == (int64_t)esz) {
            req = extract_linear(env, m, len_expr->binary.lhs);
        } else if (dbm_eval_const_int(len_expr->binary.lhs, 0u, &m_c) && m_c == (int64_t)esz) {
            req = extract_linear(env, m, len_expr->binary.rhs);
        }
    }
    if (!req.valid) { return false; }
    bool off_is_zero = (bi.offset.var == 0u && bi.offset.c == 0) ||
                       dbm_check_lin_cmp(m, env->nv, BIN_EQ, bi.offset, zero);
    if (off_is_zero) {
        return dbm_check_lin_cmp(m, env->nv, BIN_GE, req, zero) &&
               dbm_check_lin_cmp(m, env->nv, BIN_LE, req, bi.len);
    }
    if (req.var == 0u && req.c >= 0) {
        int64_t end_c = 0;
        if (dbm_add_const_checked(bi.offset.c, req.c, &end_c)) {
            LinTerm end_t = {true, bi.offset.var, end_c};
            return dbm_check_lin_cmp(m, env->nv, BIN_GE, bi.offset, zero) &&
                   dbm_check_lin_cmp(m, env->nv, BIN_LE, end_t, bi.len);
        }
    }
    /* P2-3: offset + req == sym_sum <= len from __builtin_add_overflow(offset, req, &end) */
    if (bi.offset.var != 0u && req.var != 0u) {
        uint32_t sum_dv = dbm_find_sym_sum(env, m, bi.offset.var, req.var);
        int64_t end_c = 0;
        if (sum_dv != 0u && dbm_add_const_checked(bi.offset.c, req.c, &end_c)) {
            LinTerm end_t = {true, sum_dv, end_c};
            return dbm_check_lin_cmp(m, env->nv, BIN_GE, bi.offset, zero) &&
                   dbm_check_lin_cmp(m, env->nv, BIN_GE, req, zero) &&
                   dbm_check_lin_cmp(m, env->nv, BIN_LE, end_t, bi.len);
        }
    }
    return false;
}

static bool dbm_is_definitely_oob(const DbmMatrix *m, const DbmEnv *env, const ZeusExpr *ptr_expr) {
    PtrBoundsInfo bi = get_ptr_bounds_info(env, m, ptr_expr);
    if (!bi.valid || !bi.is_single) { return false; }
    LinTerm zero = {true, 0u, 0};
    /* Indexing a __single pointer with any non-zero offset is always a compile-time error */
    if (dbm_check_lin_cmp(m, env->nv, BIN_LT, bi.offset, zero)) { return true; }
    if (dbm_check_lin_cmp(m, env->nv, BIN_GE, bi.offset, bi.len)) { return true; }
    return false;
}

static bool expr_base_has_deref(const ZeusExpr *e) {
    while (e != NULL) {
        if (e->kind == EXPR_CAST) { e = e->cast.operand; }
        else if (e->kind == EXPR_MEMBER) {
            if (e->member.is_arrow) { return true; }
            e = e->member.base;
        } else if (e->kind == EXPR_UNARY && e->unary.op == UN_DEREF) {
            return true;
        } else {
            break;
        }
    }
    return false;
}

/* Conservatively kill aliased DBM slots on indirect/member writes */
static void dbm_kill_indirect_write(const DbmEnv *env, DbmMatrix *m, const ZeusExpr *lhs,
                                    uint32_t keep_member_dv) {
    if (lhs == NULL) { return; }
    bool is_deref = (lhs->kind == EXPR_UNARY && lhs->unary.op == UN_DEREF);
    bool is_member = (lhs->kind == EXPR_MEMBER);
    const ZeusField *written_fld = is_member ? lhs->member.field : NULL;
    bool kills_all_members = is_deref ||
                             (is_member && (written_fld == NULL ||
                                            (written_fld->type != NULL &&
                                             (written_fld->type->kind == TY_STRUCT ||
                                              written_fld->type->kind == TY_UNION ||
                                              written_fld->type->kind == TY_ARRAY))));
    bool kills_addr_taken = is_deref || (is_member && expr_base_has_deref(lhs));
    for (uint32_t vi = 1u; vi < env->nv; vi++) {
        if (vi == keep_member_dv) { continue; }
        uint8_t k = env->vars[vi].kind;
        if (k == DBMV_MEMBER) {
            if (kills_all_members ||
                (written_fld != NULL && env->vars[vi].field == written_fld)) {
                dbm_kill(m, env, vi);
            }
        } else if (kills_addr_taken &&
                   (k == DBMV_LOCAL || k == DBMV_PTR_OFF || k == DBMV_PTR_LEN) &&
                   env->vars[vi].var_id < env->var_cap &&
                   env->is_addr_taken[env->vars[vi].var_id] != 0u) {
            dbm_kill(m, env, vi);
        }
    }
}

static void dbm_shift_or_kill_local(DbmMatrix *m, const DbmEnv *env, uint32_t dv,
                                    int64_t delta, const ZeusType *ty) {
    if (dv == 0u) { return; }
    if (dbm_can_shift_in_type(m, env, dv, delta, ty)) {
        dbm_shift(m, env, dv, delta);
    } else {
        dbm_kill(m, env, dv);
    }
}

static void dbm_shift_or_kill_ptr_off(DbmMatrix *m, const DbmEnv *env, uint32_t po,
                                      int64_t delta) {
    if (po == 0u) { return; }
    if (delta > SC_DBM_MAX_CONST || delta < -SC_DBM_MAX_CONST) {
        dbm_kill(m, env, po);
        return;
    }
    dbm_shift(m, env, po, delta);
}

static void dbm_transfer_expr(DbmEnv *env, DbmMatrix *m, const ZeusExpr *e, bool in_coupled_comma) {
    if (e == NULL || !m->reachable) { return; }

    switch (e->kind) {
        case EXPR_INT_LIT:
        case EXPR_FLOAT_LIT:
        case EXPR_STR_LIT:
        case EXPR_VAR:
        case EXPR_GLOBAL:
            if (env->emit_diags && env->sc->in_unsafe &&
                (e->safec_flags & SC_EXPR_NEEDS_NULL_TRAP) != 0u) {
                sc_mark_unsafe_used(env->sc, env->sc->active_unsafe_id);
            }
            break;
        case EXPR_FUNC_REF:
        case EXPR_LABEL_ADDR:
            break;

        case EXPR_COMMA: {
            bool coupled = is_coupled_set_comma(env, e->comma.lhs, e->comma.rhs);
            dbm_transfer_expr(env, m, e->comma.lhs, coupled || in_coupled_comma);
            dbm_transfer_expr(env, m, e->comma.rhs, coupled || in_coupled_comma);
            break;
        }

        case EXPR_UNARY: {
            if (e->unary.op == UN_DEREF) {
                dbm_transfer_expr(env, m, e->unary.operand, false);
                if (env->emit_diags) {
                    if (dbm_is_definitely_oob(m, env, e->unary.operand)) {
                        (void)sc_error(env->sc, 31u, e->loc, false,
                                       "memory access is provably out of bounds (e.g. non-zero index on __single or index >= length)",
                                       "keep pointer index strictly within [0, length) or annotate buffer with __counted_by(n)");
                    } else if (dbm_prove_deref(m, env, e->unary.operand)) {
                        ((ZeusExpr *)(uintptr_t)e)->safec_flags |= SC_EXPR_BOUNDS_PROVEN;
                    } else if (env->require_proven) {
                        (void)sc_error(env->sc, 31u, e->loc, false,
                                       "cannot statically prove memory access is within bounds (__bounds_proven)",
                                       "add a bounds guard (e.g. 'if (i >= 0 && i < n)') or a _Pre() precondition");
                    } else if (env->sc->in_unsafe) {
                        sc_mark_unsafe_used(env->sc, env->sc->active_unsafe_id);
                    }
                    if (env->sc->in_unsafe && (e->safec_flags & SC_EXPR_NEEDS_NULL_TRAP) != 0u) {
                        sc_mark_unsafe_used(env->sc, env->sc->active_unsafe_id);
                    }
                }
            } else if (e->unary.op == UN_ADDR && e->unary.operand != NULL) {
                /* Forbid taking &count of any coupled count variable or field (SC0032) */
                const ZeusExpr *op = e->unary.operand;
                if (e->unary.is_decay) {
                    dbm_transfer_expr(env, m, op, false);
                } else if (op->kind == EXPR_UNARY && op->unary.op == UN_DEREF) {
                    dbm_transfer_expr(env, m, op->unary.operand, false);
                } else if (op->kind == EXPR_MEMBER) {
                    dbm_transfer_expr(env, m, op, false);
                }
                if (env->emit_diags) {
                    if (op->kind == EXPR_VAR && op->var != NULL && op->var->id < env->var_cap &&
                        env->is_count_var[op->var->id]) {
                        (void)sc_errorf(env->sc, 32u, e->loc, false,
                                        "update the pointer and its count together via _Set(p, n, np, nn)",
                                        "cannot take the address of count variable '%s'",
                                        op->var->name.ptr != NULL ? op->var->name.ptr : "");
                    } else if (op->kind == EXPR_MEMBER && op->member.field != NULL &&
                               op->member.base != NULL && op->member.base->type != NULL) {
                        const ZeusType *st = op->member.is_arrow
                                                ? op->member.base->type->base
                                                : op->member.base->type;
                        if (st != NULL && st->canon != NULL) { st = st->canon; }
                        if (is_coupled_count_field(st, op->member.field)) {
                            (void)sc_errorf(env->sc, 32u, e->loc, false,
                                            "update the pointer and its count field together via _Set()",
                                            "cannot take the address of count field '%s'",
                                            op->member.field->name.ptr != NULL
                                                ? op->member.field->name.ptr : "");
                        }
                    }
                }
                /* Taking &i kills DBM facts on i */
                if (op->kind == EXPR_VAR && op->var != NULL) {
                    uint32_t dv = dbm_lookup_local(env, op->var->id);
                    if (dv != 0u) { dbm_kill(m, env, dv); }
                }
            } else if (e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC) {
                int64_t delta = (e->unary.op == UN_PRE_INC) ? 1 : -1;
                const ZeusExpr *op = e->unary.operand;
                if (op->kind == EXPR_VAR && op->var != NULL) {
                    if (env->emit_diags && !in_coupled_comma && op->var->id < env->var_cap &&
                        env->is_count_var[op->var->id]) {
                        (void)sc_error(env->sc, 33u, e->loc, false,
                                       "modifying count variable outside a coupled _Set(p, n, np, nn) breaks buffer bounds",
                                       "use _Set(p, n, new_p, new_n) to update pointer and count atomically");
                    }
                    uint32_t dv = dbm_lookup_local(env, op->var->id);
                    dbm_shift_or_kill_local(m, env, dv, delta, op->type);
                    uint32_t po = dbm_lookup_ptr_ghost(env, op->var->id, DBMV_PTR_OFF);
                    dbm_shift_or_kill_ptr_off(m, env, po, delta);
                } else {
                    if (env->emit_diags && !in_coupled_comma &&
                        op->kind == EXPR_MEMBER && op->member.field != NULL &&
                        op->member.base != NULL && op->member.base->type != NULL) {
                        const ZeusType *st = op->member.is_arrow
                                                ? op->member.base->type->base
                                                : op->member.base->type;
                        if (st != NULL && st->canon != NULL) { st = st->canon; }
                        if (is_coupled_count_field(st, op->member.field)) {
                            (void)sc_errorf(env->sc, 33u, e->loc, false,
                                            "use _Set(s->ptr, s->count, new_ptr, new_count) to update both together",
                                            "incrementing/decrementing count field '%s' without coupled pointer update",
                                            op->member.field->name.ptr != NULL
                                                ? op->member.field->name.ptr : "");
                        }
                    }
                    dbm_transfer_expr(env, m, op, false);
                    dbm_kill_indirect_write(env, m, op, 0u);
                }
            } else {
                dbm_transfer_expr(env, m, e->unary.operand, false);
                if (e->unary.op == UN_NEG) {
                    dbm_check_arith_overflow(env, m, e);
                }
            }
            break;
        }

        case EXPR_POST_INC:
        case EXPR_POST_DEC: {
            int64_t delta = (e->kind == EXPR_POST_INC) ? 1 : -1;
            const ZeusExpr *op = e->unary.operand;
            if (op->kind == EXPR_VAR && op->var != NULL) {
                if (env->emit_diags && !in_coupled_comma && op->var->id < env->var_cap &&
                    env->is_count_var[op->var->id]) {
                    (void)sc_error(env->sc, 33u, e->loc, false,
                                   "modifying count variable outside a coupled _Set(p, n, np, nn) breaks buffer bounds",
                                   "use _Set(p, n, new_p, new_n) to update pointer and count atomically");
                }
                uint32_t dv = dbm_lookup_local(env, op->var->id);
                dbm_shift_or_kill_local(m, env, dv, delta, op->type);
                uint32_t po = dbm_lookup_ptr_ghost(env, op->var->id, DBMV_PTR_OFF);
                dbm_shift_or_kill_ptr_off(m, env, po, delta);
            } else {
                if (env->emit_diags && !in_coupled_comma &&
                    op->kind == EXPR_MEMBER && op->member.field != NULL &&
                    op->member.base != NULL && op->member.base->type != NULL) {
                    const ZeusType *st = op->member.is_arrow
                                            ? op->member.base->type->base
                                            : op->member.base->type;
                    if (st != NULL && st->canon != NULL) { st = st->canon; }
                    if (is_coupled_count_field(st, op->member.field)) {
                        (void)sc_errorf(env->sc, 33u, e->loc, false,
                                        "use _Set(s->ptr, s->count, new_ptr, new_count) to update both together",
                                        "incrementing/decrementing count field '%s' without coupled pointer update",
                                        op->member.field->name.ptr != NULL
                                            ? op->member.field->name.ptr : "");
                    }
                }
                dbm_transfer_expr(env, m, op, false);
                dbm_kill_indirect_write(env, m, op, 0u);
            }
            break;
        }

        case EXPR_MEMBER:
            if (e->member.is_arrow) {
                dbm_transfer_expr(env, m, e->member.base, false);
                if (env->emit_diags) {
                    if (dbm_is_definitely_oob(m, env, e->member.base)) {
                        (void)sc_error(env->sc, 31u, e->loc, false,
                                       "memory access is provably out of bounds (e.g. non-zero index on __single or index >= length)",
                                       "keep pointer index strictly within [0, length) or annotate buffer with __counted_by(n)");
                    } else if (dbm_prove_deref(m, env, e->member.base)) {
                        ((ZeusExpr *)(uintptr_t)e)->safec_flags |= SC_EXPR_BOUNDS_PROVEN;
                    } else if (env->require_proven) {
                        (void)sc_error(env->sc, 31u, e->loc, false,
                                       "cannot statically prove memory access is within bounds (__bounds_proven)",
                                       "add a bounds guard (e.g. 'if (i >= 0 && i < n)') or a _Pre() precondition");
                    } else if (env->sc->in_unsafe) {
                        sc_mark_unsafe_used(env->sc, env->sc->active_unsafe_id);
                    }
                    if (env->sc->in_unsafe && (e->safec_flags & SC_EXPR_NEEDS_NULL_TRAP) != 0u) {
                        sc_mark_unsafe_used(env->sc, env->sc->active_unsafe_id);
                    }
                }
            } else {
                dbm_transfer_expr(env, m, e->member.base, false);
                if (env->emit_diags && env->sc->in_unsafe &&
                    (e->safec_flags & SC_EXPR_NEEDS_NULL_TRAP) != 0u) {
                    sc_mark_unsafe_used(env->sc, env->sc->active_unsafe_id);
                }
            }
            break;

        case EXPR_ASSIGN: {
            dbm_transfer_expr(env, m, e->assign.rhs, false);
            const ZeusExpr *lhs = e->assign.lhs;

            /* Coupled count-group write check */
            if (env->emit_diags && !in_coupled_comma) {
                if (lhs->kind == EXPR_VAR && lhs->var != NULL && lhs->var->id < env->var_cap &&
                    env->is_count_var[lhs->var->id]) {
                    (void)sc_errorf(env->sc, 33u, e->loc, false,
                                    "use _Set(ptr, count, new_ptr, new_count) to update pointer and count together",
                                    "assigning count variable '%s' without coupled pointer update",
                                    lhs->var->name.ptr != NULL ? lhs->var->name.ptr : "");
                } else if (lhs->kind == EXPR_MEMBER && lhs->member.field != NULL &&
                           lhs->member.base != NULL && lhs->member.base->type != NULL) {
                    const ZeusType *st = lhs->member.is_arrow
                                            ? lhs->member.base->type->base
                                            : lhs->member.base->type;
                    if (st != NULL && st->canon != NULL) { st = st->canon; }
                    if (is_coupled_count_field(st, lhs->member.field)) {
                        (void)sc_errorf(env->sc, 33u, e->loc, false,
                                        "use _Set(s->ptr, s->count, new_ptr, new_count) to update both together",
                                        "assigning count field '%s' without coupled pointer update",
                                        lhs->member.field->name.ptr != NULL
                                            ? lhs->member.field->name.ptr : "");
                    }
                }
            }

            if (lhs->kind == EXPR_VAR && lhs->var != NULL && lhs->var->static_global == NULL) {
                uint32_t dv = dbm_lookup_local(env, lhs->var->id);
                if (dv != 0u) {
                    if (!e->assign.is_compound) {
                        dbm_assign_expr(m, env, dv, e->assign.rhs);
                        dbm_seed_call_post(m, env, e->assign.rhs, dv);
                    } else if (e->assign.op == BIN_ADD || e->assign.op == BIN_SUB) {
                        LinTerm rt = extract_linear(env, m, e->assign.rhs);
                        if (rt.valid && rt.var == 0u) {
                            int64_t delta = (e->assign.op == BIN_ADD) ? rt.c : -rt.c;
                            dbm_shift_or_kill_local(m, env, dv, delta, lhs->type);
                        } else {
                            dbm_kill(m, env, dv);
                        }
                    } else if (e->assign.op == BIN_BITAND) {
                        int64_t kv = 0;
                        if (dbm_eval_const_int(e->assign.rhs, 0u, &kv) &&
                            kv >= 0 && kv <= SC_DBM_MAX_CONST) {
                            dbm_kill(m, env, dv);
                            dbm_add_le(m, env->nv, 0u, dv, 0, false);
                            dbm_add_le(m, env->nv, dv, 0u, kv, false);
                        } else {
                            dbm_kill(m, env, dv);
                        }
                    } else if (e->assign.op == BIN_SHR) {
                        int64_t sh = 0;
                        LinTerm zero_t = {true, 0u, 0};
                        LinTerm cur_t = {true, dv, 0};
                        if (dbm_eval_const_int(e->assign.rhs, 0u, &sh) && sh >= 0 && sh < 63 &&
                            ((lhs->type != NULL && lhs->type->is_unsigned) ||
                             dbm_check_lin_cmp(m, env->nv, BIN_GE, cur_t, zero_t))) {
                            int64_t ub = dbm_get(m, env->nv, dv, 0u);
                            dbm_kill(m, env, dv);
                            dbm_add_le(m, env->nv, 0u, dv, 0, false);
                            if (ub < SC_DBM_INF && ub >= 0) {
                                dbm_add_le(m, env->nv, dv, 0u, (int64_t)((uint64_t)ub >> (uint32_t)sh), false);
                            }
                        } else {
                            dbm_kill(m, env, dv);
                        }
                    } else {
                        dbm_kill(m, env, dv);
                    }
                }
                if (!e->assign.is_compound) {
                    dbm_record_ovf_bind(m, env, lhs->var->id, e->assign.rhs);
                }
                uint32_t po = dbm_lookup_ptr_ghost(env, lhs->var->id, DBMV_PTR_OFF);
                uint32_t pl = dbm_lookup_ptr_ghost(env, lhs->var->id, DBMV_PTR_LEN);
                if (po != 0u && pl != 0u) {
                    if (!e->assign.is_compound) {
                        dbm_bind_ptr_var_from_rhs(env, m, lhs->var, e->assign.rhs, in_coupled_comma);
                    } else if (e->assign.op == BIN_ADD || e->assign.op == BIN_SUB) {
                        LinTerm rt = extract_linear(env, m, e->assign.rhs);
                        if (rt.valid && rt.var == 0u) {
                            int64_t delta = (e->assign.op == BIN_ADD) ? rt.c : -rt.c;
                            dbm_shift_or_kill_ptr_off(m, env, po, delta);
                        } else {
                            dbm_kill(m, env, po);
                        }
                    }
                }
                /* Whole-struct assignment `s = other_s` invalidates member slots on `s`
                 * (and aliased pointers if `s` is address-taken). */
                if (lhs->type != NULL &&
                    (lhs->type->kind == TY_STRUCT || lhs->type->kind == TY_UNION)) {
                    bool s_addr = (lhs->var->id < env->var_cap &&
                                   env->is_addr_taken[lhs->var->id] != 0u);
                    for (uint32_t vi = 1u; vi < env->nv; vi++) {
                        if (env->vars[vi].kind == DBMV_MEMBER &&
                            (s_addr || env->vars[vi].var_id == lhs->var->id)) {
                            dbm_kill(m, env, vi);
                        }
                    }
                }
            } else {
                dbm_transfer_expr(env, m, lhs, false);
                uint32_t updated_member_dv = 0u;
                if (lhs->kind == EXPR_MEMBER && lhs->member.field != NULL && lhs->member.base != NULL) {
                    const ZeusExpr *sb = lhs->member.base;
                    while (sb->kind == EXPR_CAST && sb->cast.is_implicit) { sb = sb->cast.operand; }
                    if (sb->kind == EXPR_VAR && sb->var != NULL) {
                        uint32_t dv = dbm_lookup_member(env, sb->var->id, lhs->member.field);
                        if (dv != 0u) {
                            updated_member_dv = dv;
                            if (!e->assign.is_compound) {
                                dbm_assign_lin(m, env, dv, extract_linear(env, m, e->assign.rhs));
                            } else {
                                dbm_kill(m, env, dv);
                            }
                        }
                    }
                }
                dbm_kill_indirect_write(env, m, lhs, updated_member_dv);
            }
            break;
        }

        case EXPR_BINARY:
            if (e->binary.op == BIN_LOGAND || e->binary.op == BIN_LOGOR) {
                dbm_transfer_expr(env, m, e->binary.lhs, false);
                DbmMatrix short_m = {m->reachable,
                                     ZEUS_ARENA_NEW_ARRAY(env->sc->arena, int64_t, env->nv * env->nv),
                                     {0u, 0u}, 0u};
                DbmMatrix rhs_m = {m->reachable,
                                   ZEUS_ARENA_NEW_ARRAY(env->sc->arena, int64_t, env->nv * env->nv),
                                   {0u, 0u}, 0u};
                dbm_copy(&short_m, m, env->nv);
                dbm_copy(&rhs_m, m, env->nv);
                dbm_apply_cond(&short_m, env, e->binary.lhs, e->binary.op != BIN_LOGAND, true);
                dbm_apply_cond(&rhs_m, env, e->binary.lhs, e->binary.op == BIN_LOGAND, true);
                dbm_transfer_expr(env, &rhs_m, e->binary.rhs, false);
                dbm_copy(m, &short_m, env->nv);
                (void)dbm_join(m, &rhs_m, env, false);
                break;
            }
            dbm_transfer_expr(env, m, e->binary.lhs, false);
            dbm_transfer_expr(env, m, e->binary.rhs, false);
            if (e->binary.op == BIN_ADD || e->binary.op == BIN_SUB || e->binary.op == BIN_MUL) {
                dbm_check_arith_overflow(env, m, e);
            }
            break;

        case EXPR_TERNARY: {
            dbm_transfer_expr(env, m, e->ternary.cond, false);
            DbmMatrix tm = {m->reachable,
                            ZEUS_ARENA_NEW_ARRAY(env->sc->arena, int64_t, env->nv * env->nv),
                            {0u, 0u}, 0u};
            DbmMatrix fm = {m->reachable,
                            ZEUS_ARENA_NEW_ARRAY(env->sc->arena, int64_t, env->nv * env->nv),
                            {0u, 0u}, 0u};
            dbm_copy(&tm, m, env->nv);
            dbm_copy(&fm, m, env->nv);
            dbm_apply_cond(&tm, env, e->ternary.cond, true, true);
            dbm_apply_cond(&fm, env, e->ternary.cond, false, true);
            dbm_transfer_expr(env, &tm, e->ternary.then_expr, false);
            dbm_transfer_expr(env, &fm, e->ternary.else_expr, false);
            dbm_copy(m, &tm, env->nv);
            (void)dbm_join(m, &fm, env, false);
            break;
        }

        case EXPR_CAST:
            dbm_transfer_expr(env, m, e->cast.operand, false);
            break;

        case EXPR_COMPOUND_LIT:
            dbm_transfer_init(env, m, e->compound_lit.init);
            break;

        case EXPR_SAFEC_TAKE:
            dbm_transfer_expr(env, m, e->safec_take.lval, false);
            break;

        case EXPR_SAFEC_INTRINSIC:
            dbm_transfer_expr(env, m, e->safec_intr.arg0, false);
            dbm_transfer_expr(env, m, e->safec_intr.arg1, false);
            dbm_transfer_expr(env, m, e->safec_intr.arg2, false);
            break;

        case EXPR_CALL: {
            dbm_transfer_expr(env, m, e->call.callee, false);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                dbm_transfer_expr(env, m, e->call.args[i], false);
            }
            const ZeusFunc *cf = (e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF)
                                    ? e->call.callee->func_ref : NULL;
            const ZeusSafeCUserContract *uc =
                (cf != NULL && cf->name.ptr != NULL && env->sc != NULL && env->sc->user_contracts != NULL)
                    ? zeus_safec_user_contract_find(env->sc->user_contracts, cf->name.ptr)
                    : NULL;
            if (env->emit_diags && cf != NULL) {
                /* ZEUS-043: First-class memcpy/memmove/memset length transfer inside __bounds_proven */
                if (cf->name.ptr != NULL && e->call.arg_count >= 3u &&
                    (strcmp(cf->name.ptr, "memcpy") == 0 ||
                     strcmp(cf->name.ptr, "memmove") == 0 ||
                     strcmp(cf->name.ptr, "memset") == 0)) {
                    bool is_set = (strcmp(cf->name.ptr, "memset") == 0);
                    bool dst_ok = dbm_prove_byte_span(env, m, e->call.args[0], e->call.args[2]);
                    if (dst_ok) {
                        ((ZeusExpr *)(uintptr_t)e->call.args[0])->safec_flags |= SC_EXPR_BOUNDS_PROVEN;
                    } else if (env->require_proven) {
                        char hint_buf[160];
                        (void)snprintf(hint_buf, sizeof(hint_buf),
                                       "guard the destination buffer length before calling %s",
                                       cf->name.ptr);
                        (void)sc_errorf(env->sc, 31u, e->call.args[0]->loc, false,
                                        hint_buf,
                                        "cannot statically prove destination buffer of '%s' has enough bytes (__bounds_proven)",
                                        cf->name.ptr);
                    } else if (env->sc->in_unsafe) {
                        sc_mark_unsafe_used(env->sc, env->sc->active_unsafe_id);
                    }
                    if (!is_set) {
                        bool src_ok = dbm_prove_byte_span(env, m, e->call.args[1], e->call.args[2]);
                        if (src_ok) {
                            ((ZeusExpr *)(uintptr_t)e->call.args[1])->safec_flags |= SC_EXPR_BOUNDS_PROVEN;
                        } else if (env->require_proven) {
                            char hint_buf[160];
                            (void)snprintf(hint_buf, sizeof(hint_buf),
                                           "guard the source buffer length before calling %s",
                                           cf->name.ptr);
                            (void)sc_errorf(env->sc, 31u, e->call.args[1]->loc, false,
                                            hint_buf,
                                            "cannot statically prove source buffer of '%s' has enough bytes (__bounds_proven)",
                                            cf->name.ptr);
                        } else if (env->sc->in_unsafe) {
                            sc_mark_unsafe_used(env->sc, env->sc->active_unsafe_id);
                        }
                    }
                }
                /* External contract parameter bounds (-fsafe-c-contracts=) */
                if (uc != NULL && uc->param_bounds != NULL) {
                    for (const ZeusSafeCContractParam *pb = uc->param_bounds; pb != NULL; pb = pb->next) {
                        if (pb->kind != SC_CONTRACT_PARAM_COUNTED_BY &&
                            pb->kind != SC_CONTRACT_PARAM_SIZED_BY) {
                            continue;
                        }
                        if (pb->ptr_idx >= e->call.arg_count ||
                            pb->count_param < 0 ||
                            (uint32_t)pb->count_param >= e->call.arg_count) {
                            continue;
                        }
                        const ZeusExpr *pe = e->call.args[pb->ptr_idx];
                        const ZeusExpr *ce = e->call.args[(uint32_t)pb->count_param];
                        bool ok = (pb->kind == SC_CONTRACT_PARAM_SIZED_BY)
                                      ? dbm_prove_byte_span(env, m, pe, ce)
                                      : false;
                        if (pb->kind == SC_CONTRACT_PARAM_COUNTED_BY) {
                            PtrBoundsInfo bi = get_ptr_bounds_info(env, m, pe);
                            LinTerm req = extract_linear(env, m, ce);
                            LinTerm zero_t = {true, 0u, 0};
                            if (bi.valid && req.valid &&
                                dbm_check_lin_cmp(m, env->nv, BIN_EQ, bi.offset, zero_t)) {
                                ok = dbm_check_lin_cmp(m, env->nv, BIN_GE, req, zero_t) &&
                                     dbm_check_lin_cmp(m, env->nv, BIN_LE, req, bi.len);
                            }
                        }
                        if (ok) {
                            ((ZeusExpr *)(uintptr_t)pe)->safec_flags |= SC_EXPR_BOUNDS_PROVEN;
                        } else if (env->require_proven) {
                            (void)sc_errorf(env->sc, 31u, pe->loc, false,
                                            "ensure the buffer satisfies the external Safe C contract length",
                                            "cannot statically prove argument %u of '%s' satisfies contract bounds",
                                            (unsigned)pb->ptr_idx + 1u,
                                            cf->name.ptr != NULL ? cf->name.ptr : "");
                        }
                    }
                }
                /* Verify all _Pre(cond) preconditions at call site! */
                if (cf->safec != NULL && cf->safec->pre_conds != NULL) {
                    for (const ZeusSafeCExprItem *it = cf->safec->pre_conds; it != NULL; it = it->next) {
                        if (it->expr != NULL &&
                            !dbm_verify_pre_expr(m, env, it->expr,
                                                 (const ZeusExpr *const *)e->call.args,
                                                 e->call.arg_count)) {
                            (void)sc_errorf(env->sc, 54u, e->loc, false,
                                            "check the precondition before calling the callee or propagate it via _Pre()",
                                            "cannot prove _Pre() precondition of '%s' at call site",
                                            cf->name.ptr != NULL ? cf->name.ptr : "");
                        }
                    }
                }
                /* Verify & elide __counted_by/__sized_by call argument checks */
                if (cf->type != NULL && cf->type->kind == TY_FUNC) {
                    for (uint32_t i = 0u; i < e->call.arg_count && i < cf->type->param_count; i++) {
                        const ZeusType *pt = cf->type->param_types[i];
                        if (pt == NULL || pt->kind != TY_PTR) { continue; }
                        if (env->sc->in_unsafe && sc_type_is_null_terminated(pt)) {
                            const ZeusExpr *ae = e->call.args[i];
                            const ZeusExpr *unw = ae;
                            while (unw != NULL && unw->kind == EXPR_CAST && unw->cast.is_implicit) {
                                unw = unw->cast.operand;
                            }
                            if (ae != NULL && !sc_type_is_null_terminated(ae->type) &&
                                (unw == NULL || unw->kind != EXPR_STR_LIT)) {
                                sc_mark_unsafe_used(env->sc, env->sc->active_unsafe_id);
                            }
                        }
                        if (pt->safec == NULL) { continue; }
                        bool is_counted = (pt->safec->bounds_kind == SC_BND_COUNTED_BY ||
                                           pt->safec->bounds_kind == SC_BND_COUNTED_BY_OR_NULL);
                        bool is_sized = (pt->safec->bounds_kind == SC_BND_SIZED_BY ||
                                         pt->safec->bounds_kind == SC_BND_SIZED_BY_OR_NULL);
                        if (!is_counted && !is_sized) { continue; }
                        bool or_null = (pt->safec->bounds_kind == SC_BND_COUNTED_BY_OR_NULL ||
                                        pt->safec->bounds_kind == SC_BND_SIZED_BY_OR_NULL ||
                                        pt->safec->nullability == SC_NULL_NULLABLE);
                        uint64_t esz = (pt->base != NULL && pt->base->size > 0u) ? pt->base->size : 1u;

                        LinTerm req = {false, 0u, 0};
                        bool has_req = false;
                        if (pt->safec->bounds_ref_param >= 0 &&
                            (uint32_t)pt->safec->bounds_ref_param < e->call.arg_count &&
                            (is_counted || esz == 1u)) {
                            uint32_t ci = (uint32_t)pt->safec->bounds_ref_param;
                            req = extract_linear(env, m, e->call.args[ci]);
                            has_req = true;
                        } else if (pt->safec->bounds_ref_param < 0 && pt->safec->bounds_expr != NULL) {
                            int64_t cv = 0;
                            if (dbm_eval_const_int(pt->safec->bounds_expr, 0u, &cv) && cv >= 0) {
                                if (is_counted) {
                                    req = (LinTerm){true, 0u, cv};
                                    has_req = true;
                                } else {
                                    uint64_t need = ((uint64_t)cv + esz - 1u) / esz;
                                    if (need <= (uint64_t)SC_DBM_MAX_CONST) {
                                        req = (LinTerm){true, 0u, (int64_t)need};
                                        has_req = true;
                                    }
                                }
                            }
                        }
                        if (!has_req) { continue; }

                        PtrBoundsInfo bi = get_ptr_bounds_info(env, m, e->call.args[i]);
                        LinTerm zero = {true, 0u, 0};
                        bool ok = false;
                        if (or_null && is_null_zero_lit_bounds(e->call.args[i])) {
                            ok = true;
                        } else if (bi.valid && req.valid) {
                            bool off_is_zero = (bi.offset.var == 0u && bi.offset.c == 0) ||
                                               dbm_check_lin_cmp(m, env->nv, BIN_EQ, bi.offset, zero);
                            if (off_is_zero) {
                                ok = dbm_check_lin_cmp(m, env->nv, BIN_GE, req, zero) &&
                                     dbm_check_lin_cmp(m, env->nv, BIN_LE, req, bi.len);
                            } else if (req.var == 0u && req.c >= 0) {
                                int64_t end_c = 0;
                                if (dbm_add_const_checked(bi.offset.c, req.c, &end_c)) {
                                    LinTerm end_t = {true, bi.offset.var, end_c};
                                    ok = dbm_check_lin_cmp(m, env->nv, BIN_GE, bi.offset, zero) &&
                                         dbm_check_lin_cmp(m, env->nv, BIN_LE, end_t, bi.len);
                                }
                            } else if (bi.offset.var != 0u && req.var != 0u) {
                                uint32_t sum_dv = dbm_find_sym_sum(env, m, bi.offset.var, req.var);
                                int64_t end_c = 0;
                                if (sum_dv != 0u && dbm_add_const_checked(bi.offset.c, req.c, &end_c)) {
                                    LinTerm end_t = {true, sum_dv, end_c};
                                    ok = dbm_check_lin_cmp(m, env->nv, BIN_GE, bi.offset, zero) &&
                                         dbm_check_lin_cmp(m, env->nv, BIN_GE, req, zero) &&
                                         dbm_check_lin_cmp(m, env->nv, BIN_LE, end_t, bi.len);
                                }
                            }
                        }
                        if (ok) {
                            ((ZeusExpr *)(uintptr_t)e->call.args[i])->safec_flags |= SC_EXPR_BOUNDS_PROVEN;
                        } else if (env->require_proven) {
                            (void)sc_errorf(env->sc, 31u, e->call.args[i]->loc, false,
                                            "ensure the buffer has at least the requested element count",
                                            "cannot statically prove buffer argument %u satisfies __counted_by()",
                                            i + 1u);
                        } else if (env->sc->in_unsafe) {
                            sc_mark_unsafe_used(env->sc, env->sc->active_unsafe_id);
                        }
                    }
                }
            }
            /* P2-3: __builtin_{add,sub,mul}_overflow(a, b, &out) only writes *arg2 (`out`) */
            if (cf != NULL && cf->name.ptr != NULL && e->call.arg_count == 3u &&
                dbm_is_overflow_builtin(cf->name.ptr, NULL)) {
                const ZeusVar *ov_out = dbm_ovf_out_var(e);
                if (ov_out != NULL) {
                    uint32_t odv = dbm_lookup_local(env, ov_out->id);
                    if (odv != 0u) {
                        dbm_kill(m, env, odv);
                    }
                    break;
                }
            }
            /* Any non-pure call can mutate struct fields (aliased/escaped) or address-taken locals */
            const ScFuncSummary *csum = sc_get_func_summary(env->sc, cf);
            bool is_mem_buf_op = (cf != NULL && cf->name.ptr != NULL && e->call.arg_count >= 1u &&
                                  (strcmp(cf->name.ptr, "memcpy") == 0 ||
                                   strcmp(cf->name.ptr, "memmove") == 0 ||
                                   strcmp(cf->name.ptr, "memset") == 0));
            bool is_scalar_buf_write = false;
            if (is_mem_buf_op) {
                const ZeusExpr *da = e->call.args[0];
                while (da != NULL && da->kind == EXPR_CAST && da->cast.operand != NULL &&
                       da->type != NULL && da->type->kind == TY_PTR &&
                       da->type->base != NULL && da->type->base->kind == TY_VOID) {
                    da = da->cast.operand;
                }
                if (da != NULL && da->type != NULL && da->type->kind == TY_PTR &&
                    da->type->base != NULL &&
                    da->type->base->kind != TY_STRUCT && da->type->base->kind != TY_UNION &&
                    da->type->base->kind != TY_VOID) {
                    is_scalar_buf_write = true;
                }
            }
            bool is_pure_call = (cf != NULL &&
                                 ((csum != NULL && csum->reads_only) ||
                                  (csum == NULL && cf->safec != NULL && (cf->safec->is_pure || cf->safec->is_const_fn)) ||
                                  (cf->name.ptr != NULL && sc_libc_is_pure(cf->name.ptr)) ||
                                  (uc != NULL && (uc->flags & (SC_CONTRACT_FLAG_PURE | SC_CONTRACT_FLAG_READS_ONLY)) != 0u)));
            if (!is_pure_call) {
                for (uint32_t vi = 1u; vi < env->nv; vi++) {
                    uint8_t k = env->vars[vi].kind;
                    if (k == DBMV_MEMBER) {
                        if (!is_scalar_buf_write) { dbm_kill(m, env, vi); }
                    } else if ((k == DBMV_LOCAL || k == DBMV_PTR_OFF || k == DBMV_PTR_LEN) &&
                               env->vars[vi].var_id < env->var_cap &&
                               env->is_addr_taken[env->vars[vi].var_id] != 0u) {
                        dbm_kill(m, env, vi);
                    }
                }
            }
            /* Seed caller DBM with any non-_Result _Post() facts (e.g. void fn postconditions) */
            dbm_seed_call_post(m, env, e, 0u);
            break;
        }

        default:
            break;
    }
}

static void collect_member_count_vars(DbmEnv *env, const ZeusExpr *e);

static void collect_member_count_init(DbmEnv *env, const ZeusInit *init) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        collect_member_count_vars(env, init->expr);
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            collect_member_count_init(env, it->value);
        }
    }
}

static void collect_member_count_vars(DbmEnv *env, const ZeusExpr *e) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_MEMBER:
            if (e->member.field != NULL && zeus_type_is_integer(e->type) &&
                e->member.base != NULL) {
                const ZeusExpr *b = e->member.base;
                while (b->kind == EXPR_CAST && b->cast.is_implicit) { b = b->cast.operand; }
                if (b->kind == EXPR_VAR && b->var != NULL && b->var->static_global == NULL) {
                    (void)dbm_find_or_add(env, DBMV_MEMBER, b->var->id, e->member.field,
                                          e->type, e->type->is_unsigned);
                }
            }
            if (e->member.field != NULL && e->type != NULL && e->type->safec != NULL &&
                e->type->safec->bounds_ref_field != NULL && e->member.base != NULL) {
                const ZeusExpr *b = e->member.base;
                while (b->kind == EXPR_CAST && b->cast.is_implicit) { b = b->cast.operand; }
                if (b->kind == EXPR_VAR && b->var != NULL && b->var->static_global == NULL) {
                    const ZeusField *cf = e->type->safec->bounds_ref_field;
                    (void)dbm_find_or_add(env, DBMV_MEMBER, b->var->id, cf,
                                          cf->type, cf->type != NULL && cf->type->is_unsigned);
                }
            }
            collect_member_count_vars(env, e->member.base);
            break;
        case EXPR_UNARY:
            if (e->unary.op == UN_ADDR && e->unary.operand != NULL &&
                e->unary.operand->kind == EXPR_VAR && e->unary.operand->var != NULL &&
                e->unary.operand->var->static_global == NULL &&
                e->unary.operand->var->id < env->var_cap) {
                env->is_addr_taken[e->unary.operand->var->id] = 1u;
            }
            collect_member_count_vars(env, e->unary.operand);
            break;
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            collect_member_count_vars(env, e->unary.operand);
            break;
        case EXPR_BINARY:
            collect_member_count_vars(env, e->binary.lhs);
            collect_member_count_vars(env, e->binary.rhs);
            break;
        case EXPR_ASSIGN:
            collect_member_count_vars(env, e->assign.lhs);
            collect_member_count_vars(env, e->assign.rhs);
            break;
        case EXPR_TERNARY:
            collect_member_count_vars(env, e->ternary.cond);
            collect_member_count_vars(env, e->ternary.then_expr);
            collect_member_count_vars(env, e->ternary.else_expr);
            break;
        case EXPR_CAST:
            collect_member_count_vars(env, e->cast.operand);
            break;
        case EXPR_COMMA:
            collect_member_count_vars(env, e->comma.lhs);
            collect_member_count_vars(env, e->comma.rhs);
            break;
        case EXPR_COMPOUND_LIT:
            collect_member_count_init(env, e->compound_lit.init);
            break;
        case EXPR_SAFEC_TAKE:
            collect_member_count_vars(env, e->safec_take.lval);
            break;
        case EXPR_SAFEC_INTRINSIC:
            collect_member_count_vars(env, e->safec_intr.arg0);
            collect_member_count_vars(env, e->safec_intr.arg1);
            collect_member_count_vars(env, e->safec_intr.arg2);
            break;
        case EXPR_STMT_EXPR:
            collect_member_count_vars(env, e->stmt_expr.result);
            break;
        case EXPR_CALL:
            collect_member_count_vars(env, e->call.callee);
            if (e->call.arg_count == 3u &&
                e->call.callee != NULL && e->call.callee->kind == EXPR_FUNC_REF &&
                e->call.callee->func_ref != NULL &&
                dbm_is_overflow_builtin(e->call.callee->func_ref->name.ptr, NULL) &&
                dbm_ovf_out_var(e) != NULL) {
                /* P2-3: &out in __builtin_*_overflow does not escape; keep out tracked in DBM */
                collect_member_count_vars(env, e->call.args[0]);
                collect_member_count_vars(env, e->call.args[1]);
                break;
            }
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                collect_member_count_vars(env, e->call.args[i]);
            }
            break;
        default:
            break;
    }
}

/* Campaign 22 (C19-2): Path-sensitive _Post verification for ternary return expressions.
 * Runs from the pre-return DBM state (with diagnostics disabled, since dbm_transfer_expr
 * already ran once on the full return expression) so each arm verifies under its branch guard. */
static bool dbm_verify_return_post_rec(DbmMatrix *m, DbmEnv *env_nod, const ZeusExpr *ret_expr,
                                       const ZeusExpr *post_cond, const ZeusFunc *fn,
                                       uint32_t depth) {
    if (m == NULL || !m->reachable) { return true; }
    const ZeusExpr *ur = ret_expr;
    while (ur != NULL && ur->kind == EXPR_CAST && ur->cast.is_implicit) {
        ur = ur->cast.operand;
    }
    if (ur != NULL && ur->kind == EXPR_TERNARY && depth < 8u) {
        dbm_transfer_expr(env_nod, m, ur->ternary.cond, false);
        uint32_t nv = env_nod->nv;
        DbmMatrix tm = {m->reachable,
                        ZEUS_ARENA_NEW_ARRAY(env_nod->sc->arena, int64_t, nv * nv),
                        {0u, 0u}, 0u};
        DbmMatrix fm = {m->reachable,
                        ZEUS_ARENA_NEW_ARRAY(env_nod->sc->arena, int64_t, nv * nv),
                        {0u, 0u}, 0u};
        dbm_copy(&tm, m, nv);
        dbm_copy(&fm, m, nv);
        dbm_apply_cond(&tm, env_nod, ur->ternary.cond, true, true);
        dbm_apply_cond(&fm, env_nod, ur->ternary.cond, false, true);
        return dbm_verify_return_post_rec(&tm, env_nod, ur->ternary.then_expr, post_cond, fn,
                                          depth + 1u) &&
               dbm_verify_return_post_rec(&fm, env_nod, ur->ternary.else_expr, post_cond, fn,
                                          depth + 1u);
    }
    if (ret_expr != NULL) {
        dbm_transfer_expr(env_nod, m, ret_expr, false);
    }
    LinTerm ret_term = {false, 0u, 0};
    if (ret_expr != NULL) {
        if (env_nod->ret_dv != 0u) {
            dbm_assign_expr(m, env_nod, env_nod->ret_dv, ret_expr);
            dbm_seed_call_post(m, env_nod, ret_expr, env_nod->ret_dv);
            ret_term = (LinTerm){true, env_nod->ret_dv, 0};
        } else {
            ret_term = extract_linear(env_nod, m, ret_expr);
        }
    }
    return dbm_verify_post_expr(m, env_nod, post_cond, ret_term, fn);
}

static bool coupled_same_base_expr(const ZeusExpr *a, const ZeusExpr *b, uint32_t depth) {
    if (a == NULL || b == NULL || depth > 16u) { return false; }
    while (a != NULL && a->kind == EXPR_CAST && a->cast.is_implicit) { a = a->cast.operand; }
    while (b != NULL && b->kind == EXPR_CAST && b->cast.is_implicit) { b = b->cast.operand; }
    if (a == NULL || b == NULL || a->kind != b->kind) { return false; }
    if (a->kind == EXPR_VAR) { return a->var != NULL && a->var == b->var; }
    if (a->kind == EXPR_GLOBAL) { return a->global != NULL && a->global == b->global; }
    if (a->kind == EXPR_MEMBER) {
        return a->member.is_arrow == b->member.is_arrow &&
               a->member.field == b->member.field &&
               coupled_same_base_expr(a->member.base, b->member.base, depth + 1u);
    }
    return false;
}

static const ZeusExpr *unwrap_simple_member_assign(const ZeusExpr *e, const ZeusType **out_st,
                                                   const ZeusField **out_field,
                                                   const ZeusExpr **out_base,
                                                   bool *out_is_arrow) {
    while (e != NULL && e->kind == EXPR_CAST && e->type != NULL && e->type->kind == TY_VOID) {
        e = e->cast.operand;
    }
    if (e == NULL || e->kind != EXPR_ASSIGN || e->assign.is_compound) { return NULL; }
    const ZeusExpr *lhs = e->assign.lhs;
    if (lhs == NULL || lhs->kind != EXPR_MEMBER || lhs->member.field == NULL ||
        lhs->member.base == NULL || lhs->member.base->type == NULL) {
        return NULL;
    }
    const ZeusType *st = lhs->member.is_arrow ? lhs->member.base->type->base : lhs->member.base->type;
    if (st != NULL && st->canon != NULL) { st = st->canon; }
    if (st == NULL || st->kind != TY_STRUCT) { return NULL; }
    *out_st = st;
    *out_field = lhs->member.field;
    *out_base = lhs->member.base;
    *out_is_arrow = lhs->member.is_arrow;
    return e;
}

static bool op_is_coupled_field_pair(const ScBlock *blk, uint32_t oi) {
    if (blk == NULL || oi >= blk->op_count || blk->ops[oi].kind != SC_OP_EVAL) { return false; }
    const ZeusType *st = NULL;
    const ZeusField *cf = NULL;
    const ZeusExpr *base = NULL;
    bool is_arrow = false;
    if (unwrap_simple_member_assign(blk->ops[oi].expr, &st, &cf, &base, &is_arrow) == NULL) {
        return false;
    }
    if (!is_coupled_count_field(st, cf)) { return false; }

    for (int dir = -1; dir <= 1; dir += 2) {
        if ((dir < 0 && oi == 0u) || (dir > 0 && oi + 1u >= blk->op_count)) { continue; }
        const ScOp *adj = &blk->ops[(uint32_t)((int)oi + dir)];
        if (adj->kind != SC_OP_EVAL) { continue; }
        const ZeusType *ast = NULL;
        const ZeusField *af = NULL;
        const ZeusExpr *abase = NULL;
        bool ais_arrow = false;
        if (unwrap_simple_member_assign(adj->expr, &ast, &af, &abase, &ais_arrow) == NULL) {
            continue;
        }
        if (ast == st && ais_arrow == is_arrow &&
            af->type != NULL && af->type->safec != NULL &&
            af->type->safec->bounds_ref_field == cf &&
            coupled_same_base_expr(base, abase, 0u)) {
            return true;
        }
    }
    return false;
}

static void collect_post_param_refs(const ZeusExpr *e, uint8_t *used, uint32_t param_count) {
    if (e == NULL || used == NULL) { return; }
    switch (e->kind) {
        case EXPR_VAR:
            if (e->var != NULL && e->var->is_param && e->var->param_idx < param_count) {
                used[e->var->param_idx] = 1u;
            }
            break;
        case EXPR_UNARY:
        case EXPR_POST_INC:
        case EXPR_POST_DEC:
            collect_post_param_refs(e->unary.operand, used, param_count);
            break;
        case EXPR_BINARY:
            collect_post_param_refs(e->binary.lhs, used, param_count);
            collect_post_param_refs(e->binary.rhs, used, param_count);
            break;
        case EXPR_CAST:
            collect_post_param_refs(e->cast.operand, used, param_count);
            break;
        case EXPR_TERNARY:
            collect_post_param_refs(e->ternary.cond, used, param_count);
            collect_post_param_refs(e->ternary.then_expr, used, param_count);
            collect_post_param_refs(e->ternary.else_expr, used, param_count);
            break;
        case EXPR_COMMA:
            collect_post_param_refs(e->comma.lhs, used, param_count);
            collect_post_param_refs(e->comma.rhs, used, param_count);
            break;
        case EXPR_MEMBER:
            collect_post_param_refs(e->member.base, used, param_count);
            break;
        case EXPR_CALL:
            collect_post_param_refs(e->call.callee, used, param_count);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                collect_post_param_refs(e->call.args[i], used, param_count);
            }
            break;
        default:
            break;
    }
}

static const ZeusVar *unwrap_param_lvalue(const ZeusExpr *e) {
    for (uint32_t depth = 0u; e != NULL && depth < 16u; depth++) {
        if (e->kind == EXPR_CAST && e->cast.is_implicit) {
            e = e->cast.operand;
        } else if (e->kind == EXPR_MEMBER && !e->member.is_arrow) {
            /* Mutating a field of a by-value struct/union parameter mutates the parameter copy */
            e = e->member.base;
        } else if (e->kind == EXPR_UNARY && e->unary.op == UN_DEREF &&
                   e->unary.operand != NULL && e->unary.operand->kind == EXPR_BINARY &&
                   (e->unary.operand->binary.op == BIN_ADD || e->unary.operand->binary.op == BIN_SUB)) {
            /* Subscript into an array member of a by-value struct parameter: s.arr[i] = ... */
            const ZeusExpr *lhs = e->unary.operand->binary.lhs;
            const ZeusExpr *rhs = e->unary.operand->binary.rhs;
            const ZeusExpr *base = (lhs != NULL && lhs->type != NULL &&
                                    (lhs->type->kind == TY_PTR || lhs->type->kind == TY_ARRAY))
                                       ? lhs
                                       : rhs;
            while (base != NULL && base->kind == EXPR_CAST && base->cast.is_implicit) {
                base = base->cast.operand;
            }
            if (base != NULL && base->kind == EXPR_MEMBER && !base->member.is_arrow &&
                base->type != NULL && base->type->kind == TY_ARRAY) {
                e = base->member.base;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    if (e != NULL && e->kind == EXPR_VAR && e->var != NULL && e->var->is_param) {
        return e->var;
    }
    return NULL;
}

static void check_post_param_mut_init(ScContext *sc, const ZeusFunc *fn, const ZeusInit *init,
                                      const uint8_t *used, uint8_t *clobbered,
                                      uint32_t param_count);
static void check_post_param_mut_stmt(ScContext *sc, const ZeusFunc *fn, const ZeusStmt *s,
                                      const uint8_t *used, uint8_t *clobbered,
                                      uint32_t param_count);

static void check_post_param_mut_expr(ScContext *sc, const ZeusFunc *fn, const ZeusExpr *e,
                                      const uint8_t *used, uint8_t *clobbered,
                                      uint32_t param_count) {
    if (e == NULL) { return; }
    switch (e->kind) {
        case EXPR_ASSIGN: {
            const ZeusVar *pv = unwrap_param_lvalue(e->assign.lhs);
            if (pv != NULL && pv->param_idx < param_count && used[pv->param_idx] != 0u) {
                clobbered[pv->param_idx] = 1u;
                (void)sc_errorf(sc, 54u, e->loc, false,
                                "copy the parameter to a local variable instead of modifying it; callers read _Post() using the argument value they passed",
                                "parameter '%s' is referenced in _Post() of '%s' and cannot be modified",
                                pv->name.ptr != NULL ? pv->name.ptr : "",
                                fn->name.ptr != NULL ? fn->name.ptr : "");
            }
            check_post_param_mut_expr(sc, fn, e->assign.lhs, used, clobbered, param_count);
            check_post_param_mut_expr(sc, fn, e->assign.rhs, used, clobbered, param_count);
            break;
        }
        case EXPR_UNARY:
        case EXPR_POST_INC:
        case EXPR_POST_DEC: {
            bool mut_op = (e->kind == EXPR_POST_INC || e->kind == EXPR_POST_DEC ||
                           e->unary.op == UN_PRE_INC || e->unary.op == UN_PRE_DEC ||
                           e->unary.op == UN_ADDR);
            if (mut_op) {
                const ZeusVar *pv = unwrap_param_lvalue(e->unary.operand);
                if (pv != NULL && pv->param_idx < param_count && used[pv->param_idx] != 0u) {
                    clobbered[pv->param_idx] = 1u;
                    const char *what = (e->kind == EXPR_UNARY && e->unary.op == UN_ADDR)
                                               ? "have its address taken"
                                               : "be modified";
                        (void)sc_errorf(sc, 54u, e->loc, false,
                                        "copy the parameter to a local variable instead; callers read _Post() using the argument value they passed",
                                        "parameter '%s' is referenced in _Post() of '%s' and cannot %s",
                                        pv->name.ptr != NULL ? pv->name.ptr : "",
                                        fn->name.ptr != NULL ? fn->name.ptr : "",
                                        what);
                }
            }
            check_post_param_mut_expr(sc, fn, e->unary.operand, used, clobbered, param_count);
            break;
        }
        case EXPR_BINARY:
            check_post_param_mut_expr(sc, fn, e->binary.lhs, used, clobbered, param_count);
            check_post_param_mut_expr(sc, fn, e->binary.rhs, used, clobbered, param_count);
            break;
        case EXPR_TERNARY:
            check_post_param_mut_expr(sc, fn, e->ternary.cond, used, clobbered, param_count);
            check_post_param_mut_expr(sc, fn, e->ternary.then_expr, used, clobbered, param_count);
            check_post_param_mut_expr(sc, fn, e->ternary.else_expr, used, clobbered, param_count);
            break;
        case EXPR_CAST:
            check_post_param_mut_expr(sc, fn, e->cast.operand, used, clobbered, param_count);
            break;
        case EXPR_COMMA:
            check_post_param_mut_expr(sc, fn, e->comma.lhs, used, clobbered, param_count);
            check_post_param_mut_expr(sc, fn, e->comma.rhs, used, clobbered, param_count);
            break;
        case EXPR_MEMBER:
            check_post_param_mut_expr(sc, fn, e->member.base, used, clobbered, param_count);
            break;
        case EXPR_CALL:
            check_post_param_mut_expr(sc, fn, e->call.callee, used, clobbered, param_count);
            for (uint32_t i = 0u; i < e->call.arg_count; i++) {
                check_post_param_mut_expr(sc, fn, e->call.args[i], used, clobbered, param_count);
            }
            break;
        case EXPR_COMPOUND_LIT:
            check_post_param_mut_init(sc, fn, e->compound_lit.init, used, clobbered, param_count);
            break;
        case EXPR_SAFEC_TAKE: {
            const ZeusVar *pv = unwrap_param_lvalue(e->safec_take.lval);
            if (pv != NULL && pv->param_idx < param_count && used[pv->param_idx] != 0u) {
                clobbered[pv->param_idx] = 1u;
                (void)sc_errorf(sc, 54u, e->loc, false,
                                "copy the parameter to a local variable instead of modifying it; callers read _Post() using the argument value they passed",
                                "parameter '%s' is referenced in _Post() of '%s' and cannot be modified",
                                pv->name.ptr != NULL ? pv->name.ptr : "",
                                fn->name.ptr != NULL ? fn->name.ptr : "");
            }
            check_post_param_mut_expr(sc, fn, e->safec_take.lval, used, clobbered, param_count);
            break;
        }
        case EXPR_SAFEC_INTRINSIC:
            check_post_param_mut_expr(sc, fn, e->safec_intr.arg0, used, clobbered, param_count);
            check_post_param_mut_expr(sc, fn, e->safec_intr.arg1, used, clobbered, param_count);
            check_post_param_mut_expr(sc, fn, e->safec_intr.arg2, used, clobbered, param_count);
            break;
        case EXPR_STMT_EXPR:
            check_post_param_mut_stmt(sc, fn, e->stmt_expr.block, used, clobbered, param_count);
            check_post_param_mut_expr(sc, fn, e->stmt_expr.result, used, clobbered, param_count);
            break;
        case EXPR_VA_ARG: {
            const ZeusVar *pv = unwrap_param_lvalue(e->va_arg_expr.ap);
            if (pv != NULL && pv->param_idx < param_count && used[pv->param_idx] != 0u) {
                clobbered[pv->param_idx] = 1u;
                (void)sc_errorf(sc, 54u, e->loc, false,
                                "copy the parameter to a local variable instead of modifying it; callers read _Post() using the argument value they passed",
                                "parameter '%s' is referenced in _Post() of '%s' and cannot be modified",
                                pv->name.ptr != NULL ? pv->name.ptr : "",
                                fn->name.ptr != NULL ? fn->name.ptr : "");
            }
            check_post_param_mut_expr(sc, fn, e->va_arg_expr.ap, used, clobbered, param_count);
            break;
        }
        default:
            break;
    }
}

static void check_post_param_mut_stmt(ScContext *sc, const ZeusFunc *fn, const ZeusStmt *s,
                                      const uint8_t *used, uint8_t *clobbered,
                                      uint32_t param_count) {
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
                check_post_param_mut_stmt(sc, fn, c, used, clobbered, param_count);
            }
            break;
        case STMT_VAR_DECL:
            check_post_param_mut_init(sc, fn, s->var_decl.init, used, clobbered, param_count);
            break;
        case STMT_EXPR:
            check_post_param_mut_expr(sc, fn, s->expr, used, clobbered, param_count);
            break;
        case STMT_IF:
            check_post_param_mut_expr(sc, fn, s->if_stmt.cond, used, clobbered, param_count);
            check_post_param_mut_stmt(sc, fn, s->if_stmt.then_stmt, used, clobbered, param_count);
            check_post_param_mut_stmt(sc, fn, s->if_stmt.else_stmt, used, clobbered, param_count);
            break;
        case STMT_WHILE:
        case STMT_DO_WHILE:
            check_post_param_mut_expr(sc, fn, s->loop.cond, used, clobbered, param_count);
            check_post_param_mut_stmt(sc, fn, s->loop.body, used, clobbered, param_count);
            break;
        case STMT_FOR:
            check_post_param_mut_stmt(sc, fn, s->for_stmt.init, used, clobbered, param_count);
            check_post_param_mut_expr(sc, fn, s->for_stmt.cond, used, clobbered, param_count);
            check_post_param_mut_expr(sc, fn, s->for_stmt.post, used, clobbered, param_count);
            check_post_param_mut_stmt(sc, fn, s->for_stmt.body, used, clobbered, param_count);
            break;
        case STMT_SWITCH:
            check_post_param_mut_expr(sc, fn, s->switch_stmt.cond, used, clobbered, param_count);
            check_post_param_mut_stmt(sc, fn, s->switch_stmt.body, used, clobbered, param_count);
            break;
        case STMT_CASE:
        case STMT_DEFAULT:
            check_post_param_mut_stmt(sc, fn, s->case_stmt.body, used, clobbered, param_count);
            break;
        case STMT_LABEL:
            check_post_param_mut_stmt(sc, fn, s->label_stmt.body, used, clobbered, param_count);
            break;
        case STMT_GOTO_EXPR:
            check_post_param_mut_expr(sc, fn, s->goto_expr.target, used, clobbered, param_count);
            break;
        case STMT_RETURN:
            check_post_param_mut_expr(sc, fn, s->ret.value, used, clobbered, param_count);
            break;
        case STMT_ASM_CPUID:
            if (s->asm_cpuid != NULL) {
                const ZeusExpr *outs[4] = {
                    s->asm_cpuid->out_eax, s->asm_cpuid->out_ebx,
                    s->asm_cpuid->out_ecx, s->asm_cpuid->out_edx
                };
                for (uint32_t oi = 0u; oi < 4u; oi++) {
                    const ZeusVar *pv = unwrap_param_lvalue(outs[oi]);
                    if (pv != NULL && pv->param_idx < param_count && used[pv->param_idx] != 0u) {
                        clobbered[pv->param_idx] = 1u;
                        (void)sc_errorf(sc, 54u, outs[oi]->loc, false,
                                        "copy the parameter to a local variable instead of modifying it; callers read _Post() using the argument value they passed",
                                        "parameter '%s' is referenced in _Post() of '%s' and cannot be modified",
                                        pv->name.ptr != NULL ? pv->name.ptr : "",
                                        fn->name.ptr != NULL ? fn->name.ptr : "");
                    }
                    check_post_param_mut_expr(sc, fn, outs[oi], used, clobbered, param_count);
                }
                check_post_param_mut_expr(sc, fn, s->asm_cpuid->in_eax, used, clobbered, param_count);
                check_post_param_mut_expr(sc, fn, s->asm_cpuid->in_ecx, used, clobbered, param_count);
            }
            break;
        default:
            break;
    }
    sc->in_unsafe = su;
    sc->active_unsafe_id = suid;
}

static void check_post_param_mut_init(ScContext *sc, const ZeusFunc *fn, const ZeusInit *init,
                                      const uint8_t *used, uint8_t *clobbered,
                                      uint32_t param_count) {
    if (init == NULL) { return; }
    if (init->kind == INIT_EXPR) {
        check_post_param_mut_expr(sc, fn, init->expr, used, clobbered, param_count);
    } else if (init->kind == INIT_LIST) {
        for (const ZeusInitItem *it = init->items; it != NULL; it = it->next) {
            check_post_param_mut_init(sc, fn, it->value, used, clobbered, param_count);
        }
    }
}

static void analyze_func_bounds(ScContext *sc, const ScCfg *cfg) {
    if (cfg == NULL || cfg->block_count == 0u) { return; }
    const ZeusFunc *fn = cfg->func;

    DbmEnv env;
    memset(&env, 0, sizeof(env));
    env.sc = sc;
    env.cfg = cfg;
    env.nv = 1u; /* slot 0 = ZERO */
    env.vars[0].kind = DBMV_ZERO;
    env.var_cap = cfg->var_count;
    if (env.var_cap > 0u) {
        env.is_count_var = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint8_t, env.var_cap);
        env.is_addr_taken = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint8_t, env.var_cap);
    }

    bool fn_proven = (fn->safec != NULL && fn->safec->bounds_proven);
    bool fn_unproven = (fn->safec != NULL && fn->safec->bounds_unproven);
    env.require_proven = fn_proven ||
                         (sc->bounds_mode == ZEUS_SAFEC_BOUNDS_PROVEN && !fn_unproven);

    /* Validate __counted_by / __sized_by expressions for compound arithmetic overflow */
    {
        bool su = sc->in_unsafe;
        uint32_t suid = sc->active_unsafe_id;
        if (fn->safec != NULL && fn->safec->is_unsafe) {
            sc->in_unsafe = true;
            sc->active_unsafe_id = fn->safec->unsafe_region_id;
        }
        if (fn->type != NULL) {
            check_bounds_expr_overflow(sc, NULL, NULL, fn->type->ret, fn->loc);
            for (uint32_t i = 0u; i < fn->type->param_count; i++) {
                check_bounds_expr_overflow(sc, NULL, NULL, fn->type->param_types[i], fn->loc);
            }
        }
        for (uint32_t i = 0u; i < cfg->var_count; i++) {
            if (cfg->vars[i] != NULL && cfg->vars[i]->type != NULL) {
                /* Local pointer __counted_by/__sized_by compound expressions are checked
                 * flow-sensitively at SC_OP_DECL with live DBM state (ZEUS-043)! */
                const ZeusType *st = cfg->vars[i]->type;
                if (st->kind == TY_PTR && st->base != NULL) { st = st->base; }
                if (st->canon != NULL) { st = st->canon; }
                if (st->kind == TY_STRUCT) {
                    for (const ZeusField *f = st->fields; f != NULL; f = f->next) {
                        check_bounds_expr_overflow(sc, NULL, NULL, f->type, cfg->vars[i]->loc);
                    }
                }
            }
        }
        sc->in_unsafe = su;
        sc->active_unsafe_id = suid;
    }

    /* Mark coupled count parameters */
    for (uint32_t i = 0u; i < fn->param_count; i++) {
        const ZeusVar *pv = fn->params[i];
        if (pv == NULL || pv->type == NULL) { continue; }
        if (pv->type->safec != NULL && pv->type->safec->bounds_ref_param >= 0 &&
            (uint32_t)pv->type->safec->bounds_ref_param < fn->param_count) {
            const ZeusVar *cv = fn->params[(uint32_t)pv->type->safec->bounds_ref_param];
            if (cv != NULL && cv->id < env.var_cap) { env.is_count_var[cv->id] = 1u; }
        }
    }

    /* Register integer locals/params & ghost vars for local wide pointers */
    for (uint32_t i = 0u; i < cfg->var_count; i++) {
        const ZeusVar *v = cfg->vars[i];
        if (v == NULL || v->static_global != NULL || v->type == NULL ||
            v->type->is_volatile || v->type->is_atomic) {
            continue;
        }
        if (zeus_type_is_integer(v->type)) {
            (void)dbm_find_or_add(&env, DBMV_LOCAL, v->id, NULL, v->type, v->type->is_unsigned);
        } else if (v->type->kind == TY_PTR && !v->is_param &&
                   (v->type->base == NULL || v->type->base->kind != TY_FUNC)) {
            (void)dbm_find_or_add(&env, DBMV_PTR_OFF, v->id, NULL, NULL, false);
            (void)dbm_find_or_add(&env, DBMV_PTR_LEN, v->id, NULL, NULL, false);
        }
    }

    /* Scan CFG ops to register struct count fields (s->len) and address-taken vars */
    for (uint32_t b = 0u; b < cfg->block_count; b++) {
        const ScBlock *blk = &cfg->blocks[b];
        for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
            const ScOp *op = &blk->ops[oi];
            if (op->expr != NULL) { collect_member_count_vars(&env, op->expr); }
            else if (op->init != NULL) { collect_member_count_init(&env, op->init); }
        }
    }
    if (fn->safec != NULL && fn->safec->post_conds != NULL) {
        for (const ZeusSafeCExprItem *it = fn->safec->post_conds; it != NULL; it = it->next) {
            if (it->expr != NULL) { collect_member_count_vars(&env, it->expr); }
        }
        if (fn->type != NULL && fn->type->ret != NULL && zeus_type_is_integer(fn->type->ret)) {
            env.ret_dv = dbm_find_or_add(&env, DBMV_RET, UINT32_MAX, NULL,
                                         fn->type->ret, fn->type->ret->is_unsigned);
        }
        if (fn->param_count > 0u) {
            uint8_t *post_used = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint8_t, fn->param_count);
            uint8_t *post_clob = ZEUS_ARENA_NEW_ARRAY(sc->arena, uint8_t, fn->param_count);
            for (const ZeusSafeCExprItem *it = fn->safec->post_conds; it != NULL; it = it->next) {
                if (it->expr != NULL) {
                    collect_post_param_refs(it->expr, post_used, fn->param_count);
                }
            }
            bool any_post_param = false;
            for (uint32_t pi = 0u; pi < fn->param_count; pi++) {
                if (post_used[pi] != 0u) { any_post_param = true; break; }
            }
            if (any_post_param) {
                for (uint32_t bi = 0u; bi < cfg->block_count; bi++) {
                    const ScBlock *blk = &cfg->blocks[bi];
                    for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                        const ScOp *op = &blk->ops[oi];
                        bool su = sc->in_unsafe;
                        uint32_t suid = sc->active_unsafe_id;
                        sc->in_unsafe = op->in_unsafe || fn->safec->is_unsafe;
                        sc->active_unsafe_id = (op->unsafe_id != UINT32_MAX)
                                                   ? op->unsafe_id
                                                   : fn->safec->unsafe_region_id;
                        if (op->expr != NULL) {
                            check_post_param_mut_expr(sc, fn, op->expr, post_used, post_clob,
                                                      fn->param_count);
                        }
                        if (op->init != NULL) {
                            check_post_param_mut_init(sc, fn, op->init, post_used, post_clob,
                                                      fn->param_count);
                        }
                        sc->in_unsafe = su;
                        sc->active_unsafe_id = suid;
                    }
                }
                env.post_param_clobbered = post_clob;
                env.post_param_count = fn->param_count;
            }
        }
    }

    uint32_t nv = env.nv;
    uint32_t nb = cfg->block_count;
    DbmMatrix *in_m = ZEUS_ARENA_NEW_ARRAY(sc->arena, DbmMatrix, nb);
    for (uint32_t b = 0u; b < nb; b++) {
        in_m[b].reachable = false;
        in_m[b].d = ZEUS_ARENA_NEW_ARRAY(sc->arena, int64_t, nv * nv);
        dbm_init_top(&in_m[b], nv);
    }

    /* Seed entry state: integer type bounds, 64-bit buffer count upper bound, and callee _Pre(cond) */
    in_m[cfg->entry_bb].reachable = true;
    for (uint32_t i = 1u; i < nv; i++) {
        dbm_seed_var_bounds(&in_m[cfg->entry_bb], &env, i);
        /* ZEUS-018: A valid 64-bit buffer count (__counted_by(len)/__sized_by(len)) cannot
         * exceed 64-bit virtual address space (SC_DBM_MAX_CONST = 2^56 = 72 PB), so small
         * increments like `i + 1u` while `i <= len` cannot wrap 64-bit size_t. */
        if (env.vars[i].kind == DBMV_LOCAL && env.vars[i].var_id < env.var_cap &&
            env.is_count_var[env.vars[i].var_id] != 0u &&
            env.vars[i].type != NULL && env.vars[i].type->size == 8u) {
            dbm_add_le(&in_m[cfg->entry_bb], nv, i, 0u, SC_DBM_MAX_CONST - 1024, false);
        }
    }
    if (fn->safec != NULL && fn->safec->pre_conds != NULL) {
        for (const ZeusSafeCExprItem *it = fn->safec->pre_conds; it != NULL; it = it->next) {
            if (it->expr != NULL) {
                dbm_apply_cond(&in_m[cfg->entry_bb], &env, it->expr, true, false);
            }
        }
    }

    /* Collect sound widening thresholds from loop branch conditions (e.g., i + k < n -> type_max - k).
     * Threshold widening only tests type_max - k as a candidate inductive invariant; if the loop body
     * does not preserve it on the backedge, the next iteration widens past it to type_max. */
    for (uint32_t bi = 0u; bi < cfg->block_count; bi++) {
        const ScBlock *blk = &cfg->blocks[bi];
        for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
            const ScOp *op = &blk->ops[oi];
            if (op->kind != SC_OP_BRANCH || op->expr == NULL) { continue; }
            const ZeusExpr *stack_e[16];
            uint32_t sp = 0u;
            stack_e[sp++] = op->expr;
            while (sp > 0u) {
                const ZeusExpr *ce = stack_e[--sp];
                if (ce == NULL) { continue; }
                while (ce->kind == EXPR_CAST && ce->cast.is_implicit) { ce = ce->cast.operand; }
                if (ce->kind == EXPR_BINARY) {
                    if (ce->binary.op == BIN_LOGAND || ce->binary.op == BIN_LOGOR ||
                        ce->binary.op == BIN_LT || ce->binary.op == BIN_LE ||
                        ce->binary.op == BIN_GT || ce->binary.op == BIN_GE ||
                        ce->binary.op == BIN_EQ || ce->binary.op == BIN_NE) {
                        if (sp + 2u <= 16u) {
                            stack_e[sp++] = ce->binary.lhs;
                            stack_e[sp++] = ce->binary.rhs;
                        }
                    } else if (ce->binary.op == BIN_ADD && ce->binary.lhs != NULL &&
                               ce->binary.rhs != NULL) {
                        const ZeusExpr *vl = ce->binary.lhs;
                        const ZeusExpr *vr = ce->binary.rhs;
                        while (vl->kind == EXPR_CAST && vl->cast.is_implicit) { vl = vl->cast.operand; }
                        while (vr->kind == EXPR_CAST && vr->cast.is_implicit) { vr = vr->cast.operand; }
                        const ZeusExpr *ve = NULL;
                        int64_t k = 0;
                        if (vl->kind == EXPR_VAR && vr->kind == EXPR_INT_LIT) {
                            ve = vl;
                            k = (int64_t)vr->int_val;
                        } else if (vr->kind == EXPR_VAR && vl->kind == EXPR_INT_LIT) {
                            ve = vr;
                            k = (int64_t)vl->int_val;
                        }
                        if (ve != NULL && ve->var != NULL && ve->var->static_global == NULL &&
                            k >= 1 && k <= 64) {
                            uint32_t dv = dbm_lookup_local(&env, ve->var->id);
                            if (dv > 0u && env.vars[dv].has_type_bounds) {
                                int64_t th = env.vars[dv].type_max - k;
                                if (!env.vars[dv].has_widen_hi || th < env.vars[dv].widen_hi_thresh) {
                                    env.vars[dv].has_widen_hi = true;
                                    env.vars[dv].widen_hi_thresh = th;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /* RPO fixpoint with loop widening (converges in <= 6 iterations) */
    DbmMatrix cur = {false, ZEUS_ARENA_NEW_ARRAY(sc->arena, int64_t, nv * nv), {0u, 0u}, 0u};
    DbmMatrix edge = {false, ZEUS_ARENA_NEW_ARRAY(sc->arena, int64_t, nv * nv), {0u, 0u}, 0u};

    bool changed = true;
    for (uint32_t iter = 0u; iter < 8u && changed; iter++) {
        changed = false;
        bool do_widen = (iter >= 2u);
        for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
            uint32_t b = cfg->rpo_order[ri];
            if (!in_m[b].reachable) { continue; }
            dbm_copy(&cur, &in_m[b], nv);
            const ScBlock *blk = &cfg->blocks[b];
            const ZeusExpr *br_cond = NULL;

            for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
                const ScOp *op = &blk->ops[oi];
                if (op->kind == SC_OP_DECL && op->var != NULL) {
                    if (op->init != NULL) {
                        dbm_transfer_init(&env, &cur, op->init);
                        if (op->init->kind == INIT_EXPR) {
                            uint32_t dv = dbm_lookup_local(&env, op->var->id);
                            if (dv != 0u) {
                                dbm_assign_expr(&cur, &env, dv, op->init->expr);
                                dbm_seed_call_post(&cur, &env, op->init->expr, dv);
                            }
                            dbm_record_ovf_bind(&cur, &env, op->var->id, op->init->expr);
                            dbm_bind_ptr_var_from_rhs(&env, &cur, op->var, op->init->expr, false);
                        }
                    } else {
                        uint32_t dv = dbm_lookup_local(&env, op->var->id);
                        if (dv != 0u) { dbm_assign_const(&cur, &env, dv, 0); }
                        uint32_t po = dbm_lookup_ptr_ghost(&env, op->var->id, DBMV_PTR_OFF);
                        uint32_t pl = dbm_lookup_ptr_ghost(&env, op->var->id, DBMV_PTR_LEN);
                        if (po != 0u) { dbm_kill(&cur, &env, po); }
                        if (pl != 0u) { dbm_kill(&cur, &env, pl); }
                    }
                } else if (op->kind == SC_OP_EVAL && op->expr != NULL) {
                    dbm_transfer_expr(&env, &cur, op->expr, false);
                } else if (op->kind == SC_OP_BRANCH && op->expr != NULL) {
                    dbm_transfer_expr(&env, &cur, op->expr, false);
                    br_cond = op->expr;
                } else if ((op->kind == SC_OP_SWITCH || op->kind == SC_OP_RETURN) && op->expr != NULL) {
                    dbm_transfer_expr(&env, &cur, op->expr, false);
                }
            }

            for (uint32_t ei = 0u; ei < blk->succ_count; ei++) {
                const ScEdge *ed = &blk->succs[ei];
                dbm_copy(&edge, &cur, nv);
                if (br_cond != NULL && (ed->kind == SC_EDGE_TRUE || ed->kind == SC_EDGE_FALSE)) {
                    dbm_apply_cond(&edge, &env, br_cond, ed->kind == SC_EDGE_TRUE, true);
                }
                bool widen_here = do_widen && cfg->blocks[ed->target].is_loop_header;
                if (dbm_join(&in_m[ed->target], &edge, &env, widen_here)) {
                    changed = true;
                }
            }
        }
    }

    /* Final pass: emit diagnostics and mark SC_EXPR_BOUNDS_PROVEN for IR check elision! */
    env.emit_diags = true;
    for (uint32_t ri = 0u; ri < cfg->rpo_count; ri++) {
        uint32_t b = cfg->rpo_order[ri];
        if (!in_m[b].reachable) { continue; }
        dbm_copy(&cur, &in_m[b], nv);
        const ScBlock *blk = &cfg->blocks[b];

        for (uint32_t oi = 0u; oi < blk->op_count; oi++) {
            const ScOp *op = &blk->ops[oi];
            bool saved_u = sc->in_unsafe;
            uint32_t saved_uid = sc->active_unsafe_id;
            sc->in_unsafe = op->in_unsafe;
            sc->active_unsafe_id = op->unsafe_id;

            if (op->kind == SC_OP_DECL && op->var != NULL) {
                /* ZEUS-043: Flow-sensitive check for compound arithmetic in local __counted_by/_Slice */
                check_bounds_expr_overflow(sc, &env, &cur, op->var->type, op->var->loc);
                if (op->init != NULL) {
                    dbm_transfer_init(&env, &cur, op->init);
                    if (op->init->kind == INIT_EXPR) {
                        uint32_t dv = dbm_lookup_local(&env, op->var->id);
                        if (dv != 0u) {
                            dbm_assign_expr(&cur, &env, dv, op->init->expr);
                            dbm_seed_call_post(&cur, &env, op->init->expr, dv);
                        }
                        dbm_record_ovf_bind(&cur, &env, op->var->id, op->init->expr);
                        dbm_bind_ptr_var_from_rhs(&env, &cur, op->var, op->init->expr, false);
                    }
                } else {
                    uint32_t dv = dbm_lookup_local(&env, op->var->id);
                    if (dv != 0u) { dbm_assign_const(&cur, &env, dv, 0); }
                    uint32_t po = dbm_lookup_ptr_ghost(&env, op->var->id, DBMV_PTR_OFF);
                    uint32_t pl = dbm_lookup_ptr_ghost(&env, op->var->id, DBMV_PTR_LEN);
                    if (po != 0u) { dbm_kill(&cur, &env, po); }
                    if (pl != 0u) { dbm_kill(&cur, &env, pl); }
                }
            } else if ((op->kind == SC_OP_EVAL || op->kind == SC_OP_BRANCH ||
                        op->kind == SC_OP_SWITCH) &&
                       op->expr != NULL) {
                bool coupled_adj = (op->kind == SC_OP_EVAL && op_is_coupled_field_pair(blk, oi));
                dbm_transfer_expr(&env, &cur, op->expr, coupled_adj);
            } else if (op->kind == SC_OP_RETURN) {
                const ZeusExpr *ret_unwrapped = op->expr;
                while (ret_unwrapped != NULL && ret_unwrapped->kind == EXPR_CAST &&
                       ret_unwrapped->cast.is_implicit) {
                    ret_unwrapped = ret_unwrapped->cast.operand;
                }
                bool split_ternary_post = (fn->safec != NULL && fn->safec->post_conds != NULL &&
                                           ret_unwrapped != NULL &&
                                           ret_unwrapped->kind == EXPR_TERNARY);
                DbmMatrix pre_ret_m = {false, NULL, {0u, 0u}, 0u};
                if (split_ternary_post) {
                    pre_ret_m.d = ZEUS_ARENA_NEW_ARRAY(sc->arena, int64_t, nv * nv);
                    dbm_copy(&pre_ret_m, &cur, nv);
                }
                if (op->expr != NULL) {
                    dbm_transfer_expr(&env, &cur, op->expr, false);
                }
                if (fn->safec != NULL && fn->safec->post_conds != NULL) {
                    if (split_ternary_post) {
                        DbmEnv env_nod = env;
                        env_nod.emit_diags = false;
                        DbmMatrix work_m = {false,
                                            ZEUS_ARENA_NEW_ARRAY(sc->arena, int64_t, nv * nv),
                                            {0u, 0u}, 0u};
                        for (const ZeusSafeCExprItem *it = fn->safec->post_conds;
                             it != NULL; it = it->next) {
                            if (it->expr == NULL) { continue; }
                            dbm_copy(&work_m, &pre_ret_m, nv);
                            if (!dbm_verify_return_post_rec(&work_m, &env_nod, op->expr,
                                                            it->expr, fn, 0u)) {
                                (void)sc_errorf(sc, 54u, op->loc, false,
                                                "ensure the return value and state satisfy the _Post() contract on all paths",
                                                "cannot prove _Post() postcondition of '%s' at return",
                                                fn->name.ptr != NULL ? fn->name.ptr : "");
                            }
                        }
                    } else {
                        LinTerm ret_term = {false, 0u, 0};
                        if (op->expr != NULL) {
                            if (env.ret_dv != 0u) {
                                dbm_assign_expr(&cur, &env, env.ret_dv, op->expr);
                                dbm_seed_call_post(&cur, &env, op->expr, env.ret_dv);
                                ret_term = (LinTerm){true, env.ret_dv, 0};
                            } else {
                                ret_term = extract_linear(&env, &cur, op->expr);
                            }
                        }
                        for (const ZeusSafeCExprItem *it = fn->safec->post_conds;
                             it != NULL; it = it->next) {
                            if (it->expr != NULL &&
                                !dbm_verify_post_expr(&cur, &env, it->expr, ret_term, fn)) {
                                (void)sc_errorf(sc, 54u, op->loc, false,
                                                "ensure the return value and state satisfy the _Post() contract on all paths",
                                                "cannot prove _Post() postcondition of '%s' at return",
                                                fn->name.ptr != NULL ? fn->name.ptr : "");
                            }
                        }
                    }
                }
            }

            sc->in_unsafe = saved_u;
            sc->active_unsafe_id = saved_uid;
        }
        /* Check implicit fallthrough exit (void functions) for _Post()/_Ensures() */
        if (fn->safec != NULL && fn->safec->post_conds != NULL && b != cfg->exit_bb) {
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
                bool saved_u = sc->in_unsafe;
                uint32_t saved_uid = sc->active_unsafe_id;
                if (fn->safec->is_unsafe) {
                    sc->in_unsafe = true;
                    sc->active_unsafe_id = fn->safec->unsafe_region_id;
                }
                LinTerm no_ret = {false, 0u, 0};
                for (const ZeusSafeCExprItem *it = fn->safec->post_conds; it != NULL; it = it->next) {
                    if (it->expr != NULL && !dbm_verify_post_expr(&cur, &env, it->expr, no_ret, fn)) {
                        (void)sc_errorf(sc, 54u, fn->loc, false,
                                        "ensure function state satisfies _Post() before exiting",
                                        "cannot prove _Post() postcondition of '%s' at function exit",
                                        fn->name.ptr != NULL ? fn->name.ptr : "");
                    }
                }
                sc->in_unsafe = saved_u;
                sc->active_unsafe_id = saved_uid;
            }
        }
    }
}

void sc_bounds_static_check_program(ScContext *sc, ScCfg **func_cfgs) {
    if (sc == NULL || sc->prog == NULL || func_cfgs == NULL) { return; }
    for (uint32_t i = 0u; i < sc->prog->func_count; i++) {
        if (func_cfgs[i] != NULL) {
            analyze_func_bounds(sc, func_cfgs[i]);
        }
    }
}
